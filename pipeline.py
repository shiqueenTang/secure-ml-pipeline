"""Offline release builder and admission policy. Only verified bytes reach inference."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import shutil
import tempfile

import model

ROOT = Path(__file__).resolve().parent
MIN_CORRECT = 170


class Rejected(Exception):
    pass


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def openssl(*args, data=b""):
    result = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if result.returncode:
        raise Rejected("OpenSSL operation failed: " + result.stderr.decode().strip())
    return result.stdout


def keys(directory):
    directory.mkdir(mode=0o700)
    private = directory / "private.pem"
    public = directory / "trusted.pem"
    openssl("genpkey", "-algorithm", "ED25519", "-out", private)
    openssl("pkey", "-in", private, "-pubout", "-out", public)
    return private, public


def inventory():
    components = []
    for name in ("python", "openssl"):
        path = (Path(sys.executable) if name == "python" else
                Path(shutil.which("openssl"))).resolve()
        version = sys.version.split()[0] if name == "python" else openssl("version").decode().split()[1]
        components.append({"type": "application", "name": name, "version": version,
                           "hashes": [{"alg": "SHA-256", "content": digest(path.read_bytes())}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": components}


def build(directory, private):
    rows = list(model.samples(2026, 800))
    centers = model.train(rows)
    score = model.evaluate(centers)
    if score < MIN_CORRECT:
        raise Rejected("quality threshold missed")
    files = {"model.json": encode(centers), "sbom.json": encode(inventory())}
    manifest = encode({
        "format": 1, "correct_of_200": score,
        "training_sha256": digest(encode(rows)),
        "source_sha256": digest((ROOT / "model.py").read_bytes()),
        "files": {name: digest(data) for name, data in files.items()},
    })
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    path = directory / "manifest.json"
    path.write_bytes(manifest)
    signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", path)
    (directory / "manifest.sig").write_bytes(signature)
    return score


def verify(directory, trusted):
    manifest = (directory / "manifest.json").read_bytes()
    signature = (directory / "manifest.sig").read_bytes()
    # Ed25519 needs seekable input. Verify the same snapshot we parse.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "manifest"
        path.write_bytes(manifest)
        sig = Path(tmp) / "signature"
        sig.write_bytes(signature)
        try:
            openssl("pkeyutl", "-verify", "-pubin", "-inkey", trusted,
                    "-rawin", "-in", path, "-sigfile", sig)
        except Rejected as error:
            raise Rejected("manifest signature invalid") from error

    metadata = json.loads(manifest)
    if metadata["format"] != 1:
        raise Rejected("unknown release format")
    files = {}
    for name in ("model.json", "sbom.json"):
        files[name] = (directory / name).read_bytes()
        if digest(files[name]) != metadata["files"][name]:
            raise Rejected(name + " digest mismatch")
    rows = list(model.samples(2026, 800))
    if (metadata["source_sha256"] != digest((ROOT / "model.py").read_bytes())
            or metadata["training_sha256"] != digest(encode(rows))):
        raise Rejected("unapproved training inputs")
    centers = model.train(rows)
    if encode(centers) != files["model.json"]:
        raise Rejected("model differs from independent rebuild")
    score = model.evaluate(centers)
    if score != metadata["correct_of_200"] or score < MIN_CORRECT:
        raise Rejected("quality check failed")
    return centers
