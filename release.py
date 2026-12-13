"""Local command line for a synthetic model release."""
import argparse
from pathlib import Path
import shutil
import sys
import tempfile

import model
from pipeline import build, keys, verify, Rejected


def demo(root):
    private, trusted = keys(root / "keys")
    bundle = root / "release"
    score = build(bundle, private)
    print(f"Quality     {score}/200 correct on synthetic holdout")
    centers = verify(bundle, trusted)
    print("ACCEPT      signed release → example (46 ms, 60 °C):", model.predict(centers, [46, 60]))
    for name in ("model.json", "sbom.json", "manifest.json", "manifest.sig"):
        copy = shutil.copytree(bundle, root / ("changed-" + name))
        path = copy / name
        if name == "manifest.sig":
            path.unlink()
        else:
            path.write_bytes(path.read_bytes() + b" ")
        try:
            verify(copy, trusted)
        except (Rejected, FileNotFoundError) as error:
            reason = "missing signature" if isinstance(error, FileNotFoundError) else str(error)
            print("REJECT     ", name, "→", reason)
        else:
            raise RuntimeError(f"unexpected acceptance of changed {name}")
    print("NOT RUN     CVE scan (no bundled offline vulnerability database)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("demo")
    commands.add_parser("keygen").add_argument("directory", type=Path)
    for action, key in (("build", "private"), ("verify", "trusted")):
        command = commands.add_parser(action)
        command.add_argument("bundle", type=Path)
        command.add_argument(key, type=Path)
    args = parser.parse_args()
    if args.action == "demo":
        with tempfile.TemporaryDirectory() as tmp:
            demo(Path(tmp))
    elif args.action == "keygen":
        keys(args.directory)
    elif args.action == "build":
        print("Signed release. Correct out of 200:", build(args.bundle, args.private))
    else:
        verify(args.bundle, args.trusted)
        print("ACCEPT: integrity, provenance and quality verified. CVE scan not run.")


if __name__ == "__main__":
    try:
        main()
    except (Rejected, OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"STOP: {error}")
