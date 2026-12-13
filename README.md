# Secure ML pipeline

Can a deployment gate reject a **validly signed model**? Yes. This offline demo rebuilds a small classifier from approved inputs and compares the result with the signed release. A signature alone would accept a build that used the wrong training code.

Run `./check.sh` from this directory. It runs seven tests and a disposable release demo. Requires Python 3.10+ and the OpenSSL 3 CLI on PATH with Ed25519 support. Tested on Apple M2 with Python 3.13.3 and OpenSSL 3.5.0. No pip packages, accounts, downloads or GPU required.

## What to look for

| Release | Decision | Check |
|---|---|---|
| Original | Accept | 193 of 200 synthetic holdout cases correct |
| Model or inventory changed | Reject | SHA-256 digest differs |
| Manifest changed or signature missing | Reject | Ed25519 verification |
| Signed with another key | Reject | Separately trusted public key |
| Signed with inflated accuracy | Reject | Recomputed score |
| Signed with a different model | Reject | Independent local rebuild |

The last three cases are in [the tests](test_pipeline.py). The demo prints decisions for the first three and runs one prediction. A rejected release exits nonzero when using the standalone verify command.

## Release flow

```text
Builder                                      Admission gate
800 synthetic camera readings                Trusted public key + local model.py
        |                                             |
Train and evaluate on 200 fresh rows         Verify manifest signature
        |                                             |
Quality gate >= 170 correct                  Check both file digests
        |                                             |
Hash model + tool inventory                  Compare source and training hashes
        |                                             |
Sign manifest with private key  ──bundle──>  Rebuild, compare bytes, rescore
                                                      |
                                             In-memory inference
```

[model.py](model.py) learns two centroids from simulated frame delay and temperature. Seeds 2026 and 2027 separate training and evaluation. The threshold is illustrative. The score describes synthetic data only. This independent portfolio project uses no employer code or telemetry.

Inspect the example [manifest](examples/manifest.json), [model](examples/model.json) and [CycloneDX inventory](examples/sbom.json). These are illustrative outputs without keys or signatures. The inventory records versions and executable hashes for Python and OpenSSL on the build host. It excludes shared libraries and OS packages.

## Try a persistent release

Run once from a fresh checkout. The builder refuses to overwrite an existing output directory.

```sh
mkdir -p .local
python3 release.py keygen .local/keys
python3 release.py build .local/release .local/keys/private.pem
python3 release.py verify .local/release .local/keys/trusted.pem
```

Change one byte of whitespace in the model. The JSON remains readable, but the release must fail verification.

```sh
printf ' ' >> .local/release/model.json
python3 release.py verify .local/release .local/keys/trusted.pem
```

## Trust and limits

- Keep the private key outside the bundle. Provision the verifier's public key separately. Both roles share one machine here. The demo uses temporary keys and directories.
- Trust the local verifier, training implementation, runtime and filesystem. The gate uses fixed artifact names and predicts from the verified rebuild. It never executes a serialized model. It assumes small regular files.
- Exact reproduction is practical for this deterministic CPU model. Changes in runtime or floating-point behavior can cause rejection. Large nondeterministic models would need a different policy.
- The inventory is signed indirectly through its digest. This checks integrity only. **CVE scanning is unavailable** without a scanner and offline advisory database. Acceptance covers integrity, provenance checks and model quality only.
- No rollback protection, production key management, remote deployment or attestation of the build host is implemented.
