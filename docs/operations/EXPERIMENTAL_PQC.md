# Experimental offline PQC checkpoints

`shards_kernel.distributed.pqc` packages the PQC-005-R3 offline checkpoint
verifier, hybrid key lifecycle and local SQLite anchors. Install the
experimental dependencies from this checkout with
`python -m pip install ".[pqc]"`. The extra pins the two direct dependencies
used in R3 review, `cryptography==50.0.2` and `rfc8785==0.1.4`.
`cffi==2.1.1` and `pycparser==3.12` were the transitive versions in that
review. The existing `crypto` extra continues to support its wider version
range for Ed25519. The bare distribution has zero runtime requirements.

Import a component explicitly, for example
`from shards_kernel.distributed.pqc.checkpoint_v3 import verify_checkpoint`.
The experimental namespace loads without the extra. Importing a verifier
requires both optional libraries, including ML-DSA support. The stable API,
CLI, permit execution and PostgreSQL accounting have no entry point into
these modules. Existing signed v1 checkpoints use their original format and
verifier. [Signed authority checkpoints](SIGNED_AUTHORITY_CHECKPOINTS.md)

## Authority and storage

The v3 verifier requires Ed25519 and ML-DSA-65 over the same protected
metadata. It uses RFC 8785 canonicalisation, SHA-384 and separate domains
for signatures and links. Stateless verification can be repeated.
The caller supplies independently authenticated governance keys, policy
pins, revocation state, expected journal values and checkpoint watermarks.
Local verification cannot establish the provenance or freshness of these
inputs.

Use separate local SQLite stores for the static-key and lifecycle anchors.
Use the lifecycle interface exclusively for a lifecycle-bound store.
Verification bounds remain 16 KiB per checkpoint, 256 KiB per lifecycle
policy, 32 epochs and 1,024 checkpoints. A stale external watermark can
allow whole-store rollback. Retaining a new external pin and committing
locally are separate operations. A post-commit error can conceal success.
Governance-key rotation, recovery of compromised history, peak memory,
power-loss durability and production scaling remain outside the qualified
scope. Production integration remains **HOLD**.

## Provenance and adaptations

The Kernel base is `94ca1fc90aed026fffde4aa21909ba324b12e005`. The
accepted source is `/home/ubuntu/workspaces/shards-pqc-005-r3`. Its
97-file manifest `/home/ubuntu/PQC005_R3_SHA256SUMS.gOuYnn` has SHA-256
`0913069792cd2224319aeab6a4e523cf784dc4b6491bcdc9dfc77fca5470ef0a`.
The reference contracts are `TRUST_BOUNDARY.md`, `ANCHOR_CONTRACT.md` and
`LIFECYCLE_CONTRACT.md`. The operator's separate R3 acceptance record covers
that fingerprint and the experimental offline scope. This package candidate
requires its own independent review.

| R3 files | Candidate location and adaptation |
| --- | --- |
| All nine `checkpoint_*.py` files | Same basenames in `shards_kernel/distributed/pqc/`, with sorted, package-relative sibling imports. The transition module re-exports the original `LifecycleError` class. The UTF-16 reader selects literal SQL for the two accepted tables. Private helpers group the existing envelope, payload, policy and revocation checks in their original evaluation order. |
| All 23 `test_checkpoint_*.py` files (197 inherited tests) | Same basenames in `tests/pqc/`, with qualified component imports and mock targets, relative fixture imports and a fixed missing-dependency subprocess program. Local SQLite fixtures select literal SQL statements. Additional regression cases exercise input rejection, external trust and store state after failures. |
| Manifests, reviews, contracts, RED scaffolds, patches and historical run logs | Retained in the external reference. |

Each new package initializer contains only a docstring. Package discovery
uses the existing setuptools configuration. Packaging tests cover dependency
markers, module discovery and isolation of default and legacy imports.
The CI quality matrix, dependency canary and tag verification install the
extra for full-suite collection. Advisory typechecking includes its dependency
types. The quality matrix also installs the bare wheel, compares the PQC
tests in the source archive with the checkout and runs those archived tests
against the installed wheel. The wheel contains only the runtime package
and distribution metadata.

## Reproduce the package checks

Run the source checks in a development environment with the selected extras.

```sh
python -m pip install -e ".[dev,crypto,mcp,pqc]"
python -m pytest -q tests/test_pqc_package.py tests/pqc tests/test_signed_authority_checkpoint.py
python -m build
python scripts/ci/check_wheel_identity.py dist/*.whl
```

For an installed-wheel check, set `repo` to the checkout's absolute path and
`wheel` to the built wheel's absolute path. Start in an empty directory
outside the checkout and use a fresh virtual environment.

```sh
python -m venv wheel-env
wheel-env/bin/python -m pip install --no-index "$wheel"
wheel-env/bin/python -I -c "from shards_kernel.distributed import checkpoint, pqc"
wheel-env/bin/python -m pip install "${wheel}[pqc]"
wheel-env/bin/python -m pip check
wheel-env/bin/python -I -m unittest discover -s "$repo/tests/pqc" -t "$repo/tests"
```

The discovery top level adds only the test directory. The verifier and
anchor imports therefore resolve from the installed distribution. The
inherited process-crash tests use POSIX `fork`. Qualification uses Linux
and writable temporary storage for the SQLite fixtures.
