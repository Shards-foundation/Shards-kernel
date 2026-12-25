# GitHub Actions immutable dependency policy

The repository requires third-party `uses:` references to be pinned to a
**full immutable Git commit SHA** or a container SHA-256 digest. Relative,
repository-owned `./` actions may remain local.

## Verified upstream release provenance

| Action repository | Release tag | Pinned commit (40 hex digits) | Steps |
| --- | --- | --- | --- |
| `github/codeql-action` | `v4.39.7` | `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` | init, analyze, autobuild |
| `actions/jekyll-build-pages` | `v1.0.13` | `44a6e6beabd48582f863aeeb6cb2151cc1716697` | build |

Both refs were resolved from the official upstream GitHub repository tags,
not inferred from short hashes. On 25 December 2026, the CodeQL `v4.39.7`
annotated tag object `faf3e3d1797bc5b1e86869552ce4a683cbc8d678` was verified
to dereference to the pinned commit above. The tag object is unsigned;
GitHub reports the target commit signature as verified and valid.
The [immutable v4.39.7 release](https://github.com/github/codeql-action/releases/tag/v4.39.7),
published on 14 December 2026, addresses
[GHSA-r4rr-x8p7-qv2x](https://github.com/github/codeql-action/security/advisories/GHSA-r4rr-x8p7-qv2x).
This release supersedes the affected `v4.39.4` pin. Dependency remediation
alone does not establish whether historical credential exposure occurred.

Historical provenance: on 2 December 2026, the CodeQL `v4.39.4`
annotated tag object `e0462179768953fd6790193e15caaef674ff709e` was verified
to dereference to `1bd86f2fdb4b86187fa4059f16f31a3202acc9ea`. That record
is retained for audit history, not as the current accepted pin.
On 6 November 2026, the Jekyll tags `v1` and `v1.0.13` were verified
to point directly to the same commit.

**Maintenance obligation:** SHA pinning is only a supply-chain immutability
control; it does not imply a dependency is secure indefinitely. Keep
GitHub Actions Dependabot enabled with weekly reviews and update the pinned
commit when a verified upstream release is issued. Never suppress a known
vulnerability by indefinitely holding an obsolete hash.

## CI enforcement

`tests/test_workflow_action_pins.py` checks every workflow in
`.github/workflows`, rejects floating remote refs, and asserts that
all CodeQL and Jekyll steps resolve to the verified release commits above.
It also checks the release annotation on every CodeQL action reference.
An upstream source repository moving its major-version tag will not silently
change the code run by existing Shards-Kernel workflows.

Example:

```bash
python -m pytest tests/test_workflow_action_pins.py -q
```

All applicable CodeQL security scans, Pages build workflows, the full
Python CI matrix and the mandatory E2E gate must pass on the exact
pull-request head. Do not automatically merge dependency-bump PRs without
independent review and acceptance checks.

## Scope

No publishing credentials, kernel permit logic, service runtime, PyPI
release steps or repository branch protections are changed by this pinning
operation. A passing pin check proves only local workflow source policy,
not the upstream provenance of every package downloaded by each action.
