# PQC-005-R3 reference

The archive contains the 97 original files named by the accepted R3 manifest.
Their contents are byte-for-byte copies. The archive uses normalized tar metadata.
The acceptance transcription and its two-entry checksum file are preserved
alongside the original manifest. These historical records apply to the offline
R3 component candidate.

From this directory, verify the records and archive into an empty directory.

```sh
set -eu
sha256sum --strict -c EVIDENCE_SHA256SUMS
printf '%s  %s\n' a47f04411c2ccd98f45b35d2ff93024beffcc18a096ddb65e082aa92923652e3 reference.tar.gz | sha256sum --strict -c -
manifest="$PWD/PQC005_R3_SHA256SUMS.gOuYnn"
snapshot=$(mktemp -d)
tar -xzf reference.tar.gz -C "$snapshot"
(cd "$snapshot" && sha256sum --strict -c "$manifest")
```

The archive is a frozen historical R3 reference, not the current Kernel
implementation. It includes the original checkpoint, anchor and lifecycle
implementations, their tests, contracts and historical qualification records.
Current package sources and tests may differ through independently reviewed
adaptations and subsequent remediation.
The Kernel wheel and sdist exclude this reference material.
