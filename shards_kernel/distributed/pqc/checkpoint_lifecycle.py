"""Experimental authenticated hybrid key lifecycle policy."""

import base64
import hashlib
import json
import re

from dataclasses import dataclass

import rfc8785

from cryptography.exceptions import (
    InvalidSignature,
    UnsupportedAlgorithm,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PublicKey,
)

from .checkpoint_v3 import (
    reject_duplicates,
    reject_number,
    validate_key_id,
    validate_trusted_pair,
    decode_signature,
)


SUITE = ("Ed25519", "ML-DSA-65")

DOMAIN = b"SHARDS-KEY-LIFECYCLE-V1\x00"
PIN_DOMAIN = b"SHARDS-KEY-LIFECYCLE-PIN-V1\x00"

MAX_POLICY_BYTES = 262144
MAX_EPOCHS = 32
MAX_SEQUENCE = 2**53 - 1

PUBLIC_KEY_SIZES = {
    "Ed25519": 32,
    "ML-DSA-65": 1952,
}

SIGNATURE_SIZES = {
    "Ed25519": 64,
    "ML-DSA-65": 3309,
}

PUBLIC_KEY_TYPES = {
    "Ed25519": Ed25519PublicKey,
    "ML-DSA-65": MLDSA65PublicKey,
}


class LifecycleError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise LifecycleError(message)


def fields(obj, expected):
    require(
        type(obj) is dict and set(obj) == set(expected),
        "Unexpected lifecycle fields",
    )


def integer(value):
    require(
        type(value) is int
        and 0 <= value <= MAX_SEQUENCE,
        "Invalid lifecycle integer",
    )


def identifier(value):
    validate_key_id(value, error=LifecycleError)


def digest_format(value):
    require(
        type(value) is str
        and re.fullmatch(
            r"sha384:[0-9a-f]{96}", value
        ) is not None,
        "Invalid policy digest",
    )


def decode_public_key(algorithm, encoded):
    require(
        type(encoded) is str,
        "Invalid public key encoding",
    )

    size = PUBLIC_KEY_SIZES[algorithm]

    require(
        len(encoded) == 4 * ((size + 2) // 3),
        "Invalid public key length",
    )

    raw = base64.b64decode(encoded, validate=True)

    require(
        len(raw) == size
        and base64.b64encode(raw).decode("ascii") == encoded,
        "Noncanonical public key",
    )

    return raw


@dataclass(frozen=True, slots=True)
class Epoch:
    number: int
    start_sequence: int
    keys: tuple


@dataclass(frozen=True, slots=True)
class VerifiedLifecycle:
    environment: str
    revision: int
    digest: str
    previous_policy_digest: str | None
    epochs: tuple
    compromised_epochs: frozenset

    def resolve(self, sequence):
        integer(sequence)

        for epoch in reversed(self.epochs):
            if sequence >= epoch.start_sequence:
                require(
                    epoch.number not in
                    self.compromised_epochs,
                    "Compromised signing epoch",
                )

                try:
                    return {
                        algorithm: (
                            key_id,
                            PUBLIC_KEY_TYPES[
                                algorithm
                            ].from_public_bytes(raw),
                        )
                        for algorithm, key_id, raw
                        in epoch.keys
                    }
                except (ValueError, UnsupportedAlgorithm) as exc:
                    raise LifecycleError(
                        "Signing key unavailable"
                    ) from exc

        raise LifecycleError("No authorised signing epoch")


def _verify(
    raw,
    governance_pair,
    expected_environment,
    expected_policy_digest,
):
    require(type(raw) is str, "Invalid policy input")

    require(
        len(raw) <= MAX_POLICY_BYTES
        and len(raw.encode("utf-8")) <= MAX_POLICY_BYTES,
        "Policy size limit exceeded",
    )

    identifier(expected_environment)
    digest_format(expected_policy_digest)

    validate_trusted_pair(governance_pair)

    envelope = json.loads(
        raw,
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_number,
        parse_float=reject_number,
    )

    fields(envelope, ("payload", "signatures"))

    payload = envelope["payload"]
    signatures = envelope["signatures"]

    fields(payload, (
        "schema",
        "environment",
        "revision",
        "previous_policy_digest",
        "governance_key_ids",
        "epochs",
        "compromised_epochs",
    ))

    fields(signatures, SUITE)

    require(
        payload["schema"] == "shards.key-lifecycle.v1",
        "Unsupported lifecycle schema",
    )

    identifier(payload["environment"])

    require(
        payload["environment"] == expected_environment,
        "Lifecycle environment mismatch",
    )

    revision = payload["revision"]
    previous = payload["previous_policy_digest"]

    integer(revision)

    if revision == 0:
        require(
            previous is None,
            "Genesis policy cannot have predecessor",
        )
    else:
        digest_format(previous)

    fields(payload["governance_key_ids"], SUITE)

    for algorithm in SUITE:
        key_id = payload["governance_key_ids"][algorithm]

        identifier(key_id)

        require(
            key_id == governance_pair[algorithm][0],
            "Untrusted governance key identifier",
        )

    canonical = rfc8785.dumps(payload)

    digest = "sha384:" + hashlib.sha384(
        PIN_DOMAIN + canonical
    ).hexdigest()

    require(
        digest == expected_policy_digest,
        "Lifecycle policy pin mismatch",
    )

    message = DOMAIN + canonical

    for algorithm in SUITE:
        signature = decode_signature(
            signatures[algorithm],
            SIGNATURE_SIZES[algorithm],
        )

        governance_pair[algorithm][1].verify(
            signature, message
        )

    epochs = payload["epochs"]

    require(
        type(epochs) is list
        and 1 <= len(epochs) <= MAX_EPOCHS,
        "Invalid epoch count",
    )

    seen_ids = {
        governance_pair[algorithm][0]
        for algorithm in SUITE
    }

    seen_material = {
        (
            algorithm,
            governance_pair[
                algorithm
            ][1].public_bytes_raw(),
        )
        for algorithm in SUITE
    }

    verified_epochs = []
    previous_start = -1

    for index, record in enumerate(epochs):
        fields(record, (
            "epoch", "start_sequence", "keys"
        ))

        number = record["epoch"]
        start = record["start_sequence"]

        integer(number)
        integer(start)

        require(
            number == index,
            "Noncontiguous epoch numbering",
        )

        require(
            start > previous_start,
            "Nonincreasing epoch boundary",
        )

        if index == 0:
            require(
                start == 0,
                "Initial epoch must start at zero",
            )

        fields(record["keys"], SUITE)

        keys = []

        for algorithm in SUITE:
            key = record["keys"][algorithm]

            fields(key, ("id", "public_key"))

            key_id = key["id"]
            identifier(key_id)

            require(
                key_id not in seen_ids,
                "Reused signing key identifier",
            )

            material = decode_public_key(
                algorithm, key["public_key"]
            )

            identity = (algorithm, material)

            require(
                identity not in seen_material,
                "Reused public key material",
            )

            PUBLIC_KEY_TYPES[
                algorithm
            ].from_public_bytes(material)

            seen_ids.add(key_id)
            seen_material.add(identity)

            keys.append((
                algorithm, key_id, material
            ))

        verified_epochs.append(
            Epoch(number, start, tuple(keys))
        )

        previous_start = start

    compromised = payload["compromised_epochs"]

    require(
        type(compromised) is list
        and len(compromised) <= len(epochs),
        "Invalid compromised epoch list",
    )

    revoked = set()

    for number in compromised:
        integer(number)

        require(
            number < len(epochs)
            and number not in revoked,
            "Invalid compromised epoch",
        )

        revoked.add(number)

    return VerifiedLifecycle(
        environment=expected_environment,
        revision=revision,
        digest=digest,
        previous_policy_digest=previous,
        epochs=tuple(verified_epochs),
        compromised_epochs=frozenset(revoked),
    )


def verify_lifecycle_policy(
    raw,
    governance_pair,
    *,
    expected_environment,
    expected_policy_digest,
):
    try:
        require(
            type(governance_pair) is dict,
            "Invalid governance trust container",
        )

        trust = governance_pair.copy()

        return _verify(
            raw,
            trust,
            expected_environment,
            expected_policy_digest,
        )

    except LifecycleError:
        raise

    except (
        ValueError,
        TypeError,
        RecursionError,
        OverflowError,
        InvalidSignature,
        UnsupportedAlgorithm,
    ) as exc:
        raise LifecycleError(
            "Lifecycle verification rejected"
        ) from exc
