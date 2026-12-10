import base64
import hashlib
import json
import re

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PublicKey,
)


class CheckpointValidationError(ValueError):
    pass


class TrustConfigurationError(ValueError):
    pass


class CheckpointSignatureError(CheckpointValidationError):
    pass


class CheckpointAuthorityError(CheckpointValidationError):
    pass


SUITE = ("Ed25519", "ML-DSA-65")
DOMAIN = b"SHARDS-CHECKPOINT-V3\x00"
MAX_ENVELOPE_BYTES = 16384


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CheckpointValidationError("Duplicate JSON key")
        result[key] = value
    return result


def reject_number(value):
    raise CheckpointValidationError("Unsupported numeric value")


def require_fields(obj, fields):
    if type(obj) is not dict or set(obj) != set(fields):
        raise CheckpointValidationError("Invalid object fields")


def validate_key_id(value, error=CheckpointValidationError):
    if type(value) is not str or not 1 <= len(value) <= 128:
        raise error("Invalid key identifier")

    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise error("Invalid key identifier encoding") from exc


def validate_trusted_pair(trusted_pair):
    if type(trusted_pair) is not dict or set(trusted_pair) != set(SUITE):
        raise TrustConfigurationError("Invalid trusted pair")

    key_types = {
        "Ed25519": Ed25519PublicKey,
        "ML-DSA-65": MLDSA65PublicKey,
    }

    for algorithm in SUITE:
        entry = trusted_pair[algorithm]

        if type(entry) is not tuple or len(entry) != 2:
            raise TrustConfigurationError("Invalid trusted key entry")

        key_id, public_key = entry
        validate_key_id(key_id, TrustConfigurationError)

        if not isinstance(public_key, key_types[algorithm]):
            raise TrustConfigurationError("Incorrect trusted public key type")


def decode_signature(value, expected_size):
    if type(value) is not str:
        raise CheckpointValidationError("Invalid signature encoding")

    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise CheckpointValidationError("Invalid base64 encoding") from exc

    if len(decoded) != expected_size:
        raise CheckpointValidationError("Invalid signature length")

    if base64.b64encode(decoded).decode("ascii") != value:
        raise CheckpointValidationError("Non-canonical base64")

    return decoded


def canonical_bytes(value):
    try:
        return rfc8785.dumps(value)
    except rfc8785.CanonicalizationError as exc:
        raise CheckpointValidationError("Invalid canonical input") from exc


def _parse_envelope(raw):
    if type(raw) is not str:
        raise CheckpointValidationError("Expected JSON text")

    if len(raw) > MAX_ENVELOPE_BYTES:
        raise CheckpointValidationError("Envelope too large")

    try:
        raw_size = len(raw.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise CheckpointValidationError("Invalid transport encoding") from exc

    if raw_size > MAX_ENVELOPE_BYTES:
        raise CheckpointValidationError("Envelope too large")

    try:
        envelope = json.loads(
            raw,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_number,
            parse_float=reject_number,
        )
    except CheckpointValidationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CheckpointValidationError("Invalid JSON input") from exc

    require_fields(envelope, (
        "payload", "protected", "signatures",
    ))
    return envelope


def _validate_payload(payload):
    environment = payload["environment"]
    sequence = payload["sequence"]
    root = payload["root"]

    if type(environment) is not str or not (
        1 <= len(environment) <= 128
    ):
        raise CheckpointValidationError("Invalid environment")

    if type(sequence) is not int or not (
        0 <= sequence <= 9007199254740991
    ):
        raise CheckpointValidationError("Invalid sequence")

    if type(root) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", root
    ):
        raise CheckpointValidationError("Invalid checkpoint root")

    previous = payload["previous_digest"]

    if type(previous) is not str or not re.fullmatch(
        r"sha384:[0-9a-f]{96}", previous
    ):
        raise CheckpointValidationError("Invalid predecessor digest")


def verify_checkpoint(raw, trusted_pair):
    envelope = _parse_envelope(raw)
    payload = envelope["payload"]
    protected = envelope["protected"]
    signatures = envelope["signatures"]

    require_fields(payload, (
        "environment", "sequence", "root", "previous_digest",
    ))

    require_fields(protected, (
        "schema", "canonicalisation",
        "required_signatures", "key_ids",
        "payload_digest",
    ))

    require_fields(signatures, SUITE)
    require_fields(protected["key_ids"], SUITE)
    validate_trusted_pair(trusted_pair)

    for algorithm in SUITE:
        validate_key_id(protected["key_ids"][algorithm])

    if protected["schema"] != "shards.checkpoint.v3":
        raise CheckpointValidationError("Unsupported checkpoint schema")

    if protected["canonicalisation"] != "rfc8785":
        raise CheckpointValidationError("Unsupported canonicalisation")

    if protected["required_signatures"] != list(SUITE):
        raise CheckpointValidationError("Hybrid policy violation")

    _validate_payload(payload)

    expected_digest = "sha384:" + hashlib.sha384(
        canonical_bytes(payload)
    ).hexdigest()

    if protected["payload_digest"] != expected_digest:
        raise CheckpointValidationError("Payload integrity failure")

    message = DOMAIN + canonical_bytes(protected)

    requirements = (
        ("Ed25519", Ed25519PublicKey, 64),
        ("ML-DSA-65", MLDSA65PublicKey, 3309),
    )

    for algorithm, key_type, size in requirements:
        trusted_id, public_key = trusted_pair[algorithm]

        if protected["key_ids"][algorithm] != trusted_id:
            raise CheckpointValidationError("Untrusted key identifier")

        if not isinstance(public_key, key_type):
            raise CheckpointValidationError("Incorrect public key type")

        signature = decode_signature(
            signatures[algorithm], size
        )

        try:
            public_key.verify(signature, message)
        except InvalidSignature as exc:
            raise CheckpointSignatureError(
                f"{algorithm} verification failed"
            ) from exc

    return payload
