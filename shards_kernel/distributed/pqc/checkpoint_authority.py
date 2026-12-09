import re

from .checkpoint_v3 import (
    SUITE,
    CheckpointAuthorityError,
    TrustConfigurationError,
    validate_key_id,
    validate_trusted_pair,
    verify_checkpoint,
)

POLICY_FIELDS = frozenset({
    "expected_environment",
    "expected_sequence",
    "expected_root",
    "expected_previous_digest",
    "revoked_key_ids",
})


def _validate_expected_checkpoint(environment, sequence, root, previous):
    if type(environment) is not str or not 1 <= len(environment) <= 128:
        raise TrustConfigurationError("Invalid trusted environment")

    try:
        environment.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise TrustConfigurationError("Invalid environment encoding") from exc

    if type(sequence) is not int or not 0 <= sequence <= 9007199254740991:
        raise TrustConfigurationError("Invalid trusted sequence")

    if type(root) is not str or not re.fullmatch(r"[0-9a-f]{64}", root):
        raise TrustConfigurationError("Invalid trusted root")

    if type(previous) is not str or not re.fullmatch(
        r"sha384:[0-9a-f]{96}", previous
    ):
        raise TrustConfigurationError("Invalid trusted predecessor")


def _validate_revocations(revoked):
    if type(revoked) is not frozenset:
        raise TrustConfigurationError("Invalid revocation policy")

    for entry in revoked:
        if (
            type(entry) is not tuple
            or len(entry) != 2
            or type(entry[0]) is not str
            or entry[0] not in SUITE
        ):
            raise TrustConfigurationError("Invalid revocation entry")

        validate_key_id(entry[1], TrustConfigurationError)


def verify_authority_checkpoint(raw, trusted_pair, **policy):
    if set(policy) != POLICY_FIELDS:
        raise TrustConfigurationError("Invalid policy fields")

    environment = policy["expected_environment"]
    sequence = policy["expected_sequence"]
    root = policy["expected_root"]
    previous = policy["expected_previous_digest"]
    revoked = policy["revoked_key_ids"]

    _validate_expected_checkpoint(environment, sequence, root, previous)
    _validate_revocations(revoked)
    validate_trusted_pair(trusted_pair)
    trusted_pair = dict(trusted_pair)

    # Reject revoked keys before cryptographic verification.
    for algorithm in SUITE:
        key_id, _ = trusted_pair[algorithm]

        if (algorithm, key_id) in revoked:
            raise CheckpointAuthorityError("Revoked signing key")

    payload = verify_checkpoint(raw, trusted_pair)

    if payload["environment"] != environment:
        raise CheckpointAuthorityError("Environment mismatch")

    if payload["sequence"] != sequence:
        raise CheckpointAuthorityError("Sequence mismatch")

    if payload["root"] != root:
        raise CheckpointAuthorityError("Authority root mismatch")

    if payload["previous_digest"] != previous:
        raise CheckpointAuthorityError("Checkpoint continuity failure")

    return payload
