"""Verify checkpoints against authenticated signing epochs."""

from .checkpoint_lifecycle import (
    LifecycleError,
    verify_lifecycle_policy,
)
from .checkpoint_link import verify_and_link
from .checkpoint_v3 import TrustConfigurationError


class LifecycleConfigurationError(LifecycleError, TrustConfigurationError):
    """Malformed checkpoint configuration supplied to the lifecycle wrapper."""


def verify_lifecycle_checkpoint(
    raw,
    policy_raw,
    governance_pair,
    *,
    expected_environment,
    expected_policy_digest,
    expected_sequence,
    expected_root,
    expected_previous_digest,
):
    policy = verify_lifecycle_policy(
        policy_raw,
        governance_pair,
        expected_environment=expected_environment,
        expected_policy_digest=expected_policy_digest,
    )

    trusted_pair = policy.resolve(expected_sequence)

    try:
        return verify_and_link(
            raw,
            trusted_pair,
            expected_environment=expected_environment,
            expected_sequence=expected_sequence,
            expected_root=expected_root,
            expected_previous_digest=expected_previous_digest,
            revoked_key_ids=frozenset(),
        )

    except TrustConfigurationError as exc:
        raise LifecycleConfigurationError("Invalid checkpoint trust configuration") from exc
    except ValueError as exc:
        raise LifecycleError(
            "Lifecycle checkpoint rejected"
        ) from exc
