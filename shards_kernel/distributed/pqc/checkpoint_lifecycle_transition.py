"""Authenticated succession of pinned lifecycle policies."""

from .checkpoint_lifecycle import (
    LifecycleError as LifecycleError,
    integer,
    require,
    verify_lifecycle_policy,
)


def verify_policy_transition(
    previous_raw,
    candidate_raw,
    governance_pair,
    *,
    expected_environment,
    trusted_previous_digest,
    expected_candidate_digest,
    committed_sequence,
):
    integer(committed_sequence)

    require(
        type(governance_pair) is dict,
        "Invalid governance trust container",
    )

    trust = governance_pair.copy()

    previous = verify_lifecycle_policy(
        previous_raw,
        trust,
        expected_environment=expected_environment,
        expected_policy_digest=trusted_previous_digest,
    )

    candidate = verify_lifecycle_policy(
        candidate_raw,
        trust,
        expected_environment=expected_environment,
        expected_policy_digest=expected_candidate_digest,
    )

    require(
        candidate.revision == previous.revision + 1,
        "Policy revision must advance exactly once",
    )

    require(
        candidate.previous_policy_digest == previous.digest,
        "Policy predecessor mismatch",
    )

    old_count = len(previous.epochs)
    new_count = len(candidate.epochs)

    require(
        old_count <= new_count <= old_count + 1,
        "Invalid epoch count transition",
    )

    require(
        candidate.epochs[:old_count] == previous.epochs,
        "Historical epoch modification",
    )

    require(
        previous.compromised_epochs.issubset(
            candidate.compromised_epochs
        ),
        "Compromise declaration rollback",
    )

    if new_count > old_count:
        require(
            candidate.epochs[-1].start_sequence
            > committed_sequence,
            "Retroactive signing-key rotation",
        )

    require(
        new_count > old_count
        or candidate.compromised_epochs
        != previous.compromised_epochs,
        "Policy transition has no lifecycle effect",
    )

    return candidate
