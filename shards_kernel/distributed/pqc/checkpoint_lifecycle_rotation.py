"""Atomic authenticated lifecycle policy advancement."""

from dataclasses import dataclass

from .checkpoint_anchor import (
    AuthorityAnchor,
    AnchorHead,
    AnchorError,
    AnchorAuthorityError,
)

from .checkpoint_lifecycle import LifecycleError

from .checkpoint_lifecycle_transition import (
    verify_policy_transition,
)

from .checkpoint_lifecycle_anchor import LifecycleAnchor


@dataclass(frozen=True, slots=True)
class PolicyReceipt:
    revision: int
    policy_digest: str
    last_verified_head: AnchorHead
    halted: bool


class RotatingLifecycleAnchor(LifecycleAnchor):

    def advance_policy(
        self,
        candidate_raw,
        *,
        expected_head_digest,
        expected_previous_policy_digest,
        expected_candidate_digest,
    ):
        with self._transaction(write=True) as conn:

            current, count = self._read_head(conn)

            if (
                type(expected_head_digest) is not str
                or expected_head_digest != current.digest
            ):
                raise AnchorError(
                    "Stale checkpoint authority head"
                )

            if (
                type(expected_previous_policy_digest)
                is not str
                or expected_previous_policy_digest
                != self._policy.digest
            ):
                raise AnchorError(
                    "Stale lifecycle policy"
                )

            try:
                candidate = verify_policy_transition(
                    self._policy_raw,
                    candidate_raw,
                    self._governance,
                    expected_environment=
                        self._policy.environment,
                    trusted_previous_digest=
                        expected_previous_policy_digest,
                    expected_candidate_digest=
                        expected_candidate_digest,
                    committed_sequence=current.sequence,
                )

            except LifecycleError as exc:
                raise AnchorAuthorityError(
                    "Lifecycle transition rejected"
                ) from exc

            successor = RotatingLifecycleAnchor(
                self.path,
                policy_raw=candidate_raw,
                governance_pair=self._governance,
                environment=self._policy.environment,
                expected_policy_digest=candidate.digest,
                bootstrap_digest=self.bootstrap_digest,
                trusted_watermark=self.trusted_watermark,
            )

            conn.execute(
                "UPDATE lifecycle_policy "
                "SET digest=?, envelope=? "
                "WHERE slot=1 AND digest=?",
                (
                    candidate.digest,
                    candidate_raw,
                    self._policy.digest,
                ),
            )

            # Confirm the intended policy was actually
            # persisted in the current transaction.
            successor._verify_policy_binding(conn)

            # Verify checkpoint history under the
            # previously authenticated policy. Its
            # historical key definitions are immutable
            # under the accepted successor transition.
            preserved, new_count = (
                AuthorityAnchor._read_head(self, conn)
            )

            if preserved != current or new_count != count:
                raise AnchorError(
                    "History changed during policy update"
                )

            sequences = conn.execute(
                "SELECT sequence FROM main.checkpoints "
                "ORDER BY sequence"
            ).fetchall()

            halted = False

            for (sequence,) in sequences:
                epoch = next(
                    e for e in reversed(candidate.epochs)
                    if sequence >= e.start_sequence
                )

                if epoch.number in candidate.compromised_epochs:
                    halted = True
                    break

            # For a non-compromised history, also verify
            # it directly under the successor policy.
            if not halted:
                verified, verified_count = (
                    successor._read_head(conn)
                )

                if (
                    verified != current
                    or verified_count != count
                ):
                    raise AnchorError(
                        "Successor history verification failed"
                    )

        # Do not mutate the existing handle's trusted pin.
        # The caller must reopen using the authenticated
        # successor digest after successful commitment.
        return PolicyReceipt(
            revision=candidate.revision,
            policy_digest=candidate.digest,
            last_verified_head=current,
            halted=halted,
        )
