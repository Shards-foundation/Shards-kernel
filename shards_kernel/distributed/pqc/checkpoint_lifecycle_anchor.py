"""Persistent authority bound to an authenticated policy.

Policy replacement is deliberately not supported here.
"""

import os

from .checkpoint_anchor import (
    AuthorityAnchor,
    AnchorHead,
    AnchorError,
    AnchorConfigurationError,
    AnchorAuthorityError,
    AnchorValidationError,
    AnchorSignatureError,
    CHECKPOINT_SCHEMA,
    _storage_encoding,
    _check_utf16_envelopes,
)

from .checkpoint_v3 import (
    TrustConfigurationError,
    CheckpointValidationError,
    CheckpointSignatureError,
    CheckpointAuthorityError,
)

from .checkpoint_lifecycle import (
    MAX_POLICY_BYTES,
    LifecycleError,
    verify_lifecycle_policy,
)

from .checkpoint_link import verify_and_link


POLICY_SCHEMA = """
CREATE TABLE lifecycle_policy (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    digest TEXT NOT NULL,
    envelope TEXT NOT NULL
)
"""


class LifecycleAnchor(AuthorityAnchor):

    def __init__(
        self,
        path,
        *,
        policy_raw,
        governance_pair,
        environment,
        expected_policy_digest,
        bootstrap_digest,
        trusted_watermark=None,
    ):
        if type(governance_pair) is not dict:
            raise AnchorConfigurationError(
                "Invalid governance trust container"
            )

        self._governance = governance_pair.copy()

        try:
            self._policy = verify_lifecycle_policy(
                policy_raw,
                self._governance,
                expected_environment=environment,
                expected_policy_digest=expected_policy_digest,
            )
        except LifecycleError as exc:
            raise AnchorConfigurationError(
                "Invalid lifecycle policy"
            ) from exc

        self._policy_raw = policy_raw

        # Static checkpoint trust is replaced by the
        # authenticated epoch resolver below.
        super().__init__(
            path,
            trusted_pair={},
            environment=environment,
            revoked_key_ids=frozenset(),
            bootstrap_digest=bootstrap_digest,
            trusted_watermark=trusted_watermark,
        )

    def _verify(self, raw, sequence, root, previous):
        try:
            trust = self._policy.resolve(sequence)

            digest = verify_and_link(
                raw,
                trust,
                expected_environment=self._policy.environment,
                expected_sequence=sequence,
                expected_root=root,
                expected_previous_digest=previous,
                revoked_key_ids=frozenset(),
            )

        except LifecycleError as exc:
            raise AnchorAuthorityError(
                "Signing epoch rejected"
            ) from exc

        except TrustConfigurationError as exc:
            raise AnchorConfigurationError(
                "Invalid authority configuration"
            ) from exc

        except CheckpointSignatureError as exc:
            raise AnchorSignatureError(
                "Checkpoint signature rejected"
            ) from exc

        except CheckpointAuthorityError as exc:
            raise AnchorAuthorityError(
                "Checkpoint authority rejected"
            ) from exc

        except CheckpointValidationError as exc:
            raise AnchorValidationError(
                "Invalid checkpoint"
            ) from exc

        except ValueError as exc:
            raise AnchorError(
                "Unexpected verifier value error"
            ) from exc

        return AnchorHead(sequence, root, digest)

    def _verify_policy_binding(self, conn):
        schema = conn.execute(
            "SELECT type, sql FROM main.sqlite_schema "
            "WHERE name = ? COLLATE NOCASE",
            ("lifecycle_policy",),
        ).fetchall()

        if (
            len(schema) != 1
            or schema[0][0] != "table"
            or type(schema[0][1]) is not str
            or " ".join(schema[0][1].split())
            != " ".join(POLICY_SCHEMA.split())
        ):
            raise AnchorError(
                "Invalid lifecycle storage schema"
            )

        # Validate singleton cardinality before scanning
        # or decoding any stored policy envelope.
        slots = conn.execute(
            "SELECT slot FROM main.lifecycle_policy LIMIT 2"
        ).fetchall()

        if slots != [(1,)]:
            raise AnchorError(
                "Invalid lifecycle policy cardinality"
            )

        scale, codec = _storage_encoding(conn)

        oversized = conn.execute(
            """
            SELECT 1 FROM main.lifecycle_policy
            WHERE typeof(envelope) != 'text'
               OR length(CAST(envelope AS BLOB)) > ?
               OR typeof(digest) != 'text'
               OR length(CAST(digest AS BLOB)) != ?
            LIMIT 1
            """,
            (MAX_POLICY_BYTES * scale, 103 * scale),
        ).fetchone()

        if oversized is not None:
            raise AnchorError(
                "Invalid stored lifecycle bounds"
            )

        _check_utf16_envelopes(
            conn, "lifecycle_policy",
            MAX_POLICY_BYTES, codec,
        )

        rows = conn.execute(
            "SELECT slot, digest, envelope "
            "FROM main.lifecycle_policy LIMIT 2"
        ).fetchall()

        if (
            len(rows) != 1
            or rows[0][0] != 1
            or rows[0][1] != self._policy.digest
        ):
            raise AnchorError(
                "Persisted lifecycle policy mismatch"
            )

        try:
            stored = verify_lifecycle_policy(
                rows[0][2],
                self._governance,
                expected_environment=self._policy.environment,
                expected_policy_digest=self._policy.digest,
            )
        except LifecycleError as exc:
            raise AnchorError(
                "Stored lifecycle policy rejected"
            ) from exc

        if stored != self._policy:
            raise AnchorError(
                "Lifecycle policy content mismatch"
            )

    def _read_head(self, conn):
        self._verify_policy_binding(conn)
        return super()._read_head(conn)

    def bootstrap(
        self,
        raw,
        *,
        expected_sequence,
        expected_root,
        expected_previous_digest,
    ):
        head = self._verify(
            raw,
            expected_sequence,
            expected_root,
            expected_previous_digest,
        )

        if head.digest != self.bootstrap_digest:
            raise AnchorError("Bootstrap pin mismatch")

        watermark = self._checked_watermark()

        if watermark is not None and watermark != head:
            raise AnchorError(
                "Bootstrap conflicts with trusted watermark"
            )

        try:
            fd = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            os.close(fd)
        except OSError as exc:
            raise AnchorError(
                "Authority storage unavailable or exists"
            ) from exc

        with self._transaction(write=True) as conn:
            conn.execute(CHECKPOINT_SCHEMA)
            conn.execute(POLICY_SCHEMA)

            conn.execute(
                "INSERT INTO lifecycle_policy VALUES (1,?,?)",
                (self._policy.digest, self._policy_raw),
            )

            conn.execute(
                "INSERT INTO checkpoints VALUES (?,?,?,?,?)",
                (
                    head.sequence,
                    head.root,
                    expected_previous_digest,
                    head.digest,
                    raw,
                ),
            )

            verified, count = self._read_head(conn)

            if verified != head or count != 1:
                raise AnchorError(
                    "Lifecycle bootstrap integrity failure"
                )

        return head
