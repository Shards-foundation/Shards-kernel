import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shards_kernel.distributed.pqc import checkpoint_anchor
from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError, AuthorityAnchor
from shards_kernel.distributed.pqc.checkpoint_link import verify_and_link

from . import test_checkpoint_continuity as fixtures


class AuthorityAnchorTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "anchor.sqlite"

        self.fixture = fixtures.ContinuityTests()
        self.fixture.setUp()

        self.raw = json.dumps(self.fixture.envelope)
        self.trust = self.fixture.trust

        self.policy = {
            "expected_sequence": 42,
            "expected_root": "a" * 64,
            "expected_previous_digest":
                self.fixture.previous_digest,
        }

        # Simulated independently retained bootstrap pin.
        self.pin = verify_and_link(
            self.raw,
            self.trust,
            expected_environment="pqc-test",
            revoked_key_ids=frozenset(),
            **self.policy,
        )

    def anchor(self, pin=None):
        return AuthorityAnchor(
            self.path,
            trusted_pair=self.trust,
            environment="pqc-test",
            revoked_key_ids=frozenset(),
            bootstrap_digest=self.pin if pin is None else pin,
        )

    def bootstrap(self):
        anchor = self.anchor()
        anchor.bootstrap(self.raw, **self.policy)
        return anchor

    def checkpoint(self, sequence, root, previous):
        return json.dumps(
            self.fixture.make_checkpoint(
                sequence, root, previous
            )
        )

    def advance(self, anchor):
        return anchor.advance(
            self.checkpoint(45, "b" * 64, self.pin),
            expected_head_digest=self.pin,
            expected_sequence=45,
            expected_root="b" * 64,
        )

    def test_uninitialised_anchor_fails_closed(self):
        with self.assertRaises(AnchorError):
            self.anchor().head()

        self.assertFalse(self.path.exists())

    def test_authenticated_bootstrap(self):
        anchor = self.bootstrap()
        head = anchor.head()

        self.assertEqual(head.sequence, 42)
        self.assertEqual(head.root, "a" * 64)
        self.assertEqual(head.digest, self.pin)

    def test_history_limit_at_capacity_and_on_reopen(self):
        anchor = self.bootstrap()
        initial = anchor.head()
        with patch.object(checkpoint_anchor, "MAX_HISTORY", 1):
            with self.assertRaisesRegex(AnchorError, "history limit reached"):
                self.advance(anchor)
            self.assertEqual(self.anchor().head(), initial)

        committed = self.advance(anchor)
        with patch.object(checkpoint_anchor, "MAX_HISTORY", 1):
            with self.assertRaisesRegex(AnchorError, "history limit exceeded"):
                self.anchor().head()
        self.assertEqual(self.anchor().head(), committed)

    def test_primary_sequence_and_root_have_exact_types(self):
        anchor = self.bootstrap()
        for sequence, root, message in (
            (True, "a" * 64, "Invalid primary sequence"),
            (42, b"a" * 64, "Primary root mismatch"),
            (42, "b" * 64, "Primary root mismatch"),
        ):
            with (
                self.subTest(sequence=sequence, root=root),
                self.assertRaisesRegex(AnchorError, message),
            ):
                anchor.verify_primary(sequence=sequence, root=root)

    def test_backend_value_error_preserves_the_committed_head(self):
        anchor = self.bootstrap()
        initial = anchor.head()
        failure = ValueError("backend unavailable")
        candidate = self.checkpoint(45, "b" * 64, initial.digest)
        observed = []

        def verify(raw, *args, **kwargs):
            observed.append(raw)
            if raw == candidate:
                raise failure
            return verify_and_link(raw, *args, **kwargs)

        with patch.object(checkpoint_anchor, "verify_and_link", side_effect=verify):
            with self.assertRaisesRegex(AnchorError, "Unexpected verifier value error") as raised:
                anchor.advance(candidate, expected_head_digest=initial.digest,
                               expected_sequence=45, expected_root="b" * 64)
        self.assertEqual(observed, [self.raw, candidate])
        self.assertIs(raised.exception.__cause__, failure)
        self.assertEqual(self.anchor().head(), initial)

    def test_incorrect_bootstrap_pin_rejected(self):
        anchor = self.anchor("sha384:" + "f" * 96)

        with self.assertRaises(AnchorError):
            anchor.bootstrap(self.raw, **self.policy)

        with self.assertRaises(AnchorError):
            anchor.head()

    def test_bootstrap_cannot_reset_existing_state(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        with self.assertRaises(AnchorError):
            anchor.bootstrap(self.raw, **self.policy)

        self.assertEqual(anchor.head(), committed)

    def test_valid_nonconsecutive_advancement(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        self.assertEqual(committed.sequence, 45)
        self.assertEqual(committed.root, "b" * 64)
        self.assertNotEqual(committed.digest, self.pin)
        self.assertEqual(anchor.head(), committed)

    def test_persistence_across_reopen(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        reopened = self.anchor()

        self.assertEqual(reopened.head(), committed)

    def test_forged_predecessor_rejected(self):
        anchor = self.bootstrap()

        forged = self.checkpoint(
            45, "b" * 64, "sha384:" + "f" * 96
        )

        with self.assertRaises(AnchorError):
            anchor.advance(
                forged,
                expected_head_digest=self.pin,
                expected_sequence=45,
                expected_root="b" * 64,
            )

        self.assertEqual(anchor.head().digest, self.pin)

    def test_signed_fork_with_stale_head_rejected(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        fork = self.checkpoint(
            45, "c" * 64, self.pin
        )

        with self.assertRaises(AnchorError):
            anchor.advance(
                fork,
                expected_head_digest=self.pin,
                expected_sequence=45,
                expected_root="c" * 64,
            )

        self.assertEqual(anchor.head(), committed)

    def test_replay_cannot_advance_state(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        with self.assertRaises(AnchorError):
            anchor.advance(
                self.raw,
                expected_head_digest=committed.digest,
                expected_sequence=42,
                expected_root="a" * 64,
            )

        self.assertEqual(anchor.head(), committed)

    def test_primary_snapshot_rollback_detected(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        self.assertEqual(
            anchor.verify_primary(
                sequence=45, root="b" * 64
            ),
            committed,
        )

        with self.assertRaises(AnchorError):
            anchor.verify_primary(
                sequence=42, root="a" * 64
            )

    def test_unproved_future_history_rejected(self):
        anchor = self.bootstrap()

        with self.assertRaises(AnchorError):
            anchor.verify_primary(
                sequence=46, root="c" * 64
            )
