import sqlite3
import unittest

from contextlib import closing
from dataclasses import replace

from . import test_checkpoint_anchor as fixtures

from shards_kernel.distributed.pqc.checkpoint_anchor import (
    AuthorityAnchor,
    AnchorHead,
    AnchorError,
)


class WatermarkTests(unittest.TestCase):

    def setUp(self):
        self.fixture = fixtures.AuthorityAnchorTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

        self.anchor = self.fixture.bootstrap()
        self.initial = self.anchor.head()
        self.path = self.fixture.path

    def pinned(self, watermark, path=None):
        return AuthorityAnchor(
            self.path if path is None else path,
            trusted_pair=self.fixture.trust,
            environment="pqc-test",
            revoked_key_ids=frozenset(),
            bootstrap_digest=self.initial.digest,
            trusted_watermark=watermark,
        )

    def commit(self):
        return self.fixture.advance(self.anchor)

    def test_current_watermark_accepted(self):
        committed = self.commit()

        self.assertEqual(
            self.pinned(committed).head(),
            committed,
        )

    def test_valid_descendant_of_watermark(self):
        committed = self.commit()

        pinned = self.pinned(self.initial)

        self.assertEqual(pinned.head(), committed)

    def test_restored_anchor_rejected(self):
        with closing(sqlite3.connect(":memory:")) as backup:

            with closing(sqlite3.connect(self.path)) as conn:
                conn.backup(backup)

            committed = self.commit()

            with closing(sqlite3.connect(self.path)) as conn:
                backup.backup(conn)

            pinned = self.pinned(committed)

            with self.assertRaises(AnchorError):
                pinned.head()

            with self.assertRaises(AnchorError):
                pinned.verify_primary(
                    sequence=42,
                    root="a" * 64,
                )

            raw = self.fixture.checkpoint(
                46, "c" * 64, self.initial.digest
            )

            with self.assertRaises(AnchorError):
                pinned.advance(
                    raw,
                    expected_head_digest=self.initial.digest,
                    expected_sequence=46,
                    expected_root="c" * 64,
                )

    def test_valid_signed_fork_rejected(self):
        committed = self.commit()

        fork_path = self.path.with_name("fork.sqlite")

        fork = AuthorityAnchor(
            fork_path,
            trusted_pair=self.fixture.trust,
            environment="pqc-test",
            revoked_key_ids=frozenset(),
            bootstrap_digest=self.initial.digest,
        )

        fork.bootstrap(
            self.fixture.raw,
            **self.fixture.policy,
        )

        alternate = fork.advance(
            self.fixture.checkpoint(
                45, "c" * 64, self.initial.digest
            ),
            expected_head_digest=self.initial.digest,
            expected_sequence=45,
            expected_root="c" * 64,
        )

        self.assertEqual(
            alternate.sequence, committed.sequence
        )

        self.assertNotEqual(
            alternate.digest, committed.digest
        )

        with self.assertRaises(AnchorError):
            self.pinned(committed, fork_path).head()

    def test_watermark_root_mismatch(self):
        committed = self.commit()

        invalid = replace(
            committed,
            root="f" * 64,
        )

        with self.assertRaises(AnchorError):
            self.pinned(invalid).head()

    def test_old_bootstrap_cannot_replace_missing_history(self):
        committed = self.commit()

        missing = self.path.with_name("missing.sqlite")

        pinned = self.pinned(committed, missing)

        with self.assertRaises(AnchorError):
            pinned.bootstrap(
                self.fixture.raw,
                **self.fixture.policy,
            )

        self.assertFalse(missing.exists())

    def test_malformed_watermark_rejected(self):
        for invalid in (
            "invalid",
            AnchorHead(True, "a" * 64, self.initial.digest),
            AnchorHead(42, "invalid", self.initial.digest),
            AnchorHead(42, "a" * 64, "invalid"),
        ):
            with self.subTest(watermark=invalid):
                with self.assertRaises(AnchorError):
                    self.pinned(invalid).head()
