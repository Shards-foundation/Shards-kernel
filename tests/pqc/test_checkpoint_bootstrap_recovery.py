"""Exercise bootstrap through the public APIs and inspect the resulting store."""

import multiprocessing
import os
import sqlite3
import stat
import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError, AnchorHead

from . import test_checkpoint_anchor as static
from . import test_checkpoint_lifecycle_anchor as lifecycle


class BootstrapRecoveryContract:
    def setUp(self):
        self.fixture = self.fixture_type()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.path = self.fixture.path
        self.anchor = self.fixture.anchor()

    def bootstrap(self, anchor=None):
        return (anchor or self.anchor).bootstrap(self.fixture.raw, **self.arguments())

    def test_interrupted_transaction_can_retry_with_authenticated_inputs(self):
        # Kill only after SQLite has actually inserted the checkpoint.
        connect = sqlite3.connect

        class Interrupted(sqlite3.Connection):
            def execute(self, sql, *args):
                result = super().execute(sql, *args)
                if sql.lstrip().startswith("INSERT INTO checkpoints"):
                    os._exit(73)
                return result

        def interrupt():
            with patch.object(sqlite3, "connect", side_effect=partial(connect, factory=Interrupted)):
                self.bootstrap()

        child = multiprocessing.get_context("fork").Process(target=interrupt)
        child.start()
        try:
            child.join(10)
            self.assertEqual(child.exitcode, 73)
        finally:
            if child.is_alive():
                child.kill()
                child.join(5)
        self.assertFalse(self.path.exists())
        with self.assertRaises(AnchorError):
            self.fixture.anchor().head()
        with self.assertRaisesRegex(AnchorError, "Bootstrap pin mismatch"):
            self.bootstrap(self.fixture.anchor(pin="sha384:" + "f" * 96))
        pinned = self.fixture.anchor()
        pinned.trusted_watermark = AnchorHead(1000, "b" * 64, self.fixture.pin)
        with self.assertRaisesRegex(AnchorError, "conflicts with trusted watermark"):
            self.bootstrap(pinned)
        self.assertFalse(self.path.exists())
        head = self.bootstrap()
        self.assertEqual(head.digest, self.fixture.pin)
        self.assertEqual(self.fixture.anchor().head(), head)

    def test_failed_sqlite_commit_can_retry(self):
        connect = sqlite3.connect
        failure = sqlite3.OperationalError("injected bootstrap commit failure")

        class FailedCommit(sqlite3.Connection):
            def commit(self):
                raise failure

        with patch.object(sqlite3, "connect", side_effect=partial(connect, factory=FailedCommit)):
            with self.assertRaisesRegex(AnchorError, "storage failure") as raised:
                self.bootstrap()
        self.assertIs(raised.exception.__cause__, failure)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.bootstrap().digest, self.fixture.pin)

    def test_publication_error_requires_reconciliation(self):
        publish = os.link

        def lose_acknowledgement(source, target):
            publish(source, target)
            raise OSError("publication acknowledgement lost")

        with patch.object(os, "link", side_effect=lose_acknowledgement):
            with self.assertRaisesRegex(AnchorError, "reconcile"):
                self.bootstrap()
        committed = self.fixture.anchor().head()
        self.assertEqual(committed.digest, self.fixture.pin)
        with self.assertRaisesRegex(AnchorError, "exists"):
            self.bootstrap()
        self.assertEqual(self.fixture.anchor().head(), committed)

    def test_failed_permission_setup_leaves_target_available(self):
        failure = PermissionError("injected permission failure")
        with patch.object(os, "fchmod", side_effect=failure):
            with self.assertRaisesRegex(AnchorError, "prepare private") as raised:
                self.bootstrap()
        self.assertIs(raised.exception.__cause__, failure)
        self.assertEqual(list(self.path.parent.iterdir()), [])
        self.assertEqual(self.bootstrap().digest, self.fixture.pin)

    def test_cleanup_error_after_publication_preserves_committed_store(self):
        failure = PermissionError("injected cleanup failure")
        with patch.object(Path, "unlink", side_effect=failure):
            with self.assertRaisesRegex(AnchorError, "reconcile") as raised:
                self.bootstrap()
        self.assertIs(raised.exception.__cause__, failure)
        head = self.fixture.anchor().head()
        self.assertEqual(head.digest, self.fixture.pin)
        with self.assertRaisesRegex(AnchorError, "already exists"):
            self.bootstrap()
        self.assertEqual(self.anchor.head(), head)

    def test_owner_can_reopen_with_restrictive_umask(self):
        previous = os.umask(0o777)
        try:
            head = self.bootstrap()
        finally:
            os.umask(previous)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(self.fixture.anchor().head(), head)
        self.assertGreater(self.fixture.advance(self.anchor).sequence, head.sequence)

    def test_existing_unrecognised_storage_is_preserved(self):
        for contents in (b"", b"unknown existing store"):
            with self.subTest(contents=contents):
                self.path.write_bytes(contents)
                inode = self.path.stat().st_ino
                with self.assertRaisesRegex(AnchorError, "exists"):
                    self.bootstrap()
                self.assertEqual(self.path.stat().st_ino, inode)
                self.assertEqual(self.path.read_bytes(), contents)

    def test_orphaned_journal_requires_operator_reconciliation(self):
        for suffix in ("-journal", "-wal", "-shm"):
            with self.subTest(suffix=suffix):
                journal = Path(str(self.path) + suffix)
                journal.write_bytes(b"unreconciled sidecar")
                with self.assertRaisesRegex(AnchorError, "reconcile"):
                    self.bootstrap()
                self.assertFalse(self.path.exists())
                self.assertEqual(journal.read_bytes(), b"unreconciled sidecar")
                journal.unlink()

    def test_two_initialisers_publish_one_store(self):
        barrier = Barrier(2)
        publish = os.link

        def race_at_publication(source, target):
            self.assertFalse(self.path.exists())
            barrier.wait(timeout=5)
            publish(source, target)

        def attempt(anchor):
            try:
                return self.bootstrap(anchor)
            except AnchorError as exc:
                self.assertIsInstance(exc.__cause__, FileExistsError)
                self.assertEqual(str(exc), "Authority storage already exists")
                return None

        anchors = (self.fixture.anchor(), self.fixture.anchor())
        with patch.object(os, "link", side_effect=race_at_publication):
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(attempt, anchors))
        self.assertEqual(results.count(None), 1)
        self.assertIn(self.fixture.anchor().head(), results)
        self.assertEqual(self.anchor.head().digest, self.fixture.pin)


class StaticBootstrapTests(BootstrapRecoveryContract, unittest.TestCase):
    fixture_type = static.AuthorityAnchorTests

    def arguments(self):
        return self.fixture.policy


class LifecycleBootstrapTests(BootstrapRecoveryContract, unittest.TestCase):
    fixture_type = lifecycle.LifecycleAnchorTests

    def arguments(self):
        return {
            "expected_sequence": 99,
            "expected_root": self.fixture.f.root,
            "expected_previous_digest": self.fixture.f.previous,
        }
