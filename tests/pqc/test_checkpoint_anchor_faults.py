import base64
import json
import multiprocessing
import os
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch

from shards_kernel.distributed.pqc.checkpoint_anchor import (
    AnchorAuthorityError,
    AnchorError,
    AnchorSignatureError,
)

from . import test_checkpoint_anchor as fixtures


class AnchorFaultTests(unittest.TestCase):

    def setUp(self):
        self.fixture = fixtures.AuthorityAnchorTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

        self.anchor = self.fixture.bootstrap()
        self.path = self.fixture.path
        self.initial = self.anchor.head()

    def candidate(self, root="b"):
        return self.fixture.checkpoint(
            45, root * 64, self.initial.digest
        )

    def advance(self, raw, root="b"):
        return self.anchor.advance(
            raw,
            expected_head_digest=self.initial.digest,
            expected_sequence=45,
            expected_root=root * 64,
        )

    def test_concurrent_conflicting_writers(self):
        barrier = threading.Barrier(2)

        candidates = [
            (self.candidate("b"), "b"),
            (self.candidate("c"), "c"),
        ]

        def writer(item):
            raw, root = item
            barrier.wait(timeout=5)

            try:
                return self.advance(raw, root)
            except AnchorError as exc:
                self.assertEqual(str(exc), "Stale or conflicting authority head")
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(writer, candidates))

        winners = [r for r in results if r is not None]

        self.assertEqual(len(winners), 1)
        self.assertEqual(self.anchor.head(), winners[0])

        with closing(sqlite3.connect(self.path)) as conn, conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM checkpoints"
            ).fetchone()[0]

        self.assertEqual(count, 2)

    def test_commit_failure_preserves_head(self):
        raw = self.candidate()
        original_connect = sqlite3.connect

        class FailingConnection(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError(
                    "Injected commit failure"
                )

        def connect(*args, **kwargs):
            kwargs["factory"] = FailingConnection
            return original_connect(*args, **kwargs)

        with patch(
            "shards_kernel.distributed.pqc.checkpoint_anchor.sqlite3.connect",
            side_effect=connect,
        ):
            with self.assertRaisesRegex(AnchorError, "Authority storage failure") as raised:
                self.advance(raw)
        self.assertIsInstance(raised.exception.__cause__, sqlite3.OperationalError)
        self.assertEqual(str(raised.exception.__cause__), "Injected commit failure")

        self.assertEqual(self.anchor.head(), self.initial)

    def test_process_crash_before_commit(self):
        raw = self.candidate()

        def crash_writer():
            original_connect = sqlite3.connect

            class CrashConnection(sqlite3.Connection):
                def execute(self, sql, *args, **kwargs):
                    cursor = super().execute(
                        sql, *args, **kwargs
                    )

                    if sql.strip().upper().startswith(
                        "INSERT INTO CHECKPOINTS"
                    ):
                        os._exit(73)

                    return cursor

            def connect(*args, **kwargs):
                kwargs["factory"] = CrashConnection
                return original_connect(*args, **kwargs)

            with patch(
                "shards_kernel.distributed.pqc.checkpoint_anchor.sqlite3.connect",
                side_effect=connect,
            ):
                self.advance(raw)

        ctx = multiprocessing.get_context("fork")
        process = ctx.Process(target=crash_writer)
        process.start()

        try:
            process.join(10)
            self.assertEqual(process.exitcode, 73)
        finally:
            if process.is_alive():
                process.kill()
                process.join(5)

        self.assertEqual(
            self.fixture.anchor().head(),
            self.initial,
        )

        # Recovery must permit a subsequent valid commit.
        committed = self.advance(raw)
        self.assertEqual(self.anchor.head(), committed)

    def test_stored_root_tampering(self):
        self.advance(self.candidate())

        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(
                "UPDATE checkpoints SET root=? "
                "WHERE sequence=45",
                ("f" * 64,),
            )

        with self.assertRaisesRegex(AnchorAuthorityError, "Checkpoint authority rejected"):
            self.anchor.head()

    def test_stored_digest_tampering(self):
        self.advance(self.candidate())

        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(
                "UPDATE checkpoints SET digest=? "
                "WHERE sequence=45",
                ("sha384:" + "f" * 96,),
            )

        with self.assertRaisesRegex(AnchorError, "Stored digest mismatch"):
            self.anchor.head()

    def test_stored_signature_tampering(self):
        self.advance(self.candidate())

        with closing(sqlite3.connect(self.path)) as conn, conn:
            raw = conn.execute(
                "SELECT envelope FROM checkpoints "
                "WHERE sequence=45"
            ).fetchone()[0]

            envelope = json.loads(raw)
            signature = bytearray(base64.b64decode(envelope["signatures"]["Ed25519"]))
            signature[0] ^= 1
            envelope["signatures"]["Ed25519"] = base64.b64encode(signature).decode()

            conn.execute(
                "UPDATE checkpoints SET envelope=? "
                "WHERE sequence=45",
                (json.dumps(envelope),),
            )

        with self.assertRaisesRegex(AnchorSignatureError, "Checkpoint signature rejected"):
            self.anchor.head()

    def test_deleted_bootstrap_detected(self):
        self.advance(self.candidate())

        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(
                "DELETE FROM checkpoints WHERE sequence=42"
            )

        with self.assertRaisesRegex(AnchorError, "Bootstrap pin mismatch"):
            self.anchor.head()

    def test_same_sequence_wrong_primary_root(self):
        self.advance(self.candidate())

        with self.assertRaisesRegex(AnchorError, "Primary root mismatch"):
            self.anchor.verify_primary(
                sequence=45, root="f" * 64
            )

    def test_whole_anchor_rollback_limitation(self):
        # Demonstrate the current trust boundary.
        # An authentic older anchor is still acceptable
        # when only its original bootstrap pin is known.

        backup = sqlite3.connect(":memory:")

        try:
            with closing(sqlite3.connect(self.path)) as conn, conn:
                conn.backup(backup)

            committed = self.advance(self.candidate())

            self.assertNotEqual(
                committed.digest, self.initial.digest
            )

            with closing(sqlite3.connect(self.path)) as conn, conn:
                backup.backup(conn)

            self.assertEqual(
                self.anchor.head(), self.initial
            )
        finally:
            backup.close()
