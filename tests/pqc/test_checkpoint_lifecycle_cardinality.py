import io
import sqlite3
import unittest

from contextlib import closing
from unittest.mock import patch

from shards_kernel.distributed.pqc import checkpoint_lifecycle_anchor as lifecycle_anchor
from . import test_checkpoint_lifecycle_encoding as fixtures
from . import test_checkpoint_lifecycle as policies

from shards_kernel.distributed.pqc.checkpoint_anchor import (
    AnchorError,
    _check_utf16_envelopes,
)


class CardinalityTests(unittest.TestCase):

    def setUp(self):
        self.e = fixtures.EncodingTests()
        self.e.setUp()
        self.addCleanup(self.e.doCleanups)

    def assert_early_rejection(self):
        with patch(
            "shards_kernel.distributed.pqc.checkpoint_lifecycle_anchor."
            "_check_utf16_envelopes",
            wraps=lifecycle_anchor._check_utf16_envelopes,
        ) as decoder:

            with self.assertRaises(AnchorError):
                self.e.t.anchor.head()

            decoder.assert_not_called()

    def test_extra_policy_rows_rejected_before_decode(self):
        self.e.migrate_fixture("UTF-16le")

        # Disposable malformed-storage fixture only.
        with closing(
            sqlite3.connect(self.e.t.t.path)
        ) as conn:
            with conn:
                conn.execute(
                    "PRAGMA ignore_check_constraints=ON"
                )

                conn.execute("""
                    INSERT INTO lifecycle_policy
                    SELECT 2, digest, envelope
                    FROM lifecycle_policy
                    WHERE slot=1
                """)

        self.assert_early_rejection()

    def test_empty_policy_rejected_before_decode(self):
        self.e.migrate_fixture("UTF-16be")

        self.e.t.t.mutate(
            "DELETE FROM lifecycle_policy"
        )

        self.assert_early_rejection()

    def test_invalid_slot_rejected_before_decode(self):
        with closing(
            sqlite3.connect(self.e.t.t.path)
        ) as conn:
            with conn:
                conn.execute(
                    "PRAGMA ignore_check_constraints=ON"
                )
                conn.execute(
                    "UPDATE lifecycle_policy SET slot=2"
                )

        self.assert_early_rejection()


class DecoderBoundaryTests(unittest.TestCase):

    def test_split_surrogate_pair_both_byte_orders(self):
        for encoding, codec in (
            ("UTF-16le", "utf-16-le"),
            ("UTF-16be", "utf-16-be"),
        ):
            with self.subTest(encoding=encoding):
                with closing(
                    sqlite3.connect(":memory:")
                ) as conn:
                    conn.execute(
                        f"PRAGMA encoding='{encoding}'"
                    )
                    conn.execute(
                        "CREATE TABLE checkpoints "
                        "(envelope TEXT)"
                    )

                    raw = "a" * 2047 + "\U0001f642"
                    limit = len(raw.encode("utf-8"))

                    conn.execute(
                        "INSERT INTO checkpoints VALUES (?)",
                        (raw,),
                    )

                    _check_utf16_envelopes(
                        conn, "checkpoints", limit, codec
                    )

                    with self.assertRaisesRegex(
                        AnchorError, "UTF-8 bounds"
                    ):
                        _check_utf16_envelopes(
                            conn, "checkpoints",
                            limit - 1, codec,
                        )

    def test_incomplete_utf16_at_eof(self):
        class TestBlob(io.BytesIO):
            def __len__(self):
                return len(self.getvalue())

        class TestConnection:
            def execute(self, sql):
                return [(1,)]

            def blobopen(self, *args, **kwargs):
                return TestBlob(b"\x00\xd8")

        with self.assertRaisesRegex(
            AnchorError, "Unicode encoding"
        ):
            _check_utf16_envelopes(
                TestConnection(),
                "checkpoints",
                16384,
                "utf-16-le",
            )


class StorageBackstopTests(unittest.TestCase):

    def setUp(self):
        self.e = fixtures.EncodingTests()
        self.e.setUp()
        self.addCleanup(self.e.doCleanups)

    def check_native_limit(self, expected):
        with self.e.t.anchor._transaction() as conn:
            actual = conn.getlimit(
                sqlite3.SQLITE_LIMIT_LENGTH
            )

            self.assertEqual(actual, expected)

            with self.assertRaises(sqlite3.DataError):
                conn.execute(
                    "SELECT zeroblob(?)",
                    (expected + 1,),
                ).fetchone()

    def test_utf8_native_backstop(self):
        self.check_native_limit(512 * 1024)

    def test_utf16_native_backstop(self):
        self.e.migrate_fixture("UTF-16be")
        self.check_native_limit(1024 * 1024)

    def test_decoder_failure_rolls_back_policy_update(self):
        self.e.migrate_fixture("UTF-16le")

        t = self.e.t
        original = lifecycle_anchor._check_utf16_envelopes
        candidate = policies.digest(t.new)
        injected = []

        def inject(conn, table, limit, codec):
            if table == "lifecycle_policy":
                stored = conn.execute(
                    "SELECT digest FROM lifecycle_policy"
                ).fetchone()[0]

                if stored == candidate:
                    injected.append(True)
                    raise AnchorError(
                        "Injected decoder failure"
                    )

            return original(conn, table, limit, codec)

        with patch(
            "shards_kernel.distributed.pqc.checkpoint_lifecycle_anchor."
            "_check_utf16_envelopes",
            side_effect=inject,
        ):
            with self.assertRaisesRegex(
                AnchorError, "Injected decoder failure"
            ):
                t.rotate()

        self.assertTrue(injected)

        self.assertEqual(
            t.stored_digest(),
            policies.digest(t.old),
        )

        self.assertEqual(t.anchor.head(), t.initial)
