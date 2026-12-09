import sqlite3
import unittest
from contextlib import closing

from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError

from . import test_checkpoint_lifecycle_rotation as fixtures

ENCODING_PRAGMAS = {
    "UTF-16le": "PRAGMA encoding='UTF-16le'",
    "UTF-16be": "PRAGMA encoding='UTF-16be'",
}


class EncodingTests(unittest.TestCase):

    def setUp(self):
        self.t = fixtures.RotationTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def migrate_fixture(self, encoding):
        path = self.t.t.path
        target = path.with_name("encoding-copy.sqlite")

        with closing(sqlite3.connect(path)) as source:
            dump = "\n".join(source.iterdump())

        with closing(sqlite3.connect(target)) as conn:
            conn.execute(ENCODING_PRAGMAS[encoding])
            conn.executescript(dump)

            self.assertEqual(
                conn.execute(
                    "PRAGMA encoding"
                ).fetchone()[0],
                encoding,
            )

        target.replace(path)

    def check_compatible_store(self, encoding):
        self.migrate_fixture(encoding)

        self.assertEqual(
            self.t.anchor.head(),
            self.t.initial,
        )

        receipt = self.t.rotate()
        self.assertFalse(receipt.halted)

        reopened = self.t.open(self.t.new)
        committed = self.t.t.advance(reopened)

        self.assertEqual(committed.sequence, 100)
        self.assertEqual(
            self.t.open(self.t.new).head(),
            committed,
        )

    def test_utf16le_compatibility(self):
        self.check_compatible_store("UTF-16le")

    def test_utf16be_compatibility(self):
        self.check_compatible_store("UTF-16be")

    def test_utf16_checkpoint_utf8_budget(self):
        self.migrate_fixture("UTF-16le")

        # 12,000 UTF-16 bytes but 18,000 UTF-8 bytes.
        raw = "\u0800" * 6000

        self.t.t.mutate(
            "UPDATE checkpoints SET envelope=?",
            (raw,),
        )

        with self.assertRaisesRegex(
            AnchorError, "UTF-8 bounds"
        ):
            self.t.anchor.head()

    def test_utf16_policy_utf8_budget(self):
        self.migrate_fixture("UTF-16be")

        # 180,000 UTF-16 bytes but 270,000 UTF-8 bytes.
        raw = "\u0800" * 90000

        self.t.t.mutate(
            "UPDATE lifecycle_policy SET envelope=?",
            (raw,),
        )

        with self.assertRaisesRegex(
            AnchorError, "UTF-8 bounds"
        ):
            self.t.anchor.head()

    def test_utf16_exact_envelope_limits(self):
        self.migrate_fixture("UTF-16le")

        with closing(
            sqlite3.connect(self.t.t.path)
        ) as conn:
            with conn:
                for select_sql, update_sql, limit in (
                    ("SELECT envelope FROM checkpoints", "UPDATE checkpoints SET envelope=?", 16384),
                    (
                        "SELECT envelope FROM lifecycle_policy",
                        "UPDATE lifecycle_policy SET envelope=?",
                        262144,
                    ),
                ):
                    raw = conn.execute(select_sql).fetchone()[0]

                    size = len(raw.encode("utf-8"))

                    self.assertLess(size, limit)

                    padded = raw + " " * (limit - size)

                    conn.execute(update_sql, (padded,))

        # Whitespace does not alter canonical signatures
        # or the canonical checkpoint link digest.
        self.assertEqual(
            self.t.anchor.head(),
            self.t.initial,
        )

    def test_utf8_sqlite_backstop(self):
        self.t.t.mutate(
            "UPDATE lifecycle_policy SET envelope=?",
            ("x" * 600000,),
        )

        with self.assertRaises(AnchorError):
            self.t.anchor.head()
