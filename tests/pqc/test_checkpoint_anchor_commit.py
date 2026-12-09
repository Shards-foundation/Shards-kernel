import sqlite3
import unittest

from contextlib import closing

from . import test_checkpoint_anchor as fixtures

from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError


class CommitIntegrityTests(unittest.TestCase):

    def setUp(self):
        self.fixture = fixtures.AuthorityAnchorTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

        self.anchor = self.fixture.bootstrap()
        self.initial = self.anchor.head()
        self.path = self.fixture.path

    def install_trigger(self, sql):
        with closing(sqlite3.connect(self.path)) as conn:
            with conn:
                conn.execute(sql)

    def advance(self):
        return self.fixture.advance(self.anchor)

    def test_silently_ignored_insert_rejected(self):
        self.install_trigger("""
            CREATE TRIGGER ignore_checkpoint
            BEFORE INSERT ON checkpoints
            BEGIN
                SELECT RAISE(IGNORE);
            END
        """)

        with self.assertRaises(AnchorError):
            self.advance()

        self.assertEqual(
            self.anchor.head(), self.initial
        )

    def test_mutated_insert_rejected_and_rolled_back(self):
        self.install_trigger("""
            CREATE TRIGGER mutate_checkpoint
            AFTER INSERT ON checkpoints
            BEGIN
                UPDATE checkpoints
                SET root = 'corrupted'
                WHERE sequence = NEW.sequence;
            END
        """)

        with self.assertRaises(AnchorError):
            self.advance()

        self.assertEqual(
            self.anchor.head(), self.initial
        )

    def test_deleted_history_rejected_and_rolled_back(self):
        self.install_trigger("""
            CREATE TRIGGER delete_history
            AFTER INSERT ON checkpoints
            BEGIN
                DELETE FROM checkpoints
                WHERE sequence < NEW.sequence;
            END
        """)

        with self.assertRaises(AnchorError):
            self.advance()

        self.assertEqual(
            self.anchor.head(), self.initial
        )

    def test_normal_commit_remains_valid(self):
        committed = self.advance()

        self.assertEqual(
            self.anchor.head(), committed
        )

        self.assertEqual(committed.sequence, 45)
