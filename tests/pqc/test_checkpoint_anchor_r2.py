import base64
import json
import sqlite3
import unittest
from contextlib import closing

from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError

from . import test_checkpoint_anchor as fixtures


class R2Tests(unittest.TestCase):

    def setUp(self):
        self.t = fixtures.AuthorityAnchorTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def schema_probe(self, sql, message):
        a = self.t.bootstrap()

        with closing(sqlite3.connect(self.t.path)) as c:
            c.executescript(sql)
            c.commit()

        with self.assertRaisesRegex(AnchorError, message):
            a.head()

    def test_view_substitution(self):
        self.schema_probe("""
            CREATE TABLE backup AS
                SELECT * FROM checkpoints;
            DROP TABLE checkpoints;
            CREATE VIEW checkpoints AS
                SELECT * FROM backup;
        """, "Invalid authority storage object")

    def test_extra_column(self):
        self.schema_probe("""
            ALTER TABLE checkpoints ADD COLUMN extra TEXT;
        """, "Authority storage schema mismatch")

    def test_missing_schema_constraints(self):
        self.schema_probe("""
            ALTER TABLE checkpoints RENAME TO backup;
            CREATE TABLE checkpoints AS
                SELECT * FROM backup;
        """, "Authority storage schema mismatch")

    def category(self, anchor, raw, policy, expected, cause):
        with self.assertRaises(AnchorError) as ctx:
            anchor.bootstrap(raw, **policy)

        self.assertEqual(
            type(ctx.exception).__name__, expected
        )

        self.assertEqual(
            type(ctx.exception.__cause__).__name__,
            cause,
        )

        self.assertFalse(self.t.path.exists())

    def test_configuration_category(self):
        a = self.t.anchor()
        a.environment = None

        self.category(
            a, self.t.raw, self.t.policy,
            "AnchorConfigurationError",
            "TrustConfigurationError",
        )

    def test_validation_category(self):
        self.category(
            self.t.anchor(), "{", self.t.policy,
            "AnchorValidationError",
            "CheckpointValidationError",
        )

    def test_authority_category(self):
        policy = dict(self.t.policy)
        policy["expected_root"] = "f" * 64

        self.category(
            self.t.anchor(), self.t.raw, policy,
            "AnchorAuthorityError",
            "CheckpointAuthorityError",
        )

    def test_signature_category(self):
        envelope = json.loads(self.t.raw)

        sig = bytearray(base64.b64decode(
            envelope["signatures"]["Ed25519"]
        ))

        sig[0] ^= 1

        envelope["signatures"]["Ed25519"] = (
            base64.b64encode(sig).decode("ascii")
        )

        self.category(
            self.t.anchor(),
            json.dumps(envelope),
            self.t.policy,
            "AnchorSignatureError",
            "CheckpointSignatureError",
        )
