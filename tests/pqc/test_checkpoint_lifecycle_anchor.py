import base64
import copy
import json
import sqlite3
import tempfile
import unittest

from contextlib import closing
from pathlib import Path

import rfc8785

from . import test_checkpoint_lifecycle as policies
from . import test_checkpoint_lifecycle_verify as fixtures

from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError
from shards_kernel.distributed.pqc.checkpoint_lifecycle_anchor import LifecycleAnchor


class LifecycleAnchorTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.path = Path(self.tmp.name) / "anchor.sqlite"

        self.f = fixtures.LifecycleCheckpointTests()
        self.f.setUp()

        self.policy = copy.deepcopy(self.f.t.payload)

        self.raw = self.f.checkpoint(
            99, "old", self.f.t.old
        )

        self.pin = self.f.verify(self.raw, 99)

    def signed_policy(self, payload):
        message = policies.DOMAIN + rfc8785.dumps(payload)

        return json.dumps({
            "payload": payload,
            "signatures": {
                alg: base64.b64encode(
                    self.f.t.gov[alg].sign(message)
                ).decode("ascii")
                for alg in policies.SUITE
            },
        })

    def anchor(self, policy=None, pin=None):
        policy = self.policy if policy is None else policy

        return LifecycleAnchor(
            self.path,
            policy_raw=self.signed_policy(policy),
            governance_pair=self.f.t.trust,
            environment="pqc-test",
            expected_policy_digest=policies.digest(policy),
            bootstrap_digest=(
                self.pin if pin is None else pin
            ),
        )

    def bootstrap(self, anchor=None):
        anchor = self.anchor() if anchor is None else anchor

        anchor.bootstrap(
            self.raw,
            expected_sequence=99,
            expected_root=self.f.root,
            expected_previous_digest=self.f.previous,
        )

        return anchor

    def advance(self, anchor, prefix="new", pair=None):
        head = anchor.head()

        pair = self.f.t.new if pair is None else pair

        raw = self.f.checkpoint(
            100, prefix, pair,
            previous=head.digest,
            root="b"*64,
        )

        return anchor.advance(
            raw,
            expected_head_digest=head.digest,
            expected_sequence=100,
            expected_root="b"*64,
        )

    def mutate(self, sql, params=()):
        with closing(sqlite3.connect(self.path)) as conn:
            with conn:
                conn.execute(sql, params)

    def test_authenticated_bootstrap(self):
        anchor = self.bootstrap()

        self.assertEqual(anchor.head().sequence, 99)
        self.assertEqual(anchor.head().digest, self.pin)

    def test_history_spans_rotated_keys(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        self.assertEqual(committed.sequence, 100)
        self.assertEqual(anchor.head(), committed)
        self.assertEqual(self.anchor().head(), committed)

    def test_retired_pair_cannot_advance(self):
        anchor = self.bootstrap()

        with self.assertRaises(AnchorError):
            self.advance(anchor, "old", self.f.t.old)

        self.assertEqual(anchor.head().sequence, 99)

    def test_mixed_generation_cannot_advance(self):
        anchor = self.bootstrap()

        mixed = {
            "Ed25519": self.f.t.new["Ed25519"],
            "ML-DSA-65": self.f.t.old["ML-DSA-65"],
        }

        with self.assertRaises(AnchorError):
            self.advance(anchor, "new", mixed)

        self.assertEqual(anchor.head().sequence, 99)

    def test_stale_policy_rejected_before_rotation(self):
        self.bootstrap()

        old = copy.deepcopy(self.policy)
        old["revision"] = 0
        old["previous_policy_digest"] = None
        old["epochs"] = old["epochs"][:1]

        with self.assertRaises(AnchorError):
            self.anchor(old).head()

    def test_stored_policy_digest_tampering(self):
        anchor = self.bootstrap()

        self.mutate(
            "UPDATE lifecycle_policy SET digest=?",
            ("sha384:" + "f"*96,),
        )

        with self.assertRaises(AnchorError):
            anchor.head()

    def test_stored_policy_signature_tampering(self):
        anchor = self.bootstrap()

        envelope = json.loads(
            self.signed_policy(self.policy)
        )

        envelope["signatures"]["Ed25519"] = "AAAA"

        self.mutate(
            "UPDATE lifecycle_policy SET envelope=?",
            (json.dumps(envelope),),
        )

        with self.assertRaises(AnchorError):
            anchor.head()

    def test_policy_schema_tampering(self):
        anchor = self.bootstrap()

        self.mutate(
            "ALTER TABLE lifecycle_policy ADD COLUMN extra"
        )

        with self.assertRaises(AnchorError):
            anchor.head()

    def test_compromised_bootstrap_epoch(self):
        policy = copy.deepcopy(self.policy)
        policy["compromised_epochs"] = [0]

        with self.assertRaises(AnchorError):
            self.bootstrap(self.anchor(policy))

        self.assertFalse(self.path.exists())

    def test_wrong_bootstrap_digest(self):
        anchor = self.anchor(
            pin="sha384:" + "f"*96
        )

        with self.assertRaises(AnchorError):
            self.bootstrap(anchor)

        self.assertFalse(self.path.exists())

    def test_primary_verification_after_rotation(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        self.assertEqual(
            anchor.verify_primary(
                sequence=100, root="b"*64
            ),
            committed,
        )

        with self.assertRaises(AnchorError):
            anchor.verify_primary(
                sequence=99, root=self.f.root
            )

    def test_existing_storage_cannot_be_reinitialised(self):
        anchor = self.bootstrap()
        committed = self.advance(anchor)

        with self.assertRaises(AnchorError):
            self.bootstrap(self.anchor())

        self.assertEqual(anchor.head(), committed)
