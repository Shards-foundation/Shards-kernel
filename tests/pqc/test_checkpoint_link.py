import hashlib
import json
import unittest

import rfc8785

from shards_kernel.distributed.pqc.checkpoint_link import verify_and_link

from . import test_checkpoint_continuity as fixtures


class LinkTests(unittest.TestCase):

    def setUp(self):
        fixture = fixtures.ContinuityTests()
        fixture.setUp()

        self.envelope = fixture.envelope
        self.trust = fixture.trust
        self.policy = {
            "expected_environment": "pqc-test",
            "expected_sequence": 42,
            "expected_root": "a" * 64,
            "expected_previous_digest": fixture.previous_digest,
            "revoked_key_ids": frozenset(),
        }

    def verify(self, raw=None):
        return verify_and_link(
            raw if raw is not None else json.dumps(self.envelope),
            self.trust,
            **self.policy,
        )

    def test_verified_digest(self):
        expected = "sha384:" + hashlib.sha384(
            b"SHARDS-CHECKPOINT-LINK-V3\x00"
            + rfc8785.dumps(self.envelope)
        ).hexdigest()

        self.assertEqual(self.verify(), expected)

    def test_format_independence(self):
        self.assertEqual(
            self.verify(),
            self.verify(json.dumps(self.envelope, indent=2)),
        )

    def test_tampered_checkpoint(self):
        self.envelope["payload"]["sequence"] = 43
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_predecessor(self):
        self.policy["expected_previous_digest"] = (
            "sha384:" + "f" * 96
        )
        with self.assertRaises(ValueError):
            self.verify()

    def test_revoked_signer(self):
        self.policy["revoked_key_ids"] = frozenset({
            ("ML-DSA-65", "ml-01")
        })
        with self.assertRaises(ValueError):
            self.verify()
