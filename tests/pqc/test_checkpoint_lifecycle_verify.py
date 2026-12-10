import base64
import hashlib
import json
import unittest

import rfc8785

from shards_kernel.distributed.pqc.checkpoint_lifecycle import LifecycleError
from shards_kernel.distributed.pqc.checkpoint_lifecycle_verify import (
    verify_lifecycle_checkpoint,
)
from shards_kernel.distributed.pqc.checkpoint_link import verify_and_link
from shards_kernel.distributed.pqc.checkpoint_v3 import (
    DOMAIN,
    CheckpointAuthorityError,
    TrustConfigurationError,
)

from . import test_checkpoint_lifecycle as fixtures


class LifecycleCheckpointTests(unittest.TestCase):

    def setUp(self):
        self.t = fixtures.LifecycleTests()
        self.t.setUp()

        self.previous = "sha384:" + "0" * 96
        self.root = "a" * 64

    def checkpoint(
        self, sequence, prefix, pair,
        previous=None, root=None,
    ):
        payload = {
            "environment": "pqc-test",
            "sequence": sequence,
            "root": self.root if root is None else root,
            "previous_digest": (
                self.previous if previous is None
                else previous
            ),
        }

        protected = {
            "schema": "shards.checkpoint.v3",
            "canonicalisation": "rfc8785",
            "required_signatures": list(fixtures.SUITE),
            "key_ids": {
                alg: prefix + "-" + alg
                for alg in fixtures.SUITE
            },
            "payload_digest": "sha384:" + hashlib.sha384(
                rfc8785.dumps(payload)
            ).hexdigest(),
        }

        message = DOMAIN + rfc8785.dumps(protected)

        return json.dumps({
            "payload": payload,
            "protected": protected,
            "signatures": {
                alg: base64.b64encode(
                    pair[alg].sign(message)
                ).decode("ascii")
                for alg in fixtures.SUITE
            },
        })

    def verify(self, raw, sequence, **overrides):
        policy = {
            "expected_environment": "pqc-test",
            "expected_policy_digest": fixtures.digest(
                self.t.payload
            ),
            "expected_sequence": sequence,
            "expected_root": self.root,
            "expected_previous_digest": self.previous,
        }

        policy.update(overrides)

        return verify_lifecycle_checkpoint(
            raw,
            json.dumps(self.t.sign()),
            self.t.trust,
            **policy,
        )

    def test_invalid_local_root_preserves_configuration_and_lifecycle_categories(self):
        raw = self.checkpoint(99, "old", self.t.old)
        with self.assertRaises(TrustConfigurationError) as raised:
            self.verify(raw, 99, expected_root=None)
        self.assertIsInstance(raised.exception, LifecycleError)
        self.assertIsInstance(raised.exception.__cause__, TrustConfigurationError)

    def test_valid_but_wrong_local_root_is_an_authority_rejection(self):
        raw = self.checkpoint(99, "old", self.t.old)
        with self.assertRaises(LifecycleError) as raised:
            self.verify(raw, 99, expected_root="b" * 64)
        self.assertIsInstance(raised.exception.__cause__, CheckpointAuthorityError)

    def test_historical_checkpoint(self):
        raw = self.checkpoint(99, "old", self.t.old)
        self.assertTrue(
            self.verify(raw, 99).startswith("sha384:")
        )

    def test_rotated_checkpoint(self):
        raw = self.checkpoint(100, "new", self.t.new)
        self.assertTrue(
            self.verify(raw, 100).startswith("sha384:")
        )

    def test_retired_pair_rejected_at_boundary(self):
        raw = self.checkpoint(100, "old", self.t.old)

        with self.assertRaises(LifecycleError):
            self.verify(raw, 100)

    def test_future_pair_rejected_before_boundary(self):
        raw = self.checkpoint(99, "new", self.t.new)

        with self.assertRaises(LifecycleError):
            self.verify(raw, 99)

    def test_mixed_generation_signatures_rejected(self):
        mixed = {
            "Ed25519": self.t.new["Ed25519"],
            "ML-DSA-65": self.t.old["ML-DSA-65"],
        }

        raw = self.checkpoint(100, "new", mixed)

        with self.assertRaises(LifecycleError):
            self.verify(raw, 100)

    def test_retired_material_with_current_ids(self):
        raw = self.checkpoint(100, "new", self.t.old)

        with self.assertRaises(LifecycleError):
            self.verify(raw, 100)

    def test_compromised_historical_epoch(self):
        self.t.payload["compromised_epochs"] = [0]

        raw = self.checkpoint(99, "old", self.t.old)

        with self.assertRaises(LifecycleError):
            self.verify(raw, 99)

    def test_uncompromised_successor_epoch(self):
        self.t.payload["compromised_epochs"] = [0]

        raw = self.checkpoint(100, "new", self.t.new)

        self.assertTrue(
            self.verify(raw, 100).startswith("sha384:")
        )

    def test_policy_pin_mismatch(self):
        raw = self.checkpoint(100, "new", self.t.new)

        with self.assertRaises(LifecycleError):
            self.verify(
                raw, 100,
                expected_policy_digest="sha384:" + "f"*96,
            )

    def test_wrong_checkpoint_predecessor(self):
        raw = self.checkpoint(
            100, "new", self.t.new,
            previous="sha384:" + "f"*96,
        )

        with self.assertRaises(LifecycleError):
            self.verify(raw, 100)

    def test_checkpoint_sequence_mismatch(self):
        raw = self.checkpoint(100, "new", self.t.new)

        with self.assertRaises(LifecycleError):
            self.verify(raw, 101)

    def test_checkpoint_root_mismatch(self):
        raw = self.checkpoint(
            100, "new", self.t.new, root="f"*64
        )

        with self.assertRaises(LifecycleError):
            self.verify(raw, 100)

    def test_policy_environment_mismatch(self):
        raw = self.checkpoint(100, "new", self.t.new)

        with self.assertRaises(LifecycleError):
            self.verify(
                raw, 100,
                expected_environment="other",
            )

    def test_existing_link_digest_preserved(self):
        raw = self.checkpoint(100, "new", self.t.new)

        trust = {
            alg: (
                "new-" + alg,
                self.t.new[alg].public_key(),
            )
            for alg in fixtures.SUITE
        }

        expected = verify_and_link(
            raw,
            trust,
            expected_environment="pqc-test",
            expected_sequence=100,
            expected_root=self.root,
            expected_previous_digest=self.previous,
            revoked_key_ids=frozenset(),
        )

        self.assertEqual(self.verify(raw, 100), expected)
