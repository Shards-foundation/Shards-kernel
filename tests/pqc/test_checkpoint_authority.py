import json
import unittest

from shards_kernel.distributed.pqc.checkpoint_authority import verify_authority_checkpoint

from . import test_checkpoint_v3 as fixtures


class AuthorityTests(unittest.TestCase):

    def setUp(self):
        fixture = fixtures.HybridCheckpointTests()
        fixture.setUp()
        self.envelope = fixture.envelope
        self.trust = fixture.trust

        self.policy = {
            "expected_environment": "pqc-test",
            "expected_sequence": 42,
            "expected_root": "a" * 64,
            "expected_previous_digest": "sha384:" + "b" * 96,
            "revoked_key_ids": frozenset(),
        }

    def verify(self):
        return verify_authority_checkpoint(
            json.dumps(self.envelope),
            self.trust,
            **self.policy,
        )

    def test_authorised_checkpoint(self):
        self.assertEqual(
            self.verify(), self.envelope["payload"]
        )

    def test_wrong_environment(self):
        self.policy["expected_environment"] = "production"
        with self.assertRaises(ValueError):
            self.verify()

    def test_stale_checkpoint(self):
        self.policy["expected_sequence"] = 43
        with self.assertRaises(ValueError):
            self.verify()

    def test_unexpected_future_checkpoint(self):
        self.policy["expected_sequence"] = 41
        with self.assertRaises(ValueError):
            self.verify()

    def test_untrusted_root(self):
        self.policy["expected_root"] = "b" * 64
        with self.assertRaises(ValueError):
            self.verify()

    def test_revoked_ed25519(self):
        self.policy["revoked_key_ids"] = frozenset({
            ("Ed25519", "ed-01")
        })
        with self.assertRaises(ValueError):
            self.verify()

    def test_revoked_mldsa(self):
        self.policy["revoked_key_ids"] = frozenset({
            ("ML-DSA-65", "ml-01")
        })
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
