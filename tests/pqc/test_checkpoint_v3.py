import base64
import hashlib
import json
import unittest

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
)

from shards_kernel.distributed.pqc.checkpoint_v3 import CheckpointValidationError, verify_checkpoint


class HybridCheckpointTests(unittest.TestCase):

    def setUp(self):
        ed = Ed25519PrivateKey.generate()
        ml = MLDSA65PrivateKey.generate()

        self.trust = {
            "Ed25519": ("ed-01", ed.public_key()),
            "ML-DSA-65": ("ml-01", ml.public_key()),
        }

        payload = {
            "environment": "pqc-test",
            "sequence": 42,
            "root": "a" * 64,
            "previous_digest": "sha384:" + "b" * 96,
        }

        protected = {
            "schema": "shards.checkpoint.v3",
            "canonicalisation": "rfc8785",
            "required_signatures": ["Ed25519", "ML-DSA-65"],
            "key_ids": {
                "Ed25519": "ed-01",
                "ML-DSA-65": "ml-01",
            },
            "payload_digest": "sha384:" + hashlib.sha384(
                rfc8785.dumps(payload)
            ).hexdigest(),
        }

        message = (
            b"SHARDS-CHECKPOINT-V3\x00"
            + rfc8785.dumps(protected)
        )

        self.envelope = {
            "payload": payload,
            "protected": protected,
            "signatures": {
                "Ed25519": base64.b64encode(
                    ed.sign(message)
                ).decode(),
                "ML-DSA-65": base64.b64encode(
                    ml.sign(message)
                ).decode(),
            },
        }

    def verify(self):
        return verify_checkpoint(
            json.dumps(self.envelope),
            self.trust,
        )

    def test_valid_hybrid(self):
        self.assertEqual(
            self.verify(), self.envelope["payload"]
        )

    def test_missing_mldsa(self):
        del self.envelope["signatures"]["ML-DSA-65"]
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid object fields"):
            self.verify()

    def test_missing_ed25519(self):
        del self.envelope["signatures"]["Ed25519"]
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid object fields"):
            self.verify()

    def test_payload_tampering(self):
        self.envelope["payload"]["sequence"] = 43
        with self.assertRaisesRegex(CheckpointValidationError, "Payload integrity failure"):
            self.verify()

    def test_schema_downgrade(self):
        self.envelope["protected"]["schema"] = (
            "shards.checkpoint.v2"
        )
        with self.assertRaisesRegex(CheckpointValidationError, "Unsupported checkpoint schema"):
            self.verify()

    def test_policy_tampering(self):
        self.envelope["protected"]["required_signatures"] = [
            "Ed25519"
        ]
        with self.assertRaisesRegex(CheckpointValidationError, "Hybrid policy violation"):
            self.verify()

    def test_key_substitution(self):
        self.envelope["protected"]["key_ids"]["Ed25519"] = (
            "unknown-key"
        )
        with self.assertRaisesRegex(CheckpointValidationError, "Untrusted key identifier"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
