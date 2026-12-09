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

from shards_kernel.distributed.pqc.checkpoint_authority import verify_authority_checkpoint
from shards_kernel.distributed.pqc.checkpoint_v3 import (
    DOMAIN,
    CheckpointAuthorityError,
    CheckpointValidationError,
)


class ContinuityTests(unittest.TestCase):

    def setUp(self):
        self.ed = Ed25519PrivateKey.generate()
        self.ml = MLDSA65PrivateKey.generate()

        self.trust = {
            "Ed25519": ("ed-01", self.ed.public_key()),
            "ML-DSA-65": ("ml-01", self.ml.public_key()),
        }

        previous = self.make_checkpoint(
            41, "b" * 64, "sha384:" + "0" * 96
        )

        self.previous_digest = "sha384:" + hashlib.sha384(
            b"SHARDS-CHECKPOINT-LINK-V3\x00"
            + rfc8785.dumps(previous)
        ).hexdigest()

        self.envelope = self.make_checkpoint(
            42, "a" * 64, self.previous_digest
        )

    def make_checkpoint(self, sequence, root, previous):
        payload = {
            "environment": "pqc-test",
            "sequence": sequence,
            "root": root,
            "previous_digest": previous,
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

        message = DOMAIN + rfc8785.dumps(protected)

        return {
            "payload": payload,
            "protected": protected,
            "signatures": {
                "Ed25519": base64.b64encode(
                    self.ed.sign(message)
                ).decode(),
                "ML-DSA-65": base64.b64encode(
                    self.ml.sign(message)
                ).decode(),
            },
        }

    def verify(self, expected_previous):
        return verify_authority_checkpoint(
            json.dumps(self.envelope),
            self.trust,
            expected_environment="pqc-test",
            expected_sequence=42,
            expected_root="a" * 64,
            expected_previous_digest=expected_previous,
            revoked_key_ids=frozenset(),
        )

    def test_valid_link(self):
        self.assertEqual(
            self.verify(self.previous_digest),
            self.envelope["payload"],
        )

    def test_wrong_trusted_predecessor(self):
        with self.assertRaisesRegex(CheckpointAuthorityError, "Checkpoint continuity failure"):
            self.verify("sha384:" + "f" * 96)

    def test_signed_fork(self):
        self.envelope = self.make_checkpoint(
            42, "a" * 64, "sha384:" + "e" * 96
        )
        with self.assertRaisesRegex(CheckpointAuthorityError, "Checkpoint continuity failure"):
            self.verify(self.previous_digest)

    def test_tampered_link(self):
        self.envelope["payload"]["previous_digest"] = (
            "sha384:" + "d" * 96
        )
        with self.assertRaisesRegex(CheckpointValidationError, "Payload integrity failure"):
            self.verify(self.previous_digest)

    def test_missing_link(self):
        del self.envelope["payload"]["previous_digest"]
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid object fields"):
            self.verify(self.previous_digest)


if __name__ == "__main__":
    unittest.main()
