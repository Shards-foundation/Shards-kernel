import base64
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
)

from shards_kernel.distributed.pqc.checkpoint_v3 import (
    CheckpointSignatureError,
    CheckpointValidationError,
    verify_checkpoint,
)

from . import test_checkpoint_v3 as fixtures


class AdversarialTests(unittest.TestCase):

    def setUp(self):
        fixture = fixtures.HybridCheckpointTests()
        fixture.setUp()
        self.envelope = fixture.envelope
        self.trust = fixture.trust

    def verify(self):
        return verify_checkpoint(
            json.dumps(self.envelope), self.trust
        )

    def corrupt_signature(self, algorithm):
        raw = bytearray(base64.b64decode(
            self.envelope["signatures"][algorithm]
        ))
        raw[0] ^= 1
        self.envelope["signatures"][algorithm] = (
            base64.b64encode(raw).decode()
        )

    def test_valid_ed_invalid_ml(self):
        self.corrupt_signature("ML-DSA-65")
        with self.assertRaisesRegex(CheckpointSignatureError, "ML-DSA-65 verification failed"):
            self.verify()

    def test_valid_ml_invalid_ed(self):
        self.corrupt_signature("Ed25519")
        with self.assertRaisesRegex(CheckpointSignatureError, "Ed25519 verification failed"):
            self.verify()

    def test_wrong_ed_public_key(self):
        self.trust["Ed25519"] = (
            "ed-01",
            Ed25519PrivateKey.generate().public_key(),
        )
        with self.assertRaisesRegex(CheckpointSignatureError, "Ed25519 verification failed"):
            self.verify()

    def test_wrong_ml_public_key(self):
        self.trust["ML-DSA-65"] = (
            "ml-01",
            MLDSA65PrivateKey.generate().public_key(),
        )
        with self.assertRaisesRegex(CheckpointSignatureError, "ML-DSA-65 verification failed"):
            self.verify()

    def test_duplicate_field(self):
        raw = json.dumps(self.envelope)
        raw = '{"payload":null,' + raw[1:]
        with self.assertRaisesRegex(CheckpointValidationError, "Duplicate JSON key"):
            verify_checkpoint(raw, self.trust)

    def test_oversized_envelope(self):
        raw = json.dumps(self.envelope) + " " * 16384
        with self.assertRaisesRegex(CheckpointValidationError, "Envelope too large"):
            verify_checkpoint(raw, self.trust)

    def test_unknown_field(self):
        self.envelope["override"] = True
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid object fields"):
            self.verify()

    def test_transport_formatting(self):
        raw = json.dumps(self.envelope, indent=2)
        self.assertEqual(
            verify_checkpoint(raw, self.trust),
            self.envelope["payload"],
        )


if __name__ == "__main__":
    unittest.main()
