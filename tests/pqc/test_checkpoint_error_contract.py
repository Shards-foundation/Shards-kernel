import unittest
import json
import base64
from unittest.mock import patch

from . import test_checkpoint_continuity as fixtures

from shards_kernel.distributed.pqc.checkpoint_v3 import verify_checkpoint
from shards_kernel.distributed.pqc.checkpoint_authority import verify_authority_checkpoint


class ErrorContractTests(unittest.TestCase):

    def setUp(self):
        fixture = fixtures.ContinuityTests()
        fixture.setUp()

        self.envelope = fixture.envelope
        self.trust = fixture.trust
        self.raw = json.dumps(self.envelope)

        self.policy = {
            "expected_environment": "pqc-test",
            "expected_sequence": 42,
            "expected_root": "a" * 64,
            "expected_previous_digest": fixture.previous_digest,
            "revoked_key_ids": frozenset(),
        }

    def expect_error(self, category, operation):
        with self.assertRaises(ValueError) as ctx:
            operation()

        self.assertEqual(
            type(ctx.exception).__name__, category
        )

    def test_raw_surrogate(self):
        raw = self.raw.replace("pqc-test", "\ud800")
        self.expect_error(
            "CheckpointValidationError",
            lambda: verify_checkpoint(raw, self.trust),
        )

    def test_escaped_surrogate(self):
        raw = self.raw.replace("pqc-test", r"\ud800")
        self.expect_error(
            "CheckpointValidationError",
            lambda: verify_checkpoint(raw, self.trust),
        )

    def test_malformed_json(self):
        self.expect_error(
            "CheckpointValidationError",
            lambda: verify_checkpoint("{", self.trust),
        )

    def test_invalid_trust(self):
        self.trust["Ed25519"] = 5
        self.expect_error(
            "TrustConfigurationError",
            lambda: verify_checkpoint(self.raw, self.trust),
        )

    def test_invalid_signature(self):
        sig = bytearray(base64.b64decode(
            self.envelope["signatures"]["Ed25519"]
        ))
        sig[0] ^= 1
        self.envelope["signatures"]["Ed25519"] = (
            base64.b64encode(sig).decode()
        )

        self.expect_error(
            "CheckpointSignatureError",
            lambda: verify_checkpoint(
                json.dumps(self.envelope), self.trust
            ),
        )

    def test_invalid_authority(self):
        self.policy["expected_root"] = "f" * 64
        self.expect_error(
            "CheckpointAuthorityError",
            lambda: verify_authority_checkpoint(
                self.raw, self.trust, **self.policy
            ),
        )

    def test_missing_policy(self):
        del self.policy["expected_root"]
        self.expect_error(
            "TrustConfigurationError",
            lambda: verify_authority_checkpoint(
                self.raw, self.trust, **self.policy
            ),
        )

    def test_extra_policy(self):
        self.policy["override"] = True
        self.expect_error(
            "TrustConfigurationError",
            lambda: verify_authority_checkpoint(
                self.raw, self.trust, **self.policy
            ),
        )

    def test_revocation_before_crypto(self):
        self.policy["revoked_key_ids"] = frozenset({
            ("ML-DSA-65", "ml-01")
        })

        with patch(
            "shards_kernel.distributed.pqc.checkpoint_authority.verify_checkpoint",
            side_effect=AssertionError(
                "Crypto invoked for revoked signer"
            ),
        ):
            self.expect_error(
                "CheckpointAuthorityError",
                lambda: verify_authority_checkpoint(
                    self.raw, self.trust, **self.policy
                ),
            )
