import base64
import json
import unittest
from unittest.mock import patch

from shards_kernel.distributed.pqc.checkpoint_authority import verify_authority_checkpoint
from shards_kernel.distributed.pqc.checkpoint_v3 import (
    MAX_ENVELOPE_BYTES,
    CheckpointValidationError,
    TrustConfigurationError,
    verify_checkpoint,
)

from . import test_checkpoint_continuity as fixtures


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

    def test_transport_requires_text_within_the_utf8_byte_budget(self):
        for value, message in (
            (self.raw.encode("utf-8"), "Expected JSON text"),
            ("é" * (MAX_ENVELOPE_BYTES // 2 + 1), "Envelope too large"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(CheckpointValidationError, message),
            ):
                verify_checkpoint(value, self.trust)

    def test_missing_hybrid_trust_and_invalid_key_identifier_encoding(self):
        with self.assertRaisesRegex(TrustConfigurationError, "Invalid trusted pair"):
            verify_checkpoint(self.raw, {"Ed25519": self.trust["Ed25519"]})

        self.envelope["protected"]["key_ids"]["Ed25519"] = "\ud800"
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid key identifier encoding"):
            verify_checkpoint(json.dumps(self.envelope), self.trust)

    def test_checkpoint_rejects_unknown_canonicalisation(self):
        self.envelope["protected"]["canonicalisation"] = "json"
        with self.assertRaisesRegex(CheckpointValidationError, "Unsupported canonicalisation"):
            verify_checkpoint(json.dumps(self.envelope), self.trust)

    def test_checkpoint_requires_text_signature(self):
        self.envelope["signatures"]["ML-DSA-65"] = None
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid signature encoding"):
            verify_checkpoint(json.dumps(self.envelope), self.trust)

    def test_invalid_external_policy_is_a_configuration_error(self):
        for field, value, message in (
            ("expected_environment", "\ud800", "Invalid environment encoding"),
            ("revoked_key_ids", frozenset({("unknown", "ed-01")}), "Invalid revocation entry"),
        ):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(TrustConfigurationError, message),
            ):
                verify_authority_checkpoint(self.raw, self.trust, **{**self.policy, field: value})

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
