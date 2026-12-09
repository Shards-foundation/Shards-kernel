import base64
import json
import subprocess
import sys
import unittest

import rfc8785

from shards_kernel.distributed.pqc.checkpoint_authority import verify_authority_checkpoint
from shards_kernel.distributed.pqc.checkpoint_v3 import (
    CheckpointAuthorityError,
    CheckpointSignatureError,
    CheckpointValidationError,
    TrustConfigurationError,
    verify_checkpoint,
)

from . import test_checkpoint_continuity as fixtures


class ExtendedTests(unittest.TestCase):

    def setUp(self):
        self.fixture = fixtures.ContinuityTests()
        self.fixture.setUp()
        self.envelope = self.fixture.envelope
        self.trust = self.fixture.trust

        self.policy = {
            "expected_environment": "pqc-test",
            "expected_sequence": 42,
            "expected_root": "a" * 64,
            "expected_previous_digest": self.fixture.previous_digest,
            "revoked_key_ids": frozenset(),
        }

    def verify(self):
        return verify_checkpoint(
            json.dumps(self.envelope), self.trust
        )

    def authority(self):
        return verify_authority_checkpoint(
            json.dumps(self.envelope),
            self.trust,
            **self.policy,
        )

    def test_signature_lengths(self):
        for alg in ("Ed25519", "ML-DSA-65"):
            with self.subTest(algorithm=alg):
                original = self.envelope["signatures"][alg]
                self.envelope["signatures"][alg] = "AAAA"

                with self.assertRaisesRegex(
                    CheckpointValidationError,
                    "Invalid signature length",
                ):
                    self.verify()

                self.envelope["signatures"][alg] = original

    def test_noncanonical_base64(self):
        alphabet = (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "abcdefghijklmnopqrstuvwxyz"
            "0123456789+/"
        )

        original = self.envelope["signatures"]["Ed25519"]
        self.assertTrue(original.endswith("=="))

        index = alphabet.index(original[-3])
        self.assertEqual(index % 16, 0)

        alternate = original[:-3] + alphabet[index + 1] + "=="

        self.assertNotEqual(original, alternate)
        self.assertEqual(
            base64.b64decode(original),
            base64.b64decode(alternate),
        )

        self.envelope["signatures"]["Ed25519"] = alternate

        with self.assertRaisesRegex(
            CheckpointValidationError,
            "Non-canonical base64",
        ):
            self.verify()

    def test_invalid_base64(self):
        self.envelope["signatures"]["Ed25519"] = "!!!!"

        with self.assertRaisesRegex(
            CheckpointValidationError,
            "Invalid base64 encoding",
        ):
            self.verify()

    def test_numeric_boundaries(self):
        for sequence in (0, 2**53 - 1):
            with self.subTest(sequence=sequence):
                self.envelope = self.fixture.make_checkpoint(sequence, "a" * 64, self.fixture.previous_digest)
                self.assertEqual(self.verify()["sequence"], sequence)

        for value, error in (
            (True, "Invalid sequence"),
            (-1, "Invalid sequence"),
            (9007199254740992, "Invalid sequence"),
            (1.0, "Unsupported numeric value"),
            (float("nan"), "Unsupported numeric value"),
            (float("inf"), "Unsupported numeric value"),
        ):
            with self.subTest(value=value):
                self.envelope["payload"]["sequence"] = value

                with self.assertRaisesRegex(
                    CheckpointValidationError, error
                ):
                    self.verify()

    def test_payload_field_formats(self):
        for field, value, error in (
            ("environment", "", "Invalid environment"),
            ("root", "z" * 64, "Invalid checkpoint root"),
            ("previous_digest", "invalid",
             "Invalid predecessor digest"),
        ):
            with self.subTest(field=field):
                original = self.envelope["payload"][field]
                self.envelope["payload"][field] = value

                with self.assertRaisesRegex(
                    CheckpointValidationError, error
                ):
                    self.verify()

                self.envelope["payload"][field] = original

    def test_trust_entry_shapes(self):
        for entry in (
            None,
            (),
            ("ed-01",),
            ["ed-01", self.fixture.ed.public_key()],
            ("ed-01", self.fixture.ml.public_key()),
        ):
            with self.subTest(entry_type=type(entry).__name__):
                self.trust["Ed25519"] = entry

                with self.assertRaises(TrustConfigurationError):
                    self.verify()

    def test_policy_validation(self):
        for field, value in (
            ("expected_sequence", True),
            ("expected_environment", ""),
            ("expected_root", "invalid"),
            ("expected_previous_digest", "invalid"),
            ("revoked_key_ids", set()),
            ("revoked_key_ids", frozenset({("Ed25519", 123)})),
        ):
            with self.subTest(field=field):
                original = self.policy[field]
                self.policy[field] = value

                with self.assertRaises(TrustConfigurationError):
                    self.authority()

                self.policy[field] = original

    def test_wrong_signature_domain(self):
        message = (
            b"WRONG-DOMAIN\x00"
            + rfc8785.dumps(self.envelope["protected"])
        )

        for alg, key in (
            ("Ed25519", self.fixture.ed),
            ("ML-DSA-65", self.fixture.ml),
        ):
            self.envelope["signatures"][alg] = (
                base64.b64encode(key.sign(message)).decode()
            )

        with self.assertRaises(CheckpointSignatureError):
            self.verify()

    def test_stateless_repeat_verification(self):
        first = self.authority()
        second = self.authority()
        self.assertEqual(first, second)

    def test_caller_supplied_predecessor_boundary(self):
        arbitrary = "sha384:" + "f" * 96

        self.envelope = self.fixture.make_checkpoint(
            42, "a" * 64, arbitrary
        )

        with self.assertRaises(CheckpointAuthorityError):
            self.authority()

        # Documents the external trust assumption.
        # This does not demonstrate predecessor authenticity.
        self.policy["expected_previous_digest"] = arbitrary

        self.assertEqual(
            self.authority(), self.envelope["payload"]
        )

    def test_missing_dependencies_fail_closed(self):
        probe = """\
import sys
sys.modules[sys.argv[1]] = None
import shards_kernel.distributed.pqc.checkpoint_link
"""
        for module in (
            "rfc8785",
            "cryptography.hazmat.primitives.asymmetric.mldsa",
        ):
            with self.subTest(module=module):
                result = subprocess.run(
                    [
                        sys.executable, "-B", "-c",
                        probe,
                        module,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )

                self.assertNotEqual(result.returncode, 0)
                self.assertIn("ModuleNotFoundError", result.stderr)
                self.assertIn(module, result.stderr)
