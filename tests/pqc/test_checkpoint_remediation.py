import base64
import json
import unittest

import rfc8785

from shards_kernel.distributed.pqc.checkpoint_v3 import (
    DOMAIN,
    CheckpointValidationError,
    TrustConfigurationError,
    verify_checkpoint,
)

from . import test_checkpoint_continuity as fixtures


class RemediationTests(unittest.TestCase):

    def setUp(self):
        self.fixture = fixtures.ContinuityTests()
        self.fixture.setUp()
        self.envelope = self.fixture.envelope
        self.trust = self.fixture.trust

    def resign(self):
        message = DOMAIN + rfc8785.dumps(
            self.envelope["protected"]
        )

        for alg, key in (
            ("Ed25519", self.fixture.ed),
            ("ML-DSA-65", self.fixture.ml),
        ):
            self.envelope["signatures"][alg] = (
                base64.b64encode(key.sign(message)).decode()
            )

    def set_key_ids(self, supplied, trusted):
        self.envelope["protected"]["key_ids"]["Ed25519"] = supplied

        self.trust["Ed25519"] = (
            trusted,
            self.fixture.ed.public_key(),
        )

        self.resign()

    def verify(self):
        return verify_checkpoint(
            json.dumps(self.envelope),
            self.trust,
        )

    def test_valid_baseline(self):
        self.assertEqual(
            self.verify(), self.envelope["payload"]
        )

    def test_invalid_trusted_identifiers_with_valid_envelope(self):
        for invalid in (123, True, 1, "", "x" * 129):
            with self.subTest(invalid=invalid):
                self.set_key_ids("ed-01", invalid)
                with self.assertRaisesRegex(TrustConfigurationError, "Invalid key identifier"):
                    self.verify()

    def test_numeric_key_id(self):
        self.set_key_ids(123, "ed-01")
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid key identifier"):
            self.verify()

    def test_boolean_integer_confusion(self):
        self.set_key_ids(True, "ed-01")
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid key identifier"):
            self.verify()

    def test_empty_key_id(self):
        self.set_key_ids("", "ed-01")
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid key identifier"):
            self.verify()

    def test_oversized_key_id(self):
        self.set_key_ids("x" * 129, "ed-01")
        with self.assertRaisesRegex(CheckpointValidationError, "Invalid key identifier"):
            self.verify()

    def test_malformed_trusted_pair(self):
        self.trust["Ed25519"] = 5
        with self.assertRaisesRegex(TrustConfigurationError, "Invalid trusted key entry"):
            self.verify()
