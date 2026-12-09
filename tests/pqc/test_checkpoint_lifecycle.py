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

from shards_kernel.distributed.pqc.checkpoint_lifecycle import (
    LifecycleError,
    verify_lifecycle_policy,
)

SUITE = ("Ed25519", "ML-DSA-65")

DOMAIN = b"SHARDS-KEY-LIFECYCLE-V1\x00"
PIN_DOMAIN = b"SHARDS-KEY-LIFECYCLE-PIN-V1\x00"


def new_pair():
    return {
        "Ed25519": Ed25519PrivateKey.generate(),
        "ML-DSA-65": MLDSA65PrivateKey.generate(),
    }


def public_record(pair, prefix):
    return {
        alg: {
            "id": prefix + "-" + alg,
            "public_key": base64.b64encode(
                pair[alg].public_key().public_bytes_raw()
            ).decode("ascii"),
        }
        for alg in SUITE
    }


def digest(payload):
    return "sha384:" + hashlib.sha384(
        PIN_DOMAIN + rfc8785.dumps(payload)
    ).hexdigest()


class LifecycleTests(unittest.TestCase):

    def setUp(self):
        self.gov = new_pair()
        self.old = new_pair()
        self.new = new_pair()

        self.trust = {
            alg: (
                "gov-" + alg,
                self.gov[alg].public_key(),
            )
            for alg in SUITE
        }

        self.payload = {
            "schema": "shards.key-lifecycle.v1",
            "environment": "pqc-test",
            "revision": 0,
            "previous_policy_digest": None,
            "governance_key_ids": {
                alg: "gov-" + alg for alg in SUITE
            },
            "epochs": [
                {
                    "epoch": 0,
                    "start_sequence": 0,
                    "keys": public_record(self.old, "old"),
                }
            ],
            "compromised_epochs": [],
        }

        previous = digest(self.payload)

        self.payload["revision"] = 1
        self.payload["previous_policy_digest"] = previous

        self.payload["epochs"].append({
            "epoch": 1,
            "start_sequence": 100,
            "keys": public_record(self.new, "new"),
        })

    def sign(self, pair=None):
        pair = self.gov if pair is None else pair

        message = DOMAIN + rfc8785.dumps(self.payload)

        return {
            "payload": self.payload,
            "signatures": {
                alg: base64.b64encode(
                    pair[alg].sign(message)
                ).decode("ascii")
                for alg in SUITE
            },
        }

    def verify(self, envelope=None, pin=None, env="pqc-test"):
        if envelope is None:
            envelope = self.sign()

        return verify_lifecycle_policy(
            json.dumps(envelope),
            self.trust,
            expected_environment=env,
            expected_policy_digest=(
                digest(self.payload) if pin is None else pin
            ),
        )

    def test_authenticated_policy(self):
        policy = self.verify()
        self.assertEqual(policy.digest, digest(self.payload))
        self.assertEqual(policy.revision, 1)

    def test_historical_and_active_epoch_selection(self):
        policy = self.verify()

        for sequence, prefix, pair in (
            (0, "old", self.old),
            (99, "old", self.old),
            (100, "new", self.new),
            (150, "new", self.new),
        ):
            resolved = policy.resolve(sequence)

            for alg in SUITE:
                self.assertEqual(
                    resolved[alg][0], prefix + "-" + alg
                )
                self.assertEqual(
                    resolved[alg][1].public_bytes_raw(),
                    pair[alg].public_key().public_bytes_raw(),
                )

    def test_both_governance_signatures_required(self):
        envelope = self.sign()
        del envelope["signatures"]["ML-DSA-65"]

        with self.assertRaises(LifecycleError):
            self.verify(envelope)

    def test_checkpoint_keys_cannot_authorise_policy(self):
        with self.assertRaises(LifecycleError):
            self.verify(self.sign(self.new))

    def test_invalid_governance_signature(self):
        envelope = self.sign()

        signature = bytearray(base64.b64decode(
            envelope["signatures"]["Ed25519"]
        ))
        signature[0] ^= 1

        envelope["signatures"]["Ed25519"] = (
            base64.b64encode(signature).decode("ascii")
        )

        with self.assertRaises(LifecycleError):
            self.verify(envelope)

    def test_signed_policy_with_wrong_pin_rejected(self):
        with self.assertRaises(LifecycleError):
            self.verify(pin="sha384:" + "f" * 96)

    def test_environment_binding(self):
        with self.assertRaises(LifecycleError):
            self.verify(env="other-environment")

    def test_duplicate_epoch_rejected(self):
        self.payload["epochs"][1]["epoch"] = 0

        with self.assertRaises(LifecycleError):
            self.verify()

    def test_nonincreasing_boundary_rejected(self):
        self.payload["epochs"][1]["start_sequence"] = 0

        with self.assertRaises(LifecycleError):
            self.verify()

    def test_duplicate_key_id_rejected(self):
        self.payload["epochs"][1]["keys"]["Ed25519"]["id"] = (
            "old-Ed25519"
        )

        with self.assertRaises(LifecycleError):
            self.verify()

    def test_reused_key_material_rejected(self):
        epochs = self.payload["epochs"]

        epochs[1]["keys"]["Ed25519"]["public_key"] = (
            epochs[0]["keys"]["Ed25519"]["public_key"]
        )

        with self.assertRaises(LifecycleError):
            self.verify()

    def test_governance_key_reuse_rejected(self):
        self.payload["epochs"][1]["keys"] = public_record(
            self.gov, "different-id"
        )

        with self.assertRaises(LifecycleError):
            self.verify()

    def test_compromised_epoch_fails_closed(self):
        self.payload["compromised_epochs"] = [0]

        policy = self.verify()

        with self.assertRaises(LifecycleError):
            policy.resolve(99)

        self.assertEqual(
            policy.resolve(100)["Ed25519"][0],
            "new-Ed25519",
        )

    def test_invalid_sequence_rejected(self):
        policy = self.verify()

        for sequence in (True, -1, "100", 2**53):
            with self.subTest(sequence=sequence):
                with self.assertRaises(LifecycleError):
                    policy.resolve(sequence)

    def test_resolved_mapping_is_defensive_copy(self):
        policy = self.verify()

        resolved = policy.resolve(100)
        resolved.clear()

        self.assertEqual(
            policy.resolve(100)["Ed25519"][0],
            "new-Ed25519",
        )
