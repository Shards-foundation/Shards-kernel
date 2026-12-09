import base64
import copy
import json
import unittest

import rfc8785

from shards_kernel.distributed.pqc import checkpoint_lifecycle_transition
from shards_kernel.distributed.pqc.checkpoint_lifecycle import LifecycleError
from shards_kernel.distributed.pqc.checkpoint_lifecycle_transition import (
    verify_policy_transition,
)

from . import test_checkpoint_lifecycle as fixtures


class TransitionTests(unittest.TestCase):

    def setUp(self):
        self.t = fixtures.LifecycleTests()
        self.t.setUp()

        self.previous = copy.deepcopy(self.t.payload)
        self.previous["revision"] = 0
        self.previous["previous_policy_digest"] = None
        self.previous["epochs"] = self.previous["epochs"][:1]

        self.candidate = copy.deepcopy(self.t.payload)

    def signed(self, payload):
        message = fixtures.DOMAIN + rfc8785.dumps(payload)

        return json.dumps({
            "payload": payload,
            "signatures": {
                alg: base64.b64encode(
                    self.t.gov[alg].sign(message)
                ).decode("ascii")
                for alg in fixtures.SUITE
            },
        })

    def successor(self):
        self.candidate = copy.deepcopy(self.previous)
        self.candidate["revision"] += 1
        self.candidate["previous_policy_digest"] = (
            fixtures.digest(self.previous)
        )

    def verify(self, head=42, old_pin=None, new_pin=None):
        return verify_policy_transition(
            self.signed(self.previous),
            self.signed(self.candidate),
            self.t.trust,
            expected_environment="pqc-test",
            trusted_previous_digest=(
                fixtures.digest(self.previous)
                if old_pin is None else old_pin
            ),
            expected_candidate_digest=(
                fixtures.digest(self.candidate)
                if new_pin is None else new_pin
            ),
            committed_sequence=head,
        )

    def test_valid_rotation(self):
        policy = self.verify()

        self.assertEqual(policy.revision, 1)
        self.assertEqual(len(policy.epochs), 2)
        self.assertEqual(
            policy.resolve(99)["Ed25519"][0],
            "old-Ed25519",
        )
        self.assertEqual(
            policy.resolve(100)["Ed25519"][0],
            "new-Ed25519",
        )

    def test_transition_reexports_the_original_exception_class(self):
        self.assertIs(checkpoint_lifecycle_transition.LifecycleError, LifecycleError)

    def test_valid_compromise_declaration(self):
        self.successor()
        self.candidate["compromised_epochs"] = [0]

        policy = self.verify()

        with self.assertRaisesRegex(LifecycleError, "Compromised signing epoch"):
            policy.resolve(42)

    def test_wrong_predecessor(self):
        self.candidate["previous_policy_digest"] = (
            "sha384:" + "f" * 96
        )

        with self.assertRaisesRegex(LifecycleError, "Policy predecessor mismatch"):
            self.verify()

    def test_skipped_revision(self):
        self.candidate["revision"] = 2

        with self.assertRaisesRegex(LifecycleError, "Policy revision must advance exactly once"):
            self.verify()

    def test_previous_pin_mismatch(self):
        with self.assertRaisesRegex(LifecycleError, "Lifecycle policy pin mismatch"):
            self.verify(old_pin="sha384:" + "f" * 96)

    def test_candidate_pin_mismatch(self):
        with self.assertRaisesRegex(LifecycleError, "Lifecycle policy pin mismatch"):
            self.verify(new_pin="sha384:" + "f" * 96)

    def test_rotation_at_committed_sequence(self):
        self.candidate["epochs"][1]["start_sequence"] = 42

        with self.assertRaisesRegex(LifecycleError, "Retroactive signing-key rotation"):
            self.verify()

    def test_rotation_before_committed_sequence(self):
        self.candidate["epochs"][1]["start_sequence"] = 41

        with self.assertRaisesRegex(LifecycleError, "Retroactive signing-key rotation"):
            self.verify()

    def test_historical_key_replacement(self):
        self.candidate["epochs"][0]["keys"] = (
            fixtures.public_record(
                fixtures.new_pair(), "replacement"
            )
        )

        with self.assertRaisesRegex(LifecycleError, "Historical epoch modification"):
            self.verify()

    def test_historical_boundary_rewrite(self):
        self.previous = copy.deepcopy(self.t.payload)
        self.successor()

        self.candidate["epochs"][1]["start_sequence"] = 101

        with self.assertRaisesRegex(LifecycleError, "Historical epoch modification"):
            self.verify()

    def test_historical_epoch_removal(self):
        self.previous = copy.deepcopy(self.t.payload)
        self.successor()

        self.candidate["epochs"].pop()

        with self.assertRaisesRegex(LifecycleError, "Invalid epoch count transition"):
            self.verify()

    def test_compromise_cannot_be_removed(self):
        self.previous["compromised_epochs"] = [0]

        self.candidate["previous_policy_digest"] = (
            fixtures.digest(self.previous)
        )

        with self.assertRaisesRegex(LifecycleError, "Compromise declaration rollback"):
            self.verify()

    def test_noop_revision_rejected(self):
        self.successor()

        with self.assertRaisesRegex(LifecycleError, "Policy transition has no lifecycle effect"):
            self.verify()

    def test_invalid_committed_sequence(self):
        with self.assertRaisesRegex(LifecycleError, "Invalid lifecycle integer"):
            self.verify(head=True)

    def test_multiple_new_epochs_rejected(self):
        self.candidate["epochs"].append({
            "epoch": 2,
            "start_sequence": 200,
            "keys": fixtures.public_record(
                fixtures.new_pair(), "third"
            ),
        })

        with self.assertRaisesRegex(LifecycleError, "Invalid epoch count transition"):
            self.verify()
