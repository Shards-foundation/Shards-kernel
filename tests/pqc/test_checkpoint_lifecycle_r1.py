import json
import sqlite3
import unittest
from unittest.mock import patch

from shards_kernel.distributed.pqc import checkpoint_lifecycle as lifecycle
from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError
from shards_kernel.distributed.pqc.checkpoint_lifecycle import LifecycleError
from shards_kernel.distributed.pqc.checkpoint_lifecycle_verify import (
    verify_lifecycle_checkpoint,
)

from . import test_checkpoint_lifecycle as policies
from . import test_checkpoint_lifecycle_rotation as rotation
from . import test_checkpoint_lifecycle_verify as verification


class R1StorageTests(unittest.TestCase):

    def setUp(self):
        self.t = rotation.RotationTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def assert_bounded_rejection(self, table, limit, message):
        original = sqlite3.connect
        observed = []

        def observe(cursor, row):
            for value in row:
                if type(value) is str:
                    observed.append(
                        len(value.encode("utf-8"))
                    )
            return row

        def connect(*args, **kwargs):
            conn = original(*args, **kwargs)
            conn.row_factory = observe
            return conn

        with patch(
            "shards_kernel.distributed.pqc.checkpoint_anchor.sqlite3.connect",
            side_effect=connect,
        ):
            with self.assertRaisesRegex(AnchorError, message):
                self.t.anchor.head()

        largest = max(observed, default=0)

        print(
            f"{table}: largest transferred value "
            f"{largest} bytes"
        )

        self.assertLessEqual(largest, limit)

    def test_checkpoint_read_bounded(self):
        self.t.t.mutate("UPDATE checkpoints SET envelope=?", ("x" * 32768,))
        self.assert_bounded_rejection("checkpoints", 16384, "Invalid stored checkpoint bounds")

    def test_policy_read_bounded(self):
        self.t.t.mutate("UPDATE lifecycle_policy SET envelope=?", ("x" * 300000,))
        self.assert_bounded_rejection("lifecycle_policy", 262144, "Invalid stored lifecycle bounds")

    def test_malformed_compare_token(self):
        class FalseComparison:
            def __ne__(self, other):
                return False

            def __eq__(self, other):
                return True

        initial = self.t.initial

        raw = self.t.t.f.checkpoint(
            100,
            "old",
            self.t.t.f.t.old,
            previous=initial.digest,
            root="b"*64,
        )

        with self.assertRaisesRegex(AnchorError, "Stale or conflicting authority head"):
            self.t.anchor.advance(
                raw,
                expected_head_digest=FalseComparison(),
                expected_sequence=100,
                expected_root="b"*64,
            )

        self.assertEqual(
            self.t.anchor.head(), initial
        )


class R1GovernanceTests(unittest.TestCase):

    def setUp(self):
        self.f = verification.LifecycleCheckpointTests()
        self.f.setUp()

    def check_mutation(self, wrapper):
        t = self.f.t
        replacement = policies.new_pair()

        mixed = {
            "Ed25519": t.gov["Ed25519"],
            "ML-DSA-65": replacement["ML-DSA-65"],
        }

        policy_raw = json.dumps(t.sign(mixed))
        pin = policies.digest(t.payload)

        trust = t.trust.copy()

        original_decode = lifecycle.decode_signature
        swapped = []

        def mutate(value, expected_size):
            result = original_decode(
                value, expected_size
            )

            if not swapped:
                trust["ML-DSA-65"] = (
                    t.trust["ML-DSA-65"][0],
                    replacement[
                        "ML-DSA-65"
                    ].public_key(),
                )
                swapped.append(True)

            return result

        def verify():
            if wrapper:
                raw = self.f.checkpoint(
                    100, "new", t.new
                )

                return verify_lifecycle_checkpoint(
                    raw,
                    policy_raw,
                    trust,
                    expected_environment="pqc-test",
                    expected_policy_digest=pin,
                    expected_sequence=100,
                    expected_root=self.f.root,
                    expected_previous_digest=
                        self.f.previous,
                )

            return lifecycle.verify_lifecycle_policy(
                policy_raw,
                trust,
                expected_environment="pqc-test",
                expected_policy_digest=pin,
            )

        # Control: the mixed policy is not valid under
        # the original, stable governance configuration.
        with self.assertRaises(LifecycleError):
            verify()

        with patch(
            "shards_kernel.distributed.pqc.checkpoint_lifecycle.decode_signature",
            side_effect=mutate,
        ):
            with self.assertRaises(LifecycleError):
                verify()

        self.assertTrue(swapped)

    def test_direct_governance_snapshot(self):
        self.check_mutation(False)

    def test_wrapper_governance_snapshot(self):
        self.check_mutation(True)
