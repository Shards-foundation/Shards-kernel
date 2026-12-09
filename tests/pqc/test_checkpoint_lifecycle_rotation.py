import copy
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch

from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError
from shards_kernel.distributed.pqc.checkpoint_lifecycle_rotation import (
    RotatingLifecycleAnchor,
)

from . import test_checkpoint_lifecycle as policies
from . import test_checkpoint_lifecycle_anchor as fixtures


class RotationTests(unittest.TestCase):

    def setUp(self):
        self.t = fixtures.LifecycleAnchorTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

        self.old = copy.deepcopy(self.t.policy)
        self.old["revision"] = 0
        self.old["previous_policy_digest"] = None
        self.old["epochs"] = self.old["epochs"][:1]

        self.new = copy.deepcopy(self.t.policy)

        self.anchor = self.open(self.old)
        self.t.bootstrap(self.anchor)
        self.initial = self.anchor.head()

    def open(self, policy):
        return RotatingLifecycleAnchor(
            self.t.path,
            policy_raw=self.t.signed_policy(policy),
            governance_pair=self.t.f.t.trust,
            environment="pqc-test",
            expected_policy_digest=policies.digest(policy),
            bootstrap_digest=self.t.pin,
        )

    def rotate(self, policy=None, **overrides):
        policy = self.new if policy is None else policy

        args = {
            "expected_head_digest": self.initial.digest,
            "expected_previous_policy_digest":
                policies.digest(self.old),
            "expected_candidate_digest":
                policies.digest(policy),
        }

        args.update(overrides)

        return self.anchor.advance_policy(
            self.t.signed_policy(policy),
            **args,
        )

    def stored_digest(self):
        with closing(sqlite3.connect(self.t.path)) as c:
            return c.execute(
                "SELECT digest FROM lifecycle_policy"
            ).fetchone()[0]

    def advance_old(self):
        raw = self.t.f.checkpoint(
            100, "old", self.t.f.t.old,
            previous=self.initial.digest,
            root="b"*64,
        )

        return self.anchor.advance(
            raw,
            expected_head_digest=self.initial.digest,
            expected_sequence=100,
            expected_root="b"*64,
        )

    def test_rotation_persists_and_reopens(self):
        receipt = self.rotate()

        self.assertFalse(receipt.halted)
        self.assertEqual(receipt.revision, 1)
        self.assertEqual(
            receipt.policy_digest,
            policies.digest(self.new),
        )

        reopened = self.open(self.new)
        self.assertEqual(reopened.head(), self.initial)

        committed = self.t.advance(reopened)

        self.assertEqual(committed.sequence, 100)
        self.assertEqual(
            self.open(self.new).head(), committed
        )

    def test_stale_handle_rejected(self):
        self.rotate()

        with self.assertRaises(AnchorError):
            self.anchor.head()

        with self.assertRaises(AnchorError):
            self.advance_old()

    def test_stale_checkpoint_head_rejected(self):
        with self.assertRaises(AnchorError):
            self.rotate(
                expected_head_digest="sha384:"+"f"*96
            )

        self.assertEqual(self.anchor.head(), self.initial)

    def test_wrong_previous_policy_pin(self):
        with self.assertRaises(AnchorError):
            self.rotate(
                expected_previous_policy_digest=
                    "sha384:"+"f"*96
            )

        self.assertEqual(
            self.stored_digest(), policies.digest(self.old)
        )

    def test_wrong_candidate_policy_pin(self):
        with self.assertRaises(AnchorError):
            self.rotate(
                expected_candidate_digest="sha384:"+"f"*96
            )

        self.assertEqual(self.anchor.head(), self.initial)

    def test_retroactive_rotation_rejected(self):
        self.new["epochs"][1]["start_sequence"] = 99

        with self.assertRaises(AnchorError):
            self.rotate()

        self.assertEqual(self.anchor.head(), self.initial)

    def test_concurrent_policy_forks(self):
        alternate = copy.deepcopy(self.new)
        alternate["epochs"][1]["start_sequence"] = 101

        barrier = threading.Barrier(2)

        def worker(policy):
            barrier.wait(timeout=5)

            try:
                return self.rotate(policy)
            except AnchorError as exc:
                self.assertEqual(str(exc), "Persisted lifecycle policy mismatch")
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(
                pool.map(worker, (self.new, alternate))
            )

        winners = [r for r in results if r is not None]

        self.assertEqual(len(winners), 1)

        self.assertEqual(
            self.stored_digest(),
            winners[0].policy_digest,
        )

    def test_ignored_policy_update_rolled_back(self):
        self.t.mutate("""
            CREATE TRIGGER ignore_policy
            BEFORE UPDATE ON lifecycle_policy
            BEGIN SELECT RAISE(IGNORE); END
        """)

        with self.assertRaises(AnchorError):
            self.rotate()

        self.assertEqual(self.anchor.head(), self.initial)

    def test_policy_update_history_deletion_rolled_back(self):
        self.t.mutate("""
            CREATE TRIGGER erase_history
            AFTER UPDATE ON lifecycle_policy
            BEGIN DELETE FROM checkpoints; END
        """)

        with self.assertRaises(AnchorError):
            self.rotate()

        self.assertEqual(self.anchor.head(), self.initial)

    def test_commit_failure_preserves_old_policy(self):
        original = sqlite3.connect

        class FailedCommit(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError(
                    "Injected policy commit failure"
                )

        def connect(*args, **kwargs):
            kwargs["factory"] = FailedCommit
            return original(*args, **kwargs)

        with patch(
            "shards_kernel.distributed.pqc.checkpoint_anchor.sqlite3.connect",
            side_effect=connect,
        ):
            with self.assertRaises(AnchorError):
                self.rotate()

        self.assertEqual(self.anchor.head(), self.initial)
        self.assertEqual(
            self.stored_digest(), policies.digest(self.old)
        )

    def test_compromise_persists_and_halts(self):
        self.new["compromised_epochs"] = [0]

        receipt = self.rotate()

        self.assertTrue(receipt.halted)
        self.assertEqual(
            self.stored_digest(), policies.digest(self.new)
        )

        reopened = self.open(self.new)

        with self.assertRaises(AnchorError):
            reopened.head()

        with self.assertRaises(AnchorError):
            reopened.verify_primary(
                sequence=99, root=self.t.f.root
            )

        with self.assertRaises(AnchorError):
            self.anchor.head()

    def test_future_compromise_blocks_future_checkpoint(self):
        self.new["compromised_epochs"] = [1]

        receipt = self.rotate()
        self.assertFalse(receipt.halted)

        reopened = self.open(self.new)

        self.assertEqual(reopened.head(), self.initial)

        with self.assertRaises(AnchorError):
            self.t.advance(reopened)

        self.assertEqual(reopened.head(), self.initial)

    def test_checkpoint_and_policy_race(self):
        barrier = threading.Barrier(2)

        def worker(item):
            name, action = item
            barrier.wait(timeout=5)

            try:
                return name, action()
            except AnchorError as exc:
                expected = (
                    "Stale checkpoint authority head" if name == "policy"
                    else "Persisted lifecycle policy mismatch"
                )
                self.assertEqual(str(exc), expected)
                return name, None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = dict(pool.map(worker, (
                ("policy", self.rotate),
                ("checkpoint", self.advance_old),
            )))

        self.assertEqual(
            sum(v is not None for v in results.values()),
            1,
        )

        if results["policy"] is not None:
            self.assertEqual(
                self.open(self.new).head(), self.initial
            )
        else:
            self.assertEqual(
                self.open(self.old).head().sequence, 100
            )
