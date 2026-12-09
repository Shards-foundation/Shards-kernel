import copy
import multiprocessing as mp
import os
import sqlite3
import unittest

from contextlib import closing
from unittest.mock import patch

from . import test_checkpoint_lifecycle as policies
from . import test_checkpoint_lifecycle_rotation as fixtures

from shards_kernel.distributed.pqc.checkpoint_anchor import AnchorError
from shards_kernel.distributed.pqc.checkpoint_lifecycle import (
    LifecycleError,
    verify_lifecycle_policy,
)
from shards_kernel.distributed.pqc.checkpoint_lifecycle_rotation import (
    RotatingLifecycleAnchor,
)


class LifecycleAdversarialTests(unittest.TestCase):

    def setUp(self):
        self.t = fixtures.RotationTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def test_distinct_policy_forks_across_processes(self):
        alternate = copy.deepcopy(self.t.new)
        alternate["epochs"][1]["start_sequence"] = 101

        ctx = mp.get_context("fork")
        barrier = ctx.Barrier(2)
        queue = ctx.Queue()

        def worker(policy):
            try:
                barrier.wait(timeout=5)
                receipt = self.t.rotate(policy)
                queue.put(("COMMITTED", receipt.policy_digest))
            except AnchorError as exc:
                queue.put(("REJECTED", str(exc)))
            except Exception as exc:
                queue.put(("ERROR", repr(exc)))

        processes = [
            ctx.Process(target=worker, args=(policy,))
            for policy in (self.t.new, alternate)
        ]

        try:
            for p in processes:
                p.start()

            results = [
                queue.get(timeout=10)
                for _ in processes
            ]

            for p in processes:
                p.join(5)
                self.assertEqual(p.exitcode, 0)

            self.assertEqual(
                sorted(r[0] for r in results),
                ["COMMITTED", "REJECTED"],
            )

            winner = next(
                r[1] for r in results
                if r[0] == "COMMITTED"
            )

            self.assertEqual(
                self.t.stored_digest(), winner
            )

        finally:
            for p in processes:
                if p.is_alive():
                    p.kill()
                    p.join(5)
            queue.close()

    def test_process_crash_during_policy_update(self):
        def worker():
            original = sqlite3.connect

            class CrashConnection(sqlite3.Connection):
                def execute(self, sql, *args, **kwargs):
                    result = super().execute(
                        sql, *args, **kwargs
                    )

                    if sql.strip().upper().startswith(
                        "UPDATE LIFECYCLE_POLICY"
                    ):
                        os._exit(73)

                    return result

            def connect(*args, **kwargs):
                kwargs["factory"] = CrashConnection
                return original(*args, **kwargs)

            with patch(
                "shards_kernel.distributed.pqc.checkpoint_anchor.sqlite3.connect",
                side_effect=connect,
            ):
                self.t.rotate()

        ctx = mp.get_context("fork")
        p = ctx.Process(target=worker)
        p.start()

        try:
            p.join(10)
            self.assertEqual(p.exitcode, 73)
        finally:
            if p.is_alive():
                p.kill()
                p.join(5)

        self.assertEqual(
            self.t.stored_digest(),
            policies.digest(self.t.old),
        )

        self.assertEqual(
            self.t.anchor.head(), self.t.initial
        )

        receipt = self.t.rotate()
        self.assertFalse(receipt.halted)

    def test_ambiguous_post_commit_failure(self):
        original = sqlite3.connect

        class AmbiguousCommit(sqlite3.Connection):
            def commit(self):
                super().commit()
                raise sqlite3.OperationalError(
                    "Injected failure after durable commit"
                )

        def connect(*args, **kwargs):
            kwargs["factory"] = AmbiguousCommit
            return original(*args, **kwargs)

        with patch(
            "shards_kernel.distributed.pqc.checkpoint_anchor.sqlite3.connect",
            side_effect=connect,
        ):
            with self.assertRaises(AnchorError):
                self.t.rotate()

        # Error does not establish that commitment failed.
        self.assertEqual(
            self.t.stored_digest(),
            policies.digest(self.t.new),
        )

        with self.assertRaises(AnchorError):
            self.t.anchor.head()

        self.assertEqual(
            self.t.open(self.t.new).head(),
            self.t.initial,
        )

    def test_restored_store_rejected_by_current_policy_pin(self):
        path = self.t.t.path

        with closing(sqlite3.connect(":memory:")) as backup:

            with closing(sqlite3.connect(path)) as conn:
                conn.backup(backup)

            self.t.rotate()

            with closing(sqlite3.connect(path)) as conn:
                backup.backup(conn)

        with self.assertRaises(AnchorError):
            self.t.open(self.t.new).head()

        # Documented limitation:
        # old store + old external pin remains acceptable.
        self.assertEqual(
            self.t.open(self.t.old).head(),
            self.t.initial,
        )

    def test_checkpoint_rollback_after_policy_rotation(self):
        self.t.rotate()
        anchor = self.t.open(self.t.new)
        path = self.t.t.path

        with closing(sqlite3.connect(":memory:")) as backup:

            with closing(sqlite3.connect(path)) as conn:
                conn.backup(backup)

            committed = self.t.t.advance(anchor)

            with closing(sqlite3.connect(path)) as conn:
                backup.backup(conn)

        pinned = RotatingLifecycleAnchor(
            path,
            policy_raw=self.t.t.signed_policy(self.t.new),
            governance_pair=self.t.t.f.t.trust,
            environment="pqc-test",
            expected_policy_digest=policies.digest(self.t.new),
            bootstrap_digest=self.t.t.pin,
            trusted_watermark=committed,
        )

        with self.assertRaises(AnchorError):
            pinned.head()

    def test_compromise_update_cannot_delete_history(self):
        self.t.new["compromised_epochs"] = [0]

        self.t.t.mutate("""
            CREATE TRIGGER erase_on_compromise
            AFTER UPDATE ON lifecycle_policy
            BEGIN DELETE FROM checkpoints; END
        """)

        with self.assertRaises(AnchorError):
            self.t.rotate()

        self.assertEqual(
            self.t.anchor.head(), self.t.initial
        )

        self.assertEqual(
            self.t.stored_digest(),
            policies.digest(self.t.old),
        )

    def test_successive_rotations_preserve_three_epochs(self):
        self.t.rotate()
        anchor = self.t.open(self.t.new)
        committed = self.t.t.advance(anchor)

        third_pair = policies.new_pair()
        third = copy.deepcopy(self.t.new)

        third["revision"] = 2
        third["previous_policy_digest"] = (
            policies.digest(self.t.new)
        )

        third["epochs"].append({
            "epoch": 2,
            "start_sequence": 101,
            "keys": policies.public_record(
                third_pair, "third"
            ),
        })

        receipt = anchor.advance_policy(
            self.t.t.signed_policy(third),
            expected_head_digest=committed.digest,
            expected_previous_policy_digest=
                policies.digest(self.t.new),
            expected_candidate_digest=
                policies.digest(third),
        )

        self.assertFalse(receipt.halted)
        self.assertEqual(receipt.revision, 2)

        reopened = self.t.open(third)

        raw = self.t.t.f.checkpoint(
            101, "third", third_pair,
            previous=committed.digest,
            root="c"*64,
        )

        final = reopened.advance(
            raw,
            expected_head_digest=committed.digest,
            expected_sequence=101,
            expected_root="c"*64,
        )

        self.assertEqual(final.sequence, 101)
        self.assertEqual(self.t.open(third).head(), final)

        with closing(sqlite3.connect(self.t.t.path)) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM checkpoints"
            ).fetchone()[0]

        self.assertEqual(count, 3)

    def test_malformed_governance_policy_inputs(self):
        for raw in (
            None,
            b"{}",
            '{"payload":{},"payload":{}}',
            '{"payload":"\\ud800"}',
            "[" * 1500 + "]" * 1500,
            " " * 262145,
            '{"revision":NaN}',
            '{"revision":1.5}',
        ):
            with self.subTest(input_type=type(raw).__name__):
                with self.assertRaises(LifecycleError):
                    verify_lifecycle_policy(
                        raw,
                        self.t.t.f.t.trust,
                        expected_environment="pqc-test",
                        expected_policy_digest=
                            policies.digest(self.t.new),
                    )
