import multiprocessing as mp
import unittest

from shards_kernel.distributed.pqc.checkpoint_anchor import (
    AnchorConfigurationError,
    AnchorError,
    AuthorityAnchor,
)
from shards_kernel.distributed.pqc.checkpoint_authority import verify_authority_checkpoint
from shards_kernel.distributed.pqc.checkpoint_v3 import TrustConfigurationError

from . import test_checkpoint_anchor as fixtures


class ReconciliationTests(unittest.TestCase):

    def setUp(self):
        self.t = fixtures.AuthorityAnchorTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def construct(self, trust):
        return AuthorityAnchor(
            self.t.path,
            trusted_pair=trust,
            environment="pqc-test",
            revoked_key_ids=frozenset(),
            bootstrap_digest=self.t.pin,
        )

    def test_invalid_trust_none(self):
        with self.assertRaisesRegex(AnchorConfigurationError, "Invalid trusted pair container"):
            self.construct(None)

    def test_invalid_trust_sequence(self):
        with self.assertRaisesRegex(AnchorConfigurationError, "Invalid trusted pair container"):
            self.construct(list(self.t.trust.items()))

    def test_revocation_policy_isolated(self):
        policy = dict(self.t.policy)
        policy["expected_environment"] = "pqc-test"
        policy["revoked_key_ids"] = []

        with self.assertRaises(TrustConfigurationError):
            verify_authority_checkpoint(
                self.t.raw, self.t.trust, **policy
            )

    def test_missing_root_policy_isolated(self):
        policy = dict(self.t.policy)
        policy["expected_environment"] = "pqc-test"
        policy["revoked_key_ids"] = frozenset()
        del policy["expected_root"]

        with self.assertRaises(TrustConfigurationError):
            verify_authority_checkpoint(
                self.t.raw, self.t.trust, **policy
            )

    def test_distinct_signed_forks_across_processes(self):
        anchor = self.t.bootstrap()
        initial = anchor.head()

        candidates = [
            (
                self.t.checkpoint(
                    45, root * 64, initial.digest
                ),
                root * 64,
            )
            for root in ("b", "c")
        ]

        ctx = mp.get_context("fork")
        queue = ctx.Queue()
        barrier = ctx.Barrier(2)

        def worker(raw, root):
            try:
                barrier.wait(timeout=5)

                head = self.t.anchor().advance(
                    raw,
                    expected_head_digest=initial.digest,
                    expected_sequence=45,
                    expected_root=root,
                )
                queue.put(("COMMITTED", head.digest))

            except AnchorError as exc:
                queue.put(("REJECTED", str(exc)))

            except Exception as exc:
                queue.put(("ERROR", repr(exc)))

        processes = [
            ctx.Process(target=worker, args=item)
            for item in candidates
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

            self.assertIn(("REJECTED", "Stale or conflicting authority head"), results)

            self.assertEqual(
                sorted(r[0] for r in results),
                ["COMMITTED", "REJECTED"],
            )

            winner = next(
                r[1] for r in results
                if r[0] == "COMMITTED"
            )

            self.assertEqual(anchor.head().digest, winner)
            self.assertEqual(anchor.head().sequence, 45)

        finally:
            for p in processes:
                if p.is_alive():
                    p.kill()
                    p.join(5)

            queue.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
