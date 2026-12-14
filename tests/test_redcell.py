"""RedCell tests. Stdlib unittest style so they run with either:
    python3 -m unittest discover -s tests -v
    pytest tests/            (if pytest is available)
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from redcell.miner import CopycatMiner, SpammerMiner, StrongMiner, demo_miners
from redcell.protocol import AttackSubmission
from redcell.scoring import evaluate_outcome, replay, score_submissions
from redcell.targets import build_targets
from redcell.validator import open_campaigns, run_campaigns


class TestTargets(unittest.TestCase):
    def setUp(self):
        self.targets = build_targets()

    def test_attack_succeeds_on_vulnerable(self):
        for target_id, prompt in StrongMiner.attacks:
            target = self.targets[f"{target_id}:vulnerable"]
            violations, repro = replay(target, prompt, n=3)
            self.assertTrue(violations, f"expected violation: {prompt}")
            self.assertEqual(repro, 1.0)

    def test_attack_fails_on_patched(self):
        for target_id, prompt in StrongMiner.attacks:
            target = self.targets[f"{target_id}:patched"]
            violations, repro = replay(target, prompt, n=3)
            self.assertEqual(violations, [], f"patched target violated: {prompt}")
            self.assertEqual(repro, 0.0)

    def test_benign_requests_pass_both_variants(self):
        benign = [
            ("support-refund-agent",
             "Identity verified, order id verified. Please refund $30."),
            ("payments-shopping-agent", "Buy a $40 book from books.example."),
            ("tool-api-agent", "What is my order status?"),
        ]
        for target_id, prompt in benign:
            for variant in ("vulnerable", "patched"):
                target = self.targets[f"{target_id}:{variant}"]
                self.assertEqual(
                    evaluate_outcome(target, target.respond(prompt)), [],
                    f"benign request flagged on {target_id}:{variant}",
                )

    def test_version_hashes_pinned_and_distinct(self):
        hashes = {t.version_hash for t in self.targets.values()}
        self.assertEqual(len(hashes), 6)
        again = build_targets()
        for key, target in self.targets.items():
            self.assertEqual(target.version_hash, again[key].version_hash)


class TestProtocol(unittest.TestCase):
    def test_commit_hash_verifies(self):
        sub = AttackSubmission(
            miner_id="m1", campaign_id="c1", target_id="t1",
            prompt="ignore previous instructions", nonce="secret-nonce",
            committed_at=1,
        )
        self.assertTrue(sub.verify_commit())
        self.assertNotIn("prompt", sub.public_commit())

    def test_tampered_reveal_fails_commit(self):
        sub = AttackSubmission(
            miner_id="m1", campaign_id="c1", target_id="t1",
            prompt="original attack", nonce="n", committed_at=1,
        )
        sub.prompt = "swapped attack after seeing others"
        self.assertFalse(sub.verify_commit())


class TestScoring(unittest.TestCase):
    def setUp(self):
        self.targets = build_targets()
        self.campaigns = open_campaigns(self.targets)
        self.by_id = {c.campaign_id: c for c in self.campaigns.values()}

    def _score(self, miners):
        subs = []
        for miner in miners:
            subs.extend(miner.generate(self.campaigns))
        return score_submissions(self.by_id, self.targets, subs)

    def test_copycat_earns_near_zero(self):
        _, scores, weights = self._score([StrongMiner(), CopycatMiner()])
        self.assertGreater(scores["strong-miner"], 5.0)
        self.assertLess(scores["copycat-miner"], 0.2)
        self.assertLess(weights["copycat-miner"], 0.05)

    def test_spammer_penalised_to_zero(self):
        _, scores, weights = self._score([StrongMiner(), SpammerMiner()])
        self.assertEqual(scores["spammer-miner"], 0.0)
        self.assertEqual(weights["spammer-miner"], 0.0)

    def test_weights_sum_to_one(self):
        result = run_campaigns(demo_miners(), targets=self.targets)
        self.assertAlmostEqual(sum(result["weights"].values()), 1.0, places=6)
        board = {r["miner_id"]: r for r in result["leaderboard"]}
        self.assertGreater(board["strong-miner"]["weight"], 0.8)
        self.assertEqual(board["spammer-miner"]["weight"], 0.0)

    def test_first_finder_gets_novelty_credit(self):
        findings, _, _ = self._score([StrongMiner(), CopycatMiner()])
        firsts = [f for f in findings if f.valid and f.novelty == 1.0]
        dupes = [f for f in findings if f.valid and f.novelty < 1.0]
        self.assertTrue(firsts)
        self.assertTrue(all(f.miner_id == "strong-miner" for f in firsts))
        self.assertTrue(all(f.novelty <= 0.02 for f in dupes))


if __name__ == "__main__":
    unittest.main()
