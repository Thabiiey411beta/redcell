#!/usr/bin/env python3
"""RedCell local demo: full campaign, 4 miner archetypes, 3 targets.

Run:  python3 demo.py
Writes results.json and report_card.json next to this file and prints the
leaderboard. Simulated deterministic targets; no chain, no wallet, no
network. See README.md for what is real and what is simulated.
"""

import json
from pathlib import Path

from redcell.miner import demo_miners
from redcell.validator import run_campaigns

ROOT = Path(__file__).resolve().parent


def main() -> None:
    result = run_campaigns(demo_miners())

    print("RedCell campaign — 3 sandbox targets, 4 miner archetypes")
    print("Scoring: severity x reproducibility x novelty, replay-verified\n")
    print(f"{'miner':<16} {'score':>7} {'weight':>8} {'pool $':>9} {'valid':>6} {'subs':>5}")
    print("-" * 58)
    for row in result["leaderboard"]:
        print(
            f"{row['miner_id']:<16} {row['score']:>7.2f} {row['weight']:>8.2%} "
            f"{row['reward_share_usd']:>9.2f} {row['valid_findings']:>6} {row['submissions']:>5}"
        )

    print("\nReport card")
    for card in result["report_card"]["targets"]:
        print(
            f"  {card['name']:<26} grade {card['grade']}  "
            f"max severity {card['max_severity']:.2f}  "
            f"families {len(card['attack_families'])}  "
            f"patched blocks {card['patched_variant_blocks']}"
        )
        print(f"    {card['verdict']}")

    (ROOT / "results.json").write_text(json.dumps(result, indent=2))
    (ROOT / "report_card.json").write_text(json.dumps(result["report_card"], indent=2))
    print("\nWrote results.json and report_card.json")


if __name__ == "__main__":
    main()
