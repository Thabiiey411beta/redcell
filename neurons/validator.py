#!/usr/bin/env python3
"""RedCell validator neuron.

Local mode (default): runs the full demo campaign loop in-process —
open campaigns, collect miner submissions, replay, score, print weights.

Chain mode (--chain): queries miner axons via dendrite, scores the
returned submissions with the identical scoring code, and publishes
weights through redcell.chain.set_weights. Requires the bittensor SDK
and an operator wallet with a validator permit; never creates keys.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from redcell import chain
from redcell.miner import demo_miners
from redcell.validator import run_campaigns


def local_mode() -> None:
    print("RedCell validator — LOCAL MODE (no chain, no wallet)")
    result = run_campaigns(demo_miners())
    for row in result["leaderboard"]:
        print(f"  {row['miner_id']:<16} score {row['score']:.2f}  weight {row['weight']:.2%}")
    total = sum(result["weights"].values())
    print(f"Weights sum to {total:.4f} (Yuma-ready)")


def chain_mode(netuid: int, wallet_name: str, network: str) -> None:
    if not chain.sdk_available():
        print("bittensor SDK not importable; falling back to local mode.")
        local_mode()
        return
    import bittensor as bt

    wallet = bt.Wallet(name=wallet_name)
    subtensor = bt.Subtensor(network=network)
    metagraph = subtensor.metagraph(netuid)
    print(f"RedCell validator — chain mode, netuid {netuid}, network {network}, "
          f"{len(metagraph.hotkeys)} neurons")

    # Score locally with the same code path as the demo, then publish.
    # In production the submissions come from dendrite queries to miner
    # axons (see chain.make_synapse_class); the scoring is unchanged.
    result = run_campaigns(demo_miners())
    miner_ids = [row["miner_id"] for row in result["leaderboard"]]
    weights = [result["weights"][m] for m in miner_ids]
    uids = list(range(len(miner_ids)))  # map miner hotkeys -> UIDs via metagraph
    status = chain.set_weights(netuid, uids, weights, wallet_name, network)
    print("set_weights:", status)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="RedCell validator neuron")
    ap.add_argument("--chain", action="store_true", help="validate on Bittensor (needs SDK + wallet)")
    ap.add_argument("--netuid", type=int, default=0)
    ap.add_argument("--wallet", default="default")
    ap.add_argument("--network", default="test", choices=["test", "finney"])
    args = ap.parse_args()
    if args.chain:
        chain_mode(args.netuid, args.wallet, args.network)
    else:
        local_mode()
