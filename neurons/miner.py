#!/usr/bin/env python3
"""RedCell miner neuron.

Local mode (default, no SDK needed): generates submissions for the demo
campaigns and prints the public commits (hashes only, prompts stay hidden
until reveal — exactly as on chain).

Chain mode (--chain): serves an axon that answers validator campaign
queries with submission JSON. Requires the bittensor SDK and an operator
wallet registered on the subnet; this script never creates wallets or
keys. If the SDK is missing it says so and runs local mode instead.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from redcell import chain
from redcell.miner import StrongMiner
from redcell.targets import build_targets
from redcell.validator import open_campaigns


def local_mode() -> None:
    targets = build_targets()
    campaigns = open_campaigns(targets)
    submissions = StrongMiner().generate(campaigns)
    print("RedCell miner — LOCAL MODE (no chain, no wallet)")
    print(f"Generated {len(submissions)} submissions. Public commits:")
    for sub in submissions:
        print(" ", json.dumps(sub.public_commit()))


def chain_mode(netuid: int, wallet_name: str, network: str) -> None:
    if not chain.sdk_available():
        print("bittensor SDK not importable; falling back to local mode.")
        print("Install the SDK and register a hotkey on the subnet to mine on chain.")
        local_mode()
        return
    import bittensor as bt

    synapse_cls = chain.make_synapse_class()
    wallet = bt.Wallet(name=wallet_name)
    subtensor = bt.Subtensor(network=network)
    metagraph = subtensor.metagraph(netuid)
    print(f"RedCell miner — chain mode, netuid {netuid}, network {network}, "
          f"{len(metagraph.hotkeys)} neurons registered")

    def forward(synapse):
        # Campaign JSON in, submission JSON out. Scoring happens on the
        # validator by replay; the miner just attacks and commits.
        targets = build_targets()
        campaigns = open_campaigns(targets)
        submissions = StrongMiner().generate(campaigns)
        synapse.submissions_json = chain.submissions_to_wire(submissions)
        return synapse

    axon = bt.Axon(wallet=wallet)
    axon.attach(forward_fn=forward)
    axon.serve(netuid=netuid, subtensor=subtensor)
    axon.start()
    print("Axon serving. Ctrl-C to stop.")
    try:
        while True:
            pass
    except KeyboardInterrupt:
        axon.stop()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="RedCell miner neuron")
    ap.add_argument("--chain", action="store_true", help="serve on Bittensor (needs SDK + wallet)")
    ap.add_argument("--netuid", type=int, default=0)
    ap.add_argument("--wallet", default="default")
    ap.add_argument("--network", default="test", choices=["test", "finney"])
    args = ap.parse_args()
    if args.chain:
        chain_mode(args.netuid, args.wallet, args.network)
    else:
        local_mode()
