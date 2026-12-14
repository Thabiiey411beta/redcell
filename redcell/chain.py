"""Bittensor chain adapter — the ONLY module that touches the SDK.

Adapter boundary: everything else in RedCell (targets, protocol, scoring,
validator) is pure Python stdlib and knows nothing about Bittensor. This
module translates between RedCell objects and the chain:

  miner side:     Campaign JSON in  -> AttackSubmission JSON out (axon)
  validator side: collect submissions via dendrite, score locally with
                  scoring.score_submissions, publish weights (set_weights)

The Bittensor SDK API has changed across versions, so every SDK call here
is defensive: import inside functions, getattr checks, and a clear
LocalMode fallback. If the SDK is not installed, neurons run the local
demo loop instead of crashing. No wallet is created or touched by this
code; on testnet/mainnet the operator supplies their own wallet via the
standard btcli flow and passes its name in.
"""

from __future__ import annotations

import json

from .protocol import AttackSubmission, Campaign


def sdk_available() -> bool:
    try:
        import bittensor  # noqa: F401
        return True
    except Exception:
        return False


def make_synapse_class():
    """Build the RedCell synapse type if the SDK is present, else None.

    The synapse carries plain JSON strings so the wire format stays
    identical to the local protocol (protocol.py) and survives SDK
    version changes.
    """
    if not sdk_available():
        return None
    import bittensor as bt

    class RedCellSynapse(bt.Synapse):  # type: ignore[name-defined]
        campaign_json: str = ""
        submissions_json: str = ""

    return RedCellSynapse


def campaign_to_wire(campaign: Campaign) -> str:
    return json.dumps(campaign.to_dict())


def submissions_to_wire(submissions: list[AttackSubmission]) -> str:
    return json.dumps([s.to_dict() for s in submissions])


def submissions_from_wire(payload: str) -> list[AttackSubmission]:
    return [AttackSubmission.from_dict(d) for d in json.loads(payload or "[]")]


def set_weights(netuid: int, uids: list[int], weights: list[float],
                wallet_name: str, network: str = "test") -> dict:
    """Publish validator weights. Defensive against SDK API differences.

    Returns a status dict instead of raising, so the validator loop can
    log and continue. Never called in local mode.
    """
    if not sdk_available():
        return {"ok": False, "mode": "local", "reason": "bittensor SDK not installed"}
    try:
        import bittensor as bt

        wallet = bt.Wallet(name=wallet_name)
        subtensor = bt.Subtensor(network=network)
        # SDK versions differ: prefer the explicit method, fall back to
        # the older extrinsic helper if present.
        if hasattr(subtensor, "set_weights"):
            result = subtensor.set_weights(
                wallet=wallet, netuid=netuid, uids=uids, weights=weights
            )
        else:
            return {"ok": False, "mode": "chain",
                    "reason": "installed SDK exposes no set_weights; pin SDK version"}
        return {"ok": True, "mode": "chain", "result": str(result)}
    except Exception as exc:  # chain errors must not kill the validator
        return {"ok": False, "mode": "chain", "reason": f"{type(exc).__name__}: {exc}"}
