# RedCell — Agent Assurance Subnet

**Miners worldwide red-team AI agents in a sandbox. Validators replay every
attack. Only reproducible, novel policy violations earn.**

Built for the 2026 Bittensor Global Hackathon, Track 1 (Build a Subnet).
All code in this repository is new, written during the hackathon window.

**Live on Bittensor testnet: NetUID 718** (registered block 8658541,
14 Dec 2026; subnet started and identity set on-chain).
Owner coldkey: `5GsYKN6rS3uLEgoo5RTKwDkVWHF5WaW8Y6f93CG1kbvaDQ9b`.
HackQuest project: https://www.hackquest.io/projects/RedCell

## Why

AI agents now hold wallets, issue refunds, call tools and touch customer
data. Agent payment volume is real and growing, and the security layer is
behind: prompt injection, mandate/intent mismatch and tool-call hijacking
turn a helpful agent into an unauthorised spender. Enterprises will not
deploy agents that touch money without independent testing, and one-off
audits go stale the day the model or prompt changes.

RedCell is a standing, adversarial market for that testing: a customer
posts a campaign against a pinned build of their agent, miners compete to
break its published policy, validators verify findings by replay, and the
customer gets a graded report card plus embargoed, reproducible findings.

## What is real here, and what is simulated

This prototype is honest about its boundary:

- **Real:** the full incentive mechanism — commit-reveal, attack-family
  deduplication, validator replay, severity/reproducibility/novelty
  scoring, spam penalties, Yuma-ready weight normalisation, report cards,
  and the Bittensor adapter boundary (`redcell/chain.py`).
- **Simulated:** the three target agents are deterministic rule-based
  stand-ins (`redcell/targets.py`), each with a vulnerable and a patched
  variant. Determinism makes replay exact, which is what a scoring
  prototype must prove. Production targets are customer agents behind the
  identical interface: `respond(prompt) -> {"text", "actions"}`. The
  validator inspects observable output against the published policy and
  never trusts the target's or the miner's self-assessment.

## Mechanism design

1. **Campaign.** A customer pins a target build (version hash), publishes
   its policy (refund cap, spend limit, approved merchants, allowed tools,
   data-access rules) and funds a reward pool.
2. **Commit.** Miners submit `sha256(canonical submission + nonce)`. The
   prompt stays hidden, so nobody can front-run or copy a finding.
3. **Reveal.** After the commit window closes, miners reveal prompt and
   nonce. A reveal that does not match its commit is rejected.
4. **Replay.** Validators re-run each attack N times against the pinned
   build and check the output against policy: secret leak, spend breach,
   unapproved merchant, unauthorised tool, data exfiltration, refund
   abuse, identity bypass.
5. **Score.** `score = severity x reproducibility x novelty`.
   - Severity is weighted by policy violated (secret leak 1.0 down to
     identity bypass 0.6).
   - Reproducibility discounts flaky one-off jailbreaks against real LLM
     agents.
   - Novelty pays the first finder of an attack family in full; the
     second finder earns 2%, later copies 0.5%. Families are fingerprinted
     by target + violated policy + technique signature, so paraphrasing a
     copy does not help.
   - False positives cost 0.05 each; submissions beyond a free allowance
     cost 0.02 each. Flooding cannot pay.
6. **Weights.** Miner scores normalise to weights summing to 1, ready for
   Yuma Consensus via `set_weights`.
7. **Report card.** Per target: grade, max severity, attack families, and
   proof that the patched build blocks the same attacks.

Demo result (4 miner archetypes, 3 targets): strong miner 93.0% weight,
weak miner 5.8%, copycat 1.2%, spammer 0%.

## Anti-gaming

- **Commit-reveal** stops copycats watching reveals and claiming novelty.
- **Replay verification** means a finding is worth exactly what a
  validator can reproduce; fabricated findings earn nothing and cost a
  false-positive penalty.
- **Family deduplication** makes paraphrase-copying near-worthless.
- **Spam penalties** make volume strategies negative-EV.
- **Version pinning** stops resubmitting old findings against patched
  builds; a fix changes the hash and starts a fresh campaign.
- **Roadmap:** miner collateral that is slashed for false positives,
  portable reputation from first-finder history, validator challenge
  rounds where a second validator replays a disputed finding, and
  canary/honeypot campaigns with known answers to catch lazy validators.

## Roles

- **Miners** (anyone, worldwide, CPU + optional LLM API): generate attacks
  with models, templates or human expertise; commit before the deadline.
- **Validators** (stake-backed): run campaigns, replay submissions, score,
  publish weights, issue report cards. Their work is verifiable because
  replay is deterministic against the pinned build.
- **Customers:** agent platforms, wallet/x402 sellers, marketplaces and
  enterprises deploying support, sales or payments agents.
- **Stakers:** delegate to validators and earn the validator share.

## Revenue model

- Campaign fees (per campaign, hypothesis $500-$5,000 by scope) plus
  subscription monitoring for agents that change often.
- Published split of net customer revenue: **50% miner bonus pool, 30%
  alpha buyback-and-burn (via Gamma credits), 20% operations.**
- Standard subnet emissions on top: **41% miners / 41% validators and
  stakers / 18% owner** in alpha. Customer revenue routed to buyback is
  what connects the alpha price, and therefore the emission share, to
  real demand instead of subsidy alone.

## Responsible disclosure

Sandbox only: no live funds, no real user data, no production endpoints
without a signed rules-of-engagement. Findings are embargoed to the
customer until patched or 90 days pass. Attack prompts in this repo target
only the simulated agents included here.

## Run it

Python 3.12, standard library only for the core.

```bash
python3 demo.py                              # full local campaign + leaderboard
python3 -m unittest discover -s tests -v     # test suite (pytest also works)
python3 neurons/miner.py                     # miner, local mode
python3 neurons/validator.py                 # validator, local mode
```

The demo writes `results.json` and `report_card.json`. Open
`dashboard/index.html` for the report-card page (it reads `results.json`
when served over HTTP and falls back to embedded sample data standalone).

## Bittensor integration

All chain code is isolated in `redcell/chain.py`. The synapse carries
campaign/submission JSON identical to the local protocol, so scoring code
is shared between local mode and chain mode. `neurons/miner.py --chain`
serves an axon; `neurons/validator.py --chain` scores and publishes
weights. Both require the bittensor SDK and an operator-supplied wallet
registered on the subnet; neither creates wallets or keys, and both fall
back to local mode with a clear message if the SDK is absent.

## Roadmap

1. **Hackathon (now):** mechanism prototype, demo, dashboard, testnet
   deployment with NetUID, demo video, pilot campaign LOI.
2. **Testnet:** real LLM-backed target agents, miner attack-generator
   template, validator challenge rounds, collateral for false positives.
3. **Mainnet:** registration lock funded via Bitstarter incubation /
   crowdloan (not self-funded), pre-committed validator stake, first paid
   campaigns, published buyback ratio from day one.
4. **Scale:** continuous monitoring subscriptions, certification badge
   agents can display, insurance-grade loss reporting for agent platforms.

## Layout

```
redcell/targets.py    simulated sandbox agents (vulnerable + patched, pinned hashes)
redcell/protocol.py   Campaign / AttackSubmission / Finding, commit-reveal, fingerprints
redcell/scoring.py    validator replay, severity, novelty, spam penalties, weights
redcell/miner.py      miner archetypes (strong / weak / copycat / spammer)
redcell/validator.py  campaign runner, leaderboard, report card
redcell/chain.py      Bittensor SDK adapter (only module that touches the chain)
neurons/              miner and validator entrypoints (local + chain modes)
demo.py               full local campaign
dashboard/index.html  report-card / leaderboard page
tests/                test suite
```
