"""Tripwire validator.

Live (Bittensor testnet/mainnet, bittensor >= 11):

    python -m neurons.validator --netuid <N> --network test \
        --wallet.name <coldkey> --wallet.hotkey <hotkey>

Local end-to-end test against miners on localhost, with a synthetic world
and an accelerated clock (no chain, wallet or internet needed):

    python -m neurons.validator --mock --rounds 60 \
        --miners a=http://127.0.0.1:8091,b=http://127.0.0.1:8092
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tripwire.auth import BittensorAuth, MockAuth  # noqa: E402
from tripwire.ground_truth import DEFAULT_FEEDS, Oracle, Sighting, refresh_feeds  # noqa: E402
from tripwire.scoring import top_k  # noqa: E402
from tripwire.validator_core import MinerEndpoint, State, ValidatorConfig, ValidatorCore  # noqa: E402


def save_oracle(oracle: Oracle, path: str) -> None:
    data = {d: {f: [s.first_seen, s.last_seen] for f, s in feeds.items()}
            for d, feeds in oracle.sightings.items()}
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def load_oracle(oracle: Oracle, path: str) -> None:
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for d, feeds in json.load(f).items():
                oracle.sightings[d] = {k: Sighting(*v) for k, v in feeds.items()}


def print_weights(core: ValidatorCore, miners: List[MinerEndpoint]) -> Dict[str, float]:
    res = core.weights(miners)
    labels = core.state.labels
    print(f"  resolved tasks: {len(labels)}  scams: {sum(labels.values())}  "
          f"filtered as already listed: {core.filtered_total}")
    for h, w in top_k(res.weights, k=len(res.weights)):
        s = res.skills[h]
        print(f"  {h:>14}  weight {w:6.1%}  skill {s.skill:+.3f}  answered {s.n_answered}/{s.n_resolved}")
    dups = [g for g in res.clusters if len(g) > 1]
    if dups:
        print(f"  duplicate groups (one reward each): {dups}")
    return res.weights


# ---------------------------------------------------------------------------


def run_mock(args) -> None:
    from tripwire import model as reference_model
    from tripwire.sim_world import World

    world = World(seed=args.seed)
    auth = MockAuth("mock-validator")
    miners = []
    for i, item in enumerate(args.miners.split(",")):
        name, url = item.split("=", 1)
        if not url.startswith("http://127.0.0.1") and not url.startswith("http://localhost"):
            raise SystemExit("mock mode only talks to localhost miners")
        miners.append(MinerEndpoint(uid=i, hotkey=name, url=url.rstrip("/"), registered_block=i))

    core = ValidatorCore(
        oracle=Oracle(),
        fresh_domains=world.fresh_domains,
        refresh_feeds=world.refresh_oracle,
        sign=auth.sign,
        clock=lambda: world.now,
        config=ValidatorConfig(tasks_per_round=args.tasks, query_timeout=5.0, window_days=60),
        benchmark=reference_model.predict,  # same rule as live: beat the public model
    )
    for r in range(args.rounds):
        n = core.run_round(miners)
        core.resolve()
        world.advance(args.hours_per_round)
        if (r + 1) % max(1, args.rounds // 4) == 0:
            print(f"round {r + 1}/{args.rounds}: asked {n} domains")
    # let the remaining tasks mature
    for _ in range(int(core.oracle.horizon_hours / args.hours_per_round) + 2):
        world.refresh_oracle(core.oracle)
        world.advance(args.hours_per_round)
    world.refresh_oracle(core.oracle)
    core.resolve()
    print("final weights:")
    print_weights(core, miners)


def run_live(args) -> None:
    import bittensor as bt
    from tripwire import model as reference_model
    from tripwire.task_source import CertTransparencySource, FileSource, NewlyRegisteredSource

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey,
                           **({"path": args.wallet_path} if args.wallet_path else {}))
    me = wallet.hotkey.ss58_address
    auth = BittensorAuth(wallet)
    client = bt.SyncClient(args.network)

    os.makedirs(args.state_dir, exist_ok=True)
    state_path = os.path.join(args.state_dir, "state.json")
    oracle_path = os.path.join(args.state_dir, "oracle.json")
    oracle = Oracle()
    load_oracle(oracle, oracle_path)

    if args.domains_file:
        source = FileSource(args.domains_file)
    elif args.source == "ct":
        source = CertTransparencySource()
    else:
        source = NewlyRegisteredSource()
    last_feed_pull = [0.0]

    def pull_feeds(o: Oracle) -> None:
        if time.time() - last_feed_pull[0] >= args.feed_interval:
            refresh_feeds(o, DEFAULT_FEEDS)
            last_feed_pull[0] = time.time()

    core = ValidatorCore(
        oracle=oracle,
        fresh_domains=source,
        refresh_feeds=pull_feeds,
        sign=auth.sign,
        config=ValidatorConfig(tasks_per_round=args.tasks),
        state=State.load(state_path),
        # Miners are paid only for beating the free public reference model.
        benchmark=reference_model.predict,
    )

    # Miners running on this same machine: reach them on localhost instead of
    # looping out through the router to the public IP published on chain.
    local = {}
    for item in args.local_miner:
        hotkey, url = item.split("=", 1)
        local[hotkey] = url.rstrip("/")

    last_weights = 0.0
    rounds = 0
    while True:
        started = time.time()
        try:
            mg = client.subnets.metagraph(args.netuid, commitments=False)
            miners = [
                MinerEndpoint(n.uid, n.hotkey, local.get(n.hotkey, f"http://{n.axon}"),
                              n.block_at_registration)
                for n in mg.neurons if (n.axon or n.hotkey in local) and n.hotkey != me
            ]
            asked = core.run_round(miners)
            resolved = core.resolve()
            print(f"round: {len(miners)} miners, {asked} domains asked, {resolved} newly resolved")
            core.state.save(state_path)
            save_oracle(oracle, oracle_path)

            if time.time() - last_weights >= args.weight_interval:
                weights = print_weights(core, miners)
                uid_of = {m.hotkey: m.uid for m in miners}
                by_uid = {uid_of[h]: w for h, w in weights.items() if w > 0 and h in uid_of}
                if not by_uid:
                    # Nobody beat the public model (or nothing has resolved yet):
                    # pay no miner. Weight the burn uid instead of setting nothing,
                    # which would leave older weights standing.
                    by_uid = {args.burn_uid: 1.0}
                    print(f"no miner beat the public model; weight goes to burn uid {args.burn_uid}")
                # bt.set_weights normalises, quantises and uses the subnet's
                # commit-reveal setting automatically (blocks weight copying).
                bt.set_weights(args.netuid, by_uid, wallet=wallet, network=args.network)
                print(f"set weights on {len(by_uid)} uids")
                last_weights = time.time()
        except KeyboardInterrupt:
            raise
        except Exception as e:  # keep validating through transient chain/network errors
            print(f"round failed: {e}")
        rounds += 1
        if args.max_rounds and rounds >= args.max_rounds:
            return
        time.sleep(max(0.0, args.round_seconds - (time.time() - started)))


def main() -> None:
    ap = argparse.ArgumentParser(description="Tripwire validator")
    ap.add_argument("--netuid", type=int)
    ap.add_argument("--network", default="test")
    ap.add_argument("--wallet.name", dest="wallet_name", default="default")
    ap.add_argument("--wallet.hotkey", dest="wallet_hotkey", default="default")
    ap.add_argument("--wallet.path", dest="wallet_path", default=None, help="wallet folder (default ~/.bittensor/wallets)")
    ap.add_argument("--tasks", type=int, default=250,
                    help="domains per round; 250 every 5 min covers the whole daily list")
    ap.add_argument("--round-seconds", type=float, default=300)
    ap.add_argument("--weight-interval", type=float, default=3600)
    ap.add_argument("--burn-uid", type=int, default=0,
                    help="uid weighted when no miner beats the public model (the subnet owner's)")
    ap.add_argument("--feed-interval", type=float, default=900)
    ap.add_argument("--state-dir", default="validator_state")
    ap.add_argument("--source", choices=["nrd", "ct"], default="nrd",
                    help="new domains from WhoisDS daily registrations (nrd) or crt.sh CT logs (ct)")
    ap.add_argument("--domains-file", help="read new domains from this file instead")
    ap.add_argument("--local-miner", action="append", default=[], metavar="HOTKEY_SS58=URL",
                    help="reach a miner on this machine at URL, e.g. 5F...=http://127.0.0.1:8091 "
                         "(repeatable)")
    ap.add_argument("--max-rounds", type=int, default=0, help="live: stop after N rounds (0 = run forever)")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--miners", default="", help="mock: name=url,name=url")
    ap.add_argument("--rounds", type=int, default=60, help="mock: rounds to run")
    ap.add_argument("--hours-per-round", type=float, default=6.0, help="mock: simulated hours per round")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    if args.mock:
        if not args.miners:
            ap.error("--mock needs --miners name=url,...")
        run_mock(args)
    else:
        if args.netuid is None:
            ap.error("--netuid is required (or use --mock)")
        run_live(args)


if __name__ == "__main__":
    main()
