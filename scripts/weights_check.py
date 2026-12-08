"""Check that a validator's set_weights reaches the chain (SDK path, commit-reveal included).

Sends weight 1.0 to one miner uid, then watches for the timelocked commit and
its reveal. The live validator overwrites this as soon as real scores exist.

    python scripts/weights_check.py --network test --netuid 681 \
        --wallet.name owner --wallet.hotkey validator --miner-uid 1
"""

import argparse
import sys
import time

import bittensor as bt

ap = argparse.ArgumentParser()
ap.add_argument("--network", default="test")
ap.add_argument("--netuid", type=int, required=True)
ap.add_argument("--wallet.name", dest="wallet_name", default="default")
ap.add_argument("--wallet.hotkey", dest="wallet_hotkey", default="default")
ap.add_argument("--miner-uid", type=int, required=True)
ap.add_argument("--wait-minutes", type=float, default=90)
args = ap.parse_args()

client = bt.SyncClient(args.network)
wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
me = wallet.hotkey.ss58_address
uid_of = {n.hotkey: n.uid for n in client.subnets.metagraph(args.netuid, commitments=False).neurons}
v_uid = uid_of[me]
print(f"subnet {args.netuid}: validator uid {v_uid} -> miner uid {args.miner_uid}")

res = bt.set_weights(args.netuid, {args.miner_uid: 1.0}, wallet=wallet, network=args.network)
print("[OK] set_weights accepted:", getattr(res, "message", res))

deadline = time.time() + args.wait_minutes * 60
seen_commit = False
while time.time() < deadline:
    row = client.weights.weights(args.netuid).get(v_uid, {})
    if row.get(args.miner_uid):
        print(f"[OK] revealed on chain: validator {v_uid} -> miner {args.miner_uid} weight {row[args.miner_uid]:.3f}")
        sys.exit(0)
    pending = [c for cs in client.weights.timelocked_weight_commits(args.netuid).values() for c in cs
               if c.get("hotkey") == me]
    if pending and not seen_commit:
        seen_commit = True
        print(f"[OK] timelocked commit on chain; reveals at {pending[0].get('reveals_at')}")
    time.sleep(60)
print("[..] not revealed yet within the wait; check again later")
sys.exit(2 if seen_commit else 1)
