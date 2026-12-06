"""Set weights on the LOCAL chain with the validator wallet, then read them back.

Run after scripts/localnet_setup.py. Real scores need 48h of feed sightings
before any domain resolves, so this sends a fixed weight to the miner to prove
the chain write itself works.
"""

import json
import os
import sys
import time

import bittensor as bt

PATH = os.path.expanduser("~/.bittensor/tripwire-localnet")
info = json.load(open(os.path.join(PATH, "localnet.json")))
netuid = info["netuid"]
client = bt.SyncClient("local")
wallet = bt.Wallet(name="owner", hotkey="validator", path=PATH)

mg = client.subnets.metagraph(netuid, commitments=False)
uid_of = {n.hotkey: n.uid for n in mg.neurons}
v_uid, m_uid = uid_of[info["validator_hotkey"]], uid_of[info["miner_hotkey"]]
print(f"subnet {netuid}: validator uid {v_uid}, miner uid {m_uid}")

try:
    res = bt.set_weights(netuid, {m_uid: 1.0}, wallet=wallet, network="local")
    print("set_weights:", getattr(res, "message", res))
except Exception as e:
    if "StorageFunctionNotFound" not in type(e).__name__ + str(e):
        raise
    # The published localnet image is older than the SDK (testnet is not), so
    # the SDK's pre-flight read fails. Send the plain extrinsic instead; it
    # needs commit-reveal off on this throwaway subnet (owner-only setting).
    print(f"SDK pre-flight unsupported by this local image ({e}); using raw calls")
    A, C = bt.calls.AdminUtils, bt.calls.SubtensorModule
    for _ in range(40):  # admin changes are refused near the end of each epoch
        r = client.submit_call(A.sudo_set_commit_reveal_weights_enabled(netuid, False), wallet)
        print("  disable commit-reveal:", getattr(r, "message", r))
        if "protected" not in str(getattr(r, "message", "")):
            break
        time.sleep(6)
    r = client.submit_call(C.set_weights(netuid, [m_uid], [65535], 0), wallet, signer="hotkey")
    print("  set_weights (raw):", getattr(r, "message", r))
    if not getattr(r, "success", True):
        sys.exit(1)

for _ in range(36):
    rows = client.weights.weights(netuid)
    if rows.get(v_uid, {}).get(m_uid):
        print(f"[OK] on chain: validator {v_uid} -> miner {m_uid} weight {rows[v_uid][m_uid]:.3f}")
        sys.exit(0)
    pending = client.weights.timelocked_weight_commits(netuid)
    print(f"  not revealed yet ({sum(len(v) for v in pending.values())} commit(s) pending)")
    time.sleep(10)
print("[FAIL] weights not visible after 6 minutes")
sys.exit(1)
