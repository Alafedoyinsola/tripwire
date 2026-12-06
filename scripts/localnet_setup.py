"""Set up Tripwire on a LOCAL Bittensor chain (scripts/localnet_run.sh).

Uses throwaway, password-less wallets in ~/.bittensor/tripwire-localnet/,
separate from your real wallets, funded from the localnet's built-in //Alice
dev account. Then: create the subnet, start it, register the miner, stake the
validator, publish the miner endpoint. Prints the netuid and hotkeys.

Usage:  python scripts/localnet_setup.py
"""

import json
import os
import re
import sys
import time

import bittensor as bt
from bittensor.sp_core import Keypair

NET = "local"
PATH = os.path.expanduser("~/.bittensor/tripwire-localnet")
client = bt.SyncClient(NET)
I = bt.intents


def wallet(name: str, hotkey: str) -> bt.Wallet:
    w = bt.Wallet(name=name, hotkey=hotkey, path=PATH)
    if not os.path.exists(os.path.join(PATH, name, "coldkey")):
        w.create_new_coldkey(use_password=False, suppress=True)
    if not os.path.exists(os.path.join(PATH, name, "hotkeys", hotkey)):
        w.create_new_hotkey(suppress=True)
    return w


def run(label: str, intent, signer, **kw):
    t0 = time.time()
    try:
        res = client.execute(intent, signer, **kw)
    except Exception as e:
        print(f"  [FAIL] {label}: {type(e).__name__}: {e}")
        raise
    ok = getattr(res, "success", True)
    print(f"  [{'OK' if ok else 'FAIL'}] {label} ({time.time() - t0:.1f}s) {getattr(res, 'message', '')}")
    if not ok:
        raise SystemExit(f"{label} failed: {getattr(res, 'error', '')}")
    return res


def main() -> None:
    alice = Keypair.create_from_uri("//Alice")
    owner = wallet("owner", "validator")
    miner = wallet("miner", "default")
    ok_hot = owner.hotkey.ss58_address
    mk_hot = miner.hotkey.ss58_address
    print("owner coldkey", owner.coldkeypub.ss58_address, "validator hotkey", ok_hot)
    print("miner coldkey", miner.coldkeypub.ss58_address, "miner hotkey", mk_hot)

    print("funding from //Alice:")
    for w in (owner, miner):
        run(f"transfer 2000 TAO -> {w.name}",
            I.Transfer(dest_ss58=w.coldkeypub.ss58_address, amount_tao=2000),
            alice, max_registration_deposit=bt.tao(10))

    print("subnet:")
    state_file = os.path.join(PATH, "localnet.json")
    netuid = None
    if os.path.exists(state_file) and "--new-subnet" not in sys.argv:
        netuid = json.load(open(state_file)).get("netuid")
        print(f"  reusing subnet {netuid} (pass --new-subnet to create another)")
    if netuid is None:
        res = run("register subnet", I.RegisterSubnet(hotkey_ss58=ok_hot), owner)
        m = re.search(r"Subnet (\d+)", getattr(res, "message", ""))
        if not m:
            raise SystemExit(f"could not read netuid from: {getattr(res, 'message', '')}")
        netuid = int(m.group(1))
        with open(state_file, "w") as f:
            json.dump({"netuid": netuid}, f)
    print(f"  netuid = {netuid}")

    for attempt in range(30):
        try:
            run("start subnet (start_call)", I.StartCall(netuid=netuid), owner)
            break
        except SystemExit as e:
            if "already set" in str(e):
                print("    subnet already started")
                break
            raise
        except Exception:
            print("    start_call not allowed yet; waiting for blocks...")
            time.sleep(10)

    print("neurons:")
    # The published localnet image runs an older runtime than testnet, so the
    # SDK's pre-flight reads can fail there. Fall back to raw calls locally.
    C = bt.calls.SubtensorModule

    def intent_or_raw(label, intent, signer, raw_call, raw_signer="coldkey"):
        try:
            return run(label, intent, signer)
        except Exception as e:
            if "StorageFunctionNotFound" not in type(e).__name__ + str(e):
                raise
            print(f"    -> older local runtime; retrying '{label}' as a raw call")
            t0 = time.time()
            res = client.submit_call(raw_call, signer, signer=raw_signer)
            ok = getattr(res, "success", True)
            print(f"  [{'OK' if ok else 'FAIL'}] {label} (raw, {time.time() - t0:.1f}s) {getattr(res, 'message', '')}")
            if not ok:
                raise SystemExit(f"{label} failed: {getattr(res, 'error', '')}")
            return res

    intent_or_raw("register miner hotkey",
                  I.BurnedRegister(netuid=netuid, hotkey_ss58=mk_hot), miner,
                  C.burned_register(netuid, mk_hot))
    intent_or_raw("stake 500 TAO on validator",
                  I.AddStake(hotkey_ss58=ok_hot, netuid=netuid, amount_tao=500, slippage_protection=False),
                  owner, C.add_stake(ok_hot, netuid, 500 * 10**9))
    ip_int = int.from_bytes(bytes([127, 0, 0, 1]), "big")
    try:
        intent_or_raw("publish miner endpoint 127.0.0.1:8091",
                      I.ServeAxon(netuid=netuid, ip="127.0.0.1", port=8091), miner,
                      C.serve_axon(netuid, 0, ip_int, 8091, 4, 4, 0, 0), raw_signer="hotkey")
    except (Exception, SystemExit) as e:
        print(f"    (endpoint not published: {e}; the validator will use --local-miner)")

    mg = client.subnets.metagraph(netuid, commitments=False)
    for n in mg.neurons:
        print(f"  uid {n.uid} hotkey {n.hotkey[:10]}… permit={n.validator_permit} axon={n.axon}")
    out = {"netuid": netuid, "wallet_path": PATH, "validator_hotkey": ok_hot, "miner_hotkey": mk_hot}
    with open(os.path.join(PATH, "localnet.json"), "w") as f:
        json.dump(out, f)
    print(json.dumps(out))


if __name__ == "__main__":
    sys.exit(main())
