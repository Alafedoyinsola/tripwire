"""Check Tripwire's signing against the real Bittensor SDK, no chain needed.

Creates two throwaway hotkeys in a temporary folder (deleted afterwards),
starts the real miner HTTP handler with btauth/1 verification, and has a
"validator" query it over HTTP.

Run (Linux / macOS / WSL, with bittensor >= 11 installed):

    python tests/check_btauth.py
"""

import shutil
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import bittensor as bt  # noqa: E402

from neurons.miner import make_handler  # noqa: E402
from tripwire import protocol  # noqa: E402
from tripwire.auth import AuthFailed, BittensorAuth  # noqa: E402
from tripwire.validator_core import MinerEndpoint, query_miner  # noqa: E402


def wallet(path: str, name: str) -> "bt.Wallet":
    w = bt.Wallet(name=name, hotkey="default", path=path)
    w.create_new_hotkey(suppress=True)  # throwaway test key, never printed
    return w


def check(label: str, ok: bool) -> bool:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    return ok


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="tripwire-btauth-")
    results = []
    try:
        val = BittensorAuth(wallet(tmp, "validator"))
        miner = BittensorAuth(wallet(tmp, "miner"))
        stranger = BittensorAuth(wallet(tmp, "stranger"))
        miner.set_trusted_senders([val.my_hotkey])

        body = protocol.build_request("r1", [{"id": "t1", "domain": "inv2moongate.online"}])

        print("direct sign/verify:")
        h = val.sign("POST", protocol.PATH, body, miner.my_hotkey)
        results.append(check("trusted validator accepted",
                             miner.verify(h, body, "POST", protocol.PATH) == val.my_hotkey))

        def rejected(headers, b=body):
            try:
                miner.verify(headers, b, "POST", protocol.PATH)
                return False
            except AuthFailed:
                return True

        results.append(check("replayed request rejected", rejected(h)))
        h2 = val.sign("POST", protocol.PATH, body, miner.my_hotkey)
        results.append(check("tampered body rejected", rejected(h2, body + b" ")))
        results.append(check("unknown hotkey rejected",
                             rejected(stranger.sign("POST", protocol.PATH, body, miner.my_hotkey))))
        results.append(check("request meant for another miner rejected",
                             rejected(val.sign("POST", protocol.PATH, body, stranger.my_hotkey))))

        print("over HTTP with the real miner handler:")
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(miner, "reference"))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_address[1]}"
        endpoint = MinerEndpoint(uid=0, hotkey=miner.my_hotkey, url=url)
        tasks = [{"id": "t1", "domain": "inv2moongate.online"},
                 {"id": "t2", "domain": "moongate.one"}]

        t0 = time.time()
        answers = query_miner(endpoint, "r2", tasks, val.sign, timeout=10)
        results.append(check(f"validator got answers {answers} in {time.time() - t0:.2f}s",
                             set(answers) == {"t1", "t2"} and answers["t1"] > 0.7 > answers["t2"]))
        results.append(check("stranger gets nothing",
                             query_miner(endpoint, "r3", tasks, stranger.sign, timeout=10) == {}))
        server.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("ALL PASSED" if all(results) else "SOME CHECKS FAILED")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
