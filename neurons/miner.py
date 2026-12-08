"""Tripwire miner: answers "how likely is this new domain a scam?".

Live (Bittensor testnet/mainnet, bittensor >= 11):

    python -m neurons.miner --netuid <N> --network test \
        --wallet.name <coldkey> --wallet.hotkey <hotkey> --port 8091

Then publish where validators can reach you (once; rate limited):

    btcli misc axon set --netuid <N> --ip <your public ip> --port 8091

Local test, no chain or wallet (localhost only):

    python -m neurons.miner --mock --port 8091 --hotkey miner-a

To compete, replace ``predict_batch`` with something smarter than the
reference model: see README "How to win as a miner".
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tripwire import model, protocol  # noqa: E402
from tripwire.auth import AuthFailed, BittensorAuth, MockAuth  # noqa: E402


def predict_batch(tasks: List[Dict[str, str]]) -> Dict[str, float]:
    """Your model goes here. Must return {task_id: probability in [0, 1]}."""
    return {t["id"]: model.predict(t["domain"]) for t in tasks}


def _researcher(domain: str) -> float:
    """Mock-only stand-in for a miner whose own research beats the public model:
    it has studied which brand + lure-word combinations the (simulated) scammers
    use. Its probabilities are rough guesses, not fitted to the answers."""
    from tripwire import sim_world as w
    name = domain.rsplit(".", 1)[0]
    brand = any(b in name for b in w._BRANDS + w._TYPOS)
    lure = any(k in name for k in w._SCAM_KW)
    if brand and lure:
        return 0.7
    if brand:
        return 0.5
    return 0.08


def make_handler(auth, strategy: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "tripwire-miner/0.1"

        def log_message(self, fmt, *args):  # quieter default logging
            pass

        def _send(self, code: int, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != protocol.PATH:
                return self._send(404, b'{"error":"not found"}')
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > protocol.MAX_BODY_BYTES:
                return self._send(413, b'{"error":"bad length"}')
            body = self.rfile.read(length)
            try:
                caller = auth.verify(dict(self.headers.items()), body, "POST", self.path)
            except AuthFailed as e:
                return self._send(401, json.dumps({"error": str(e)}).encode())
            try:
                req = protocol.parse_request(body)
            except protocol.ProtocolError as e:
                return self._send(400, json.dumps({"error": str(e)}).encode())

            if strategy == "reference":
                preds = predict_batch(req["tasks"])
            elif strategy == "constant":  # mock-only: a lazy miner, for demos
                preds = {t["id"]: 0.2 for t in req["tasks"]}
            elif strategy == "researcher":  # mock-only: knows the scam patterns better
                preds = {t["id"]: _researcher(t["domain"]) for t in req["tasks"]}
            else:
                preds = {}
            self._send(200, protocol.build_response(req["round_id"], preds))

    return Handler


def refresh_validators_forever(auth, netuid: int, network: str, every_s: float = 600) -> None:
    """Only validators with a permit on our subnet may query us."""
    import bittensor as bt

    client = bt.SyncClient(network)
    while True:
        try:
            mg = client.subnets.metagraph(netuid, commitments=False)
            validators = [n.hotkey for n in mg.neurons if n.validator_permit]
            auth.set_trusted_senders(validators)
            print(f"trusted validators: {len(validators)}")
        except Exception as e:
            print(f"metagraph refresh failed: {e}")
        time.sleep(every_s)


def main() -> None:
    ap = argparse.ArgumentParser(description="Tripwire miner")
    ap.add_argument("--port", type=int, default=8091)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--netuid", type=int)
    ap.add_argument("--network", default="test")
    ap.add_argument("--wallet.name", dest="wallet_name", default="default")
    ap.add_argument("--wallet.hotkey", dest="wallet_hotkey", default="default")
    ap.add_argument("--wallet.path", dest="wallet_path", default=None, help="wallet folder (default ~/.bittensor/wallets)")
    ap.add_argument("--mock", action="store_true", help="local testing: no chain, localhost only")
    ap.add_argument("--hotkey", default="mock-miner", help="mock mode: this miner's name")
    ap.add_argument("--strategy", default="reference", choices=["reference", "constant", "researcher"],
                    help="mock mode only: 'constant' simulates a lazy miner")
    args = ap.parse_args()

    if args.mock:
        host = "127.0.0.1"
        auth = MockAuth(args.hotkey)
        strategy = args.strategy
    else:
        if args.netuid is None:
            ap.error("--netuid is required (or use --mock)")
        import bittensor as bt

        host = args.host
        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey,
                           **({"path": args.wallet_path} if args.wallet_path else {}))
        auth = BittensorAuth(wallet)
        strategy = "reference"
        threading.Thread(
            target=refresh_validators_forever, args=(auth, args.netuid, args.network), daemon=True
        ).start()

    server = ThreadingHTTPServer((host, args.port), make_handler(auth, strategy))
    print(f"tripwire miner listening on {host}:{args.port} ({'mock' if args.mock else args.network})")
    server.serve_forever()


if __name__ == "__main__":
    main()
