#!/usr/bin/env bash
# Runs the real miner and one validator round on the LOCAL chain, then checks
# that weights land. Prerequisites: scripts/localnet_run.sh is running in
# another terminal and scripts/localnet_setup.py has completed.
set -u
cd "$(dirname "$0")/.."
PY=${PY:-python}
P=~/.bittensor/tripwire-localnet
NETUID=$($PY -c "import json;print(json.load(open('$P/localnet.json'))['netuid'])")
MINER_HOT=$($PY -c "import json;print(json.load(open('$P/localnet.json'))['miner_hotkey'])")

$PY neurons/miner.py --network local --netuid "$NETUID" --wallet.path "$P" \
    --wallet.name miner --wallet.hotkey default --port 8091 --host 127.0.0.1 &
MINER=$!
trap 'kill $MINER 2>/dev/null' EXIT
sleep 8   # let the miner load the validator list from the chain

rm -rf /tmp/tripwire_localnet_state   # fresh state, so every domain is new
printf '%s\n' paypa1-secure-login.top inv2moongate.online quiet-garden-bakery.com \
    metamask-wallet-restore.xyz example-plumbing.net > /tmp/tripwire_domains.txt
$PY neurons/validator.py --network local --netuid "$NETUID" --wallet.path "$P" \
    --wallet.name owner --wallet.hotkey validator --domains-file /tmp/tripwire_domains.txt \
    --local-miner "$MINER_HOT=http://127.0.0.1:8091" --tasks 5 --max-rounds 1 \
    --state-dir /tmp/tripwire_localnet_state
echo "miner answers stored by the validator (signed btauth request/response):"
$PY -c "import json;s=json.load(open('/tmp/tripwire_localnet_state/state.json'));[print('  ',d,round(p,3)) for h in s['predictions'] for d,p in s['predictions'][h].items()]"

$PY scripts/localnet_weights_check.py
