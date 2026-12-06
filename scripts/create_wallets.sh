#!/usr/bin/env bash
# Creates the two Tripwire testnet wallets in WSL. Never overwrites existing keys.
#   owner  (coldkey, password-protected) + hotkey "validator"
#   miner  (coldkey, password-protected) + hotkey "default"
# Each key prints a 12-word recovery phrase: write it down and keep it private.
set -e
BTCLI=~/tripwire-venv/bin/btcli

echo
echo "=== Tripwire testnet wallets ==="
echo "You will be asked to choose a password for each coldkey (owner, miner)."
echo "WRITE DOWN every 12-word recovery phrase shown. Never share them."
echo

for w in owner miner; do
  if [ -e ~/.bittensor/wallets/$w/coldkey ]; then
    echo "--- coldkey '$w' already exists, skipping"
  else
    echo "--- creating coldkey '$w'"
    $BTCLI wallet new-coldkey -w $w
  fi
done

make_hotkey() {
  if [ -e ~/.bittensor/wallets/$1/hotkeys/$2 ]; then
    echo "--- hotkey '$1/$2' already exists, skipping"
  else
    echo "--- creating hotkey '$1/$2'"
    $BTCLI wallet new-hotkey -w $1 -H $2
  fi
}
make_hotkey owner validator
make_hotkey miner default

echo
echo "=== Done. Public addresses (safe to share) ==="
$BTCLI wallet list
