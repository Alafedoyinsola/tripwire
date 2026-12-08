#!/usr/bin/env bash
# Local end-to-end demo: real miner processes and the real validator loop over
# HTTP, against the simulated world. Run from the repo root.
set -e
python -m neurons.miner --mock --port 9101 --hotkey alice > /dev/null 2>&1 &
P1=$!
python -m neurons.miner --mock --port 9102 --hotkey alice-sybil > /dev/null 2>&1 &
P2=$!
python -m neurons.miner --mock --port 9103 --hotkey lazy --strategy constant > /dev/null 2>&1 &
P3=$!
python -m neurons.miner --mock --port 9105 --hotkey bob --strategy researcher > /dev/null 2>&1 &
P5=$!
sleep 3
python -m neurons.validator --mock --rounds 60 --tasks 30 \
  --miners alice=http://127.0.0.1:9101,alice-sybil=http://127.0.0.1:9102,lazy=http://127.0.0.1:9103,offline=http://127.0.0.1:9104,bob=http://127.0.0.1:9105
kill $P1 $P2 $P3 $P5
