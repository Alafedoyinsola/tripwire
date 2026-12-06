#!/usr/bin/env bash
# Runs the local Bittensor chain in the foreground and streams its log.
# Keep this terminal open: WSL stops Ubuntu (and the chain) when nothing is attached.
# Stop with Ctrl-C.
IMAGE=ghcr.io/opentensor/subtensor-localnet:devnet-ready
docker rm -f tripwire_localnet >/dev/null 2>&1
echo "starting local Bittensor chain on ws://127.0.0.1:9944 (Ctrl-C to stop)"
exec docker run --rm --name tripwire_localnet -p 9944:9944 -p 9945:9945 "$IMAGE"
