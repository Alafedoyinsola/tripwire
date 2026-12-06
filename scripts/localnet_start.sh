#!/usr/bin/env bash
# Starts a local Bittensor chain (Opentensor's official localnet image) on ws://127.0.0.1:9944.
set -e
IMAGE=ghcr.io/opentensor/subtensor-localnet:devnet-ready
if docker ps --format '{{.Names}}' | grep -qx tripwire_localnet; then
  echo "localnet already running"; exit 0
fi
docker rm -f tripwire_localnet >/dev/null 2>&1 || true
docker pull -q "$IMAGE"
docker run -d --name tripwire_localnet -p 9944:9944 -p 9945:9945 "$IMAGE" >/dev/null
for i in $(seq 1 60); do
  if (exec 3<>/dev/tcp/127.0.0.1/9944) 2>/dev/null; then echo "localnet up on ws://127.0.0.1:9944"; exit 0; fi
  sleep 2
done
echo "localnet did not come up"; docker logs --tail 30 tripwire_localnet; exit 1
