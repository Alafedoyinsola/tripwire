"""Read-only check that the chain calls Tripwire uses work on testnet.

No wallet, no tokens, nothing written. Usage:  python tests/check_testnet_read.py [netuid]
"""

import sys

import bittensor as bt

netuid = int(sys.argv[1]) if len(sys.argv) > 1 else 1
client = bt.SyncClient("test")
mg = client.subnets.metagraph(netuid, commitments=False)
if mg is None:
    print(f"subnet {netuid} does not exist on testnet")
    sys.exit(1)
neurons = mg.neurons
served = [n for n in neurons if n.axon]
validators = [n for n in neurons if n.validator_permit]
print(f"testnet subnet {netuid}: {len(neurons)} neurons, {len(served)} serving, "
      f"{len(validators)} with validator permit")
for n in served[:3]:
    print(f"  uid {n.uid}  axon {n.axon}  registered at block {n.block_at_registration}")
print("commit-reveal enabled:", client.subnets.commit_reveal_enabled(netuid))
