# StructA on CometBFT

A chain that records which evidence bundles the validators have verified.
Each validator runs CometBFT v0.38 and `structa.abci` as its application, and
each one verifies every bundle itself.

```bash
pip install -e ".[abci]"
python examples/cometbft_testnet.py /path/to/cometbft   # 4 validators on localhost
python -m structa.abci.server --db app.db                # one application
cometbft start --abci grpc --proxy_app 127.0.0.1:26658  # one node
```

## Transaction

`"STRUCTA-TX\0\x01" || name(policy_id) || name(graph_id) || u64 epoch || bundle`,
where `name` is a `u16` length and UTF-8 bytes.

## State rules

- `epoch` must be the last accepted epoch of the graph plus 1.
- The nonce is `H("STRUCTA-CHAIN-NONCE-v1\0" || name(chain_id) || name(graph_id) || epoch)`.
  It is predictable; single use comes from the epoch rule.
- The checkpoint `sequence` must exceed the last accepted one.
- The bundle must be `VALID` under the policy fixed at genesis.
- Only commitments are stored: epoch, sequence, checkpoint hash, graph root, DAG
  root, policy id and height. Bundles stay in the blocks.

Query `/graph/<graph_id>` for the record and the next epoch and nonce. Result
codes are in `structa.abci.Code`.

## Genesis `app_state`

```json
{"anchor_keys": ["<hex>"], "witness_keys": {"w1": "<hex>", "w2": "<hex>"},
 "minimum_witnesses": 2,
 "policies": {"example.atom-type/1": {"observe": "atom-type", "query_fields": ["type"],
   "operations": [], "contract": "strict", "max_steps": 5000000}}}
```

Keys and policies cannot be changed after genesis.

## Determinism

Observation functions are consensus code, so only built-in ones can be named.
Only result codes reach consensus. All validators must run the same StructA and
Python versions: an interpreter limit (recursion, memory) reached on one and not
another would halt agreement.

## Limits

- Not for production. No external audit.
- No fees or gas: anyone who can reach RPC can make validators do verification work.
- No state sync, state proofs, validator-set changes or upgrades.
- CometBFT's default `max_tx_bytes` is 1 MiB (about 2,000 nodes).
- ABCI is unauthenticated; keep it on localhost.
- Tested with the CometBFT 0.38.17 release binary; use the latest 0.38 patch release
  for anything exposed.

## Cosmos SDK

This is not a Cosmos SDK module. The SDK is written in Go, and its state machine
cannot safely call out to a Python process. A module (`x/structa`) would need:

1. a Go implementation of the canonical encodings and bundle verification, checked
   against test vectors produced by this code;
2. `MsgAnchorEvidence` carrying the fields of the transaction above, with trust
   anchors and policies in governed module parameters;
3. gas charged in proportion to the replay steps.

That brings fees, accounts, key rotation, upgrades and IBC. CometBFT 0.38 is what
SDK v0.50 and v0.53 build on; newer SDK releases use newer CometBFT versions.
