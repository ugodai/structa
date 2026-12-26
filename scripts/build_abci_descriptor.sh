#!/bin/sh
# Regenerate src/abci/abci_v038.binpb from the CometBFT and gogoproto sources.
# Needs: pip install grpcio-tools
set -eu
work=$(mktemp -d); out="$(cd "$(dirname "$0")/.." && pwd)/src/abci/abci_v038.binpb"
git clone -q --depth 1 --branch v0.38.17 https://github.com/cometbft/cometbft "$work/cometbft"
git clone -q --depth 1 --branch v1.7.0 https://github.com/cosmos/gogoproto "$work/gogo"
include=$(python -c 'import grpc_tools,os;print(os.path.join(os.path.dirname(grpc_tools.__file__),"_proto"))')
python -m grpc_tools.protoc -I "$work/cometbft/proto" -I "$work/gogo" -I "$include" \
  --include_imports --descriptor_set_out="$out" tendermint/abci/types.proto
rm -rf "$work"
