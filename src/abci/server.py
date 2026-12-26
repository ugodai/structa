"""ABCI 2.0 over gRPC for CometBFT v0.38.

python -m structa.abci.server --db app.db --listen 127.0.0.1:26658
"""
from __future__ import annotations

import argparse
import threading
from concurrent import futures
from pathlib import Path

import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

from .app import StructaApp, decode_tx

SERVICE = 'tendermint.abci.ABCI'
PROPOSAL_ACCEPT = 1
MAX_MESSAGE = 64 << 20

def _message_classes():
    files = descriptor_pb2.FileDescriptorSet.FromString(Path(__file__).with_name('abci_v038.binpb').read_bytes())
    pool = descriptor_pool.DescriptorPool()
    for proto in files.file: pool.Add(proto)          # dependencies come first
    service = pool.FindServiceByName(SERVICE)
    return {m.name: (message_factory.GetMessageClass(m.input_type), message_factory.GetMessageClass(m.output_type))
            for m in service.methods}

def _decodes(tx: bytes) -> bool:
    try: decode_tx(tx); return True
    except ValueError: return False

class Handlers:
    """Unimplemented features (state sync, vote extensions) return empty replies."""
    def __init__(self, app: StructaApp):
        self.app = app
        self.lock = threading.Lock()      # CometBFT uses several connections

    def Echo(self, request, response): response.message = request.message
    def Info(self, request, response):
        response.data, response.version, response.app_version = 'structa', '1', 1
        response.last_block_height = self.app.height
        if self.app.height: response.last_block_app_hash = self.app.app_hash()
    def InitChain(self, request, response):
        response.app_hash = self.app.init_chain(request.chain_id, request.app_state_bytes)
    def CheckTx(self, request, response): response.code = int(self.app.check_tx(request.tx))
    def PrepareProposal(self, request, response):
        size = 0
        for tx in request.txs:
            if _decodes(tx) and size + len(tx) <= request.max_tx_bytes:
                response.txs.append(tx); size += len(tx)
    def ProcessProposal(self, request, response):
        response.status = PROPOSAL_ACCEPT if all(map(_decodes, request.txs)) else 2
    def FinalizeBlock(self, request, response):
        codes, response.app_hash = self.app.finalize_block(request.height, request.txs)
        for code in codes: response.tx_results.add(code=int(code))
    def Commit(self, request, response): self.app.commit()
    def Query(self, request, response):
        value = self.app.query(request.path)
        if value is None: response.code = 1
        else: response.value = value
        response.height = self.app.height

def serve(app: StructaApp, listen: str) -> grpc.Server:
    handlers, methods = Handlers(app), {}
    for name, (request_type, response_type) in _message_classes().items():
        def call(request, context, name=name, response_type=response_type):
            response = response_type()
            method = getattr(handlers, name, None)
            if method is not None:
                with handlers.lock: method(request, response)
            return response
        methods[name] = grpc.unary_unary_rpc_method_handler(
            call, request_deserializer=request_type.FromString,
            response_serializer=lambda message: message.SerializeToString())
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8), options=[
        ('grpc.max_receive_message_length', MAX_MESSAGE), ('grpc.max_send_message_length', MAX_MESSAGE)])
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(SERVICE, methods),))
    if not server.add_insecure_port(listen): raise OSError(f'cannot listen on {listen}')
    server.start()
    return server

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('--listen', default='127.0.0.1:26658', help='keep this local: ABCI is unauthenticated')
    args = parser.parse_args(argv)
    serve(StructaApp(args.db), args.listen).wait_for_termination()

if __name__ == '__main__':
    main()
