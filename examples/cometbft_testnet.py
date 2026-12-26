"""Run a real CometBFT v0.38 network with StructA as its application.

    pip install -e ".[abci]"
    python examples/cometbft_testnet.py /path/to/cometbft

Starts four validators and four application processes on localhost, submits
evidence bundles, restarts one node and checks that all replicas agree.
"""
from __future__ import annotations
import base64, json, runpy, shutil, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from structa import *
from structa.abci import Code, build_tx, chain_nonce, decode_tx
from structa.anchoring import checkpoints as cp

EXAMPLE = runpy.run_path(str(Path(__file__).with_name('end_to_end.py')))
public = EXAMPLE['public']
POLICY_ID = 'example.atom-type/1'
NODES = 4

class Producer:
    """Holds the keys; in a real system anchor and witnesses are separate parties."""
    def __init__(self, work: Path):
        self.work = work
        self.anchor = Ed25519PrivateKey.generate()
        self.witnesses = {w: Ed25519PrivateKey.generate() for w in ('w1', 'w2')}
        self.anchors = SQLiteAnchorStore(work / 'anchors.db')
        self._states = {}

    def state(self, graph_id: str, version: int):
        """A graph and its anchor record; versions must be anchored in order."""
        if version not in self._states:
            store, snapshot, manifest, claim = EXAMPLE['build_graph'](self.work / f'dag{version}', 10 * version)
            record = self.anchors.append(graph_id, manifest)
            self._states[version] = store, snapshot, manifest, claim, record
        return self._states[version]

    def genesis_state(self) -> dict:
        return {'anchor_keys': [public(self.anchor).hex()],
                'witness_keys': {w: public(k).hex() for w, k in self.witnesses.items()},
                'minimum_witnesses': 2,
                'policies': {POLICY_ID: {'observe': 'atom-type', 'query_fields': ['type']}}}

    def transaction(self, chain_id: str, graph_id: str, epoch: int, version: int) -> bytes:
        store, snapshot, manifest, claim, record = self.state(graph_id, version)
        policy = QuotientPolicy(EXAMPLE['observe'], ('type',), policy_id=POLICY_ID)
        context = CheckpointContext(quotient_policy_hash(policy), bundle_dag_root(store, snapshot),
                                    epoch, chain_nonce(chain_id, graph_id, epoch))
        signed = cp.sign_anchor_checkpoint(cp.create_anchor_checkpoint(record, context), self.anchor)
        trust = cp.AnchorTrustStore.from_public_keys([public(self.anchor)])
        receipts = tuple(create_graph_receipt(signed, trust, w, k) for w, k in self.witnesses.items())
        bundle = build_evidence_bundle(store, snapshot, manifest, signed, receipts, claim)
        return build_tx(POLICY_ID, graph_id, epoch, bundle)

def rpc(node: int, method: str, **params):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
    request = urllib.request.Request(f'http://127.0.0.1:{27000 + node * 10}', body,
                                     {'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.load(reply)

def wait_for(check, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        try:
            value = check()
            if value: return value
        except (OSError, KeyError, ValueError): pass
        time.sleep(0.3)
    raise TimeoutError('network did not reach the expected state')

def height(node): return int(rpc(node, 'status')['result']['sync_info']['latest_block_height'])

def submit(node, tx):
    result = rpc(node, 'broadcast_tx_commit', tx=base64.b64encode(tx).decode())
    result = result['result']
    check = result['check_tx'].get('code', 0)
    return Code(check or result['tx_result'].get('code', 0))

def graph(node, graph_id):
    response = rpc(node, 'abci_query', path=f'/graph/{graph_id}')['result']['response']
    return json.loads(base64.b64decode(response['value']))

def run(binary: str, work: Path) -> dict:
    producer = Producer(work)
    net = work / 'net'
    subprocess.run([binary, 'testnet', '--v', str(NODES), '--o', str(net), '--populate-persistent-peers=false'],
                   check=True, capture_output=True)
    ids = [subprocess.run([binary, 'show-node-id', '--home', str(net / f'node{i}')],
                          check=True, capture_output=True, text=True).stdout.strip() for i in range(NODES)]
    for i in range(NODES):
        path = net / f'node{i}' / 'config' / 'genesis.json'
        genesis = json.loads(path.read_text())
        genesis['app_state'] = producer.genesis_state()
        path.write_text(json.dumps(genesis))
    chain_id = genesis['chain_id']
    processes = {}

    def start(name, command):
        log = open(work / f'{name}.log', 'ab')
        processes[name] = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)

    def start_app(i):
        start(f'app{i}', [sys.executable, '-m', 'structa.abci.server', '--db', str(work / f'app{i}.db'),
                          '--listen', f'127.0.0.1:{28000 + i}'])

    def start_node(i):
        peers = ','.join(f'{ids[j]}@127.0.0.1:{26001 + j * 10}' for j in range(NODES) if j != i)
        start(f'node{i}', [binary, 'start', '--home', str(net / f'node{i}'), '--abci', 'grpc',
              '--proxy_app', f'127.0.0.1:{28000 + i}', '--rpc.laddr', f'tcp://127.0.0.1:{27000 + i * 10}',
              '--p2p.laddr', f'tcp://127.0.0.1:{26001 + i * 10}', '--p2p.persistent_peers', peers])

    for i in range(NODES):
        path = net / f'node{i}' / 'config' / 'config.toml'
        path.write_text(path.read_text().replace('allow_duplicate_ip = false', 'allow_duplicate_ip = true')
                        .replace('addr_book_strict = true', 'addr_book_strict = false'))
    try:
        for i in range(NODES): start_app(i)
        time.sleep(1)
        for i in range(NODES): start_node(i)
        wait_for(lambda: all(height(i) >= 2 for i in range(NODES)))
        results, g = {}, 'example-graph'
        tx = lambda epoch, version, chain=chain_id: producer.transaction(chain, g, epoch, version)
        first = tx(1, 0)
        results['valid bundle'] = submit(0, first)
        _, _, _, bundle = decode_tx(first)
        results['accepted bundle replayed as epoch 2'] = submit(1, build_tx(POLICY_ID, g, 2, bundle))
        results['old epoch'] = submit(2, tx(1, 1))
        results['graph state already registered'] = submit(3, tx(2, 0))
        tampered = bytearray(tx(2, 1)); tampered[-1] ^= 1
        results['tampered bundle'] = submit(0, bytes(tampered))
        results['signed for another chain'] = submit(1, tx(2, 1, 'another-chain'))

        # one validator goes away; the other three keep going, then it catches up
        for name in ('node3', 'app3'):
            processes[name].terminate(); processes[name].wait()
        results['new state with one node down'] = submit(0, tx(2, 1))
        start_app(3); time.sleep(1); start_node(3)
        target = height(0)
        wait_for(lambda: height(3) >= target)
        records = wait_for(lambda: (lambda r: r if len({json.dumps(x, sort_keys=True) for x in r}) == 1 else None)(
            [graph(i, 'example-graph') for i in range(NODES)]))
        at = str(min(height(i) for i in range(NODES)))
        hashes = {rpc(i, 'header', height=at)['result']['header']['app_hash'] for i in range(NODES)}
        return {'results': {k: v.name for k, v in results.items()}, 'record': records[0]['record'],
                'replicas_agree': len(hashes) == 1, 'height': int(at)}
    finally:
        for process in processes.values(): process.terminate()
        for process in processes.values():
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill()

if __name__ == '__main__':
    if len(sys.argv) != 2: sys.exit(__doc__)
    directory = Path(tempfile.mkdtemp())
    try:
        report = run(sys.argv[1], directory)
    except Exception:
        print(f'logs kept in {directory}', file=sys.stderr)
        raise
    print(json.dumps(report, indent=2))
    shutil.rmtree(directory)
