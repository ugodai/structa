"""The replicated state machine: which evidence bundles the chain has accepted.

Everything here must be deterministic: no clock, no randomness, no dependence on
set ordering, and only result codes (never error text) reach consensus.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
from enum import IntEnum

from ..anchoring.checkpoints import AnchorTrustStore
from ..evidence.bundle import verify_evidence_bundle
from ..evidence.challenge import BundleExpectation
from ..evidence.quotient_claim import QuotientPolicy

TX_MAGIC = b'STRUCTA-TX\0\x01'
STATE_DOMAIN = b'STRUCTA-APP-STATE-v1\0'
NONCE_DOMAIN = b'STRUCTA-CHAIN-NONCE-v1\0'

class Code(IntEnum):
    OK = 0
    MALFORMED = 1
    UNKNOWN_POLICY = 2
    WRONG_EPOCH = 3
    INVALID_EVIDENCE = 4
    BUDGET_EXCEEDED = 5
    STALE_SEQUENCE = 6

def _atom_type(encoded: bytes) -> dict:
    if encoded[0] != 1: return {'type': None}
    return {'type': encoded[7:7 + int.from_bytes(encoded[3:7], 'big')].decode('utf-8')}

# Observation functions are consensus code: a chain can only name built-in ones.
OBSERVERS = {'atom-type': _atom_type}

def _name(value: str) -> bytes:
    data = value.encode('utf-8')
    return struct.pack('!H', len(data)) + data

def build_tx(policy_id: str, graph_id: str, epoch: int, bundle: bytes) -> bytes:
    return TX_MAGIC + _name(policy_id) + _name(graph_id) + struct.pack('!Q', epoch) + bundle

def decode_tx(tx: bytes) -> tuple[str, str, int, bytes]:
    try:
        if not tx.startswith(TX_MAGIC): raise ValueError('not a StructA transaction')
        pos, names = len(TX_MAGIC), []
        for _ in range(2):
            (size,) = struct.unpack_from('!H', tx, pos); pos += 2
            if pos + size > len(tx): raise ValueError('truncated')
            names.append(tx[pos:pos + size].decode('utf-8')); pos += size
        (epoch,) = struct.unpack_from('!Q', tx, pos)
    except (struct.error, UnicodeDecodeError) as e:
        raise ValueError('malformed transaction') from e
    return names[0], names[1], epoch, tx[pos + 8:]

def chain_nonce(chain_id: str, graph_id: str, epoch: int) -> bytes:
    """A chain cannot draw random challenges; state makes each epoch single-use."""
    return hashlib.sha256(NONCE_DOMAIN + _name(chain_id) + _name(graph_id) + struct.pack('!Q', epoch)).digest()

def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')

class _Config:
    """Trust anchors and policies, fixed at genesis."""
    def __init__(self, raw: dict):
        self.anchors = AnchorTrustStore.from_public_keys([bytes.fromhex(k) for k in raw['anchor_keys']])
        self.witnesses = {w: bytes.fromhex(k) for w, k in raw['witness_keys'].items()}
        self.minimum = raw['minimum_witnesses']
        if not isinstance(self.minimum, int) or not 1 <= self.minimum <= len(self.witnesses):
            raise ValueError('invalid witness threshold')
        self.policies = {}
        for policy_id, p in raw['policies'].items():
            limits = {k: p[k] for k in ('max_nodes', 'max_tables', 'max_steps', 'max_bytes') if k in p}
            self.policies[policy_id] = QuotientPolicy(OBSERVERS[p['observe']], tuple(p['query_fields']),
                tuple(p.get('operations', ())), p.get('contract', 'strict'), policy_id=policy_id, **limits)

class StructaApp:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=30)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS graphs(graph_id TEXT PRIMARY KEY, record BLOB NOT NULL)')
        self.chain_id = self._meta('chain_id', '')
        raw = self._meta('config')
        self.config_bytes = _canonical(raw) if raw else b''
        self.config = _Config(raw) if raw else None
        self.height = self._meta('height', 0)
        self.graphs = {g: json.loads(r) for g, r in self.db.execute('SELECT graph_id, record FROM graphs')}
        self._staged = None

    def close(self) -> None: self.db.close()

    def _meta(self, key, default=None):
        row = self.db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return default if row is None else json.loads(row[0])

    def app_hash(self, graphs=None) -> bytes:
        graphs = self.graphs if graphs is None else graphs
        return hashlib.sha256(STATE_DOMAIN + hashlib.sha256(self.config_bytes).digest() +
                              _canonical([self.chain_id, graphs])).digest()

    def init_chain(self, chain_id: str, app_state: bytes) -> bytes:
        raw = json.loads(app_state)
        self.config = _Config(raw); self.config_bytes = _canonical(raw); self.chain_id = chain_id
        self.db.execute('BEGIN IMMEDIATE')
        for key, value in (('chain_id', chain_id), ('config', raw), ('height', 0)):
            self.db.execute('INSERT OR REPLACE INTO meta VALUES(?,?)', (key, _canonical(value)))
        self.db.execute('COMMIT')
        return self.app_hash()

    def evaluate(self, tx: bytes, graphs: dict, height: int) -> tuple[Code, str | None, dict | None]:
        """(code, graph_id, new record). Reads state, never changes it."""
        try:
            policy_id, graph_id, epoch, bundle = decode_tx(tx)
        except ValueError:
            return Code.MALFORMED, None, None
        policy = self.config.policies.get(policy_id)
        if policy is None: return Code.UNKNOWN_POLICY, None, None
        last = graphs.get(graph_id)
        if epoch != (last['epoch'] + 1 if last else 1): return Code.WRONG_EPOCH, None, None
        expect = BundleExpectation(graph_id, epoch, chain_nonce(self.chain_id, graph_id, epoch))
        result = verify_evidence_bundle(bundle, self.config.anchors, self.config.witnesses, policy,
                                        expect, self.config.minimum)
        if result.status == 'BUDGET_EXCEEDED': return Code.BUDGET_EXCEEDED, None, None
        if not result.valid: return Code.INVALID_EVIDENCE, None, None
        c = result.checkpoint
        if last and c.sequence <= last['sequence']: return Code.STALE_SEQUENCE, None, None
        return Code.OK, graph_id, {'epoch': epoch, 'sequence': c.sequence, 'policy_id': policy_id,
            'checkpoint_hash': c.checkpoint_hash, 'graph_root': c.graph_root,
            'dag_root': c.context.dag_root.hex(), 'height': height}

    def check_tx(self, tx: bytes) -> Code:
        return self.evaluate(tx, self.graphs, self.height + 1)[0]

    def finalize_block(self, height: int, txs) -> tuple[list[Code], bytes]:
        graphs, codes, changed = dict(self.graphs), [], {}
        for tx in txs:
            code, graph_id, record = self.evaluate(tx, graphs, height)
            codes.append(code)
            if code is Code.OK: graphs[graph_id] = changed[graph_id] = record
        self._staged = height, graphs, changed
        return codes, self.app_hash(graphs)

    def commit(self) -> None:
        """Make the last finalized block durable, atomically."""
        if self._staged is None: return
        height, graphs, changed = self._staged
        self.db.execute('BEGIN IMMEDIATE')
        for graph_id, record in changed.items():
            self.db.execute('INSERT OR REPLACE INTO graphs VALUES(?,?)', (graph_id, _canonical(record)))
        self.db.execute('INSERT OR REPLACE INTO meta VALUES(?,?)', ('height', _canonical(height)))
        self.db.execute('COMMIT')
        self.height, self.graphs, self._staged = height, graphs, None

    def query(self, path: str) -> bytes | None:
        """/graph/<id>: the accepted record and the epoch a new bundle must use."""
        if not path.startswith('/graph/') or self.config is None: return None
        graph_id = path[len('/graph/'):]
        record = self.graphs.get(graph_id)
        epoch = record['epoch'] + 1 if record else 1
        return _canonical({'record': record, 'next_epoch': epoch,
                           'next_nonce': chain_nonce(self.chain_id, graph_id, epoch).hex()})
