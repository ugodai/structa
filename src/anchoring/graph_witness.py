"""Stateful graph witness: signs only checkpoints that extend what it signed before.

The state is as trustworthy as its database. A deleted or rolled-back file makes
the witness forget, and the first history seen for a graph is taken on trust.
"""
from __future__ import annotations

import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .anchor_store import ZERO_HASH, AnchorRecord, anchor_record_hash
from .checkpoints import AnchorTrustStore, SignedAnchorCheckpoint, verify_signed_anchor_checkpoint
from .graph_receipts import GraphReceipt, create_graph_receipt


class WitnessRefusal(ValueError): pass

class GraphWitness:
    def __init__(self, path, witness_id: str, private_key: Ed25519PrivateKey, anchor_trust: AnchorTrustStore):
        if not witness_id: raise ValueError('invalid witness ID')
        self.witness_id = witness_id; self._key = private_key; self._trust = anchor_trust
        self.db = sqlite3.connect(str(path), timeout=30, isolation_level=None)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS witnessed(witness_id TEXT NOT NULL, graph_id TEXT NOT NULL, '
                        'sequence INTEGER NOT NULL, record_hash TEXT NOT NULL, PRIMARY KEY(witness_id, graph_id))')

    def close(self) -> None: self.db.close()

    def witness(self, signed: SignedAnchorCheckpoint, history: tuple[AnchorRecord, ...]) -> GraphReceipt:
        """history: anchor records covering everything after the last witnessed one
        (from sequence 1 on first contact). Older records are ignored."""
        if not verify_signed_anchor_checkpoint(signed, self._trust): raise WitnessRefusal('untrusted checkpoint')
        target = signed.checkpoint
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT sequence, record_hash FROM witnessed WHERE witness_id=? AND graph_id=?',
                                  (self.witness_id, target.graph_id)).fetchone()
            sequence, previous = row or (0, ZERO_HASH)
            if target.sequence < sequence: raise WitnessRefusal('rollback: older than the last witnessed sequence')
            if target.sequence == sequence:
                if target.record_hash != previous: raise WitnessRefusal('fork: different record at a witnessed sequence')
                last = next((r for r in history if r.sequence == sequence), None)
                if last is None: raise WitnessRefusal('witnessed record missing from history')
                self._check(last, target.graph_id)
            else:
                for record in (r for r in history if sequence < r.sequence <= target.sequence):
                    if record.sequence != sequence + 1: raise WitnessRefusal('history has a gap or duplicate')
                    if record.previous_record_hash != previous: raise WitnessRefusal('fork: history does not extend witnessed record')
                    self._check(record, target.graph_id)
                    sequence, previous, last = record.sequence, record.record_hash, record
                if sequence != target.sequence: raise WitnessRefusal('history does not reach the checkpoint')
            if (last.record_hash, last.graph_root, last.snapshot_hash) != (
                    target.record_hash, target.graph_root, target.snapshot_hash):
                raise WitnessRefusal('checkpoint does not match history')
            receipt = create_graph_receipt(signed, self._trust, self.witness_id, self._key)
            self.db.execute('INSERT OR REPLACE INTO witnessed VALUES(?,?,?,?)',
                            (self.witness_id, target.graph_id, target.sequence, target.record_hash))
            # durable before the signature leaves this method
            self.db.execute('COMMIT')
            return receipt
        except Exception:
            self.db.execute('ROLLBACK'); raise

    @staticmethod
    def _check(record: AnchorRecord, graph_id: str) -> None:
        try:
            expected = anchor_record_hash(record.graph_id, record.sequence, record.graph_root,
                record.snapshot_hash, record.previous_record_hash, record.observed_at)
        except ValueError as e: raise WitnessRefusal('malformed history record') from e
        if record.graph_id != graph_id or record.record_hash != expected:
            raise WitnessRefusal('invalid history record')
