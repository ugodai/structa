"""Durable local witness state, replay protection, and peer recovery cursors.

SQLite transactions provide atomic local persistence. This is not distributed
consensus or a substitute for externally retained witness evidence.
"""
from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from ..anchoring.anchor_store import _digest
from ..anchoring.witness_receipts import WitnessReceipt
from ..dag.encoding import raw, u
from .gossip import GossipBatch
from .gossip_codec import decode_gossip_batch, encode_gossip_batch

EVENT_DOMAIN=b'STRUCTA-WITNESS-STATE-EVENT-v1\0'

class WitnessStateError(Exception): pass
class WitnessStateCorrupt(WitnessStateError): pass
class ReplayConflict(WitnessStateError): pass

@dataclass(frozen=True, slots=True)
class PeerCursor:
    peer_id: str
    sequence: int
    evidence_hash: str

@dataclass(frozen=True, slots=True)
class StoredReceipt:
    witness_id: str
    sequence: int
    history_commitment: str
    anchor_hash: str
    fingerprint: str


def _receipt_fingerprint(r: WitnessReceipt) -> str:
    payload=(EVENT_DOMAIN+u(len(raw(r.witness_id)),32)+raw(r.witness_id)+
        _digest(r.history_commitment)+_digest(r.genesis_commitment)+u(r.policy_count,32)+
        u(r.latest_sequence,64)+_digest(r.latest_policy_commitment)+
        _digest(r.previous_anchor_hash)+_digest(r.observed_anchor_hash)+r.signature)
    return hashlib.sha256(payload).hexdigest()

def encode_stored_receipt(r: WitnessReceipt) -> bytes:
    return encode_gossip_batch(GossipBatch((), (r,)))

def decode_stored_receipt(body: bytes) -> WitnessReceipt:
    batch = decode_gossip_batch(body)
    if batch.announcements or len(batch.receipts) != 1: raise ValueError('expected exactly one receipt')
    return batch.receipts[0]

class WitnessStateStore:
    def __init__(self,path):
        self.path=str(path)
        Path(self.path).parent.mkdir(parents=True,exist_ok=True)
        self.db=sqlite3.connect(self.path,timeout=30,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, payload_hash TEXT NOT NULL, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE);
        CREATE TABLE IF NOT EXISTS receipts(witness_id TEXT NOT NULL, sequence INTEGER NOT NULL, fingerprint TEXT NOT NULL, history_commitment TEXT NOT NULL, anchor_hash TEXT NOT NULL, PRIMARY KEY(witness_id,sequence,fingerprint));
        CREATE TABLE IF NOT EXISTS receipt_bodies(fingerprint TEXT PRIMARY KEY, body BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS peer_cursors(peer_id TEXT PRIMARY KEY, sequence INTEGER NOT NULL, evidence_hash TEXT NOT NULL);
        ''')
        self.verify_event_log()

    def close(self): self.db.close()
    def __enter__(self): return self
    def __exit__(self,*exc): self.close()

    def _append_event(self,kind,payload_hash):
        row=self.db.execute('SELECT seq,event_hash FROM events ORDER BY seq DESC LIMIT 1').fetchone()
        seq=(row[0]+1) if row else 1; prev=row[1] if row else '00'*32
        event=hashlib.sha256(EVENT_DOMAIN+raw(kind)+u(seq,64)+_digest(payload_hash)+_digest(prev)).hexdigest()
        self.db.execute('INSERT INTO events(seq,kind,payload_hash,previous_hash,event_hash) VALUES(?,?,?,?,?)',(seq,kind,payload_hash,prev,event))

    def verify_event_log(self):
        previous='00'*32; expected=1
        for seq,kind,payload,prev,event in self.db.execute('SELECT seq,kind,payload_hash,previous_hash,event_hash FROM events ORDER BY seq'):
            calculated=hashlib.sha256(EVENT_DOMAIN+raw(kind)+u(seq,64)+_digest(payload)+_digest(previous)).hexdigest()
            if seq!=expected or prev!=previous or event!=calculated: raise WitnessStateCorrupt('witness event log chain invalid')
            previous=event; expected+=1
        return True

    def record_receipt(self,receipt:WitnessReceipt):
        fp=_receipt_fingerprint(receipt); wid=receipt.witness_id; seq=receipt.latest_sequence
        if not wid or seq<1: raise ValueError('invalid witness receipt identity/sequence')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            rows=self.db.execute('SELECT fingerprint FROM receipts WHERE witness_id=? AND sequence=?',(wid,seq)).fetchall()
            if rows:
                if any(row[0]==fp for row in rows): self._store_body(receipt,fp); self.db.execute('COMMIT'); return False
                raise ReplayConflict('conflicting receipt replay for witness and sequence')
            self._insert_receipt(receipt,fp)
            self.db.execute('COMMIT'); return True
        except Exception:
            self.db.execute('ROLLBACK'); raise

    def _store_body(self,receipt,fp):
        self.db.execute('INSERT OR IGNORE INTO receipt_bodies VALUES(?,?)',(fp,encode_stored_receipt(receipt)))

    def _insert_receipt(self,r,fp):
        """Insert inside the caller's transaction."""
        self.db.execute('INSERT INTO receipts VALUES(?,?,?,?,?)',(r.witness_id,r.latest_sequence,fp,r.history_commitment,r.observed_anchor_hash))
        self._store_body(r,fp)
        self._append_event('receipt',fp)

    def signed_receipts(self) -> tuple[WitnessReceipt, ...]:
        """Full receipts in receipts() order. Signatures are not verified here."""
        result=[]
        for row in self.receipts():
            body=self.db.execute('SELECT body FROM receipt_bodies WHERE fingerprint=?',(row.fingerprint,)).fetchone()
            if body is None: raise WitnessStateCorrupt('signed receipt missing: record it again to backfill')
            try:
                r=decode_stored_receipt(body[0])
                summary=StoredReceipt(r.witness_id,r.latest_sequence,r.history_commitment,r.observed_anchor_hash,_receipt_fingerprint(r))
            except ValueError as e: raise WitnessStateCorrupt('stored receipt is malformed') from e
            if summary!=row: raise WitnessStateCorrupt('stored receipt does not match its record')
            result.append(r)
        return tuple(result)

    def receipts(self):
        return tuple(StoredReceipt(*row) for row in self.db.execute('SELECT witness_id,sequence,history_commitment,anchor_hash,fingerprint FROM receipts ORDER BY sequence,witness_id,fingerprint'))

    def update_peer_cursor(self,peer_id:str,sequence:int,evidence_hash:str):
        if not peer_id or sequence<0: raise ValueError('invalid peer cursor')
        _digest(evidence_hash)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old=self.db.execute('SELECT sequence,evidence_hash FROM peer_cursors WHERE peer_id=?',(peer_id,)).fetchone()
            if old and sequence<old[0]: raise ReplayConflict('peer cursor rollback rejected')
            if old and sequence==old[0]:
                if evidence_hash!=old[1]: raise ReplayConflict('conflicting evidence at existing peer cursor')
                self.db.execute('COMMIT'); return False
            payload=hashlib.sha256(raw(peer_id)+u(sequence,64)+_digest(evidence_hash)).hexdigest()
            self.db.execute('INSERT INTO peer_cursors VALUES(?,?,?) ON CONFLICT(peer_id) DO UPDATE SET sequence=excluded.sequence,evidence_hash=excluded.evidence_hash',(peer_id,sequence,evidence_hash))
            self._append_event('peer_cursor',payload)
            self.db.execute('COMMIT'); return True
        except Exception:
            self.db.execute('ROLLBACK'); raise

    def peer_cursors(self):
        return tuple(PeerCursor(*row) for row in self.db.execute('SELECT peer_id,sequence,evidence_hash FROM peer_cursors ORDER BY peer_id'))

    def recovery_snapshot(self):
        self.verify_event_log()
        return (self.receipts(),self.peer_cursors())
