"""Append-only local reference store for externally anchoring graph roots."""
from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..dag.encoding import raw, u
from ..witness.graph_integrity import GraphSnapshot, IntegrityManifest, verify_graph_snapshot

ANCHOR_DOMAIN=b"STRUCTA-GRAPH-ANCHOR-RECORD-v1\0"
ZERO_HASH="00"*32

@dataclass(frozen=True, slots=True)
class AnchorRecord:
    graph_id: str
    sequence: int
    graph_root: str
    snapshot_hash: str
    previous_record_hash: str
    record_hash: str
    observed_at: str | None = None

def _digest(value: str) -> bytes:
    try: b=bytes.fromhex(value)
    except (TypeError,ValueError) as e: raise ValueError("digest must be hexadecimal") from e
    if len(b)!=32: raise ValueError("digest must be 32 bytes")
    return b

def anchor_record_hash(graph_id, sequence, graph_root, snapshot_hash, previous_record_hash, observed_at=None):
    gid=raw(graph_id); ts=raw(observed_at or "")
    payload=(u(len(gid),32)+gid+u(sequence,64)+_digest(graph_root)+_digest(snapshot_hash)
             +_digest(previous_record_hash)+u(len(ts),32)+ts)
    return hashlib.sha256(ANCHOR_DOMAIN+payload).hexdigest()

class AnchorStore(Protocol):
    def append(self, graph_id: str, manifest: IntegrityManifest, observed_at: str | None = None) -> AnchorRecord: ...
    def get(self, graph_id: str, sequence: int | None = None) -> AnchorRecord | None: ...
    def history(self, graph_id: str) -> tuple[AnchorRecord,...]: ...

class SQLiteAnchorStore:
    """SQLite reference backend; records are append-only through this API."""
    def __init__(self, path: str | Path):
        self.path=str(path)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS anchors (
                graph_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                graph_root TEXT NOT NULL, snapshot_hash TEXT NOT NULL,
                previous_record_hash TEXT NOT NULL, record_hash TEXT NOT NULL,
                observed_at TEXT, PRIMARY KEY(graph_id, sequence), UNIQUE(graph_id, record_hash))""")
    def _connect(self): return sqlite3.connect(self.path, timeout=10)
    def history(self, graph_id):
        with self._connect() as db:
            rows=db.execute("SELECT graph_id,sequence,graph_root,snapshot_hash,previous_record_hash,record_hash,observed_at FROM anchors WHERE graph_id=? ORDER BY sequence",(graph_id,)).fetchall()
        return tuple(AnchorRecord(*r) for r in rows)
    def get(self, graph_id, sequence=None):
        with self._connect() as db:
            if sequence is None: row=db.execute("SELECT graph_id,sequence,graph_root,snapshot_hash,previous_record_hash,record_hash,observed_at FROM anchors WHERE graph_id=? ORDER BY sequence DESC LIMIT 1",(graph_id,)).fetchone()
            else: row=db.execute("SELECT graph_id,sequence,graph_root,snapshot_hash,previous_record_hash,record_hash,observed_at FROM anchors WHERE graph_id=? AND sequence=?",(graph_id,sequence)).fetchone()
        return AnchorRecord(*row) if row else None
    def append(self, graph_id, manifest, observed_at=None):
        if not graph_id: raise ValueError("graph_id must be non-empty")
        _digest(manifest.graph_root); _digest(manifest.snapshot_hash)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT sequence,record_hash,graph_root,snapshot_hash FROM anchors WHERE graph_id=? ORDER BY sequence DESC LIMIT 1",(graph_id,)).fetchone()
            seq=1 if row is None else row[0]+1
            previous=ZERO_HASH if row is None else row[1]
            if row and row[2:4]==(manifest.graph_root,manifest.snapshot_hash):
                raise ValueError("identical graph root is already the latest anchor")
            rh=anchor_record_hash(graph_id,seq,manifest.graph_root,manifest.snapshot_hash,previous,observed_at)
            db.execute("INSERT INTO anchors VALUES(?,?,?,?,?,?,?)",(graph_id,seq,manifest.graph_root,manifest.snapshot_hash,previous,rh,observed_at))
        return AnchorRecord(graph_id,seq,manifest.graph_root,manifest.snapshot_hash,previous,rh,observed_at)

@dataclass(frozen=True, slots=True)
class AnchorVerification:
    valid: bool
    errors: tuple[str,...]
    record: AnchorRecord | None

def verify_anchor_history(records: tuple[AnchorRecord,...]) -> AnchorVerification:
    errors=[]; previous=ZERO_HASH
    if not records: errors.append("anchor history is empty")
    graph_id=records[0].graph_id if records else None
    for i,r in enumerate(records,1):
        if r.graph_id != graph_id: errors.append(f"record {i}: graph id mismatch")
        if r.sequence != i: errors.append(f"record {i}: sequence gap or rollback")
        if r.previous_record_hash != previous: errors.append(f"record {i}: previous hash mismatch")
        expected=anchor_record_hash(r.graph_id,r.sequence,r.graph_root,r.snapshot_hash,r.previous_record_hash,r.observed_at)
        if r.record_hash != expected: errors.append(f"record {i}: record hash mismatch")
        previous=r.record_hash
    return AnchorVerification(not errors,tuple(errors),records[-1] if records else None)

def verify_snapshot_against_anchor(snapshot: GraphSnapshot, manifest: IntegrityManifest, record: AnchorRecord) -> AnchorVerification:
    errors=[]
    result=verify_graph_snapshot(snapshot,manifest)
    if not result.valid: errors.extend(f"manifest: {e}" for e in result.errors)
    if manifest.graph_root != record.graph_root: errors.append("anchored graph root mismatch")
    if manifest.snapshot_hash != record.snapshot_hash: errors.append("anchored snapshot hash mismatch")
    if record.record_hash != anchor_record_hash(record.graph_id,record.sequence,record.graph_root,record.snapshot_hash,record.previous_record_hash,record.observed_at): errors.append("anchor record hash mismatch")
    return AnchorVerification(not errors,tuple(errors),record)
