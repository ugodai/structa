"""External structured provenance archive and bounded completeness audit.

The StructA node DAG commits to node bytes and parent references. This module stores
additional explanatory provenance externally; it deliberately does not claim
that a local archive can prove that no real-world event was omitted.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .encoding import enc
from .storage import CorruptStoreError

RECORD_DOMAIN=b'STRUCTA-PROVENANCE-RECORD-v1\0'
MANIFEST_DOMAIN=b'STRUCTA-PROVENANCE-MANIFEST-v1\0'


def _hex32(value, field):
    if not isinstance(value, str) or len(value)!=64:
        raise ValueError(f'{field} must be 64-character lowercase hex')
    try: raw=bytes.fromhex(value)
    except ValueError as exc: raise ValueError(f'{field} is not hex') from exc
    if raw.hex()!=value: raise ValueError(f'{field} must use lowercase canonical hex')
    return raw

@dataclass(frozen=True, slots=True)
class ProvenanceRecord:
    event_id: str
    node_digest: str
    event_kind: str
    source_refs: tuple[str,...]
    causal_refs: tuple[str,...]
    actor_ref: str|None
    details: dict

    @classmethod
    def create(cls, event_id, node_digest, event_kind, source_refs=(), causal_refs=(), actor_ref=None, details=None):
        if not isinstance(event_id,str) or not event_id: raise ValueError('event_id required')
        if not isinstance(event_kind,str) or not event_kind: raise ValueError('event_kind required')
        _hex32(node_digest,'node_digest')
        sources=tuple(source_refs); causal=tuple(causal_refs)
        for x in causal: _hex32(x,'causal_ref')
        if actor_ref is not None and (not isinstance(actor_ref,str) or not actor_ref): raise ValueError('actor_ref must be non-empty string or None')
        if any(not isinstance(x,str) or not x for x in sources): raise ValueError('source_refs must be non-empty strings')
        if details is None: details={}
        if not isinstance(details,dict): raise ValueError('details must be a mapping')
        # Exercise the exact canonical value domain and reject unsupported values.
        enc(details)
        return cls(event_id,node_digest,event_kind,sources,causal,actor_ref,details)

    def value(self):
        return {'event_id':self.event_id,'node_digest':self.node_digest,'event_kind':self.event_kind,
                'source_refs':list(self.source_refs),'causal_refs':list(self.causal_refs),
                'actor_ref':self.actor_ref,'details':self.details}

    @property
    def canonical_bytes(self): return enc(self.value())
    @property
    def record_digest(self): return hashlib.sha256(RECORD_DOMAIN+self.canonical_bytes).digest()

    @classmethod
    def from_value(cls, v):
        required={'event_id','node_digest','event_kind','source_refs','causal_refs','actor_ref','details'}
        if not isinstance(v,dict) or set(v)!=required: raise ValueError('invalid provenance record fields')
        return cls.create(v['event_id'],v['node_digest'],v['event_kind'],v['source_refs'],v['causal_refs'],v['actor_ref'],v['details'])

class ProvenanceArchive:
    """Append-only per-event JSON archive; no mutation or deletion API."""
    def __init__(self,path):
        self.path=Path(path); self.path.mkdir(parents=True,exist_ok=True)
    def _path(self,event_id):
        key=hashlib.sha256(event_id.encode('utf-8')).hexdigest()
        return self.path/(key+'.prov.json')
    def add(self, record: ProvenanceRecord):
        if not isinstance(record,ProvenanceRecord): raise TypeError('expected ProvenanceRecord')
        target=self._path(record.event_id)
        payload=json.dumps(record.value(),ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')+b'\n'
        if target.exists():
            if target.read_bytes()!=payload: raise ValueError('event_id already exists with different content')
            return record.record_digest
        fd,tmp=tempfile.mkstemp(dir=self.path,prefix='.prov-')
        try:
            with os.fdopen(fd,'wb') as f: f.write(payload); f.flush(); os.fsync(f.fileno())
            try: os.link(tmp,target)
            except FileExistsError as err:
                if target.read_bytes()!=payload: raise ValueError('event_id collision/conflicting record') from err
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        return record.record_digest
    def records(self):
        out=[]
        for p in sorted(self.path.glob('*.prov.json')):
            try:
                v=json.loads(p.read_text('utf-8')); r=ProvenanceRecord.from_value(v)
                if p!=self._path(r.event_id): raise ValueError('record stored under wrong event key')
                out.append(r)
            except Exception as exc: raise CorruptStoreError(f'invalid provenance record {p}: {exc}') from exc
        return tuple(out)
    def commitment(self, covered_node_digests):
        """Commit to current archive records plus an explicit declared coverage set."""
        covered=sorted(set(covered_node_digests))
        for d in covered: _hex32(d,'covered_node_digest')
        rs=sorted((r.record_digest for r in self.records()))
        body=enc({'version':1,'covered_nodes':covered,'record_digests':list(rs)})
        return hashlib.sha256(MANIFEST_DOMAIN+body).hexdigest()

@dataclass(frozen=True, slots=True)
class ProvenanceAudit:
    ok: bool
    archive_record_count: int
    covered_node_count: int
    uncovered_nodes: tuple[str,...]
    dangling_node_refs: tuple[str,...]
    dangling_causal_refs: tuple[str,...]
    duplicate_event_ids: tuple[str,...]
    errors: tuple[str,...]
    commitment: str


def audit_provenance(dag_path, archive_path, covered_node_digests, expected_commitment=None):
    """Check archive integrity and declared coverage against a verified DAG.

    `covered_node_digests` is an explicit claim by the caller, not a fact inferred
    from the DAG. Success means every declared node has >=1 valid archive record
    and every record points to an existing DAG node. It cannot prove that the
    declared set includes every event in the external world.
    """
    from .verify import verify_store
    vr=verify_store(dag_path); errors=list(vr.errors)
    dag_nodes=set()
    root=Path(dag_path)
    for f in root.glob('[0-9a-f][0-9a-f]/*.node'):
        try:
            name=f.parent.name+f.stem
            if len(name)==64: dag_nodes.add(name)
        except Exception: pass
    archive=ProvenanceArchive(archive_path)
    try: records=archive.records()
    except Exception as exc:
        records=(); errors.append(str(exc))
    covered=set(covered_node_digests)
    for d in covered:
        try: _hex32(d,'covered_node_digest')
        except Exception as exc: errors.append(str(exc))
    counts={}; dangling_nodes=set(); dangling_causal=set(); ids=[]
    for r in records:
        ids.append(r.event_id); counts[r.node_digest]=counts.get(r.node_digest,0)+1
        if r.node_digest not in dag_nodes: dangling_nodes.add(r.node_digest)
        for c in r.causal_refs:
            if c not in dag_nodes: dangling_causal.add(c)
    duplicates=tuple(sorted(x for x in set(ids) if ids.count(x)>1))
    uncovered=tuple(sorted(d for d in covered if counts.get(d,0)==0))
    if uncovered: errors.append('declared nodes without provenance records: '+', '.join(uncovered))
    if dangling_nodes: errors.append('provenance records reference missing DAG nodes: '+', '.join(sorted(dangling_nodes)))
    if dangling_causal: errors.append('causal refs point to missing DAG nodes: '+', '.join(sorted(dangling_causal)))
    if not vr.ok: errors.append('DAG integrity verification failed')
    commitment=archive.commitment(covered) if not any('invalid provenance record' in e for e in errors) else ''
    if expected_commitment is not None:
        if not isinstance(expected_commitment,str) or len(expected_commitment)!=64:
            errors.append('expected_commitment must be a 64-character hex digest')
        elif commitment != expected_commitment:
            errors.append('provenance manifest commitment mismatch')
    return ProvenanceAudit(not errors,len(records),len(covered),uncovered,tuple(sorted(dangling_nodes)),tuple(sorted(dangling_causal)),duplicates,tuple(errors),commitment)
