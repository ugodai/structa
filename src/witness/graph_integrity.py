"""Portable graph snapshots, integrity manifests, and independent verification."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..dag.encoding import CanonicalEncodingError, raw, u
from ..quotient.partition import same_partition, validate_partition
from .rewrite_witness import RewriteWitness, verify_witness
from .state_encoding import encode_partition_state, partition_state_commitment
from .structural_invariants import TransformationSystem
from .witness_encoding import (
    encode_rewrite_witness,
    rewrite_witness_hash,
    witnessed_transition_commitment,
)

SNAPSHOT_MAGIC=b"STRUCTA-WITNESSED-GRAPH-SNAPSHOT\0"
SNAPSHOT_VERSION=1
WITNESS_MAGIC=b"STRUCTA-REWRITE-WITNESS\0"
STATE_MAGIC=b"STRUCTA-PARTITION-STATE\0"
SNAPSHOT_DOMAIN=b"STRUCTA-GRAPH-SNAPSHOT-HASH-v1\0"
ROOT_DOMAIN=b"STRUCTA-GRAPH-ROOT-v1\0"
MANIFEST_MAGIC=b"STRUCTA-GRAPH-INTEGRITY-MANIFEST\0"

def _blob(b: bytes) -> bytes: return u(len(b),32)+b

def _system_bytes(s: TransformationSystem) -> bytes:
    return (_blob(raw(s.name)) + bytes((s.preserves_carrier,s.allows_merge,s.allows_split,s.allows_add,s.allows_remove)))

@dataclass(frozen=True, slots=True)
class SnapshotVertex:
    vertex_id: int
    partition: tuple

@dataclass(frozen=True, slots=True)
class SnapshotEdge:
    source: int
    target: int
    revision: int
    kind: str
    witness: RewriteWitness

@dataclass(frozen=True, slots=True)
class GraphSnapshot:
    system: TransformationSystem
    vertices: tuple[SnapshotVertex,...]
    edges: tuple[SnapshotEdge,...]

@dataclass(frozen=True, slots=True)
class IntegrityManifest:
    version: int
    snapshot_hash: str
    vertex_commitments: tuple[str,...]
    witness_hashes: tuple[str,...]
    transition_commitments: tuple[str,...]
    graph_root: str

@dataclass(frozen=True, slots=True)
class IndependentVerification:
    valid: bool
    errors: tuple[str,...]
    graph_root: str | None


class _Reader:
    def __init__(self, data: bytes): self.data=data; self.pos=0
    def take(self,n):
        if n<0 or self.pos+n>len(self.data): raise CanonicalEncodingError("truncated canonical data")
        b=self.data[self.pos:self.pos+n]; self.pos+=n; return b
    def integer(self,bits): return int.from_bytes(self.take(bits//8),'big')
    def blob(self): return self.take(self.integer(32))
    def done(self):
        if self.pos != len(self.data): raise CanonicalEncodingError("trailing bytes")

def _decode_value(r):
    tag=r.take(1)[0]
    if tag==0:return None
    if tag==1:return False
    if tag==2:return True
    if tag==3:
        sign=r.take(1)[0]; n=r.integer(32); b=r.take(n)
        if sign not in (0,1) or (n and b[0]==0): raise CanonicalEncodingError("non-canonical integer")
        v=int.from_bytes(b,'big'); return -v if sign else v
    if tag==4:return r.blob()
    if tag==5:
        try:return r.blob().decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError("invalid UTF-8") from e
    if tag==6:return tuple(_decode_value(r) for _ in range(r.integer(32)))
    if tag==7:
        out={}
        for _ in range(r.integer(32)):
            k=r.blob().decode('utf-8')
            if k in out: raise CanonicalEncodingError("duplicate map key")
            out[k]=_decode_value(r)
        return out
    raise CanonicalEncodingError("unknown canonical value tag")

def _decode_partition_payload(data):
    r=_Reader(data); blocks=[]
    for _ in range(r.integer(32)):
        b=_Reader(r.blob()); members=[]
        for _ in range(b.integer(32)):
            item=_Reader(b.blob()); members.append(_decode_value(item)); item.done()
        b.done(); blocks.append(tuple(members))
    r.done(); return tuple(blocks)

def _decode_partition_state(data):
    r=_Reader(data)
    if r.take(len(STATE_MAGIC))!=STATE_MAGIC or r.integer(16)!=1: raise CanonicalEncodingError("unsupported partition state encoding")
    result=_decode_partition_payload(data[r.pos:])
    if encode_partition_state(result)!=data: raise CanonicalEncodingError("non-canonical partition state")
    return result

def _decode_witness(data):
    r=_Reader(data)
    if r.take(len(WITNESS_MAGIC))!=WITNESS_MAGIC or r.integer(16)!=2: raise CanonicalEncodingError("unsupported witness encoding")
    def string():
        try:return r.blob().decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError("invalid witness UTF-8") from e
    system,operation=string(),string()
    before=_decode_partition_payload(r.blob()); after=_decode_partition_payload(r.blob())
    affected=tuple(_decode_value(_Reader(x)) for x in (r.blob() for _ in range(r.integer(32))))
    rationale=string(); claim_digest=r.blob(); r.done()
    w=RewriteWitness(system,operation,before,after,affected,rationale,claim_digest)
    if encode_rewrite_witness(w)!=data: raise CanonicalEncodingError("non-canonical witness")
    return w

def decode_graph_snapshot(data: bytes) -> GraphSnapshot:
    """Strictly decode a v1 snapshot and reject non-canonical/trailing data."""
    r=_Reader(data)
    if r.take(len(SNAPSHOT_MAGIC))!=SNAPSHOT_MAGIC or r.integer(16)!=SNAPSHOT_VERSION:
        raise CanonicalEncodingError("unsupported graph snapshot format")
    sr=_Reader(r.blob())
    try:name=sr.blob().decode('utf-8')
    except UnicodeDecodeError as e: raise CanonicalEncodingError("invalid system name") from e
    flags=sr.take(5); sr.done()
    if any(x not in (0,1) for x in flags): raise CanonicalEncodingError("invalid transformation flags")
    system=TransformationSystem(name,*map(bool,flags))
    vertices=[]
    for _ in range(r.integer(32)):
        vid=r.integer(32); partition=_decode_partition_state(r.blob())
        vertices.append(SnapshotVertex(vid,partition))
    edges=[]
    for _ in range(r.integer(32)):
        source,target,revision=r.integer(32),r.integer(32),r.integer(64)
        try:kind=r.blob().decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError("invalid edge kind") from e
        witness=_decode_witness(r.blob())
        edges.append(SnapshotEdge(source,target,revision,kind,witness))
    r.done()
    result=GraphSnapshot(system,tuple(vertices),tuple(edges))
    if encode_graph_snapshot(result)!=data: raise CanonicalEncodingError("non-canonical graph snapshot")
    return result

def encode_graph_snapshot(snapshot: GraphSnapshot) -> bytes:
    out=bytearray(SNAPSHOT_MAGIC+u(SNAPSHOT_VERSION,16)+_blob(_system_bytes(snapshot.system)))
    out.extend(u(len(snapshot.vertices),32))
    for v in snapshot.vertices:
        out.extend(u(v.vertex_id,32)); out.extend(_blob(encode_partition_state(v.partition)))
    out.extend(u(len(snapshot.edges),32))
    for e in snapshot.edges:
        out.extend(u(e.source,32)+u(e.target,32)+u(e.revision,64))
        out.extend(_blob(raw(e.kind))+_blob(encode_rewrite_witness(e.witness)))
    return bytes(out)

def snapshot_hash(snapshot: GraphSnapshot) -> str:
    return hashlib.sha256(SNAPSHOT_DOMAIN+encode_graph_snapshot(snapshot)).hexdigest()

def _root(snapshot_digest: str, vertex_hashes, witness_hashes, transition_hashes) -> str:
    payload=bytes.fromhex(snapshot_digest)
    for group in (vertex_hashes,witness_hashes,transition_hashes):
        payload += u(len(group),32)+b''.join(_blob(bytes.fromhex(x)) for x in group)
    return hashlib.sha256(ROOT_DOMAIN+payload).hexdigest()

def encode_integrity_manifest(manifest: IntegrityManifest) -> bytes:
    out=bytearray(MANIFEST_MAGIC+u(manifest.version,16))
    def digest(value):
        try:b=bytes.fromhex(value)
        except (TypeError,ValueError) as e: raise ValueError("manifest digest must be hex") from e
        if len(b)!=32: raise ValueError("manifest digest must be 32 bytes")
        return b
    out.extend(digest(manifest.snapshot_hash))
    for group in (manifest.vertex_commitments,manifest.witness_hashes,manifest.transition_commitments):
        out.extend(u(len(group),32))
        for value in group: out.extend(digest(value))
    out.extend(digest(manifest.graph_root))
    return bytes(out)

def decode_integrity_manifest(data: bytes) -> IntegrityManifest:
    r=_Reader(data)
    if r.take(len(MANIFEST_MAGIC))!=MANIFEST_MAGIC: raise CanonicalEncodingError("unsupported manifest format")
    version=r.integer(16); snapshot=r.take(32).hex(); groups=[]
    for _ in range(3): groups.append(tuple(r.take(32).hex() for _ in range(r.integer(32))))
    root=r.take(32).hex(); r.done()
    result=IntegrityManifest(version,snapshot,*groups,root)
    if encode_integrity_manifest(result)!=data: raise CanonicalEncodingError("non-canonical manifest")
    return result

def build_integrity_manifest(snapshot: GraphSnapshot) -> IntegrityManifest:
    vertices=tuple(partition_state_commitment(v.partition) for v in snapshot.vertices)
    witnesses=tuple(rewrite_witness_hash(e.witness).hex() for e in snapshot.edges)
    transitions=tuple(witnessed_transition_commitment(vertices[e.source],e.witness,vertices[e.target]) for e in snapshot.edges)
    sh=snapshot_hash(snapshot)
    return IntegrityManifest(1,sh,vertices,witnesses,transitions,_root(sh,vertices,witnesses,transitions))

def verify_graph_snapshot(snapshot: GraphSnapshot, manifest: IntegrityManifest) -> IndependentVerification:
    errors=[]
    if manifest.version != 1: errors.append('unsupported manifest version')
    if tuple(v.vertex_id for v in snapshot.vertices) != tuple(range(len(snapshot.vertices))):
        errors.append('vertex identifiers must be contiguous and ordered')
    seen=[]
    for v in snapshot.vertices:
        try:
            validate_partition(v.partition)
        except ValueError as exc:
            return IndependentVerification(False,(f'vertex {v.vertex_id}: invalid partition: {exc}',),None)
        if any(same_partition(v.partition,p) for p in seen): errors.append(f'vertex {v.vertex_id}: duplicate partition')
        seen.append(v.partition)
    try:
        expected=build_integrity_manifest(snapshot)
    except (IndexError, ValueError, TypeError) as exc:
        return IndependentVerification(False,(f'invalid snapshot: {exc}',),None)
    if manifest.snapshot_hash != expected.snapshot_hash: errors.append('snapshot hash mismatch')
    if manifest.vertex_commitments != expected.vertex_commitments: errors.append('vertex commitments mismatch')
    if manifest.witness_hashes != expected.witness_hashes: errors.append('witness hashes mismatch')
    if manifest.transition_commitments != expected.transition_commitments: errors.append('transition commitments mismatch')
    if manifest.graph_root != expected.graph_root: errors.append('graph root mismatch')
    for i,e in enumerate(snapshot.edges):
        if e.source<0 or e.target<0 or e.source>=len(snapshot.vertices) or e.target>=len(snapshot.vertices):
            errors.append(f'edge {i}: unknown endpoint'); continue
        result=verify_witness(e.witness,snapshot.system)
        if not result.valid: errors.extend(f'edge {i}: {x}' for x in result.errors)
        if result.operation=='invalid': continue
        if not same_partition(e.witness.before, snapshot.vertices[e.source].partition): errors.append(f'edge {i}: source partition mismatch')
        if not same_partition(e.witness.after, snapshot.vertices[e.target].partition): errors.append(f'edge {i}: target partition mismatch')
    return IndependentVerification(not errors,tuple(errors),expected.graph_root)
