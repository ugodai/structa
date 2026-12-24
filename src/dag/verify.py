"""Full integrity audit for a StructA content-addressed DAG store."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import unicodedata
from .nodes import digest
from .storage import MAGIC, CorruptStoreError, parse, parents_from, _u32

@dataclass(frozen=True, slots=True)
class VerificationReport:
    ok: bool
    node_count: int
    atom_count: int
    genesis_count: int
    operation_count: int
    root_count: int
    edge_count: int
    encoded_bytes: int
    errors: tuple[str, ...]


def _take_value(data: bytes, pos: int) -> int:
    """Validate one complete canonical Value and return its end offset."""
    if pos >= len(data): raise ValueError("truncated Value")
    tag=data[pos]; pos+=1
    def length(p):
        if p+4>len(data): raise ValueError("truncated length")
        return int.from_bytes(data[p:p+4],"big"),p+4
    if tag in (0,1,2): return pos
    if tag==3:
        if pos>=len(data) or data[pos] not in (0,1): raise ValueError("invalid integer sign")
        sign=data[pos]; n,p=length(pos+1); end=p+n
        if end>len(data): raise ValueError("truncated integer")
        mag=data[p:end]
        if (n==0 and sign==1) or (n>0 and mag[0]==0): raise ValueError("non-minimal integer")
        return end
    if tag in (4,5):
        n,p=length(pos); end=p+n
        if end>len(data): raise ValueError("truncated scalar")
        if tag==5:
            s=data[p:end].decode("utf-8")
            if unicodedata.normalize("NFC",s)!=s: raise ValueError("non-NFC string")
        return end
    if tag==6:
        n,p=length(pos)
        for _ in range(n): p=_take_value(data,p)
        return p
    if tag==7:
        n,p=length(pos); previous=None
        for _ in range(n):
            k,p=length(p); end=p+k
            if end>len(data): raise ValueError("truncated map key")
            key=data[p:end].decode("utf-8")
            if unicodedata.normalize("NFC",key)!=key: raise ValueError("non-NFC map key")
            kb=data[p:end]
            if previous is not None and kb<=previous: raise ValueError("map keys not strictly canonical-sorted")
            previous=kb; p=_take_value(data,end)
        return p
    raise ValueError(f"unknown Value tag {tag}")


def validate_node_encoding(encoded: bytes) -> tuple[int, tuple[bytes,...]]:
    """Validate node framing and canonical Value encoding; return kind, parents."""
    if len(encoded)<3: raise ValueError("truncated node header")
    kind=encoded[0]
    if kind not in (1,2,3): raise ValueError("unknown node kind")
    pos=3 # kind + schema u16
    if kind==1:
        n,pos2=(int.from_bytes(encoded[pos:pos+4],"big"),pos+4) if pos+4<=len(encoded) else (None,None)
        if n is None: raise ValueError("truncated ATOM type")
        end=pos2+n
        if end>len(encoded): raise ValueError("truncated ATOM type bytes")
        s=encoded[pos2:end].decode("utf-8")
        if unicodedata.normalize("NFC",s)!=s: raise ValueError("non-NFC ATOM type")
        pos=_take_value(encoded,end)
        if pos!=len(encoded): raise ValueError("trailing ATOM bytes")
        return kind,()
    if kind==2:
        if pos>=len(encoded): raise ValueError("truncated GENESIS actor")
        flag=encoded[pos];pos+=1
        if flag==1: pos+=32
        elif flag!=0: raise ValueError("invalid GENESIS actor flag")
        if pos>len(encoded): raise ValueError("truncated GENESIS actor commitment")
        pos=_take_value(encoded,pos)
        if pos!=len(encoded): raise ValueError("trailing GENESIS bytes")
        return kind,()
    if pos+4>len(encoded): raise ValueError("truncated OPERATION code length")
    n=int.from_bytes(encoded[pos:pos+4],"big");pos+=4
    end=pos+n
    if end>len(encoded): raise ValueError("truncated OPERATION code")
    code=encoded[pos:end].decode("utf-8")
    if unicodedata.normalize("NFC",code)!=code: raise ValueError("non-NFC OPERATION code")
    pos=end+4 # operation version
    if pos>=len(encoded): raise ValueError("truncated OPERATION actor")
    flag=encoded[pos];pos+=1
    if flag==1:pos+=32
    elif flag!=0:raise ValueError("invalid OPERATION actor flag")
    if pos>len(encoded):raise ValueError("truncated OPERATION actor commitment")
    pos=_take_value(encoded,pos)
    if pos+4>len(encoded):raise ValueError("missing OPERATION parent count")
    count=int.from_bytes(encoded[pos:pos+4],"big");pos+=4
    if count==0:raise ValueError("OPERATION must have at least one parent")
    if pos+count*32!=len(encoded):raise ValueError("invalid OPERATION parent section")
    return kind,tuple(encoded[i:i+32] for i in range(pos,pos+count*32,32))


def verify_store(path: str|Path) -> VerificationReport:
    """Audit every record, address, canonical encoding, and DAG edge.

    Reports all independently discoverable errors instead of silently skipping
    malformed records. A successful report means internally complete references,
    not proof of external provenance, authorship, or historical truth.
    """
    root=Path(path); errors=[]; rows={}; encoded_total=0
    if not root.exists():
        return VerificationReport(False,0,0,0,0,0,0,0,(f"store path does not exist: {root}",))
    for f in sorted(root.glob("[0-9a-f][0-9a-f]/*.node")):
        try:
            d, envelope_parents, body=parse(f.read_bytes())
            if f != root/d.hex()[:2]/(d.hex()[2:]+".node"):
                raise ValueError("record stored under wrong content address")
            kind, body_parents=validate_node_encoding(body)
            if body_parents != envelope_parents:
                raise ValueError("envelope parent list differs from node bytes")
            if d in rows: raise ValueError("duplicate content digest")
            rows[d]=(kind,body_parents,len(body)); encoded_total+=len(body)
        except Exception as exc:
            errors.append(f"{f}: {type(exc).__name__}: {exc}")
    # Validate reference closure and acyclicity independently of directory order.
    pending=dict(rows); available=set(); edge_count=0
    while pending:
        ready=[d for d,(kind,ps,size) in pending.items() if all(p in available for p in ps)]
        if not ready:
            missing=sorted({p.hex() for _,ps,_ in pending.values() for p in ps if p not in rows})
            if missing: errors.append("missing parent digests: "+", ".join(missing))
            else: errors.append("cycle detected in parent graph")
            break
        for d in ready:
            kind,ps,size=pending.pop(d);available.add(d);edge_count+=len(ps)
    kinds=[v[0] for v in rows.values()]
    atoms=kinds.count(1); geneses=kinds.count(2); ops=kinds.count(3)
    roots=sum(1 for _,ps,_ in rows.values() if not ps)
    return VerificationReport(not errors,len(rows),atoms,geneses,ops,roots,edge_count,encoded_total,tuple(errors))
