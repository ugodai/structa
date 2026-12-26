"""Append-only content-addressed DAG store (local filesystem reference)."""
import os
import struct
import tempfile
from pathlib import Path

from .nodes import Atom, Genesis, Operation, digest

MAGIC=b'STRUCTADAG1\0'
class StoreError(Exception):pass
class MissingParentError(StoreError):pass
class CorruptStoreError(StoreError):pass
def _u32(b,p):
    if p+4>len(b):raise CorruptStoreError('truncated u32')
    return struct.unpack_from('>I',b,p)[0]
def _skip(b,p):
    if p>=len(b):raise CorruptStoreError('truncated value')
    tag=b[p];p+=1
    if tag in (0,1,2):return p
    if tag==3:
        if p>=len(b) or b[p] not in (0,1):raise CorruptStoreError('bad integer sign')
        n=_u32(b,p+1);p+=5+n
    elif tag in (4,5):n=_u32(b,p);p+=4+n
    elif tag in (6,7):
        n=_u32(b,p);p+=4
        for _ in range(n):
            if tag==7:
                k=_u32(b,p);p+=4+k
            p=_skip(b,p)
    else:raise CorruptStoreError('unknown value tag')
    if p>len(b):raise CorruptStoreError('truncated value body')
    return p
def parents_from(b):
    if not b:raise CorruptStoreError('empty encoding')
    if b[0] in (1,2):return ()
    if b[0]!=3:raise CorruptStoreError('unknown node kind')
    p=3;n=_u32(b,p);p+=4+n+4
    if p>=len(b):raise CorruptStoreError('truncated actor')
    flag=b[p];p+=1
    if flag==1:p+=32
    elif flag!=0:raise CorruptStoreError('bad actor flag')
    p=_skip(b,p);count=_u32(b,p);p+=4
    if p+count*32!=len(b):raise CorruptStoreError('bad parent section')
    return tuple(b[i:i+32] for i in range(p,p+count*32,32))
def record(d,ps,b):return MAGIC+d+struct.pack('>I',len(ps))+b''.join(ps)+struct.pack('>Q',len(b))+b
def parse(r):
    if len(r)<len(MAGIC)+44 or r[:len(MAGIC)]!=MAGIC:raise CorruptStoreError('bad record header')
    p=len(MAGIC);d=r[p:p+32];p+=32;n=_u32(r,p);p+=4;end=p+n*32
    if end+8>len(r):raise CorruptStoreError('truncated parents')
    ps=tuple(r[i:i+32] for i in range(p,end,32));size=struct.unpack_from('>Q',r,end)[0];b=r[end+8:]
    if len(b)!=size or digest(b)!=d or parents_from(b)!=ps:raise CorruptStoreError('record integrity failure')
    return d,ps,b
class DagStore:
    def __init__(self,path):
        self.path=Path(path);self.path.mkdir(parents=True,exist_ok=True);self._index={};self._load()
    def _path(self,d):
        h=d.hex();return self.path/h[:2]/(h[2:]+'.node')
    def _load(self):
        rows=[]
        for f in self.path.glob('[0-9a-f][0-9a-f]/*.node'):
            d,ps,b=parse(f.read_bytes())
            if f!=self._path(d):raise CorruptStoreError('wrong content-address path')
            rows.append((d,ps))
        by_digest={}
        for d,ps in rows:
            if d in by_digest:raise CorruptStoreError('duplicate record')
            by_digest[d]=ps
        # Filesystem iteration order is unspecified; validate the DAG by
        # repeatedly admitting records whose parents are already available.
        pending=dict(by_digest); available=set()
        while pending:
            ready=[d for d,ps in pending.items() if all(p in available for p in ps)]
            if not ready:
                missing=sorted({p.hex() for ps in pending.values() for p in ps if p not in by_digest})
                detail=('missing parent(s): '+', '.join(missing)) if missing else 'cycle in parent graph'
                raise CorruptStoreError(detail)
            for d in ready:
                self._index[d]=pending.pop(d);available.add(d)
    def put(self,node):
        if not isinstance(node,(Atom,Genesis,Operation)):raise TypeError('expected StructA node')
        d=node.digest;b=node.encoded;ps=tuple(node.parents) if isinstance(node,Operation) else ()
        if digest(b)!=d or parents_from(b)!=ps:raise StoreError('node bytes/digest/parents mismatch')
        if d in self._index:
            if self.get_encoded(d)!=b:raise CorruptStoreError('digest collision/conflicting bytes')
            return d
        missing=[p.hex() for p in ps if p not in self._index]
        if missing:raise MissingParentError('store parents first: '+', '.join(missing))
        target=self._path(d);target.parent.mkdir(parents=True,exist_ok=True)
        fd,tmp=tempfile.mkstemp(dir=target.parent,prefix='.structa-')
        try:
            with os.fdopen(fd,'wb') as f:f.write(record(d,ps,b));f.flush();os.fsync(f.fileno())
            try:os.link(tmp,target)
            except FileExistsError as err:
                od,op,ob=parse(target.read_bytes())
                if (od,op,ob)!=(d,ps,b):raise CorruptStoreError('conflicting content-address record') from err
        finally:
            if os.path.exists(tmp):os.unlink(tmp)
        self._index[d]=ps;return d
    def contains(self,d):return d in self._index
    def get_encoded(self,d):
        if not isinstance(d,bytes) or len(d)!=32:raise ValueError('digest must be 32 bytes')
        if d not in self._index:raise KeyError(d.hex())
        rd,rp,b=parse(self._path(d).read_bytes())
        if rd!=d or rp!=self._index[d]:raise CorruptStoreError('record changed after load')
        return b
    def parents_of(self,d):
        if d not in self._index:raise KeyError(d.hex())
        return self._index[d]
    def __len__(self):return len(self._index)
