import hashlib
import unicodedata
from dataclasses import dataclass

from .encoding import encode_atom, encode_genesis, encode_operation, raw

DOMAIN=b'STRUCTA-NODE-v1\0'
def digest(b):return hashlib.sha256(DOMAIN+b).digest()
class FrozenDict(dict):
    def _no(self,*a,**k):raise TypeError('immutable mapping')
    __setitem__=__delitem__=clear=pop=popitem=setdefault=update=_no
def freeze(x):
    if isinstance(x,dict):
        d={}
        for k,v in x.items():
            nk=unicodedata.normalize('NFC',k)
            if nk in d:raise ValueError('duplicate NFC key')
            d[nk]=freeze(v)
        f=FrozenDict();dict.update(f,d);return f
    if isinstance(x,(list,tuple)):return tuple(freeze(v) for v in x)
    if x is None or isinstance(x,(str,bytes,int,bool)):return x
    raise TypeError(f'unsupported value: {type(x).__name__}')
@dataclass(frozen=True,slots=True)
class Node:
    encoded:bytes
    digest:bytes
@dataclass(frozen=True,slots=True)
class Atom(Node):
    atom_type:str;payload:object;schema_version:int=1
    @classmethod
    def create(cls,t,p,schema_version=1):
        t=raw(t).decode();p=freeze(p);b=encode_atom(t,p,schema_version);return cls(b,digest(b),t,p,schema_version)
@dataclass(frozen=True,slots=True)
class Genesis(Node):
    actor_commitment:bytes|None;parameters:object;schema_version:int=1
    @classmethod
    def create(cls,actor_commitment=None,parameters=None,schema_version=1):
        p=freeze(parameters);b=encode_genesis(actor_commitment,p,schema_version);return cls(b,digest(b),actor_commitment,p,schema_version)
@dataclass(frozen=True,slots=True)
class Operation(Node):
    operation_code:str;operation_version:int;actor_commitment:bytes|None;parameters:object;parents:tuple;schema_version:int=1
    @classmethod
    def create(cls,code,version,parents,actor_commitment=None,parameters=None,schema_version=1):
        code=raw(code).decode();p=freeze(parameters);parents=tuple(parents);b=encode_operation(code,version,actor_commitment,p,parents,schema_version);return cls(b,digest(b),code,version,actor_commitment,p,parents,schema_version)
