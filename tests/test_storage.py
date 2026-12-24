import pytest
from structa import Atom,Genesis,Operation,DagStore,MissingParentError,CorruptStoreError

def test_store_reopen_and_idempotence(tmp_path):
 s=DagStore(tmp_path);a=Atom.create('a',{'x':[1,2]});g=Genesis.create(parameters={});s.put(a);s.put(g);assert s.put(a)==a.digest
 r=DagStore(tmp_path);assert len(r)==2 and r.get_encoded(a.digest)==a.encoded

def test_parent_must_exist(tmp_path):
 s=DagStore(tmp_path);a=Atom.create('a',1);op=Operation.create('op',1,[a.digest])
 with pytest.raises(MissingParentError):s.put(op)
 s.put(a);s.put(op);assert s.parents_of(op.digest)==(a.digest,)

def test_order_and_multiplicity(tmp_path):
 s=DagStore(tmp_path);a=Atom.create('a',1);b=Atom.create('b',2);s.put(a);s.put(b)
 op=Operation.create('merge',1,[b.digest,a.digest,b.digest]);s.put(op)
 assert s.parents_of(op.digest)==(b.digest,a.digest,b.digest)
 assert DagStore(tmp_path).parents_of(op.digest)==(b.digest,a.digest,b.digest)

def test_missing_not_empty(tmp_path):
 with pytest.raises(KeyError):DagStore(tmp_path).get_encoded(b'0'*32)

def test_tamper_detected(tmp_path):
 s=DagStore(tmp_path);a=Atom.create('a',1);s.put(a);p=s._path(a.digest);x=bytearray(p.read_bytes());x[-1]^=1;p.write_bytes(x)
 with pytest.raises(CorruptStoreError):DagStore(tmp_path)

def test_golden_compatibility():
 a=Atom.create('x','A')
 assert a.encoded.hex()=='0100010000000178050000000141'
 assert a.digest.hex()=='1c949491f081de722fd127fd7b3752d38db96eeecee9685c7d6013f9cbd7cfc5'
