import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa.evidence.spcp import *

def pub(k): return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def flip(b,i): b=bytearray(b); b[i]^=1; return bytes(b)

@pytest.fixture
def env(tmp_path):
    a,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    sa,sb=SPCPReplayStore(tmp_path/'a.db'),SPCPReplayStore(tmp_path/'b.db')
    yield a,b,sa,sb,Responder('bob',b,{'alice':pub(a)},sb),lambda: Initiator('alice','bob',a,pub(b),sa)
    sa.close(); sb.close()

def connect(env):
    *_,responder,new=env; i=new()
    m2,pending=responder.respond(i.start()); m3,ci=i.finish(m2)
    return ci,pending.finish(m3)

def test_roundtrip_both_directions_and_replay(env):
    i,r=connect(env)
    f=i.encrypt(b'hello'); assert r.decrypt(f)==b'hello'
    assert i.decrypt(r.encrypt(b'world'))==b'world'
    with pytest.raises(SPCPReplay): r.decrypt(f)

@pytest.mark.parametrize('pos',[0,3,5,30,-33,-1])
def test_tampered_reply_rejected(env,pos):
    *_,responder,new=env; i=new(); m2,_=responder.respond(i.start())
    with pytest.raises(SPCPError): i.finish(flip(m2,pos))
    i.finish(m2)  # a forged packet does not destroy the attempt

@pytest.mark.parametrize('pos',[0,5,25,-33,-1])
def test_tampered_final_rejected_without_commit(env,pos):
    a,b,sa,sb,responder,new=env; i=new(); m2,p=responder.respond(i.start()); m3,_=i.finish(m2)
    with pytest.raises(SPCPError): p.finish(flip(m3,pos))
    assert sb.last_generation('alice',2)==0
    p.finish(m3)

def test_wrong_identity_keys_rejected(env):
    a,b,sa,sb,responder,new=env; evil=Ed25519PrivateKey.generate()
    i=Initiator('alice','bob',a,pub(evil),sa); m2,_=responder.respond(i.start())
    with pytest.raises(SPCPAuthenticationError): i.finish(m2)
    i=Initiator('alice','bob',evil,pub(b),sa); m2,p=responder.respond(i.start()); m3,_=i.finish(m2)
    with pytest.raises(SPCPAuthenticationError): p.finish(m3)
    assert sb.last_generation('alice',2)==0

def test_replayed_handshake_rejected(env):
    *_,responder,new=env; i=new(); hello=i.start()
    m2,p1=responder.respond(hello); _,p2=responder.respond(hello)
    m3,_=i.finish(m2); p1.finish(m3)
    with pytest.raises(SPCPReplay): responder.respond(hello)
    with pytest.raises(SPCPError): p2.finish(m3)

def test_unauthenticated_hello_burns_no_generation(env):
    a,b,sa,sb,responder,new=env
    responder.respond(new().start()); assert sb.last_generation('alice',2)==0

@pytest.mark.parametrize('bad',[b'',b'SP',b'x'*80])
def test_malformed_hello(env,bad):
    with pytest.raises(SPCPError): env[4].respond(bad)

def test_both_peers_can_initiate(env):
    a,b,sa,sb,*_=env; connect(env); connect(env)
    i=Initiator('bob','alice',b,pub(a),sb)
    m2,p=Responder('alice',a,{'bob':pub(b)},sa).respond(i.start()); m3,_=i.finish(m2); p.finish(m3)

def test_store_rewind_cannot_reuse_nonce(env):
    i,_=connect(env); i.encrypt(b'one')
    i.store.db.execute('DELETE FROM spcp_counters')
    with pytest.raises(SPCPReplay): i.encrypt(b'two')
    with pytest.raises(SPCPStateError): i.encrypt(b'three')

def test_tampered_frame_does_not_advance(env):
    i,r=connect(env); good=i.encrypt(b'x')
    for pos in (3,15,24,-1):
        with pytest.raises(SPCPError): r.decrypt(flip(good,pos))
    assert r.decrypt(good)==b'x'
