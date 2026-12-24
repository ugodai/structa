from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.evidence.sessions import *
def pub(k):return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def handshake():
    a,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    ah=create_peer_hello('node-a',a,b'a'*32);bh=create_peer_hello('node-b',b,b'b'*32)
    proof=create_session_proof(ah,bh,b)
    return a,b,ah,bh,proof,{'node-a':pub(a),'node-b':pub(b)}
def test_mutual_peer_authentication_and_session_establishment():
    a,b,ah,bh,p,keys=handshake()
    assert verify_peer_hello(ah,keys) and verify_peer_hello(bh,keys)
    assert verify_session_proof(p,ah,bh,keys)
    manager=SessionManager('node-a',keys,ttl_seconds=30)
    s=manager.establish(ah,bh,p,100)
    assert s.state is SessionState.ACTIVE and s.remote_id=='node-b' and s.expires_at==130

def test_unknown_key_tampered_hello_and_transcript_rejected():
    a,b,ah,bh,p,keys=handshake()
    assert not verify_peer_hello(ah,{'node-b':keys['node-b']})
    assert not verify_session_proof(replace(p,responder_nonce=b'z'*32),ah,bh,keys)
    manager=SessionManager('node-a',{'node-a':keys['node-a']})
    with pytest.raises(AuthenticationError):manager.establish(ah,bh,p,0)

def test_replayed_handshake_rejected_and_reconnect_generation_increments():
    a,b,ah,bh,p,keys=handshake();m=SessionManager('node-a',keys)
    first=m.establish(ah,bh,p,0)
    with pytest.raises(SessionReplay):m.establish(ah,bh,p,1)
    ah2=create_peer_hello('node-a',a,b'c'*32);bh2=create_peer_hello('node-b',b,b'd'*32);p2=create_session_proof(ah2,bh2,b)
    second=m.establish(ah2,bh2,p2,2)
    assert second.generation==first.generation+1

def test_expiration_and_close_lifecycle():
    a,b,ah,bh,p,keys=handshake();m=SessionManager('node-a',keys,ttl_seconds=5)
    m.establish(ah,bh,p,10)
    assert m.get('node-b',14).state is SessionState.ACTIVE
    assert m.get('node-b',15).state is SessionState.EXPIRED
    assert m.close('node-b').state is SessionState.CLOSED

def test_local_identity_and_clock_validation():
    a,b,ah,bh,p,keys=handshake();m=SessionManager('node-x',keys)
    with pytest.raises(AuthenticationError):m.establish(ah,bh,p,0)
    with pytest.raises(ValueError):m.establish(ah,bh,p,-1)
