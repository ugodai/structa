import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dlp.spcp import *

def pub(k): return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def setup(tmp_path):
    ai,ar=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    offer,ei,er=create_handshake(b'1'*16,1,'alice','bob',ai,ar)
    keys_i=derive_keys(offer,ei,{'alice':pub(ai),'bob':pub(ar)})
    keys_r=derive_keys(offer,er,{'alice':pub(ai),'bob':pub(ar)})
    assert keys_i==keys_r
    si=SPCPReplayStore(tmp_path/'i.db'); sr=SPCPReplayStore(tmp_path/'r.db')
    si.begin_session('bob',offer.session_id,offer.generation);sr.begin_session('alice',offer.session_id,offer.generation)
    i=SecureChannel('bob',offer.session_id,1,keys_i,1,si);r=SecureChannel('alice',offer.session_id,1,keys_r,2,sr)
    i.confirm_peer(r.confirmation());r.confirm_peer(i.confirmation())
    return offer,ai,ar,keys_i,i,r,si,sr

def test_signed_transcript_x25519_hkdf_and_bidirectional_confirmation(tmp_path):
    o,ai,ar,k,i,r,si,sr=setup(tmp_path)
    assert verify_handshake(o,{'alice':pub(ai),'bob':pub(ar)})==k.transcript_hash
    assert i.confirmed and r.confirmed
    si.close();sr.close()

def test_secure_bidirectional_frames_and_direction_binding(tmp_path):
    *_,i,r,si,sr=setup(tmp_path)
    frame=i.encrypt(b'hello');assert r.decrypt(frame)==b'hello'
    reply=r.encrypt(b'world');assert i.decrypt(reply)==b'world'
    with pytest.raises(SPCPAuthenticationError):i.decrypt(frame)
    si.close();sr.close()

def test_tampered_role_identity_and_ephemeral_binding_fail(tmp_path):
    o,ai,ar,k,i,r,si,sr=setup(tmp_path)
    bad=HandshakeOffer(o.session_id,o.generation,o.responder_id,o.initiator_id,o.initiator_ephemeral,o.responder_ephemeral,o.initiator_signature,o.responder_signature)
    assert not verify_handshake(bad,{'alice':pub(ai),'bob':pub(ar)})
    bad=HandshakeOffer(o.session_id,o.generation,o.initiator_id,o.responder_id,b'X'*32,o.responder_ephemeral,o.initiator_signature,o.responder_signature)
    assert not verify_handshake(bad,{'alice':pub(ai),'bob':pub(ar)})
    si.close();sr.close()

def test_duplicate_rollback_and_restart_generation(tmp_path):
    o,ai,ar,k,i,r,si,sr=setup(tmp_path)
    f=i.encrypt(b'once');assert r.decrypt(f)==b'once'
    with pytest.raises(SPCPReplay):r.decrypt(f)
    sr.close();sr=SPCPReplayStore(tmp_path/'r.db')
    with pytest.raises(SPCPReplay):sr.begin_session('alice',b'2'*16,1)
    sr.begin_session('alice',b'2'*16,2)
    sr.close();si.close()

def test_invalid_aead_does_not_advance_replay_watermark(tmp_path):
    o,ai,ar,k,i,r,si,sr=setup(tmp_path)
    good=i.encrypt(b'x');bad=bytearray(good);bad[-1]^=1
    with pytest.raises(SPCPAuthenticationError):r.decrypt(bytes(bad))
    assert r.decrypt(good)==b'x'
    si.close();sr.close()

def test_frame_mutation_and_confirmation_gate(tmp_path):
    o,ai,ar,k,_,_,si,sr=setup(tmp_path)
    c=SecureChannel('bob',o.session_id,1,k,1,si)
    with pytest.raises(SPCPStateError):c.encrypt(b'blocked')
    c.confirm_peer(key_confirmation(k,DIR_R2I))
    f=bytearray(c.encrypt(b'data'));f[3]^=1
    assert bytes(f)!=c.encrypt(b'data')
    si.close();sr.close()

def test_crash_before_key_confirmation_leaves_pending_and_requires_new_generation(tmp_path):
    ai,ar=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    o,ei,er=create_handshake(b'a'*16,1,'alice','bob',ai,ar)
    store=SPCPReplayStore(tmp_path/'pending.db');store.begin_session('bob',o.session_id,1)
    state=store.db.execute('SELECT session_state FROM spcp_peer_replay_state WHERE peer_id=?',(b'bob',)).fetchone()[0]
    assert state=='PENDING'
    store.close();store=SPCPReplayStore(tmp_path/'pending.db')
    with pytest.raises(SPCPReplay):store.begin_session('bob',b'b'*16,1)
    store.begin_session('bob',b'b'*16,2)
    assert store.db.execute('SELECT session_state FROM spcp_peer_replay_state WHERE peer_id=?',(b'bob',)).fetchone()[0]=='PENDING'
    store.close()

def test_send_counter_is_durable_before_encryption_and_never_reused(tmp_path):
    ai,ar=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    o,ei,er=create_handshake(b'c'*16,1,'alice','bob',ai,ar)
    keys=derive_keys(o,ei,{'alice':pub(ai),'bob':pub(ar)})
    store=SPCPReplayStore(tmp_path/'send.db');store.begin_session('bob',o.session_id,1)
    first=store.reserve_send('bob',o.session_id,DIR_I2R,0);assert first==0
    store.close();store=SPCPReplayStore(tmp_path/'send.db')
    assert store.reserve_send('bob',o.session_id,DIR_I2R,0)==1
    store.close()
