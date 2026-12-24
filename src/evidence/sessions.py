"""Authenticated peer handshake and local session lifecycle.

Ed25519 authenticates the handshake transcript. This module does not provide
confidentiality, forward secrecy, transport encryption, or distributed consensus.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
import hashlib, secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from ..dag.encoding import raw, u
from ..anchoring.anchor_store import _digest

HELLO_DOMAIN=b'StructA-PEER-HELLO-v1\0'
PROOF_DOMAIN=b'StructA-PEER-PROOF-v1\0'

class SessionError(Exception): pass
class AuthenticationError(SessionError): pass
class SessionReplay(SessionError): pass
class InvalidSessionTransition(SessionError): pass

class SessionState(Enum):
    NEW='new'; AUTHENTICATED='authenticated'; ACTIVE='active'; EXPIRED='expired'; CLOSED='closed'

@dataclass(frozen=True, slots=True)
class PeerHello:
    peer_id: str
    nonce: bytes
    signature: bytes

@dataclass(frozen=True, slots=True)
class SessionProof:
    initiator_id: str
    responder_id: str
    initiator_nonce: bytes
    responder_nonce: bytes
    signature: bytes

@dataclass(frozen=True, slots=True)
class Session:
    local_id: str
    remote_id: str
    transcript_hash: str
    state: SessionState
    generation: int
    expires_at: int


def _hello_message(peer_id, nonce):
    p=raw(peer_id)
    if not p or len(nonce)!=32: raise ValueError('invalid peer id or nonce')
    return HELLO_DOMAIN+u(len(p),32)+p+nonce

def create_peer_hello(peer_id: str, private_key: Ed25519PrivateKey, nonce: bytes|None=None) -> PeerHello:
    if not isinstance(private_key,Ed25519PrivateKey): raise TypeError('expected Ed25519PrivateKey')
    nonce=secrets.token_bytes(32) if nonce is None else nonce
    msg=_hello_message(peer_id,nonce)
    return PeerHello(peer_id,nonce,private_key.sign(msg))

def verify_peer_hello(hello: PeerHello, trusted_keys: dict[str,bytes]) -> bool:
    try:
        key=trusted_keys.get(hello.peer_id)
        if key is None or len(key)!=32:return False
        Ed25519PublicKey.from_public_bytes(key).verify(hello.signature,_hello_message(hello.peer_id,hello.nonce))
        return True
    except (ValueError,TypeError,InvalidSignature):return False

def create_session_proof(initiator: PeerHello, responder: PeerHello, responder_key: Ed25519PrivateKey) -> SessionProof:
    if initiator.peer_id==responder.peer_id: raise ValueError('peer identities must differ')
    if len(initiator.nonce)!=32 or len(responder.nonce)!=32: raise ValueError('invalid nonce')
    if not isinstance(responder_key,Ed25519PrivateKey): raise TypeError('expected Ed25519PrivateKey')
    msg=_proof_message(initiator.peer_id,responder.peer_id,initiator.nonce,responder.nonce)
    return SessionProof(initiator.peer_id,responder.peer_id,initiator.nonce,responder.nonce,responder_key.sign(msg))

# Placeholder is intentionally never used for trust decisions; removed below by
# constructing the proof without attempting to infer a public key.
def _proof_message(i,r,inonce,rnonce):
    ib,rb=raw(i),raw(r)
    if not ib or not rb or len(inonce)!=32 or len(rnonce)!=32:raise ValueError('invalid proof transcript')
    return PROOF_DOMAIN+u(len(ib),32)+ib+u(len(rb),32)+rb+inonce+rnonce

def verify_session_proof(proof: SessionProof, initiator: PeerHello, responder: PeerHello, trusted_keys: dict[str,bytes]) -> bool:
    try:
        if (proof.initiator_id,proof.responder_id)!=(initiator.peer_id,responder.peer_id):return False
        if proof.initiator_nonce!=initiator.nonce or proof.responder_nonce!=responder.nonce:return False
        if not verify_peer_hello(initiator,trusted_keys) or not verify_peer_hello(responder,trusted_keys):return False
        key=trusted_keys.get(responder.peer_id)
        Ed25519PublicKey.from_public_bytes(key).verify(proof.signature,_proof_message(proof.initiator_id,proof.responder_id,proof.initiator_nonce,proof.responder_nonce))
        return True
    except (ValueError,TypeError,InvalidSignature):return False

class SessionManager:
    def __init__(self, local_id: str, trusted_keys: dict[str,bytes], ttl_seconds: int=300):
        if not local_id or ttl_seconds<1:raise ValueError('invalid session manager configuration')
        self.local_id=local_id;self.trusted_keys=dict(trusted_keys);self.ttl=ttl_seconds
        self._seen_nonces=set();self._sessions={};self._generations={}

    def establish(self, initiator: PeerHello, responder: PeerHello, proof: SessionProof, now: int) -> Session:
        if now<0:raise ValueError('invalid clock value')
        if self.local_id not in (initiator.peer_id,responder.peer_id):raise AuthenticationError('local identity not in transcript')
        if not verify_session_proof(proof,initiator,responder,self.trusted_keys):raise AuthenticationError('peer handshake authentication failed')
        remote=responder.peer_id if self.local_id==initiator.peer_id else initiator.peer_id
        nonce_key=(remote,initiator.nonce,responder.nonce)
        if nonce_key in self._seen_nonces:raise SessionReplay('handshake transcript already used')
        self._seen_nonces.add(nonce_key)
        generation=self._generations.get(remote,0)+1;self._generations[remote]=generation
        transcript=hashlib.sha256(_proof_message(initiator.peer_id,responder.peer_id,initiator.nonce,responder.nonce)).hexdigest()
        authenticated=Session(self.local_id,remote,transcript,SessionState.AUTHENTICATED,generation,now+self.ttl)
        active=Session(authenticated.local_id,authenticated.remote_id,authenticated.transcript_hash,SessionState.ACTIVE,authenticated.generation,authenticated.expires_at)
        self._sessions[remote]=active
        return active

    def get(self, peer_id: str, now: int) -> Session|None:
        session=self._sessions.get(peer_id)
        if session is None:return None
        if session.state==SessionState.ACTIVE and now>=session.expires_at:
            session=Session(session.local_id,session.remote_id,session.transcript_hash,SessionState.EXPIRED,session.generation,session.expires_at)
            self._sessions[peer_id]=session
        return session

    def close(self, peer_id: str) -> Session:
        session=self._sessions.get(peer_id)
        if session is None:raise SessionError('unknown session')
        if session.state==SessionState.CLOSED: return session
        closed=Session(session.local_id,session.remote_id,session.transcript_hash,SessionState.CLOSED,session.generation,session.expires_at)
        self._sessions[peer_id]=closed
        return closed
