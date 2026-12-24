"""SPCP v1.0: transcript-bound ephemeral key agreement and AEAD channel.

This is a protocol primitive layer. It deliberately leaves peer discovery,
network transport and Evidence semantics to their existing layers.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, hmac, os, sqlite3, struct, time
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from .sessions import SessionReplay, AuthenticationError

HANDSHAKE=b'StructA-HANDSHAKE-v1'; KDF=b'StructA-KDF-v1'; KEYCONF=b'StructA-KEYCONF-v1'; AAD_DOMAIN=b'StructA-FRAME-AAD-v1'
PROTO_MAJOR=1; PROTO_MINOR=0
DIR_I2R=1; DIR_R2I=2
FLAG_HANDSHAKE=1; FLAG_KEYCONF=2; FLAG_DATA=3; FLAG_REKEY=4
SOFT_COUNTER=(1<<32)-(1<<16); SOFT_BYTES=1<<36; HARD_COUNTER=(1<<64)-1
MAX_PAYLOAD=1<<20

class SPCPError(Exception): pass
class SPCPAuthenticationError(SPCPError): pass
class SPCPReplay(SPCPError): pass
class SPCPStateError(SPCPError): pass
class SPCPRekeyRequired(SPCPError): pass


def _lp(b:bytes)->bytes:
    if len(b)>0xffffffff: raise ValueError('field too long')
    return struct.pack('!I',len(b))+b

def _id(s:str)->bytes:
    b=s.encode('utf-8')
    if not b or len(b)>65535: raise ValueError('invalid peer id')
    return b

def _transcript(session_id:bytes,generation:int,init_id:str,resp_id:str,ipk:bytes,rpk:bytes)->bytes:
    if len(session_id) not in (16,32) or len(ipk)!=32 or len(rpk)!=32 or generation<1 or generation>=1<<64: raise ValueError('invalid transcript field')
    return (_lp(HANDSHAKE)+struct.pack('!HH',PROTO_MAJOR,PROTO_MINOR)+_lp(session_id)+struct.pack('!Q',generation)+_lp(_id(init_id))+_lp(_id(resp_id))+_lp(ipk)+_lp(rpk)+bytes((1,2)))

def _sign_input(t:bytes)->bytes: return HANDSHAKE+b'\0'+hashlib.sha256(t).digest()

@dataclass(frozen=True)
class HandshakeOffer:
    session_id:bytes; generation:int; initiator_id:str; responder_id:str
    initiator_ephemeral:bytes; responder_ephemeral:bytes
    initiator_signature:bytes; responder_signature:bytes

@dataclass(frozen=True)
class DerivedKeys:
    transcript_hash:bytes; i2r_key:bytes; r2i_key:bytes; i2r_confirm:bytes; r2i_confirm:bytes


def create_handshake(session_id:bytes,generation:int,initiator_id:str,responder_id:str,
                     initiator_identity:Ed25519PrivateKey,responder_identity:Ed25519PrivateKey,
                     initiator_ephemeral:X25519PrivateKey|None=None,responder_ephemeral:X25519PrivateKey|None=None):
    ie=initiator_ephemeral or X25519PrivateKey.generate(); re=responder_ephemeral or X25519PrivateKey.generate()
    ipk=ie.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw); rpk=re.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    t=_transcript(session_id,generation,initiator_id,responder_id,ipk,rpk); msg=_sign_input(t)
    offer=HandshakeOffer(session_id,generation,initiator_id,responder_id,ipk,rpk,initiator_identity.sign(msg),responder_identity.sign(msg))
    return offer,ie,re


def verify_handshake(offer:HandshakeOffer,trusted_keys:dict[str,bytes])->bytes:
    try:
        t=_transcript(offer.session_id,offer.generation,offer.initiator_id,offer.responder_id,offer.initiator_ephemeral,offer.responder_ephemeral); msg=_sign_input(t)
        for peer,sig in ((offer.initiator_id,offer.initiator_signature),(offer.responder_id,offer.responder_signature)):
            key=trusted_keys[peer]
            if len(key)!=32: return b''
            Ed25519PublicKey.from_public_bytes(key).verify(sig,msg)
        return hashlib.sha256(t).digest()
    except (KeyError,ValueError,TypeError,InvalidSignature): return b''


def derive_keys(offer:HandshakeOffer,ephemeral_private:X25519PrivateKey,trusted_keys:dict[str,bytes])->DerivedKeys:
    th=verify_handshake(offer,trusted_keys)
    if not th: raise SPCPAuthenticationError('handshake transcript signature invalid')
    peer_pk=offer.responder_ephemeral if ephemeral_private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==offer.initiator_ephemeral else offer.initiator_ephemeral
    shared=ephemeral_private.exchange(X25519PublicKey.from_public_bytes(peer_pk))
    if hmac.compare_digest(shared,b'\0'*32): raise SPCPAuthenticationError('all-zero X25519 output')
    salt=hashlib.sha256(KDF+b'\0'+th).digest(); prk=hmac.new(salt,shared,hashlib.sha256).digest()
    def exp(label): return HKDFExpand(algorithm=hashes.SHA256(),length=32,info=KDF+b':'+label).derive(prk)
    return DerivedKeys(th,exp(b'i2r:enc'),exp(b'r2i:enc'),exp(b'i2r:kc'),exp(b'r2i:kc'))


def key_confirmation(keys:DerivedKeys,direction:int)->bytes:
    if direction not in (DIR_I2R,DIR_R2I): raise ValueError('invalid direction')
    k=keys.i2r_confirm if direction==DIR_I2R else keys.r2i_confirm
    return hmac.new(k,KEYCONF+b'\0'+keys.transcript_hash+bytes((direction,)),hashlib.sha256).digest()

@dataclass(frozen=True)
class SecureFrame:
    magic_ver:int; flags:int; direction:int; epoch:int; counter:int; payload_len:int; ciphertext:bytes; tag:bytes
    def encode(self)->bytes:
        return struct.pack('!HBBQQI',self.magic_ver,self.flags,self.direction,self.epoch,self.counter,self.payload_len)+self.ciphertext+self.tag
    @classmethod
    def decode(cls,b:bytes):
        if len(b)<40: raise SPCPError('truncated secure frame')
        v,f,d,e,c,n=struct.unpack('!HBBQQI',b[:24])
        if v!=0x0100 or f!=FLAG_DATA or d not in (DIR_I2R,DIR_R2I) or n>MAX_PAYLOAD or len(b)!=24+n+16: raise SPCPError('invalid secure frame header')
        return cls(v,f,d,e,c,n,b[24:-16],b[-16:])

def _nonce(epoch,counter):
    if epoch<0 or epoch>=1<<32 or counter<0 or counter>=1<<64: raise SPCPError('nonce component out of range')
    return struct.pack('!IQ',epoch,counter)

def _aad(session_id,generation,epoch,direction,counter,flags,length):
    return _lp(AAD_DOMAIN)+_lp(session_id)+struct.pack('!QQBQI',generation,epoch,direction,counter,flags)+struct.pack('!I',length)

class SPCPReplayStore:
    """Durable generation and strictly ordered per-direction counters in SQLite.

    Send counters are reserved transactionally BEFORE encryption, so a crash can
    skip a nonce but can never reuse one. Receive counters commit before plaintext
    is returned to the application. This v1 profile intentionally rejects
    out-of-order delivery rather than weakening durable replay guarantees.
    """
    def __init__(self,path):
        self.db=sqlite3.connect(str(path),timeout=30,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL'); self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('''CREATE TABLE IF NOT EXISTS spcp_peer_replay_state(peer_id BLOB PRIMARY KEY,last_generation INTEGER NOT NULL,last_session_id BLOB NOT NULL,last_committed_epoch INTEGER NOT NULL,watermark_counter INTEGER NOT NULL,session_state TEXT NOT NULL,updated_at_ns INTEGER NOT NULL)''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS spcp_counters(peer_id BLOB NOT NULL,session_id BLOB NOT NULL,direction INTEGER NOT NULL,epoch INTEGER NOT NULL,next_counter INTEGER NOT NULL,PRIMARY KEY(peer_id,session_id,direction,epoch))''')
    def close(self): self.db.close()
    def begin_session(self,peer_id:str,session_id:bytes,generation:int):
        p=_id(peer_id); self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT last_generation FROM spcp_peer_replay_state WHERE peer_id=?',(p,)).fetchone()
            if row and generation<=row[0]: raise SPCPReplay('generation must strictly advance')
            self.db.execute('INSERT INTO spcp_peer_replay_state VALUES(?,?,?,?,?,?,?) ON CONFLICT(peer_id) DO UPDATE SET last_generation=excluded.last_generation,last_session_id=excluded.last_session_id,last_committed_epoch=0,watermark_counter=0,session_state="PENDING",updated_at_ns=excluded.updated_at_ns',(p,generation,session_id,0,0,'PENDING',time.time_ns()))
            self.db.execute('COMMIT')
        except Exception: self.db.execute('ROLLBACK'); raise
    def reserve_send(self,peer_id,session_id,direction,epoch): return self._advance(peer_id,session_id,direction,epoch,True,None)
    def accept_receive(self,peer_id,session_id,direction,epoch,counter): return self._advance(peer_id,session_id,direction,epoch,False,counter)
    def _advance(self,peer, sid, direction, epoch, sending, supplied):
        p=_id(peer); self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT next_counter FROM spcp_counters WHERE peer_id=? AND session_id=? AND direction=? AND epoch=?',(p,sid,direction,epoch)).fetchone(); expected=row[0] if row else 0
            if sending: counter=expected
            else:
                counter=supplied
                if counter!=expected: raise SPCPReplay('duplicate, skipped, or rolled-back frame counter')
            if counter>=HARD_COUNTER: raise SPCPRekeyRequired('counter exhausted; close session')
            self.db.execute('INSERT INTO spcp_counters VALUES(?,?,?,?,?) ON CONFLICT(peer_id,session_id,direction,epoch) DO UPDATE SET next_counter=excluded.next_counter',(p,sid,direction,epoch,counter+1))
            self.db.execute('UPDATE spcp_peer_replay_state SET last_committed_epoch=?,watermark_counter=?,updated_at_ns=? WHERE peer_id=?',(epoch,counter+1,time.time_ns(),p))
            self.db.execute('COMMIT'); return counter
        except Exception: self.db.execute('ROLLBACK'); raise
    def mark(self,peer_id,state):
        if state not in ('ACTIVE','CLOSING','ABORTED'): raise ValueError('invalid session state')
        self.db.execute('UPDATE spcp_peer_replay_state SET session_state=?,updated_at_ns=? WHERE peer_id=?',(state,time.time_ns(),_id(peer_id)))

class SecureChannel:
    def __init__(self,peer_id:str,session_id:bytes,generation:int,keys:DerivedKeys,local_role:int,store:SPCPReplayStore,epoch:int=0):
        if local_role not in (1,2): raise ValueError('role must be initiator=1 or responder=2')
        self.peer_id=peer_id;self.session_id=session_id;self.generation=generation;self.keys=keys;self.role=local_role;self.store=store;self.epoch=epoch;self.bytes_sent=0;self.confirmed=False
        self.send_dir=DIR_I2R if local_role==1 else DIR_R2I;self.recv_dir=DIR_R2I if local_role==1 else DIR_I2R
        self.send_key=keys.i2r_key if self.send_dir==DIR_I2R else keys.r2i_key;self.recv_key=keys.r2i_key if self.recv_dir==DIR_R2I else keys.i2r_key
    def confirm_peer(self,tag:bytes):
        expected=key_confirmation(self.keys,self.recv_dir)
        if not hmac.compare_digest(tag,expected): raise SPCPAuthenticationError('key confirmation failed')
        self.store.mark(self.peer_id,'ACTIVE')
        self.confirmed=True
    def confirmation(self): return key_confirmation(self.keys,self.send_dir)
    def encrypt(self,plaintext:bytes)->bytes:
        if not self.confirmed: raise SPCPStateError('key confirmation required before DATA')
        if len(plaintext)>MAX_PAYLOAD: raise SPCPError('payload too large')
        counter=self.store.reserve_send(self.peer_id,self.session_id,self.send_dir,self.epoch)
        if counter>=SOFT_COUNTER or self.bytes_sent+len(plaintext)>=SOFT_BYTES: raise SPCPRekeyRequired('soft rekey threshold reached')
        aad=_aad(self.session_id,self.generation,self.epoch,self.send_dir,counter,FLAG_DATA,len(plaintext))
        sealed=ChaCha20Poly1305(self.send_key).encrypt(_nonce(self.epoch,counter),plaintext,aad);self.bytes_sent+=len(plaintext)
        return SecureFrame(0x0100,FLAG_DATA,self.send_dir,self.epoch,counter,len(plaintext),sealed[:-16],sealed[-16:]).encode()
    def decrypt(self,encoded:bytes)->bytes:
        if not self.confirmed: raise SPCPStateError('key confirmation required before DATA')
        f=SecureFrame.decode(encoded)
        if f.direction!=self.recv_dir or f.epoch!=self.epoch: raise SPCPAuthenticationError('direction or epoch mismatch')
        aad=_aad(self.session_id,self.generation,f.epoch,f.direction,f.counter,f.flags,f.payload_len)
        try: plaintext=ChaCha20Poly1305(self.recv_key).decrypt(_nonce(f.epoch,f.counter),f.ciphertext+f.tag,aad)
        except InvalidTag as e: raise SPCPAuthenticationError('AEAD authentication failed') from e
        self.store.accept_receive(self.peer_id,self.session_id,self.recv_dir,self.epoch,f.counter)
        return plaintext
