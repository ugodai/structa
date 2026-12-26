"""SPCP v2.0: three-message, transcript-bound ephemeral key agreement and AEAD channel.

This is a protocol primitive layer. It deliberately leaves peer discovery,
network transport and Evidence semantics to their existing layers.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HANDSHAKE=b'StructA-HANDSHAKE-v2'; KDF=b'StructA-KDF-v2'; KEYCONF=b'StructA-KEYCONF-v2'; AAD_DOMAIN=b'StructA-FRAME-AAD-v2'
VERSION=0x0200
DIR_I2R=1; DIR_R2I=2
FLAG_HANDSHAKE=1; FLAG_KEYCONF=2; FLAG_DATA=3; FLAG_REKEY=4
SOFT_COUNTER=(1<<32)-(1<<16); SOFT_BYTES=1<<36; HARD_COUNTER=(1<<64)-1
MAX_PAYLOAD=1<<20
# a sender moves to a new key epoch well before the soft limits
REKEY_MESSAGES=1<<20; REKEY_BYTES=1<<30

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

@dataclass(frozen=True, repr=False)
class _Keys:
    i2r_key:bytes; r2i_key:bytes; i2r_confirm:bytes; r2i_confirm:bytes

def _raw_public(k:X25519PrivateKey)->bytes:
    return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

def _header(kind:int,session_id:bytes)->bytes:
    return struct.pack('!2sHB16s',b'SP',VERSION,kind,session_id)

def _parse_fixed(data:bytes,kind:int,session_id:bytes,size:int)->bytes:
    head=_header(kind,session_id)
    if len(data)!=len(head)+size or data[:len(head)]!=head: raise SPCPError('invalid handshake message')
    return data[len(head):]

def _encode_hello(session_id,generation,init_id,resp_id,ipk)->bytes:
    return _header(1,session_id)+struct.pack('!Q',generation)+_lp(_id(init_id))+_lp(_id(resp_id))+ipk

def _decode_hello(data:bytes):
    try:
        magic,version,kind,sid,generation=struct.unpack_from('!2sHB16sQ',data)
        pos=29; ids=[]
        for _ in range(2):
            (n,)=struct.unpack_from('!I',data,pos); pos+=4
            ids.append(data[pos:pos+n].decode('utf-8')); pos+=n
        ipk=data[pos:]
        # canonical re-encoding rejects truncation, trailing bytes, wrong magic/version/type
        if len(ipk)!=32 or generation<1 or _encode_hello(sid,generation,*ids,ipk)!=data: raise ValueError
    except (struct.error,ValueError) as e: raise SPCPError('invalid hello') from e
    return sid,generation,ids[0],ids[1],ipk

def _derive(private:X25519PrivateKey,peer_public:bytes,th:bytes)->_Keys:
    try: shared=private.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as e: raise SPCPAuthenticationError('invalid ephemeral key') from e
    prk=hmac.new(hashlib.sha256(KDF+b'\0'+th).digest(),shared,hashlib.sha256).digest()
    def exp(label): return HKDFExpand(algorithm=hashes.SHA256(),length=32,info=KDF+b':'+label).derive(prk)
    return _Keys(exp(b'i2r:enc'),exp(b'r2i:enc'),exp(b'i2r:kc'),exp(b'r2i:kc'))

def _signed(role:int,th:bytes)->bytes: return HANDSHAKE+b'\0'+bytes((role,))+th

def _mac(key:bytes,role:int,th:bytes,signature:bytes)->bytes:
    return hmac.new(key,KEYCONF+b'\0'+bytes((role,))+th+signature,hashlib.sha256).digest()

def _verify(public_key:bytes,signature:bytes,message:bytes):
    try: Ed25519PublicKey.from_public_bytes(public_key).verify(signature,message)
    except (ValueError,InvalidSignature) as e: raise SPCPAuthenticationError('handshake signature invalid') from e

class Initiator:
    """One handshake attempt. Holds only the local identity private key."""
    def __init__(self,local_id:str,peer_id:str,identity:Ed25519PrivateKey,peer_public_key:bytes,store:'SPCPReplayStore'):
        _id(local_id); _id(peer_id)
        if local_id==peer_id: raise ValueError('peer ids must differ')
        self._local=local_id; self._peer=peer_id; self._identity=identity; self._peer_key=peer_public_key; self._store=store
        self._hello=None; self._ephemeral=None
    def start(self)->bytes:
        if self._hello is not None: raise SPCPStateError('handshake already started')
        self._generation=self._store.next_generation(self._peer)
        self._sid=os.urandom(16); self._ephemeral=X25519PrivateKey.generate()
        self._hello=_encode_hello(self._sid,self._generation,self._local,self._peer,_raw_public(self._ephemeral))
        return self._hello
    def finish(self,reply:bytes)->tuple[bytes,'SecureChannel']:
        if self._ephemeral is None: raise SPCPStateError('no handshake in progress')
        body=_parse_fixed(reply,2,self._sid,128)
        rpk,signature,tag=body[:32],body[32:96],body[96:]
        th=hashlib.sha256(_lp(HANDSHAKE)+_lp(self._hello)+rpk).digest()
        _verify(self._peer_key,signature,_signed(2,th))
        keys=_derive(self._ephemeral,rpk,th)
        if not hmac.compare_digest(tag,_mac(keys.r2i_confirm,2,th,signature)): raise SPCPAuthenticationError('key confirmation failed')
        th3=hashlib.sha256(th+signature+tag).digest()
        own=self._identity.sign(_signed(1,th3))
        final=_header(3,self._sid)+own+_mac(keys.i2r_confirm,1,th3,own)
        channel=SecureChannel(self._peer,self._sid,self._generation,keys,1,self._store)
        self._ephemeral=None
        return final,channel

class PendingResponse:
    """Responder state between messages 2 and 3; nothing is committed yet."""
    def __init__(self,peer_id,peer_key,sid,generation,th3,keys,store):
        self._peer=peer_id; self._peer_key=peer_key; self._sid=sid; self._generation=generation
        self._th3=th3; self._keys=keys; self._store=store
    def finish(self,final:bytes)->'SecureChannel':
        if self._keys is None: raise SPCPStateError('handshake already completed')
        body=_parse_fixed(final,3,self._sid,96)
        signature,tag=body[:64],body[64:]
        _verify(self._peer_key,signature,_signed(1,self._th3))
        if not hmac.compare_digest(tag,_mac(self._keys.i2r_confirm,1,self._th3,signature)): raise SPCPAuthenticationError('key confirmation failed')
        # authenticated: only now advance the durable generation
        self._store.commit_generation(self._peer,2,self._generation)
        channel=SecureChannel(self._peer,self._sid,self._generation,self._keys,2,self._store)
        self._keys=None
        return channel

class Responder:
    def __init__(self,local_id:str,identity:Ed25519PrivateKey,trusted_keys:dict[str,bytes],store:'SPCPReplayStore'):
        _id(local_id)
        self._local=local_id; self._identity=identity; self._trusted=dict(trusted_keys); self._store=store
    def respond(self,hello:bytes)->tuple[bytes,PendingResponse]:
        sid,generation,init_id,resp_id,ipk=_decode_hello(hello)
        if resp_id!=self._local or init_id==self._local or init_id not in self._trusted:
            raise SPCPAuthenticationError('unknown or misdirected hello')
        if generation<=self._store.last_generation(init_id,2): raise SPCPReplay('stale generation')
        ephemeral=X25519PrivateKey.generate(); rpk=_raw_public(ephemeral)
        th=hashlib.sha256(_lp(HANDSHAKE)+_lp(hello)+rpk).digest()
        keys=_derive(ephemeral,ipk,th)
        signature=self._identity.sign(_signed(2,th))
        tag=_mac(keys.r2i_confirm,2,th,signature)
        th3=hashlib.sha256(th+signature+tag).digest()
        pending=PendingResponse(init_id,self._trusted[init_id],sid,generation,th3,keys,self._store)
        return _header(2,sid)+rpk+signature+tag,pending

@dataclass(frozen=True)
class SecureFrame:
    magic_ver:int; flags:int; direction:int; epoch:int; counter:int; payload_len:int; ciphertext:bytes; tag:bytes
    def encode(self)->bytes:
        return struct.pack('!HBBQQI',self.magic_ver,self.flags,self.direction,self.epoch,self.counter,self.payload_len)+self.ciphertext+self.tag
    @classmethod
    def decode(cls,b:bytes):
        if len(b)<40: raise SPCPError('truncated secure frame')
        v,f,d,e,c,n=struct.unpack('!HBBQQI',b[:24])
        if v!=VERSION or f!=FLAG_DATA or d not in (DIR_I2R,DIR_R2I) or n>MAX_PAYLOAD or len(b)!=24+n+16: raise SPCPError('invalid secure frame header')
        return cls(v,f,d,e,c,n,b[24:-16],b[-16:])

def _nonce(epoch,counter):
    if epoch<0 or epoch>=1<<32 or counter<0 or counter>=1<<64: raise SPCPError('nonce component out of range')
    return struct.pack('!IQ',epoch,counter)

def _aad(session_id,generation,epoch,direction,counter,flags,length):
    return _lp(AAD_DOMAIN)+_lp(session_id)+struct.pack('!QQBQI',generation,epoch,direction,counter,flags)+struct.pack('!I',length)

def _ratchet(key,session_id,generation,epoch,direction):
    """Next epoch's key. One-way, so it does not expose earlier epochs."""
    info=KDF+b':rekey'+_lp(session_id)+struct.pack('!QQB',generation,epoch,direction)
    return HKDFExpand(algorithm=hashes.SHA256(),length=32,info=info).derive(key)

class SPCPReplayStore:
    """Durable generation and strictly ordered per-direction counters in SQLite.

    Send counters are reserved transactionally BEFORE encryption, so a crash can
    skip a nonce but can never reuse one. Receive counters commit before plaintext
    is returned to the application. This profile intentionally rejects
    out-of-order delivery rather than weakening durable replay guarantees.
    """
    def __init__(self,path):
        self.db=sqlite3.connect(str(path),timeout=30,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL'); self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('''CREATE TABLE IF NOT EXISTS spcp_generations(peer_id BLOB NOT NULL,local_role INTEGER NOT NULL,last_generation INTEGER NOT NULL,PRIMARY KEY(peer_id,local_role))''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS spcp_counters(peer_id BLOB NOT NULL,session_id BLOB NOT NULL,direction INTEGER NOT NULL,epoch INTEGER NOT NULL,next_counter INTEGER NOT NULL,PRIMARY KEY(peer_id,session_id,direction,epoch))''')
    def close(self): self.db.close()
    def last_generation(self,peer_id:str,local_role:int)->int:
        row=self.db.execute('SELECT last_generation FROM spcp_generations WHERE peer_id=? AND local_role=?',(_id(peer_id),local_role)).fetchone()
        return row[0] if row else 0
    def _set_generation(self,peer_id,local_role,generation):
        self.db.execute('INSERT INTO spcp_generations VALUES(?,?,?) ON CONFLICT(peer_id,local_role) DO UPDATE SET last_generation=excluded.last_generation',(_id(peer_id),local_role,generation))
    def next_generation(self,peer_id:str)->int:
        self.db.execute('BEGIN IMMEDIATE')
        try:
            generation=self.last_generation(peer_id,1)+1
            self._set_generation(peer_id,1,generation)
            self.db.execute('COMMIT'); return generation
        except Exception: self.db.execute('ROLLBACK'); raise
    def commit_generation(self,peer_id:str,local_role:int,generation:int):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            if generation<=self.last_generation(peer_id,local_role): raise SPCPReplay('generation must strictly advance')
            self._set_generation(peer_id,local_role,generation)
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
            self.db.execute('COMMIT'); return counter
        except Exception: self.db.execute('ROLLBACK'); raise

class SecureChannel:
    """Created only by a completed handshake; keys live in memory only."""
    def __init__(self,peer_id:str,session_id:bytes,generation:int,keys:_Keys,local_role:int,store:SPCPReplayStore):
        self.peer_id=peer_id;self.session_id=session_id;self.generation=generation;self.store=store;self.bytes_sent=0
        self.send_epoch=self.recv_epoch=0;self.rekey_after_messages=REKEY_MESSAGES;self.rekey_after_bytes=REKEY_BYTES
        self.send_dir,self.recv_dir=(DIR_I2R,DIR_R2I) if local_role==1 else (DIR_R2I,DIR_I2R)
        self._send_key,self._recv_key=(keys.i2r_key,keys.r2i_key) if local_role==1 else (keys.r2i_key,keys.i2r_key)
        self._next_send=0;self._next_recv=0;self.closed=False
    def close(self):
        self.closed=True;self._send_key=self._recv_key=None
    def rekey(self):
        """Start a new send epoch. The peer follows on the next frame.
        This is a symmetric ratchet: it does not recover from a stolen current key."""
        if self.closed: raise SPCPStateError('channel closed')
        if self.send_epoch+1>=1<<32: raise SPCPRekeyRequired('epochs exhausted; start a new handshake')
        self._send_key=_ratchet(self._send_key,self.session_id,self.generation,self.send_epoch+1,self.send_dir)
        self.send_epoch+=1;self._next_send=0;self.bytes_sent=0
    def encrypt(self,plaintext:bytes)->bytes:
        if self.closed: raise SPCPStateError('channel closed')
        if len(plaintext)>MAX_PAYLOAD: raise SPCPError('payload too large')
        if self._next_send and (self._next_send>=self.rekey_after_messages or self.bytes_sent+len(plaintext)>self.rekey_after_bytes):
            self.rekey()
        if self._next_send>=SOFT_COUNTER or self.bytes_sent+len(plaintext)>=SOFT_BYTES: raise SPCPRekeyRequired('soft rekey threshold reached')
        counter=self.store.reserve_send(self.peer_id,self.session_id,self.send_dir,self.send_epoch)
        # a rolled-back or swapped database must never rewind the nonce
        if counter!=self._next_send: self.close(); raise SPCPReplay('send counter store mismatch')
        self._next_send+=1
        aad=_aad(self.session_id,self.generation,self.send_epoch,self.send_dir,counter,FLAG_DATA,len(plaintext))
        sealed=ChaCha20Poly1305(self._send_key).encrypt(_nonce(self.send_epoch,counter),plaintext,aad);self.bytes_sent+=len(plaintext)
        return SecureFrame(VERSION,FLAG_DATA,self.send_dir,self.send_epoch,counter,len(plaintext),sealed[:-16],sealed[-16:]).encode()
    def decrypt(self,encoded:bytes)->bytes:
        if self.closed: raise SPCPStateError('channel closed')
        f=SecureFrame.decode(encoded)
        # frames are strictly ordered, so only the current epoch or the start of the next is possible
        advancing=f.epoch==self.recv_epoch+1
        if f.direction!=self.recv_dir or (f.epoch!=self.recv_epoch and not advancing):
            raise SPCPAuthenticationError('direction or epoch mismatch')
        key=self._recv_key; expected=self._next_recv
        if advancing:
            key=_ratchet(key,self.session_id,self.generation,f.epoch,self.recv_dir); expected=0
        aad=_aad(self.session_id,self.generation,f.epoch,f.direction,f.counter,f.flags,f.payload_len)
        if f.counter!=expected: raise SPCPReplay('duplicate, skipped, or rolled-back frame counter')
        try: plaintext=ChaCha20Poly1305(key).decrypt(_nonce(f.epoch,f.counter),f.ciphertext+f.tag,aad)
        except InvalidTag as e: raise SPCPAuthenticationError('AEAD authentication failed') from e
        self.store.accept_receive(self.peer_id,self.session_id,self.recv_dir,f.epoch,f.counter)
        # commit the new epoch only after its first frame has authenticated
        self._recv_key=key; self.recv_epoch=f.epoch; self._next_recv=expected+1
        return plaintext
