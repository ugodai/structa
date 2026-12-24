"""Canonical, signed witness-state snapshots and trusted-checkpoint recovery."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from ..dag.encoding import raw, u
from ..anchoring.anchor_store import _digest
from ..anchoring.witness_receipts import WitnessPublication, verify_witness_publication
from .witness_state import (WitnessStateStore, ReplayConflict, PeerCursor, encode_stored_receipt,
    decode_stored_receipt, _receipt_fingerprint)

SNAPSHOT_DOMAIN=b'STRUCTA-WITNESS-RECOVERY-SNAPSHOT-v1\0'

@dataclass(frozen=True, slots=True)
class TrustedRecoveryCheckpoint:
    signer_id: str
    sequence: int
    snapshot_commitment: str

@dataclass(frozen=True, slots=True)
class SignedRecoverySnapshot:
    signer_id: str
    sequence: int
    snapshot_bytes: bytes
    snapshot_commitment: str
    signature: bytes

@dataclass(frozen=True, slots=True)
class SnapshotVerification:
    valid: bool
    reason: str
    sequence: int = 0
    snapshot_commitment: str = ''
    # True only when a restore checked every witness signature
    receipts_verified: bool = False


def _canonical_bytes(receipts,cursors):
    obj={'version':2,
         'receipts':[encode_stored_receipt(r).hex() for r in receipts],
         'peer_cursors':[{'peer_id':p.peer_id,'sequence':p.sequence,'evidence_hash':p.evidence_hash} for p in cursors]}
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')

def snapshot_commitment(snapshot_bytes:bytes)->str:
    return hashlib.sha256(SNAPSHOT_DOMAIN+u(len(snapshot_bytes),64)+snapshot_bytes).hexdigest()

def _signed_message(signer_id,sequence,commitment):
    sid=raw(signer_id)
    return SNAPSHOT_DOMAIN+b'SIGNED\0'+u(len(sid),32)+sid+u(sequence,64)+_digest(commitment)

def create_signed_recovery_snapshot(store:WitnessStateStore,signer_id:str,sequence:int,private_key:Ed25519PrivateKey)->SignedRecoverySnapshot:
    if not signer_id or sequence<0: raise ValueError('invalid signer or sequence')
    if not isinstance(private_key,Ed25519PrivateKey): raise TypeError('expected Ed25519PrivateKey')
    _,cursors=store.recovery_snapshot(); receipts=store.signed_receipts(); payload=_canonical_bytes(receipts,cursors); commitment=snapshot_commitment(payload)
    return SignedRecoverySnapshot(signer_id,sequence,payload,commitment,private_key.sign(_signed_message(signer_id,sequence,commitment)))

def verify_signed_recovery_snapshot(snapshot:SignedRecoverySnapshot,trusted_keys:dict[str,bytes],checkpoint:TrustedRecoveryCheckpoint|None=None)->SnapshotVerification:
    try:
        key=trusted_keys.get(snapshot.signer_id)
        if key is None or len(key)!=32:return SnapshotVerification(False,'untrusted signer')
        if snapshot.sequence<0:return SnapshotVerification(False,'invalid sequence')
        if snapshot_commitment(snapshot.snapshot_bytes)!=snapshot.snapshot_commitment:return SnapshotVerification(False,'snapshot commitment mismatch')
        Ed25519PublicKey.from_public_bytes(key).verify(snapshot.signature,_signed_message(snapshot.signer_id,snapshot.sequence,snapshot.snapshot_commitment))
        obj=json.loads(snapshot.snapshot_bytes.decode('utf-8'))
        if _canonical_bytes_from_object(obj)!=snapshot.snapshot_bytes:return SnapshotVerification(False,'non-canonical snapshot')
        if checkpoint:
            if snapshot.signer_id!=checkpoint.signer_id or snapshot.sequence<checkpoint.sequence:return SnapshotVerification(False,'trusted checkpoint mismatch or rollback')
            if snapshot.sequence==checkpoint.sequence and snapshot.snapshot_commitment!=checkpoint.snapshot_commitment:return SnapshotVerification(False,'conflicting snapshot at checkpoint sequence')
        return SnapshotVerification(True,'verified',snapshot.sequence,snapshot.snapshot_commitment)
    except (ValueError,TypeError,KeyError,UnicodeError,json.JSONDecodeError,InvalidSignature,OverflowError):
        return SnapshotVerification(False,'malformed or invalid signature')

def _order(r):
    return (r.latest_sequence,r.witness_id,_receipt_fingerprint(r))

def _parse(obj):
    """Validate schema and ordering; return (receipts, cursors)."""
    if not isinstance(obj,dict) or set(obj)!={'version','receipts','peer_cursors'} or obj['version']!=2:raise ValueError('unsupported snapshot schema')
    if not isinstance(obj['receipts'],list) or not isinstance(obj['peer_cursors'],list):raise ValueError('invalid snapshot collections')
    rs=[decode_stored_receipt(bytes.fromhex(x)) for x in obj['receipts']]; ps=[]
    for x in obj['peer_cursors']:
        if not isinstance(x,dict) or set(x)!={'peer_id','sequence','evidence_hash'}:raise ValueError('invalid cursor fields')
        ps.append(PeerCursor(**x))
    if [_order(r) for r in rs]!=sorted({_order(r) for r in rs}):raise ValueError('receipts not ordered')
    if ps!=sorted(ps,key=lambda p:p.peer_id):raise ValueError('cursors not ordered')
    for r in rs:
        if not r.witness_id or r.latest_sequence<1:raise ValueError('invalid receipt')
    for p in ps:
        if p.sequence<0:raise ValueError('invalid peer sequence')
        _digest(p.evidence_hash)
    return tuple(rs),tuple(ps)

def _canonical_bytes_from_object(obj):
    return _canonical_bytes(*_parse(obj))

def verify_and_restore_snapshot(snapshot:SignedRecoverySnapshot,trusted_keys:dict[str,bytes],checkpoint:TrustedRecoveryCheckpoint,
                                store:WitnessStateStore,witness_keys:dict[str,bytes]|None=None)->SnapshotVerification:
    """With witness_keys, every receipt signature must verify or nothing is restored."""
    result=verify_signed_recovery_snapshot(snapshot,trusted_keys,checkpoint)
    if not result.valid:return result
    # Restore only into an empty store; merge semantics would silently hide conflicts.
    if store.receipts() or store.peer_cursors():return SnapshotVerification(False,'restore target is not empty')
    receipts,cursors=_parse(json.loads(snapshot.snapshot_bytes.decode('utf-8')))
    if witness_keys is not None:
        # one at a time: a witness legitimately has receipts for several sequences
        if not all(verify_witness_publication(WitnessPublication((r,)),witness_keys,1).valid for r in receipts):
            return SnapshotVerification(False,'witness receipt verification failed')
    store.db.execute('BEGIN IMMEDIATE')
    try:
        for r in receipts:
            fp=_receipt_fingerprint(r)
            store.db.execute('INSERT INTO receipts VALUES(?,?,?,?,?)',(r.witness_id,r.latest_sequence,fp,r.history_commitment,r.observed_anchor_hash))
            store._store_body(r,fp)
        for p in cursors:
            store.db.execute('INSERT INTO peer_cursors VALUES(?,?,?)',(p.peer_id,p.sequence,p.evidence_hash))
        store._append_event('snapshot_restore', snapshot.snapshot_commitment)
        store.db.execute('COMMIT')
    except Exception:
        store.db.execute('ROLLBACK');raise
    return SnapshotVerification(True,result.reason,result.sequence,result.snapshot_commitment,witness_keys is not None)
