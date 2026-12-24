"""Canonical, signed witness-state snapshots and trusted-checkpoint recovery."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from ..dag.encoding import raw, u
from ..anchoring.anchor_store import _digest
from .witness_state import WitnessStateStore, ReplayConflict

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


def _canonical_bytes(receipts,cursors):
    obj={'version':1,
         'receipts':[{'witness_id':r.witness_id,'sequence':r.sequence,'history_commitment':r.history_commitment,'anchor_hash':r.anchor_hash,'fingerprint':r.fingerprint} for r in receipts],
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
    receipts,cursors=store.recovery_snapshot(); payload=_canonical_bytes(receipts,cursors); commitment=snapshot_commitment(payload)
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

def _canonical_bytes_from_object(obj):
    if not isinstance(obj,dict) or set(obj)!={'version','receipts','peer_cursors'} or obj['version']!=1:raise ValueError('unsupported snapshot schema')
    if not isinstance(obj['receipts'],list) or not isinstance(obj['peer_cursors'],list):raise ValueError('invalid snapshot collections')
    # Validate exact field sets and canonical ordering before re-encoding.
    from .witness_state import StoredReceipt, PeerCursor
    rs=[]; ps=[]
    for x in obj['receipts']:
        if not isinstance(x,dict) or set(x)!={'witness_id','sequence','history_commitment','anchor_hash','fingerprint'}:raise ValueError('invalid receipt fields')
        rs.append(StoredReceipt(**x))
    for x in obj['peer_cursors']:
        if not isinstance(x,dict) or set(x)!={'peer_id','sequence','evidence_hash'}:raise ValueError('invalid cursor fields')
        ps.append(PeerCursor(**x))
    if tuple(rs)!=tuple(sorted(rs,key=lambda r:(r.sequence,r.witness_id,r.fingerprint))):raise ValueError('receipts not ordered')
    if tuple(ps)!=tuple(sorted(ps,key=lambda p:p.peer_id)):raise ValueError('cursors not ordered')
    for r in rs:
        if r.sequence<1:raise ValueError('invalid receipt sequence')
        for d in (r.history_commitment,r.anchor_hash,r.fingerprint):_digest(d)
    for p in ps:
        if p.sequence<0:raise ValueError('invalid peer sequence')
        _digest(p.evidence_hash)
    return _canonical_bytes(tuple(rs),tuple(ps))

def verify_and_restore_snapshot(snapshot:SignedRecoverySnapshot,trusted_keys:dict[str,bytes],checkpoint:TrustedRecoveryCheckpoint,store:WitnessStateStore)->SnapshotVerification:
    result=verify_signed_recovery_snapshot(snapshot,trusted_keys,checkpoint)
    if not result.valid:return result
    # Restore only into an empty store; merge semantics would silently hide conflicts.
    if store.receipts() or store.peer_cursors():return SnapshotVerification(False,'restore target is not empty')
    try:
        obj=json.loads(snapshot.snapshot_bytes.decode('utf-8'))
        store.db.execute('BEGIN IMMEDIATE')
        for r in obj['receipts']:
            store.db.execute('INSERT INTO receipts VALUES(?,?,?,?,?)',(r['witness_id'],r['sequence'],r['fingerprint'],r['history_commitment'],r['anchor_hash']))
        for p in obj['peer_cursors']:
            store.db.execute('INSERT INTO peer_cursors VALUES(?,?,?)',(p['peer_id'],p['sequence'],p['evidence_hash']))
        store._append_event('snapshot_restore', snapshot.snapshot_commitment)
        store.db.execute('COMMIT')
        return result
    except Exception:
        store.db.execute('ROLLBACK');raise
