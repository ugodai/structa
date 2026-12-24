"""Authenticated incremental witness evidence replication primitives.

No network transport or automatic source selection is performed here.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from ..dag.encoding import raw, u
from ..anchoring.witness_receipts import WitnessReceipt, verify_witness_publication, WitnessPublication
from ..anchoring.anchor_store import _digest
from .witness_state import WitnessStateStore, ReplayConflict, _receipt_fingerprint
from .recovery import snapshot_commitment, _canonical_bytes

DELTA_DOMAIN=b'STRUCTA-WITNESS-DELTA-v1\0'

@dataclass(frozen=True, slots=True)
class SignedEvidenceDelta:
    source_id: str
    base_commitment: str
    target_sequence: int
    receipts: tuple[WitnessReceipt, ...]
    peer_cursors: tuple[tuple[str,int,str], ...]
    delta_commitment: str
    signature: bytes

@dataclass(frozen=True, slots=True)
class DeltaVerification:
    valid: bool
    reason: str
    accepted_receipts: int = 0

@dataclass(frozen=True, slots=True)
class MultiSourcePlan:
    receipts: tuple[WitnessReceipt, ...]
    selected_sources: tuple[str, ...]
    conflicts: tuple[tuple[str,int,tuple[str,...]], ...]


def _receipt_obj(r):
    return {'witness_id':r.witness_id,'history_commitment':r.history_commitment,'genesis_commitment':r.genesis_commitment,
            'policy_count':r.policy_count,'latest_sequence':r.latest_sequence,'latest_policy_commitment':r.latest_policy_commitment,
            'previous_anchor_hash':r.previous_anchor_hash,'observed_anchor_hash':r.observed_anchor_hash,'signature':r.signature.hex()}

def _delta_payload(source_id,base,target,receipts,cursors):
    obj={'version':1,'source_id':source_id,'base_commitment':base,'target_sequence':target,
         'receipts':[_receipt_obj(r) for r in receipts],
         'peer_cursors':[{'peer_id':p,'sequence':s,'evidence_hash':h} for p,s,h in cursors]}
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()

def create_signed_delta(source_id,base_commitment,target_sequence,receipts,peer_cursors,private_key):
    if not source_id or target_sequence<0: raise ValueError('invalid delta metadata')
    ordered=tuple(sorted(receipts,key=lambda r:(r.latest_sequence,r.witness_id,_receipt_fingerprint(r))))
    cursors=tuple(sorted(peer_cursors))
    payload=_delta_payload(source_id,base_commitment,target_sequence,ordered,cursors)
    commitment=hashlib.sha256(DELTA_DOMAIN+u(len(payload),64)+payload).hexdigest()
    sid=raw(source_id); msg=DELTA_DOMAIN+b'SIGNED\0'+u(len(sid),32)+sid+_digest(base_commitment)+u(target_sequence,64)+_digest(commitment)
    return SignedEvidenceDelta(source_id,base_commitment,target_sequence,ordered,cursors,commitment,private_key.sign(msg))

def verify_signed_delta(delta,trusted_sources,receipt_keys,expected_base=None):
    try:
        key=trusted_sources.get(delta.source_id)
        if key is None or len(key)!=32:return DeltaVerification(False,'untrusted source')
        if expected_base is not None and delta.base_commitment!=expected_base:return DeltaVerification(False,'base commitment mismatch')
        ordered=tuple(sorted(delta.receipts,key=lambda r:(r.latest_sequence,r.witness_id,_receipt_fingerprint(r))))
        if ordered!=delta.receipts or tuple(sorted(delta.peer_cursors))!=delta.peer_cursors:return DeltaVerification(False,'non-canonical delta ordering')
        payload=_delta_payload(delta.source_id,delta.base_commitment,delta.target_sequence,delta.receipts,delta.peer_cursors)
        commitment=hashlib.sha256(DELTA_DOMAIN+u(len(payload),64)+payload).hexdigest()
        if commitment!=delta.delta_commitment:return DeltaVerification(False,'delta commitment mismatch')
        sid=raw(delta.source_id); msg=DELTA_DOMAIN+b'SIGNED\0'+u(len(sid),32)+sid+_digest(delta.base_commitment)+u(delta.target_sequence,64)+_digest(commitment)
        Ed25519PublicKey.from_public_bytes(key).verify(delta.signature,msg)
        report=verify_witness_publication(WitnessPublication(delta.receipts),receipt_keys,1) if delta.receipts else None
        if report and not report.valid:return DeltaVerification(False,'receipt revalidation failed')
        if any(r.latest_sequence>delta.target_sequence for r in delta.receipts):return DeltaVerification(False,'receipt exceeds target sequence')
        for peer,seq,h in delta.peer_cursors:
            if not peer or seq<0:_digest(h);return DeltaVerification(False,'invalid peer cursor')
            _digest(h)
        return DeltaVerification(True,'verified',len(delta.receipts))
    except (ValueError,TypeError,InvalidSignature,OverflowError):return DeltaVerification(False,'malformed delta or invalid signature')

def apply_verified_delta(delta,verification,store):
    if not verification.valid: return False
    from .witness_state import _receipt_fingerprint
    store.db.execute('BEGIN IMMEDIATE')
    try:
        for r in delta.receipts:
            fp=_receipt_fingerprint(r)
            rows=store.db.execute('SELECT fingerprint FROM receipts WHERE witness_id=? AND sequence=?',(r.witness_id,r.latest_sequence)).fetchall()
            if rows:
                if any(row[0]==fp for row in rows): continue
                raise ReplayConflict('conflicting receipt in replicated delta')
            store.db.execute('INSERT INTO receipts VALUES(?,?,?,?,?)',(r.witness_id,r.latest_sequence,fp,r.history_commitment,r.observed_anchor_hash))
            store._append_event('receipt',fp)
        for peer,seq,h in delta.peer_cursors:
            old=store.db.execute('SELECT sequence,evidence_hash FROM peer_cursors WHERE peer_id=?',(peer,)).fetchone()
            if old and (seq<old[0] or (seq==old[0] and h!=old[1])): raise ReplayConflict('replicated peer cursor conflicts with local state')
            if old and seq==old[0]: continue
            payload=hashlib.sha256(raw(peer)+u(seq,64)+_digest(h)).hexdigest()
            store.db.execute('INSERT INTO peer_cursors VALUES(?,?,?) ON CONFLICT(peer_id) DO UPDATE SET sequence=excluded.sequence,evidence_hash=excluded.evidence_hash',(peer,seq,h))
            store._append_event('peer_cursor',payload)
        store._append_event('evidence_delta',delta.delta_commitment)
        store.db.execute('COMMIT'); return True
    except Exception:
        store.db.execute('ROLLBACK'); raise

def plan_multi_source_recovery(deltas):
    by_key={}; sources=set()
    for d in deltas:
        sources.add(d.source_id)
        for r in d.receipts: by_key.setdefault((r.witness_id,r.latest_sequence),{}).setdefault(_receipt_fingerprint(r),[]).append((d.source_id,r))
    conflicts=[]; chosen=[]; used=set()
    for (wid,seq),variants in sorted(by_key.items()):
        if len(variants)>1:
            conflicts.append((wid,seq,tuple(sorted(variants))))
            continue
        entries=next(iter(variants.values())); source,r=sorted(entries,key=lambda x:x[0])[0]
        chosen.append(r);used.add(source)
    return MultiSourcePlan(tuple(chosen),tuple(sorted(used)),tuple(conflicts))
