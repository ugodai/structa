import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.keys import KeyRegistry, register_anchor_key, revoke_anchor_key, rotate_anchor_key, verify_key_registry, ThresholdPolicy, sign_threshold_checkpoint, verify_threshold_checkpoint
from structa.anchoring.anchor_store import AnchorRecord, ZERO_HASH, anchor_record_hash
from structa.anchoring.checkpoints import create_anchor_checkpoint

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def cp():
    rh=anchor_record_hash('g',1,'11'*32,'22'*32,ZERO_HASH,None)
    return create_anchor_checkpoint(AnchorRecord('g',1,'11'*32,'22'*32,ZERO_HASH,rh,None))

def test_register_revoke_and_rotation_lifecycle():
    a,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    reg=register_anchor_key(KeyRegistry(),pub(a),1)
    kid=reg.records[0].key_id
    assert reg.resolve(kid,1)==pub(a) and verify_key_registry(reg)
    rotated=rotate_anchor_key(reg,kid,pub(b),3)
    assert rotated.resolve(kid,2)==pub(a) and rotated.resolve(kid,3) is None
    assert rotated.resolve(rotated.records[1].key_id,3)==pub(b)
    assert verify_key_registry(rotated)
    with pytest.raises(ValueError): revoke_anchor_key(rotated,kid,4)

def test_revocation_is_effective_at_declared_sequence():
    a=Ed25519PrivateKey.generate(); reg=register_anchor_key(KeyRegistry(),pub(a),1)
    kid=reg.records[0].key_id; reg=revoke_anchor_key(reg,kid,5)
    assert reg.resolve(kid,4)==pub(a) and reg.resolve(kid,5) is None

def test_threshold_2_of_3_and_insufficient_signers():
    keys=[Ed25519PrivateKey.generate() for _ in range(3)]
    reg=KeyRegistry()
    for k in keys: reg=register_anchor_key(reg,pub(k),1)
    policy=ThresholdPolicy(2,tuple(r.key_id for r in reg.records))
    signed=sign_threshold_checkpoint(cp(),keys[:2])
    assert verify_threshold_checkpoint(signed,policy,reg,1).valid
    one=sign_threshold_checkpoint(cp(),keys[:1])
    assert not verify_threshold_checkpoint(one,policy,reg,1).valid

def test_threshold_rejects_revoked_and_unauthorized_signers():
    keys=[Ed25519PrivateKey.generate() for _ in range(3)]
    reg=KeyRegistry()
    for k in keys[:2]: reg=register_anchor_key(reg,pub(k),1)
    policy=ThresholdPolicy(2,tuple(r.key_id for r in reg.records))
    reg=revoke_anchor_key(reg,reg.records[0].key_id,2)
    signed=sign_threshold_checkpoint(cp(),keys[:2])
    assert not verify_threshold_checkpoint(signed,policy,reg,2).valid
    restricted=ThresholdPolicy(1,(reg.records[0].key_id,))
    assert not verify_threshold_checkpoint(sign_threshold_checkpoint(cp(),keys[1:2]),restricted,reg,1).valid
