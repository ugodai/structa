from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.governance import GovernancePolicy, encode_governance_policy, decode_governance_policy, governance_policy_commitment, sign_governed_checkpoint, verify_governed_checkpoint
from structa.anchoring.keys import KeyRegistry, register_anchor_key
from structa.anchoring.anchor_store import AnchorRecord, ZERO_HASH, anchor_record_hash
from structa.anchoring.checkpoints import create_anchor_checkpoint

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def setup():
    keys=[Ed25519PrivateKey.generate() for _ in range(3)]
    registry=KeyRegistry()
    for key in keys: registry=register_anchor_key(registry,pub(key),1)
    ids=tuple(sorted(r.key_id for r in registry.records))
    policy=GovernancePolicy(1,1,2,ids)
    root='11'*32; snap='22'*32
    rh=anchor_record_hash('g',1,root,snap,ZERO_HASH,None)
    checkpoint=create_anchor_checkpoint(AnchorRecord('g',1,root,snap,ZERO_HASH,rh,None))
    return keys,registry,policy,checkpoint

def test_policy_canonical_binary_roundtrip_and_commitment():
    _,_,policy,_=setup(); raw=encode_governance_policy(policy)
    assert decode_governance_policy(raw)==policy
    assert encode_governance_policy(decode_governance_policy(raw))==raw
    assert governance_policy_commitment(policy)==governance_policy_commitment(decode_governance_policy(raw))
    with pytest.raises(ValueError): decode_governance_policy(raw+b'!')

def test_policy_bound_threshold_signatures_verify():
    keys,registry,policy,checkpoint=setup()
    signed=sign_governed_checkpoint(checkpoint,policy,keys[:2])
    assert verify_governed_checkpoint(signed,policy,registry).valid

def test_policy_change_cannot_reinterpret_existing_signatures():
    keys,registry,policy,checkpoint=setup()
    signed=sign_governed_checkpoint(checkpoint,policy,keys[:2])
    changed=GovernancePolicy(1,1,1,policy.authorized_key_ids[:2])
    result=verify_governed_checkpoint(signed,changed,registry)
    assert not result.valid and 'policy commitment mismatch' in result.errors

def test_signatures_bind_exact_policy_and_checkpoint():
    keys,registry,policy,checkpoint=setup()
    signed=sign_governed_checkpoint(checkpoint,policy,keys[:2])
    altered=replace(checkpoint,graph_root='33'*32)
    result=verify_governed_checkpoint(replace(signed,checkpoint=altered),policy,registry)
    assert not result.valid

def test_policy_effective_sequence_is_enforced():
    keys,_,policy,checkpoint=setup()
    future=GovernancePolicy(1,2,2,policy.authorized_key_ids)
    with pytest.raises(ValueError): sign_governed_checkpoint(checkpoint,future,keys[:2])

def test_policy_rejects_unsorted_and_duplicate_ids():
    _,_,p,_=setup()
    with pytest.raises(ValueError): GovernancePolicy(1,1,2,tuple(reversed(p.authorized_key_ids)))
    with pytest.raises(ValueError): GovernancePolicy(1,1,2,(p.authorized_key_ids[0],)*2)
