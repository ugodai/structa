from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.governance import GovernancePolicy, GovernanceHistory, authorize_policy_transition, append_policy_transition, create_governance_genesis_trust, verify_governance_genesis, governance_history_commitment, create_governance_history_anchor, verify_governance_history_against_anchor, detect_governance_history_rollback
from structa.anchoring.keys import KeyRegistry, register_anchor_key

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def setup():
    governance=[Ed25519PrivateKey.generate() for _ in range(3)]
    independent=[Ed25519PrivateKey.generate() for _ in range(3)]
    registry=KeyRegistry()
    for k in governance: registry=register_anchor_key(registry,pub(k),1)
    ids=tuple(sorted(r.key_id for r in registry.records))
    p1=GovernancePolicy(1,1,2,ids)
    p2=GovernancePolicy(1,5,1,ids[:2])
    history=GovernanceHistory((p1,),())
    trust=create_governance_genesis_trust(p1,tuple(pub(k) for k in independent),2)
    return governance,independent,registry,p1,p2,history,trust

def test_genesis_trust_pin_and_independent_history_anchor():
    gov,ind,reg,p1,p2,h,trust=setup()
    assert verify_governance_genesis(h,trust)
    h2=append_policy_transition(h,p2,authorize_policy_transition(p1,p2,gov[:2]),reg)
    anchor=create_governance_history_anchor(h2,reg,trust,ind[:2])
    assert verify_governance_history_against_anchor(h2,reg,anchor,trust,tuple(pub(k) for k in ind))

def test_rewritten_or_truncated_history_is_detected():
    gov,ind,reg,p1,p2,h,trust=setup()
    h2=append_policy_transition(h,p2,authorize_policy_transition(p1,p2,gov[:2]),reg)
    anchor=create_governance_history_anchor(h2,reg,trust,ind[:2])
    assert detect_governance_history_rollback(h,reg,anchor)
    altered=GovernanceHistory((p1,),())
    assert not verify_governance_history_against_anchor(altered,reg,anchor,trust,tuple(pub(k) for k in ind))

def test_anchor_rejects_wrong_trust_keys_and_tampering():
    gov,ind,reg,p1,p2,h,trust=setup()
    anchor=create_governance_history_anchor(h,reg,trust,ind[:2])
    wrong=[Ed25519PrivateKey.generate() for _ in range(3)]
    assert not verify_governance_history_against_anchor(h,reg,anchor,trust,tuple(pub(k) for k in wrong))
    bad=replace(anchor,history_commitment='00'*32)
    assert not verify_governance_history_against_anchor(h,reg,bad,trust,tuple(pub(k) for k in ind))

def test_anchor_chain_rejects_rollback_and_links_prior_anchor():
    gov,ind,reg,p1,p2,h,trust=setup()
    first=create_governance_history_anchor(h,reg,trust,ind[:2])
    h2=append_policy_transition(h,p2,authorize_policy_transition(p1,p2,gov[:2]),reg)
    second=create_governance_history_anchor(h2,reg,trust,ind[:2],first,tuple(pub(k) for k in ind))
    keys=tuple(pub(k) for k in ind)
    assert verify_governance_history_against_anchor(h2,reg,second,trust,keys,first)
    assert not verify_governance_history_against_anchor(h2,reg,second,trust,keys,None)
    with pytest.raises(ValueError): create_governance_history_anchor(h,reg,trust,ind[:2],second)

def test_anchor_requires_independent_threshold():
    gov,ind,reg,p1,p2,h,trust=setup()
    with pytest.raises(ValueError): create_governance_history_anchor(h,reg,trust,ind[:1])
