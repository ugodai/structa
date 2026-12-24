from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.governance import GovernancePolicy, GovernanceHistory, authorize_policy_transition, append_policy_transition, verify_governance_history, policy_for_sequence, compare_governance_histories, sign_governed_checkpoint, verify_historical_checkpoint
from structa.anchoring.keys import KeyRegistry, register_anchor_key
from structa.anchoring.anchor_store import AnchorRecord, ZERO_HASH, anchor_record_hash
from structa.anchoring.checkpoints import create_anchor_checkpoint

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def setup():
    keys=[Ed25519PrivateKey.generate() for _ in range(3)]
    reg=KeyRegistry()
    for k in keys: reg=register_anchor_key(reg,pub(k),1)
    ids=tuple(sorted(r.key_id for r in reg.records))
    p1=GovernancePolicy(1,1,2,ids)
    p2=GovernancePolicy(1,5,1,ids[:2])
    return keys,reg,p1,p2

def test_policy_transition_and_historical_selection():
    keys,reg,p1,p2=setup(); history=GovernanceHistory((p1,),())
    sigs=authorize_policy_transition(p1,p2,keys[:2])
    history=append_policy_transition(history,p2,sigs,reg)
    assert verify_governance_history(history,reg).valid
    assert policy_for_sequence(history,4,reg)==p1
    assert policy_for_sequence(history,5,reg)==p2

def test_historical_checkpoint_uses_policy_at_its_sequence():
    keys,reg,p1,p2=setup(); history=GovernanceHistory((p1,),())
    history=append_policy_transition(history,p2,authorize_policy_transition(p1,p2,keys[:2]),reg)
    root='11'*32; snap='22'*32
    rh=anchor_record_hash('g',5,root,snap,ZERO_HASH,None)
    cp=create_anchor_checkpoint(AnchorRecord('g',5,root,snap,ZERO_HASH,rh,None))
    signed=sign_governed_checkpoint(cp,p2,[k for k in keys if __import__("hashlib").sha256(pub(k)).hexdigest() in p2.authorized_key_ids][:1])
    assert verify_historical_checkpoint(signed,history,reg).valid

def test_transition_rejects_insufficient_or_tampered_authorization():
    keys,reg,p1,p2=setup(); history=GovernanceHistory((p1,),())
    with pytest.raises(ValueError): append_policy_transition(history,p2,authorize_policy_transition(p1,p2,keys[:1]),reg)
    good=authorize_policy_transition(p1,p2,keys[:2])
    bad=(replace(good[0],signature=b'\0'*64),good[1])
    with pytest.raises(ValueError): append_policy_transition(history,p2,bad,reg)

def test_policy_fork_detection():
    keys,reg,p1,p2=setup(); p3=GovernancePolicy(1,5,2,p1.authorized_key_ids)
    h1=append_policy_transition(GovernanceHistory((p1,),()),p2,authorize_policy_transition(p1,p2,keys[:2]),reg)
    h2=append_policy_transition(GovernanceHistory((p1,),()),p3,authorize_policy_transition(p1,p3,keys[:2]),reg)
    cmp=compare_governance_histories(h1,h2)
    assert cmp.common_prefix_length==1 and cmp.divergence_sequence==2 and not cmp.same_history

def test_history_tamper_and_unauthorized_future_policy_rejected():
    keys,reg,p1,p2=setup(); h=append_policy_transition(GovernanceHistory((p1,),()),p2,authorize_policy_transition(p1,p2,keys[:2]),reg)
    bad=replace(h.transitions[0],new_commitment='00'*32)
    assert not verify_governance_history(replace(h,transitions=(bad,)),reg).valid
    assert policy_for_sequence(replace(h,transitions=(bad,)),5,reg) is None
