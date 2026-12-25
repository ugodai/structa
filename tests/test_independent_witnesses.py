from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.governance import GovernancePolicy, GovernanceHistory, create_governance_genesis_trust, create_governance_history_anchor
from structa.anchoring.keys import KeyRegistry, register_anchor_key
from structa.anchoring.witness_receipts import create_witness_receipt, WitnessPublication, verify_witness_publication, compare_witness_observations

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def setup():
    gov=[Ed25519PrivateKey.generate() for _ in range(2)]; reg=KeyRegistry()
    for k in gov: reg=register_anchor_key(reg,pub(k),1)
    ids=tuple(sorted(r.key_id for r in reg.records)); policy=GovernancePolicy(1,1,1,ids)
    history=GovernanceHistory((policy,),()); witnesses={f'w{i}':Ed25519PrivateKey.generate() for i in range(3)}
    trust=create_governance_genesis_trust(policy,tuple(pub(k) for k in witnesses.values()),2)
    anchor=create_governance_history_anchor(history,reg,trust,list(witnesses.values())[:2])
    keys={wid:pub(k) for wid,k in witnesses.items()}
    return anchor,witnesses,keys

def test_independent_witness_threshold():
    anchor,ws,keys=setup(); receipts=tuple(create_witness_receipt(anchor,w,ws[w]) for w in ('w0','w1'))
    result=verify_witness_publication(WitnessPublication(receipts),keys,2)
    assert result.valid and result.accepted_witnesses==('w0','w1')

def test_invalid_and_unknown_witnesses_do_not_count():
    anchor,ws,keys=setup(); r=create_witness_receipt(anchor,'w0',ws['w0'])
    bad=replace(r,signature=b'\0'*64)
    result=verify_witness_publication(WitnessPublication((bad,)) ,keys,1)
    assert not result.valid and result.rejected_witnesses==('w0',)

def test_equivocation_is_reported():
    anchor,ws,keys=setup(); r=create_witness_receipt(anchor,'w0',ws['w0'])
    conflicting=create_witness_receipt(replace(anchor,history_commitment='aa'*32,anchor_hash='bb'*32),'w0',ws['w0'])
    result=verify_witness_publication(WitnessPublication((r,conflicting)),keys,1)
    assert not result.valid and result.equivocations==('w0',)

def test_cross_witness_fork_observation():
    anchor,ws,keys=setup(); r0=create_witness_receipt(anchor,'w0',ws['w0'])
    r1=replace(create_witness_receipt(anchor,'w1',ws['w1']),history_commitment='cc'*32)
    assert compare_witness_observations(WitnessPublication((r0,r1)))==(('w0',),('w1',))
