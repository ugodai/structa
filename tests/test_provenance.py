import pytest
from structa import Atom, Genesis, Operation, DagStore, ProvenanceRecord, ProvenanceArchive, audit_provenance


def _fixture(tmp_path):
    dag=tmp_path/'dag'; arc=tmp_path/'prov'
    s=DagStore(dag); g=Genesis.create(parameters={'origin':'test'}); a=Atom.create('account',{'balance':5})
    s.put(g); s.put(a); op=Operation.create('debit',1,[g.digest,a.digest],parameters={'amount':2}); s.put(op)
    return dag,arc,(g,a,op)

def test_archive_roundtrip_and_commitment_stable(tmp_path):
    dag,ap,nodes=_fixture(tmp_path); arc=ProvenanceArchive(ap)
    for i,n in enumerate(nodes):
        arc.add(ProvenanceRecord.create(f'event-{i}',n.digest.hex(),'created',source_refs=[f'ledger:{i}'],details={'reviewed':True}))
    covered=[n.digest.hex() for n in nodes]
    c1=arc.commitment(covered); c2=ProvenanceArchive(ap).commitment(covered)
    assert c1==c2
    report=audit_provenance(dag,ap,covered)
    assert report.ok and report.archive_record_count==3 and report.covered_node_count==3

def test_declared_missing_provenance_detected(tmp_path):
    dag,ap,nodes=_fixture(tmp_path); arc=ProvenanceArchive(ap)
    arc.add(ProvenanceRecord.create('only-one',nodes[0].digest.hex(),'created'))
    report=audit_provenance(dag,ap,[n.digest.hex() for n in nodes])
    assert not report.ok and len(report.uncovered_nodes)==2

def test_dangling_causal_reference_detected(tmp_path):
    dag,ap,nodes=_fixture(tmp_path); arc=ProvenanceArchive(ap)
    absent='ff'*32
    arc.add(ProvenanceRecord.create('e',nodes[0].digest.hex(),'created',causal_refs=[absent]))
    report=audit_provenance(dag,ap,[nodes[0].digest.hex()])
    assert not report.ok and absent in report.dangling_causal_refs

def test_record_is_immutable_by_event_id(tmp_path):
    arc=ProvenanceArchive(tmp_path/'prov'); d='01'*32
    arc.add(ProvenanceRecord.create('same',d,'created',details={'x':1}))
    with pytest.raises(ValueError): arc.add(ProvenanceRecord.create('same',d,'created',details={'x':2}))

def test_unknown_node_record_is_dangling(tmp_path):
    dag,ap,nodes=_fixture(tmp_path); arc=ProvenanceArchive(ap)
    absent='ab'*32
    arc.add(ProvenanceRecord.create('ghost',absent,'created'))
    report=audit_provenance(dag,ap,[nodes[0].digest.hex()])
    assert not report.ok and absent in report.dangling_node_refs

def test_golden_vector_unchanged():
    a=Atom.create('x','A')
    assert a.encoded.hex()=='0100010000000178050000000141'
    assert a.digest.hex()=='6fa285062426b5219b7ceef00fb857d0fe42b48585c1bfe79a58d2d23932b0d3'

def test_manifest_commitment_detects_archive_change(tmp_path):
    dag,ap,nodes=_fixture(tmp_path); arc=ProvenanceArchive(ap)
    r=ProvenanceRecord.create('e',nodes[0].digest.hex(),'created',details={'v':1})
    arc.add(r); covered=[nodes[0].digest.hex()]
    committed=arc.commitment(covered)
    assert audit_provenance(dag,ap,covered,expected_commitment=committed).ok
    # A new event changes the archive commitment; the old state commitment fails.
    arc.add(ProvenanceRecord.create('e2',nodes[0].digest.hex(),'annotated',details={'v':2}))
    report=audit_provenance(dag,ap,covered,expected_commitment=committed)
    assert not report.ok and 'provenance manifest commitment mismatch' in report.errors
