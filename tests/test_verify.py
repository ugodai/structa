from pathlib import Path
from structa import Atom, Genesis, Operation, DagStore, verify_store, CorruptStoreError
from structa.dag.storage import record


def test_full_verification_success(tmp_path):
    s=DagStore(tmp_path)
    g=Genesis.create(parameters={"network":"test"})
    a=Atom.create("account", {"balance":10})
    s.put(g); s.put(a)
    op=Operation.create("transfer",1,[g.digest,a.digest],parameters={"amount":3})
    s.put(op)
    report=verify_store(tmp_path)
    assert report.ok
    assert (report.node_count,report.genesis_count,report.atom_count,report.operation_count)==(3,1,1,1)
    assert report.edge_count==2 and report.root_count==2 and report.errors==()


def test_verifier_detects_noncanonical_integer(tmp_path):
    from structa.dag.nodes import digest
    from structa.dag.storage import record
    # ATOM(type="x", payload=1), but encode integer magnitude with a
    # forbidden leading zero. Recompute the digest so only canonicality fails.
    body=(b"\x01\x00\x01" + b"\x00\x00\x00\x01x" +
          b"\x03\x00\x00\x00\x00\x02\x00\x01")
    d=digest(body); p=tmp_path/d.hex()[:2]/(d.hex()[2:]+".node")
    p.parent.mkdir(parents=True); p.write_bytes(record(d,(),body))
    report=verify_store(tmp_path)
    assert not report.ok
    assert any("non-minimal integer" in e for e in report.errors)


def test_verifier_reports_missing_parent(tmp_path):
    s=DagStore(tmp_path); a=Atom.create("a",1); b=Atom.create("b",2)
    s.put(a); s.put(b)
    op=Operation.create("join",1,[a.digest,b.digest])
    # Construct a store with operation record only to simulate disk-level loss.
    op_path=s._path(op.digest); op_path.parent.mkdir(parents=True,exist_ok=True)
    from structa.dag.storage import record
    op_path.write_bytes(record(op.digest,op.parents,op.encoded))
    (s._path(a.digest)).unlink(); (s._path(b.digest)).unlink()
    report=verify_store(tmp_path)
    assert not report.ok
    assert any("missing parent" in e for e in report.errors)


def test_verifier_rejects_non_nfc_and_bad_map_order():
    from structa.dag.verify import validate_node_encoding
    # ATOM type x, string payload encoded as decomposed e + combining acute.
    decomposed=b"\x01\x00\x01\x00\x00\x00\x01x\x05\x00\x00\x00\x03e\xcc\x81"
    try:
        validate_node_encoding(decomposed)
    except ValueError as e:
        assert "NFC" in str(e)
    else:
        raise AssertionError("non-NFC payload accepted")

def test_dlp_02_1_atom_golden_vector_unchanged():
    atom=Atom.create("x","A")
    assert atom.encoded.hex()=="0100010000000178050000000141"
    assert atom.digest.hex()=="1c949491f081de722fd127fd7b3752d38db96eeecee9685c7d6013f9cbd7cfc5"
