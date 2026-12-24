import pytest
from structa import minimal_sufficient_fields, query_equivalent


def test_minimal_sufficient_field_subset_for_query():
    rows = [
        {'event_id':'e1','source':'A','actor':'alice','detail':'ok'},
        {'event_id':'e2','source':'A','actor':'alice','detail':'ok'},
        {'event_id':'e3','source':'B','actor':'bob','detail':'failed'},
    ]
    # Query only asks which source produced the event. `source` alone is sufficient.
    r = minimal_sufficient_fields(rows, ['source','actor','detail'])
    assert r.sufficient_fields == ('source',)
    assert r.equivalence_class_count == 2
    assert r.minimum_state_bits == 1
    assert r.lossless_for_query


def test_query_equivalence_is_relative_to_query_contract():
    a={'source':'A','actor':'alice'}; b={'source':'A','actor':'bob'}
    assert query_equivalent(a,b,['source'])
    assert not query_equivalent(a,b,['source','actor'])


def test_minimal_encoding_can_be_empty_when_query_has_one_answer():
    rows=[{'status':'same','noise':1},{'status':'same','noise':2}]
    r=minimal_sufficient_fields(rows,['status'])
    assert r.sufficient_fields == ()
    assert r.equivalence_class_count == 1
    assert r.minimum_state_bits == 0


def test_missing_query_field_and_empty_corpus_rejected():
    with pytest.raises(ValueError): minimal_sufficient_fields([],['source'])
    with pytest.raises(ValueError): minimal_sufficient_fields([{'x':1}],['source'])
