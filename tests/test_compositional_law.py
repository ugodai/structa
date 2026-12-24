import pytest
from structa import audit_quotient_composition


def test_quotient_composition_law_holds_for_well_defined_induced_maps():
    a=('a0','a1'); b=('b0','b1'); c=('c0','c1')
    r=audit_quotient_composition(a,b,c,
        {'a0':0,'a1':0},{'b0':0,'b1':0},{'c0':0,'c1':0},
        {'a0':'b0','a1':'b1'},{'b0':'c0','b1':'c1'})
    assert r.sequential_quotient_valid
    assert r.composite_descends and r.induced_composition_commutes


def test_fails_when_first_map_does_not_descend():
    r=audit_quotient_composition(('a','a2'),('b','b2'),('c',),
        {'a':0,'a2':0},{'b':0,'b2':1},{'c':0},
        {'a':'b','a2':'b2'},{'b':'c','b2':'c'})
    assert not r.f_descends
    assert not r.sequential_quotient_valid


def test_composite_may_descend_when_intermediate_maps_do_not():
    # f splits a source class in B; g collapses that distinction in C.
    r=audit_quotient_composition(('a','a2'),('b','b2'),('c',),
        {'a':0,'a2':0},{'b':0,'b2':1},{'c':0},
        {'a':'b','a2':'b2'},{'b':'c','b2':'c'})
    assert not r.f_descends
    assert r.composite_descends
    assert not r.sequential_quotient_valid


def test_fails_when_second_map_does_not_descend():
    r=audit_quotient_composition(('a',),('b','b2'),('c','c2'),
        {'a':0},{'b':0,'b2':0},{'c':0,'c2':1},
        {'a':'b'},{'b':'c','b2':'c2'})
    assert not r.g_descends


def test_rejects_partial_or_out_of_carrier_maps():
    with pytest.raises(ValueError):
        audit_quotient_composition(('a','a2'),('b',),('c',),
            {'a':0,'a2':0},{'b':0},{'c':0},{'a':'b'},{'b':'c'})
