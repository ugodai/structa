"""Finite checks for the quotient-composition law.

For maps A -f-> B -g-> C and equivalence relations on A, B, C,
we test whether both maps descend and whether their induced quotient maps
commute with composition. All checks are over explicit finite carriers.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Hashable, Iterable, Mapping


@dataclass(frozen=True, slots=True)
class QuotientCompositionReport:
    f_descends: bool
    g_descends: bool
    composite_descends: bool
    induced_composition_commutes: bool
    f_violations: tuple[Any, ...]
    g_violations: tuple[Any, ...]
    composite_violations: tuple[Any, ...]
    commutation_violations: tuple[Any, ...]

    @property
    def sequential_quotient_valid(self) -> bool:
        return self.f_descends and self.g_descends and self.induced_composition_commutes


def _check_map(source, target, source_classes, target_classes, mapping):
    violations=[]
    for x in source:
        if x not in mapping or mapping[x] not in set(target):
            raise ValueError('mapping must be total and land in target carrier')
    for x in source:
        for x2 in source:
            if source_classes[x] == source_classes[x2] and target_classes[mapping[x]] != target_classes[mapping[x2]]:
                violations.append((x,x2,mapping[x],mapping[x2]))
    return tuple(violations)


def audit_quotient_composition(
    carrier_a: Iterable[Hashable], carrier_b: Iterable[Hashable], carrier_c: Iterable[Hashable],
    classes_a: Mapping[Hashable, Hashable], classes_b: Mapping[Hashable, Hashable],
    classes_c: Mapping[Hashable, Hashable], f: Mapping[Hashable, Hashable],
    g: Mapping[Hashable, Hashable],
) -> QuotientCompositionReport:
    """Audit Q(g o f) = Q(g) o Q(f) for finite quotient maps.

    Each equivalence relation is represented by a class-label mapping. The law
    holds when f and g each map equivalent inputs to equivalent outputs. Under
    these hypotheses, the induced quotient maps are well-defined and the square
    commutes pointwise. The composite-only check is reported separately: it may
    pass even when an intermediate quotient map does not exist.
    """
    a,b,c=tuple(carrier_a),tuple(carrier_b),tuple(carrier_c)
    for carrier, classes in ((a,classes_a),(b,classes_b),(c,classes_c)):
        if len(set(carrier)) != len(carrier) or set(classes) != set(carrier):
            raise ValueError('carriers must be unique and class maps total')
    fv=_check_map(a,b,classes_a,classes_b,f)
    gv=_check_map(b,c,classes_b,classes_c,g)
    composite={x:g[f[x]] for x in a}
    cv=_check_map(a,c,classes_a,classes_c,composite)
    # When both induced maps exist, their quotient-class outputs are exactly
    # the class of g(f(x)); compare for every representative.
    comm=[]
    if not fv and not gv:
        for x in a:
            sequential=classes_c[g[f[x]]]
            direct=classes_c[composite[x]]
            if sequential != direct:
                comm.append((x,sequential,direct))
    else:
        comm.append(('undefined-induced-map',))
    return QuotientCompositionReport(not fv,not gv,not cv,not comm,
                                     fv,gv,cv,tuple(comm))
