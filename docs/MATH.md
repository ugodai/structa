# Mathematical Core of StructA

Description of what the code computes. All statements concern a
**finite, explicitly specified model** and say nothing about the
completeness or truthfulness of the data themselves.

## 1. Model

```math
M = (X,\ E_0,\ \{\circ_i\},\ o,\ Q,\ E)
```

| Object | Meaning |
|---|---|
| $X$ | finite carrier (in the bundle: digests of DAG nodes) |
| $E_0$ | equivalences specified by local partitions |
| $\circ_i : X \times X \rightharpoonup X$ | partial binary operations; a missing row means "undefined" |
| $o(x)$, $Q$ | observations and the set of query fields |
| $E \subseteq X \times X$ | causal edges; $E^+$ is their transitive closure |

## 2. Closure

$\theta$ is the result of the following process: start with the
equivalence closure of $E_0$; while there are $a\,\theta\,a'$ and
$b\,\theta\,b'$ such that both $a \circ_i b$ and
$a' \circ_i b'$ are defined and their results are not
equivalent, merge those results. Since $X$ is finite, the process
terminates.

## 3. Admissibility

An equivalence relation $\rho \supseteq E_0$ is
**admissible** if:

1.  **Strong congruence.** For $a\,\rho\,a'$ and
    $b\,\rho\,b'$, the value $a \circ_i b$ is defined if
    and only if $a' \circ_i b'$ is defined; when both are
    defined, their results are equivalent.
2.  **Query.** $x\,\rho\,y \Rightarrow o(x)_q = o(y)_q$
    for every $q \in Q$.
3.  **Causality** (one of two contracts):
    -   `strict`: $E$ and $E^+$ are saturated, meaning that membership
        of a pair $(a,b)$ does not change when $a$ and $b$ are replaced
        by equivalent elements;
    -   `existential`: the graph $`E/\rho = \{([a],[b]) : (a,b) \in E\}`$ is acyclic.

## 4. Theorems

**T1 (Minimality).** Every strong congruence
$\rho \supseteq E_0$ contains $\theta$.

*Proof.* Induction over the construction steps: each merge is applied to
pairs that are already equivalent under $\rho$, so their results
must also be equivalent under $\rho$. ∎

**T2 (Completeness of rejection).** An admissible equivalence relation
exists if and only if $\theta$ is admissible.

*Proof.* Every admissible $\rho$ contains $\theta$ by T1. Definedness
compatibility, query preservation, and strict edge saturation all pass
from $\rho$ to the finer relation $\theta$. Output compatibility for
$\theta$ follows from its closure rule. Under `existential`, a cycle
in $X/\theta$ maps to a nonempty closed walk in $X/\rho$, contradicting
acyclicity. Conversely, if $\theta$ is admissible, it is itself a
witness. ∎

Thus, an answer of "impossible" does not mean that more elements should
have been merged: no additional merging can help.

**T3 (Properties of `strict`).**

-   Saturation of $E$ implies saturation of $E^+$: the endpoints of a
    path can be replaced by equivalent elements. Therefore, a separate
    reachability check in the code is redundant.
-   Every path in the quotient graph lifts to a path between any
    representatives of its endpoint classes.
-   If $E$ is acyclic, then $E/\theta$ is also acyclic, and
    elements belonging to the same class are incomparable under $E^+$.

**Cost of `strict`.** Given $a_1 \to r_1$ and
$a_2 \to r_2$, merging $a_1 \sim a_2$ and
$r_1 \sim r_2$ is inadmissible if $(a_1,r_2) \notin E$.

**Cost of `existential`.** Given $x \to y$, $z \to w$, and
$y \sim z$, the quotient graph contains a path
$[x] \to [w]$, even though there is no path from $x$ to $w$ in
$E$.

T1 and T2 were additionally checked by exhaustive enumeration of
equivalence relations on 6,000 random models with 5 elements (acyclic
$E$, one operation) for both contracts: no counterexamples were found.
The general statements are also machine-checked in Lean 4 at
[`formal/StructA.lean`](../formal/StructA.lean); run `cd formal && lake build`.
The Lean model does not assume finiteness. It abstracts the observation
contract as a binary relation and defines quotient edges through
representatives of equivalence classes. The executable Python algorithm
and its inputs are not verified against this Lean model.

## 5. Incremental Mode

Inputs are append-only, so $\theta_n \subseteq \theta_{n+1}$, and merges are never undone.
**Admissibility is not monotonic:** a new operation row or edge can both
introduce a violation and repair one. `IncrementalMGQ` (which supports
`strict` only) also retains inadmissible revisions, so `report.feasible`
must be checked.

## 6. Partition Graph

Vertices are partitions of the carrier; edges are witness-backed
rewrites. Blocks must be non-empty and disjoint with no repeated element
(otherwise `InvalidPartition`); the order of blocks and elements does not
change which partition it is. Write $\pi \le \pi'$ when
$\pi'$ is coarser than $\pi$.

In a merge-only system, every edge satisfies
$\pi \le \pi'$. Therefore, reachability
$\pi \leadsto \pi'$ implies
$\pi \le \pi'$. It follows that if
$|\pi| < |\pi'|$, then
$\pi \not\leadsto \pi'$. This
certificate is **sound but incomplete**: it cannot distinguish
incomparable partitions that have the same number of classes.

`StructuralBranchAnalysis` speaks only about recorded edges, not about
all possible rewrites.

## 7. Commitments

$H$ = SHA-256; each type has its own domain prefix.

-   Node: $d(n) = H(\mathrm{dom_{node}} \parallel \mathrm{enc}(n))$, where
    $\mathrm{enc}(n)$ contains the digests of its parents.
-   State: $s(\pi) = H(\mathrm{dom_{state}} \parallel \mathrm{canon}(\pi))$, independent
    of the ordering of blocks and elements.
-   Witness and transition: $w = H(\mathrm{dom_w} \parallel \mathrm{enc}(\text{witness}))$; $t$
    binds $s(\pi)$, the witness, and $s(\pi')$.
-   Graph root: binds the snapshot hash, all $s$, $w$, and $t$.

Assuming SHA-256 is collision-resistant, this provides **change
detection**; with signatures, it also provides authorship. It does not
establish the truthfulness of the data.

## 8. Composition

For $f: A \to B$ and $g: B \to C$: if both mappings
preserve equivalence, then $\overline{g \circ f} = \bar g \circ \bar f$. This is a standard fact;
under these conditions, the commutation check in
`audit_quotient_composition` is automatic. The converse does not hold: a
composition may descend to the quotient even when $f$ or $g$ does not.

## 9. Where the Code Is Weaker Than the Model

-   `audit_interface_stability` computes closure only under $E_0$,
    without operational closure; this is a different, stronger property
    than admissibility of $\theta$.
-   The verdict is computed by worklist congruence closure and per-class checks
    in near-linear time in the carrier, table rows and edges. Full violation
    lists (up to 64 elements) and the report's lists of merged pairs are larger:
    the latter are quadratic in class size. Reachability violations use one bit
    mask per element, quadratic in the carrier in the worst case.
