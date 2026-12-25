# Mathematical Core of StructA

Description of what the code computes. All statements concern a
**finite, explicitly specified model** and say nothing about the
completeness or truthfulness of the data themselves.

## 1. Model

\[ M = (X, E_0, {`\circ`{=tex}\_i}, o, Q, E) \]

  -----------------------------------------------------------------------
  Object                              Meaning
  ----------------------------------- -----------------------------------
  \(X\)                               finite carrier (in the bundle:
                                      digests of DAG nodes)

  (E_0)                               equivalences specified by local
                                      partitions

  (`\circ`{=tex}\_i : X               partial binary operations; a
  `\times `{=tex}X                    missing row means "undefined"
  `\rightharpoonup `{=tex}X)          

  (o(x)), (Q)                         observations and the set of query
                                      fields

  (E `\subseteq `{=tex}X              causal edges; (E\^+) is their
  `\times `{=tex}X)                   transitive closure
  -----------------------------------------------------------------------

## 2. Closure

(`\theta`{=tex}) is the result of the following process: start with the
equivalence closure of (E_0); while there are (a,`\theta`{=tex},a') and
(b,`\theta`{=tex},b') such that both (a`\circ`{=tex}\_i b) and
(a'`\circ`{=tex}\_i b') are defined and their results are not
equivalent, merge those results. Since (X) is finite, the process
terminates.

## 3. Admissibility

An equivalence relation (`\rho `{=tex}`\supseteq `{=tex}E_0) is
**admissible** if:

1.  **Strong congruence.** For (a,`\rho`{=tex},a') and
    (b,`\rho`{=tex},b'), the value (a`\circ`{=tex}\_i b) is defined if
    and only if (a'`\circ`{=tex}\_i b') is defined; when both are
    defined, their results are equivalent.
2.  **Query.** (x,`\rho`{=tex},y `\Rightarrow `{=tex}o(x)\_q = o(y)\_q)
    for every (q`\in `{=tex}Q).
3.  **Causality** (one of two contracts):
    -   `strict`: (E) and (E\^+) are saturated, meaning that membership
        of a pair ((a,b)) does not change when (a) and (b) are replaced
        by equivalent elements;
    -   `existential`: the graph (E/`\rho `{=tex}= {(\[a\],\[b\]) :
        (a,b)`\in `{=tex}E}) is acyclic.

## 4. Theorems

**T1 (Minimality).** Every strong congruence
(`\rho `{=tex}`\supseteq `{=tex}E_0) contains (`\theta`{=tex}).

*Proof.* Induction over the construction steps: each merge is applied to
pairs that are already equivalent under (`\rho`{=tex}), so their results
must also be equivalent under (`\rho`{=tex}). ∎

**T2 (Completeness of rejection).** An admissible equivalence relation
exists if and only if (`\theta`{=tex}) is admissible.

*Proof.* A violation of definedness, query preservation, or saturation
has a witness consisting of specific elements. In any coarser
(`\rho`{=tex}`\supseteq`{=tex}`\theta`{=tex}), those elements remain
equivalent, so the violation persists. For `existential`, the map
(X/`\theta `{=tex}`\to `{=tex}X/`\rho`{=tex}) sends a cycle to a closed
walk. ∎

Thus, an answer of "impossible" does not mean that more elements should
have been merged: no additional merging can help.

**T3 (Properties of `strict`).**

-   Saturation of (E) implies saturation of (E\^+): the endpoints of a
    path can be replaced by equivalent elements. Therefore, a separate
    reachability check in the code is redundant.
-   Every path in the quotient graph lifts to a path between any
    representatives of its endpoint classes.
-   If (E) is acyclic, then (E/`\theta`{=tex}) is also acyclic, and
    elements belonging to the same class are incomparable under (E\^+).

**Cost of `strict`.** Given (a_1`\to `{=tex}r_1) and
(a_2`\to `{=tex}r_2), merging (a_1`\sim `{=tex}a_2) and
(r_1`\sim `{=tex}r_2) is inadmissible if ((a_1,r_2)`\notin `{=tex}E).

**Cost of `existential`.** Given (x`\to `{=tex}y), (z`\to `{=tex}w), and
(y`\sim `{=tex}z), the quotient graph contains a path
(\[x\]`\to[w]`{=tex}), even though there is no path from (x) to (w) in
(E).

T1 and T2 were additionally checked by exhaustive enumeration of
equivalence relations on 6,000 random models with 5 elements (acyclic
(E), one operation) for both contracts: no counterexamples were found.
This is an implementation check, not a substitute for proof.

## 5. Incremental Mode

Inputs are append-only, so (`\theta`{=tex}*n
`\subseteq `{=tex}`\theta`{=tex}*{n+1}), and merges are never undone.
**Admissibility is not monotonic:** a new operation row or edge can both
introduce a violation and repair one. `IncrementalMGQ` (which supports
`strict` only) also retains inadmissible revisions, so `report.feasible`
must be checked.

## 6. Partition Graph

Vertices are partitions of the carrier; edges are witness-backed
rewrites. Write (`\pi `{=tex}`\le `{=tex}`\pi`{=tex}') when
(`\pi`{=tex}') is coarser than (`\pi`{=tex}).

In a merge-only system, every edge satisfies
(`\pi`{=tex}`\le`{=tex}`\pi`{=tex}'). Therefore, reachability
(`\pi `{=tex}`\leadsto `{=tex}`\pi`{=tex}') implies
(`\pi`{=tex}`\le`{=tex}`\pi`{=tex}'). It follows that if
(\|`\pi`{=tex}\| \< \|`\pi`{=tex}'\|), then
(`\pi `{=tex}`\not`{=tex}`\leadsto `{=tex}`\pi`{=tex}'). This
certificate is **sound but incomplete**: it cannot distinguish
incomparable partitions that have the same number of classes.

`StructuralBranchAnalysis` speaks only about recorded edges, not about
all possible rewrites.

## 7. Commitments

\(H\) = SHA-256; each type has its own domain prefix.

-   Node: (d(n) = H(`\mathrm{dom_{node}}`{=tex}
    `\parallel `{=tex}`\mathrm{enc}`{=tex}(n))), where
    (`\mathrm{enc}`{=tex}(n)) contains the digests of its parents.
-   State: (s(`\pi`{=tex}) = H(`\mathrm{dom_{state}}`{=tex}
    `\parallel `{=tex}`\mathrm{canon}`{=tex}(`\pi`{=tex}))), independent
    of the ordering of blocks and elements.
-   Witness and transition: (w =
    H(`\mathrm{dom_w}`{=tex}`\parallel `{=tex}`\mathrm{enc}`{=tex}(`\text{witness}`{=tex}))); (t)
    binds (s(`\pi`{=tex})), the witness, and (s(`\pi`{=tex}')).
-   Graph root: binds the snapshot hash, all (s), (w), and (t).

Assuming SHA-256 is collision-resistant, this provides **change
detection**; with signatures, it also provides authorship. It does not
establish the truthfulness of the data.

## 8. Composition

For (f: A`\to `{=tex}B) and (g: B`\to `{=tex}C): if both mappings
preserve equivalence, then (`\overline{g\circ f}`{=tex} =
`\bar `{=tex}g`\circ`{=tex}`\bar `{=tex}f). This is a standard fact;
under these conditions, the commutation check in
`audit_quotient_composition` is automatic. The converse does not hold: a
composition may descend to the quotient even when (f) or (g) does not.

## 9. Where the Code Is Weaker Than the Model

-   **Partitions are not validated.** The witness graph accepts
    overlapping blocks, for example ({{a,b},{b}}).
-   **Block order affects the rewrite type.** Reordering blocks is
    classified as `merge` rather than `identity`, even though
    (s(`\pi`{=tex})) does not change.
-   `audit_composition`: the docstring promises table merging and
    rejection of conflicts, but the code checks the local and
    cross-boundary tables separately.
-   `audit_interface_stability` computes closure only under (E_0),
    without operational closure; this is a different, stronger property
    than admissibility of (`\theta`{=tex}).
-   A full audit has a cost on the order of (n\^4) per table.
