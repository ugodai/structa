# Changelog

Milestone notes, oldest first. Releases before StructA were numbered `DLP-02.x`.

# DLP-02.3 — Content-Addressed DAG Storage (experimental)

Append-only local filesystem reference store. Nodes are stored once under SHA-256 content addresses. OPERATION parent references are parsed from canonical bytes, checked against the node object, and must already exist. Startup verifies record framing, digest, parent metadata, content-address path, and topological parent availability. Missing nodes raise `KeyError`; they are never treated as empty. Parent order and multiplicity are preserved.

Limitations: local filesystem only; no replication, consensus, pruning, GC, multi-node transaction, canonical decoder, or independent second implementation. Atomic publication uses same-filesystem hard-link creation and fsyncs file contents; directory durability is platform-dependent. Not a hardened hostile-storage system.

Run: `python -m pytest -q`

## DLP-02.4 — Integrity Verifier

`verify_store(path)` performs a full read-only audit of all `*.node` records:

- record framing, content-address path, SHA-256 digest, and envelope/body parent agreement;
- node kind and canonical byte framing;
- UTF-8 and NFC requirements, canonical MAP key ordering, minimal integer encoding;
- reference closure and cycle detection, independent of filesystem iteration order;
- node-kind counts, roots, edge count, and encoded-byte total.

A successful report establishes internal consistency and reference completeness of the scanned local store. It does **not** establish external authorship, authenticity, completeness relative to an external event source, or truth of claimed provenance. The verifier is read-only and does not repair or mutate records.

## DLP-02.5 — Provenance Completeness & Information Loss Audit

The node DAG commits to canonical node bytes and parent links. It does not, by itself,
encode the external evidence or explanatory context behind a node. DLP-02.5 adds an
append-only external `ProvenanceArchive` with structured records containing an event
identifier, target node digest, event kind, source references, causal references,
optional actor reference, and details. A deterministic manifest commitment binds the
archive's record digests to an explicitly declared node-coverage set.

`audit_provenance(dag_path, archive_path, covered_node_digests)` checks DAG integrity,
record validity, declared-node coverage, dangling node references, and dangling causal
references. The coverage set is an explicit caller assertion. A successful audit proves
only that the declared set is covered by the available archive and that references close
against the scanned DAG. It cannot prove that the caller's declared set includes every
real-world event, that source references are authentic, or that external evidence remains
available. A digest commitment proves integrity relative to committed bytes, not
recoverability: if the archive is lost, the commitment cannot reconstruct its records.

This separates three properties: (1) integrity — bytes match their commitment;
(2) availability — structured records can currently be read; and (3) completeness —
all events in an independently justified universe are represented. The implementation
can test (1) and a declared-scope form of (2)/(3), but cannot independently establish the
external universe required for absolute completeness.

## DLP-02.6 — Provenance Non-Recoverability: Formal Result

### Definitions

Let `H` be the set of admissible explanatory histories and let `P : H -> N` be
projection to the immutable DLP node DAG, excluding the external provenance archive.
A history contains the event/source/causal/detail data needed to explain why a node
exists. `P` retains only the node bytes, their content addresses, and encoded parent
references.

### Theorem 1 — Non-injectivity of node-state projection

If there exist histories `h1 != h2` that produce identical node bytes and identical
parent references, then `P(h1) = P(h2)` while `h1 != h2`. Therefore no decoder
`R : N -> H` can recover the exact original history for every admissible history:
`R(P(h)) = h` cannot hold universally. Proof: because `P(h1)=P(h2)=n`, a function
`R` must return one value `R(n)`; it cannot equal both distinct `h1` and `h2`.

The DLP-02.6 executable witness constructs two histories with the same node digest
but different source references and explanatory details. This is a constructive
counterexample to universal reconstruction from the node DAG alone.

### Theorem 2 — Finite-state information lower bound

For a universe containing `N` distinguishable histories, any lossless fixed-width
state encoding of `b` bits requires `2^b >= N`, hence
`b >= ceil(log2(N))`. Proof: an injective map from N histories into 2^b states
requires the target set to contain at least N elements (pigeonhole principle).
For an unbounded history universe, no fixed-size state can losslessly encode every
history. This is an information-capacity result; it does not assume a weakness in
SHA-256.

### Commitment distinction

A cryptographic commitment is a binding/fingerprint mechanism, not a reversible
serialization. The archive manifest commitment changes when the committed records
change (subject to the hash's security assumptions), but it does not supply a
procedure to reconstruct those records. Thus a compact commitment can bind external
history while the external archive remains necessary for recovery. Loss of the archive
is loss of availability/recoverability even if the commitment survives.

### Scope and limitations

The results establish non-recoverability from the node DAG alone for the stated model,
and the generic finite-state lower bound. They do not prove that every provenance
field is always necessary, that a particular archive is complete relative to the real
world, or any concrete SHA-256 collision/preimage claim. A commitment plus an archive
copy, backup, or erasure-coded replica can preserve integrity and availability; the
commitment alone cannot replace those copies.

### Executable checks

`construct_witness(node_digest)` creates the two-history counterexample;
`minimum_state_bits(N)` computes the pigeonhole lower bound. Tests check identical
node identity, distinct provenance, commitment distinction in the concrete example,
and boundary values of the information bound.

## DLP-02.7 — Minimal Provenance Sufficiency

### Query-relative definition

There is no query-independent "minimum provenance". Let Q be an explicit family
of permitted queries over histories. Define h1 ~Q h2 iff every query in Q returns
the same answer for h1 and h2. An encoding E is sufficient for Q iff
E(h1)=E(h2) implies h1 ~Q h2. It is lossless for Q when it preserves exactly the
Q-equivalence classes, not necessarily every detail of the original history.

### Finite-corpus result

For a finite declared corpus C and a query contract expressed as required fields,
`minimal_sufficient_fields` exhaustively searches subsets of those fields and finds
a smallest field subset that preserves every distinction made by the full query
field set. It also counts the induced query-equivalence classes and reports the
pigeonhole lower bound ceil(log2(class_count)) bits for an injective state encoding
of those classes. The returned commitment binds the query schema and observed
corpus signatures; it is not a proof that C is globally complete.

### Sufficiency proposition

For a fixed Q, the quotient H/~Q is the coarsest representation that preserves
all answers in Q. Any Q-sufficient encoding must distinguish every pair of
histories in different equivalence classes. Conversely, storing the equivalence
class identifier is sufficient for Q. Thus the minimum abstract state cardinality
is the number of Q-equivalence classes; a fixed-width binary representation needs
at least ceil(log2 |H/~Q|) bits.

### Scope

The implementation computes a finite-corpus, field-based instance of this result.
It does not claim that the selected fields are universally minimal, that the
corpus covers the external world, or that query semantics are complete. The query
contract and corpus boundary must be independently specified. Exhaustive field
subset search is exponential and is intended for small schemas.

## DLP-02.8 — Provenance Preservation under Quotienting

### Partial-operation congruence condition

Let `~` be an equivalence relation on a carrier and `op` a partial binary
operation. The quotient operation is well-defined exactly when, for all
`a~a'` and `b~b'`:

1. `op(a,b)` is defined iff `op(a',b')` is defined; and
2. whenever defined, `op(a,b) ~ op(a',b')`.

This is the partial-operation congruence condition. The finite checker
`audit_partial_operation` tests both clauses over an explicitly supplied carrier
and operation table. A failed definedness check means quotienting changes whether
an operation can execute; a failed result check means its quotient result depends
on the chosen representative.

### Provenance preservation condition

For a declared query contract represented by fields `Q`, a quotient preserves
those observations only if every field in `Q` is constant on each quotient class.
For a declared causal-edge relation, preserving causal structure requires edge
saturation: replacing either endpoint by an equivalent representative must not
change edge presence. Without these conditions, quotienting can erase distinctions
needed by provenance queries or introduce/erase causal edges.

### Result and limitation

The implementation provides finite-model audits for operation definedness,
result equivalence, query-field preservation, and causal-edge saturation. These
are separate obligations: partial-operation compatibility alone does not imply
provenance preservation. Passing tests establish only the supplied finite model's
properties, not a universal theorem about every DLP history or operation.
The commitment binds the finite audit inputs/results; it does not prove the model
is complete or that the declared query contract is sufficient for all purposes.

## DLP-02.9 — Compositional Provenance Quotient

### Composition contract

A finite DLP model is composed from local operation fragments and cross-boundary
operation entries over a declared shared carrier and quotient map. The audit first
checks every local operation table, then checks the union (including cross-boundary
entries) for partial-operation congruence. Conflicting definitions are rejected.
This makes explicit that local checks alone do not cover newly introduced boundary
operations.

### Causal composition

Direct causal-edge preservation is checked separately from transitive causal
reachability. The latter matters because quotienting can merge the target of one
fragment's edge with the source of another fragment's edge, thereby stitching a
path that did not exist between the original representatives. The checker computes
finite transitive closure and verifies reachability is invariant under equivalent
endpoint substitution.

### Compositional sufficiency proposition (finite declared model)

For a fixed finite carrier, query contract, partial operation tables, and causal
relation, the composed quotient preserves the declared observations and behavior
iff: (i) every local and cross-boundary operation entry satisfies partial-operation
congruence in the union table; (ii) query observations are constant on quotient
classes; (iii) direct causal-edge presence is invariant under equivalent endpoint
substitution; and (iv) causal reachability is invariant under equivalent endpoint
substitution. The implementation checks these finite conditions directly.

This is a characterization of the supplied finite model, not a universal theorem
about arbitrary distributed systems. In particular, the shared carrier and boundary
interfaces are explicit inputs; completeness of the declared fragments and edges
must be justified separately. Tests include a counterexample where each fragment
passes locally but a cross-boundary operation breaks global congruence, and a case
where direct-edge checks pass but quotienting stitches a spurious causal path.

## DLP-02.10 — Quotient Composition Law

### Abstract statement

Let `A --f--> B --g--> C` be maps and let `~A`, `~B`, `~C` be equivalence
relations. The map `f` induces a well-defined map `A/~A -> B/~B` iff
`a ~A a'` implies `f(a) ~B f(a')`. Likewise, `g` induces a well-defined map
`B/~B -> C/~C` iff `b ~B b'` implies `g(b) ~C g(b')`.

When both conditions hold, the induced maps satisfy

`Q(g o f) = Q(g) o Q(f)`.

Proof: for every class `[a]` in `A/~A`, the left side is `[g(f(a))]C`.
The right side is `Q(g)([f(a)]B) = [g(f(a))]C`. Well-definedness of each
induced map follows from the two compatibility hypotheses. Thus equality is
pointwise and independent of representative choice.

### Important distinction

It is possible for the composite `g o f` to respect `~A` and `~C` even when
`f` does not respect `~A` and `~B`: `g` may collapse distinctions introduced by
`f`. In that case `Q(g o f)` exists but the sequential expression
`Q(g) o Q(f)` is not defined, because `Q(f)` does not exist. Composite-only
sufficiency therefore does not establish compositional sufficiency.

### Finite implementation

`audit_quotient_composition` checks the two descent conditions, the composite
condition, and the commutation law over explicit finite carriers and class maps.
It reports failures separately. This is an executable finite audit of the theorem,
not a replacement for the general proof above. It assumes total maps between the
specified carriers and equivalence relations represented by class labels.

### Provenance interpretation

For provenance fragments, `f` and `g` can represent structure-preserving
transformations between fragment states. Local quotient summaries compose safely
only when each transformation respects the equivalence relation at its own
interface. The intermediate equivalence relation is therefore an explicit
architectural contract; choosing incompatible interface quotients can make local
summaries non-composable even if the end-to-end result loses the distinction.

## DLP-02.11 — Interface Equivalence Stability

### Least generated global equivalence

Given local equivalence partitions on subsets of a finite carrier, define the
interface-generated global relation as the least equivalence relation containing
every local pair. Operationally this is the reflexive, symmetric and transitive
closure of the union of local relations. The implementation computes this closure
with a disjoint-set structure. In particular, a chain `a ~L b` and `b ~R c`
forces `a ~global c`, even when no individual fragment identified `a` with `c`.

### Stability obligations

The generated relation is audited independently against every declared operation
signature, the declared query fields, direct causal edges, and transitive causal
reachability. `emergent_merges` records pairs identified only through cross-fragment
transitive closure. Such merges are not automatically defects; they are the exact
additional identifications that must be checked against the global contracts.

### Finite-model characterization

For the supplied finite carrier and contracts, the generated quotient is stable
iff every operation table is a congruence for the generated relation, every declared
query field is constant on its classes, direct causal-edge presence is saturated,
and causal reachability is saturated. This is an executable finite characterization,
not a universal guarantee that independently designed fragments are compatible.
The least closure is mathematically unique; its acceptability depends on the
preservation audits. A practical distributed implementation must additionally
specify how interface elements are matched and authenticated across fragments.

## DLP-02.12 — Minimal Global Quotient (finite candidate)

`audit_minimal_quotient` computes the least equivalence closure generated by the
supplied local interface identifications and the output equalities forced by each
partial operation's congruence condition. It iterates to a fixed point across all
declared operation signatures. A definedness mismatch among equivalent input
pairs is a hard conflict: adding more identifications cannot undo an already
required equivalence, so the candidate is inadmissible.

The resulting least operation-congruence candidate is then audited against query
field constancy, direct causal-edge saturation, and transitive causal-reachability
saturation. These are hard admissibility checks in this version. The algorithm does
not search over alternative extra merges to repair a causal/query conflict, because
such repairs may have multiple incomparable minimal solutions. Therefore `feasible`
means the computed least candidate satisfies all declared contracts; `not feasible`
does not prove that no larger admissible quotient exists under a different repair
policy. In particular, uniqueness/minimality among all quotients satisfying every
possible query and causal constraint remains open.

The implementation is finite and explicit. It does not establish a compact
commitment format or an incremental distributed algorithm. The operation closure
is the least congruence containing the mandatory interface relation for the
provided operation tables; correctness depends on those tables and contracts being
complete for the intended model.

## DLP-02.13 — Incremental MGQ (append-only reference prototype)

`IncrementalMGQ` accepts append-only batches of nodes, local partition rows,
operation rows, observations, and causal edges. Each update returns a revision,
the newly observed equivalence merges, any removed merges (which should not occur
under the intended monotone contract), and a commitment-change indicator.

**Important implementation boundary:** this version is an incremental ingestion
and delta-reporting API, but it recomputes the finite MGQ audit from the accumulated
snapshot after each update. It is intentionally an executable correctness oracle,
not yet an optimized incremental union-find / affected-region engine. Retaining DSU
state, dependency indexes for operation closure, and incremental reachability are
performance work for a later phase.

The update contract is append-only: node identities and operation input rows cannot
be reintroduced; query-field contracts cannot be changed after initialization.
The commitment is a deterministic in-memory tuple over quotient labels, causal
edges, and query fields. It is not a cryptographic commitment and does not claim
stable commitment bytes across arbitrary schema/version changes. A production
commitment format requires canonical serialization, domain separation, and explicit
versioning.

## DLP-02.14 — Persistent Incremental MGQ (reference optimization)

The incremental engine now retains a disjoint-set (union-find) structure across
append-only revisions and propagates operation-output equalities to a fixed point
using retained operation rows. Each update is staged and validated before state is
committed. The engine independently recomputes the complete finite MGQ snapshot as
an oracle and asserts pairwise equivalence-class agreement with the persistent DSU.
Seeded random append sequences exercise this comparison at every revision.

This is a correctness-first persistent implementation, not yet a demonstrated
performance win: the full oracle audit still runs on every update, and the current
operation propagation scans retained rows pairwise. Dependency-indexed affected
neighborhoods and incremental causal reachability remain future optimizations.
No speedup claim is made. The in-memory commitment tuple remains diagnostic only,
not a cryptographic commitment or canonical wire format.

## DLP-02.15 — Dependency-Indexed Incremental MGQ

The persistent engine now maintains an operation-row index by operand node and
uses DSU class membership to discover affected operation neighborhoods. A newly
inserted operation row expands to the complete matching `(operation, left-class,
right-class)` bucket, including older rows whose arguments were already equivalent.
When output classes merge, only rows incident to the merged class are reconsidered;
closure propagates through a work queue. `IncrementalUpdate.inspected_operation_rows`
exposes the number of rows examined by the incremental closure for measurement.

The full `audit_minimal_quotient` snapshot remains enabled after every update and
is used as an independent oracle. Tests compare equivalence classes after seeded
random append sequences, verify that an unrelated append inspects zero operation
rows, and verify that a newly added row over old arguments finds and merges with
its pre-existing equivalent bucket. Thus this release demonstrates reduced
operation-row work for localized updates, but does not claim end-to-end speedup:
the full oracle and full causal/query audit still dominate some workloads.

The index is in-memory and append-only. Deletions, operation-row replacement,
concurrent writers, and incremental causal reachability are out of scope. The
reported row count is an algorithmic work metric, not a wall-clock benchmark.

## DLP-02.16 — Incremental Causal Reachability + Sparse Benchmark

Added `IncrementalReachability`, an append-only exact transitive-closure index.
For each inserted edge `u -> v`, it updates only the current predecessor set of
`u` crossed with the current successor set of `v`. The implementation uses sparse
Python sets (rather than global-width integer bitsets) to avoid quadratic storage
for sparse graphs whose node indices are large. Edge deletion is not supported.

The reachability component is independently tested against a full transitive
closure oracle over seeded random edge-insertion batches. It is currently a
standalone primitive; the MGQ admissibility audit still runs its full causal and
reachability checks. Therefore these benchmark results are not end-to-end MGQ
speedups and do not establish incremental quotient-causality verification.

`benchmarks_incremental.py` reports reproducible runtime, peak traced memory,
inserted edges, changed rows, set-union operations, and reachable-pair count at
1k/10k/100k nodes. The workload is explicitly a sparse DAG partitioned into
independent 64-node blocks, with up to two outgoing candidate edges per node.
This workload avoids implying performance on dense or long-chain graphs.

Recorded run (Python 3.13.5, Linux x86_64):

| Nodes | Edges | Time | Peak traced memory | Reachable pairs |
|---:|---:|---:|---:|---:|
| 1,000 | 1,888 | 0.036611 s | 1.15 MB | 9,300 |
| 10,000 | 18,894 | 0.452145 s | 11.17 MB | 97,874 |
| 100,000 | 189,448 | 4.675806 s | 113.35 MB | 964,906 |

These are single-run engineering measurements, not statistically controlled
comparisons. No baseline speedup claim is made. A future phase must integrate the
reachability index with quotient-induced equivalence merges and compare the full
MGQ admissibility result against the existing oracle on randomized workloads.

## DLP-02.17 — Unified Incremental MGQ

Integrated the persistent operation-congruence engine with the append-only
`IncrementalReachability` index. Each MGQ revision adds only newly observed causal
edges to the reachability index, then compares the resulting reachable-pair set
against the independent full transitive-closure oracle. `IncrementalUpdate` now
reports inserted causal edges, changed causal rows, and a SHA-256 commitment.

The commitment uses domain separation (`DLP-MGQ-COMMITMENT-v1`) and canonicalizes
quotient classes by sorted member representations rather than transient class IDs
or node ingestion order. It also includes causal edges, query fields, operation
rows, observations, and local partition assignments. The current reference
canonical encoding is based on Python `repr`; it is suitable for deterministic
same-runtime tests over the current primitive identifiers, but is NOT yet a
language-neutral canonical wire encoding and must not be treated as a production
cryptographic commitment format.

Seeded reachability tests continue to compare the incremental index with full
closure. New integration tests verify causal-index updates across revisions and
identical commitments when the same finite input is ingested in different node
orders. The full `audit_minimal_quotient` remains active as the admissibility oracle;
this phase does not claim end-to-end incremental MGQ complexity or speedup. In
particular, quotient-induced causal constraints are still checked by the full
oracle, and DSU/operation state is not yet a fully transactional persistent store.

### Updated sparse causal-index benchmark

Environment: Python 3.13.5, Linux x86_64. Workload: independent 64-node DAG blocks,
up to two outgoing candidate edges per node. Single run; not a controlled comparison.

| Nodes | Inserted edges | Time | Peak traced memory | Reachable pairs |
|---:|---:|---:|---:|---:|
| 1,000 | 1,888 | 0.052122 s | 1.15 MB | 9,300 |
| 10,000 | 18,894 | 0.528410 s | 11.17 MB | 97,874 |
| 100,000 | 189,448 | 5.557493 s | 113.35 MB | 964,906 |

The benchmark is for the causal reachability primitive, not the complete MGQ audit.
No end-to-end speedup claim is made. Edge deletions and language-neutral commitment
encoding remain out of scope.

## DLP-02.18 — MGQ Correctness & Determinism Audit

This phase adds audit coverage; it does not change the MGQ semantics or replace
any full oracle. The existing implementation was inspected and the complete test
suite from DLP-02.17 was rerun before adding new tests (64/64 passed).

Additional checks:

- Exhaustive permutation test over all 24 arrival orders of a four-node input.
  Nodes, observations, local partition assignments, and causal edges are added
  incrementally. Final equivalence classes, feasibility, and commitment agree.
- Rejected-input regression: an invalid causal endpoint does not advance the
  revision, alter the prior commitment, or replace the last report.
- Existing seeded multi-revision tests continue to compare persistent DSU classes
  and incremental reachability against independent full recomputation.
- Golden vector DLP-02.1 remains byte-for-byte unchanged.

### Audit findings and explicit limitations

1. **Permutation invariance is demonstrated only for the tested finite domains.**
   The new exhaustive test covers all arrival permutations for one four-node
   fixture; the seeded random test covers a separate bounded workload. This is
   evidence, not a general proof for arbitrary Hashable objects or all operation
   tables.
2. **Commitment encoding is not yet a normative wire format.** The current hash
   commits to a Python `repr`-based canonical tuple. It is deterministic for the
   tested primitive identifiers in this runtime, but Python repr, custom object
   representations, nested values, and cross-language encoding are not specified.
   Do not use this digest as a production interoperability or consensus commitment.
3. **Incremental causal reachability is checked against full graph closure.**
   This proves the index matches the input graph's reachability. It does not by
   itself prove that quotient-induced causal admissibility is incrementally
   maintained; the full `audit_minimal_quotient` remains the admissibility oracle.
4. **The update path is append-only.** Deletions, retractions, replacement of
   operation rows, concurrent writers, and recovery after process interruption
   are not covered by this audit.
5. **The full oracle is still the correctness authority.** No end-to-end MGQ
   performance claim is made. The existing full audit has expensive nested scans
   and remains a likely dominant cost.

Recommended gate before production use: specify a versioned canonical binary
encoding for every accepted identifier/value type; add cross-implementation test
vectors; extend permutation/property testing across generated operation tables;
and formalize quotient-induced causal reachability invariants. Until those gates
pass, treat this as a research/reference implementation.

Audit result: 66 tests passed in the local run. Test count is a regression signal,
not a formal proof of correctness.

## DLP-02.19 — Canonical Binary Commitment Specification v1

Replaced the MGQ commitment's Python `repr` tuple with a versioned binary format
(`DLP-MGQ-STATE\0`, u16 version `1`) and a separately domain-separated SHA-256:
`SHA256("DLP-MGQ-COMMITMENT-v2\\0" || encoded_state)`.

### Accepted value domain

The commitment reuses the repository's canonical value encoding (`dlp.encoding.enc`):

| Tag | Value | Encoding |
|---:|---|---|
| `00` | null | tag |
| `01` / `02` | false / true | tag |
| `03` | integer | sign byte, u32 magnitude length, minimal unsigned big-endian magnitude |
| `04` | bytes | u32 length + bytes |
| `05` | string | u32 UTF-8 byte length + NFC UTF-8 bytes |
| `06` | list/tuple | u32 item count + recursively encoded items |
| `07` | map | u32 count + sorted NFC UTF-8 string keys (u32 length + bytes) and values |

All lengths/counts in the value encoding are unsigned big-endian u32. MGQ envelope
sections use unsigned big-endian u64 lengths/counts. Unsupported Python objects,
non-string map keys, out-of-range lengths, and duplicate keys after NFC normalization
are rejected. Floats, sets, custom classes, and arbitrary object identifiers are not
in v1. A caller must normalize identifiers into this declared domain before MGQ.

### State canonicalization

- Members within each quotient class are encoded then lexicographically sorted.
- Quotient classes are sorted by their complete encoded member-list bytes.
- Causal edges are encoded as ordered endpoint pairs and sorted by pair bytes.
- Operation rows include operation name, left operand, right operand, and result;
  rows are sorted by their complete encoded bytes.
- Observations and partition assignments are encoded as node/value records and sorted.
- Query fields preserve their declared sequence; the query contract is ordered.

No `repr`, pickle, Python hash randomization, object address, or filesystem ordering
is part of the commitment. The digest is now `DLP-MGQ-COMMITMENT-v2`; it intentionally
does not preserve the prior experimental v1 digest.

### Golden vectors

The MGQ state fixture in `tests/test_incremental_benchmark.py` pins the full encoded
state bytes and SHA-256 digest:

`6e66a3eae188c08fb582f1e92c225d8917585e8bd00d94b5c7b795dbb0903e6f`

The existing DLP node golden vector remains unchanged:

- ATOM bytes: `0100010000000178050000000141`
- DLP-NODE-v1 SHA-256: `6fa285062426b5219b7ceef00fb857d0fe42b48585c1bfe79a58d2d23932b0d3`

The test suite verifies byte-for-byte output and order invariance under reordered
class members, observation maps, and partition maps. This is a normative candidate
for independent implementations; an independently authored second-language
implementation and cross-language execution are still required before claiming
interoperability or consensus readiness. SHA-256 security assumptions still apply.

## DLP-02.20 — Quotient Dynamics & Structural Stability

Introduced `dlp.quotient_dynamics.QuotientDynamics`, an observational layer over
MGQ revisions. It does not change the least-quotient algorithm, admissibility
rules, causal checks, or commitment encoding. Each successfully audited revision
records a quotient snapshot and a structural-change classification.

### Recorded transition kinds

- `growth_without_merge`: the carrier gained nodes without merging existing
  quotient classes (the initial empty-to-nonempty transition is included).
- `merge`: at least one resulting class contains members from two or more
  previously distinct classes. A `MergeEvent` records the resulting class and
  the previous classes absorbed into it.
- `no_quotient_change`: the partition is unchanged and no nodes were added.
- `repartition`: reserved for a future non-append-only transition model; the
  current engine is append-only and should not produce splits/repartitions.

`IncrementalUpdate.structural_change` exposes the current transition.
`engine.dynamics` exposes immutable tuple views of `snapshots`, `changes`, and
`merge_events`. Snapshots retain revision, quotient classes, class count, and
MGQ commitment. The event trigger is currently classified as generic `closure`;
this version does not yet attribute a merge to a specific provenance event,
partition constraint, or operation row.

### Structural stability observation

A revision is quotient-stable when its partition is identical to the previous
revision's partition. This is distinct from commitment stability: adding an
observation, causal edge, or operation row may change the commitment while the
quotient classes remain unchanged. The API deliberately exposes both signals.

### Validation

- Partition growth without merge.
- Explicit local-partition-induced merge event.
- Operation-closure-induced merge event.
- No-op revision stability.
- Snapshot and merge-event history lengths.
- All prior tests, including canonical binary commitment golden vectors.

The test suite passes 70 tests. This is a finite executable validation, not a
proof of general structural laws. No performance claim is made; the dynamics
observer currently scans prior classes to identify merge ancestry. Event-level
causal attribution, compact persistent snapshots, replay, and non-append-only
split/retraction semantics remain future work.

## DLP-02.21 — Quotient Transition Graph (QTG)

Added `dlp.quotient_transition_graph.QuotientTransitionGraph` and connected it to
`QuotientDynamics`. The graph is an observational index over successfully audited
MGQ revisions; it does not alter quotient construction, causal admissibility, or
commitment v2.

### Graph model

- A vertex represents a distinct semantic quotient partition, independent of the
  revision at which it was observed.
- A directed edge records an observed transition between consecutive revisions.
  It retains revision, structural-change kind, and the destination commitment.
- Re-observing an existing partition reuses its vertex. This makes convergence
  explicit: distinct histories can reach the same quotient vertex.
- Multiple observed transitions between the same pair of vertices are retained;
  the graph is an event-history multigraph, not a simple graph.
- `reachable(source, target)` performs directed BFS over observed transitions.
  Reachability is empirical and relative to the recorded history, not a claim
  about every theoretically admissible MGQ transformation.

The current append-only engine normally generates partition coarsening (merges)
and carrier growth. The graph abstraction can represent cycles/repartitioning
for future transition models, but such transitions are not currently enabled by
`IncrementalMGQ`. Vertex IDs are insertion-order-local handles, not stable wire IDs.

### Validation

- Distinct revisions with the same partition reuse one vertex.
- Different observed histories converging on one partition are represented by
  shared vertices and separately retained incoming transitions.
- Directed reachability and parallel transition lookup.
- Integration through `IncrementalMGQ.dynamics.transition_graph`.
- Full prior regression suite and DLP-02.1 golden vector.

The test suite passes 72 tests. The graph currently retains all vertices and edges
in memory; persistence, compact serialization, canonical cross-run vertex IDs,
branch analysis over hypothetical transformations, and causal-event attribution
remain future work. This is an observed transition graph, not a proof of global
structural reachability or branch irreducibility.

## DLP-02.22 — Structural Branch Analysis

Added `dlp.structural_branches.StructuralBranchAnalysis`, a read-only analysis
layer over a `QuotientTransitionGraph`. It reports:

- **Divergence points**: vertices with more than one distinct outgoing target.
- **Convergence pairs**: pairs of vertices with at least one common reachable
descendant (the report includes the common descendants).
- **Observed incomparable pairs**: neither vertex is reachable from the other
  using the currently recorded directed edges.
- **Strongly connected components**: nontrivial observed cycles (including
  singleton self-loops).

QTG now also exposes `add_vertex(partition)` to intern a state without creating
an edge, and `add_transition(source, target, revision, kind, commitment)` to
record an explicit transition between known vertices. `observe()` continues to
record consecutive revision transitions as before. These explicit graph methods
allow a caller to build a branching transition model instead of only a single
linear revision trace.

### Interpretation boundary

This release analyzes the graph it is given. `observed_incomparable_pairs` means
only "no directed path exists in the recorded graph". It does **not** establish
that no admissible transformation exists outside that graph. A proof of structural
unreachability requires a formally specified, sufficiently complete admissible
transformation system and an argument covering its entire state space (or a
sound invariant separating the states). The `kind` field is caller-supplied
metadata; this package does not yet validate that a transition is admissible.

The tests construct a branching diamond A -> B/C -> D plus an isolated state,
verify divergence, convergence, and observed incomparability, and separately
verify SCC detection on a cycle. Existing MGQ/QTG tests and both DLP golden
vectors remain unchanged. The suite passes 74 tests. No universal branch
irreducibility or production reachability claim is made.

## DLP-02.23 — Structural Invariants & Branch Separation

Added `dlp.structural_invariants.StructuralInvariantAnalysis` with an explicit
`TransformationSystem` contract. The initial built-in system is
`TransformationSystem.merge_only()`: transformations preserve the carrier and
may merge blocks, but may not split blocks or add/remove relata.

### Built-in structural properties

- **Carrier** is an exact invariant under the declared same-carrier system.
  Different carrier sets therefore certify mutual unreachability, conditional
  on every admissible transformation preserving the carrier.
- **Class count** is monotone nonincreasing under merge-only transformations.
  A state with fewer classes cannot reach a state with more classes. The reverse
  direction is not ruled out by this monotone property alone.
- `is_partition_coarsening(source, target)` checks same-carrier coarsening:
  every source block must be wholly contained in one target block.

The report includes per-vertex invariant values, separation certificates,
validated edge indices, and rejected edge indices with reasons. Existing QTG
edges are checked against the declared system; a caller-supplied `kind` label is
not treated as proof that an edge is admissible.

### Proof boundary

Certificates are conditional mathematical consequences of the declared
transformation contract, not empirical extrapolations from the finite QTG. The
software verifies that recorded edges conform to the contract, but cannot prove
that the contract exhaustively describes a real application’s admissible
operations. If carrier-changing additions, deletions, or split operations are
allowed, this merge-only contract is inapplicable and the corresponding
certificates must not be used. This release does not claim universal branch
irreducibility or establish a complete transformation system for MGQ.

### Validation

Tests cover carrier-based mutual separation, monotone class-count one-way
separation, and rejection of a split edge under the merge-only contract. The
full regression suite passes 77 tests; prior DLP golden vectors remain
unchanged.

## DLP-02.24 — Transformation System Formalization

Extended `TransformationSystem` with four explicit capability profiles:

- `merge_only()`: same carrier; blocks may merge, never split.
- `split_only()`: same carrier; blocks may split, never merge.
- `merge_split()`: same carrier; both merge and split rewrites are permitted.
- `carrier_changing()`: additions and removals are permitted, alongside merge
  and split rewrites; carrier is not an invariant.

Added `is_partition_refinement(source, target)` as the dual of the existing
coarsening predicate. Transition validation now checks the declared profile:
merge-only edges must be coarsenings, split-only edges must be refinements,
and carrier-preserving profiles reject carrier changes.

### Invariant consequences

| Transformation profile | Carrier | Class count |
|---|---|---|
| Merge-only | exact invariant | monotone nonincreasing |
| Split-only | exact invariant | monotone nondecreasing |
| Merge + split | exact invariant | no monotonicity guarantee |
| Carrier-changing | not invariant | no monotonicity guarantee |

The analysis emits class-count separation certificates in the direction
forbidden by the applicable monotonicity. Under merge+split, class count cannot
separate states. Under carrier-changing operations, carrier-based separation is
not emitted. These are conditional consequences of the declared profile.

### Scope and limitations

The profiles are capability contracts over partition states, not a complete
operational semantics for arbitrary domain-changing rewrites. In particular,
`carrier_changing()` currently treats any carrier difference as permitted; it
does not encode operation-specific rules for which relata may be added or
removed, nor does it model provenance preconditions. The analyzer validates
recorded edges against the declared broad profile, but cannot establish that a
real system's profile is exhaustive. More precise typed operations and rewrite
witnesses remain future work.

Tests verify split-only refinement and reverse class-count monotonicity,
merge+split removal of class-count certificates, and carrier-changing removal
of carrier certificates. Full regression suite: 80 passed. Existing DLP golden
vectors and commitment encoding remain unchanged.

## DLP-02.25 — Rewrite Witnesses & Transformation Semantics

Added `dlp.rewrite_witness` with immutable `RewriteWitness` and
`WitnessVerification` records, plus `create_witness`, `infer_operation`, and
`verify_witness`.

A witness carries the declared transformation-system name, inferred operation,
exact before/after partitions, affected relata, and caller-supplied rationale.
The verifier independently recomputes the operation and affected relata from
the partitions, checks the system identity and capability constraints, and
returns explicit validation errors. Supported operation classes are identity,
merge, split, and carrier change (addition/removal); mixed repartitioning is
rejected as a single primitive rewrite and must be decomposed into smaller
steps.

Affected relata for a merge are all members of resulting blocks that combine
more than one prior block. For a split they are all members of prior blocks
that become multiple target blocks. For carrier changes they are the symmetric
difference of the before/after carriers. This avoids relying on incidental block
indices or ordering.

### Verification boundary

The witness proves that the supplied before/after partition pair is a valid
instance of the declared primitive rewrite profile. It does not prove the
rationale is true, establish domain-specific provenance preconditions, or prove
that the declared transformation system is complete. No cryptographic
signature, canonical serialization, or commitment binding is introduced in this
release. The witness is replayable as a structural state transition and
independently checkable by the verifier.

Tests cover valid merge replay, rejection of split under merge-only, tampered
operation/affected-relata detection, and separate addition/removal capability
checks. Full regression suite: 84 passed. Existing DLP golden vectors and
commitment encoding remain unchanged.

## DLP-02.26 — Witness-Backed Transition Graph

Added `dlp.witness_backed_graph` with `WitnessBackedTransitionGraph`,
`WitnessBackedTransition`, and `WitnessedTransitionResult`.

The graph interns quotient partitions as vertices and accepts a directed edge
only when all of the following hold:

1. The source and target vertex IDs exist.
2. `verify_witness()` accepts the witness under the graph's declared
   `TransformationSystem`.
3. The witness `before` partition exactly matches the source vertex partition.
4. The witness `after` partition exactly matches the target vertex partition.

Rejected transitions return a verification result with explicit errors and do
not mutate the edge set. Reachability and `transitions_between()` operate only
on accepted witness-backed edges. The original `QuotientTransitionGraph` and
its legacy edge representation remain unchanged for compatibility.

### Scope

The witness is stored with each accepted edge, so the structural transition can
be replayed and checked from its before/after partitions. This release does not
cryptographically bind the witness to the `commitment` string, does not define
canonical witness serialization, and does not prove the truth of a caller's
rationale. Those remain separate future concerns. The graph enforces the
currently declared transformation profile, not completeness of that profile.

Tests cover acceptance and reachability for a valid merge witness, rejection
without graph mutation for a forbidden split, and rejection when witness
endpoints do not match graph vertices. Full regression suite: 87 passed.
DLP-02.1 golden vector and Commitment v2 remain unchanged.

## DLP-02.27 — Canonical Rewrite Witness Encoding

Added `dlp.witness_encoding` with a versioned canonical binary format and
separate domain-separated hashes:

- `encode_rewrite_witness(witness)` emits `DLP-REWRITE-WITNESS\0`, encoding
  version 1, then length-prefixed system, operation, canonical before/after
  partitions, affected relata, and rationale.
- `rewrite_witness_hash(witness)` computes SHA-256 over the dedicated
  `DLP-REWRITE-WITNESS-HASH-v1\0` domain plus the canonical encoding.
- `witnessed_transition_commitment(source, witness, target)` computes SHA-256
  over `DLP-WITNESSED-TRANSITION-v1\0` plus the 32-byte source commitment,
  32-byte witness hash, and 32-byte target commitment.

Partition block order and member order are canonicalized by sorting their
encoded forms. Affected relata are likewise sorted by canonical encoding.
Endpoint commitments must be exactly 32-byte SHA-256 hex strings. This is a
new transition commitment domain; it does not modify or replace existing
Commitment v2 or DLP node encodings.

### Golden vectors

For merge-only witness `(('a',), ('b',)) -> (('a','b'),)` with rationale
`merge`:

- Witness hash: `4c644bec59d8bbf9cd8f0471acf7a2a26e52d34921961986b33dd19f1fe7372a`
- Transition commitment with source `00`×32 and target `11`×32:
  `520402c3abdb6678a7fc9d75145093a7c03fd7ef101f12fe200094a73920f651`

Tests verify ordering independence, endpoint binding, malformed commitment
rejection, and these fixed golden vectors. Full suite: 91 passed. Existing
DLP-02.1 golden vector and Commitment v2 remain unchanged.

### Scope

This release establishes deterministic encoding within the existing supported
`dlp.encoding.enc` value domain. It does not add signatures, key management,
proof of rationale truth, or automatic commitment verification against an MGQ
snapshot. The transition commitment is a new standalone primitive and is not
yet automatically inserted into `WitnessBackedTransitionGraph` edges.

## DLP-02.28 — Cryptographically Bound Witness Graph

Integrated the DLP-02.27 witness hash and transition commitment into
`WitnessBackedTransitionGraph` edges. Every vertex registered in this graph now
requires an explicit 32-byte SHA-256 state commitment. Re-registering a vertex
with a conflicting commitment is rejected.

An accepted edge stores the canonical witness hash and a freshly computed
transition commitment over the source state commitment, witness hash, and
target state commitment. The legacy `commitment` argument remains in the method
signature for call compatibility but is not trusted as input: the graph
computes and stores its own transition commitment instead.

`verify_transition(edge)` independently recomputes the witness hash and
transition commitment, then rechecks witness validity and exact endpoint
partitions. It reports witness-hash or transition-commitment tampering. Graph
reachability continues to use only accepted edges; rejected transitions do not
mutate the graph.

### Integrity boundary

State commitments are supplied by the caller; this graph validates their
encoding but does not derive them from MGQ snapshots or prove that they
correctly commit to the registered partitions. That binding must be supplied by
a trusted state-commitment layer in a later integration. This release adds no
signatures, key management, identity authentication, or consensus finality.
The transition hash provides integrity binding, not authorship or authorization.

Tests cover computed edge commitments, independent verification, tampered
commitment detection, and rejection when endpoint commitments are absent. Full
suite: 93 passed. Existing DLP-02.1 golden vector and Commitment v2 remain
unchanged.

## DLP-02.29 — State Commitment Binding & Graph Integrity Audit

Added `dlp.state_encoding` with a versioned canonical partition-state format:
`encode_partition_state(partition)` sorts encoded relata within blocks and sorts
encoded blocks, then emits the `DLP-PARTITION-STATE\0` magic and version 1.
`partition_state_commitment(partition)` hashes this encoding under the distinct
`DLP-PARTITION-STATE-HASH-v1\0` domain.

`WitnessBackedTransitionGraph.add_vertex(partition)` now derives the state
commitment internally. Callers can no longer inject an arbitrary commitment
for a vertex. Re-observing a semantically identical partition yields the same
interned vertex and commitment. Transition commitments therefore bind to
state commitments derived from the actual registered partition representation.

Added `GraphIntegrityReport` and `audit()`. The audit recomputes every vertex
commitment from its partition, then independently verifies every edge's
witness, endpoint partitions, witness hash, and transition commitment. It
returns counts and explicit errors rather than mutating or repairing the graph.
Reachability semantics remain restricted to accepted edges.

### State commitment golden vector

For partition `(('a',), ('b','c'))`, the state commitment is:
`558fa9fcfe451e41df5d41e4472467566195b91db54c141e80c22defb973905c`.
Permuting block order and member order produces identical canonical bytes and
commitment.

### Integrity boundary

This state commitment binds the canonical partition abstraction implemented by
DLP; it is not yet a commitment to a complete MGQ snapshot, metadata, revision,
or external provenance. The graph audit detects inconsistency between stored
states and commitments, and between edges and their witness bindings, but it
is not a proof of storage integrity against an attacker able to rewrite both
state and all associated commitments. No signatures, authorization, or
consensus finality are added. Existing Commitment v2 and DLP node encoding are
unchanged.

Tests cover canonical state encoding, a fixed state golden vector, vertex
commitment corruption, edge witness-hash corruption, and the full prior suite.
Full regression suite: 96 passed.

## DLP-02.30 — Graph Integrity Proof & Independent Verification

Added `dlp.graph_integrity` with portable immutable snapshot records
(`GraphSnapshot`, `SnapshotVertex`, `SnapshotEdge`), an `IntegrityManifest`,
and `verify_graph_snapshot(snapshot, manifest)`. The graph exposes
`export_snapshot()` and `integrity_manifest()` convenience methods.

Snapshot encoding is versioned (`DLP-WITNESSED-GRAPH-SNAPSHOT`, v1) and
canonical over ordered vertex IDs, canonical partition-state encodings,
ordered edges, revision/kind metadata, and canonical witness encodings. A
snapshot hash uses its own domain. The manifest separately records each
vertex state commitment, each witness hash, and each transition commitment.
The Graph Root Commitment binds the snapshot hash and all three ordered
commitment lists under `DLP-GRAPH-ROOT-v1`.

The independent verifier consumes only the exported snapshot and manifest. It
recomputes all hashes and commitments, checks manifest version and vertex ID
ordering, validates every witness against the declared transformation system,
and checks exact endpoint partition correspondence. It does not access the
source graph's internal registries or mutable edge list.

### Graph root golden vector

For a merge-only graph with `(('a',), ('b',)) -> (('a','b'),)`, revision 1,
kind `merge`, and rationale `merge`, the Graph Root Commitment is:
`7b4adcb4c2f26922f42c8bb85852a094f7e40d58ec1b6c1e04fa0e5cca68f3a2`.

Tests cover export/manifest round-trip, independent verification, snapshot
corruption, manifest root corruption, canonical golden root, and all previous
regressions. Full suite: 98 passed. Existing DLP-02.1 golden vector and
Commitment v2 remain unchanged.

### Integrity and authenticity boundary

The manifest is an integrity structure, not an authenticated attestation. An
attacker able to rewrite both snapshot and manifest can recompute the hashes;
authorship, trusted timestamps, signatures, consensus finality, and durable
external anchoring are not provided. The snapshot is an in-memory transfer
object; persistence and a standalone byte parser are future work.

## DLP-02.31 — Persistent Canonical Snapshot & External Integrity Anchoring

Added strict binary decoding for graph snapshots and integrity manifests.
`decode_graph_snapshot()` parses the versioned v1 snapshot, transformation
system flags, canonical partition states, edges, and Rewrite Witness records.
It rejects unknown versions/tags, malformed UTF-8, truncated fields, trailing
bytes, and non-canonical encodings by re-encoding the parsed object and
requiring byte-for-byte equality. `decode_integrity_manifest()` provides the
same strict round-trip property for the manifest's fixed-width SHA-256 fields.

`encode_integrity_manifest()` now provides a portable versioned binary
representation. Snapshot and manifest encoders are deterministic; decode then
encode reproduces the exact original bytes. The resulting snapshot and
manifest can be persisted or transported and verified independently using
`verify_graph_snapshot()`.

External anchoring is exposed as a protocol boundary rather than an invented
backend: `IntegrityManifest.graph_root` is the 32-byte digest to publish to an
independent trusted store, transparency log, signed release record, or other
external system. This release does not connect to or claim persistence in any
such service, and does not add signatures or identity authentication.

Tests cover exact snapshot and manifest binary round-trips, independent
verification after decoding, truncation, trailing-byte and bad-magic rejection,
and all previous regressions. Full suite: 100 passed. DLP-02.1 golden vector,
Commitment v2, and DLP-02.30 graph-root golden vector remain unchanged.

## DLP-02.32 — External Graph Root Anchoring & Verification

Added `dlp.anchor_store` with a backend-neutral `AnchorStore` protocol and a
SQLite reference implementation, `SQLiteAnchorStore`. Each append-only record
binds a caller-defined graph ID, monotonically increasing sequence, Graph Root,
snapshot hash, previous record hash, and optional caller-supplied observation
string. The record hash is domain-separated under
`DLP-GRAPH-ANCHOR-RECORD-v1`.

The store uses SQLite transactions (`BEGIN IMMEDIATE`) to serialize concurrent
append attempts. It rejects empty graph IDs and duplicate latest anchors.
`history()` and `get()` retrieve records without exposing mutation operations.
`verify_anchor_history()` independently checks sequence continuity, graph ID,
previous-record linkage, and every record hash. `verify_snapshot_against_anchor()`
re-verifies the snapshot and manifest and checks that both the Graph Root and
snapshot hash match the selected anchor.

### Anchor record golden vector

For graph ID `demo-graph`, sequence 1, Graph Root `11` repeated 32 bytes,
snapshot hash `22` repeated 32 bytes, previous hash `00` repeated 32 bytes,
and observation string `2026-12-24T00:00:00Z`, the record hash is:
`869bc17ff868897232a33794e8617d1d2e0e10f8dea5affa22fcae17b73aecab`.

Tests cover SQLite persistence across store instances, duplicate rejection,
history verification, sequence rollback/fork detection, anchored snapshot
mismatch, and a fixed record-hash vector. Full regression suite: 103 passed.
DLP-02.1 golden vector, Commitment v2, DLP-02.30 Graph Root, and DLP-02.31
snapshot/manifest encodings remain unchanged.

### Trust boundary

This is a local reference anchor backend, not a remotely witnessed or
cryptographically authenticated service. SQLite file administrators can
rewrite the database; history verification detects inconsistent edits but
cannot detect a fully recomputed replacement history without an independently
held checkpoint. `observed_at` is caller-supplied metadata, not trusted time.
There are no signatures, identity claims, external publication, consensus, or
blockchain dependency. A production backend should implement `AnchorStore`
and publish/check roots against an independently controlled trust domain.

## DLP-02.33 — Anchor Checkpoints & Fork Resolution

Added independently retainable `AnchorCheckpoint` values. A checkpoint commits to
`graph_id`, sequence, anchor record hash, graph root, and snapshot hash under the
`DLP-GRAPH-ANCHOR-CHECKPOINT-v1` domain. `encode_anchor_checkpoint` and
`decode_anchor_checkpoint` provide a strict canonical binary representation.

`verify_history_against_checkpoint` classifies a candidate history as
`exact_checkpoint`, `valid_extension`, `rollback_or_truncation`,
`fork_or_conflict`, `invalid_history`, or `invalid_checkpoint`. The checkpoint
must be retained independently of the AnchorStore being checked; storing both
in the same mutable SQLite database does not create an independent trust anchor.

`compare_anchor_histories` reports the common prefix and first divergence.
It deliberately does not select a winner: a longer history is not inherently
more authoritative. Fork resolution remains an explicit external governance /
trust decision. This stage does not add signatures, trusted timestamps, remote
publication, consensus, or a blockchain dependency.

## DLP-02.34 — Authenticated Anchor Checkpoints

Added Ed25519-authenticated checkpoint envelopes. `sign_anchor_checkpoint`
signs the canonical encoded `AnchorCheckpoint`; the signed message is domain
separated (`DLP-SIGNED-ANCHOR-CHECKPOINT-v1`) and binds the checkpoint bytes,
key fingerprint, and raw public key. `verify_signed_anchor_checkpoint`
validates checkpoint integrity, the SHA-256 public-key fingerprint, explicit
trust-store membership, revocation status, and the Ed25519 signature.

`AnchorTrustStore` is an explicit caller-supplied trust policy. It does not
infer trust from a public key carried inside the signed envelope: the key must
already be provisioned in the verifier's trusted key set, and revoked IDs are
rejected. Signed checkpoints have a strict versioned binary representation
with round-trip decoding and trailing/truncation rejection.

The implementation uses the `cryptography` package's Ed25519 primitives.
Private-key custody, secure provisioning/rotation, threshold authorization,
trusted timestamps, remote publication, and governance policy remain outside
this stage. A valid signature proves possession of the corresponding private
key; it does not by itself establish that the key's controller is authorized
or that the signed checkpoint is globally canonical.

Full regression suite: 112 passed. DLP-02.1 Atom encoding, Commitment v2,
DLP-02.30 Graph Root, and prior anchor/checkpoint formats are unchanged.

## DLP-02.35 — Key Lifecycle & Threshold Authorization

Added an explicit key lifecycle policy layer over the existing Ed25519 signed
checkpoint primitive. `KeyRegistry` supports registration, revocation, and
rotation; lifecycle events are sequence-numbered and hash-chained. A key is
valid at an anchor sequence only from its registration sequence up to (but not
including) its revocation sequence. Rotation atomically retires the old key
and registers its replacement at the declared sequence.

Added `ThresholdPolicy`, `ThresholdSignedCheckpoint`, and
`verify_threshold_checkpoint`. A verifier counts distinct signatures only
when the signer is authorized by the policy, present and active in the supplied
registry at the checkpoint sequence, and the Ed25519 signature verifies.
The threshold is explicit (for example, 2-of-3); duplicate, unauthorized,
unknown, revoked, or invalid signers do not count.

Trust boundaries: the registry and threshold policy are supplied by the
caller and must themselves be authenticated, retained, and governed outside
this module. Lifecycle hash chaining detects accidental/inconsistent edits,
not a fully rewritten registry. This stage does not define key custody,
secure hardware, policy-change authorization, distributed registry consensus,
threshold cryptographic aggregation, or legal/normative legitimacy. It does
not alter the underlying checkpoint signature format, Commitment v2, or graph
commitment algorithms.

Full regression suite: 116 passed, including registration, revocation timing,
rotation, 2-of-3 authorization, insufficient threshold, and rejection of
revoked/unauthorized signers.

## DLP-02.36 — Governance Policy Commitment & Verifiable Authorization

Added canonical, versioned `GovernancePolicy` encoding. The policy commits to
its version, effective anchor sequence, threshold, and sorted unique authorized
Ed25519 key fingerprints. `governance_policy_commitment` computes a
SHA-256 commitment over the domain-separated canonical bytes. Strict decoding
rejects unknown versions, invalid thresholds, unsorted/duplicate identities,
truncation, and trailing bytes.

Added policy-bound checkpoint signatures. `sign_governed_checkpoint` signs a
domain-separated message containing the exact canonical checkpoint bytes and
the governance policy commitment. `verify_governed_checkpoint` independently
recomputes the policy commitment, checks the policy's effective sequence,
validates the key registry at the checkpoint sequence, and counts only unique,
authorized, active signers with valid Ed25519 signatures. A different policy
cannot reinterpret existing signatures: changing membership, threshold,
version, or effective sequence changes the commitment and invalidates the
authorization envelope.

Policy versions are immutable values, not mutable in-place settings. A policy
change is represented by a new committed policy with its own effective
sequence. This module does not yet define who is authorized to approve policy
changes or how a verifier obtains an authentic policy history; those remain
external trust/governance inputs. No change was made to Commitment v2, graph
root, anchor record, or prior signature formats.

Full regression suite: 122 passed.

## DLP-02.37 — Governance Policy Evolution & Historical Verification

Added append-only `GovernanceHistory` with immutable canonical policy values and
hash-chained `PolicyTransition` records. A transition commits to the old and new
policy commitments and the activation sequence. It must be authorized by the
outgoing policy's threshold of distinct, registered, active Ed25519 keys,
evaluated immediately before the new policy becomes effective. The outgoing
policy therefore authorizes its own successor; the successor cannot retroactively
rewrite the rules that authorized the transition.

`verify_governance_history` independently checks policy/transition cardinality,
monotonic activation sequences, both policy commitments, transition hash links,
key activity, signatures, and the outgoing threshold. `policy_for_sequence`
selects the policy effective at a historical anchor sequence only after the
entire history verifies. `verify_historical_checkpoint` then verifies a governed
checkpoint against that selected policy. `compare_governance_histories` reports
the common policy prefix and first divergence; it never selects a winner based
on history length.

Trust boundary: the initial/genesis policy and the authenticity/completeness of
the supplied key registry and governance history must be provisioned or anchored
externally. This stage does not establish who legitimately selected the genesis
policy, does not provide distributed consensus for competing histories, and does
not prevent an attacker from presenting a wholly rewritten history unless an
independent prior commitment/checkpoint is retained. Policy evolution is
sequence-based; no wall-clock timestamp semantics are implied.

Full regression suite: 127 passed. Prior Atom encoding, Commitment v2, graph
roots, anchor records, checkpoint formats, and policy-bound signature formats
remain unchanged.

## DLP-02.38 — Governance Genesis Trust & Independent History Anchoring

Added an explicit `GovernanceGenesisTrust` pin that identifies the canonical
Genesis Policy commitment and an independent Ed25519 trust-key set with a
threshold. `verify_governance_genesis` checks that a presented governance
history starts from that exact policy; genesis trust is provisioned out of
band and is not inferred from the history itself.

Added `GovernanceHistoryAnchor`, a signed independent commitment to the full
verified governance history, genesis commitment, policy count, latest policy
sequence and commitment, plus the previous independent anchor hash. Anchor
signatures are made by the separately configured trust keys, not by the
ordinary governance-policy signers. Verification requires the verifier's
externally supplied public-key set to match the genesis trust pin and checks
the threshold signatures and all committed fields.

`verify_governance_history_against_anchor` binds a supplied history and key
registry to the independently retained anchor. `detect_governance_history_rollback`
flags truncation, replacement, or any history whose commitment differs from
the retained anchor. Successive anchors link to the prior anchor hash; when
extending a chain, the previous anchor's signatures are also verified. The
verifier must retain the prior anchor independently to detect rollback to an
older but internally valid signed state.

Trust boundaries: this is a local verification primitive, not a distributed
consensus protocol. Genesis trust pins, independent trust public keys, and the
latest retained anchor must be provisioned and retained outside the governance
history's mutable storage domain. Compromise of the independent threshold can
authorize a replacement state; this stage does not define legal legitimacy,
key custody, witness publication, quorum discovery, or fork-choice rules.

Full regression suite: 132 passed. Prior Atom encoding, Commitment v2, graph
roots, anchor record/checkpoint encodings, and policy-bound signatures remain
unchanged. One previously flaky historical test was made deterministic by
selecting a signer actually authorized by the generated policy.

## DLP-02.39 — Independent Witness Network & Anchor Publication

Added signed `WitnessReceipt` records. Each independent witness signs a
 domain-separated statement binding its stable witness ID to the governance
history commitment, genesis commitment, policy count, latest sequence and
policy commitment, previous anchor hash, and observed anchor hash. Witnesses
attest to observations; they do not modify governance policy or acquire
policy-making authority.

`verify_witness_publication` validates receipts against an externally pinned
witness-ID-to-Ed25519-public-key map, rejects unknown or invalid signers,
counts distinct witnesses, and detects repeated witness IDs reporting
conflicting observations. `compare_witness_observations` groups observations
at the same sequence to expose cross-witness history divergence. These are
verification primitives, not a network transport, discovery service, or
consensus/fork-choice mechanism.

Trust boundaries: witness identities and public keys must be provisioned
independently; the caller chooses the required witness threshold and must
retain receipts/publications. A threshold proves only that the configured
number of trusted witnesses signed the statement, not that their observations
are objectively correct or that the majority history is legitimate. Network
availability, witness rotation/revocation, gossip, persistence, and Sybil
resistance remain outside this milestone.

Full regression suite: 136 passed. Prior Atom encoding, Commitment v2, graph
roots, anchor formats, governance history, and independent anchor formats
remain unchanged.

## DLP-02.40 — Witness Gossip & Deterministic Consistency Reconciliation

Added signed `AnchorAnnouncement` messages derived from witness observations,
with domain-separated Ed25519 signatures and verification against externally
pinned witness keys. `GossipBatch` provides a deterministic exchange container
for announcements and the existing witness receipts. `reconcile_gossip` checks
announcement authenticity, groups observations by sequence, reports divergent
history/anchor commitments, parent-link conflicts, and same-witness equivocation.
It deliberately reports conflicts rather than selecting a winning history.

Added `ConnectivitySnapshot` and `detect_partition` to analyze caller-supplied
peer reachability observations, including isolated witnesses, asymmetric links,
and unreachable configured pairs. This is snapshot analysis, not autonomous
network partition detection. `aggregate_evidence` creates a stable, sorted,
deduplicated evidence commitment independent of input ordering.

Trust and implementation boundaries: witness IDs and public keys remain
externally provisioned; callers must authenticate and retain the peer snapshots
and evidence they submit. No socket transport, peer discovery, gossip scheduler,
retry/backoff, persistence, membership protocol, key rotation/revocation, or
consensus/fork-choice rule is implemented. A witness quorum remains an
observation threshold, not governance authority or proof that a majority view
is legitimate.

## DLP-02.41 — Persistent Witness State & Peer Recovery

Added `WitnessStateStore`, a SQLite-backed local persistence layer using WAL
journaling and `synchronous=FULL`. It retains witness receipt fingerprints and
peer synchronization cursors across process restarts. Receipt insertion is
transactional and idempotent for an identical receipt; a different receipt
from the same witness at the same sequence is rejected as a replay conflict.
Peer cursors are monotonic: exact repeats are idempotent, lower sequence values
and conflicting evidence at an already recorded sequence are rejected.

Every accepted state mutation appends a domain-separated, hash-chained event
record. Startup and `recovery_snapshot()` verify the event sequence and chain
before exposing retained receipts and cursors. The recovery snapshot provides
stable, sorted local state for a caller-driven resynchronization process.

Trust/implementation boundaries: SQLite durability is local to this node and
its storage guarantees; the hash chain is not externally anchored and cannot
prevent a privileged attacker from rewriting the entire database and chain.
The current event journal detects event-row tampering but is not yet a complete
replay-from-genesis state machine or authenticated remote backup format. No
network transport, peer discovery, automatic state transfer, consensus,
witness membership changes, or remote rollback-proof protocol is implemented.

Full regression suite: 146 passed. Prior Atom encoding, Commitment v2, graph
roots, anchor/governance formats, witness receipts, and gossip message formats
remain unchanged.

## DLP-02.42 — Authenticated Witness State Recovery & Snapshot Exchange

Added canonical versioned recovery snapshots containing sorted retained
witness receipts and peer cursors. `snapshot_commitment` uses a dedicated
domain and length-prefixed payload. `SignedRecoverySnapshot` binds the
snapshot bytes, signer identity, and monotonic snapshot sequence with Ed25519.
Verification checks the externally pinned signer key, signature, canonical
encoding, field schema, and snapshot commitment.

`TrustedRecoveryCheckpoint` is an out-of-band trust pin. Verification rejects
snapshots from another authority, snapshots older than the checkpoint, and a
different commitment at the checkpoint sequence. `verify_and_restore_snapshot`
restores only into an empty target, within one SQLite transaction, and records
the restore commitment in the local event journal. It does not select a state
by recency or size.

Trust boundaries: the checkpoint and snapshot-authority public key must be
provisioned independently. A valid signature proves origin and integrity, not
that the signer is honest or that the snapshot is globally current. The
checkpoint is currently a locally configured trust object, not itself a
threshold-signed distributed checkpoint. Receipt signatures are preserved as
fingerprints in the snapshot; callers must run the existing witness receipt
verification against configured witness keys before treating those receipts
as authenticated evidence. Snapshot transport, encryption, remote backup,
key rotation/revocation, and automated recovery orchestration remain out of
scope.

Full regression suite: 150 passed. Prior Atom encoding, Commitment v2, graph
roots, governance/anchor formats, witness receipts, gossip messages, and
persistent-state APIs remain unchanged.

## DLP-02.43 — Witness State Replication & Recovery Orchestration

Added signed `SignedEvidenceDelta` exchange. A delta binds a source identity,
base commitment, target sequence, canonically ordered witness receipts and
peer cursors under a domain-separated SHA-256 commitment and Ed25519 signature.
Verification checks the pinned source key, expected base, canonical ordering,
commitment, sequence bounds, and independently revalidates included witness
receipts against the caller's witness-key registry.

`apply_verified_delta` applies a verified delta in one SQLite transaction.
Identical already-retained receipts/cursors are idempotent; conflicting receipt
replays or cursor regressions abort the entire transaction. The local event
journal records each accepted mutation and the delta commitment. This gives
crash-safe atomic application at the SQLite transaction boundary.

`plan_multi_source_recovery` compares evidence offered by multiple signed
sources. Identical evidence is deduplicated; different receipts for the same
witness and sequence are surfaced as conflicts and are deliberately not
selected automatically. The caller must resolve conflicts through the
existing independent governance/anchor trust process.

Trust boundaries: delta source keys and witness keys are externally pinned;
a valid source signature does not replace receipt-level verification. The
base commitment is supplied by the caller and must represent its independently
trusted local recovery state. This milestone does not implement transport,
source discovery, automatic source ranking, persistent delta staging, or
network-level consensus. Snapshot restore remains the baseline full recovery
path; deltas provide authenticated incremental transfer primitives.

Full regression suite: 154 passed. Prior Atom encoding, Commitment v2, graph
roots, governance/anchor formats, witness receipts, gossip messages, persistent
state and signed snapshot APIs remain unchanged.

## DLP-02.44 — Witness Network Integration & End-to-End Recovery Testing

Added integration coverage that composes the existing independent witness
receipt verification, persistent local stores, signed recovery snapshots,
trusted checkpoints, signed evidence deltas, and multi-source reconciliation.
The tests model three independent SQLite witness nodes and exercise full
snapshot recovery followed by incremental replication, process restart and
event-journal verification. They also cover identical evidence arriving from
multiple sources, explicit fork/conflict reporting, and atomic rollback when a
delta conflicts with already retained evidence.

A separate trust-boundary test demonstrates that a correctly signed recovery
snapshot does not authenticate the witness receipts it contains: restored
receipts must still pass `verify_witness_publication` against independently
pinned witness keys. This separation is intentional.

Scope: the three-node topology is simulated in-process using separate SQLite
files. It validates protocol composition and persistence, not sockets, peer
discovery, network scheduling, distributed failure detection, or production
transport. No fork-choice or automatic conflict resolution is introduced.

Full regression suite: 158 passed. Atom encoding/digest golden vector: PASS.
All previous Commitment v2, graph roots, governance/anchor formats, witness
receipts, gossip, persistence, snapshot, and delta APIs remain unchanged.

## DLP-02.45 — Witness Network Transport Abstraction

Introduced a transport-neutral `Transport` protocol with message-boundary
semantics (`send`, `receive`, `close`). Added a versioned, fixed-header frame
format with magic bytes, message kind, reserved-bit validation, explicit
payload length, and configurable maximum frame size. Message kinds identify
Gossip, Snapshot, Delta, and ACK payloads; the transport layer treats payloads
as opaque bytes and does not interpret or authenticate evidence.

Added a bounded paired `InMemoryTransport` adapter for deterministic protocol
composition tests. Its finite receive queue exposes explicit backpressure;
closed endpoints reject sends and receives. The adapter is a test/local
implementation, not a production network transport.

Trust and scope boundaries: this layer does not authenticate peers, establish
sessions, encrypt traffic, schedule retries, perform discovery, or select
trusted evidence. Those belong to separate session/security and evidence
layers. No socket implementation or network dependency was introduced. Frame
encoding is not a cryptographic envelope; existing signed Snapshot and Delta
formats remain responsible for evidence integrity and origin authentication.

Full regression suite: 164 passed. Atom encoding/digest golden vector: PASS.
All prior Commitment v2, graph roots, governance/anchor, witness, gossip,
persistence, recovery, and replication formats remain unchanged.

# StructA 02.47.0 — Authenticated Peer Sessions & Connection Lifecycle

Project identity and release numbering now use **StructA** with
`MAJOR.MINOR.PATCH`; this milestone is `02.47.0`.

Added Ed25519-authenticated peer hello messages with 32-byte nonces and a
responder-signed session proof binding both peer identities and both nonces.
Verification requires independently pinned public keys for both peers and
checks the complete transcript. `SessionManager` establishes local sessions,
rejects replayed handshake transcripts, increments per-peer reconnect
generations, and manages active, expired, and closed lifecycle states.
Session expiration is evaluated against the caller-supplied clock value.

Trust boundaries: signatures authenticate peer identities and handshake
transcript integrity only. This milestone does not provide confidentiality,
forward secrecy, key agreement, transport encryption, certificate discovery,
remote revocation, or distributed session consensus. Nonce replay memory is
process-local; durable replay state and bounded retention are future work.
The existing transport interface remains unchanged and carries opaque bytes.

Full regression suite: 169 passed. Atom encoding/digest golden vector: PASS.
Prior commitment, graph, governance, witness, gossip, snapshot, delta, and
transport formats remain unchanged.

# StructA 02.48.0 — Secure Peer Channel Protocol (SPCP) v1.0

Implemented the SPCP v1.0 baseline using X25519 ephemeral Diffie-Hellman,
Ed25519 signatures over a canonical role-bound handshake transcript,
HKDF-SHA256 directional encryption and key-confirmation subkeys, and
ChaCha20-Poly1305 authenticated frames. The transcript binds protocol version,
session ID, generation, ordered peer identities, both ephemeral public keys,
and explicit initiator/responder role IDs. The four SPCP domain tags are used
for handshake signatures, key derivation, key confirmation, and frame AAD.

The secure frame binds session ID, generation, epoch, direction, counter,
flags, and payload length into AAD. Directional keys are independent. The
96-bit nonce is BE32(epoch)||BE64(counter); epoch is range-checked to 32 bits.
DATA is gated until the remote key-confirmation MAC is verified. Soft rekey
thresholds and hard counter exhaustion are enforced; this milestone does not
yet implement an automated DH rekey exchange.

Added SQLite WAL/FULL-synchronous replay persistence. Session generation is
strictly monotonic per peer on each node. Send counters are durably reserved
before encryption (a crash may skip a counter but cannot reuse a nonce).
Receive counters are committed only after successful AEAD authentication and
before plaintext is returned. SPCP v1.0 currently uses strict in-order receive
counters rather than a sliding bitmap: out-of-order frames are rejected. A
session remains PENDING until key confirmation succeeds; crash recovery must
start a fresh handshake with an advanced generation.

Security scope: this provides ephemeral DH forward secrecy for a completed
handshake and authenticated encryption, subject to secure endpoint key
storage and fresh ephemeral key generation. It does not implement automated
rekey/DH ratcheting, production socket transport, peer discovery, certificate
rotation, or distributed consensus. The existing Evidence Layer and all
02.47.0 formats are unchanged. Invalid AEAD frames do not advance replay
watermarks. Invalid authenticated sequence order is rejected.

Regression: 175 passed (169 prior tests plus 6 SPCP tests). Atom encoding and
digest golden vector remain unchanged.

# StructA 02.49.0 — SPCP v2.0 handshake

Breaking change: not wire-compatible with SPCP v1.0. Three messages:

1. `I -> R`: session ID, generation, both peer IDs, initiator ephemeral key.
2. `R -> I`: responder ephemeral key, Ed25519 signature, key-confirmation MAC.
3. `I -> R`: initiator Ed25519 signature, key-confirmation MAC.

Each side holds only its own identity private key. `SecureChannel` is produced by
`Initiator.finish` / `PendingResponse.finish`. Derived keys are not exposed, and the
channel checks its in-memory counters against the durable store. The responder
advances its generation only after authenticating message 3. Generations are
tracked per (peer, local role).

Limits: an unauthenticated message 1 still costs the responder a key agreement and
a signature (no rate limiting or cookies). Peer IDs travel in clear text. No
automated rekey or network transport. This design has had no external review.

## 3.0.0a1 — 2026-12-25

**Alpha pre-release.** Research prototype with no external security review.
Do not use it to protect real data.

### Breaking changes since 2.49

- The import package is `structa` (was `dlp`), split into `dag`, `quotient`, `witness`, `anchoring` and `evidence`. `quotient.quotient` is now `quotient.gate`.
- All `DLP` domain tags and magic values are now `STRUCTA`. Digests, signatures, stores and frames from earlier versions are incompatible, and there is no migration tool.
- SPCP 2.0: a three-message handshake where each side holds only its own private key.
- Recovery snapshot schema 2 carries full signed receipts.
- Invalid partitions are refused; reordering blocks is `identity`, not `merge`.

### Added

- `SecureLink`: gossip over SPCP (in-memory transport only).
- Graph witness receipts and a stateful `GraphWitness` that refuses forks and rollbacks.
- Evidence bundles verified in one call, with replayable quotient claims, receiver-required operations and a strict (default) or existential causal contract.
- End-to-end example, mathematical description and a comparison with `quotient-gate`.

### Fixed

- SPCP nonce reuse with a fresh store and unbound channel metadata.
- Gossip hid an unmet receipt threshold.
- A witness's history was treated as equivocation.
- Forged receipts could disqualify honest witnesses or count as equivocation.

### Known limits

- No network transport, rekey or denial-of-service protection.
- No migration tooling; formats may still change before 3.0.0.
- Proofs in `docs/MATH.md` are not machine-checked.

### License

NFRF License 0.1.

## Unreleased — scalability

The audit uses worklist congruence closure and per-class checks instead of
enumerating quadruples. Verdicts and classes are unchanged. Replay limits rise
from 48 elements and 4 tables to 20000 and 64, set per `QuotientPolicy`.
`decide_minimal_quotient` returns only classes and verdict.

Behaviour change: above 64 elements violation lists hold at most 100
counterexamples per kind, and `definedness_violations` no longer repeats entries.

## Unreleased — differential tests

Adds property-based tests (Hypothesis, new test dependency) comparing a naive
fixed point with the worklist and incremental union-find on random partial
tables and graphs with cycles and self-loops, plus exhaustive five-element
checks. `STRUCTA_EXAMPLES` sets a deeper run.

## Unreleased — bundle protocol v3

Breaking. The claim digest is a typed witness field (witness encoding v2) and the
claim encoding is canonical v2. Checkpoints can carry a context (policy hash, DAG
root, epoch, nonce), which bundles require; graph receipts v2 sign the checkpoint
hash. `verify_evidence_bundle` now requires a policy and an expected context, and
reports `structure_valid`, `admissible` and `policy_coverage`. A required
operation with no node is no longer silently accepted. Adds `ChallengeStore`.
Specification: `docs/PROTOCOL.md`.

## Unreleased — coarsest quotient, budgets and command line

The closure is now incremental, with left and right argument use lists, and
`IncrementalMGQ` uses it (it still audits each revision in full). Adds
`coarsest_strict_partition` (theta*), `check_model` and `structa check`. Breaking:
`QuotientPolicy.max_carrier` is now `max_nodes`; `max_steps` is new; exceeding a
budget is reported as `BUDGET_EXCEEDED` with a stop point.

## Unreleased — machine-checked mathematical core

Added a dependency-free Lean 4 formalization of T1 minimality, T2 completeness
of rejection for both causal contracts, and T3 strict-causality properties.
The Lean model is generic over the carrier and partial operations; it does not
verify the Python implementation or the completeness of model inputs. CI builds
the proof library and audits its declarations for unapproved axioms.

## Unreleased — fixed-membership Raft MGQ consensus prototype

Added a deterministic in-process Raft simulation with leader election,
log replication, majority commit, partition/heal testing, and log conflict
repair. Canonically encoded MGQ commands support append, merge, retract and
rollback; request IDs are idempotent per state-machine replica. Optional
SQLite-backed persistence, restart recovery, and a mutual-TLS TCP peer transport
are described in the subsequent unreleased entry.

This remains crash-fault only, fixed-membership, and lacks snapshotting,
membership changes, and production-read consistency APIs. It is a protocol
prototype, not a production consensus service. See `docs/CONSENSUS.md`.

## Unreleased — Raft persistence and mutual-TLS transport

Added per-node SQLite persistence for Raft term/vote, log entries, and commit
index, with startup recovery that replays committed commands. Added bounded
canonical TCP framing and mutual-TLS peer authentication bound to fixed member
IDs in URI SANs. The transport leaves protocol scheduling and state-machine
calls to the application.

This improves durability and peer authentication but does not make the prototype
production-ready: membership changes, automated snapshot scheduling and
retention, certificate lifecycle automation, client transport integration,
and production operations remain outstanding. See `docs/CONSENSUS.md`.

## Unreleased — managed Raft runtime and authorization primitives

Added a supervised Raft runtime with randomized election ranges, heartbeat
cadence, transport delivery, proposal serialization, and graceful shutdown.
Added committed-state snapshots, log-prefix compaction, snapshot recovery, and
`InstallSnapshot` wire framing. Added client certificate identity extraction,
allowlist/RBAC authorization, certificate pins, and runtime TLS-context hot
swap for peer certificate rotation.

These features are building blocks, not a production deployment: snapshot
retention and scheduling, full install-snapshot leader selection, certificate
automation/revocation, and client transport integration remain operational work.

## Unreleased — transactional retractions, rollback and consensus encoding

`IncrementalMGQ` now supports explicit node/fact retraction and rollback to a
stored revision. Retractions and rollbacks are committed as new revisions and
are rechecked against the full finite snapshot oracle; they are not silent
mutation. `merge_nodes`, `retract`, `rollback_to` and `expected_revision`
provide merge, retraction, recovery and compare-and-set semantics.

Concurrent `apply` calls are serialized by an in-process lock. A stale
`expected_revision` raises `RevisionConflict`. This is concurrency control for
one process, not distributed consensus or durable cross-process transactions.

MGQ state v1 now has a strict canonical decoder, `decode_mgq_state`, alongside
the encoder and commitment. The decoder validates structure, NFC strings,
minimal integers, and canonical re-encoding. It enables independent
implementations to consume the state format, but a cross-language consensus
claim still requires independently authored implementations and conformance
vectors.

## Unreleased — transfer limits, rekey and handshake admission

Fix: a chunked send larger than the transport queue closed the link; it now pauses
(`send` returns `False`, continue with `flush`). Receivers bound message size
(default 64 MiB, `TransferTooLarge`), and the bundle default drops from 4 GiB to
64 MiB (`QuotientPolicy.max_bytes`). Adds SPCP rekey epochs, `HandshakeGuard`
with cookies and rate limits, decoder fuzz tests, `SECURITY.md` and a threat model.
This is not an external audit.

## Unreleased — CometBFT application

Adds `structa.abci` (ABCI 2.0 over gRPC, CometBFT v0.38; extra `abci`), a
four-validator localhost example and `docs/COMETBFT.md`. This is not a Cosmos SDK
module.
