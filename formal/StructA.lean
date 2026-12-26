/-!
# Machine-checked core theorems for StructA

The model is deliberately abstract: a partial binary operation returns `none`
when undefined, observations are represented by the relation they must
preserve, and causal contracts are stated over a finite or infinite carrier
without requiring finiteness.
-/

namespace StructA

abbrev Rel (α : Type) := α → α → Prop
abbrev PartialOp (α : Type) := α → α → Option α

structure IsEquivalence {α : Type} (r : Rel α) : Prop where
  refl : ∀ x, r x x
  symm : ∀ {x y}, r x y → r y x
  trans : ∀ {x y z}, r x y → r y z → r x z

inductive Generated {α : Type} (base : Rel α) (ops : List (PartialOp α)) :
    α → α → Prop where
  | refl (x) : Generated base ops x x
  | base {x y} : base x y → Generated base ops x y
  | symm {x y} : Generated base ops x y → Generated base ops y x
  | trans {x y z} : Generated base ops x y → Generated base ops y z →
      Generated base ops x z
  | opResult {f : PartialOp α} (hf : f ∈ ops)
      {a a' b b' x y} :
      Generated base ops a a' → Generated base ops b b' →
      f a b = some x → f a' b' = some y →
      Generated base ops x y

structure StrongCongruence {α : Type} (base : Rel α)
    (ops : List (PartialOp α)) (r : Rel α) : Prop where
  equivalence : IsEquivalence r
  containsBase : ∀ {x y}, base x y → r x y
  definedness : ∀ {f : PartialOp α}, f ∈ ops →
      ∀ {a a' b b'}, r a a' → r b b' →
        ((∃ x, f a b = some x) ↔ (∃ y, f a' b' = some y))
  outputs : ∀ {f : PartialOp α}, f ∈ ops →
      ∀ {a a' b b' x y}, r a a' → r b b' →
        f a b = some x → f a' b' = some y → r x y

theorem generated_equivalence {α : Type} {base : Rel α}
    {ops : List (PartialOp α)} : IsEquivalence (Generated base ops) := by
  constructor
  · intro x
    exact Generated.refl x
  · intro x y h
    exact Generated.symm h
  · intro x y z hxy hyz
    exact Generated.trans hxy hyz

theorem generated_contains_base {α : Type} {base : Rel α}
    {ops : List (PartialOp α)} {x y : α} (h : base x y) :
    Generated base ops x y :=
  Generated.base h

/-- T1: the generated operation closure is contained in every strong
congruence that contains the seed relation. -/
theorem T1_minimality {α : Type} {base : Rel α}
    {ops : List (PartialOp α)} {r : Rel α}
    (hStrong : StrongCongruence base ops r) :
    ∀ {x y}, Generated base ops x y → r x y := by
  intro x y h
  induction h with
  | refl x =>
      exact hStrong.equivalence.refl x
  | base hbase =>
      exact hStrong.containsBase hbase
  | symm _ ih =>
      exact hStrong.equivalence.symm ih
  | trans _ _ ih₁ ih₂ =>
      exact hStrong.equivalence.trans ih₁ ih₂
  | opResult hf haa hbb hleft hright ih₁ ih₂ =>
      exact hStrong.outputs hf ih₁ ih₂ hleft hright

def Preserves (r : Rel α) (observations : Rel α) : Prop :=
  ∀ ⦃x y⦄, r x y → observations x y

def Saturated (r : Rel α) (edges : Rel α) : Prop :=
  ∀ ⦃a a' b b'⦄, r a a' → r b b' → (edges a b ↔ edges a' b')

inductive Reachable {α : Type} (edges : Rel α) : α → α → Prop where
  | edge {x y} : edges x y → Reachable edges x y
  | cons {x y z} : edges x y → Reachable edges y z → Reachable edges x z

def QuotientEdge {α : Type} (r edges : Rel α) (x y : α) : Prop :=
  ∃ a b, r a x ∧ r b y ∧ edges a b

def HasQuotientCycle {α : Type} (r edges : Rel α) : Prop :=
  ∃ x, Reachable (QuotientEdge r edges) x x

abbrev CausalContract := Bool

namespace CausalContract

def strict : CausalContract := true
def existential : CausalContract := false

end CausalContract

def CausalAdmissible {α : Type} (contract : CausalContract)
    (r edges : Rel α) : Prop :=
  match contract with
  | .strict => Saturated r edges
  | .existential => ¬ HasQuotientCycle r edges

structure Admissible {α : Type} (base : Rel α)
    (ops : List (PartialOp α)) (observations edges : Rel α)
    (contract : CausalContract) (r : Rel α) : Prop where
  strong : StrongCongruence base ops r
  preservesObservations : Preserves r observations
  causal : CausalAdmissible contract r edges

theorem generated_subset_of_strong {α : Type} {base : Rel α}
    {ops : List (PartialOp α)} {r : Rel α}
    (hStrong : StrongCongruence base ops r) :
    ∀ ⦃x y⦄, Generated base ops x y → r x y :=
  by
    intro x y h
    exact T1_minimality hStrong h

theorem quotientEdge_mono {α : Type} {r s edges : Rel α}
    (hsub : ∀ ⦃x y⦄, r x y → s x y) :
    ∀ ⦃x y⦄, QuotientEdge r edges x y → QuotientEdge s edges x y := by
  intro x y h
  rcases h with ⟨a, b, hax, hby, hab⟩
  exact ⟨a, b, hsub hax, hsub hby, hab⟩

theorem reachable_mono {α : Type} {r s : Rel α}
    (hsub : ∀ ⦃x y⦄, r x y → s x y) :
    ∀ ⦃x y⦄, Reachable r x y → Reachable s x y := by
  intro x y h
  induction h with
  | edge hedge =>
      exact Reachable.edge (hsub hedge)
  | cons hedge hpath ih =>
      exact Reachable.cons (hsub hedge) ih

theorem quotientCycle_mono {α : Type} {r s edges : Rel α}
    (hsub : ∀ ⦃x y⦄, r x y → s x y)
    (hcycle : HasQuotientCycle r edges) :
    HasQuotientCycle s edges := by
  rcases hcycle with ⟨x, hpath⟩
  exact ⟨x, reachable_mono (quotientEdge_mono hsub) hpath⟩

/-- T2: an admissible quotient exists exactly when the generated closure is
itself admissible. Definedness conflicts and both causal contracts are included. -/
theorem T2_completeness_of_rejection {α : Type} {base : Rel α}
    {ops : List (PartialOp α)} {observations edges : Rel α}
    {contract : CausalContract} :
    (∃ r, Admissible base ops observations edges contract r) ↔
      Admissible base ops observations edges contract (Generated base ops) := by
  constructor
  · rintro ⟨r, hAdmissible⟩
    have hsub : ∀ ⦃x y⦄, Generated base ops x y → r x y :=
      by
        intro x y h
        exact T1_minimality hAdmissible.strong h
    refine ⟨?_, ?_, ?_⟩
    · refine
        { equivalence := generated_equivalence
          containsBase := ?_
          definedness := ?_
          outputs := ?_ }
      · intro x y hbase
        exact Generated.base hbase
      · intro f hf a a' b b' haa hbb
        exact hAdmissible.strong.definedness hf (hsub haa) (hsub hbb)
      · intro f hf a a' b b' x y haa hbb hleft hright
        exact Generated.opResult hf haa hbb hleft hright
    · intro x y hxy
      exact hAdmissible.preservesObservations (hsub hxy)
    · cases contract with
      | true =>
          intro a a' b b' haa hbb
          exact hAdmissible.causal (hsub haa) (hsub hbb)
      | false =>
          intro hcycle
          exact hAdmissible.causal (quotientCycle_mono hsub hcycle)
  · intro hGenerated
    exact ⟨Generated base ops, hGenerated⟩

theorem reachable_endpoint_substitution {α : Type} {r edges : Rel α}
    (hrefl : ∀ x, r x x) (hsat : Saturated r edges) :
    ∀ ⦃a a' b b'⦄, Reachable edges a b → r a a' → r b b' →
      Reachable edges a' b' := by
  intro a a' b b' hpath
  revert a' b'
  induction hpath with
  | edge hedge =>
      intro a' b' haa hbb
      exact Reachable.edge ((hsat haa hbb).mp hedge)
  | cons hedge htail ih =>
      intro a' b' haa hbb
      have hfirst : edges a' _ := (hsat haa (hrefl _)).mp hedge
      exact Reachable.cons hfirst (ih (hrefl _) hbb)

theorem quotientEdge_is_edge {α : Type} {r edges : Rel α}
    (hsat : Saturated r edges) :
    ∀ ⦃x y⦄, QuotientEdge r edges x y → edges x y := by
  intro x y hq
  rcases hq with ⟨a, b, hax, hby, hab⟩
  exact (hsat hax hby).mp hab

theorem quotientReach_is_reachable {α : Type} {r edges : Rel α}
    (hsat : Saturated r edges) :
    ∀ ⦃x y⦄, Reachable (QuotientEdge r edges) x y →
      Reachable edges x y :=
  reachable_mono (quotientEdge_is_edge hsat)

/-- T3a: edge saturation entails saturation of its nonempty transitive closure. -/
theorem T3_reachability_saturated {α : Type} {r edges : Rel α}
    (hrefl : ∀ x, r x x) (hsymm : ∀ ⦃x y⦄, r x y → r y x)
    (hsat : Saturated r edges) :
    Saturated r (Reachable edges) := by
  intro a a' b b' haa hbb
  constructor
  · intro hpath
    exact reachable_endpoint_substitution hrefl hsat hpath haa hbb
  · intro hpath
    exact reachable_endpoint_substitution hrefl hsat hpath
      (hsymm haa) (hsymm hbb)

/-- T3b: under edge saturation, every quotient path lifts between any chosen
representatives of its endpoint classes. -/
theorem T3_quotient_path_lifts {α : Type} {r edges : Rel α}
    (hrefl : ∀ x, r x x) (hsat : Saturated r edges) :
    ∀ ⦃a a' b b'⦄,
      r a a' → r b b' →
      Reachable (QuotientEdge r edges) a b →
      Reachable edges a' b' := by
  intro a a' b b' haa hbb hpath
  exact reachable_endpoint_substitution hrefl hsat
    (quotientReach_is_reachable hsat hpath) haa hbb

/-- T3c: an acyclic saturated causal graph has an acyclic quotient graph. -/
theorem T3_quotient_acyclic {α : Type} {r edges : Rel α}
    (hsat : Saturated r edges)
    (hacyclic : ∀ x, ¬ Reachable edges x x) :
    ∀ x, ¬ Reachable (QuotientEdge r edges) x x := by
  intro x hcycle
  exact hacyclic x (quotientReach_is_reachable hsat hcycle)

/-- T3d: equivalent nodes cannot be causally comparable in a saturated acyclic
graph. -/
theorem T3_equivalent_nodes_incomparable {α : Type} {r edges : Rel α}
    (hrefl : ∀ x, r x x) (hsymm : ∀ ⦃x y⦄, r x y → r y x)
    (hsat : Saturated r edges)
    (hacyclic : ∀ x, ¬ Reachable edges x x) :
    ∀ ⦃a b⦄, r a b → ¬ Reachable edges a b := by
  intro a b hab hpath
  exact hacyclic a
    (reachable_endpoint_substitution hrefl hsat hpath (hrefl a) (hsymm hab))

end StructA
