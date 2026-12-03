module

public import CommonwareMerkle.RangeClaim

/-! # The helpers of multi-proof verification

Pure models of the binary searches, the ascending check and the witness lookup of
`storage/src/merkle/proof/multi.rs`, the comparison of digests by bytes, and the search for the
peak that holds a location in `spec/extract.rs`. Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

/-! ## Binary searches -/

/-- `split` as a pure function. -/
def splitN (l : List Std.U64) (lo hi bound : Nat) : Nat :=
  if h : lo < hi ∧ hi ≤ l.length then
    if (l[lo + (hi - lo) / 2]'(by omega)).val < bound then splitN l (lo + (hi - lo) / 2 + 1) hi bound
    else splitN l lo (lo + (hi - lo) / 2) bound
  else lo
termination_by hi - lo
decreasing_by all_goals omega

@[step] theorem split.spec (l : Slice Std.U64) (lo hi : Std.Usize) (bound : Std.U64) :
    multi.split l lo hi bound ⦃ r => r.val = splitN l.val lo.val hi.val bound.val ⦄ := by
  unfold multi.split
  step*
  · rw [splitN, dif_neg (by intro ⟨a, b⟩; scalar_tac)]
  · rw [splitN, dif_neg (by intro ⟨a, b⟩; scalar_tac)]
  all_goals
    have hm : mid.val = lo.val + (hi.val - lo.val) / 2 := by scalar_tac
    have e : ∀ h, l.val[lo.val + (hi.val - lo.val) / 2]'h = i3 := by
      intro h; rw [i3_post]; simp only [hm]
    rw [splitN, dif_pos ⟨by scalar_tac, by scalar_tac⟩]
  · rw [e, if_pos (by scalar_tac), r_post, i4_post, hm]
  · rw [e, if_neg (by scalar_tac), r_post, hm]
termination_by hi.val - lo.val
decreasing_by all_goals scalar_decr_tac

/-- `find` as a pure function. -/
def findN (l : List Std.U64) (v lo hi : Nat) : Option Nat :=
  if h : lo < hi ∧ hi ≤ l.length then
    if (l[lo + (hi - lo) / 2]'(by omega)).val = v then some (lo + (hi - lo) / 2)
    else if (l[lo + (hi - lo) / 2]'(by omega)).val < v then findN l v (lo + (hi - lo) / 2 + 1) hi
    else findN l v lo (lo + (hi - lo) / 2)
  else none
termination_by hi - lo
decreasing_by all_goals omega

@[step] theorem find.spec (l : Slice Std.U64) (v : Std.U64) (lo hi : Std.Usize) :
    multi.find l v lo hi ⦃ r => r.map UScalar.val = findN l.val v.val lo.val hi.val ⦄ := by
  unfold multi.find
  step*
  · rw [findN, dif_neg (by intro ⟨a, b⟩; scalar_tac)]; rfl
  · rw [findN, dif_neg (by intro ⟨a, b⟩; scalar_tac)]; rfl
  all_goals
    have hm : mid.val = lo.val + (hi.val - lo.val) / 2 := by scalar_tac
    have e : ∀ h, l.val[lo.val + (hi.val - lo.val) / 2]'h = i3 := by
      intro h; rw [i3_post]; simp only [hm]
    rw [findN, dif_pos ⟨by scalar_tac, by scalar_tac⟩, e]
  · rw [if_pos (by scalar_tac)]; simp [hm]
  · rw [if_neg (by scalar_tac), if_pos (by scalar_tac), r_post, i4_post, hm]
  · rw [if_neg (by scalar_tac), if_neg (by scalar_tac), r_post, hm]
termination_by hi.val - lo.val
decreasing_by all_goals scalar_decr_tac

/-- The entries from `i` on are strictly ascending. -/
def AscFrom (l : List Std.U64) (i : Nat) : Prop :=
  ∀ j (h : j + 1 < l.length), i ≤ j → (l[j]'(by omega)).val < l[j + 1].val

@[step] theorem ascending.spec (l : Slice Std.U64) (i : Std.Usize) (room : i.val < Usize.max) :
    multi.ascending l i ⦃ b => (b = true ↔ AscFrom l.val i.val) ⦄ := by
  unfold multi.ascending
  step*
  · refine ⟨fun _ j hj hij => ?_, fun _ => trivial⟩
    scalar_tac
  · constructor
    · intro h; cases h
    intro H
    have := H i.val (by scalar_tac) le_rfl
    have e1 : ∀ h, l.val[i.val]'h = i3 := by intro h; rw [i3_post]
    have e2 : ∀ h, l.val[i.val + 1]'h = i4 := by intro h; simp only [i4_post, i1_post]
    rw [e1, e2] at this
    clear H e1 e2
    scalar_tac
  · rw [b_post]
    constructor
    · intro H j hj hij
      by_cases hji : j = i.val
      · have e1 : ∀ h, l.val[j]'h = i3 := by intro h; simp only [i3_post, hji]
        have e2 : ∀ h, l.val[j + 1]'h = i4 := by intro h; simp only [i4_post, i1_post, hji]
        rw [e1, e2]; scalar_tac
      · exact H j hj (by scalar_tac)
    · intro H j hj hij
      exact H j hj (by scalar_tac)
termination_by l.length - i.val
decreasing_by all_goals scalar_decr_tac

/-- `bytes_equal` from index `i` decides equality of the tails. -/
theorem bytes_equal.spec (a b : Slice Std.U8) (i : Std.Usize) (len : a.length = b.length) :
    multi.bytes_equal a b i ⦃ r => (r = true ↔ a.val.drop i.val = b.val.drop i.val) ⦄ := by
  unfold multi.bytes_equal
  step*
  · have h1 : a.val.length ≤ i.val := by scalar_tac
    have h2 : b.val.length ≤ i.val := by scalar_tac
    rw [List.drop_of_length_le h1, List.drop_of_length_le h2]
    exact ⟨fun _ => rfl, fun _ => trivial⟩
  · have lt : i.val < a.val.length := by scalar_tac
    have ltb : i.val < b.val.length := by scalar_tac
    constructor
    · intro h; cases h
    · intro H
      rw [List.drop_eq_getElem_cons lt, List.drop_eq_getElem_cons ltb] at H
      have : a.val[i.val] = b.val[i.val] := (List.cons.inj H).1
      have : i2 = i3 := by rw [i2_post, i3_post]; exact this
      subst this
      simp at *
  · have lt : i.val < a.val.length := by scalar_tac
    have ltb : i.val < b.val.length := by scalar_tac
    have same : i2 = i3 := UScalar.eq_of_val_eq (by simpa using ‹¬(i2 != i3) = true›)
    have ea := List.drop_eq_getElem_cons lt
    have eb := List.drop_eq_getElem_cons ltb
    rw [i4_post] at r_post
    have : a.val[i.val] = b.val[i.val] := by rw [← i2_post, ← i3_post, same]
    rw [r_post]
    simp only [ea, eb, this, List.cons.injEq, true_and]
termination_by a.length - i.val
decreasing_by scalar_decr_tac

/-! ## Comparing digests and looking them up -/

variable (law : Lawful H A nodes)

include law in
@[step] theorem digests_equal.spec (a b : D) :
    multi.digests_equal A a b ⦃ r => r = decide (viewF law a = viewF law b) ⦄ := by
  unfold multi.digests_equal
  rw [view_eq law a, view_eq law b]
  simp only [bind_ok]
  split
  · rename_i hl
    have hl' : (viewF law a).length = (viewF law b).length := by
      have := congrArg UScalar.val hl; simpa using this
    obtain ⟨r, hr, hp⟩ := spec_exists (bytes_equal.spec (viewF law a) (viewF law b) 0#usize hl')
    rw [hr]
    have hp : r = true ↔ (viewF law a).val = (viewF law b).val := by simpa using hp
    by_cases hab : viewF law a = viewF law b
    · have : r = true := hp.mpr (by rw [hab])
      simp [this, hab]
    · have : r = false := by
        cases r
        · rfl
        · exfalso; apply hab; exact Slice.ext _ _ (hp.mp rfl)
      simp [this, hab]
  · rename_i hl
    have : viewF law a ≠ viewF law b := by
      intro h; apply hl; rw [h]
    simp [this]

/-- `witness` as a pure function. -/
def witnessN (inputs : multi.Multi E D) (p : Nat) : Option D :=
  match findN inputs.positions.val p 0 inputs.positions.length with
  | some i => if h : i < inputs.digests.length then some (inputs.digests.val[i]'h) else none
  | none => none

@[step] theorem witness.spec (C : core.marker.Copy D) (inputs : multi.Multi E D) (p : Std.U64) :
    multi.witness C inputs p ⦃ o => o = witnessN inputs p.val ⦄ := by
  unfold multi.witness
  step*
  all_goals
    have hlen : (inputs.positions.len).val = inputs.positions.length := by scalar_tac
    rw [hlen] at o_post
    unfold witnessN
    rw [← o_post]
  · subst ‹o = none›; simp
  · subst ‹o = some index›
    have : index.val < inputs.digests.length := by scalar_tac
    simp only [Option.map_some, this, dif_pos, t_post]
  · subst ‹o = some index›
    have : ¬index.val < inputs.digests.length := by scalar_tac
    simp [this]

include law in
@[step] theorem listed_equal.spec (C : core.marker.Copy D) (inputs : multi.Multi E D)
    (p : Std.U64) (d : D) (sib : Bool) :
    listed_equal C A inputs p d sib ⦃ r => r = (if sib then
      (match witnessN inputs p.val with
        | some w => decide (viewF law w = viewF law d)
        | none => false) else true) ⦄ := by
  unfold listed_equal
  step*

/-- The search stops at the first peak from `k` on that holds `location`. -/
@[step] theorem holding_peak.spec (peaks : Slice element.Peak) (location : Std.U64)
    (k : Std.Usize) (le : k.val ≤ peaks.length) :
    holding_peak peaks location k ⦃ r => k.val ≤ r.val ∧ r.val ≤ peaks.length ∧
      (∀ j (h : j < peaks.length), k.val ≤ j → j < r.val → ¬HoldsLoc peaks.val[j] location.val) ∧
      (∀ h : r.val < peaks.length, HoldsLoc peaks.val[r.val] location.val) ⦄ := by
  unfold holding_peak
  step*
  all_goals try (have hp : peaks.val[k.val]'(by scalar_tac) = peak := by rw [peak_post])
  · exact ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega),
      fun h => absurd h (by scalar_tac)⟩
  · refine ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega), fun _ => ?_⟩
    rw [hp]; simp only [HoldsLoc]
    have := one_shl_eq peak.height ‹_›
    scalar_tac
  all_goals
    refine ⟨by scalar_tac, r_post1, fun j h hi hj => ?_, r_post3⟩
    by_cases hji : j = k.val
    · subst hji; rw [hp]; simp only [HoldsLoc]
      first
        | (have := one_shl_eq peak.height ‹_›; scalar_tac)
        | scalar_tac
    · exact r_post2 j h (by scalar_tac) hj
termination_by peaks.length - k.val
decreasing_by all_goals scalar_decr_tac

end commonware_verification_merkle.spec
