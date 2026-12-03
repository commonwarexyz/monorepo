module

public import CommonwareMerkle.Binding

/-! # Two accepted single-element proofs of different elements give a collision

Models of production's peak bagging (`fold_from`, `bag_back`, `fold_peaks`, `peak_list`,
`opened_peaks`) and specs of `walk_fold`, `walk_bag`, `walk_peaks` and `extract_root` from
`storage/src/merkle/proof/spec.rs`. Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

section Models

variable (law : Lawful H A nodes)

/-- What `fold_from` computes: `l[i..e]` folded into `acc`, oldest first. -/
noncomputable def foldFromN (l : List D) (acc : D) (i e : Nat) : Option D :=
  if i ≥ e then some acc
  else if h : i < l.length then foldFromN l (foldF law acc l[i]) (i + 1) e
  else none
termination_by e - i

/-- What `bag_back` computes: `l[i..]` bagged from the newest to the oldest. -/
noncomputable def bagBackN (l : List D) (i : Nat) (inside : i < l.length) : D :=
  if h : i + 1 < l.length then foldF law l[i] (bagBackN l (i + 1) h) else l[i]
termination_by l.length - i

/-- What `fold_peaks` computes. -/
noncomputable def foldPeaksN (l : List D) (toFold : Nat) : Option D :=
  if h : l = [] then none
  else
    let pre := if toFold = 0 then 1 else toFold
    if pre > l.length then none
    else if backwardF law then
      match foldFromN law l (l[0]'(List.length_pos_iff.mpr h)) 1 pre with
      | none => none
      | some acc =>
        if h2 : pre < l.length then some (foldF law acc (bagBackN law l pre h2)) else some acc
    else foldFromN law l (l[0]'(List.length_pos_iff.mpr h)) 1 l.length

end Models

section Production

variable (law : Lawful H A nodes)
include law

@[step] theorem fold_from.spec (acc : D) (peaks : Slice D) (i e : Std.Usize) :
    element.fold_from H nodes acc peaks i e ⦃ o => o = foldFromN law peaks.val acc i.val e.val ⦄ := by
  unfold element.fold_from
  step*
  · rw [foldFromN, if_pos (by scalar_tac)]
  · rw [foldFromN, if_neg (by scalar_tac), dif_neg (by scalar_tac)]
  · have lt : i.val < peaks.val.length := by scalar_tac
    rw [o_post]
    conv_rhs => rw [foldFromN, if_neg (by scalar_tac), dif_pos lt]
    rw [i2_post, acc1_post, t_post]
termination_by e.val - i.val
decreasing_by all_goals scalar_decr_tac

@[step] theorem bag_back.spec (peaks : Slice D) (i : Std.Usize) (inside : i.val < peaks.length) :
    element.bag_back H nodes peaks i ⦃ d => d = bagBackN law peaks.val i.val inside ⦄ := by
  unfold element.bag_back
  step*
  · rw [bagBackN, dif_neg (by scalar_tac), d_post]
  · rw [bagBackN, dif_pos (by scalar_tac), d_post, t_post, rest_post]
    simp [i1_post]
termination_by peaks.length - i.val
decreasing_by all_goals scalar_decr_tac

@[step] theorem fold_peaks.spec (toFold : Std.Usize) (peaks : Slice D) :
    element.fold_peaks H nodes toFold peaks ⦃ o => o = foldPeaksN law peaks.val toFold.val ⦄ := by
  unfold element.fold_peaks
  step*
  · have : peaks.val = [] := by simp_all
    rw [foldPeaksN, dif_pos this]
  all_goals try (split <;> step*)
  all_goals
    have ne : peaks.val ≠ [] := fun h => by simp_all
    rw [foldPeaksN, dif_neg ne]
    first
      | (have hv : toFold.val = 0 := by simp_all
         simp only [hv, ↓reduceIte])
      | (have hv : toFold.val ≠ 0 := fun h =>
           ‹¬toFold = 0#usize› (UScalar.eq_of_val_eq (by simpa using h))
         simp only [hv, ↓reduceIte])
    subst_vars
    try replace o_post := o_post.symm
    simp_all
  all_goals first
    | (intro; scalar_tac)
    | scalar_tac
    | (refine ⟨by scalar_tac, fun h => absurd h (by scalar_tac)⟩)

end Production

section PeakList

/-- The first loop of `peak_list` copies `digests[i..before]`. -/
@[step] theorem peak_list_loop0.spec (digests : Slice D) (before : Std.Usize)
    (peaks : alloc.vec.Vec D) (i : Std.Usize) (le : i.val ≤ before.val)
    (fits : before.val ≤ digests.length) (sofar : peaks.val = digests.val.take i.val) :
    element.peak_list_loop0 digests before peaks i ⦃ r =>
      r.1.val = digests.val.take before.val ∧ r.2.val = before.val ⦄ := by
  unfold element.peak_list_loop0
  step*
  have lt : i.val < digests.val.length := by scalar_tac
  rw [peaks1_post, sofar, i1_post, List.take_add_one, List.getElem?_eq_getElem lt, t_post]
  rfl
termination_by before.val - i.val
decreasing_by all_goals scalar_decr_tac

/-- The second loop of `peak_list` copies `digests[i..before + after]`. -/
@[step] theorem peak_list_loop1.spec (digests : Slice D) (before after : Std.Usize)
    (peaks : alloc.vec.Vec D) (i : Std.Usize) (le : before.val ≤ i.val)
    (le2 : i.val ≤ before.val + after.val) (fits : before.val + after.val ≤ digests.length)
    (room : digests.length < Usize.max) (len : peaks.val.length = i.val + 1)
    (sofar : peaks.val.drop (before.val + 1) =
      (digests.val.drop before.val).take (i.val - before.val)) :
    element.peak_list_loop1 digests before after peaks i ⦃ r =>
      r.val = peaks.val.take (before.val + 1) ++ (digests.val.drop before.val).take after.val ⦄ := by
  unfold element.peak_list_loop1
  step*
  · simp [peaks1_post, len, i2_post]
  · have lt : i.val < digests.val.length := by scalar_tac
    rw [peaks1_post, List.drop_append_of_le_length (by omega), sofar, i2_post,
      show i.val + 1 - before.val = (i.val - before.val) + 1 by omega, List.take_add_one,
      List.getElem?_drop, show before.val + (i.val - before.val) = i.val by omega,
      List.getElem?_eq_getElem lt, t_post]
    rfl
  · rw [r_post, peaks1_post, List.take_append_of_le_length (by omega)]
  · have last : i.val = before.val + after.val := by scalar_tac
    conv_lhs => rw [← List.take_append_drop (before.val + 1) peaks.val, sofar]
    rw [show i.val - before.val = after.val by omega]
termination_by before.val + after.val - i.val
decreasing_by all_goals scalar_decr_tac

/-- `peak_list` puts `peak` between the first `before` digests and the next `after`. -/
@[step] theorem peak_list.spec (C : core.marker.Copy D) (digests : Slice D)
    (before after : Std.Usize) (peak : D) (fits : before.val + after.val ≤ digests.length)
    (room : digests.length < Usize.max) :
    element.peak_list C digests before after peak ⦃ r =>
      r.val = digests.val.take before.val ++ peak ::
        (digests.val.drop before.val).take after.val ⦄ := by
  unfold element.peak_list
  step*
  all_goals have lenb : (List.take before.val digests.val).length = before.val :=
    List.length_take_of_le (by scalar_tac)
  · simp [alloc.vec.Vec.new]
  · simp [peaks1_post, peaks_post, peaks_post1, lenb]
  · simp [peaks1_post, peaks_post, peaks_post1, lenb]
  · rw [r_post, peaks1_post, peaks_post, List.take_of_length_le (by simp [lenb])]
    simp

end PeakList

section Opened

variable (law : Lawful H A nodes)

/-- The peak list of a layout, with `peak` between the first `before` digests and the next
`after`. -/
def peakListN (l : element.Layout) (digests : List D) (peak : D) : List D :=
  digests.take l.before.val ++ peak :: (digests.drop l.before.val).take l.after.val

/-- With layout `l`, `e` at `location` and the proof's `digests` rebuild the opened peak as
`peak`, reading every digest after the peak list. -/
def Opens (l : element.Layout) (location : Std.U64) (e : Slice Std.U8) (digests : Slice D)
    (peak : D) : Prop :=
  l.height.val < 64 ∧ l.start.val ≤ location.val ∧
    location.val - l.start.val < 2 ^ l.height.val ∧
    l.before.val + l.after.val ≤ digests.length ∧
    reconN law e digests.val l.position l.height.val (location.val - l.start.val)
      (l.before.val + l.after.val) = some (peak, digests.length)

include law

/-- `opened_peaks` returns the peak list exactly when the opening `Opens` a peak. -/
@[step] theorem opened_peaks.spec (layout : element.Layout) (location : Std.U64)
    (e : Slice Std.U8) (digests : Slice D) (room : digests.length < Usize.max) :
    element.opened_peaks H nodes layout location e digests ⦃ r =>
      match r with
      | .Ok peaks => ∃ peak, Opens law layout location e digests peak ∧
          peaks.val = peakListN layout digests.val peak
      | .Err _ => ∀ peak, ¬Opens law layout location e digests peak ⦄ := by
  unfold element.opened_peaks
  step*
  all_goals first
    | (intro peak ⟨_, _, _, _, _⟩; scalar_tac)
    | skip
  all_goals first
    | (intro peak h
       obtain ⟨_, _, _, _, hr⟩ := h
       rw [← i3_post, ← i5_post, ← o_post, ‹o = none›] at hr
       simp at hr)
    | skip
  rename_i ho
  subst ho
  rcases p with ⟨peak, cursor⟩
  simp only [Option.map_some] at o_post
  by_cases same : cursor = digests.len
  · have hc : cursor.val = digests.length := by rw [same]; simp
    simp only [same, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    have fits : layout.before.val + layout.after.val ≤ digests.length := by scalar_tac
    step*
    refine ⟨peak, ⟨by scalar_tac, by scalar_tac, by scalar_tac, fits, ?_⟩, v_post⟩
    rw [← i3_post, ← i5_post, ← o_post, hc]
  · have differ : cursor.val ≠ digests.val.length := fun h =>
      same (UScalar.eq_of_val_eq (by simpa using h))
    try simp only [Std.WP.spec_ok] at *
    simp [differ]
    intro peak' h
    obtain ⟨_, _, _, _, hr⟩ := h
    rw [← i3_post, ← i5_post, ← o_post] at hr
    simp only [Option.some.injEq, Prod.mk.injEq] at hr
    exact differ hr.2

end Opened

section Walks

variable (law : Lawful H A nodes)

/-- The lists differ at some index in `[i, e)`. -/
def Diff {α : Type _} (pa pb : List α) (i e : Nat) : Prop := ∃ k, i ≤ k ∧ k < e ∧ pa[k]? ≠ pb[k]?

theorem diff_step {α : Type _} {pa pb : List α} {i e : Nat} (d : Diff pa pb i e) :
    (i < e ∧ pa[i]? ≠ pb[i]?) ∨ Diff pa pb (i + 1) e := by
  obtain ⟨k, le, lt, ne⟩ := d
  by_cases h : k = i
  · subst h; exact Or.inl ⟨lt, ne⟩
  · exact Or.inr ⟨k, by omega, lt, ne⟩

theorem diff_of_ne {α : Type _} {pa pb : List α} (len : pa.length = pb.length) (ne : pa ≠ pb) :
    Diff pa pb 0 pa.length := by
  by_contra h
  apply ne
  apply List.ext_getElem?
  intro k
  by_cases lt : k < pa.length
  · by_contra hk
    exact h ⟨k, Nat.zero_le _, lt, hk⟩
  · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by omega)]

theorem diff_split {α : Type _} {pa pb : List α} {i e : Nat} (d : Diff pa pb i e) (m : Nat) :
    Diff pa pb i m ∨ Diff pa pb m e := by
  obtain ⟨k, le, lt, ne⟩ := d
  by_cases h : k < m
  · exact Or.inl ⟨k, le, h, ne⟩
  · exact Or.inr ⟨k, by omega, lt, ne⟩

@[step] theorem either.spec (first second : Option (Collision D)) :
    either first second ⦃ r => r = match first with | some c => some c | none => second ⦄ := by
  unfold either; cases first <;> simp

include law

attribute [local step] same.spec

/-- One fold of `walk_fold`: keep a collision at this fold, or the one found later. -/
theorem fold_found (acc_a acc_b x y : D) (here : Bool)
    (here_post : here = true ↔
      (viewF law (foldF law acc_a x) = viewF law (foldF law acc_b y) ∧
        ¬(viewF law acc_a = viewF law acc_b ∧ viewF law x = viewF law y)))
    (found : Option (Collision D)) (later : Prop) (fa fb : D)
    (ih1 : ∀ c, found = some c → ∀ a b, Collides law a b c)
    (ih2 : (viewF law (foldF law acc_a x) ≠ viewF law (foldF law acc_b y) ∨ later) →
      viewF law fa = viewF law fb → found ≠ none) :
    (∀ c, (match (if here = true then some (Collision.Fold acc_a x acc_b y) else none) with
        | some c => some c | none => found) = some c → ∀ a b, Collides law a b c) ∧
      ((viewF law acc_a ≠ viewF law acc_b ∨ viewF law x ≠ viewF law y ∨ later) →
        viewF law fa = viewF law fb →
        (match (if here = true then some (Collision.Fold acc_a x acc_b y) else none) with
          | some c => some c | none => found) ≠ none) := by
  by_cases h : here = true
  · simp only [h, ↓reduceIte, Option.some.injEq]
    refine ⟨fun c hc a b => ?_, fun _ _ => by simp⟩
    subst hc
    exact ⟨(here_post.mp h).2, (here_post.mp h).1⟩
  · simp only [h, Bool.false_eq_true, ↓reduceIte]
    refine ⟨ih1, fun differ same => ih2 ?_ same⟩
    by_cases inputs : viewF law acc_a = viewF law acc_b ∧ viewF law x = viewF law y
    · rcases differ with d | d | d
      · exact absurd inputs.1 d
      · exact absurd inputs.2 d
      · exact Or.inr d
    · exact Or.inl fun eq => h (here_post.mpr ⟨eq, inputs⟩)

/-- `walk_fold` folds both lists as `fold_from` does, and finds a collision when the inputs
differ and the outputs agree. -/
@[step] theorem walk_fold.spec (acc_a acc_b : D) (pa pb : Slice D)
    (i e : Std.Usize) :
    walk_fold H A nodes acc_a acc_b pa pb i e ⦃ r =>
      match r with
      | none => foldFromN law pa.val acc_a i.val e.val = none ∨
          foldFromN law pb.val acc_b i.val e.val = none
      | some (fa, fb, found) =>
        foldFromN law pa.val acc_a i.val e.val = some fa ∧
          foldFromN law pb.val acc_b i.val e.val = some fb ∧
          (∀ c, found = some c → ∀ a b, Collides law a b c) ∧
          ((viewF law acc_a ≠ viewF law acc_b ∨
            Diff (pa.val.map (viewF law)) (pb.val.map (viewF law)) i.val e.val) →
            viewF law fa = viewF law fb → found ≠ none) ⦄ := by
  unfold walk_fold
  step*
  all_goals try (split <;> step*)
  · rw [foldFromN, if_pos (by scalar_tac), foldFromN, if_pos (by scalar_tac)]
    simp only [true_and]
    refine ⟨by simp, fun differ same => ?_⟩
    rcases differ with d | ⟨k, le, lt, -⟩
    · exact absurd same d
    · exfalso; scalar_tac
  · left; rw [foldFromN, if_neg (by scalar_tac), dif_neg (by scalar_tac)]
  · right; rw [foldFromN, if_neg (by scalar_tac), dif_neg (by scalar_tac)]
  all_goals
    have lta : i.val < pa.val.length := by scalar_tac
    have ltb : i.val < pb.val.length := by scalar_tac
    have step_a : foldFromN law pa.val acc_a i.val e.val =
        foldFromN law pa.val next_a i3.val e.val := by
      conv_lhs => rw [foldFromN, if_neg (by scalar_tac), dif_pos lta]
      rw [i3_post, next_a_post, t_post]
    have step_b : foldFromN law pb.val acc_b i.val e.val =
        foldFromN law pb.val next_b i3.val e.val := by
      conv_lhs => rw [foldFromN, if_neg (by scalar_tac), dif_pos ltb]
      rw [i3_post, next_b_post, t1_post]
  all_goals first
    | (rename_i ho; subst ho; rw [step_a, step_b]; simpa using o_post)
    | skip
  all_goals
    rename_i ho
    subst ho
    rename_i t2
    rcases t2 with ⟨fa, fb, found⟩
    simp only at o_post
    obtain ⟨ha, hb, ih1, ih2⟩ := o_post
    change (do let o1 ← either _ found; ok (some (fa, fb, o1))) ⦃ _ ⦄
    step*
    refine ⟨step_a.trans ha, step_b.trans hb, ?_, ?_⟩
  · intro c hc x y
    rw [o1_post] at hc
    cases hc
    obtain ⟨same, inputs⟩ := b_post.mp ‹b = true›
    exact ⟨inputs, by rw [← next_a_post, ← next_b_post]; exact same⟩
  · intro _ _
    simp [o1_post]
  · rw [o1_post]; exact ih1
  · intro differ same
    rw [o1_post]
    apply ih2 _ same
    by_cases inputs : viewF law acc_a = viewF law acc_b ∧ viewF law t = viewF law t1
    · right
      rcases differ with d | d
      · exact absurd inputs.1 d
      · rcases diff_step d with ⟨_, ne⟩ | d
        · exfalso
          apply ne
          rw [List.getElem?_map, List.getElem?_map, List.getElem?_eq_getElem lta,
            List.getElem?_eq_getElem ltb, ← t_post, ← t1_post]
          simp [inputs.2]
        · rw [i3_post]; exact d
    · left
      intro eq
      exact ‹¬b = true› (b_post.mpr ⟨eq, inputs⟩)
termination_by e.val - i.val
decreasing_by all_goals scalar_decr_tac

/-- `walk_bag` bags both lists as `bag_back` does, and finds a collision when the lists differ
from `i` on and the bags agree. -/
@[step] theorem walk_bag.spec (pa pb : Slice D) (i : Std.Usize) (inside : i.val < pa.length)
    (len : pa.length = pb.length) :
    walk_bag H A nodes pa pb i ⦃ r =>
      r.1 = bagBackN law pa.val i.val inside ∧
        r.2.1 = bagBackN law pb.val i.val (lt_of_lt_of_eq inside len) ∧
        (∀ c, r.2.2 = some c → ∀ a b, Collides law a b c) ∧
        (Diff (pa.val.map (viewF law)) (pb.val.map (viewF law)) i.val pa.length →
          viewF law r.1 = viewF law r.2.1 → r.2.2 ≠ none) ⦄ := by
  unfold walk_bag
  step*
  all_goals try (split <;> step*)
  all_goals have ltb : i.val < pb.val.length := lt_of_lt_of_eq inside len
  · have last : i.val + 1 = pa.val.length := by scalar_tac
    refine ⟨by rw [bagBackN, dif_neg (by omega), t_post],
      by rw [bagBackN, dif_neg (by simp only [Slice.length] at len; omega), t1_post],
      by simp, fun d same => ?_⟩
    exfalso
    obtain ⟨k, le, lt, ne⟩ := d
    have : k = i.val := by simp only [Slice.length] at lt; omega
    subst this
    apply ne
    rw [List.getElem?_map, List.getElem?_map, List.getElem?_eq_getElem inside,
      List.getElem?_eq_getElem ltb, ← t_post, ← t1_post]
    simp [same]
  all_goals
    have more : i.val + 1 < pa.val.length := by scalar_tac
    have moreb : i.val + 1 < pb.val.length := by simp only [Slice.length] at len; omega
    refine ⟨by
        rw [da_post, ra_post, t_post]
        conv_rhs => rw [bagBackN, dif_pos more]
        simp [i1_post],
      by
        rw [db_post, rb_post, t1_post]
        conv_rhs => rw [bagBackN, dif_pos moreb]
        simp [i1_post], ?_, ?_⟩
  · intro c hc x y
    rw [o_post] at hc
    cases found with
    | some f => exact ra_post1 c (by simpa using hc) x y
    | none =>
      simp only [Option.some.injEq] at hc
      subst hc
      obtain ⟨same, inputs⟩ := b_post.mp ‹b = true›
      exact ⟨inputs, by rw [← da_post, ← db_post]; exact same⟩
  · intro _ _
    rw [o_post]
    cases found <;> simp
  · intro c hc
    rw [o_post] at hc
    cases found with
    | some f => exact ra_post1 c (by simpa using hc)
    | none => simp at hc
  · intro d same
    rw [o_post]
    by_cases inputs : viewF law t = viewF law t1 ∧ viewF law ra = viewF law rb
    · rcases diff_step d with ⟨_, ne⟩ | d
      · exfalso
        apply ne
        rw [List.getElem?_map, List.getElem?_map, List.getElem?_eq_getElem inside,
          List.getElem?_eq_getElem ltb, ← t_post, ← t1_post]
        simp [inputs.1]
      · have := ra_post2 (by rw [i1_post]; exact d) inputs.2
        cases found <;> simp_all
    · exact absurd (b_post.mpr ⟨same, inputs⟩) ‹¬b = true›
termination_by pa.length - i.val
decreasing_by all_goals scalar_decr_tac

omit law in
theorem ne_split {β : Type _} (f : D → β) {pa pb : List D} (len : pa.length = pb.length)
    (h0 : 0 < pa.length) (ne : pa.map f ≠ pb.map f) (m : Nat) :
    f pa[0] ≠ f (pb[0]'(len ▸ h0)) ∨ Diff (pa.map f) (pb.map f) 1 m ∨
      Diff (pa.map f) (pb.map f) m pa.length := by
  have lenm : (pa.map f).length = (pb.map f).length := by simpa using len
  rcases diff_step (diff_of_ne lenm ne) with ⟨_, d⟩ | d
  · left
    intro eq
    apply d
    rw [List.getElem?_map, List.getElem?_map, List.getElem?_eq_getElem h0,
      List.getElem?_eq_getElem (len ▸ h0)]
    simp [eq]
  · right
    have := diff_split d m
    rwa [List.length_map] at this

omit law in
/-- A prefix of `toFold` peaks, at least one. -/
def preOf (toFold : Nat) : Nat := if toFold = 0 then 1 else toFold

omit law in
theorem pre_zero {t : Std.Usize} (h : t = 0#usize) : preOf t.val = 1 := by
  simp [preOf, h]

omit law in
theorem pre_pos {t : Std.Usize} (h : ¬t = 0#usize) : preOf t.val = t.val := by
  have : t.val ≠ 0 := fun e => h (UScalar.eq_of_val_eq (by simpa using e))
  simp [preOf, this]

theorem foldPeaksN_fwd (l : List D) (toFold : Nat) (ne : 0 < l.length)
    (fits : preOf toFold ≤ l.length) (fwd : backwardF law = false) :
    foldPeaksN law l toFold = foldFromN law l l[0] 1 l.length := by
  have : l ≠ [] := List.ne_nil_of_length_pos ne
  unfold foldPeaksN preOf at *
  simp [this, fwd, Nat.not_lt.mpr fits]

theorem foldPeaksN_bwd (l : List D) (toFold : Nat) (ne : 0 < l.length)
    (fits : preOf toFold ≤ l.length) (bwd : backwardF law = true) :
    foldPeaksN law l toFold =
      match foldFromN law l l[0] 1 (preOf toFold) with
      | none => none
      | some acc =>
        if h : preOf toFold < l.length then some (foldF law acc (bagBackN law l (preOf toFold) h))
        else some acc := by
  have : l ≠ [] := List.ne_nil_of_length_pos ne
  unfold foldPeaksN preOf at *
  simp [this, bwd, Nat.not_lt.mpr fits]

/-- `walk_peaks` folds two peak lists of equal length as `fold_peaks` does, when it folds
both, and finds a collision when the lists differ and the results agree. -/
theorem walk_peaks.spec (toFold : Std.Usize) (pa pb : Slice D) (fa fb : D)
    (len : pa.length = pb.length)
    (ha : foldPeaksN law pa.val toFold.val = some fa)
    (hb : foldPeaksN law pb.val toFold.val = some fb) :
    walk_peaks H A nodes toFold pa pb ⦃ r => ∃ found, r = some (fa, fb, found) ∧
      (∀ c, found = some c → ∀ a b, Collides law a b c) ∧
      (pa.val.map (viewF law) ≠ pb.val.map (viewF law) → viewF law fa = viewF law fb →
        found ≠ none) ⦄ := by
  have ne : 0 < pa.val.length := by
    rcases Nat.eq_zero_or_pos pa.val.length with h | h
    · rw [List.length_eq_zero_iff.mp h] at ha; simp [foldPeaksN] at ha
    · exact h
  have neb : 0 < pb.val.length := by simp only [Slice.length] at len; omega
  have fits : preOf toFold.val ≤ pa.val.length := by
    by_contra h
    unfold foldPeaksN at ha
    simp [List.ne_nil_of_length_pos ne, preOf] at ha h
    split at ha <;> simp_all <;> omega
  unfold walk_peaks
  step*
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals have hl : pa.len.val = pa.val.length := by simp
  all_goals have fitsb : preOf toFold.val ≤ pb.val.length := le_of_le_of_eq fits len
  -- Branches that contradict the preconditions.
  all_goals first
    | (exfalso; simp_all; done)
    | (exfalso; simp only [Slice.length] at len; simp_all; done)
    | (exfalso
       first
         | rw [pre_zero ‹toFold = 0#usize›] at fits
         | rw [pre_pos ‹¬toFold = 0#usize›] at fits
       scalar_tac)
    | skip
  -- Forward bagging: `walk_fold` over the whole lists.
  all_goals first
    | (have fwd : backwardF law = false := by rw [← b1_post]; simpa using ‹¬b1 = true›
       rw [foldPeaksN_fwd law _ _ ne fits fwd] at ha
       rw [foldPeaksN_fwd law _ _ neb fitsb fwd, ← (show pa.val.length = pb.val.length from len)]
         at hb
       subst t_post t1_post
       rw [hl] at r_post
       rcases r with _ | ⟨fa', fb', found⟩
       · simp only at r_post
         rcases r_post with h | h
         · rw [ha] at h; simp at h
         · rw [hb] at h; simp at h
       · simp only at r_post
         obtain ⟨h1, h2, h3, h4⟩ := r_post
         rw [ha] at h1
         rw [hb] at h2
         simp only [Option.some.injEq] at h1 h2
         subst h1 h2
         refine ⟨found, rfl, h3, fun differ same => h4 ?_ same⟩
         rcases ne_split (viewF law) len ne differ pa.val.length with d | d | ⟨k, le, lt, -⟩
         · exact Or.inl d
         · exact Or.inr d
         · omega)
    | skip
  -- Backward bagging: rewrite the models for this branch's prefix.
  all_goals
    have bwd : backwardF law = true := by rw [← b1_post]; exact ‹b1 = true›
    rw [foldPeaksN_bwd law _ _ ne fits bwd] at ha
    rw [foldPeaksN_bwd law _ _ neb fitsb bwd] at hb
    first
      | rw [pre_zero ‹toFold = 0#usize›] at ha hb fits
      | rw [pre_pos ‹¬toFold = 0#usize›] at ha hb fits
    subst t_post t1_post
  -- The prefix fold fails: impossible, since `fold_peaks` succeeded.
  all_goals first
    | (subst ‹o = none›
       simp only at o_post
       rcases o_post with h | h
       · rw [h] at ha; simp at ha
       · rw [h] at hb; simp at hb)
    | skip
  all_goals
    subst ‹o = some result›
    rcases result with ⟨aa, ab, pf⟩
    simp only at o_post
    obtain ⟨h1, h2, ih1, ih2⟩ := o_post
    rw [h1] at ha
    rw [h2] at hb
    simp only at ha hb
  -- The prefix covers every peak.
  all_goals first
    | (rw [dif_neg (by scalar_tac)] at ha hb
       simp only [Option.some.injEq] at ha hb
       subst ha hb
       change (ok (some (aa, ab, pf)) : Result _) ⦃ _ ⦄
       rw [Std.WP.spec_ok]
       refine ⟨pf, rfl, ih1, fun differ same => ih2 ?_ same⟩
       rcases ne_split (viewF law) len ne differ pa.val.length with d | d | ⟨k, le, lt, -⟩
       · exact Or.inl d
       · exact Or.inr ⟨d.choose, d.choose_spec.1, by have := d.choose_spec.2.1; scalar_tac,
           d.choose_spec.2.2⟩
       · omega)
    | skip
  all_goals
    have inside : (preOf toFold.val) < pa.val.length := by
      first
        | rw [pre_zero ‹toFold = 0#usize›]; scalar_tac
        | rw [pre_pos ‹¬toFold = 0#usize›]; scalar_tac
    step*
  all_goals (split <;> step*)
  all_goals
    rw [dif_pos (by scalar_tac)] at ha hb
    simp only [Option.some.injEq] at ha hb
    rw [← ba_post, ← da_post] at ha
    rw [← bb_post, ← db_post] at hb
    subst ha hb
    refine ⟨o2, rfl, ?_, ?_⟩
  -- Every collision the walk returns is real.
  all_goals first
    | (intro c hc x y
       rw [o2_post] at hc
       cases pf with
       | some f => exact ih1 c (by simpa using hc) x y
       | none =>
         simp only at hc
         rw [o1_post] at hc
         cases bag_found with
         | some g => exact ba_post1 c (by simpa using hc) x y
         | none =>
           simp only at hc
           first
             | (simp at hc; done)
             | (simp only [Option.some.injEq] at hc
                subst hc
                obtain ⟨same, inputs⟩ := b2_post.mp ‹b2 = true›
                exact ⟨inputs, by rw [← da_post, ← db_post]; exact same⟩))
    | skip
  -- Different peak lists with equal results give a collision.
  all_goals
    intro differ same
    rw [o2_post]
    cases pf with
    | some f => simp
    | none =>
      simp only
      rw [o1_post]
      cases bag_found with
      | some g => simp
      | none =>
        simp only
        by_cases inputs : viewF law aa = viewF law ab ∧ viewF law ba = viewF law bb
        · exfalso
          first
            | (rcases ne_split (viewF law) len ne differ 1 with d | d | d
               · exact ih2 (Or.inl d) inputs.1 rfl
               · exact ih2 (Or.inr d) inputs.1 rfl
               · exact ba_post2 d inputs.2 rfl)
            | (rcases ne_split (viewF law) len ne differ toFold.val with d | d | d
               · exact ih2 (Or.inl d) inputs.1 rfl
               · exact ih2 (Or.inr d) inputs.1 rfl
               · exact ba_post2 d inputs.2 rfl)
        · first
            | exact absurd (b2_post.mpr ⟨same, inputs⟩) ‹¬b2 = true›
            | simp

end Walks

section RootDigest

variable (law : Lawful H A nodes)

/-- A single-element proof of `e` at `location`, with `n` leaves, `i` inactive peaks and
`digests`, gives `root`. -/
def Accepts (n : Std.U64) (i : Std.Usize) (location : Std.U64) (e : Slice Std.U8)
    (digests : Slice D) (root : D) : Prop :=
  ∃ l peak folded, layoutF law n i location = some l ∧ Opens law l location e digests peak ∧
    foldPeaksN law (peakListN l digests.val peak) l.to_fold.val = some folded ∧
    root = commitF law n i folded

include law

/-- Production's `root_digest` accepts only as `Accepts` describes. -/
@[step] theorem root_digest.spec (n : Std.U64) (i : Std.Usize) (location : Std.U64)
    (e : Slice Std.U8) (digests : Slice D) (room : digests.length < Usize.max) :
    element.root_digest H nodes n i location e digests ⦃ r =>
      ∀ root, r = .Ok root → Accepts law n i location e digests root ⦄ := by
  unfold element.root_digest
  step*
  intro root hroot
  simp only [core.result.Result.Ok.injEq] at hroot
  subst hroot
  subst ‹r = core.result.Result.Ok peaks›
  obtain ⟨peak, opens, hp⟩ := r_post
  refine ⟨layout, peak, folded, o_post.symm.trans ‹o = some layout›, opens, ?_, t_post⟩
  rw [← ‹o1 = some folded›, o1_post]
  simp [alloc.vec.Vec.deref, hp]

end RootDigest

section Extract

variable (law : Lawful H A nodes)

theorem accepts_at {n : Std.U64} {i : Std.Usize} {location : Std.U64} {e : Slice Std.U8}
    {digests : Slice D} {root : D} (acc : Accepts law n i location e digests root)
    {l : element.Layout} (hl : layoutF law n i location = some l) :
    ∃ peak folded, Opens law l location e digests peak ∧
      foldPeaksN law (peakListN l digests.val peak) l.to_fold.val = some folded ∧
      root = commitF law n i folded := by
  obtain ⟨l', peak, folded, hl', op, hf, hr⟩ := acc
  rw [hl] at hl'
  cases hl'
  exact ⟨peak, folded, op, hf, hr⟩

theorem opens_unique {l : element.Layout} {location : Std.U64} {e : Slice Std.U8}
    {digests : Slice D} {p q : D} (hp : Opens law l location e digests p)
    (hq : Opens law l location e digests q) : p = q := by
  have := hp.2.2.2.2.symm.trans hq.2.2.2.2
  simp only [Option.some.injEq, Prod.mk.injEq] at this
  exact this.1

theorem accepts_root {n : Std.U64} {i : Std.Usize} {location : Std.U64} {e : Slice Std.U8}
    {digests : Slice D} {root : D} (acc : Accepts law n i location e digests root)
    {l : element.Layout} (hl : layoutF law n i location = some l) (peaks : alloc.vec.Vec D)
    (hpk : ∃ peak, Opens law l location e digests peak ∧
      peaks.val = peakListN l digests.val peak)
    {folded : D} (hf : foldPeaksN law (alloc.vec.Vec.deref peaks).val l.to_fold.val = some folded) :
    root = commitF law n i folded := by
  obtain ⟨peak, folded', op, hf', hr⟩ := accepts_at law acc hl
  obtain ⟨peak', op', hp⟩ := hpk
  have := opens_unique law op op'
  subst this
  have : (alloc.vec.Vec.deref peaks).val = peaks.val := by simp [alloc.vec.Vec.deref]
  rw [this, hp, hf'] at hf
  simp only [Option.some.injEq] at hf
  rw [hr, hf]

theorem accepts_fold {n : Std.U64} {i : Std.Usize} {location : Std.U64} {e : Slice Std.U8}
    {digests : Slice D} {root : D} (acc : Accepts law n i location e digests root)
    {l : element.Layout} (hl : layoutF law n i location = some l) (peaks : alloc.vec.Vec D)
    (hpk : ∃ peak, Opens law l location e digests peak ∧
      peaks.val = peakListN l digests.val peak) :
    ∃ folded, foldPeaksN law (alloc.vec.Vec.deref peaks).val l.to_fold.val = some folded := by
  obtain ⟨peak, folded', op, hf', _⟩ := accepts_at law acc hl
  obtain ⟨peak', op', hp⟩ := hpk
  have := opens_unique law op op'
  subst this
  have deref : (alloc.vec.Vec.deref peaks).val = peaks.val := by simp [alloc.vec.Vec.deref]
  exact ⟨folded', by rw [deref, hp, hf']⟩

omit law in
theorem peakListN_at (l : element.Layout) (digests : List D) (peak : D)
    (fits : l.before.val ≤ digests.length) :
    (peakListN l digests peak)[l.before.val]? = some peak := by
  simp [peakListN, List.getElem?_append_right, List.length_take, Nat.min_eq_left fits]

omit law in
theorem peakListN_length (l : element.Layout) (digests : List D) (peak : D)
    (fits : l.before.val + l.after.val ≤ digests.length) :
    (peakListN l digests peak).length = l.before.val + 1 + l.after.val := by
  simp [peakListN, List.length_take, List.length_drop]
  omega

include law

attribute [local step] same.spec

/-- `extract_root` returns only real collisions, and finds one for two proofs of different
elements that are accepted with the same root. -/
@[step] theorem extract_root.spec (location : Std.U64) (a : Slice Std.U8) (na : Std.U64)
    (ia : Std.Usize) (da : Slice D) (b : Slice Std.U8) (nb : Std.U64) (ib : Std.Usize)
    (db : Slice D) (rooma : da.length < Usize.max) (roomb : db.length < Usize.max) :
    extract_root H A nodes location a na ia da b nb ib db ⦃ r =>
      (a ≠ b ∨ na ≠ nb ∨ ia ≠ ib) → ∀ ra rb, Accepts law na ia location a da ra →
        Accepts law nb ib location b db rb → viewF law ra = viewF law rb →
        ∃ c, r = some c ∧ Collides law a b c ⦄ := by
  unfold extract_root
  step*
  all_goals try intro differ root_a root_b acca accb same_root
  -- Branches where a proof that `Accepts` would have been rejected.
  all_goals first
    | (exfalso
       obtain ⟨l, _, _, hl, _⟩ := acca
       rw [← o_post, ‹o = none›] at hl
       cases hl)
    | (exfalso
       obtain ⟨l, _, _, hl, _⟩ := accb
       rw [← o1_post, ‹o1 = none›] at hl
       cases hl)
    | (exfalso
       obtain ⟨peak, _, op, _⟩ := accepts_at law acca (o_post.symm.trans ‹o = some layout›)
       rw [‹r = _›] at r_post
       exact r_post peak op)
    | (exfalso
       obtain ⟨peak, _, op, _⟩ := accepts_at law accb (o1_post.symm.trans ‹o1 = some layout1›)
       rw [‹r1 = _›] at r1_post
       exact r1_post peak op)
    | (exfalso
       rw [‹r = _›] at r_post
       obtain ⟨f, hf⟩ := accepts_fold law acca (o_post.symm.trans ‹o = some layout›) peaks r_post
       rw [← o2_post, ‹o2 = none›] at hf
       cases hf)
    | (exfalso
       rw [‹r1 = _›] at r1_post
       obtain ⟨f, hf⟩ := accepts_fold law accb (o1_post.symm.trans ‹o1 = some layout1›) peaks1
         r1_post
       rw [← o3_post, ‹o3 = none›] at hf
       cases hf)
    | skip
  -- Different leaf counts, boundaries or folds: the commitments collide.
  all_goals try subst ‹na = nb›
  all_goals try subst ‹ia = ib›
  all_goals first
    | (rw [‹r = _›] at r_post
       rw [‹r1 = _›] at r1_post
       have ra := accepts_root law acca (o_post.symm.trans ‹o = some layout›) peaks r_post
         (o2_post.symm.trans ‹o2 = some folded›)
       have rb := accepts_root law accb (o1_post.symm.trans ‹o1 = some layout1›) peaks1 r1_post
         (o3_post.symm.trans ‹o3 = some folded1›)
       refine ⟨_, rfl, ?_, by rw [← ra, ← rb]; exact same_root⟩
       simp_all)
    | skip
  -- The same leaf count and boundary: the same layout, so the peak lists line up.
  rw [‹r = _›] at r_post
  rw [‹r1 = _›] at r1_post
  have same_layout : layout1 = layout := by
    have := (o1_post.symm.trans ‹o1 = some layout1›).symm.trans
      (o_post.symm.trans ‹o = some layout›)
    simpa using this
  subst same_layout
  have same_fold : viewF law folded = viewF law folded1 := b1_post.mp ‹b1 = true›
  obtain ⟨peak_a, opa, hpa⟩ := r_post
  obtain ⟨peak_b, opb, hpb⟩ := r1_post
  have deref_a : (alloc.vec.Vec.deref peaks).val = peaks.val := by simp [alloc.vec.Vec.deref]
  have deref_b : (alloc.vec.Vec.deref peaks1).val = peaks1.val := by simp [alloc.vec.Vec.deref]
  have len : (alloc.vec.Vec.deref peaks).length = (alloc.vec.Vec.deref peaks1).length := by
    simp only [Slice.length, deref_a, deref_b, hpa, hpb]
    rw [peakListN_length _ _ _ opa.2.2.2.1, peakListN_length _ _ _ opb.2.2.2.1]
  have W := walk_peaks.spec law layout1.to_fold (alloc.vec.Vec.deref peaks)
    (alloc.vec.Vec.deref peaks1) folded folded1 len (o2_post.symm.trans ‹o2 = some folded›)
    (o3_post.symm.trans ‹o3 = some folded1›)
  obtain ⟨w, hw, found, rfl, coll, needs⟩ := spec_exists W
  rw [hw]
  simp only [bind_ok]
  cases found with
  | some c =>
    change (ok (some c) : Result _) ⦃ _ ⦄
    rw [Std.WP.spec_ok]
    intro _ _ _ _ _ _
    exact ⟨c, rfl, coll c rfl a b⟩
  | none =>
    -- No fold collides, so the peak lists and the opened peaks agree.
    have lists : (alloc.vec.Vec.deref peaks).val.map (viewF law) =
        (alloc.vec.Vec.deref peaks1).val.map (viewF law) := by
      by_contra h
      exact needs h same_fold rfl
    rw [deref_a, deref_b, hpa, hpb] at lists
    have peaks_eq : viewF law peak_a = viewF law peak_b := by
      have := congrArg (fun l => l[layout1.before.val]?) lists
      simp only [List.getElem?_map] at this
      rw [peakListN_at _ _ _ (by have := opa.2.2.2.1; simp only [Slice.length] at this; omega),
        peakListN_at _ _ _ (by have := opb.2.2.2.1; simp only [Slice.length] at this; omega)]
        at this
      simpa using this
    change (do
      let cursor ← layout1.before + layout1.after
      let i ← location - layout1.start
      let o6 ← walk H A nodes layout1.position layout1.height i a da cursor b db cursor
      match o6 with
        | none => ok none
        | some t1 => let (_, _, _, _, found) := t1; ok found) ⦃ _ ⦄
    obtain ⟨hh, hs, ho, hf, hra⟩ := opa
    obtain ⟨_, _, _, hfb, hrb⟩ := opb
    step*
    all_goals first
      | (intro _ _ _ _ _ _
         rw [← i_post, ← cursor_post] at hra hrb
         rcases o6_post with h | h
         · rw [h] at hra; cases hra
         · rw [h] at hrb; cases hrb)
      | skip
    rename_i ho
    subst ho
    rcases t1 with ⟨da', ca', db', cb', found⟩
    change (ok found : Result _) ⦃ _ ⦄
    rw [Std.WP.spec_ok]
    intro differ _ _ _ _ _
    replace differ : a ≠ b := by simpa using differ
    simp only at o6_post
    obtain ⟨ha, hb, coll', needs'⟩ := o6_post
    rw [← i_post, ← cursor_post, ha] at hra
    rw [← i_post, ← cursor_post, hb] at hrb
    simp only [Option.some.injEq, Prod.mk.injEq] at hra hrb
    cases h : found with
    | none => exact absurd h (needs' differ (by rw [hra.1, hrb.1]; exact peaks_eq))
    | some c => exact ⟨c, rfl, coll' c h⟩

/-- `extract_commit` finds the collision in the commitment to the size for two proofs, at any
locations, that claim different sizes and are accepted with roots of the same bytes. -/
@[step] theorem extract_commit.spec (la : Std.U64) (a : Slice Std.U8) (na : Std.U64)
    (ia : Std.Usize) (da : Slice D) (lb : Std.U64) (b : Slice Std.U8) (nb : Std.U64)
    (ib : Std.Usize) (db : Slice D) (rooma : da.length < Usize.max)
    (roomb : db.length < Usize.max) :
    extract_commit H nodes la a na ia da lb b nb ib db ⦃ r =>
      (na ≠ nb ∨ ia ≠ ib) → ∀ ra rb, Accepts law na ia la a da ra →
        Accepts law nb ib lb b db rb → viewF law ra = viewF law rb →
        ∃ c, r = some c ∧ Collides law a b c ⦄ := by
  unfold extract_commit
  step*
  all_goals try intro differ root_a root_b acca accb same_root
  -- Branches where a proof that `Accepts` would have been rejected.
  all_goals first
    | (exfalso
       obtain ⟨l, _, _, hl, _⟩ := acca
       rw [← o_post, ‹o = none›] at hl
       cases hl)
    | (exfalso
       obtain ⟨l, _, _, hl, _⟩ := accb
       rw [← o1_post, ‹o1 = none›] at hl
       cases hl)
    | (exfalso
       obtain ⟨peak, _, op, _⟩ := accepts_at law acca (o_post.symm.trans ‹o = some layout›)
       rw [‹r = _›] at r_post
       exact r_post peak op)
    | (exfalso
       obtain ⟨peak, _, op, _⟩ := accepts_at law accb (o1_post.symm.trans ‹o1 = some layout1›)
       rw [‹r1 = _›] at r1_post
       exact r1_post peak op)
    | (exfalso
       rw [‹r = _›] at r_post
       obtain ⟨f, hf⟩ := accepts_fold law acca (o_post.symm.trans ‹o = some layout›) peaks r_post
       rw [← o2_post, ‹o2 = none›] at hf
       cases hf)
    | (exfalso
       rw [‹r1 = _›] at r1_post
       obtain ⟨f, hf⟩ := accepts_fold law accb (o1_post.symm.trans ‹o1 = some layout1›) peaks1
         r1_post
       rw [← o3_post, ‹o3 = none›] at hf
       cases hf)
    | skip
  -- The same size: excluded by `differ`.
  all_goals first
    | (exfalso; simp_all; done)
    | skip
  -- Different sizes: the commitments collide.
  all_goals try subst ‹na = nb›
  all_goals
    rw [‹r = _›] at r_post
    rw [‹r1 = _›] at r1_post
    have ra := accepts_root law acca (o_post.symm.trans ‹o = some layout›) peaks r_post
      (o2_post.symm.trans ‹o2 = some folded›)
    have rb := accepts_root law accb (o1_post.symm.trans ‹o1 = some layout1›) peaks1 r1_post
      (o3_post.symm.trans ‹o3 = some folded1›)
    refine ⟨_, rfl, ?_, by rw [← ra, ← rb]; exact same_root⟩
    simp_all

end Extract

end commonware_verification_merkle.spec
