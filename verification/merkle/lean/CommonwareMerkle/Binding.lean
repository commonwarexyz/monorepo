module

public import CommonwareMerkle.Peak

/-! # Two accepted openings of different elements give a collision

Specs of `bytes_eq`, `lowest`, `walk`, `extract` and `is_collision` from
`storage/src/merkle/proof/spec.rs`. Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

/-- `bytes_eq_loop` from index `i` decides equality, given equal lengths and equal prefixes. -/
theorem bytes_eq_loop.spec (a b : Slice Std.U8) (i : Std.Usize) (len : a.length = b.length)
    (le : i.val ≤ a.length) (prefix_eq : a.val.take i.val = b.val.take i.val) :
    bytes_eq_loop a b i ⦃ r => (r = true ↔ a = b) ⦄ := by
  unfold bytes_eq_loop
  step*
  · have same : i2 = i3 := UScalar.eq_of_val_eq (by simpa using ‹¬(i2 != i3) = true›)
    have lt : i.val < a.val.length := by scalar_tac
    have ltb : i.val < b.val.length := by scalar_tac
    rw [i4_post, List.take_add_one, List.take_add_one, prefix_eq]
    simp [List.getElem?_eq_getElem lt, List.getElem?_eq_getElem ltb, ← i2_post, ← i3_post,
      same]
  · have done : a.length ≤ i.val := by scalar_tac
    have done' : b.val.length ≤ i.val := by scalar_tac
    rw [List.take_of_length_le done, List.take_of_length_le done'] at prefix_eq
    simp only [true_iff]
    exact Slice.ext a b prefix_eq
termination_by a.length - i.val
decreasing_by scalar_decr_tac

/-- `bytes_eq` decides equality. -/
@[step] theorem bytes_eq.spec (a b : Slice Std.U8) :
    bytes_eq a b ⦃ r => (r = true ↔ a = b) ⦄ := by
  unfold bytes_eq
  simp only []
  split
  · rename_i differ
    simp only [Std.WP.spec_ok, Bool.false_eq_true, false_iff]
    rintro rfl
    simp at differ
  · rename_i same
    exact bytes_eq_loop.spec a b 0#usize (by have := UScalar.eq_of_val_eq (by simpa using same : a.len.val = b.len.val); simpa using congrArg UScalar.val this) (by simp) (by simp)

theorem spec_exists {α : Type _} {m : Result α} {P : α → Prop} (h : m ⦃ x => P x ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases m <;> simp_all

section Walk

variable (law : Lawful H A nodes)
include law

theorem same_eq (a b : D) : same A a b = ok (decide (viewF law a = viewF law b)) := by
  obtain ⟨r, hr, hp⟩ := spec_exists (bytes_eq.spec (viewF law a) (viewF law b))
  unfold same
  rw [view_eq law a, view_eq law b]
  simp only [bind_ok, hr]
  cases r <;> simp_all

/-- `same` compares the bytes of two digests. -/
@[step] theorem same.spec (a b : D) :
    same A a b ⦃ r => (r = true ↔ viewF law a = viewF law b) ⦄ := by
  rw [same_eq law]; simp

/-- What a collision of the elements `a` and `b` means for the lawful hash: different inputs
whose digests have the same bytes. Digest inputs differ when their bytes do. -/
def Collides (a b : Slice Std.U8) : Collision D → Prop
  | .Leaf p => a ≠ b ∧ viewF law (leafF law p a) = viewF law (leafF law p b)
  | .Node p w x y z => ¬(viewF law w = viewF law y ∧ viewF law x = viewF law z) ∧
      viewF law (nodeF law p w x) = viewF law (nodeF law p y z)
  | .Fold w x y z => ¬(viewF law w = viewF law y ∧ viewF law x = viewF law z) ∧
      viewF law (foldF law w x) = viewF law (foldF law y z)
  | .Commit n i f m j g => ¬(n = m ∧ i = j ∧ viewF law f = viewF law g) ∧
      viewF law (commitF law n i f) = viewF law (commitF law m j g)

@[step] theorem differs.spec (da db la ra lb rb : D) :
    differs A da db la ra lb rb ⦃ r =>
      (r = true ↔ (viewF law da = viewF law db ∧
        ¬(viewF law la = viewF law lb ∧ viewF law ra = viewF law rb))) ⦄ := by
  unfold differs
  simp only [same_eq law]
  by_cases h1 : viewF law da = viewF law db <;> by_cases h2 : viewF law la = viewF law lb <;>
    by_cases h3 : viewF law ra = viewF law rb <;> simp [h1, h2, h3]

omit law in
@[step] theorem lowest.spec (found : Option (Collision D)) (here : Bool) (p : Std.U64)
    (la ra lb rb : D) :
    lowest (walk.closure.Insts.CoreOpsFunctionFnOnceTupleCollision H A) found here
      (p, la, ra, lb, rb) ⦃ r =>
      r = match found with
        | some c => some c
        | none => if here then some (Collision.Node p la ra lb rb) else none ⦄ := by
  unfold lowest
  cases found <;> cases here <;>
    simp [walk.closure.Insts.CoreOpsFunctionFnOnceTupleCollision,
      walk.closure.Insts.CoreOpsFunctionFnOnceTupleCollision.call_once]

omit law in
@[step] theorem lowest_1.spec (found : Option (Collision D)) (here : Bool) (p : Std.U64)
    (la ra lb rb : D) :
    lowest (walk.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision H A) found here
      (p, la, ra, lb, rb) ⦃ r =>
      r = match found with
        | some c => some c
        | none => if here then some (Collision.Node p la ra lb rb) else none ⦄ := by
  unfold lowest
  cases found <;> cases here <;>
    simp [walk.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision,
      walk.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision.call_once]

/-- One node of the walk: keep the collision found below, or record this node if its inputs
differ while its digests agree. Either way a collision is found when the elements differ and
the digests agree, given that equal child digests on the path below already force one. -/
theorem found_step (a b : Slice Std.U8) (r5 : Option (Collision D)) (p : Std.U64)
    (w x y z u v : D)
    (ih1 : ∀ c, r5 = some c → Collides law a b c)
    (ih2 : a ≠ b → viewF law u = viewF law v → r5 ≠ none)
    (hu : viewF law w = viewF law y ∧ viewF law x = viewF law z → viewF law u = viewF law v)
    (here : Bool)
    (here_post : here = true ↔ (viewF law (nodeF law p w x) = viewF law (nodeF law p y z) ∧
      ¬(viewF law w = viewF law y ∧ viewF law x = viewF law z))) :
    (∀ c, (match r5 with
        | some c => some c
        | none => if here = true then some (Collision.Node p w x y z) else none) = some c →
        Collides law a b c) ∧
      (a ≠ b → viewF law (nodeF law p w x) = viewF law (nodeF law p y z) →
        (match r5 with
          | some c => some c
          | none => if here = true then some (Collision.Node p w x y z) else none) ≠ none) := by
  cases r5 with
  | some c => simpa using ih1
  | none =>
    constructor
    · intro c hc
      by_cases h : here = true
      · simp only [h, ↓reduceIte, Option.some.injEq] at hc
        subst hc
        exact ⟨(here_post.mp h).2, (here_post.mp h).1⟩
      · simp [h] at hc
    · intro differ same
      by_cases inputs : viewF law w = viewF law y ∧ viewF law x = viewF law z
      · exact absurd rfl (ih2 differ (hu inputs))
      · simp [here_post.mpr ⟨same, inputs⟩]

/-- `walk` rebuilds both openings as `reconN` does, and when the elements differ and the digests
agree it has found a collision. -/
@[step] theorem walk.spec (p : Std.U64) (height : Std.U32) (offset : Std.U64)
    (a : Slice Std.U8) (pa : Slice D) (ca : Std.Usize)
    (b : Slice Std.U8) (pb : Slice D) (cb : Std.Usize)
    (bound : height.val < 64) (offb : offset.val < 2 ^ height.val) :
    walk H A nodes p height offset a pa ca b pb cb ⦃ r =>
      match r with
      | none =>
        reconN law a pa.val p height.val offset.val ca.val = none ∨
          reconN law b pb.val p height.val offset.val cb.val = none
      | some (da, ca', db, cb', found) =>
        reconN law a pa.val p height.val offset.val ca.val = some (da, ca'.val) ∧
          reconN law b pb.val p height.val offset.val cb.val = some (db, cb'.val) ∧
          (∀ c, found = some c → Collides law a b c) ∧
          (a ≠ b → viewF law da = viewF law db → found ≠ none) ⦄ := by
  unfold walk
  step*
  all_goals first
    | (have := pow_halves ‹1 ≤ _› ‹_ = _ - 1›; scalar_tac)
    | skip
  all_goals try rcases result with ⟨r1, r2, r3, r4, r5⟩
  all_goals try step*
  all_goals first
    | (subst_vars; simp_all [reconN, Collides]; done)
    | skip
  all_goals
    have hh : height.val = i.val + 1 := by omega
    have hc : childrenN law p (i.val + 1) = (left, right) := by
      rw [← hh, childrenN_eq, left_post]
    clear i_post
    rw [hh]
    simp only [reconN, hc]
    first
      | rw [if_pos (by rw [← half_post]; assumption), if_pos (by rw [← half_post]; assumption)]
      | rw [if_neg (by rw [← half_post]; assumption), if_neg (by rw [← half_post]; assumption)]
    subst_vars
    try simp only at o_post
    try simp only [‹UScalar.val _ = UScalar.val offset - UScalar.val _›, half_post,
      ‹UScalar.val _ = UScalar.val ca + 1›, ‹UScalar.val _ = UScalar.val cb + 1›] at o_post
  all_goals first
    | (rcases o_post with h | h <;> simp [h]; done)
    | skip
  all_goals try obtain ⟨ha, hb, ih1, ih2⟩ := o_post
  all_goals try simp only [ha, hb]
  all_goals first
    | (left; rw [dif_neg (by scalar_tac)]; done)
    | (right; rw [dif_neg (by scalar_tac)]; done)
    | (refine ⟨by rw [dif_pos (by scalar_tac)]; simp [‹UScalar.val _ = UScalar.val r2 + 1›],
        by rw [dif_pos (by scalar_tac)]; simp [‹UScalar.val _ = UScalar.val r4 + 1›],
        found_step law a b r5 p _ _ _ _ r1 r3 ih1 ih2 (fun h => h.1) b1 (by simpa using b1_post)⟩)
    | (refine ⟨by rw [dif_pos (by scalar_tac)], by rw [dif_pos (by scalar_tac)],
        found_step law a b r5 p _ _ _ _ r1 r3 ih1 ih2 (fun h => h.2) b1 (by simpa using b1_post)⟩)
termination_by height.val
decreasing_by all_goals scalar_decr_tac

/-- `extract` returns only real collisions, and finds one when two different elements give the
same digest of a peak through openings that `reconN` accepts in full. -/
@[step] theorem extract.spec (p : Std.U64) (height : Std.U32) (start location : Std.U64)
    (a : Slice Std.U8) (pa : Slice D) (b : Slice Std.U8) (pb : Slice D) :
    extract H A nodes p height start location a pa b pb ⦃ r =>
      (∀ c, r = some c → Collides law a b c) ∧
      (a ≠ b → height.val < 64 → start.val ≤ location.val →
        location.val - start.val < 2 ^ height.val →
        ∀ d e, reconN law a pa.val p height.val (location.val - start.val) 0 = some (d, pa.length) →
          reconN law b pb.val p height.val (location.val - start.val) 0 = some (e, pb.length) →
          viewF law d = viewF law e → r ≠ none) ⦄ := by
  unfold extract
  step*
  · rename_i hs
    subst hs
    rcases t with ⟨t1, t2, t3, t4, t5⟩
    simp only at o_post
    change (ok t5 : Result _) ⦃ _ ⦄
    rw [Std.WP.spec_ok]
    obtain ⟨ha, hb, ih1, ih2⟩ := o_post
    refine ⟨ih1, fun differ _ _ _ d e ra rb same => ?_⟩
    rw [← i_post] at ra rb
    rw [ha] at ra
    rw [hb] at rb
    simp only [Option.some.injEq, Prod.mk.injEq] at ra rb
    exact ih2 differ (by simpa [ra.1, rb.1] using same)

/-- `is_collision` accepts every real collision. -/
@[step] theorem is_collision.spec (a b : Slice Std.U8) (c : Collision D)
    (real : Collides law a b c) :
    is_collision H A nodes a b c ⦃ r => r = true ⦄ := by
  unfold is_collision
  cases c <;> simp only [Collides] at real <;> step*
  all_goals simp_all

end Walk

end commonware_verification_merkle.spec
