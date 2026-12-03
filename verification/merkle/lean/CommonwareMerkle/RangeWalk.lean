module

public import CommonwareMerkle.Range

/-! # Walking two range proofs to a location both open -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

/-! ## Walking two range proofs to the location both open -/

omit law ae in
@[step] theorem walk_range_lowest.spec (found : Option (Collision D)) (here : Bool)
    (p : Std.U64) (la ra lb rb : D) :
    lowest (walk_range.closure.Insts.CoreOpsFunctionFnOnceTupleCollision H AE A) found here
      (p, la, ra, lb, rb) ⦃ r =>
      r = match found with
        | some c => some c
        | none => if here then some (Collision.Node p la ra lb rb) else none ⦄ := by
  unfold lowest
  cases found <;> cases here <;>
    simp [walk_range.closure.Insts.CoreOpsFunctionFnOnceTupleCollision,
      walk_range.closure.Insts.CoreOpsFunctionFnOnceTupleCollision.call_once]

omit law ae in
@[step] theorem walk_range_lowest_1.spec (found : Option (Collision D)) (here : Bool)
    (p : Std.U64) (la ra lb rb : D) :
    lowest (walk_range.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision H AE A) found here
      (p, la, ra, lb, rb) ⦃ r =>
      r = match found with
        | some c => some c
        | none => if here then some (Collision.Node p la ra lb rb) else none ⦄ := by
  unfold lowest
  cases found <;> cases here <;>
    simp [walk_range.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision,
      walk_range.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision.call_once]

set_option maxHeartbeats 4000000 in
include law ae in
/-- `walk_range` rebuilds both proofs' subtree as `rebuildN` does, and finds a collision when
the elements at `location` differ and the digests agree. -/
@[step] theorem walk_range.spec (p : Std.U64) (height : Std.U32) (first location : Std.U64)
    (a b : range.Inputs E D) (ca cb : Std.Usize)
    (inside : first.val ≤ location.val ∧ location.val < first.val + 2 ^ height.val)
    (ina : a.start.val ≤ location.val ∧ location.val < a.end.val ∧
      location.val - a.start.val < a.elements.length)
    (inb : b.start.val ≤ location.val ∧ location.val < b.end.val ∧
      location.val - b.start.val < b.elements.length) :
    walk_range H AE A nodes p height first location a ca b cb ⦃ r =>
      match r with
      | none => rebuildN law ae a.start.val a.end.val a.elements.val a.siblings.val p height.val
          first.val ca.val = none ∨
        rebuildN law ae b.start.val b.end.val b.elements.val b.siblings.val p height.val
          first.val cb.val = none
      | some (da, ca', db, cb', found) =>
        rebuildN law ae a.start.val a.end.val a.elements.val a.siblings.val p height.val
          first.val ca.val = some (da, ca'.val) ∧
        rebuildN law ae b.start.val b.end.val b.elements.val b.siblings.val p height.val
          first.val cb.val = some (db, cb'.val) ∧
        (∀ c, found = some c → Collides law
          (elemF ae (a.elements.val[location.val - a.start.val]'ina.2.2))
          (elemF ae (b.elements.val[location.val - b.start.val]'inb.2.2)) c) ∧
        (elemF ae (a.elements.val[location.val - a.start.val]'ina.2.2) ≠
          elemF ae (b.elements.val[location.val - b.start.val]'inb.2.2) →
          viewF law da = viewF law db → found ≠ none) ⦄ := by
  unfold walk_range
  step*
  all_goals try rcases result with ⟨r1, r2, r3, r4, r5⟩
  all_goals try rcases result with ⟨la, ca1⟩
  all_goals try simp only
  all_goals try step*
  all_goals try rcases result with ⟨r1, r2, r3, r4, r5⟩
  all_goals try rcases result1 with ⟨ra, ca2⟩
  all_goals try rcases result1 with ⟨lb, cb1⟩
  all_goals try simp only
  all_goals try step*
  all_goals try rcases result2 with ⟨ra, ca2, rb, cb2, found⟩
  all_goals try rcases result2 with ⟨rb, cb2⟩
  all_goals try simp only
  all_goals try step*
  all_goals first
    | ((try simp only [u64_max_val, u64_rmax] at *)
       (try have := pow_halves ‹1 ≤ _› ‹_ = _ - 1›)
       scalar_tac; done)
    | skip
  all_goals
    have hla := cast_len_u64 a.elements
    have hlb := cast_len_u64 b.elements
  -- Impossible leaf branches, and index bounds.
  all_goals first
    | (exfalso; scalar_tac; done)
    | (have := cast_usize_val a.elements i (by scalar_tac); scalar_tac; done)
    | (have := cast_usize_val b.elements i3 (by scalar_tac); scalar_tac; done)
    | skip
  -- Too high.
  all_goals first
    | (left; rw [rebuildN, if_pos (by scalar_tac)]; done)
    | skip
  -- The results of the inner calls, as options.
  all_goals try subst ‹_ = core.result.Result.Err _›
  all_goals try subst ‹_ = core.result.Result.Err _›
  all_goals try subst ‹_ = core.result.Result.Ok _›
  all_goals try subst ‹_ = core.result.Result.Ok _›
  all_goals try simp only [okOf] at *
  -- A node: rebuild both proofs from the children.
  all_goals try (
    have hh : height.val - 1 = i.val := by scalar_tac
    have hc : childrenN law p height.val = (left, right) := by rw [childrenN_eq, left_post]
    have hn0 : height.val ≠ 0 := by scalar_tac
    rw [rebuildN_cover law ae _ _ _ _ _ _ _ _ location.val (by scalar_tac) ina.1 ina.2.1 inside.1
        inside.2,
      rebuildN_cover law ae _ _ _ _ _ _ _ _ location.val (by scalar_tac) inb.1 inb.2.1 inside.1
        inside.2]
    simp only [if_neg hn0, hc, hh]
    first
      | (have hg : U64.max - first.val < 2 ^ i.val := by
           rw [← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac
         simp [hg]; done)
      | (have hg : ¬U64.max - first.val < 2 ^ i.val := by
           rw [← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac
         simp only [hg, if_false])
    try rw [show first.val + 2 ^ i.val = i3.val by scalar_tac])
  all_goals try subst ‹o = _›
  all_goals try simp only at o_post
  all_goals try simp only [← r_post]
  all_goals try simp only [← r1_post]
  all_goals first
    | (rcases o_post with h | h <;> simp [h]; done)
    | (simp; done)
    | skip
  all_goals try obtain ⟨ha, hb, ih1, ih2⟩ := o_post
  all_goals try simp only [ha, hb]
  all_goals try simp only [← r_post]
  all_goals try simp only [← r1_post]
  all_goals first
    | (subst found1_post da_post db_post
       exact ⟨by simp, by simp, found_step law _ _ r5 p _ _ _ _ _ _ ih1 ih2 (fun h => h.1) b1
         (by simpa using b1_post)⟩)
    | (subst found1_post da_post db_post
       exact ⟨by simp, by simp, found_step law _ _ found p _ _ _ _ _ _ ih1 ih2 (fun h => h.2) b1
         (by simpa using b1_post)⟩)
    | skip
  -- A leaf: the element at the location.
  all_goals try (
    subst ‹height = 0#u32›
    have hfl : first.val = location.val := by simp at inside; omega
    have hi6 := cast_usize_val a.elements i (by scalar_tac)
    have hi7 := cast_usize_val b.elements i3 (by scalar_tac)
    have ea_eq : ea = elemF ae (a.elements.val[location.val - a.start.val]'ina.2.2) := by
      rw [ea_post, t_post]; congr 1; simp [i6_post, hi6, i_post]
    have eb_eq : eb = elemF ae (b.elements.val[location.val - b.start.val]'inb.2.2) := by
      rw [eb_post, t1_post]; congr 1; simp [i7_post, hi7, i3_post]
    rw [rebuildN_cover law ae _ _ _ _ _ _ _ _ location.val (by simp) ina.1 ina.2.1 inside.1
        inside.2,
      rebuildN_cover law ae _ _ _ _ _ _ _ _ location.val (by simp) inb.1 inb.2.1 inside.1
        inside.2]
    rw [if_pos (by simp), if_pos (by simp)]
    simp only [hfl]
    rw [dif_pos ina.2.2, dif_pos inb.2.2, ← ea_eq, ← eb_eq, ← da_post, ← db_post]
    refine ⟨rfl, rfl, fun c hc => ?_, fun hne hv => ?_⟩
    · first
        | (simp at hc; done)
        | (simp only [Option.some.injEq] at hc; subst hc
           exact ⟨fun h => ‹¬b1 = true› (b1_post.mpr h),
             by rw [← da_post, ← db_post]; exact b2_post.mp ‹_›⟩)
    · first
        | exact absurd (b1_post.mp ‹_›) hne
        | exact absurd (b2_post.mpr hv) ‹_›
        | simp)
  all_goals simp
termination_by height.val
decreasing_by all_goals scalar_decr_tac

end commonware_verification_merkle.spec
