module

public import CommonwareMerkle.RangeSide

/-! # Two range proofs that open a location to different elements under one root collide -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

set_option maxHeartbeats 8000000 in
include law ae in
/-- `extract_range` finds a collision for two range proofs that are listed and folded to roots
of the same bytes and open a location to different elements. -/
theorem extract_range.spec (location na nb sa sb : Std.U64) (ia ib : Std.Usize)
    (ea eb : Slice E) (da db : Slice D) (La Lb : range.Listed D)
    (ua ub : alloc.vec.Vec (Std.U64 × D)) (fa fb : D)
    (hla : range.range_list H AE nodes na ia sa (UScalar.cast .U64 ea.len) ea da false
      (alloc.vec.Vec.new (Std.U64 × D)) = ok (.Ok La, ua))
    (hlb : range.range_list H AE nodes nb ib sb (UScalar.cast .U64 eb.len) eb db false
      (alloc.vec.Vec.new (Std.U64 × D)) = ok (.Ok Lb, ub))
    (hfa : foldPeaksN law La.list.val La.to_fold.val = some fa)
    (hfb : foldPeaksN law Lb.list.val Lb.to_fold.val = some fb)
    (same_root : viewF law (commitF law na ia fa) = viewF law (commitF law nb ib fb))
    (ina : sa.val ≤ location.val ∧ location.val - sa.val < ea.length)
    (inb : sb.val ≤ location.val ∧ location.val - sb.val < eb.length)
    (differ : elemF ae (ea.val[location.val - sa.val]'ina.2) ≠
      elemF ae (eb.val[location.val - sb.val]'inb.2)) :
    extract_range H AE A nodes location na ia sa ea da nb ib sb eb db ⦃ r => ∃ c, r = some c ∧
      Collides law (elemF ae (ea.val[location.val - sa.val]'ina.2))
        (elemF ae (eb.val[location.val - sb.val]'inb.2)) c ⦄ := by
  -- What the listings say.
  have sa_ := range_list.spec law ae na ia sa (UScalar.cast .U64 ea.len) ea da
    (alloc.vec.Vec.new (Std.U64 × D))
  rw [hla] at sa_
  rw [Std.WP.spec_ok] at sa_
  obtain ⟨hua, LA⟩ := sa_
  have LA0 := LA La rfl
  have sb_ := range_list.spec law ae nb ib sb (UScalar.cast .U64 eb.len) eb db
    (alloc.vec.Vec.new (Std.U64 × D))
  rw [hlb] at sb_
  rw [Std.WP.spec_ok] at sb_
  obtain ⟨hub, LB⟩ := sb_
  have LB0 := LB Lb rfl
  simp only at hua hub
  subst hua
  have hsa : range.range_list H AE nodes na ia sa (UScalar.cast .U64 ea.len) ea da false
      (alloc.vec.Vec.new (Std.U64 × D)) ⦃ r => r = (.Ok La, alloc.vec.Vec.new (Std.U64 × D)) ⦄ := by
    rw [hla]; simp
  have hsb : range.range_list H AE nodes nb ib sb (UScalar.cast .U64 eb.len) eb db false
      (alloc.vec.Vec.new (Std.U64 × D)) ⦃ r => r = (.Ok Lb, ub) ⦄ := by
    rw [hlb]; simp
  unfold extract_range
  step
  subst_vars
  step with hsa
  subst_vars
  simp only
  step
  subst_vars
  step with hsb
  subst_vars
  simp only
  step*
  all_goals try (rw [deref_val, hfa] at o_post)
  all_goals try (rw [deref_val, hfb] at o1_post)
  -- A fold that fails: excluded.
  all_goals first
    | (exfalso; rw [‹o = none›] at o_post; cases o_post)
    | (exfalso; rw [‹o1 = none›] at o1_post; cases o1_post)
    | skip
  all_goals
    have e1 : folded = fa := by rw [‹o = some folded›] at o_post; exact Option.some.inj o_post
    have e2 : folded1 = fb := by rw [‹o1 = some folded1›] at o1_post; exact Option.some.inj o1_post
    subst e1 e2
  -- Different sizes or folds: the commitments collide.
  all_goals first
    | (refine ⟨_, rfl, ?_⟩; simp only [Collides]
       exact ⟨fun h => ‹¬na = nb› h.1, same_root⟩)
    | (refine ⟨_, rfl, ?_⟩; simp only [Collides]
       exact ⟨fun h => ‹¬ia = ib› h.2.1, by subst_vars; exact same_root⟩)
    | (refine ⟨_, rfl, ?_⟩; simp only [Collides]
       exact ⟨fun h => ‹¬b = true› (b_post.mpr h.2.2), by subst_vars; exact same_root⟩)
    | skip
  -- Both proofs list the peaks of one structure; one of them holds the location.
  subst_vars
  have hca := cast_len_u64 ea
  have hcb := cast_len_u64 eb
  obtain ⟨pk, _, _, hpk, h64, hvk, _, hsnk, _⟩ := id LA0
  obtain ⟨pkb, _, _, hpkb, _, _, _, hsnb, _⟩ := id LB0
  have epk : pk = pkb := by rw [hpk] at hpkb; exact Option.some.inj hpkb
  subst epk
  obtain ⟨kk, hk, hold⟩ := validFrom_cover pk.val 0 _ hvk location.val (Nat.zero_le _)
    (by simp only [vec_length] at *; omega)
  have geoA := listing_geo law ae _ _ _ _ _ _ LA0 pk hpk location.val kk ina hk hold
  have geoB := listing_geo law ae _ _ _ _ _ _ LB0 pk hpk location.val kk inb hk hold
  obtain ⟨cut, hcut, hcv⟩ : ∃ c : Std.Usize, (if La.folded > Lb.folded then ok La.folded
      else ok Lb.folded : Result Std.Usize) = ok c ∧
      c.val = max La.folded.val Lb.folded.val := by
    split_ifs with h
    · exact ⟨_, rfl, by rw [max_def]; split_ifs <;> scalar_tac⟩
    · exact ⟨_, rfl, by rw [max_def]; split_ifs <;> scalar_tac⟩
  obtain ⟨tail, htl, htv⟩ : ∃ c : Std.Usize, (if La.tail < Lb.tail then ok La.tail
      else ok Lb.tail : Result Std.Usize) = ok c ∧
      c.val = min La.tail.val Lb.tail.val := by
    split_ifs with h
    · exact ⟨_, rfl, by rw [min_def]; split_ifs <;> scalar_tac⟩
    · exact ⟨_, rfl, by rw [min_def]; split_ifs <;> scalar_tac⟩
  rw [hcut]
  simp only [bind_tc_ok, Std.bind_tc_eq, Std.bind_ok]
  rw [htl]
  simp only [bind_tc_ok, Std.bind_tc_eq, Std.bind_ok]
  have hmax : max La.folded.val Lb.folded.val = _ := max_def _ _
  have hmin : min La.tail.val Lb.tail.val = _ := min_def _ _
  step with recut_side law ae _ _ _ _ _ La _ LA0 hfa pk hpk location.val kk ina hk hold cut tail
    (by split_ifs at hmax <;> omega) (by split_ifs at hmax <;> omega)
    (by split_ifs at hmin <;> omega) (by split_ifs at hmin <;> omega)
    (fun b => by have := geoA.2.2.2.2.1 b; have := geoB.2.2.2.2.1 b
                 split_ifs at hmax hmin <;> omega)
    (fun b => by have := geoA.2.2.2.2.2 b; have := geoB.2.2.2.2.2 b
                 split_ifs at hmin <;> omega)
  subst o2_post
  generalize out = outA at *
  generalize cj = cjA at *
  generalize dk = dkA at *
  generalize ck = ckA at *
  have fA := o2_post1
  have lA := o2_post2
  have pA := o2_post3
  have rA := o2_post4
  have gA := o2_post5
  clear o2_post1 o2_post2 o2_post3 o2_post4 o2_post5
  simp only
  step with recut_side law ae _ _ _ _ _ Lb _ LB0 hfb pk hpk location.val kk inb hk hold cut tail
    (by split_ifs at hmax <;> omega) (by split_ifs at hmax <;> omega)
    (by split_ifs at hmin <;> omega) (by split_ifs at hmin <;> omega)
    (fun b => by have := geoA.2.2.2.2.1 b; have := geoB.2.2.2.2.1 b
                 split_ifs at hmax hmin <;> omega)
    (fun b => by have := geoA.2.2.2.2.2 b; have := geoB.2.2.2.2.2 b
                 split_ifs at hmin <;> omega)
  subst o3_post
  have fB := o3_post1
  have lB := o3_post2
  have pB := o3_post3
  have rB := o3_post4
  have gB := o3_post5
  clear o3_post1 o3_post2 o3_post3 o3_post4 o3_post5
  simp only
  step
  step with walk_peaks.spec law i4 outA.deref out.deref folded folded1
    (by simp only [Slice.length, deref_val]; rw [lA, lB])
    (by rw [deref_val, i4_post]; exact fA) (by rw [deref_val, i4_post]; exact fB)
  subst o4_post
  cases found with
  | some c =>
    step*
    try exact ⟨c, rfl, o4_post1 c rfl _ _⟩
  | none =>
  -- The re-cut peak lists agree.
  have hviews : outA.val.map (viewF law) = out.val.map (viewF law) := by
    by_contra hne
    exact o4_post2 (by simpa only [deref_val] using hne) (b_post.mp rfl) rfl
  simp only
  step*
  -- The structure has peaks: the ones both proofs list.
  all_goals first
    | (exfalso; rw [‹o6 = none›, hpk] at o6_post; cases o6_post)
    | skip
  all_goals
    have hpe : peaks = pk := by rw [‹o6 = some peaks›, hpk] at o6_post; exact Option.some.inj o6_post
    subst hpe
  -- The search stops at the peak that holds the location.
  all_goals first
    | (exfalso; exact k_post2 kk hk (Nat.zero_le _) (by scalar_tac) hold)
    | skip
  all_goals
    have hkl : k.val < peaks.val.length := by scalar_tac
    have hkk : k.val = kk := validFrom_unique _ 0 _ hvk _ _ _ hkl hk (k_post3 hkl) hold
    have hca' := cast_len_u64 ea
    have hcb' := cast_len_u64 eb
  all_goals first
    | (exfalso; have := geoA.2.1; scalar_tac)
    | (exfalso; have := geoB.2.1; scalar_tac)
    | (exfalso; simp only [vec_length, u64_max_val, u64_rmax] at *; scalar_tac)
    | ((try simp only [vec_length, u64_max_val, u64_rmax] at *); scalar_tac)
    | skip
  -- The inputs `rebuild_peaks` and `walk_range` read.
  all_goals try (
    have e14 : i14.val = sa.val + ea.length := by rw [i14_post, i13_post, hca']
    simp only [e14, s4_post, deref_val, hkk] at r2_post)
  all_goals try (
    have e17 : i17.val = sb.val + eb.length := by rw [i17_post, i16_post, hcb']
    simp only [e17, s5_post, deref_val, hkk] at r3_post)
  all_goals first
    | (exfalso; rw [‹r2 = core.result.Result.Err _›] at r2_post; simp only at r2_post
       rw [pA] at r2_post; cases r2_post)
    | (exfalso; rw [‹r3 = core.result.Result.Err _›] at r3_post; simp only at r3_post
       rw [pB] at r3_post; cases r3_post)
    | skip
  all_goals try (
    rw [‹r2 = core.result.Result.Ok _›] at r2_post
    obtain ⟨dsa, hdsa, hl2⟩ := r2_post
    rw [pA] at hdsa
    simp only [Option.some.injEq, Prod.mk.injEq] at hdsa
    obtain ⟨rfl, ecA⟩ := hdsa)
  all_goals try (
    rw [‹r3 = core.result.Result.Ok _›] at r3_post
    obtain ⟨dsb, hdsb, hl3⟩ := r3_post
    rw [pB] at hdsb
    simp only [Option.some.injEq, Prod.mk.injEq] at hdsb
    obtain ⟨rfl, ecB⟩ := hdsb)
  -- Room for the rebuilt peaks.
  all_goals first
    | (show _ + _ < Usize.max
       have hus : 200 < Usize.max := by
         rcases Usize.bounds_eq with h | h <;> rw [h] <;> simp [U32.max, U64.max, U32.numBits, U64.numBits]
       have hnew : (alloc.vec.Vec.new D).val = [] := rfl
       simp only [Slice.length, deref_val, vec_length, hnew, List.length_nil] at h64 ⊢
       omega)
    | (show _ + _ < Usize.max
       have := rebuildPeaksN_length law ae _ _ _ _ _ _ _ _ _ _ _ rfl pA
       have hus : 200 < Usize.max := by
         rcases Usize.bounds_eq with h | h <;> rw [h] <;> simp [U32.max, U64.max, U32.numBits, U64.numBits]
       have hnew : (alloc.vec.Vec.new D).val = [] := rfl
       simp only [Slice.length, deref_val, vec_length, hl2, hnew, List.nil_append] at h64 ⊢
       omega)
    | skip
  -- The peak `walk_range` enters holds the location.
  all_goals try (
    rw [p_post]
    have h := hold
    simp only [HoldsLoc] at h
    simp only [hkk]
    scalar_tac)
  -- What `walk_range` rebuilt, in the terms of `recut_side`.
  all_goals try (
    have e14 : i14.val = sa.val + ea.length := by rw [i14_post, i13_post, hca']
    have e17 : i17.val = sb.val + eb.length := by rw [i17_post, i16_post, hcb']
    subst p_post
    simp only [e14, e17, s4_post, s5_post, ← ecA, ← ecB, hkk] at o7_post)
  all_goals first
    | (subst ‹_ = (none : Option (D × Std.Usize × D × Std.Usize × Option (Collision D)))›
       rcases o7_post with h | h
       · rw [rA] at h; cases h
       · rw [rB] at h; cases h)
    | (subst ‹_ = (some _ : Option (D × Std.Usize × D × Std.Usize × Option (Collision D)))›
       rcases t1 with ⟨da', ca', db', cb', found⟩
       obtain ⟨ha, hb, hc1, hc2⟩ := o7_post
       rw [rA] at ha
       rw [rB] at hb
       simp only [Option.some.injEq, Prod.mk.injEq] at ha hb
       obtain ⟨rfl, -⟩ := ha
       obtain ⟨rfl, -⟩ := hb
       have hv : viewF law dkA.2 = viewF law dk.2 := by
         have := congrArg (fun l => l[leadN cut.val + (kk - cut.val)]?) hviews
         simp only [List.getElem?_map, gA, gB, Option.map_some] at this
         exact Option.some.inj this
       cases found with
       | some c =>
         step*
         try exact ⟨c, rfl, hc1 c rfl⟩
       | none => exact absurd rfl (hc2 differ hv))

end commonware_verification_merkle.spec
