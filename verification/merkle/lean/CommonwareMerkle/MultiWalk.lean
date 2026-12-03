module

public import CommonwareMerkle.MultiSort
public import CommonwareMerkle.MultiRebuild

/-! # Walking two multi-proofs to a location both select

`walk_multi` rebuilds both proofs' subtree as `rebuildMN` does, and finds a collision when the
elements at the location differ and the digests agree. Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

/-- The check `listed_equal` makes, as `pickN` makes it. -/
noncomputable def listedN (inputs : multi.Multi E D) (p : Std.U64) (d : D) (sib : Bool) : Bool :=
  if sib then
    (match witnessN inputs p.val with
      | some w => decide (viewF law w = viewF law d)
      | none => false)
  else true

omit ae in
/-- A selected subtree that is rebuilt passes `pickN` exactly when it passes `listed_equal`. -/
theorem pickN_some (inputs : multi.Multi E D) (p : Std.U64) (d : D) (sib : Bool) :
    pickN law inputs p false (some d) sib = if listedN law inputs p d sib then some d else none := by
  simp only [pickN, listedN, Bool.false_eq_true, if_false]
  cases sib <;> simp
  cases witnessN inputs p.val <;> simp

omit law ae in
@[step] theorem walk_multi_lowest.spec (found : Option (Collision D)) (here : Bool)
    (p : Std.U64) (la ra lb rb : D) :
    lowest (walk_multi.closure.Insts.CoreOpsFunctionFnOnceTupleCollision H AE A) found here
      (p, la, ra, lb, rb) ⦃ r =>
      r = match found with
        | some c => some c
        | none => if here then some (Collision.Node p la ra lb rb) else none ⦄ := by
  unfold lowest
  cases found <;> cases here <;>
    simp [walk_multi.closure.Insts.CoreOpsFunctionFnOnceTupleCollision,
      walk_multi.closure.Insts.CoreOpsFunctionFnOnceTupleCollision.call_once]

omit law ae in
@[step] theorem walk_multi_lowest_1.spec (found : Option (Collision D)) (here : Bool)
    (p : Std.U64) (la ra lb rb : D) :
    lowest (walk_multi.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision H AE A) found here
      (p, la, ra, lb, rb) ⦃ r =>
      r = match found with
        | some c => some c
        | none => if here then some (Collision.Node p la ra lb rb) else none ⦄ := by
  unfold lowest
  cases found <;> cases here <;>
    simp [walk_multi.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision,
      walk_multi.closure_1.Insts.CoreOpsFunctionFnOnceTupleCollision.call_once]

/-- A node that `rebuildMN` rebuilds from its two children, split at `mid`. -/
theorem rebuildMN_node (inputs : multi.Multi E D) (p : Std.U64) (n f lo hi mid : Nat)
    (h1 : n < 64) (h2 : lo < hi) (h3 : hi ≤ inputs.elements.length) (h4 : n ≠ 0)
    (h5 : 2 ^ (n - 1) ≤ U64.max - f)
    (hmid : splitN inputs.locations.val lo hi (f + 2 ^ (n - 1)) = mid) :
    rebuildMN law ae inputs p n f lo hi =
      match pickN law inputs (childrenN law p n).1 (decide (mid ≤ lo))
          (rebuildMN law ae inputs (childrenN law p n).1 (n - 1) f lo mid) (decide (mid < hi)) with
      | none => none
      | some l =>
        match pickN law inputs (childrenN law p n).2 (decide (hi ≤ mid))
            (rebuildMN law ae inputs (childrenN law p n).2 (n - 1) (f + 2 ^ (n - 1)) mid hi)
            (decide (lo < mid)) with
        | none => none
        | some r => some (nodeF law p l r) := by
  rw [rebuildMN, dif_neg (by simp only [Slice.length] at *; omega), if_neg h4,
    if_neg (by omega), hmid]
  rfl

/-- A multi-proof selects `location` at index `k` of `lo..hi`. -/
def SelectsAt (inputs : multi.Multi E D) (location : Nat) (lo hi k : Nat) : Prop :=
  lo ≤ k ∧ k < hi ∧ hi ≤ inputs.locations.length ∧
    inputs.locations.length = inputs.elements.length ∧ Sorted inputs.locations.val ∧
    ∃ h : k < inputs.locations.length, (inputs.locations.val[k]'h).val = location

set_option maxHeartbeats 8000000 in
include law ae in
theorem walk_multi.spec (p : Std.U64) (height : Std.U32) (first location : Std.U64)
    (a : multi.Multi E D) (alo ahi : Std.Usize) (b : multi.Multi E D) (blo bhi : Std.Usize)
    (ka kb : Nat)
    (sa : SelectsAt a location.val alo.val ahi.val ka)
    (sb : SelectsAt b location.val blo.val bhi.val kb)
    (inside : first.val ≤ location.val ∧ location.val < first.val + 2 ^ height.val) :
    walk_multi H AE A nodes p height first location a alo ahi b blo bhi ⦃ r =>
      match r with
      | none => rebuildMN law ae a p height.val first.val alo.val ahi.val = none ∨
        rebuildMN law ae b p height.val first.val blo.val bhi.val = none
      | some (da, db, found) =>
        rebuildMN law ae a p height.val first.val alo.val ahi.val = some da ∧
        rebuildMN law ae b p height.val first.val blo.val bhi.val = some db ∧
        (∀ c, found = some c → Collides law
          (elemF ae (a.elements.val[ka]'(by
            obtain ⟨_, h1, h2, h3, _⟩ := sa; simp only [Slice.length] at *; omega)))
          (elemF ae (b.elements.val[kb]'(by
            obtain ⟨_, h1, h2, h3, _⟩ := sb; simp only [Slice.length] at *; omega))) c) ∧
        (elemF ae (a.elements.val[ka]'(by
            obtain ⟨_, h1, h2, h3, _⟩ := sa; simp only [Slice.length] at *; omega)) ≠
          elemF ae (b.elements.val[kb]'(by
            obtain ⟨_, h1, h2, h3, _⟩ := sb; simp only [Slice.length] at *; omega)) →
          viewF law da = viewF law db → found ≠ none) ⦄ := by
  unfold walk_multi
  step*
  case ka => exact ka
  case kb => exact kb
  case ka => exact ka
  case kb => exact kb
  all_goals
    obtain ⟨a1, a2, a3, a4, asorted, akh, ake⟩ := id sa
    obtain ⟨q1, q2, q3, q4, bsorted, bkh, bke⟩ := id sb
    simp only [Slice.length] at a3 a4 q3 q4 akh bkh
  -- Guards that the selected location rules out.
  all_goals first
    | (exfalso; simp only [Slice.length] at *; scalar_tac; done)
    | ((try simp only [u64_max_val, u64_rmax] at *); scalar_tac; done)
    | skip
  · left; rw [rebuildMN, dif_pos (by scalar_tac)]
  · left
    rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_pos (by simp),
      if_pos (by scalar_tac)]
  · right
    rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_pos (by simp),
      if_pos (by scalar_tac)]
  · have hka : ka = alo.val := by scalar_tac
    have hkb : kb = blo.val := by scalar_tac
    subst hka hkb
    rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_pos (by simp),
      if_neg (by scalar_tac), rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac),
      if_pos (by simp), if_neg (by scalar_tac)]
    have eA : ∀ h, elemF ae (a.elements.val[alo.val]'h) = ea := by
      intro h; rw [ea_post, t_post]
    have eB : ∀ h, elemF ae (b.elements.val[blo.val]'h) = eb := by
      intro h; rw [eb_post, t1_post]
    simp only [eA, eB, ← da_post, ← db_post]
    refine ⟨trivial, trivial, fun c hc => absurd hc (by simp), fun hne _ => absurd (b1_post.mp ‹_›) hne⟩
  · have hka : ka = alo.val := by scalar_tac
    have hkb : kb = blo.val := by scalar_tac
    subst hka hkb
    rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_pos (by simp),
      if_neg (by scalar_tac), rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac),
      if_pos (by simp), if_neg (by scalar_tac)]
    have eA : ∀ h, elemF ae (a.elements.val[alo.val]'h) = ea := by
      intro h; rw [ea_post, t_post]
    have eB : ∀ h, elemF ae (b.elements.val[blo.val]'h) = eb := by
      intro h; rw [eb_post, t1_post]
    simp only [eA, eB, ← da_post, ← db_post]
    refine ⟨trivial, trivial, fun c hc => ?_, fun _ _ => by simp⟩
    simp only [Option.some.injEq] at hc
    subst hc
    exact ⟨fun h => ‹¬b1 = true› (b1_post.mpr h), by rw [← da_post, ← db_post]; exact b2_post.mp ‹_›⟩
  · have hka : ka = alo.val := by scalar_tac
    have hkb : kb = blo.val := by scalar_tac
    subst hka hkb
    rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_pos (by simp),
      if_neg (by scalar_tac), rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac),
      if_pos (by simp), if_neg (by scalar_tac)]
    have eA : ∀ h, elemF ae (a.elements.val[alo.val]'h) = ea := by
      intro h; rw [ea_post, t_post]
    have eB : ∀ h, elemF ae (b.elements.val[blo.val]'h) = eb := by
      intro h; rw [eb_post, t1_post]
    simp only [eA, eB, ← da_post, ← db_post]
    refine ⟨trivial, trivial, fun c hc => absurd hc (by simp), fun _ hv => absurd (b2_post.mpr hv) ‹_›⟩
  · left
    rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_neg (by scalar_tac),
      if_pos (by rw [← i2_post, ← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac)]
  · refine ⟨a1, ?_, ?_, a4, asorted, akh, ake⟩
    · rw [amid_post]
      exact (splitN_index a.locations.val asorted alo.val ahi.val i4.val ka (by omega) a3 a1 a2).mpr (by rw [ake]; scalar_tac)
    · have := splitN_bounds a.locations.val alo.val ahi.val i4.val (by omega); scalar_tac
  · refine ⟨q1, ?_, ?_, q4, bsorted, bkh, bke⟩
    · rw [bmid_post]
      exact (splitN_index b.locations.val bsorted blo.val bhi.val i4.val kb (by omega) q3 q1 q2).mpr (by rw [bke]; scalar_tac)
    · have := splitN_bounds b.locations.val blo.val bhi.val i4.val (by omega); scalar_tac
  · have hh : height.val - 1 = i2.val := by scalar_tac
    have hc : childrenN law p height.val = (left, right) := by rw [childrenN_eq, left_post]
    have hm4 : first.val + 2 ^ (height.val - 1) = i4.val := by rw [i4_post, half_post, hh]
    have hka : ka < amid.val := by
      rw [amid_post]
      exact (splitN_index a.locations.val asorted alo.val ahi.val i4.val ka (by omega) a3 a1 a2).mpr
        (by rw [ake]; scalar_tac)
    have hkb : kb < bmid.val := by
      rw [bmid_post]
      exact (splitN_index b.locations.val bsorted blo.val bhi.val i4.val kb (by omega) q3 q1 q2).mpr
        (by rw [bke]; scalar_tac)
    have hov : 2 ^ (height.val - 1) ≤ U64.max - first.val := by
      rw [hh, ← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac
    rw [rebuildMN_node law ae a p _ _ _ _ amid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [amid_post, hm4]),
      rebuildMN_node law ae b p _ _ _ _ bmid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [bmid_post, hm4])]
    simp only [hc, hh, hm4]
    have dA : decide (amid.val ≤ alo.val) = false := by simp; omega
    have dB : decide (bmid.val ≤ blo.val) = false := by simp; omega
    simp only [dA, dB]
    rcases o with _ | ⟨la, lb, found⟩
    · simp only at o_post
      step*
      rcases o_post with h | h
      · left; simp [h, pickN]
      · right; simp [h, pickN]
    · obtain ⟨ha, hb, ih1, ih2⟩ := o_post
      rw [ha, hb, pickN_some, pickN_some]
      have e4 : first.val + 2 ^ i2.val = i4.val := by rw [← hh, hm4]
      simp only [e4]
      step as ⟨c1, c1_post⟩
      have lA : listedN law a left la (decide (amid.val < ahi.val)) = c1 := by rw [c1_post]; rfl
      rw [lA]
      split
      · step as ⟨c2, c2_post⟩
        have lB : listedN law b left lb (decide (bmid.val < bhi.val)) = c2 := by rw [c2_post]; rfl
        rw [lB]
        split
        · step as ⟨o1, o1_post⟩
          have cA : pickN law a right (decide (ahi.val ≤ amid.val))
              (rebuildMN law ae a right i2.val i4.val amid.val ahi.val)
              (decide (alo.val < amid.val)) = o1 := by rw [o1_post, childMN]; rfl
          rw [cA]
          rcases o1 with _ | ra
          · simp only; rw [Std.WP.spec_ok]; simp
          · simp only
            step as ⟨o2, o2_post⟩
            have cB : pickN law b right (decide (bhi.val ≤ bmid.val))
                (rebuildMN law ae b right i2.val i4.val bmid.val bhi.val)
                (decide (blo.val < bmid.val)) = o2 := by rw [o2_post, childMN]; rfl
            rw [cB]
            rcases o2 with _ | rb
            · simp only; rw [Std.WP.spec_ok]; simp
            · simp only
              step*
              subst found1_post da_post db_post
              exact ⟨rfl, rfl, found_step law _ _ found p _ _ _ _ _ _ ih1 ih2 (fun h => h.1) b3
                (by simpa using b3_post)⟩
        · rename_i hf
          rw [Std.WP.spec_ok]
          right
          rfl
      · rename_i hf
        rw [Std.WP.spec_ok]
        left
        rfl
  · have hh : height.val - 1 = i2.val := by scalar_tac
    have hc : childrenN law p height.val = (left, right) := by rw [childrenN_eq, left_post]
    have hm4 : first.val + 2 ^ (height.val - 1) = i4.val := by rw [i4_post, half_post, hh]
    have hov : 2 ^ (height.val - 1) ≤ U64.max - first.val := by
      rw [hh, ← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac
    rw [rebuildMN_node law ae a p _ _ _ _ amid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [amid_post, hm4]),
      rebuildMN_node law ae b p _ _ _ _ bmid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [bmid_post, hm4])]
    simp only [hc, hh, hm4]
    have cA : pickN law a left (decide (amid.val ≤ alo.val))
        (rebuildMN law ae a left i2.val first.val alo.val amid.val)
        (decide (amid.val < ahi.val)) = o := by rw [o_post, childMN]; rfl
    rw [cA, ‹o = none›]
    simp
  · have hh : height.val - 1 = i2.val := by scalar_tac
    have hc : childrenN law p height.val = (left, right) := by rw [childrenN_eq, left_post]
    have hm4 : first.val + 2 ^ (height.val - 1) = i4.val := by rw [i4_post, half_post, hh]
    have hov : 2 ^ (height.val - 1) ≤ U64.max - first.val := by
      rw [hh, ← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac
    rw [rebuildMN_node law ae a p _ _ _ _ amid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [amid_post, hm4]),
      rebuildMN_node law ae b p _ _ _ _ bmid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [bmid_post, hm4])]
    simp only [hc, hh, hm4]
    have cB : pickN law b left (decide (bmid.val ≤ blo.val))
        (rebuildMN law ae b left i2.val first.val blo.val bmid.val)
        (decide (bmid.val < bhi.val)) = o1 := by rw [o1_post, childMN]; rfl
    rw [cB, ‹o1 = none›]
    simp
  · refine ⟨?_, a2, a3, a4, asorted, akh, ake⟩
    rw [amid_post]
    by_contra hc
    have := (splitN_index a.locations.val asorted alo.val ahi.val i4.val ka (by omega) a3 a1 a2).mp (by omega)
    rw [ake] at this; scalar_tac
  · refine ⟨?_, q2, q3, q4, bsorted, bkh, bke⟩
    rw [bmid_post]
    by_contra hc
    have := (splitN_index b.locations.val bsorted blo.val bhi.val i4.val kb (by omega) q3 q1 q2).mp (by omega)
    rw [bke] at this; scalar_tac
  · have := pow_halves i2_post1 i2_post
    scalar_tac
  · revert o2_post
    have hh : height.val - 1 = i2.val := by scalar_tac
    have hc : childrenN law p height.val = (left, right) := by rw [childrenN_eq, left_post]
    have hm4 : first.val + 2 ^ (height.val - 1) = i4.val := by rw [i4_post, half_post, hh]
    have hov : 2 ^ (height.val - 1) ≤ U64.max - first.val := by
      rw [hh, ← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac
    rw [rebuildMN_node law ae a p _ _ _ _ amid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [amid_post, hm4]),
      rebuildMN_node law ae b p _ _ _ _ bmid.val (by scalar_tac) (by scalar_tac)
        (by simp only [Slice.length]; omega) (by scalar_tac) hov
        (by rw [bmid_post, hm4])]
    simp only [hc, hh, hm4]
    have hka : amid.val ≤ ka := by
      rw [amid_post]
      by_contra hc
      have := (splitN_index a.locations.val asorted alo.val ahi.val i4.val ka (by omega) a3 a1 a2).mp
        (by omega)
      rw [ake] at this; scalar_tac
    have hkb : bmid.val ≤ kb := by
      rw [bmid_post]
      by_contra hc
      have := (splitN_index b.locations.val bsorted blo.val bhi.val i4.val kb (by omega) q3 q1 q2).mp
        (by omega)
      rw [bke] at this; scalar_tac
    have e4 : first.val + 2 ^ i2.val = i4.val := by rw [← hh, hm4]
    simp only [e4]
    intro o2_post
    have cA : pickN law a left (decide (amid.val ≤ alo.val))
        (rebuildMN law ae a left i2.val first.val alo.val amid.val)
        (decide (amid.val < ahi.val)) = some digest := by
      rw [← ‹o = some digest›, o_post, childMN]; rfl
    have cB : pickN law b left (decide (bmid.val ≤ blo.val))
        (rebuildMN law ae b left i2.val first.val blo.val bmid.val)
        (decide (bmid.val < bhi.val)) = some digest1 := by
      rw [← ‹o1 = some digest1›, o1_post, childMN]; rfl
    rw [cA, cB]
    have dA : decide (ahi.val ≤ amid.val) = false := by simp; omega
    have dB : decide (bhi.val ≤ bmid.val) = false := by simp; omega
    simp only [dA, dB]
    rcases o2 with _ | ⟨ra, rb, found⟩
    · simp only at o2_post
      step*
      rcases o2_post with h | h
      · left; simp [h, pickN]
      · right; simp [h, pickN]
    · obtain ⟨ha, hb, ih1, ih2⟩ := o2_post
      simp only
      rw [ha, hb, pickN_some, pickN_some]
      step as ⟨c1, c1_post⟩
      have lA : listedN law a right ra (decide (alo.val < amid.val)) = c1 := by rw [c1_post]; rfl
      rw [lA]
      split
      · step as ⟨c2, c2_post⟩
        have lB : listedN law b right rb (decide (blo.val < bmid.val)) = c2 := by
          rw [c2_post]; rfl
        rw [lB]
        split
        · step*
          subst found1_post da_post db_post
          exact ⟨rfl, rfl, found_step law _ _ found p _ _ _ _ _ _ ih1 ih2 (fun h => h.2) b3
            (by simpa using b3_post)⟩
        · rename_i hf
          rw [Std.WP.spec_ok]
          right
          simp [hf]
      · rename_i hf
        rw [Std.WP.spec_ok]
        left
        simp [hf]
termination_by height.val
decreasing_by all_goals scalar_decr_tac

end commonware_verification_merkle.spec
