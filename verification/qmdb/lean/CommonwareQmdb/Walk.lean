module

public import CommonwareQmdb.Gen.Funs
import all Aeneas.Std.Scalar.SaturatingOps

/-! # The floor invariant

Proves `floor_walk` of `spec/claims.rs` about production's floor walk (`floor/walk.rs`).
Checked; nothing here is trusted.
-/

@[expose] public section

open Aeneas Aeneas.Std Result

set_option linter.dupNamespace false

namespace commonware_verification_qmdb.spec

theorem sat_add_val (x y : Std.U64) :
    (core.num.U64.saturating_add x y).val = min U64.max (x.val + y.val) := by
  simp only [core.num.U64.saturating_add, UScalar.saturating_add]
  show (BitVec.ofNat _ _).toNat = _
  rw [BitVec.toNat_ofNat]
  rw [← UScalar.max_UScalarTy_U64_eq]
  apply Nat.mod_eq_of_lt
  have : UScalar.max UScalarTy.U64 < 2 ^ UScalarTy.U64.numBits := by
    rw [UScalar.max_UScalarTy_U64_eq]; scalar_tac
  omega

@[step]
theorem walk_new_spec (floor tip : Std.U64) (entries : Std.Usize) (skips : Std.U64) (h : floor ≤ tip) :
    walk.Walk.new floor tip entries skips ⦃ w => w.floor = floor ∧ floor ≤ w.«end» ∧ w.«end» ≤ tip ⦄ := by
  unfold walk.Walk.new
  simp only [Std.lift]
  step*
  have h1 := sat_add_val floor skips
  have h2 := sat_add_val (core.num.U64.saturating_add floor skips) (UScalar.cast UScalarTy.U64 entries)
  scalar_tac

@[step]
theorem walk_reach_spec (w : walk.Walk) (loc : Std.U64) (h : w.floor ≤ loc) :
    walk.Walk.reach w loc ⦃ r => r.2.«end» = w.«end» ∧ r.2.entries = w.entries ∧
      (r.1 = true → r.2.floor = loc) ∧
      (r.1 = false → w.floor ≤ r.2.floor ∧ r.2.floor < loc) ⦄ := by
  unfold walk.Walk.reach
  step*
  all_goals simp
  all_goals scalar_tac

@[step]
theorem walk_exhaust_spec (w : walk.Walk) (h : w.floor ≤ w.«end») :
    walk.Walk.exhaust w ⦃ r => r.«end» = w.«end» ∧ w.floor ≤ r.floor ∧ r.floor ≤ w.«end» ⦄ := by
  unfold walk.Walk.exhaust
  step*
  split <;> step* <;> simp <;> scalar_tac

@[step]
theorem walk_decide_spec (w : walk.Walk) (h : 0 < w.entries.val) (h2 : w.floor.val < U64.max) :
    walk.Walk.decide w ⦃ r => r.floor.val = w.floor.val + 1 ∧ r.«end» = w.«end» ⦄ := by
  unfold walk.Walk.decide
  step*

theorem mono_le (a : List Std.U64)
    (hmono : ∀ j k, (hjk : j < k) → (hk : k < a.length) →
      (a[j]'(by omega)).val < (a[k]'hk).val)
    (i j : Nat) (hij : i ≤ j) (hj : j < a.length) :
    (a[i]'(by omega)).val ≤ (a[j]'hj).val := by
  rcases Nat.eq_or_lt_of_le hij with h | h
  · subst h; exact le_refl _
  · exact le_of_lt (hmono i j h hj)

theorem drive_loop_spec (w : walk.Walk) (a : Slice Std.U64) (stops : Slice Bool) (i : Std.Usize)
    (walking : Bool)
    (hlen : stops.val.length = a.val.length)
    (hi : i.val ≤ a.val.length)
    (hw2 : w.floor ≤ w.«end»)
    (hmono : ∀ j k, (hjk : j < k) → (hk : k < a.val.length) →
      (a.val[j]'(by omega)).val < (a.val[k]'hk).val)
    (hge : ∀ j, i.val ≤ j → (hj : j < a.val.length) → w.floor.val ≤ (a.val[j]'hj).val) :
    drive_loop w a stops i walking ⦃ r => w.floor ≤ r.2.floor ∧ r.2.floor ≤ w.«end» ∧
      ∀ j, r.1.val ≤ j → (hj : j < a.val.length) → r.2.floor.val ≤ (a.val[j]'hj).val ⦄ := by
  unfold drive_loop
  step*
  all_goals first | done | (
    intro j hij hj
    have key := mono_le a.val hmono i.val j hij hj
    subst i2_post
    first
      | (have := b_post2 ‹_›; scalar_tac)
      | scalar_tac)
termination_by (a.length - i.val) * 2 + (if walking then 1 else 0)
decreasing_by all_goals (simp_wf; split <;> first | omega | scalar_tac)
theorem at_or_above_loop_true (a : Slice Std.U64) (fl : Std.U64) (i : Std.Usize)
    (h : ∀ j, i.val ≤ j → (hj : j < a.length) → fl.val ≤ (a.val[j]'hj).val) :
    at_or_above_loop a fl i ⦃ r => r = true ⦄ := by
  unfold at_or_above_loop
  step*
termination_by a.length - i.val
decreasing_by scalar_decr_tac

theorem ascending_within_loop_true (a : Slice Std.U64) (fl tip : Std.U64) (i : Std.Usize) :
    ascending_within_loop a fl tip i ⦃ r => r = true → ∀ j, i.val ≤ j → (hj : j < a.val.length) →
      fl.val ≤ (a.val[j]'hj).val ∧ (a.val[j]'hj).val < tip.val ∧
      (0 < j → (a.val[j-1]'(by omega)).val < (a.val[j]'hj).val) ⦄ := by
  unfold ascending_within_loop
  step*
termination_by a.length - i.val
decreasing_by all_goals (simp_wf; scalar_decr_tac)

theorem mono_of_adj (l : List Std.U64)
    (h : ∀ j, (hj : j < l.length) → 0 < j → (l[j-1]'(by omega)).val < (l[j]'hj).val) :
    ∀ j k, (hjk : j < k) → (hk : k < l.length) → (l[j]'(by omega)).val < (l[k]'hk).val := by
  intro j k hjk hk
  induction k, hjk using Nat.le_induction with
  | base => have := h (j+1) hk (by omega); simpa using this
  | succ k hjk ih =>
    have h1 := ih (by omega)
    have h2 := h (k+1) hk (by omega)
    simp at h2
    omega

@[step]
theorem ascending_within_spec (a : Slice Std.U64) (fl tip : Std.U64) :
    ascending_within a fl tip ⦃ r => r = true → ∀ j, (hj : j < a.val.length) →
      fl.val ≤ (a.val[j]'hj).val ∧ (a.val[j]'hj).val < tip.val ∧
      (0 < j → (a.val[j-1]'(by omega)).val < (a.val[j]'hj).val) ⦄ := by
  unfold ascending_within
  have := ascending_within_loop_true a fl tip 0#usize
  exact Std.WP.spec_mono this (fun r hr h j hj => hr h j (by simp) hj)

@[step]
theorem at_or_above_spec (a : Slice Std.U64) (from_ : Std.Usize) (fl : Std.U64)
    (h : ∀ j, from_.val ≤ j → (hj : j < a.length) → fl.val ≤ (a.val[j]'hj).val) :
    at_or_above a from_ fl ⦃ r => r = true ⦄ := by
  unfold at_or_above
  exact at_or_above_loop_true a fl from_ h

@[step]
theorem drive_spec (w : walk.Walk) (a : Slice Std.U64) (stops : Slice Bool)
    (hlen : stops.val.length = a.val.length)
    (hw2 : w.floor ≤ w.«end»)
    (hmono : ∀ j k, (hjk : j < k) → (hk : k < a.val.length) →
      (a.val[j]'(by omega)).val < (a.val[k]'hk).val)
    (hge : ∀ j, (hj : j < a.val.length) → w.floor.val ≤ (a.val[j]'hj).val) :
    drive w a stops ⦃ r => w.floor ≤ r.2.floor ∧ r.2.floor ≤ w.«end» ∧
      ∀ j, r.1.val ≤ j → (hj : j < a.val.length) → r.2.floor.val ≤ (a.val[j]'hj).val ⦄ := by
  unfold drive
  step*
  exact drive_loop_spec w a stops 0#usize _ hlen (by simp) hw2 hmono (fun j _ hj => hge j hj)

theorem floor_walk_true (floor tip : Std.U64) (entries : Std.Usize) (skips : Std.U64)
    (active : Slice Std.U64) (stops : Slice Bool) :
    claims.floor_walk floor tip entries skips active stops ⦃ r => r = true ⦄ := by
  unfold claims.floor_walk
  step*
  all_goals first | done | (exact mono_of_adj _ (fun j hj h0 => (b_post ‹_› j hj).2.2 h0))

end commonware_verification_qmdb.spec
