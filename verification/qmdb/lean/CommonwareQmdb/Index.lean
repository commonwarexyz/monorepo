module

public import CommonwareQmdb.IndexValues
public import CommonwareQmdb.IndexCursor

/-! # The claims about a translated key's chain

Proves `chain_visits`, `translated_get` and `held_after` of `storage/src/index/spec/claims.rs`
from the specs in `IndexCursor.lean` and `IndexValues.lean`. Checked; nothing here is trusted.
-/

@[expose] public section

open Aeneas Aeneas.Std Result

set_option linter.dupNamespace false
set_option linter.unusedTactic false

namespace commonware_verification_qmdb.index_spec
attribute [local step] order_spec vec_clone_spec visit_spec chains_spec values_spec

theorem chain_visits_true (head : Std.U64) (chain : alloc.vec.Vec Std.U64) :
    claims.chain_visits head chain ⦃ r => r = true ⦄ := by
  unfold claims.chain_visits
  step with too_long_spec
  split
  · simp
  rename_i h
  have hf : chain.val.length + 2 ≤ Usize.max := by
    have : r = false := by simpa using h
    simpa [deref_val] using r_post this
  step*
  · simp only [back_post, expected_post, orderM, deref_val]; simp; omega
  · step with same_values_spec
    · simp only [deref_val, walked_post, back1_post, back_post, expected_post, v_post]
    · simp only [b1_post, ite_true]
      step*
      step with same_values_spec
      all_goals (try simp only [deref_val, v1_post, expected_post, c_post])
      all_goals simp_all






theorem translated_get_true (head : Std.U64) (chain : alloc.vec.Vec Std.U64)
    (keys : Slice Std.U64) (key : Std.U64) :
    claims.translated_get head chain keys key ⦃ r => r = true ⦄ := by
  unfold claims.translated_get
  step with too_long_spec
  split
  · simp
  rename_i h
  have hf : chain.val.length + 2 ≤ Usize.max := by
    have : r = false := by simpa using h
    simpa [deref_val] using r_post this
  step with order_spec
  step with keyed_spec
  split
  · rename_i hb
    have hk := b1_post hb
    simp only [deref_val] at hk list_post
    step with chains_spec
    step with get_spec
    step with first_with_spec
    all_goals try simpa using hk
    apply same_location_spec
    rw [o_post, o1_post, c_post, ← list_post]; simp
  · simp



theorem held_after_true (head : Std.U64) (chain : alloc.vec.Vec Std.U64) (keys : Slice Std.U64)
    (key new : Std.U64) :
    claims.held_after head chain keys key new ⦃ r => r = true ⦄ := by
  unfold claims.held_after
  step with too_long_spec
  split
  · simp
  rename_i h
  have hf : chain.val.length + 2 ≤ Usize.max := by
    have : r = false := by simpa using h
    simpa [deref_val] using r_post this
  step with order_spec
  step with keyed_spec
  split
  · rename_i hb
    have hk := b1_post hb
    simp only [deref_val] at hk list_post
    rw [list_post] at hk
    have hl := slice_len_cast_u64 keys
    step*
    · have hnew : new.val < keys.val.length := by subst_vars; scalar_tac
      have := iv_cast_usize_val new keys.val.length hnew (by scalar_tac)
      subst_vars; scalar_tac
    · have hnew : new.val < keys.val.length := by subst_vars; scalar_tac
      have hc := iv_cast_usize_val new keys.val.length hnew (by scalar_tac)
      have hkey : keys.val[new.val] = key := by
        subst_vars; simp_all; exact UScalar.eq_of_val_eq (by assumption)
      step with distinct_spec
      split
      · step with update_spec
        rw [written_post]
        simp only
        step with get_spec
        · rw [written_post1]; exact keyed_replaceOrAppend _ _ _ _ hk hnew
        apply same_location_spec
        rw [o_post, written_post1]
        exact firstWithM_replaceOrAppend _ _ _ _ hnew hkey
      · simp
  · simp

end commonware_verification_qmdb.index_spec


