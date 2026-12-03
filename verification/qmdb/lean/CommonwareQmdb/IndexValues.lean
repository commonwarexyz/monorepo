module

public import CommonwareQmdb.IndexModel

/-! # The iterator over a translated key's chain

Proves `values_spec`, `get_spec` and `chains_spec`, in terms of the models of `IndexModel.lean`, about production's `chain::Values`, and specs of the helper functions of
`storage/src/index/spec.rs` the claims use. Checked; nothing here is trusted.
-/

@[expose] public section

open Aeneas Aeneas.Std Result

set_option linter.dupNamespace false
set_option linter.unusedTactic false
set_option linter.unnecessarySeqFocus false
set_option linter.unusedSimpArgs false

namespace commonware_verification_qmdb.index_spec


theorem iv_take_succ_eq (l : List Std.U64) (i : Nat) (h : i < l.length) :
    l.take (i + 1) = l.take i ++ [l[i]] := by
  rw [List.take_add_one, List.getElem?_eq_getElem h]; rfl

theorem vec_clone_spec (v : alloc.vec.Vec Std.U64) :
    alloc.vec.CloneVec.clone core.clone.CloneU64 v ⦃ r => r.val = v.val ⦄ := by
  unfold alloc.vec.CloneVec.clone
  step*
  subst s_post; rfl

theorem same_location_spec (a b : Option Std.U64) (h : a = b) :
    same_location a b ⦃ r => r = true ⦄ := by
  subst h; unfold same_location; cases a <;> simp

theorem chains_spec (chain : alloc.vec.Vec Std.U64) :
    chains chain ⦃ o => chainsList o = chain.val ⦄ := by
  unfold chains; step*
  · simp [chainsList]
    have : chain.len.val = 0 := by simp_all
    simp [alloc.vec.Vec.len] at this
    exact this
  · simp [chainsList]

theorem order_loop_spec (s : Slice Std.U64) (out : alloc.vec.Vec Std.U64) (i : Std.Usize)
    (hi : i.val ≤ s.val.length) (hf : out.val.length + i.val ≤ Usize.max) :
    order_loop s out i ⦃ r => r.val = out.val ++ (s.val.take i.val).reverse ⦄ := by
  unfold order_loop
  step*
  · scalar_tac
  · have ht := iv_take_succ_eq s.val i1.val (by omega)
    rw [r_post, out1_post, i2_post, show i.val = i1.val + 1 by omega, ]
    rw [ht]; simp [-List.take_append_getElem]
  · have : i.val = 0 := by scalar_tac
    simp [this]
termination_by i.val
decreasing_by scalar_decr_tac

theorem order_spec (head : Std.U64) (s : Slice Std.U64) (h : s.val.length + 1 ≤ Usize.max) :
    order head s ⦃ r => r.val = orderM head s.val ⦄ := by
  unfold order
  step*
  · step with order_loop_spec
    simp_all [orderM]








theorem iv_rev_take_succ (l : List Std.U64) (i : Nat) (h : i < l.length) :
    (l.take (i + 1)).reverse = l[i] :: (l.take i).reverse := by
  rw [iv_take_succ_eq l i h]; simp [-List.take_append_getElem]

abbrev ValuesInst := Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64

def tailOf (v : chain.Values Unit Std.U64 Chains) : List Std.U64 :=
  match v.rest with
  | none => (chainsList v.overflow).reverse
  | some s => (s.val.take v.left.val).reverse

def remOf (v : chain.Values Unit Std.U64 Chains) : List Std.U64 := v.head.toList ++ tailOf v

def InvV (v : chain.Values Unit Std.U64 Chains) : Prop :=
  match v.rest with
  | none => True
  | some s => v.left.val ≤ s.val.length

@[step]
theorem chains_chain_spec (o : Chains) :
    Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64.chain o () ⦃ s => s.val = chainsList o ⦄ := by
  unfold Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64.chain
  cases h : o.chain <;> simp [chainsList, h, alloc.vec.Vec.deref, Std.Array.empty]

@[step]
theorem values_new_spec (head : Std.U64) (o : Chains) :
    chain.Values.new ValuesInst (some head) o () ⦃ v => v.overflow = o ∧ InvV v ∧ remOf v = orderM head (chainsList o) ⦄ := by
  unfold chain.Values.new
  simp [InvV, remOf, tailOf, orderM]

@[step]
theorem values_next_value_spec (v : chain.Values Unit Std.U64 Chains) (hv : InvV v) :
    chain.Values.next_value ValuesInst v ⦃ r => r.2.overflow = v.overflow ∧ InvV r.2 ∧
      match remOf v with
      | [] => r.1 = none
      | x :: xs => r.1 = some x ∧ remOf r.2 = xs ⦄ := by
  unfold chain.Values.next_value chain.Values.probe
  simp only [core.option.Option.take]
  rcases v with ⟨head, ov, k, rest, left⟩
  cases head
  · cases k; cases rest
    · simp [core.option.Option.is_none]
      step*
      · have hl : x.val.length = 0 := by scalar_tac
        have : chainsList ov = [] := by rw [← x_post]; exact List.length_eq_zero_iff.mp hl
        simp [InvV, remOf, tailOf, this]
      · have hl : x.val.length = i1.val + 1 := by scalar_tac
        have e : (chainsList ov).reverse = x.val[i1.val] :: (x.val.take i1.val).reverse := by
          rw [← x_post, ← iv_rev_take_succ _ _ (by omega), ← hl, List.take_length]
        refine ⟨by simp [InvV]; omega, ?_⟩
        simp [remOf, tailOf, e, t2_post]
    · simp [core.option.Option.is_none]
      step*
      · simp [InvV, remOf, tailOf]
      · simp only [InvV] at hv; scalar_tac
      · simp only [InvV] at hv
        have hl : left.val = i1.val + 1 := by scalar_tac
        refine ⟨by simp [InvV]; omega, ?_⟩
        simp only [remOf, tailOf, hl]
        rw [iv_rev_take_succ _ _ (by omega)]
        simp [t2_post]
  · cases rest <;> simp [InvV, remOf, tailOf] at hv ⊢ <;> exact hv









theorem values_loop_false (seen : alloc.vec.Vec Std.U64) (v : chain.Values Unit Std.U64 Chains) :
    values_loop seen v false = ok seen := by
  rw [values_loop]; rfl

theorem values_loop_spec (seen : alloc.vec.Vec Std.U64) (v : chain.Values Unit Std.U64 Chains)
    (hv : InvV v) (hf : seen.val.length + (remOf v).length ≤ Usize.max) :
    values_loop seen v true ⦃ r => r.val = seen.val ++ remOf v ⦄ := by
  rw [values_loop]
  simp only [ite_true]
  have e : ({ v with key := () } : chain.Values Unit Std.U64 Chains) = v := rfl
  rw [e]
  rcases hr : remOf v with _ | ⟨x, xs⟩
  all_goals step*
  all_goals (try simp only [hr] at *)
  all_goals (try simp_all [values_loop_false])
  all_goals omega
termination_by (remOf v).length
decreasing_by all_goals (simp_all)






theorem values_spec (head : Std.U64) (o : Chains) (fits : (chainsList o).length + 1 ≤ Usize.max) :
    values (some head) o ⦃ r => r.val = orderM head (chainsList o) ⦄ := by
  unfold values
  step*
  have e : ({ values with key := () } : chain.Values Unit Std.U64 Chains) = values := rfl
  rw [e]
  step with values_loop_spec
  · simp_all [orderM]
  · simp_all

@[step]
theorem copied_spec (o : Option Std.U64) : copied o ⦃ r => r = o ⦄ := by
  unfold copied; cases o <;> simp

theorem get_loop_false (keys : Slice Std.U64) (key : Std.U64) (v : chain.Values Unit Std.U64 Chains)
    (found : Option Std.U64) : get_loop keys key v found false = ok found := by
  rw [get_loop]; rfl

theorem firstWithM_cons (x : Std.U64) (xs keys : List Std.U64) (key : Std.U64) (h : x.val < keys.length) :
    firstWithM (x :: xs) keys key = if keys[x.val] = key then some x else firstWithM xs keys key := by
  simp [firstWithM, keyAt, List.find?_cons, List.getElem?_eq_getElem h]
  split <;> simp_all

theorem iv_cast_usize_val (l : Std.U64) (n : Nat) (h : l.val < n) (hn : n ≤ Usize.max) :
    (UScalar.cast .Usize l).val = l.val := by
  rw [UScalar.cast_val_eq]; apply Nat.mod_eq_of_lt; scalar_tac

theorem get_loop_spec (keys : Slice Std.U64) (key : Std.U64) (v : chain.Values Unit Std.U64 Chains)
    (hv : InvV v) (hk : Keyed (remOf v) keys.val) :
    get_loop keys key v none true ⦃ r => r = firstWithM (remOf v) keys.val key ⦄ := by
  rw [get_loop]
  simp only [ite_true]
  have e : ({ v with key := () } : chain.Values Unit Std.U64 Chains) = v := rfl
  rw [e]
  apply Std.WP.spec_bind (values_next_value_spec v hv)
  rintro ⟨o, v1⟩ ⟨_, hv1, h3⟩
  rcases hr : remOf v with _ | ⟨x, xs⟩
  · rw [hr] at h3
    simp only at h3
    subst h3
    simp [copied, get_loop_false, firstWithM]
  · rw [hr] at h3 hk
    obtain ⟨rfl, hxs⟩ := h3
    simp only [Keyed, List.mem_cons] at hk
    have hx : x.val < keys.val.length := hk x (Or.inl rfl)
    have hc := iv_cast_usize_val x keys.val.length hx (by scalar_tac)
    rw [firstWithM_cons _ _ _ _ hx]
    simp only [copied, lift]
    step*
    · simp_all [get_loop_false]
    · simp only at hxs; rw [hxs]; intro l hl; exact hk l (Or.inr hl)
termination_by (remOf v).length
decreasing_by all_goals (simp_all)







theorem get_spec (head : Std.U64) (o : Chains) (keys : Slice Std.U64) (key : Std.U64)
    (keyed : Keyed (orderM head (chainsList o)) keys.val) :
    get (some head) o keys key ⦃ r => r = firstWithM (orderM head (chainsList o)) keys.val key ⦄ := by
  unfold get
  step*
  have e : ({ values with key := () } : chain.Values Unit Std.U64 Chains) = values := rfl
  rw [e]
  step with get_loop_spec
  simp_all




theorem same_values_loop_spec (a b : Slice Std.U64) (i : Std.Usize) (h : a.val = b.val)
    (hi : i.val ≤ a.val.length) :
    same_values_loop a b i ⦃ r => r = true ⦄ := by
  rw [same_values_loop]
  step*
termination_by a.val.length - i.val
decreasing_by scalar_decr_tac

theorem same_values_spec (a b : Slice Std.U64) (h : a.val = b.val) :
    same_values a b ⦃ r => r = true ⦄ := by
  unfold same_values
  step*
  exact same_values_loop_spec _ _ _ h (by simp)


theorem keyed_loop_spec (list keys : Slice Std.U64) (i : Std.Usize) (hi : i.val ≤ list.val.length) :
    keyed_loop list keys i ⦃ b => b = true → ∀ j, i.val ≤ j → (hj : j < list.val.length) →
      (list.val[j]'hj).val < keys.val.length ⦄ := by
  rw [keyed_loop]
  step*

termination_by list.val.length - i.val
decreasing_by scalar_decr_tac

theorem keyed_cast (list keys : Slice Std.U64) (hk : Keyed list.val keys.val) (j : Nat)
    (hj : j < list.val.length) :
    (UScalar.cast .Usize (list.val[j])).val = (list.val[j]).val ∧ (list.val[j]).val < keys.val.length := by
  have h1 : (list.val[j]).val < keys.val.length := hk _ (List.getElem_mem hj)
  exact ⟨iv_cast_usize_val _ keys.val.length h1 (by scalar_tac), h1⟩

theorem first_with_loop_spec (list keys : Slice Std.U64) (key : Std.U64) (i : Std.Usize)
    (hk : Keyed list.val keys.val) (hi : i.val ≤ list.val.length) :
    first_with_loop list keys key i ⦃ r => r = firstWithM (list.val.drop i.val) keys.val key ⦄ := by
  rw [first_with_loop]
  step*
  · have := keyed_cast list keys hk i.val (by scalar_tac); subst_vars; scalar_tac
  · have := keyed_cast list keys hk i.val (by scalar_tac)
    rw [List.drop_eq_getElem_cons (by scalar_tac), firstWithM_cons _ _ _ _ this.2]
    subst_vars; simp_all
  · have := keyed_cast list keys hk i.val (by scalar_tac)
    rw [List.drop_eq_getElem_cons (by scalar_tac), firstWithM_cons _ _ _ _ this.2, r_post,
      show i5.val = i.val + 1 by omega]
    subst_vars; simp_all
  · rw [List.drop_eq_nil_of_le (by scalar_tac)]; rfl
termination_by list.val.length - i.val
decreasing_by scalar_decr_tac

theorem unique_from_loop_spec (list keys : Slice Std.U64) (i j : Std.Usize)
    (hk : Keyed list.val keys.val) (hi : i.val < list.val.length) (hj : j.val ≤ list.val.length) :
    unique_from_loop list keys i j ⦃ _ => True ⦄ := by
  rw [unique_from_loop]
  step*
  · have := keyed_cast list keys hk i.val (by scalar_tac); subst_vars; scalar_tac
  · have := keyed_cast list keys hk j.val (by scalar_tac); subst_vars; scalar_tac
termination_by list.val.length - j.val
decreasing_by scalar_decr_tac

@[step]
theorem unique_from_spec (list keys : Slice Std.U64) (i : Std.Usize)
    (hk : Keyed list.val keys.val) (hi : i.val < list.val.length) :
    unique_from list keys i ⦃ _ => True ⦄ := by
  unfold unique_from
  step*
  exact unique_from_loop_spec _ _ _ _ hk hi (by scalar_tac)

theorem distinct_loop_spec (list keys : Slice Std.U64) (i : Std.Usize)
    (hk : Keyed list.val keys.val) (hi : i.val ≤ list.val.length) :
    distinct_loop list keys i ⦃ _ => True ⦄ := by
  rw [distinct_loop]
  step*
termination_by list.val.length - i.val
decreasing_by scalar_decr_tac


@[simp] theorem deref_val (v : alloc.vec.Vec Std.U64) : v.deref.val = v.val := by
  simp [alloc.vec.Vec.deref]

theorem too_long_spec (s : Slice Std.U64) :
    too_long s ⦃ b => b = false → s.val.length + 2 ≤ Usize.max ⦄ := by
  unfold too_long
  step*


theorem keyed_spec (list keys : Slice Std.U64) :
    keyed list keys ⦃ b => b = true → Keyed list.val keys.val ⦄ := by
  unfold keyed
  step with keyed_loop_spec
  intro x hx
  obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hx
  exact b_post b_post1 j (by simp) hj

theorem first_with_spec (list keys : Slice Std.U64) (key : Std.U64) (hk : Keyed list.val keys.val) :
    first_with list keys key ⦃ r => r = firstWithM list.val keys.val key ⦄ := by
  unfold first_with
  step with first_with_loop_spec
  simpa using r_post

theorem distinct_spec (list keys : Slice Std.U64) (hk : Keyed list.val keys.val) :
    distinct list keys ⦃ _ => True ⦄ := by
  unfold distinct
  exact distinct_loop_spec _ _ _ hk (by simp)

theorem replaceOrAppend_cons_neg (x : Std.U64) (xs keys : List Std.U64) (key new : Std.U64)
    (h : ¬ (keyAt keys x == some key) = true) :
    replaceOrAppend (x :: xs) keys key new = x :: replaceOrAppend xs keys key new := by
  unfold replaceOrAppend
  rw [List.findIdx?_cons]
  simp only [h]
  cases List.findIdx? (fun l => keyAt keys l == some key) xs <;> simp

theorem replaceOrAppend_cons_pos (x : Std.U64) (xs keys : List Std.U64) (key new : Std.U64)
    (h : (keyAt keys x == some key) = true) :
    replaceOrAppend (x :: xs) keys key new = new :: xs := by
  unfold replaceOrAppend
  rw [List.findIdx?_cons]
  simp [h]

theorem firstWithM_replaceOrAppend (L keys : List Std.U64) (key new : Std.U64)
    (hn : new.val < keys.length) (hkey : keys[new.val] = key) :
    firstWithM (replaceOrAppend L keys key new) keys key = some new := by
  have hp : (keyAt keys new == some key) = true := by
    simp [keyAt, List.getElem?_eq_getElem hn, hkey]
  induction L with
  | nil => simp [replaceOrAppend, firstWithM, hp]
  | cons x xs ih =>
    by_cases hx : (keyAt keys x == some key) = true
    · rw [replaceOrAppend_cons_pos _ _ _ _ _ hx]; simp [firstWithM, hp]
    · rw [replaceOrAppend_cons_neg _ _ _ _ _ hx]
      simp only [firstWithM, List.find?_cons] at ih ⊢
      simp only [hx]; exact ih

theorem keyed_replaceOrAppend (L keys : List Std.U64) (key new : Std.U64)
    (hk : Keyed L keys) (hn : new.val < keys.length) :
    Keyed (replaceOrAppend L keys key new) keys := by
  unfold replaceOrAppend
  split
  · intro l hl
    rcases List.mem_or_eq_of_mem_set hl with h | h
    · exact hk l h
    · subst h; exact hn
  · intro l hl
    rcases List.mem_append.mp hl with h | h
    · exact hk l h
    · simp at h; subst h; exact hn


theorem slice_len_cast_u64 (keys : Slice Std.U64) :
    (UScalar.cast .U64 keys.len).val = keys.val.length := by
  have h1 : keys.val.length ≤ Usize.max := by scalar_tac
  have h2 : Usize.max ≤ U64.max := by
    simp only [Usize.max, U64.max]; rcases System.Platform.numBits_eq with h | h <;> simp [Usize.numBits, U64.numBits, h]
  have h3 : keys.len.val = keys.val.length := by simp
  rw [UScalar.cast_val_eq, h3]; apply Nat.mod_eq_of_lt
  have h4 : (2:Nat) ^ UScalarTy.U64.numBits = 18446744073709551616 := by simp [UScalarTy.numBits]
  have h5 : U64.max = 18446744073709551615 := by simp [U64.max, U64.numBits]
  omega

end commonware_verification_qmdb.index_spec





