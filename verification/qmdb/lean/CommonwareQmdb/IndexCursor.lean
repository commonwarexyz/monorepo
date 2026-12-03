module

public import CommonwareQmdb.IndexModel

/-! # The cursor side of the chain interface

Proves `visit_spec` and `update_spec`, in terms of the models of `IndexModel.lean`, about production's `chain::Cursor`, together with `chains_spec_cursor`.
Checked; nothing here is trusted.
-/

@[expose] public section

open Aeneas Aeneas.Std Result

set_option linter.dupNamespace false
set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false

namespace commonware_verification_qmdb.index_spec
abbrev SI := index_spec.Slot.Insts.Commonware_verification_qmdbChainIndexEntryU64Tuple
abbrev OI := index_spec.Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64
abbrev TI := index_spec.Uncounted.Insts.Commonware_verification_qmdbChainTally
abbrev Cur := chain.Cursor Std.U64 Slot Chains Uncounted Unit

theorem ex_of_spec {α : Type} {m : Result α} {P : α → Prop} (h : m ⦃ r => P r ⦄) :
    ∃ r, m = ok r ∧ P r := by
  cases m <;> simp_all

theorem next_over (cur : Cur) (c : alloc.vec.Vec Std.U64) (i : Std.Usize)
    (hst : cur.state = .Active (.Overflow i)) (ht : cur.taken = some c) (hi : i.val < c.length)
    (h0 : 0 < i.val) :
    chain.Cursor.next SI OI TI cur ⦃ r => ∃ i1 : Std.Usize, i1.val = i.val - 1 ∧
      r.1 = some (c.val[i.val - 1]'(by scalar_tac)) ∧ r.2.1 = {cur with state := .Active (.Overflow i1)} ∧
      ∀ x, (r.2.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.next
  rw [hst]; simp only
  split
  · omega
  · step*
    rename_i h; rw [ht] at h; cases h
    refine ⟨i1, i1_post, by simp [t_post, i1_post], ?_, by simp⟩
    cases cur; simp_all

theorem next_over0 (cur : Cur) (i : Std.Usize)
    (hst : cur.state = .Active (.Overflow i)) (h0 : i.val = 0) :
    chain.Cursor.next SI OI TI cur ⦃ r => r.1 = none ∧ r.2.1 = {cur with state := .Done} ∧
      ∀ x, (r.2.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.next
  rw [hst]; simp only
  split
  · simp
  · simp_all

theorem next_start (cur : Cur) (e : Slot)
    (hst : cur.state = .NeedNext none) (he : cur.entry = some e) :
    chain.Cursor.next SI OI TI cur ⦃ r => r.1 = some e.value ∧ r.2.1 = {cur with state := .Active .Head} ∧
      ∀ x, (r.2.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.next
  rw [hst, he]; simp [SI, Slot.Insts.Commonware_verification_qmdbChainIndexEntryU64Tuple.get]

theorem next_head_none (cur : Cur)
    (hst : cur.state = .Active .Head) (ht : cur.taken = none) (ho : cur.overflow.chain = none) :
    chain.Cursor.next SI OI TI cur ⦃ r => r.1 = none ∧
      r.2.1 = {cur with taken := some (alloc.vec.Vec.new _), state := .Done} ∧
      ∀ x, (r.2.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.next chain.Cursor.take_chain
  rw [hst, ht]; simp [OI, Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64.is_empty, ho]

theorem next_head_some (cur : Cur) (e : Slot) (c : alloc.vec.Vec Std.U64)
    (hst : cur.state = .Active .Head) (ht : cur.taken = none) (he : cur.entry = some e)
    (ho : cur.overflow.chain = some c) (hc : 0 < c.length) :
    chain.Cursor.next SI OI TI cur ⦃ r => ∃ i1 : Std.Usize, i1.val = c.length - 1 ∧
      r.1 = some (c.val[c.length - 1]'(by scalar_tac)) ∧
      r.2.1 = {cur with overflow := ⟨none⟩, taken := some c, state := .Active (.Overflow i1)} ∧
      ∀ x, (r.2.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.next chain.Cursor.take_chain chain.Cursor.key
  rw [hst, ht, he]
  simp [OI, Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64.is_empty, ho,
    Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64.take, SI,
    Slot.Insts.Commonware_verification_qmdbChainIndexEntryU64Tuple.key, core.option.Option.take]
  split
  · rename_i h; simp [alloc.vec.Vec.length, h] at hc
  · step*
    refine ⟨i, by scalar_tac, by simp [i_post, i_post1, t_post], by simp [he], by simp⟩

theorem take_rev {α : Type} (l : List α) (n : Nat) (h : n < l.length) :
    (l.take (n + 1)).reverse = l[n] :: (l.take n).reverse := by
  rw [List.take_add_one, List.getElem?_eq_getElem h, Option.toList_some, List.reverse_append]
  rfl

theorem visit_over (back : Cur → Chains) (seen : alloc.vec.Vec Std.U64) (cur : Cur)
    (c : alloc.vec.Vec Std.U64) (i : Std.Usize)
    (hst : cur.state = .Active (.Overflow i)) (ht : cur.taken = some c) (hi : i.val < c.length)
    (hs : seen.length + i.val < Usize.max) :
    visit_loop back seen cur true ⦃ r => r.1.val = seen.val ++ (c.val.take i.val).reverse ∧
      r.2.1 = cur.entry ∧ r.2.2.1 = cur.overflow ∧ r.2.2.2.1 = some c ∧ r.2.2.2.2.1 = .Done ⦄ := by
  unfold visit_loop
  simp only [ite_true]
  by_cases h0 : i.val = 0
  · obtain ⟨⟨a, b, d⟩, heq, h1, h2, -⟩ := ex_of_spec (next_over0 cur i hst h0)
    rw [heq]
    simp only at h1 h2
    subst h1 h2
    unfold visit_loop
    simp [ht, h0]
  · obtain ⟨⟨a, b, d⟩, heq, i1, hi1, h1, h2, -⟩ := ex_of_spec (next_over cur c i hst ht hi (by omega))
    rw [heq]
    simp only at h1 h2
    subst h1 h2
    step as ⟨seen1, seen1_post⟩
    refine Std.WP.spec_mono (visit_over _ seen1 {cur with state := .Active (.Overflow i1)} c i1 rfl ht (by scalar_tac) (by scalar_tac)) ?_
    rintro r ⟨r1, r2, r3, r4, r5⟩
    refine ⟨?_, r2, r3, r4, r5⟩
    rw [r1, seen1_post]
    have e : i.val = i1.val + 1 := by omega
    have e2 : i.val - 1 = i1.val := by omega
    simp only [e2, e]
    have hb : i1.val < c.val.length := by simp only [alloc.vec.Vec.length] at hi; omega
    rw [take_rev _ _ hb]
    simp only [Nat.add_sub_cancel, List.append_assoc, List.singleton_append]
termination_by i.val
decreasing_by scalar_tac

def chainsOf (chain : alloc.vec.Vec Std.U64) : Chains :=
  if chain.val = [] then ⟨none⟩ else ⟨some chain⟩

theorem chains_eq (chain : alloc.vec.Vec Std.U64) : chains chain = ok (chainsOf chain) := by
  unfold chains chainsOf
  by_cases h : chain.val = [] <;> simp [h]

theorem chains_spec_cursor (chain : alloc.vec.Vec Std.U64) :
    chains chain ⦃ o => chainsList o = chain.val ⦄ := by
  rw [chains_eq]; unfold chainsOf chainsList
  by_cases h : chain.val = [] <;> simp [h]

theorem chainsList_chainsOf (chain : alloc.vec.Vec Std.U64) : chainsList (chainsOf chain) = chain.val := by
  unfold chainsOf chainsList
  by_cases h : chain.val = [] <;> simp [h]

def takenList (cur : Cur) : List Std.U64 :=
  match cur.taken with
  | none => chainsList cur.overflow
  | some c => if c.val = [] then chainsList cur.overflow else c.val

theorem finish_spec (cur : Cur) (e : Slot) (he : cur.entry = some e)
    (hst : cur.state ≠ .EntryRemoved) :
    chain.Cursor.finish SI OI TI cur ⦃ r => r.1.entry = some e ∧
      chainsList r.1.overflow = takenList cur ∧ ∀ x, (r.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.finish takenList
  rcases cur with ⟨en, ov, tk, st, ta⟩
  simp only at he hst ⊢
  subst he
  cases st <;> simp at hst <;> rcases tk with _ | c <;> simp [core.option.Option.take, chain.Cursor.key, SI, OI, Chains.Insts.Commonware_verification_qmdbChainOverflowMapTupleU64.put, Slot.Insts.Commonware_verification_qmdbChainIndexEntryU64Tuple.key, chainsList] <;>
    split <;> simp_all

theorem visit_loop_start (back : Cur → Chains) (head : Std.U64) (chain : alloc.vec.Vec Std.U64)
    (fits : chain.val.length + 2 ≤ Usize.max) :
    visit_loop back (alloc.vec.Vec.new _)
      {entry := some {value := head}, overflow := chainsOf chain, taken := none,
       state := .NeedNext none, tally := ()} true
    ⦃ r => r.1.val = orderM head chain.val ∧ r.2.1 = some {value := head} ∧ r.2.2.2.2.1 = .Done ⦄ := by
  unfold visit_loop
  simp only [ite_true]
  obtain ⟨⟨a, b, d⟩, heq, h1, h2, -⟩ := ex_of_spec (next_start
    {entry := some {value := head}, overflow := chainsOf chain, taken := none,
       state := .NeedNext none, tally := ()} _ rfl rfl)
  rw [heq]
  simp only at h1 h2
  subst h1 h2
  step as ⟨s1, s1_post⟩
  unfold visit_loop
  simp only [ite_true]
  by_cases hc : chain.val = []
  · have hco : (chainsOf chain).chain = none := by simp [chainsOf, hc]
    obtain ⟨⟨a, b, d⟩, heq, h1, h2, -⟩ := ex_of_spec (next_head_none ({entry := some {value := head}, overflow := chainsOf chain, taken := none, state := .Active .Head, tally := ()} : Cur) rfl rfl hco)
    rw [heq]
    simp only at h1 h2
    subst h1 h2
    unfold visit_loop
    simp [s1_post, orderM, hc]
  · have hco : (chainsOf chain).chain = some chain := by simp [chainsOf, hc]
    have hlen : 0 < chain.length := by
      simp only [alloc.vec.Vec.length]; exact List.length_pos_iff.mpr hc
    obtain ⟨⟨a, b, d⟩, heq, i1, hi1, h1, h2, -⟩ :=
      ex_of_spec (next_head_some ({entry := some {value := head}, overflow := chainsOf chain, taken := none, state := .Active .Head, tally := ()} : Cur) _ chain rfl rfl rfl hco hlen)
    rw [heq]
    simp only at h1 h2
    subst h1 h2
    step as ⟨s2, s2_post⟩
    refine Std.WP.spec_mono (visit_over _ s2 _ chain i1 rfl rfl (by scalar_tac)
      (by have : s2.val.length = 2 := (by simp [s2_post, s1_post]); scalar_tac)) ?_
    rintro r ⟨r1, r2, -, -, r5⟩
    refine ⟨?_, r2, r5⟩
    rw [r1, s2_post, s1_post, hi1]
    have hl : chain.length - 1 < chain.val.length := by simp only [alloc.vec.Vec.length] at hlen ⊢; omega
    have := take_rev chain.val (chain.length - 1) hl
    simp only [alloc.vec.Vec.length] at this hlen
    rw [Nat.sub_add_cancel hlen, List.take_length] at this
    simp only [orderM, this, alloc.vec.Vec.length]
    simp

theorem take_entry_eq (cur : Cur) :
    chain.Cursor.take_entry SI OI TI cur =
      ok (cur.entry, {cur with entry := none}, fun c => {cur with overflow := c.overflow}) := by
  unfold chain.Cursor.take_entry; simp [core.option.Option.take]

theorem visit_spec (head : Std.U64) (chain : alloc.vec.Vec Std.U64)
    (fits : chain.val.length + 2 ≤ Usize.max) :
    visit head chain ⦃ r => r.val = orderM head chain.val ++ [head] ⦄ := by
  unfold visit
  simp only [chains_eq, _root_.commonware_verification_qmdb.chain.Cursor.new, bind_tc_ok]
  step with visit_loop_start _ head chain fits as ⟨r, o, c, t, s, h1, h2, h3⟩
  subst h2 h3
  step with finish_spec {entry := some ⟨head⟩, overflow := c, taken := t, state := .Done, tally := ()} ⟨head⟩ rfl (by simp) as ⟨f, fb, f1, f2, f3⟩
  simp only [take_entry_eq, f1, bind_tc_ok]
  have hl : r.val.length < Usize.max := by simp [h1, orderM]; omega
  step*

abbrev UOut := Option Slot × Chains × Option (alloc.vec.Vec Std.U64) × chain.State × Uncounted ×
  Bool × (Chains → Chains)

def Hit (keys : Slice Std.U64) (key l : Std.U64) : Prop := keyAt keys.val l = some key

theorem update_over (back : Cur → Chains) (keys : Slice Std.U64) (key : Std.U64) (cur : Cur)
    (c : alloc.vec.Vec Std.U64) (i : Std.Usize)
    (hb : ∀ x, back x = x.overflow)
    (hst : cur.state = .Active (.Overflow i)) (ht : cur.taken = some c) (hi : i.val < c.length)
    (hk : ∀ m (hm : m < c.val.length), (c.val[m]'hm).val < keys.val.length) :
    update_loop back keys key cur false true ⦃ (r : UOut) =>
      r.1 = cur.entry ∧ r.2.1 = cur.overflow ∧ r.2.2.1 = some c ∧ (∀ x, r.2.2.2.2.2.2 x = x) ∧
      ((r.2.2.2.2.2.1 = true ∧ ∃ j : Std.Usize, ∃ hj : j.val < i.val,
          r.2.2.2.1 = .Active (.Overflow j) ∧ Hit keys key (c.val[j.val]'(by scalar_tac)) ∧
          ∀ m (hm : j.val < m) (hm2 : m < i.val), ¬ Hit keys key (c.val[m]'(by scalar_tac))) ∨
       (r.2.2.2.2.2.1 = false ∧ r.2.2.2.1 = .Done ∧
          ∀ m (hm2 : m < i.val), ¬ Hit keys key (c.val[m]'(by scalar_tac)))) ⦄ := by
  unfold update_loop
  simp only [ite_true]
  by_cases h0 : i.val = 0
  · obtain ⟨⟨a, b, d⟩, heq, h1, h2, h3⟩ := ex_of_spec (next_over0 cur i hst h0)
    rw [heq]
    simp only at h1 h2 h3
    subst h1 h2
    unfold update_loop
    simp [ht, h0, hb, h3]
  · obtain ⟨⟨a, b, d⟩, heq, i1, hi1, h1, h2, h3⟩ := ex_of_spec (next_over cur c i hst ht hi (by omega))
    rw [heq]
    simp only at h1 h2 h3
    subst h1 h2
    have e2 : i.val - 1 = i1.val := by omega
    have hb1 : i1.val < c.val.length := by simp only [alloc.vec.Vec.length] at hi; omega
    simp only [e2, bind_tc_ok]
    have hk1 := hk i1.val hb1
    step with UScalar.cast_inBounds_spec .Usize (c.val[i1.val]'hb1) (by scalar_tac) as ⟨u, u_post⟩
    step as ⟨kv, kv_post⟩
    have hit : Hit keys key (c.val[i1.val]'hb1) ↔ kv = key := by
      simp only [Hit, keyAt, List.getElem?_eq_getElem hk1, Option.some.injEq, kv_post]
      simp only [u_post]
    split
    · rename_i hkey
      unfold update_loop
      simp [hb, h3, ht]
      refine ⟨⟨by omega, hit.mpr hkey⟩, ?_⟩
      intro m hm hm2; omega
    · rename_i hkey
      refine Std.WP.spec_mono (update_over (fun x => back {cur with overflow := (d x).overflow}) keys key {cur with state := .Active (.Overflow i1)} c i1
        (by intro x; rw [hb]; exact h3 x) rfl ht hb1 hk) ?_
      rintro r ⟨r1, r2, r3, r4, r5⟩
      refine ⟨r1, r2, r3, r4, ?_⟩
      have hn : ¬ Hit keys key (c.val[i1.val]'hb1) := fun h => hkey (hit.mp h)
      rcases r5 with ⟨f, j, hj, hs, hh, hm⟩ | ⟨f, hs, hm⟩
      · refine Or.inl ⟨f, j, by omega, hs, hh, fun m h1 h2 => ?_⟩
        by_cases hmi : m = i1.val
        · simp only [hmi]; exact hn
        · exact hm m h1 (by omega)
      · refine Or.inr ⟨f, hs, fun m h2 => ?_⟩
        by_cases hmi : m = i1.val
        · simp only [hmi]; exact hn
        · exact hm m (by omega)
termination_by i.val
decreasing_by all_goals omega

theorem update_start (back : Cur → Chains) (head : Std.U64) (chain : alloc.vec.Vec Std.U64)
    (keys : Slice Std.U64) (key : Std.U64)
    (hb : ∀ x, back x = x.overflow) (keyed : Keyed (orderM head chain.val) keys.val) :
    update_loop back keys key
      {entry := some {value := head}, overflow := chainsOf chain, taken := none,
       state := .NeedNext none, tally := ()} false true ⦃ (r : UOut) =>
      r.1 = some {value := head} ∧ (∀ x, r.2.2.2.2.2.2 x = x) ∧
      ((r.2.2.2.2.2.1 = true ∧ r.2.2.2.1 = .Active .Head ∧ r.2.2.1 = none ∧
          r.2.1 = chainsOf chain ∧ Hit keys key head) ∨
       (r.2.2.2.2.2.1 = true ∧ ¬ Hit keys key head ∧ ∃ j : Std.Usize, ∃ hj : j.val < chain.val.length,
          r.2.2.2.1 = .Active (.Overflow j) ∧ r.2.2.1 = some chain ∧ r.2.1 = ⟨none⟩ ∧
          Hit keys key (chain.val[j.val]'hj) ∧
          ∀ m (hm : j.val < m) (hm2 : m < chain.val.length), ¬ Hit keys key (chain.val[m]'hm2)) ∨
       (r.2.2.2.2.2.1 = false ∧ ¬ Hit keys key head ∧ r.2.2.2.1 = .Done ∧ r.2.1 = ⟨none⟩ ∧
          (∃ t, r.2.2.1 = some t ∧ t.val = chain.val) ∧
          ∀ m (hm2 : m < chain.val.length), ¬ Hit keys key (chain.val[m]'hm2))) ⦄ := by
  have hkh : head.val < keys.val.length := keyed head (by simp [orderM])
  have hkc : ∀ m (hm : m < chain.val.length), (chain.val[m]'hm).val < keys.val.length :=
    fun m hm => keyed _ (by simp [orderM])
  unfold update_loop
  simp only [ite_true]
  obtain ⟨⟨a, b, d⟩, heq, h1, h2, h3⟩ := ex_of_spec (next_start
    {entry := some {value := head}, overflow := chainsOf chain, taken := none,
       state := .NeedNext none, tally := ()} _ rfl rfl)
  rw [heq]
  simp only at h1 h2 h3
  subst h1 h2
  step with UScalar.cast_inBounds_spec .Usize head (by scalar_tac) as ⟨u, u_post⟩
  step as ⟨kv, kv_post⟩
  have hit : Hit keys key head ↔ kv = key := by
    simp only [Hit, keyAt, List.getElem?_eq_getElem hkh, Option.some.injEq, kv_post, u_post]
  split
  · rename_i hkey
    unfold update_loop
    simp [hb, h3]
    exact hit.mpr hkey
  · rename_i hkey
    have hn : ¬ Hit keys key head := fun h => hkey (hit.mp h)
    unfold update_loop
    simp only [ite_true]
    by_cases hc : chain.val = []
    · have hco : (chainsOf chain).chain = none := by simp [chainsOf, hc]
      obtain ⟨⟨a, b, d'⟩, heq', h1', h2', h3'⟩ := ex_of_spec (next_head_none ({entry := some {value := head}, overflow := chainsOf chain, taken := none, state := .Active .Head, tally := ()} : Cur) rfl rfl hco)
      rw [heq']
      simp only at h1' h2' h3'
      subst h1' h2'
      unfold update_loop
      simp [hb, h3, h3', hn, hc, chainsOf]
    · have hco : (chainsOf chain).chain = some chain := by simp [chainsOf, hc]
      have hlen : 0 < chain.length := by
        simp only [alloc.vec.Vec.length]; exact List.length_pos_iff.mpr hc
      obtain ⟨⟨a, b, d'⟩, heq', i1, hi1, h1', h2', h3'⟩ :=
        ex_of_spec (next_head_some ({entry := some {value := head}, overflow := chainsOf chain, taken := none, state := .Active .Head, tally := ()} : Cur) _ chain rfl rfl rfl hco hlen)
      rw [heq']
      simp only at h1' h2' h3'
      subst h1' h2'
      have hb1 : chain.length - 1 < chain.val.length := by simp only [alloc.vec.Vec.length] at hlen ⊢; omega
      have hk1 := hkc _ hb1
      step with UScalar.cast_inBounds_spec .Usize (chain.val[chain.length - 1]'hb1) (by scalar_tac) as ⟨u', u'_post⟩
      step as ⟨kv', kv'_post⟩
      have hit' : Hit keys key (chain.val[chain.length - 1]'hb1) ↔ kv' = key := by
        simp only [Hit, keyAt, List.getElem?_eq_getElem hk1, Option.some.injEq, kv'_post, u'_post]
      split
      · rename_i hkey'
        unfold update_loop
        simp [hb, h3, h3', hn]
        have e : i1.val = chain.val.length - 1 := by simp only [alloc.vec.Vec.length] at hi1; omega
        refine ⟨⟨by omega, ?_⟩, fun m h1 h2 => by omega⟩
        simp only [alloc.vec.Vec.length] at hit'
        simp only [e]; exact hit'.mpr hkey'
      · rename_i hkey'
        have hn' : ¬ Hit keys key (chain.val[chain.length - 1]'hb1) := fun h => hkey' (hit'.mp h)
        refine Std.WP.spec_mono (update_over _ keys key _ chain i1 ?_ rfl rfl
          (by simp only [alloc.vec.Vec.length] at hi1 hlen ⊢; omega) hkc) ?_
        · intro x; simp only [hb, h3, h3']
        rintro r ⟨r1, r2, r3, r4, r5⟩
        simp only at r1 r2
        have e : i1.val = chain.val.length - 1 := by simp only [alloc.vec.Vec.length] at hi1; omega
        simp only [alloc.vec.Vec.length] at hn'
        refine ⟨r1, r4, ?_⟩
        rcases r5 with ⟨f, j, hj, hs, hh, hm⟩ | ⟨f, hs, hm⟩
        · refine Or.inr (Or.inl ⟨f, hn, j, by omega, hs, r3, r2, hh, fun m h1 h2 => ?_⟩)
          by_cases hmi : m = chain.val.length - 1
          · simp only [hmi]; exact hn'
          · exact hm m h1 (by omega)
        · refine Or.inr (Or.inr ⟨f, hn, hs, r2, ⟨chain, r3, rfl⟩, fun m h2 => ?_⟩)
          by_cases hmi : m = chain.val.length - 1
          · simp only [hmi]; exact hn'
          · exact hm m (by omega)

theorem rev_set {α : Type} (l : List α) (j : Nat) (hj : j < l.length) (v : α) :
    (l.set j v).reverse = l.reverse.set (l.length - 1 - j) v := by
  apply List.ext_getElem
  · simp
  · intro n h1 h2
    simp only [List.length_set, List.length_reverse] at h1 h2
    simp only [List.getElem_reverse, List.getElem_set, List.length_set, List.length_reverse]
    split <;> split <;> first | rfl | omega

theorem hit_iff (keys : Slice Std.U64) (key l : Std.U64) :
    (keyAt keys.val l == some key) = true ↔ Hit keys key l := by
  simp [Hit]

theorem roa_head (head : Std.U64) (c : List Std.U64) (keys : Slice Std.U64) (key new : Std.U64)
    (hh : Hit keys key head) :
    replaceOrAppend (orderM head c) keys.val key new = new :: c.reverse := by
  have : (keyAt keys.val head == some key) = true := (hit_iff _ _ _).mpr hh
  simp [replaceOrAppend, orderM, List.findIdx?_cons, this]

theorem roa_none (head : Std.U64) (c : List Std.U64) (keys : Slice Std.U64) (key new : Std.U64)
    (hn : ¬ Hit keys key head) (hm : ∀ m (hm : m < c.length), ¬ Hit keys key (c[m]'hm)) :
    replaceOrAppend (orderM head c) keys.val key new = orderM head (new :: c) := by
  have : List.findIdx? (fun l => keyAt keys.val l == some key) (orderM head c) = none := by
    rw [List.findIdx?_eq_none_iff]
    intro x hx
    simp only [orderM, List.mem_cons, List.mem_reverse] at hx
    rw [Bool.eq_false_iff]; intro h; rw [hit_iff] at h
    rcases hx with rfl | hx
    · exact hn h
    · obtain ⟨m, hm', rfl⟩ := List.mem_iff_getElem.mp hx
      exact hm m hm' h
  simp only [orderM] at this
  simp [replaceOrAppend, this, orderM]

theorem roa_over (head : Std.U64) (c : List Std.U64) (keys : Slice Std.U64) (key new : Std.U64)
    (hn : ¬ Hit keys key head) (j : Nat) (hj : j < c.length) (hh : Hit keys key (c[j]'hj))
    (hm : ∀ m (h1 : j < m) (hm : m < c.length), ¬ Hit keys key (c[m]'hm)) :
    replaceOrAppend (orderM head c) keys.val key new = orderM head (c.set j new) := by
  have : List.findIdx? (fun l => keyAt keys.val l == some key) (orderM head c) = some (c.length - j) := by
    rw [List.findIdx?_eq_some_iff_getElem]
    refine ⟨by simp only [orderM, List.length_cons, List.length_reverse]; omega, ?_, ?_⟩
    · rw [hit_iff]
      have e : c.length - j = (c.length - 1 - j) + 1 := by omega
      simp only [orderM, e, List.getElem_cons_succ, List.getElem_reverse]
      have e2 : c.length - 1 - (c.length - 1 - j) = j := by omega
      simp only [e2]; exact hh
    · intro k hk
      rw [hit_iff]
      cases k with
      | zero => simpa [orderM] using hn
      | succ k =>
        simp only [orderM, List.getElem_cons_succ, List.getElem_reverse]
        exact hm _ (by omega) _
  simp only [orderM] at this
  simp only [replaceOrAppend, this, orderM, rev_set c j hj]
  have e : c.length - j = (c.length - 1 - j) + 1 := by omega
  rw [e, List.set_cons_succ]

theorem cupdate_head (cur : Cur) (e : Slot) (new : Std.U64)
    (hst : cur.state = .Active .Head) (he : cur.entry = some e) :
    chain.Cursor.update SI OI TI cur new ⦃ r => r.1 = {cur with entry := some ⟨new⟩} ∧
      ∀ x, (r.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.update chain.Cursor.set_head
  rw [hst, he]
  simp [Slot.Insts.Commonware_verification_qmdbChainIndexEntryU64Tuple.get_mut]

theorem cupdate_over (cur : Cur) (c : alloc.vec.Vec Std.U64) (j : Std.Usize) (new : Std.U64)
    (hst : cur.state = .Active (.Overflow j)) (ht : cur.taken = some c) (hj : j.val < c.length) :
    chain.Cursor.update SI OI TI cur new ⦃ r => ∃ c' : alloc.vec.Vec Std.U64, c'.val = c.val.set j.val new ∧
      r.1 = {cur with taken := some c'} ∧ ∀ x, (r.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.update
  rw [hst, ht]
  simp only
  step*
  refine ⟨index_mut_back new, ?_, rfl, fun _ => trivial⟩
  simp [index_mut_back_post]

theorem cinsert_done (cur : Cur) (t : alloc.vec.Vec Std.U64) (new : Std.U64)
    (hst : cur.state = .Done) (ht : cur.taken = some t) (hl : t.val.length + 1 ≤ Usize.max) :
    chain.Cursor.insert SI OI TI cur new ⦃ r => ∃ t' : alloc.vec.Vec Std.U64, t'.val = new :: t.val ∧
      r.1 = {cur with taken := some t'} ∧ ∀ x, (r.2 x).overflow = x.overflow ⦄ := by
  unfold chain.Cursor.insert chain.Cursor.take_chain chain.insert_at
  rw [hst, ht]
  simp [TI, Uncounted.Insts.Commonware_verification_qmdbChainTally.item_added]
  rw [ht]
  simp only
  split
  · rename_i h0
    step*
    have h := congrArg (fun x : Std.Usize => x.val) h0
    simp only [UScalar.ofNatCore_val_eq] at h
    have hnil : t.val = [] := List.eq_nil_of_length_eq_zero (by scalar_tac)
    refine ⟨chain2, ?_, by rw [hst], fun _ => trivial⟩
    rw [chain2_post, hnil]; rfl
  · rename_i h0
    step*
    refine ⟨chain2, by simp [chain2_post], by rw [hst], fun _ => trivial⟩

theorem update_spec (head : Std.U64) (chain : alloc.vec.Vec Std.U64) (keys : Slice Std.U64)
    (key new : Std.U64) (fits : chain.val.length + 2 ≤ Usize.max)
    (keyed : Keyed (orderM head chain.val) keys.val) :
    update head chain keys key new ⦃ r => ∃ h, r.1 = some h ∧
      orderM h (chainsList r.2) = replaceOrAppend (orderM head chain.val) keys.val key new ⦄ := by
  have hs := update_start (fun c1 => let ⟨ _, c2, _, _, _ ⟩ := c1; c2) head chain keys key
    (fun x => rfl) keyed
  unfold update
  simp only [chains_eq, _root_.commonware_verification_qmdb.chain.Cursor.new, bind_tc_ok]
  step with hs as ⟨o, c, t, s, found, back, h1, h2, h3⟩
  subst h1
  rcases h3 with ⟨hf, hs', ht, hc, hh⟩ | ⟨hf, hn, j, hj, hs', ht, hc, hh, hm⟩ |
    ⟨hf, hn, hs', hc, ⟨t', ht, htv⟩, hm⟩
  · subst hf hs' ht hc
    simp only [ite_true]
    step with cupdate_head as ⟨cu, cu1, cu2⟩
    case he => rfl
    obtain ⟨cc, cb⟩ := cu
    simp only at cu1 cu2
    subst cu1
    step with finish_spec as ⟨fc, fb, f1, f2, f3⟩
    case he => rfl
    simp only [take_entry_eq, f1, bind_tc_ok]
    have hr := roa_head head chain.val keys key new hh
    simp only [orderM] at hr
    simp [h2, cu2, f3, f2, takenList, chainsList_chainsOf, hr, orderM]
  · subst hf hs' ht hc
    simp only [ite_true]
    step with cupdate_over as ⟨cu, c', hc', cu1, cu2⟩
    obtain ⟨cc, cb⟩ := cu
    simp only at cu1 cu2
    subst cu1
    step with finish_spec as ⟨fc, fb, f1, f2, f3⟩
    case he => rfl
    simp only [take_entry_eq, f1, bind_tc_ok]
    have hr := roa_over head chain.val keys key new hn j.val hj hh hm
    have hne : chain.val ≠ [] := List.ne_nil_of_length_pos (by omega)
    simp [h2, cu2, f3, f2, takenList, hr, hc', hne]
  · subst hf hs' hc ht
    simp only [Bool.false_eq_true, ite_false]
    step with cinsert_done as ⟨cu, t2, ht2, cu1, cu2⟩
    case ht => rfl
    case hl => rw [htv]; omega
    obtain ⟨cc, cb⟩ := cu
    simp only at cu1 cu2
    subst cu1
    step with finish_spec as ⟨fc, fb, f1, f2, f3⟩
    case he => rfl
    simp only [take_entry_eq, f1, bind_tc_ok]
    have hr := roa_none head chain.val keys key new hn hm
    simp [h2, cu2, f3, f2, takenList, hr, ht2, htv]

end commonware_verification_qmdb.index_spec
