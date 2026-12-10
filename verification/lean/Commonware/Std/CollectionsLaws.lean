import Commonware.Std.Collections
import Commonware.Std.IterLaws
import Commonware.Std.BTreeMapModel

/-!
# Laws of the `BTreeMap` and `Vec` models, for `u64` keys

```text
 keys m                      = pure (Keys of keyList m)       ascending when WF m
 keys().next()               = first m                        the smallest key
 keys().next_back()          = last m                         the largest key
 lookup in get/remove/entry  = BTreeMapModel.lookup           some exactly on keyList
 insert, remove              keep WF, change lookup at one key only
 keys().rev().take(n).copied().collect()  = the n largest keys, largest first
```
-/

namespace Commonware.Std.CollectionsLaws

open alloc.collections.btree.map core.iter.traits.iterator core.iter.traits.double_ended
open Commonware.Std.BTreeMapModel Commonware.Std.IterLaws Commonware.Std.Collections
open Commonware

variable {V A : Type}

/-! ## Keys -/

/-- `keys` is the key list of the map. -/
theorem keys_eq (m : BTreeMap U64 V A) :
    BTreeMap.keys m = pure (⟨keyList m⟩ : Keys U64 V) := rfl

/-- `Keys` walks its keys from the front. -/
theorem pureNext_keys {K : Type} : PureNext (I := Keys K V) (·.rest) :=
  fun ks => ⟨⟨ks.rest.tail⟩, rfl, rfl⟩

/-- `Keys` walks its keys from the back. -/
theorem pureNextBack_keys {K : Type} : PureNextBack (I := Keys K V) (·.rest) :=
  fun ks => ⟨⟨ks.rest.dropLast⟩, rfl, rfl⟩

/-- `keys().next()` is the first key of the map. -/
theorem keys_next (m : BTreeMap U64 V A) :
    Iterator.next (⟨keyList m⟩ : Keys U64 V) = pure (first m, ⟨(keyList m).tail⟩) := rfl

/-- `keys().next_back()` is the last key of the map. -/
theorem keys_next_back (m : BTreeMap U64 V A) :
    DoubleEndedIterator.next_back (⟨keyList m⟩ : Keys U64 V) =
      pure (last m, ⟨(keyList m).dropLast⟩) := rfl

/-- `Option<&u64>::copied` returns its argument. -/
theorem option_copied_eq (o : Option U64) : core.option.Option_RefT.copied o = pure o := rfl

/-- The shape `recover_by_walking_lengths` reads: `keys` is pure, its `next` returns the
first key and its `next_back` the last one, with no effect. -/
theorem keys_model (m : BTreeMap U64 V A) :
    ∃ ks, BTreeMap.keys m = pure ks ∧
      (∃ r, Iterator.next ks = pure (first m, r)) ∧
      ∃ r, DoubleEndedIterator.next_back ks = pure (last m, r) :=
  ⟨_, keys_eq m, ⟨_, keys_next m⟩, ⟨_, keys_next_back m⟩⟩

/-- On a well formed map the first key is the smallest key and the last key the largest. -/
theorem first_last_bounds {m : BTreeMap U64 V A} (h : WF m) {a b : U64}
    (ha : first m = some a) (hb : last m = some b) :
    ∀ k ∈ keyList m, a ≤ k ∧ k ≤ b :=
  fun _ hk => ⟨first_le h ha hk, le_last h hb hk⟩

/-- `keys().rev().take(n).copied().collect::<Vec<_>>()` is the `n` largest keys, largest
first. Terminates, never panics, leaves the world unchanged. -/
theorem wp_largest_keys (m : BTreeMap U64 V A) (n : Usize)
    {Q : Post (alloc.vec.Vec U64 alloc.alloc.Global)} {w : World}
    (hq : Q.ok (((keyList m).reverse.take n.val.toNat).toArray) w) :
    wp (do
      let ks ← BTreeMap.keys m
      let r ← Iterator.rev ks
      let t ← Iterator.take r n
      let c ← Iterator.copied (T := U64) t
      Iterator.collect (Self := core.iter.adapters.copied.Copied
          (core.iter.adapters.take.Take (core.iter.adapters.rev.Rev (Keys U64 V))))
        (B := alloc.vec.Vec U64 alloc.alloc.Global) c) Q w := by
  simp only [keys_eq, rev_eq, take_eq, IterLaws.copied_eq, pure_bind]
  exact wp_collect_vec (pureNext_copied (pureNext_take (pureNext_rev pureNextBack_keys))) _ hq

/-- `keys().any(f)` with a pure predicate is `List.any` over the keys. -/
theorem wp_keys_any (m : BTreeMap U64 V A) (p : U64 → Bool) (f : U64 → M Bool)
    (hf : ∀ x, f x = pure (p x)) {Q : Post (Bool × Keys U64 V)} {w : World}
    (hq : ∀ r, Q.ok ((keyList m).any p, r) w) :
    wp (do let ks ← BTreeMap.keys m; Iterator.any ks f) Q w := by
  simp only [keys_eq, pure_bind]
  exact wp_any pureNext_keys p f hf _ hq

/-! ## Lookup, insert, remove -/

/-- On `u64` a stored key matches exactly when it is equal. -/
theorem hits_u64 (q k : U64) : hits (K := U64) q k = (q == k) := by
  unfold hits
  by_cases h : q = k
  · subst h; simp [Borrows.view]
  · have h1 : (compare q k == .eq) = false := by
      simpa using fun he : compare q k = .eq => h (Std.compare_eq_iff_eq.mp he)
    have h2 : (q == k) = false := by simpa using h
    simp only [Borrows.view, id, h1, h2]

/-- The lookup of the models is `List.lookup`. -/
theorem lookup_u64 (q : U64) (l : List (U64 × V)) : Collections.lookup q l = l.lookup q := by
  induction l with
  | nil => rfl
  | cons e t ih =>
    obtain ⟨k, v⟩ := e
    unfold Collections.lookup at ih ⊢
    by_cases h : q = k
    · subst h; simp [List.find?, hits_u64, List.lookup]
    · have : (q == k) = false := by simpa using h
      simp only [hits_u64] at ih
      simp [List.find?, hits_u64, List.lookup, this, ih]

/-- A key absent from the key list has no value. -/
theorem lookup_none_of_not_mem {q : U64} {l : List (U64 × V)} (h : q ∉ l.map Prod.fst) :
    l.lookup q = none := by
  induction l with
  | nil => rfl
  | cons e t ih =>
    obtain ⟨k, v⟩ := e
    have hk : q ≠ k := fun he => h (by simp [he])
    have : (q == k) = false := by simpa using hk
    simp only [List.lookup, this]
    exact ih (fun hm => h (by simp [hm]))

/-- The keys after an insert are the old keys and the inserted key. -/
theorem mem_keys_insert {k x : U64} {v : V} {l : List (U64 × V)}
    (h : x ∈ (insertEntry k v l).2.map Prod.fst) : x = k ∨ x ∈ l.map Prod.fst := by
  induction l with
  | nil => simp [insertEntry] at h; exact .inl h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold insertEntry at h
    split at h <;> simp at h
    · rcases h with h | h | h <;> simp [h]
    · rcases h with h | h <;> simp [h]
    · rcases h with h | h
      · simp [h]
      · rcases ih (by simpa using h) with h | h <;> simp [h]

/-- Insert keeps the keys strictly ascending. -/
theorem sorted_insert (k : U64) (v : V) {l : List (U64 × V)}
    (h : (l.map Prod.fst).Pairwise (· < ·)) :
    ((insertEntry k v l).2.map Prod.fst).Pairwise (· < ·) := by
  induction l with
  | nil => simp [insertEntry]
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    simp only [List.map_cons, List.pairwise_cons] at h
    obtain ⟨hk', ht⟩ := h
    unfold insertEntry
    split
    · rename_i hc
      have hlt : k < k' := Std.compare_eq_lt.mp hc
      simp only [List.map_cons, List.pairwise_cons]
      refine ⟨?_, hk', ht⟩
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hlt
      · exact UInt64.lt_trans hlt (hk' x hx)
    · simp only [List.map_cons, List.pairwise_cons]
      exact ⟨hk', ht⟩
    · rename_i hc
      have hgt : k' < k := Std.compare_eq_gt.mp hc
      simp only [List.map_cons, List.pairwise_cons]
      refine ⟨?_, ih ht⟩
      intro x hx
      rcases mem_keys_insert hx with rfl | hx
      · exact hgt
      · exact hk' x hx


private theorem beq_false {a b : U64} (h : ¬a = b) : (a == b) = false := by simpa using h

/-- After an insert, the inserted key has the new value and every other key keeps its
value. No ordering is needed. -/
theorem lookup_insert (k q : U64) (v : V) (l : List (U64 × V)) :
    (insertEntry k v l).2.lookup q = if q = k then some v else l.lookup q := by
  induction l with
  | nil =>
    by_cases h : q = k
    · simp [insertEntry, h]
    · simp [insertEntry, List.lookup, h, beq_false h]
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold insertEntry
    split
    · by_cases h : q = k
      · simp [List.lookup, h]
      · simp [List.lookup, h, beq_false h]
    · rename_i hc
      have : k = k' := Std.compare_eq_iff_eq.mp hc
      subst this
      by_cases h : q = k
      · simp [List.lookup, h]
      · simp [List.lookup, h, beq_false h]
    · rename_i hc
      have hgt : k' < k := Std.compare_eq_gt.mp hc
      by_cases h : q = k
      · subst h
        have : (q == k') = false := by simpa using (UInt64.ne_of_lt hgt).symm
        simp [List.lookup, this, ih]
      · by_cases h' : q = k'
        · subst h'; simp [List.lookup, h]
        · have : (q == k') = false := by simpa using h'
          simp [List.lookup, this, ih, h]

/-- On ascending keys, insert returns the value the key had. -/
theorem insert_returns (k : U64) (v : V) {l : List (U64 × V)}
    (h : (l.map Prod.fst).Pairwise (· < ·)) : (insertEntry k v l).1 = l.lookup k := by
  induction l with
  | nil => rfl
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    simp only [List.map_cons, List.pairwise_cons] at h
    unfold insertEntry
    split
    · rename_i hc
      have hlt : k < k' := Std.compare_eq_lt.mp hc
      have hne : (k == k') = false := by simpa using UInt64.ne_of_lt hlt
      have hnot : k ∉ t.map Prod.fst := fun hm => by
        have := h.1 k hm
        exact absurd (UInt64.lt_trans hlt this) (UInt64.lt_irrefl k)
      simp [List.lookup, hne, lookup_none_of_not_mem hnot]
    · rename_i hc
      have : k = k' := Std.compare_eq_iff_eq.mp hc
      subst this; simp [List.lookup]
    · rename_i hc
      have hgt : k' < k := Std.compare_eq_gt.mp hc
      have hne : (k == k') = false := by simpa using (UInt64.ne_of_lt hgt).symm
      simp [List.lookup, hne, ih h.2]

/-- Remove returns the value the key had. -/
theorem remove_returns (q : U64) (l : List (U64 × V)) :
    (removeEntry q l).1 = l.lookup q := by
  induction l with
  | nil => rfl
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold removeEntry
    by_cases h : q = k'
    · subst h; simp [hits_u64, List.lookup]
    · have : (q == k') = false := by simpa using h
      simp [hits_u64, List.lookup, this, ih]

/-- The keys after a remove are among the old keys. -/
theorem keys_remove_sublist (q : U64) (l : List (U64 × V)) :
    ((removeEntry q l).2.map Prod.fst).Sublist (l.map Prod.fst) := by
  induction l with
  | nil => simp [removeEntry]
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold removeEntry
    split
    · exact List.sublist_cons_self _ _
    · simpa using ih

/-- Remove keeps the keys strictly ascending. -/
theorem sorted_remove (q : U64) {l : List (U64 × V)}
    (h : (l.map Prod.fst).Pairwise (· < ·)) :
    ((removeEntry q l).2.map Prod.fst).Pairwise (· < ·) :=
  h.sublist (keys_remove_sublist q l)

/-- On ascending keys, after a remove the key has no value and every other key keeps its
value. -/
theorem lookup_remove (r q : U64) {l : List (U64 × V)}
    (h : (l.map Prod.fst).Pairwise (· < ·)) :
    (removeEntry r l).2.lookup q = if q = r then none else l.lookup q := by
  induction l with
  | nil => simp [removeEntry, List.lookup]
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    simp only [List.map_cons, List.pairwise_cons] at h
    unfold removeEntry
    by_cases hr : r = k'
    · subst hr
      simp only [hits_u64, beq_self_eq_true, ite_true]
      by_cases hq : q = r
      · subst hq
        have hnot : q ∉ t.map Prod.fst := fun hm => UInt64.lt_irrefl q (h.1 q hm)
        simp [lookup_none_of_not_mem hnot]
      · have : (q == r) = false := by simpa using hq
        simp [List.lookup, this, hq]
    · have hb : (r == k') = false := by simpa using hr
      simp only [hits_u64, hb, Bool.false_eq_true, ite_false, List.lookup]
      rw [ih h.2]
      by_cases hq : q = r
      · subst hq; simp [hb]
      · simp [hq]


/-! ## Map operations -/

/-- `BTreeMap::new` is the empty map, which is well formed. -/
theorem new_eq : BTreeMap_Global.new (K := U64) (V := V) = pure ⟨[]⟩ := rfl

/-- `insert` is pure. On a well formed map it returns the old value, keeps the map well
formed, and changes the value under the inserted key only. -/
theorem insert_spec {m : BTreeMap U64 V A} (h : WF m) (k : U64) (v : V) :
    ∃ m' : BTreeMap U64 V A, BTreeMap.insert m k v = pure (lookup m k, m') ∧ WF m' ∧
      ∀ q, lookup m' q = if q = k then some v else lookup m q := by
  refine ⟨⟨(insertEntry k v m.entries).2⟩, ?_, sorted_insert k v h, fun q => lookup_insert k q v _⟩
  rw [BTreeMap.insert_eq]
  show pure ((insertEntry k v m.entries).1, _) = _
  rw [insert_returns k v h]; rfl

/-- `remove` is pure. On a well formed map it returns the old value, keeps the map well
formed, and removes the value under that key only. -/
theorem remove_spec {m : BTreeMap U64 V A} (h : WF m) (k : U64) :
    ∃ m' : BTreeMap U64 V A, BTreeMap.remove (Q := U64) m k = pure (lookup m k, m') ∧ WF m' ∧
      ∀ q, lookup m' q = if q = k then none else lookup m q := by
  refine ⟨⟨(removeEntry k m.entries).2⟩, ?_, sorted_remove k h, fun q => lookup_remove k q h⟩
  rw [BTreeMap.remove_eq]
  show pure ((removeEntry k m.entries).1, _) = _
  rw [remove_returns k]; rfl

/-- The keys after an insert into a well formed map: the old keys and the new key. -/
theorem keyList_insert (m : BTreeMap U64 V A) (k : U64) (v : V) (x : U64) :
    x ∈ (insertEntry k v m.entries).2.map Prod.fst ↔ x = k ∨ x ∈ keyList m := by
  constructor
  · exact mem_keys_insert
  · intro hx
    have h := (lookup_isSome_iff (⟨(insertEntry k v m.entries).2⟩ : BTreeMap U64 V A) x).mp
    apply h
    show ((insertEntry k v m.entries).2.lookup x).isSome
    rw [lookup_insert]
    split
    · rfl
    · rename_i hne
      rcases hx with hx | hx
      · exact absurd hx hne
      · exact (lookup_isSome_iff m x).mpr hx

/-- `last_key_value` is the last entry, whose key is `last m`. -/
theorem last_key_value_eq (m : BTreeMap U64 V A) :
    BTreeMap.last_key_value m = pure m.entries.getLast? ∧
      m.entries.getLast?.map Prod.fst = last m := by
  refine ⟨rfl, ?_⟩
  unfold last keyList
  rw [List.getLast?_map]

/-- `len` is the number of entries, for every map that fits in memory. -/
theorem len_eq (m : BTreeMap U64 V A) (h : m.entries.length < 2 ^ 64) :
    ∃ n : Usize, BTreeMap.len m = pure n ∧ n.val.toNat = m.entries.length :=
  ⟨_, rfl, by simp [Nat.toUInt64, Nat.mod_eq_of_lt h]⟩

/-- `entry` is vacant exactly when the key has no value. A vacant entry's `insert` writes
back the map with the value inserted. -/
theorem entry_spec (m : BTreeMap U64 V A) (k : U64) :
    (lookup m k = none →
      BTreeMap.entry m k = pure (.Vacant ⟨m, k⟩)) ∧
    ((lookup m k).isSome → ∃ e, BTreeMap.entry m k = pure (.Occupied e)) := by
  have hl : lookup m k = Collections.lookup k m.entries := (lookup_u64 k m.entries).symm
  unfold Collections.lookup at hl
  constructor
  · intro hn
    rw [hn] at hl
    have : m.entries.find? (fun e => hits k e.1) = none := by
      cases hf : m.entries.find? (fun e => hits k e.1) with
      | none => rfl
      | some e => rw [hf] at hl; cases hl
    rw [BTreeMap.entry_eq, this]
  · intro hs
    rw [hl] at hs
    cases hf : m.entries.find? (fun e => hits k e.1) with
    | none => rw [hf] at hs; cases hs
    | some e =>
      refine ⟨⟨m, e.1⟩, ?_⟩
      rw [BTreeMap.entry_eq, hf]

/-- The write-back of `VacantEntry::insert` gives the map `insert` gives. -/
theorem vacant_insert_eq (m : BTreeMap U64 V A) (k : U64) (v : V) :
    entry.VacantEntry.insert ⟨m, k⟩ v =
      pure (v, fun v' => pure ⟨(insertEntry k v' m.entries).2⟩) := rfl


/-! ## `Vec` -/

section Vec

variable {T : Type}

/-- `push` appends, below the `usize::MAX` length limit. -/
theorem push_eq [core.marker.Destruct T] (v : alloc.vec.Vec T A) (x : T)
    (h : v.size + 1 < 2 ^ 64) :
    alloc.vec.Vec.push v x = pure ((), Array.push v x) := by
  simp [alloc.vec.Vec.push, h]

/-- `pop` removes and returns the last element. -/
theorem pop_eq (v : alloc.vec.Vec T A) :
    alloc.vec.Vec.pop v = pure (Array.back? v, Array.pop v) := rfl

/-- `len` is the size of the vector. -/
theorem vec_len_eq (v : alloc.vec.Vec T A) (h : v.size < 2 ^ 64) :
    ∃ n : Usize, alloc.vec.Vec.len v = pure n ∧ n.val.toNat = v.size :=
  ⟨_, rfl, by simp [core.slice.raw_len, Nat.toUInt64, Nat.mod_eq_of_lt h]⟩

/-- `v[i]` is the element at `i` when `i` is in bounds, and a panic otherwise. -/
theorem vec_index (v : alloc.vec.Vec T A) (i : Usize) :
    core.ops.index.Index.index v i = (match v[i.val.toNat]? with
      | some x => pure x
      | none => M.panic) := rfl

/-- `for x in v` walks the elements in order. -/
theorem vec_into_iter (v : alloc.vec.Vec T A) :
    core.iter.traits.collect.IntoIterator.into_iter v =
      pure (⟨v.toList⟩ : alloc.vec.into_iter.IntoIter T A) := rfl

theorem pureNext_vec : PureNext (I := alloc.vec.into_iter.IntoIter T A) (·.rest) :=
  fun it => ⟨⟨it.rest.tail⟩, rfl, rfl⟩

/-- `retain` with a pure predicate is `filter`. -/
theorem retain_eq [core.marker.Destruct T] [Commonware.Std.QuietDrop T] (v : alloc.vec.Vec T A)
    (p : T → Bool) (f : T → M Bool) (hf : ∀ x, f x = pure (p x)) :
    alloc.vec.Vec.retain v f = pure ((), v.filter p) := by
  have key : ∀ l : List T, retainList f l = pure (l.filter p) := by
    intro l
    induction l with
    | nil => rfl
    | cons x t ih =>
      simp only [retainList, hf, pure_bind, List.filter_cons]
      cases p x <;> simp [ih]
  simp only [alloc.vec.Vec.retain, key, pure_bind]
  congr 2
  cases v; simp

end Vec

end Commonware.Std.CollectionsLaws

