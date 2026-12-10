import Commonware.Proofs.MetadataRealDrops
import Commonware.Std.CollectionsLaws

/-!
# The real metadata store: `get`, `put` and `remove`

The three operations touch only the handle. Each is an explicit pure function of it.

```text
 put k v, k present    map value of k replaced, k joins modified of both copies
 put k v, k new        map gains k, key_order_changed := next_version
 remove k, k present   map loses k, key_order_changed := next_version
 remove k, k absent    map unchanged
```

A key change lifts `key_order_changed` above the versions of both copies, so no copy counts as
fresh any more. A value change keeps the keys and marks the key modified in both copies, so a
fresh copy stays fresh.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open Commonware.Std.Collections (lookup insertEntry removeEntry insertItem)

/-! ## The handle after each operation -/

/-- Copy `wr` with key `k` added to its modified set. -/
def mark (wr : Wrap) (k : U64) : Wrap :=
  { wr with modified := ⟨(insertItem k wr.modified.items).2⟩ }

/-- `blobs[i].modified.insert(k)`. An index out of range changes nothing. -/
def markAt (a : Array Wrap) (i : Nat) (k : U64) : Array Wrap :=
  if h : i < a.size then a.set i (mark a[i] k) h else a

/-- The handle after `put k v` (storage.rs:276-293). -/
def putS (s : Store) (k : U64) (v : V64) : Store :=
  let r := insertEntry k v s._0.map.entries
  if r.1.isSome then
    ⟨{ s._0.withMap ⟨r.2⟩ with
      state := { s._0.state with
        blobs := markAt (markAt s._0.state.blobs (cur s._0) k) (tgt s._0) k } }⟩
  else
    ⟨{ s._0.withMap ⟨r.2⟩ with
      state := { s._0.state with key_order_changed := s._0.state.next_version } }⟩

/-- The handle after `remove k` (storage.rs:311-323). -/
def removeS (s : Store) (k : U64) : Store :=
  let r := removeEntry k s._0.map.entries
  if r.1.isSome then
    ⟨{ s._0.withMap ⟨r.2⟩ with
      state := { s._0.state with key_order_changed := s._0.state.next_version } }⟩
  else
    ⟨s._0.withMap ⟨r.2⟩⟩

/-! ## The equations of the generated code -/

/-- `get` reads the staged entry and changes nothing. -/
theorem get_eq (s : Store) (k : U64) :
    commonware_storage.metadata.storage.Metadata.get s k = pure (stagedOf s._0 k) := rfl

/-- A cursor below 2 is 0 or 1. -/
theorem cursor_cases (s : InnerS) (h : cur s < 2) :
    s.state.cursor = ⟨0⟩ ∨ s.state.cursor = ⟨1⟩ := by
  unfold cur at h
  rcases hcur : s.state.cursor with ⟨c⟩
  rw [hcur] at h
  have : c.toNat = 0 ∨ c.toNat = 1 := by simp at h; omega
  rcases this with h0 | h1
  · left; congr; exact UInt64.toNat_inj.mp (by simpa using h0)
  · right; congr; exact UInt64.toNat_inj.mp (by simpa using h1)

/-- A valid handle has two copies. -/
theorem blobs_two (s : InnerS) {cb : Copies} (hv : ValidAt s cb) :
    ∃ b0 b1, s.state.blobs = #[b0, b1] := by
  have h2 := hv.two
  rcases hbl : s.state.blobs with ⟨l⟩
  rw [hbl] at h2
  rcases l with _ | ⟨b0, _ | ⟨b1, _ | ⟨b2, l⟩⟩⟩ <;> simp at h2
  exact ⟨b0, b1, rfl⟩

/-- `put` returns the staged value and leaves `putS`. -/
theorem put_eq (s : Store) (k : U64) (v : V64) {cb : Copies} (hv : ValidAt s._0 cb) :
    commonware_storage.metadata.storage.Metadata.put s k v =
      pure (stagedOf s._0 k, putS s k v) := by
  have hclone : ∀ x : U64, core.clone.Clone.clone x = pure x := fun _ => rfl
  have hdrop : ∀ x : U64, core.mem.drop_glue x = pure () := fun _ => rfl
  have hr : (insertEntry k v s._0.map.entries).1 = stagedOf s._0 k := by
    unfold stagedOf; rw [Std.CollectionsLaws.lookup_u64]
    exact Std.CollectionsLaws.insert_returns k v hv.sorted
  unfold commonware_storage.metadata.storage.Metadata.put
    commonware_storage.metadata.storage.Inner.put putS
  simp only [alloc.collections.btree.map.BTreeMap.insert_eq, core.option.Option.is_some,
    hclone, bind_pure_comp, pure_bind, hr]
  obtain ⟨b0, b1, hb⟩ := blobs_two s._0 hv
  have hs0 : Usize.sub 1 (⟨0⟩ : Usize) = pure ⟨1⟩ := rfl
  have hs1 : Usize.sub 1 (⟨1⟩ : Usize) = pure ⟨0⟩ := rfl
  have h0 : RInt.toInt (⟨0⟩ : Usize) < 2 := by decide
  have h1 : RInt.toInt (⟨1⟩ : Usize) < 2 := by decide
  rcases cursor_cases s._0 hv.cursor with hc | hc <;>
  · simp [hc, hb, hs0, hs1, h0, h1, massert, core.slice.index_usize, core.slice.set_usize,
      alloc.collections.btree.set.BTreeSet.insert_eq, core.mem.drop_glue_if, hdrop,
      alloc.collections.btree.map.BTreeMap.len, markAt, mark, cur, tgt]
    split <;> rfl

/-- `remove` returns the staged value and leaves `removeS`. No hypothesis is needed. -/
theorem remove_eq (s : Store) (k : U64) :
    commonware_storage.metadata.storage.Metadata.remove s k =
      pure (stagedOf s._0 k, removeS s k) := by
  have hr : (removeEntry k s._0.map.entries).1 = stagedOf s._0 k := by
    unfold stagedOf; rw [Std.CollectionsLaws.lookup_u64]
    exact Std.CollectionsLaws.remove_returns k _
  unfold commonware_storage.metadata.storage.Metadata.remove
    commonware_storage.metadata.storage.Inner.remove removeS
  simp only [alloc.collections.btree.map.BTreeMap.remove_eq, core.option.Option.is_some,
    alloc.collections.btree.map.BTreeMap.len, bind_pure_comp, pure_bind, hr]
  split <;> rfl

/-! ## List laws -/

section lists

variable {V : Type}

/-- `BTreeSet::insert` on `u64` adds exactly the inserted key. No ordering is needed. -/
theorem mem_insertItem {k x : U64} {l : List U64} :
    x ∈ (insertItem k l).2 ↔ x = k ∨ x ∈ l := by
  induction l with
  | nil => simp [insertItem]
  | cons y t ih =>
    unfold insertItem
    split
    · simp
    · rename_i hc
      have : k = y := Std.compare_eq_iff_eq.mp hc
      subst this; simp
    · simp [ih, or_left_comm]

/-- An insert that finds the key keeps the key list. -/
theorem insertEntry_keys {k : U64} {v : V} {l : List (U64 × V)}
    (h : (insertEntry k v l).1.isSome) : (insertEntry k v l).2.map Prod.fst = l.map Prod.fst := by
  induction l with
  | nil => simp [insertEntry] at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold insertEntry at h ⊢
    split at h <;> simp_all

/-- An insert that finds the key changes only the entry of that key. -/
theorem insertEntry_getElem? {k : U64} {v : V} {l : List (U64 × V)}
    (h : (insertEntry k v l).1.isSome) (i : Nat) (e : U64 × V)
    (he : (insertEntry k v l).2[i]? = some e) (hk : e.1 ≠ k) : l[i]? = some e := by
  induction l generalizing i with
  | nil => simp [insertEntry] at h
  | cons x t ih =>
    obtain ⟨k', v'⟩ := x
    unfold insertEntry at h he
    rcases hc : compare k k' with _ | _ | _ <;> simp only [hc] at h he
    · simp at h
    · have hkk : k = k' := Std.compare_eq_iff_eq.mp hc
      cases i with
      | zero => simp at he; subst he; exact absurd hkk.symm hk
      | succ j => simpa using he
    · cases i with
      | zero => simpa using he
      | succ j => simpa using ih h j (by simpa using he)

end lists


/-! ## Copies after `put` -/

/-- Copy `i` after a mark of copy `j`. -/
theorem markAt_getD (a : Array Wrap) (j i : Nat) (k : U64) (d : Wrap) :
    (markAt a j k).getD i d = if i = j ∧ j < a.size then mark (a.getD i d) k else a.getD i d := by
  unfold markAt
  split
  · rename_i hj
    by_cases hij : i = j
    · subst hij; simp [hj, Array.getD]
    · simp [hij, Array.getD]
      split <;> simp [Array.getElem_set, Ne.symm hij]
  · have : ¬(i = j ∧ j < a.size) := fun h => by omega
    simp [this]

section frame

variable (s : Store) (k : U64) (v : V64)

@[simp] theorem putS_map : (putS s k v)._0.map = ⟨(insertEntry k v s._0.map.entries).2⟩ := by
  simp only [putS]; split <;> rfl

theorem putS_blobs : (putS s k v)._0.state.blobs =
    if (insertEntry k v s._0.map.entries).1.isSome then
      markAt (markAt s._0.state.blobs (cur s._0) k) (tgt s._0) k
    else s._0.state.blobs := by
  simp only [putS]; split <;> rfl

theorem putS_koc : (putS s k v)._0.state.key_order_changed =
    if (insertEntry k v s._0.map.entries).1.isSome then s._0.state.key_order_changed
    else s._0.state.next_version := by
  simp only [putS]; split <;> rfl

@[simp] theorem putS_partition : (putS s k v)._0.partition = s._0.partition := by
  simp only [putS]; split <;> rfl

@[simp] theorem putS_pending : (putS s k v)._0.state.pending = s._0.state.pending := by
  simp only [putS]; split <;> rfl

@[simp] theorem putS_cursor : (putS s k v)._0.state.cursor = s._0.state.cursor := by
  simp only [putS]; split <;> rfl

@[simp] theorem putS_next_version :
    (putS s k v)._0.state.next_version = s._0.state.next_version := by
  simp only [putS]; split <;> rfl

@[simp] theorem cur_putS : cur (putS s k v)._0 = cur s._0 := by simp [cur]

@[simp] theorem tgt_putS : tgt (putS s k v)._0 = tgt s._0 := by simp [tgt]

/-- Marking keeps the size. -/
@[simp] theorem size_markAt (a : Array Wrap) (i : Nat) (k : U64) :
    (markAt a i k).size = a.size := by
  unfold markAt; split <;> simp

/-- A copy after up to two marks: unchanged or marked. -/
theorem copy_putS_cases (i : Nat) :
    copy (putS s k v)._0 i = copy s._0 i ∨ copy (putS s k v)._0 i = mark (copy s._0 i) k ∨
      copy (putS s k v)._0 i = mark (mark (copy s._0 i) k) k := by
  unfold copy
  rw [putS_blobs]
  split
  · rw [markAt_getD, markAt_getD]
    split <;> split <;> simp
  · simp

@[simp] theorem putS_copy_blob (i : Nat) : (copy (putS s k v)._0 i).blob = (copy s._0 i).blob := by
  rcases copy_putS_cases s k v i with h | h | h <;> simp [h, mark]

@[simp] theorem putS_copy_version (i : Nat) :
    (copy (putS s k v)._0 i).version = (copy s._0 i).version := by
  rcases copy_putS_cases s k v i with h | h | h <;> simp [h, mark]

@[simp] theorem putS_copy_data (i : Nat) : (copy (putS s k v)._0 i).data = (copy s._0 i).data := by
  rcases copy_putS_cases s k v i with h | h | h <;> simp [h, mark]

@[simp] theorem putS_copy_lengths (i : Nat) :
    (copy (putS s k v)._0 i).lengths = (copy s._0 i).lengths := by
  rcases copy_putS_cases s k v i with h | h | h <;> simp [h, mark]

/-- A put that adds a key leaves both copies as they were. -/
theorem copy_putS_of_new (h : (insertEntry k v s._0.map.entries).1.isSome = false) (i : Nat) :
    copy (putS s k v)._0 i = copy s._0 i := by
  unfold copy; rw [putS_blobs]; simp [h]

/-- A put that replaces a value marks the key in both copies of a valid handle. -/
theorem copy_putS_of_some {cb : Copies} (hv : ValidAt s._0 cb)
    (h : (insertEntry k v s._0.map.entries).1.isSome)
    (i : Nat) (hi : i < 2) : copy (putS s k v)._0 i = mark (copy s._0 i) k := by
  have hc := hv.cursor
  have h2 := hv.two
  unfold copy; rw [putS_blobs]; simp only [h, ite_true]
  rw [markAt_getD, markAt_getD]; simp only [size_markAt, h2, tgt]
  by_cases hic : i = cur s._0
  · rw [ite_eq_right (by omega), ite_eq_left (by omega)]
  · rw [ite_eq_left (by omega), ite_eq_right (by omega)]

end frame

