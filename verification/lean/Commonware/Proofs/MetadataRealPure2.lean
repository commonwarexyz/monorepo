import Commonware.Proofs.MetadataRealPure

/-!
# The real metadata store: abstract state and invariant after `put` and `remove`

`put` and `remove` change the staged entry of one key and nothing else a caller can see.
They keep `Valid`, and a handle that matches its world keeps matching it.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open Commonware.Std.Collections (lookup insertEntry removeEntry insertItem)
open Commonware.Std.CollectionsLaws (lookup_u64 lookup_insert lookup_remove sorted_insert
  sorted_remove)

/-! ## Frame of `remove` -/

section frame

variable (s : Store) (k : U64)

@[simp] theorem removeS_map : (removeS s k)._0.map = ⟨(removeEntry k s._0.map.entries).2⟩ := by
  simp only [removeS]; split <;> rfl

theorem removeS_koc : (removeS s k)._0.state.key_order_changed =
    if (removeEntry k s._0.map.entries).1.isSome then s._0.state.next_version
    else s._0.state.key_order_changed := by
  simp only [removeS]; split <;> rfl

@[simp] theorem removeS_blobs : (removeS s k)._0.state.blobs = s._0.state.blobs := by
  simp only [removeS]; split <;> rfl

@[simp] theorem removeS_partition : (removeS s k)._0.partition = s._0.partition := by
  simp only [removeS]; split <;> rfl

@[simp] theorem removeS_pending : (removeS s k)._0.state.pending = s._0.state.pending := by
  simp only [removeS]; split <;> rfl

@[simp] theorem removeS_cursor : (removeS s k)._0.state.cursor = s._0.state.cursor := by
  simp only [removeS]; split <;> rfl

@[simp] theorem removeS_next_version :
    (removeS s k)._0.state.next_version = s._0.state.next_version := by
  simp only [removeS]; split <;> rfl

@[simp] theorem cur_removeS : cur (removeS s k)._0 = cur s._0 := by simp [cur]

@[simp] theorem tgt_removeS : tgt (removeS s k)._0 = tgt s._0 := by simp [tgt]

/-- `remove` leaves both copies as they were: blob, version, lengths, modified and data. -/
@[simp] theorem copy_removeS (i : Nat) : copy (removeS s k)._0 i = copy s._0 i := by
  simp [copy]

end frame

/-! ## Abstract state -/

/-- `put` stages the value under the key. No hypothesis is needed. -/
theorem stagedOf_putS (s : Store) (k : U64) (v : V64) {cb : Copies} (_hv : ValidAt s._0 cb) :
    stagedOf (putS s k v)._0 = setKey (stagedOf s._0) k (some v) := by
  funext q
  simp only [stagedOf, putS_map, lookup_u64, lookup_insert, setKey]

/-- `put` changes the staged entries at the key and nothing else of the abstract state. -/
theorem absOf_putS (s : Store) (k : U64) (v : V64) {cb : Copies} (hv : ValidAt s._0 cb) :
    absOf (putS s k v) = { absOf s with staged := setKey (absOf s).staged k (some v) } := by
  unfold absOf
  rw [stagedOf_putS s k v hv]
  simp [entriesOf]

/-- `remove` unstages the key. It needs the keys in order: a duplicate would survive. -/
theorem stagedOf_removeS (s : Store) (k : U64) {cb : Copies} (hv : ValidAt s._0 cb) :
    stagedOf (removeS s k)._0 = setKey (stagedOf s._0) k none := by
  funext q
  simp only [stagedOf, removeS_map, lookup_u64, lookup_remove k q hv.sorted, setKey]

/-- `remove` changes the staged entries at the key and nothing else of the abstract state. -/
theorem absOf_removeS (s : Store) (k : U64) {cb : Copies} (hv : ValidAt s._0 cb) :
    absOf (removeS s k) = { absOf s with staged := setKey (absOf s).staged k none } := by
  unfold absOf
  rw [stagedOf_removeS s k hv]
  simp [entriesOf]

/-! ## The invariant -/

/-- A key change lifts `key_order_changed` to `next_version`. That is above the versions of
both copies, so no copy is fresh after it. -/
theorem not_fresh_after_key_change (s : InnerS) {cb : Copies} (hv : ValidAt s cb) (i : Nat)
    (hi : i < 2) :
    ¬s.state.next_version ≤ (copy s i).version := by
  intro hle
  have hn := hv.next
  have hw := hv.wins
  have hc := hv.cursor
  rw [UInt64.le_iff_toNat_le] at hle
  rcases (by omega : cur s = 0 ∨ cur s = 1) with h0 | h0 <;>
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;>
    simp [h0, UInt64.le_iff_toNat_le, UInt64.lt_iff_toNat_lt] at hw hn <;> omega

/-- `put` keeps the handle well formed. A replaced value keeps the keys and marks the key in
both copies, so a fresh copy stays fresh. A new key ends the freshness of both copies. -/
theorem valid_putS (s : Store) (k : U64) (v : V64) {cb : Copies} (hv : ValidAt s._0 cb) :
    ValidAt (putS s k v)._0 cb := by
  by_cases h : (insertEntry k v s._0.map.entries).1.isSome
  · have hc := copy_putS_of_some s k v hv h
    have hkoc : (putS s k v)._0.state.key_order_changed = s._0.state.key_order_changed := by
      rw [putS_koc]; simp [h]
    have hkeys := insertEntry_keys h
    have hkmem : k ∈ s._0.map.entries.map Prod.fst := by
      rw [← hkeys]
      exact (Std.CollectionsLaws.keyList_insert s._0.map k v k).mpr (.inl rfl)
    have hct : tgt s._0 < 2 := by unfold tgt; omega
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hv.loads⟩
    · rw [putS_blobs]; simp [h, hv.two]
    · simpa using hv.cursor
    · simpa using sorted_insert k v hv.sorted
    · simpa using hv.next
    · simpa using hv.wins
    · simpa [hkoc] using hv.step
    · simpa [hkoc] using hv.koc
    · intro x hx
      rw [cur_putS, hc _ hv.cursor] at hx
      rw [tgt_putS, hc _ hct]
      simp only [mark, mem_insertItem] at hx ⊢
      rcases hx with hx | hx
      · exact .inl hx
      · exact .inr (hv.sub x hx)
    · intro i hi; exact hv.size i hi
    · intro i hi; simpa using hv.ver i hi
    · intro i hi hle
      rw [hkoc, putS_copy_version] at hle
      obtain ⟨es, hf⟩ := hv.fresh i hi hle
      refine ⟨es, ?_⟩
      rw [hc i hi]
      constructor
      · simpa [mark] using hf.data
      · simpa [hkeys] using hf.keys
      · intro j e hj hnot
        simp only [mark, mem_insertItem, not_or] at hnot
        exact hf.same j e (insertEntry_getElem? h j e (by simpa using hj) hnot.1) hnot.2
      · intro x hx
        simp only [mark, mem_insertItem] at hx
        simp only [putS_map, hkeys]
        rcases hx with rfl | hx
        · exact hkmem
        · exact hf.mod x hx
      · simpa [mark] using hf.lens
  · have h' : (insertEntry k v s._0.map.entries).1.isSome = false := by simpa using h
    have hc := copy_putS_of_new s k v h'
    have hkoc : (putS s k v)._0.state.key_order_changed = s._0.state.next_version := by
      rw [putS_koc]; simp [h']
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hv.loads⟩
    · rw [putS_blobs]; simp [h', hv.two]
    · simpa using hv.cursor
    · simpa using sorted_insert k v hv.sorted
    · simpa using hv.next
    · simpa using hv.wins
    · right
      have hn := hv.next
      simp only [hkoc, cur_putS, putS_copy_version, UInt64.lt_iff_toNat_lt]
      omega
    · simp [hkoc]
    · simpa [hc] using hv.sub
    · intro i hi; exact hv.size i hi
    · intro i hi; simpa using hv.ver i hi
    · intro i hi hle
      rw [hkoc, putS_copy_version] at hle
      exact absurd hle (not_fresh_after_key_change s._0 hv i hi)


/-- A remove that finds nothing keeps the list. -/
theorem removeEntry_of_none {k : U64} {l : List KV} (h : (removeEntry k l).1.isSome = false) :
    (removeEntry k l).2 = l := by
  induction l with
  | nil => rfl
  | cons e t ih =>
    unfold removeEntry at h ⊢
    split at h
    · simp at h
    · rename_i hk
      simp only [hk]
      exact congrArg (e :: ·) (ih h)

/-- A remove of an absent key leaves the handle as it was. -/
theorem removeS_of_none (s : Store) (k : U64)
    (h : (removeEntry k s._0.map.entries).1.isSome = false) : removeS s k = s := by
  simp only [removeS, h, removeEntry_of_none h]
  rfl

/-- `remove` keeps the handle well formed. Removing a key ends the freshness of both copies.
Removing an absent key changes nothing. -/
theorem valid_removeS (s : Store) (k : U64) {cb : Copies} (hv : ValidAt s._0 cb) :
    ValidAt (removeS s k)._0 cb := by
  by_cases h : (removeEntry k s._0.map.entries).1.isSome
  · have hkoc : (removeS s k)._0.state.key_order_changed = s._0.state.next_version := by
      rw [removeS_koc]; simp [h]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hv.loads⟩
    · simpa using hv.two
    · simpa using hv.cursor
    · simpa using sorted_remove k hv.sorted
    · simpa using hv.next
    · simpa using hv.wins
    · right
      have hn := hv.next
      simp only [hkoc, cur_removeS, copy_removeS, UInt64.lt_iff_toNat_lt]
      omega
    · simp [hkoc]
    · simpa using hv.sub
    · intro i hi; exact hv.size i hi
    · intro i hi; simpa using hv.ver i hi
    · intro i hi hle
      rw [hkoc, copy_removeS] at hle
      exact absurd hle (not_fresh_after_key_change s._0 hv i hi)
  · rw [removeS_of_none s k (by simpa using h)]
    exact hv

/-! ## The world side -/

/-- `HoldsCopy` reads only the blob and the bytes of the copy. -/
theorem HoldsCopy.congr {d : Disk} {part : String} {i : Nat} {wr wr' : Wrap} {b : Bytes}
    {f : File} (hb : wr'.blob = wr.blob) (h : HoldsCopy d part i wr b f) :
    HoldsCopy d part i wr' b f := by
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9⟩ := h
  exact ⟨hb ▸ h1, h2, h3, h4, h5, hb ▸ h6, h7, h8, h9⟩

/-- `put` keeps a handle matching its world: the copies and their blobs do not change. -/
theorem liveIdle_putS (s : Store) (k : U64) (v : V64) (w : World) (hl : LiveIdle s w) :
    LiveIdle (putS s k v) w := by
  have hd := putS_copy_data s k v
  have hc : copiesOf w (putS s k v)._0 = copiesOf w s._0 := copiesOf_congr hd
  refine ⟨by show ValidAt _ _; rw [hc]; exact valid_putS s k v hl.valid, hl.idle, hl.fresh,
    by simpa using hl.quiet, ?_, by rw [hc]; exact hl.shows.congr hd⟩
  intro i hi
  obtain ⟨f, hf⟩ := hl.copies i hi
  exact ⟨f, by rw [hc]; simpa using hf.congr (putS_copy_blob s k v i)⟩

/-- `remove` keeps a handle matching its world: the copies do not change. -/
theorem liveIdle_removeS (s : Store) (k : U64) (w : World) (hl : LiveIdle s w) :
    LiveIdle (removeS s k) w := by
  have hd : ∀ i, (copy (removeS s k)._0 i).data = (copy s._0 i).data := fun i => by simp
  have hc : copiesOf w (removeS s k)._0 = copiesOf w s._0 := copiesOf_congr hd
  refine ⟨by show ValidAt _ _; rw [hc]; exact valid_removeS s k hl.valid, hl.idle, hl.fresh,
    by simpa using hl.quiet, ?_, by rw [hc]; exact hl.shows.congr hd⟩
  intro i hi
  rw [hc]
  simpa using hl.copies i hi

