import Commonware.Proofs.MetadataRealWriteSeal
import Commonware.Proofs.MetadataRealWriteBytes

/-!
# Pure facts for the rewrite path of `write_next_version`

```text
 buffer after j entries   | version (8) | entry 0 | ... | entry j-1 |       all of it visible
 lengths after j entries  key i -> Info(16 + 17 i, 9) for i < j,  Info(0, 9) for i >= j
```

The codec facts say which bytes each `put` writes. The lengths facts are about `find` and
`replaceEntry` on a list with pairwise different keys.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open Commonware.Std (beBytes crc32)
open Commonware.Std.Collections (find replaceEntry)

/-! ## The codec -/

theorem put_u64_eq (b : IoBufMut) (n : U64) :
    bytes.buf.buf_mut.BufMut.put_u64 b n =
      bytes.buf.buf_mut.BufMut.put_slice b (beBytes 8 n.toNat) := rfl

theorem put_u32_eq (b : IoBufMut) (n : U32) :
    bytes.buf.buf_mut.BufMut.put_u32 b n =
      bytes.buf.buf_mut.BufMut.put_slice b (beBytes 4 n.toNat) := rfl

/-- The codec of a key writes `encKey`. -/
theorem write_key (k : U64) (b : IoBufMut) :
    commonware_codec.codec.Write.write k b =
      bytes.buf.buf_mut.BufMut.put_slice b (encKey k) := write_key_put k b

/-- The codec of a value puts its length byte, then its eight bytes. -/
theorem write_val_slice (v : V64) (b : IoBufMut) :
    commonware_codec.codec.Write.write v b = (do
      let r ← bytes.buf.buf_mut.BufMut.put_slice b #[8]
      bytes.buf.buf_mut.BufMut.put_slice r.2 (beBytes 8 v._0.toNat)) :=
  write_val_put v b

/-- The bytes before the value of entry `done.length`: version, entries, key. -/
theorem key_end_size (ver : U64) (done : List KV) (k : U64) :
    (beBytes 8 ver.toNat ++ encBody done ++ encKey k).size = 16 + 17 * done.length := by
  simp only [Array.size_append, beBytes_size, encBody_size, encKey_size]
  omega

/-- One more entry: its key, then its value. -/
theorem encBody_snoc (done : List KV) (e : KV) :
    encBody (done ++ [e]) = encBody done ++ encKey e.1 ++ encVal e.2 := by
  rw [encBody_append]
  simp only [encBody, encEntry, Array.append_empty, Array.append_assoc]

/-! ## The lengths map -/

theorem find_cons (k k' : U64) (v : Info) (l : List (U64 × Info)) :
    find k ((k', v) :: l) = if k' = k then some v else find k l := by
  unfold find
  by_cases h : k' = k <;>
    simp [Commonware.Std.Collections.Borrows.view, h]

theorem replace_cons (k k' : U64) (v v' : Info) (l : List (U64 × Info)) :
    replaceEntry k v ((k', v') :: l) =
      if k' = k then (k', v) :: l else (k', v') :: replaceEntry k v l := rfl

/-- A replaced value is the one found afterwards. -/
theorem find_replace_self {k : U64} {v v0 : Info} {l : List (U64 × Info)}
    (h : find k l = some v0) : find k (replaceEntry k v l) = some v := by
  induction l with
  | nil => simp [find] at h
  | cons x t ih =>
    obtain ⟨k', v'⟩ := x
    rw [find_cons] at h
    rw [replace_cons]
    by_cases hk : k' = k
    · simp only [hk, ite_true, find_cons]
    · simp only [hk, ite_false, find_cons] at h ⊢
      exact ih h

/-- A replacement under one key leaves the other keys alone. -/
theorem find_replace_ne {k k' : U64} (hne : k' ≠ k) (v : Info) (l : List (U64 × Info)) :
    find k' (replaceEntry k v l) = find k' l := by
  induction l with
  | nil => rfl
  | cons x t ih =>
    obtain ⟨k1, v1⟩ := x
    rw [replace_cons]
    by_cases hk : k1 = k
    · have h1 : k1 ≠ k' := fun h => hne (h ▸ hk)
      simp only [hk, ite_true, find_cons]
      simp only [hk ▸ h1, ite_false]
    · simp only [hk, ite_false, find_cons, ih]

/-- A map with one value for every key finds that value under each of its keys. -/
theorem find_const (c : Info) {k : U64} {es : List KV} (hk : k ∈ es.map Prod.fst) :
    find k (es.map fun e => (e.1, c)) = some c := by
  induction es with
  | nil => simp at hk
  | cons x t ih =>
    rw [List.map_cons, find_cons]
    by_cases h : x.1 = k
    · simp only [h, ite_true]
    · simp only [h, ite_false]
      rw [List.map_cons, List.mem_cons] at hk
      exact ih (hk.resolve_left fun h' => h h'.symm)

/--
The lengths map after `j` entries of `es` were written: the offset of the value of each
written entry, and offset 0 for the entries still to come.
-/
def LensAt (j : Nat) (es : List KV) (l : List (U64 × Info)) : Prop :=
  ∀ (i : Nat) (e : KV), es[i]? = some e →
    find e.1 l = some (if i < j then ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩ else ⟨⟨0⟩, ⟨9⟩⟩)

/-- The map the first loop builds. -/
theorem lensAt_zero (es : List KV) : LensAt 0 es (es.map fun e => (e.1, ⟨⟨0⟩, ⟨9⟩⟩)) := by
  intro i e he
  simp only [Nat.not_lt_zero, ite_false]
  exact find_const _ (List.mem_map.mpr ⟨e, List.mem_of_getElem? he, rfl⟩)

/-- The entry about to be written still has offset 0 and length 9. -/
theorem LensAt.cur {j : Nat} {es : List KV} {l : List (U64 × Info)} (h : LensAt j es l)
    {e : KV} (he : es[j]? = some e) : find e.1 l = some ⟨⟨0⟩, ⟨9⟩⟩ := by
  have h1 := h j e he
  rwa [ite_eq_right (Nat.lt_irrefl j)] at h1

/-- Setting the offset of entry `j` moves the map on by one entry. -/
theorem LensAt.step {j : Nat} {es : List KV} {l : List (U64 × Info)} (h : LensAt j es l)
    (hs : (es.map Prod.fst).Pairwise (· < ·)) {e : KV} (he : es[j]? = some e) :
    LensAt (j + 1) es (replaceEntry e.1 ⟨⟨(16 + 17 * j).toUInt64⟩, ⟨9⟩⟩ l) := by
  intro i a ha
  by_cases hij : i = j
  · subst hij
    obtain rfl : a = e := Option.some.inj (ha.symm.trans he)
    rw [find_replace_self (h.cur he), ite_eq_left (Nat.lt_succ_self i)]
  · rw [find_replace_ne (fun hk => hij (key_inj hs ha he hk)), h i a ha]
    by_cases h1 : i < j
    · rw [ite_eq_left h1, ite_eq_left (Nat.lt_succ_of_lt h1)]
    · rw [ite_eq_right h1, ite_eq_right (by omega)]

/-- After the last entry every value has its offset. -/
theorem LensAt.done {es : List KV} {l : List (U64 × Info)} (h : LensAt es.length es l)
    (i : Nat) (e : KV) (he : es[i]? = some e) :
    find e.1 l = some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩ := by
  rw [h i e he, ite_eq_left (List.getElem?_eq_some_iff.mp he).1]

/-! ## Integers -/

/-- A length below `2 ^ 64` compares as a number. -/
theorem lt_len {n : Nat} (hn : n < 2 ^ 64) (old : Usize) :
    Usize.lt ⟨n.toUInt64⟩ old = decide (n < old.val.toNat) := by
  have h1 : n.toUInt64.toNat = n := by
    rw [Nat.toUInt64_eq, UInt64.toNat_ofNat']
    exact Nat.mod_eq_of_lt hn
  simp only [Usize.lt, RInt.lt, RInt.toInt, h1, Int.ofNat_lt]

/-- A `usize` as `u64` is the same number. -/
theorem toU64_eq (x : Usize) : x.toU64 = x.val := by
  simp only [Usize.toU64, RInt.cast, RInt.toInt]
  exact RInt.ofInt_toInt x.val

end Commonware.Proofs.Metadata.Real
