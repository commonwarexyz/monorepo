import Commonware.Proofs.MetadataRealCodecLaws

/-!
# Laws of one metadata copy: the loaded map, entry offsets, lists of entries

```text
 encCopy ver (a ++ e :: b)
   | version (8) | encBody a | key e (8) | value e (9) | encBody b | crc32 (4) |
   0             8           8 + 17 n    16 + 17 n     25 + 17 n               n = a.length
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware.Runtime (Bytes)
open Commonware.Std (beBytes beValue crc32)
open Commonware.Std.Collections (insertEntry)

/-! ## The map that `load` builds -/

/-- The map `load` builds from any stored entries has strictly ascending keys. -/
theorem insertAll_sorted_keys (raw : List KV) :
    ((insertAll raw).map Prod.fst).Pairwise (· < ·) := by
  suffices h : ∀ acc : List KV, (acc.map Prod.fst).Pairwise (· < ·) →
      ((raw.foldl (fun m e => (insertEntry e.1 e.2 m).2) acc).map Prod.fst).Pairwise (· < ·) by
    exact h [] (by simp)
  induction raw with
  | nil => intro acc h; simpa using h
  | cons e t ih =>
    intro acc h
    exact ih _ (Commonware.Std.CollectionsLaws.sorted_insert e.1 e.2 h)

/-! ## Offsets of an entry in a copy -/

/-- The body around one entry: the entries before it, its key and value, the entries after. -/
theorem encBody_split (a : List KV) (e : KV) (b : List KV) :
    encBody (a ++ e :: b) = encBody a ++ (encKey e.1 ++ encVal e.2) ++ encBody b := by
  rw [encBody_append]
  simp [encBody, encEntry, Array.append_assoc]

/-- The bytes of a copy before the value of entry number `a.length`. -/
def valuePre (ver : U64) (a : List KV) (k : U64) : Bytes :=
  beBytes 8 ver.toNat ++ encBody a ++ encKey k

/-- The bytes of a copy after the value of an entry: later entries, then the checksum. -/
def valuePost (ver : U64) (a : List KV) (e : KV) (b : List KV) : Bytes :=
  encBody b ++ beBytes 4 (crc32 (encPayload ver (a ++ e :: b))).toNat

theorem valuePre_size (ver : U64) (a : List KV) (k : U64) :
    (valuePre ver a k).size = 16 + 17 * a.length := by
  simp [valuePre, beBytes_size, encBody_size, encKey_size]; omega

/--
A copy around the value of entry number `a.length`. Only the checksum in `valuePost` depends
on the value.
-/
theorem encCopy_value_split (ver : U64) (a : List KV) (e : KV) (b : List KV) :
    encCopy ver (a ++ e :: b) = valuePre ver a e.1 ++ encVal e.2 ++ valuePost ver a e b := by
  unfold encCopy valuePre valuePost
  conv => lhs; arg 1; unfold encPayload
  rw [encBody_split]
  simp only [Array.append_assoc]

/-- The value of entry number `a.length` is the 9 bytes at `16 + 17 * a.length`. -/
theorem encCopy_value_extract (ver : U64) (a : List KV) (e : KV) (b : List KV) :
    (encCopy ver (a ++ e :: b)).extract (16 + 17 * a.length) (16 + 17 * a.length + 9) =
      encVal e.2 := by
  rw [encCopy_value_split]
  apply extract_mid
  · rw [valuePre_size]
  · rw [valuePre_size, encVal_size]

/-! ## Lists of entries -/

/-- Two entry lists with the same keys are equal when every entry of one is in the other. -/
theorem eq_of_same_keys {a b : List KV} (hk : a.map Prod.fst = b.map Prod.fst)
    (h : ∀ (i : Nat) (e : KV), b[i]? = some e → a[i]? = some e) : a = b := by
  have hl : a.length = b.length := by
    have := congrArg List.length hk; simpa using this
  apply List.ext_getElem?
  intro i
  cases hb : b[i]? with
  | some e => exact h i e hb
  | none =>
    have : b.length ≤ i := List.getElem?_eq_none_iff.mp hb
    exact List.getElem?_eq_none_iff.mpr (by omega)

theorem mem_of_lookup {k : U64} {v : V64} {es : List KV} (h : es.lookup k = some v) :
    (k, v) ∈ es := by
  induction es with
  | nil => simp [List.lookup] at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    by_cases hk : k = k'
    · subst hk; simp [List.lookup] at h; simp [h]
    · have : (k == k') = false := by simpa using hk
      simp only [List.lookup, this] at h
      exact List.mem_cons_of_mem _ (ih h)

theorem lookup_of_mem {k : U64} {v : V64} {es : List KV}
    (hs : (es.map Prod.fst).Pairwise (· < ·)) (h : (k, v) ∈ es) : es.lookup k = some v := by
  induction es with
  | nil => simp at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    simp only [List.map_cons, List.pairwise_cons] at hs
    rcases List.mem_cons.mp h with he | ht
    · cases he; simp [List.lookup]
    · have hk : k ≠ k' := by
        intro hk; subst hk
        exact UInt64.lt_irrefl k (hs.1 k (List.mem_map.mpr ⟨(k, v), ht, rfl⟩))
      have : (k == k') = false := by simpa using hk
      simp only [List.lookup, this]
      exact ih hs.2 ht

/-- In a map with strictly ascending keys, a lookup finds exactly the stored entries. -/
theorem lookup_eq_getElem (k : U64) (v : V64) {es : List KV}
    (hs : (es.map Prod.fst).Pairwise (· < ·)) :
    Commonware.Std.Collections.lookup k es = some v ↔ ∃ i : Nat, es[i]? = some (k, v) := by
  rw [Commonware.Std.CollectionsLaws.lookup_u64, ← List.mem_iff_getElem?]
  exact ⟨mem_of_lookup, lookup_of_mem hs⟩

end Commonware.Proofs.Metadata.Real
