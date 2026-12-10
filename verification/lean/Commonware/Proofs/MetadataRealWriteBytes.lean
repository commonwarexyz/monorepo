import Commonware.Proofs.MetadataRealCodecLaws2

/-!
# Writing bytes in place into an encoded copy

The overwrite path of `write_next_version` patches the buffer of the target copy through
mutable sub-slices: each modified value, then the version, then the checksum.

```text
 writeAt a i b      a with the bytes b at offset i, same length
 copy               | head (8) | encBody es | tail (4) |
 value of entry i   at 16 + 17 i, 9 bytes
 stamp              new version at 0, checksum of everything before the last 4 bytes there
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware.Runtime (Bytes)
open Commonware.Std (beBytes crc32)

/-- `a` with the bytes `b` written at offset `i`. -/
def writeAt (a : Bytes) (i : Nat) (b : Bytes) : Bytes :=
  a.extract 0 i ++ b ++ a.extract (i + b.size) a.size

theorem writeAt_size {a b : Bytes} {i : Nat} (h : i + b.size ≤ a.size) :
    (writeAt a i b).size = a.size := by
  simp only [writeAt, Array.size_append, Array.size_extract]; omega

/-- Writing over the middle part of three replaces it. -/
theorem writeAt_mid (p m m' q : Bytes) (h : m'.size = m.size) :
    writeAt (p ++ m ++ q) p.size m' = p ++ m' ++ q := by
  unfold writeAt
  have h1 : (p ++ m ++ q).extract 0 p.size = p := by
    rw [Array.append_assoc]; exact extract_left _ _ rfl
  have h2 : (p ++ m ++ q).extract (p.size + m'.size) (p ++ m ++ q).size = q := by
    have := extract_mid (p ++ m) q #[] (i := p.size + m'.size) (j := (p ++ m ++ q).size)
      (by simp only [Array.size_append]; omega) (by simp only [Array.size_append])
    simpa using this
  rw [h1, h2]

/-- Writing over the first part replaces it. -/
theorem writeAt_head (m m' q : Bytes) (h : m'.size = m.size) : writeAt (m ++ q) 0 m' = m' ++ q := by
  have := writeAt_mid #[] m m' q h
  simpa using this

/-- Writing over the last part replaces it. -/
theorem writeAt_tail (p m m' : Bytes) (h : m'.size = m.size) :
    writeAt (p ++ m) p.size m' = p ++ m' := by
  have := writeAt_mid p m m' #[] h
  simpa using this

theorem framed_size (hd tl : Bytes) (es : List KV) (h8 : hd.size = 8) (h4 : tl.size = 4) :
    (hd ++ encBody es ++ tl).size = 12 + 17 * es.length := by
  simp only [Array.size_append, encBody_size, h8, h4]; omega

/-- A new value for entry `i` goes to offset `16 + 17 i` and changes nothing else. -/
theorem writeAt_value (hd tl : Bytes) (es : List KV) (h8 : hd.size = 8) {i : Nat} {e : KV}
    (he : es[i]? = some e) (v : V64) :
    writeAt (hd ++ encBody es ++ tl) (16 + 17 * i) (encVal v) =
      hd ++ encBody (es.set i (e.1, v)) ++ tl := by
  have hi : i < es.length := (List.getElem?_eq_some_iff.mp he).1
  have hes : es = es.take i ++ e :: es.drop (i + 1) := by
    have hget : es[i] = e := (List.getElem?_eq_some_iff.mp he).2
    rw [← hget, ← List.drop_eq_getElem_cons hi, List.take_append_drop]
  have hset : es.set i (e.1, v) = es.take i ++ (e.1, v) :: es.drop (i + 1) := by
    rw [List.set_eq_take_append_cons_drop, ite_eq_left hi]
  have hlen : (es.take i).length = i := by rw [List.length_take]; omega
  rw [hset, encBody_split]
  conv => lhs; rw [hes, encBody_split]
  have hp : (hd ++ encBody (es.take i) ++ encKey e.1).size = 16 + 17 * i := by
    simp only [Array.size_append, encBody_size, encKey_size, h8, hlen]; omega
  have := writeAt_mid (hd ++ encBody (es.take i) ++ encKey e.1) (encVal e.2) (encVal v)
    (encBody (es.drop (i + 1)) ++ tl) (by rw [encVal_size, encVal_size])
  rw [hp] at this
  simpa only [Array.append_assoc] using this

/-- The bytes after the version and the checksum were written in place (storage.rs:427-432). -/
def stamp (ver : U64) (a : Bytes) : Bytes :=
  let b := writeAt a 0 (beBytes 8 ver.toNat)
  writeAt b (a.size - 4) (beBytes 4 (crc32 (b.extract 0 (a.size - 4))).toNat)

/-- Stamping a copy of the entries `es` gives the copy of `es` under the new version. -/
theorem stamp_framed (ver : U64) (hd tl : Bytes) (es : List KV) (h8 : hd.size = 8)
    (h4 : tl.size = 4) : stamp ver (hd ++ encBody es ++ tl) = encCopy ver es := by
  have hN := framed_size hd tl es h8 h4
  have hb : writeAt (hd ++ encBody es ++ tl) 0 (beBytes 8 ver.toNat) =
      encPayload ver es ++ tl := by
    rw [Array.append_assoc, writeAt_head _ _ _ (by rw [beBytes_size, h8]), encPayload,
      Array.append_assoc]
  have hp : (encPayload ver es ++ tl).extract 0 ((hd ++ encBody es ++ tl).size - 4) =
      encPayload ver es := by
    apply extract_left; rw [hN, encPayload_size]; omega
  have hsz : (hd ++ encBody es ++ tl).size - 4 = (encPayload ver es).size := by
    rw [hN, encPayload_size]; omega
  simp only [stamp, hb, hp]
  rw [hsz, writeAt_tail _ _ _ (by rw [beBytes_size, h4])]
  rfl

/-! ## Lists of entries with the same keys -/

/-- Lists with the same keys have an entry with the same key at every index. -/
theorem key_at {a b : List KV} (hk : a.map Prod.fst = b.map Prod.fst) {i : Nat} {e : KV}
    (h : b[i]? = some e) : ∃ e', a[i]? = some e' ∧ e'.1 = e.1 := by
  have h1 : (a.map Prod.fst)[i]? = some e.1 := by rw [hk, List.getElem?_map, h]; rfl
  rw [List.getElem?_map] at h1
  cases ha : a[i]? with
  | none => rw [ha] at h1; cases h1
  | some e' => rw [ha] at h1; exact ⟨e', rfl, Option.some.inj h1⟩

/-- A key of the list is the key of the entry at some index. -/
theorem getElem_of_key {es : List KV} {k : U64} (h : k ∈ es.map Prod.fst) :
    ∃ (i : Nat) (v : V64), es[i]? = some (k, v) := by
  obtain ⟨⟨k', v⟩, hmem, rfl⟩ := List.mem_map.mp h
  obtain ⟨i, hi⟩ := List.getElem?_of_mem hmem
  exact ⟨i, v, hi⟩

/-- Strictly ascending keys are pairwise different. -/
theorem key_inj {es : List KV} (hs : (es.map Prod.fst).Pairwise (· < ·)) {i j : Nat} {e e' : KV}
    (hi : es[i]? = some e) (hj : es[j]? = some e') (hk : e.1 = e'.1) : i = j := by
  have h1 : (es.map Prod.fst)[i]? = some e.1 := by rw [List.getElem?_map, hi]; rfl
  have h2 : (es.map Prod.fst)[j]? = some e'.1 := by rw [List.getElem?_map, hj]; rfl
  obtain ⟨hil, hie⟩ := List.getElem?_eq_some_iff.mp h1
  obtain ⟨hjl, hje⟩ := List.getElem?_eq_some_iff.mp h2
  rcases Nat.lt_trichotomy i j with hlt | heq | hgt
  · have := List.pairwise_iff_getElem.mp hs i j hil hjl hlt
    rw [hie, hje, hk] at this
    exact absurd this (UInt64.lt_irrefl _)
  · exact heq
  · have := List.pairwise_iff_getElem.mp hs j i hjl hil hgt
    rw [hie, hje, hk] at this
    exact absurd this (UInt64.lt_irrefl _)

/-- A new value at an index keeps the keys. -/
theorem set_keys {es : List KV} {i : Nat} {e : KV} (h : es[i]? = some e) (v : V64) :
    (es.set i (e.1, v)).map Prod.fst = es.map Prod.fst := by
  apply List.ext_getElem?
  intro j
  simp only [List.getElem?_map, List.getElem?_set]
  split
  · rename_i hij
    subst hij
    rw [h]
    have hi : i < es.length := (List.getElem?_eq_some_iff.mp h).1
    simp only [hi, ite_true, Option.map_some]
  · rfl

end Commonware.Proofs.Metadata.Real
