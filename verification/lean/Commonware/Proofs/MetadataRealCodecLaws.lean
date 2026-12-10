import Commonware.Proofs.MetadataRealCodec

/-!
# Laws of the encoding of one metadata copy

```text
 encCopy ver es   | version (8) | encBody es (17 * n) | crc32 (4) |
 offsets          0             8                     8 + 17 n    12 + 17 n
 image            decodes it back to .valid ver es
 copyOf           (ver, es) when the keys of es ascend, (0, []) when the copy is invalid
```

No law here unfolds `crc32`: each holds for any checksum function.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware.Runtime (Bytes)
open Commonware.Std (beBytes beValue crc32)
open Commonware.Std.Collections (insertEntry)

/-! ## Sizes -/

/-- `beBytes n x` has `n` bytes. -/
theorem beBytes_size (n x : Nat) : (beBytes n x).size = n := by
  simp [beBytes]

theorem encKey_size (k : U64) : (encKey k).size = 8 := by
  simp [encKey, beBytes_size]

theorem encVal_size (v : V64) : (encVal v).size = 9 := by
  simp [encVal, beBytes_size]

theorem encEntry_size (e : KV) : (encEntry e).size = 17 := by
  simp [encEntry, encKey_size, encVal_size]

/-- Each entry takes 17 bytes. -/
theorem encBody_size (es : List KV) : (encBody es).size = 17 * es.length := by
  induction es with
  | nil => rfl
  | cons e t ih => simp [encBody, encEntry_size, ih]; omega

theorem encPayload_size (ver : U64) (es : List KV) :
    (encPayload ver es).size = 8 + 17 * es.length := by
  simp [encPayload, beBytes_size, encBody_size]

/-- A copy has the version, 17 bytes per entry and the checksum. -/
theorem encCopy_size (ver : U64) (es : List KV) :
    (encCopy ver es).size = 12 + 17 * es.length := by
  simp [encCopy, encPayload_size, beBytes_size]; omega

/-- The body of a concatenation is the concatenation of the bodies. -/
theorem encBody_append (a b : List KV) : encBody (a ++ b) = encBody a ++ encBody b := by
  induction a with
  | nil => simp [encBody]
  | cons e t ih => simp [encBody, ih, Array.append_assoc]

/-! ## Integers -/

/-- The last byte of `n + 1` bytes is the low byte, the rest are the bytes of `x / 256`. -/
theorem beBytes_succ (n x : Nat) :
    beBytes (n + 1) x = beBytes n (x / 256) ++ #[UInt8.ofNat x] := by
  apply Array.ext
  · simp [beBytes_size]
  · intro i h1 h2
    simp only [beBytes_size] at h1
    simp only [beBytes, Array.getElem_map, Array.getElem_range, Array.getElem_append]
    split
    · rename_i hi
      simp at hi
      simp only [Nat.shiftRight_eq_div_pow]
      congr 1
      rw [Nat.div_div_eq_div_mul, show (256 : Nat) = 2 ^ 8 from rfl, ← Nat.pow_add]
      congr 2
      omega
    · rename_i hi
      simp at hi
      have : i = n := by omega
      subst this
      simp

theorem beValue_push (a : Bytes) (b : UInt8) :
    beValue (a.push b) = beValue a * 256 + b.toNat := by
  simp [beValue]

theorem beValue_beBytes_mod (n x : Nat) : beValue (beBytes n x) = x % 256 ^ n := by
  induction n generalizing x with
  | zero =>
    have : beBytes 0 x = #[] := Array.eq_empty_of_size_eq_zero (beBytes_size 0 x)
    rw [this, Nat.pow_zero, Nat.mod_one]; rfl
  | succ n ih =>
    rw [beBytes_succ, ← Array.push_eq_append, beValue_push, ih, Nat.pow_succ,
      Nat.mul_comm (256 ^ n) 256, Nat.mod_mul]
    simp
    omega

/-- Big-endian bytes of a number that fits decode back to it. -/
theorem beValue_beBytes (n x : Nat) (h : x < 256 ^ n) : beValue (beBytes n x) = x := by
  rw [beValue_beBytes_mod, Nat.mod_eq_of_lt h]

/-- Eight big-endian bytes of a `u64` decode back to it. -/
theorem u64_roundtrip (v : U64) : UInt64.ofNat (beValue (beBytes 8 v.toNat)) = v := by
  rw [beValue_beBytes 8 _ (by have := v.toNat_lt; simpa using this)]
  simp

/-- Four big-endian bytes of a `u32` decode back to it. -/
theorem u32_roundtrip (v : U32) : UInt32.ofNat (beValue (beBytes 4 v.toNat)) = v := by
  rw [beValue_beBytes 4 _ (by have := v.toNat_lt; simpa using this)]
  simp

/-! ## Slices and roundtrip -/

/-- The middle part of `a ++ m ++ c` is `m`. -/
theorem extract_mid (a m c : Bytes) {i j : Nat} (hi : i = a.size) (hj : j = a.size + m.size) :
    (a ++ m ++ c).extract i j = m := by
  subst hi hj
  rw [Array.extract_append, Array.extract_append, Array.extract_size_left]
  simp [Array.extract_eq_empty_of_le]

theorem extract_left (a c : Bytes) {j : Nat} (hj : j = a.size) : (a ++ c).extract 0 j = a := by
  have := extract_mid #[] a c (i := 0) (j := j) (by simp) (by simp [hj])
  simpa using this

theorem extract_right (a m : Bytes) {i j : Nat} (hi : i = a.size) (hj : j = a.size + m.size) :
    (a ++ m).extract i j = m := by
  have := extract_mid a m #[] hi hj
  simpa using this


/-- The version is the first eight bytes of a copy. -/
theorem encCopy_version (ver : U64) (es : List KV) :
    (encCopy ver es).extract 0 8 = beBytes 8 ver.toNat := by
  unfold encCopy encPayload
  rw [Array.append_assoc]
  exact extract_left _ _ (beBytes_size 8 _).symm

/-- Everything but the last four bytes of a copy is the payload. -/
theorem encCopy_payload (ver : U64) (es : List KV) :
    (encCopy ver es).extract 0 ((encCopy ver es).size - 4) = encPayload ver es := by
  apply extract_left
  rw [encCopy_size, encPayload_size]; omega

/-- The last four bytes of a copy are the checksum of the payload. -/
theorem encCopy_crc (ver : U64) (es : List KV) :
    (encCopy ver es).extract ((encCopy ver es).size - 4) (encCopy ver es).size =
      beBytes 4 (crc32 (encPayload ver es)).toNat := by
  apply extract_right
  · rw [encCopy_size, encPayload_size]; omega
  · rw [encCopy_size, encPayload_size, beBytes_size]; omega

/-- Between the version and the checksum lie the entries. -/
theorem encCopy_body (ver : U64) (es : List KV) :
    (encCopy ver es).extract 8 ((encCopy ver es).size - 4) = encBody es := by
  unfold encCopy encPayload
  apply extract_mid
  · rw [beBytes_size]
  · simp only [Array.size_append, beBytes_size, encBody_size]; omega

/-- A copy as a commit writes it passes the checksum test. -/
theorem verifies_encCopy (ver : U64) (es : List KV) : Verifies (encCopy ver es) := by
  refine ⟨by rw [encCopy_size]; omega, ?_⟩
  rw [encCopy_crc, encCopy_payload, u32_roundtrip]

/-- The entry at the front of an encoded entry is that entry. -/
theorem entryAt_encEntry (e : KV) (rest : Bytes) : entryAt (encEntry e ++ rest) = e := by
  obtain ⟨k, v⟩ := e
  unfold entryAt encEntry
  have h1 : (encKey k ++ encVal v ++ rest).extract 0 8 = encKey k := by
    rw [Array.append_assoc]; exact extract_left _ _ (encKey_size k).symm
  have h2 : (encKey k ++ encVal v ++ rest).extract 9 17 = beBytes 8 v._0.toNat := by
    have : encKey k ++ encVal v ++ rest =
        (encKey k ++ #[8]) ++ beBytes 8 v._0.toNat ++ rest := by
      simp [encVal, Array.append_assoc]
    rw [this]
    apply extract_mid
    · simp [encKey_size]
    · simp [encKey_size, beBytes_size]
  rw [h1, h2]
  simp only [encKey, u64_roundtrip]

/-- The loop of `load` reads back the entries of a body. -/
theorem decBody_encBody (es : List KV) : decBody (encBody es) = some es := by
  induction es with
  | nil => unfold decBody; simp [encBody]
  | cons e rest ih =>
    unfold decBody
    have hs : (encBody (e :: rest)).size = 17 + 17 * rest.length := by
      rw [encBody_size]; simp; omega
    have h8 : (encBody (e :: rest)).getD 8 0 = 8 := by
      obtain ⟨k, v⟩ := e
      simp [encBody, encEntry, encVal, Array.getD, Array.getElem_push, encKey_size,
        beBytes_size, encBody_size]
      omega
    have hx : (encBody (e :: rest)).extract 17 (encBody (e :: rest)).size = encBody rest := by
      apply extract_right
      · rw [encEntry_size]
      · rw [hs, encEntry_size, encBody_size]
    rw [ite_eq_right (by omega), dite_eq_left ⟨by omega, h8⟩, hx, ih]
    simp only [Option.map_some, encBody, entryAt_encEntry]

/-- `load` reads back the version and the entries a commit wrote. -/
theorem image_encCopy (ver : U64) (es : List KV) : image (encCopy ver es) = .valid ver es := by
  unfold image
  rw [ite_eq_right (by rw [encCopy_size]; omega), ite_eq_left (verifies_encCopy ver es),
    encCopy_body,
    decBody_encBody, encCopy_version, u64_roundtrip]

/-! ## The map of a copy -/

/-- A key above every stored key goes to the end. -/
theorem insertEntry_last (k : U64) (v : V64) {l : List KV} (h : ∀ x ∈ l.map Prod.fst, x < k) :
    (insertEntry k v l).2 = l ++ [(k, v)] := by
  induction l with
  | nil => rfl
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    have hc : compare k k' = .gt := Std.compare_eq_gt.mpr (h k' (by simp))
    simp only [insertEntry, hc, List.cons_append]
    rw [ih (fun x hx => h x (by simp [hx]))]

/-- Inserting ascending keys above an ascending map appends them. -/
theorem foldl_insert_sorted (acc es : List KV)
    (h : ((acc ++ es).map Prod.fst).Pairwise (· < ·)) :
    es.foldl (fun m e => (insertEntry e.1 e.2 m).2) acc = acc ++ es := by
  induction es generalizing acc with
  | nil => simp
  | cons e t ih =>
    simp only [List.foldl_cons]
    have hlast : (insertEntry e.1 e.2 acc).2 = acc ++ [e] := by
      apply insertEntry_last
      intro x hx
      simp only [List.map_append, List.map_cons, List.pairwise_append] at h
      exact h.2.2 x hx e.1 (by simp)
    rw [hlast, ih (acc ++ [e]) (by simpa using h)]
    simp

/-- Stored entries with strictly ascending keys load as they are. -/
theorem insertAll_sorted (es : List KV) (h : (es.map Prod.fst).Pairwise (· < ·)) :
    insertAll es = es := by
  have := foldl_insert_sorted [] es (by simpa using h)
  simpa [insertAll] using this

/-- A reopen takes back the version and the entries a commit wrote. -/
theorem copyOf_encCopy (ver : U64) (es : List KV) (h : (es.map Prod.fst).Pairwise (· < ·)) :
    copyOf (encCopy ver es) = (ver, es) := by
  simp [copyOf, image_encCopy, insertAll_sorted es h]

/-! ## Copies that do not load -/

/-- An empty blob loads as the empty copy of version 0. -/
theorem image_empty : image #[] = .valid 0 [] := by
  simp [image]

/-- An empty blob gives version 0 and no entries. -/
theorem copyOf_empty : copyOf #[] = (0, []) := by
  simp [copyOf, image_empty, insertAll]

/-- `load` resets a copy exactly when it is not empty and fails the checksum test. -/
theorem image_invalid_iff (b : Bytes) : image b = .invalid ↔ b.size ≠ 0 ∧ ¬Verifies b := by
  unfold image
  by_cases h0 : b.size = 0
  · simp [h0]
  · by_cases hv : Verifies b
    · rw [ite_eq_right h0, ite_eq_left hv]
      split <;> simp [h0, hv]
    · simp [h0, hv]

/-- A copy that does not load gives version 0 and no entries. -/
theorem copyOf_invalid {b : Bytes} (h : image b = .invalid) : copyOf b = (0, []) := by
  simp [copyOf, h]

/-- A nonempty copy that fails the checksum test gives version 0 and no entries. -/
theorem copyOf_of_not_verifies {b : Bytes} (h0 : b.size ≠ 0) (h : ¬Verifies b) :
    copyOf b = (0, []) :=
  copyOf_invalid ((image_invalid_iff b).mpr ⟨h0, h⟩)

/-- `init` keeps the left copy unless the right one has a higher version. -/
theorem pick_left {l r : U64 × List KV} (h : ¬ l.1 < r.1) : pick l r = l.2 := by
  simp [pick, h]

/-- `init` keeps the right copy when its version is higher. -/
theorem pick_right {l r : U64 × List KV} (h : l.1 < r.1) : pick l r = r.2 := by
  simp [pick, h]
end Commonware.Proofs.Metadata.Real
