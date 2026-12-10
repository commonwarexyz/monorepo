import Commonware.Runtime.Disk

/-!
# Pointwise laws of byte-level mutations

```text
 (writeMasked c off bytes keep tail).getD i 0
     = bytes[i - off]   if off <= i < off + len and keep (i - off)
     = c.getD i 0       otherwise                 (zero past the end of c)
```
-/

namespace Commonware.Runtime

theorem keptEnd_le (keep : Nat → Bool) (n : Nat) : keptEnd keep n ≤ n := by
  induction n with
  | zero => simp [keptEnd]
  | succ n ih => unfold keptEnd; split <;> omega

/-- Every selected index is below `keptEnd`. -/
theorem lt_keptEnd (keep : Nat → Bool) {n j : Nat} (hj : j < n) (hk : keep j = true) :
    j < keptEnd keep n := by
  induction n with
  | zero => omega
  | succ n ih =>
    unfold keptEnd
    by_cases hn : keep n = true
    · simp only [hn, ite_true]; omega
    · simp only [hn]
      have : j ≠ n := fun h => hn (h ▸ hk)
      exact ih (by omega)

@[simp] theorem keptEnd_all (n : Nat) : keptEnd (fun _ => true) n = n := by
  cases n <;> simp [keptEnd]

@[simp] theorem keptEnd_none (n : Nat) : keptEnd (fun _ => false) n = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [keptEnd, ih]

/-- Two byte arrays of the same length with the same bytes are equal. -/
theorem Bytes.ext_getD {a b : Bytes} (hs : a.size = b.size)
    (h : ∀ i, a.getD i 0 = b.getD i 0) : a = b := by
  apply Array.ext hs
  intro i h1 h2
  have := h i
  simpa [Array.getD, h1, h2] using this

theorem Bytes.getD_of_le {a : Bytes} {i : Nat} (h : a.size ≤ i) : a.getD i 0 = 0 := by
  simp [Array.getD, Nat.not_lt.mpr h]

@[simp] theorem size_writeMasked (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) :
    (writeMasked c off bytes keep tail).size =
      writeMaskedSize c.size off bytes.size keep tail := by
  simp [writeMasked]

/-- A write, torn or not, never shrinks the blob. -/
theorem size_le_writeMasked (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) : c.size ≤ (writeMasked c off bytes keep tail).size := by
  rw [size_writeMasked]; unfold writeMaskedSize; omega

/-- A write, torn or not, never extends the blob past its own end. -/
theorem writeMasked_size_le (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) :
    (writeMasked c off bytes keep tail).size ≤ max c.size (off + bytes.size) := by
  rw [size_writeMasked]; unfold writeMaskedSize writeEnd
  split <;> omega

/-- The byte at every position after a torn write. -/
theorem getD_writeMasked (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) (i : Nat) :
    (writeMasked c off bytes keep tail).getD i 0 =
      if off ≤ i ∧ i < off + bytes.size ∧ keep (i - off) = true then bytes.getD (i - off) 0
      else c.getD i 0 := by
  by_cases hi : i < writeMaskedSize c.size off bytes.size keep tail
  · simp [writeMasked, Array.getD, hi]
  · have hsz : c.size ≤ i := by unfold writeMaskedSize at hi; omega
    have hlhs : (writeMasked c off bytes keep tail).getD i 0 = 0 :=
      Bytes.getD_of_le (by rw [size_writeMasked]; omega)
    rw [hlhs]
    split
    · rename_i hc
      obtain ⟨h1, h2, h3⟩ := hc
      have hk := lt_keptEnd keep (show i - off < bytes.size by omega) h3
      have hle := keptEnd_le keep bytes.size
      exfalso
      apply hi
      unfold writeMaskedSize writeEnd
      have h0 : keptEnd keep bytes.size ≠ 0 := by omega
      have hn : bytes.size ≠ 0 := by omega
      simp only [h0, hn, ite_false]
      omega
    · exact (Bytes.getD_of_le hsz).symm

@[simp] theorem size_applyWrite (c : Bytes) (off : Nat) (bytes : Bytes) :
    (applyWrite c off bytes).size = max c.size (writeEnd off bytes.size) := by
  unfold applyWrite
  rw [size_writeMasked]
  unfold writeMaskedSize writeEnd
  simp only [keptEnd_all]
  split <;> omega

/-- The byte at every position after a complete write. -/
theorem getD_applyWrite (c : Bytes) (off : Nat) (bytes : Bytes) (i : Nat) :
    (applyWrite c off bytes).getD i 0 =
      if off ≤ i ∧ i < off + bytes.size then bytes.getD (i - off) 0 else c.getD i 0 := by
  unfold applyWrite; rw [getD_writeMasked]; simp

@[simp] theorem size_applyResize (c : Bytes) (len : Nat) : (applyResize c len).size = len := by
  simp [applyResize]

/-- The byte at every position after a resize. -/
theorem getD_applyResize (c : Bytes) (len : Nat) (i : Nat) :
    (applyResize c len).getD i 0 = if i < len then c.getD i 0 else 0 := by
  by_cases h : i < len <;> simp [applyResize, Array.getD, h]

/-- A torn write of which no byte landed and that did not extend the blob changes nothing. -/
theorem writeMasked_none (c : Bytes) (off : Nat) (bytes : Bytes) :
    writeMasked c off bytes (fun _ => false) 0 = c := by
  apply Bytes.ext_getD
  · rw [size_writeMasked]; unfold writeMaskedSize; simp
  · intro i; rw [getD_writeMasked]; simp

/-- An empty write changes nothing. -/
theorem applyWrite_empty (c : Bytes) (off : Nat) : applyWrite c off #[] = c := by
  apply Bytes.ext_getD
  · simp [writeEnd]
  · intro i; rw [getD_applyWrite]
    split
    · rename_i h; simp at h; omega
    · rfl

theorem Bytes.getElem?_eq_getD {a : Bytes} {i : Nat} (h : i < a.size) :
    a[i]? = some (a.getD i 0) := by
  simp [Array.getD, h]

/-- A position that held a byte still holds one after a torn write. -/
theorem getElem?_writeMasked (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) {i : Nat} (hi : i < c.size) :
    (writeMasked c off bytes keep tail)[i]? =
      some ((writeMasked c off bytes keep tail).getD i 0) :=
  Bytes.getElem?_eq_getD (Nat.lt_of_lt_of_le hi (size_le_writeMasked c off bytes keep tail))

end Commonware.Runtime
