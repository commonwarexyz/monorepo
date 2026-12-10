import Commonware.Runtime.FileOps

/-!
# Failed writes

A failed `write_at` logs each landed byte as a one-byte write, then a resize for the tail. The
visible effect is the masked write of the byte-level model, so a failed write is a torn write
whose landed bytes are visible and still unsynced.

```text
 failedWrite c off bytes mask tail
   = [write (off + i) bytes[i] | bit i of mask]  ++  [resize target]  (only when it grows)
 applyLog c (failedWrite ..) = writeMasked c off bytes mask.testBit tail
```
-/

namespace Commonware.Runtime

/-- Applying two logs in a row is applying their concatenation. -/
theorem applyLog_append (c : Bytes) (l₁ l₂ : List Mutation) :
    applyLog c (l₁ ++ l₂) = applyLog (applyLog c l₁) l₂ := by
  simp [applyLog]

/-- The landed bytes up to `n + 1` are those up to `n`, then byte `n` if it landed. -/
theorem tornWrites_succ (off : Nat) (bytes : Bytes) (mask n : Nat) :
    tornWrites off bytes mask (n + 1) =
      tornWrites off bytes mask n ++
        (if mask.testBit n then [.write (off + n) #[bytes.getD n 0] false] else []) := rfl

/-- The byte at every position after the landed bytes of a failed write. -/
theorem getD_applyLog_tornWrites (c : Bytes) (off : Nat) (bytes : Bytes) (mask n i : Nat) :
    (applyLog c (tornWrites off bytes mask n)).getD i 0 =
      if off ≤ i ∧ i < off + n ∧ mask.testBit (i - off) = true then bytes.getD (i - off) 0
      else c.getD i 0 := by
  induction n with
  | zero =>
    have : ¬(off ≤ i ∧ i < off + 0 ∧ mask.testBit (i - off) = true) := by omega
    simp only [this, ite_false]; rfl
  | succ n ih =>
    rw [tornWrites_succ, applyLog_append]
    by_cases hbit : mask.testBit n = true
    · simp only [hbit, ite_true]
      show (applyWrite _ (off + n) #[bytes.getD n 0]).getD i 0 = _
      rw [getD_applyWrite, ih]
      by_cases hi : i = off + n
      · subst hi
        have h1 : off + n ≤ off + n ∧ off + n < off + n + (#[bytes.getD n 0] : Bytes).size := by
          simp
        have h2 : off ≤ off + n ∧ off + n < off + (n + 1) ∧
            mask.testBit (off + n - off) = true := by
          refine ⟨by omega, by omega, ?_⟩
          rw [Nat.add_sub_cancel_left]; exact hbit
        rw [ite_eq_left h1, ite_eq_left h2]
        simp
      · have h1 : ¬(off + n ≤ i ∧ i < off + n + (#[bytes.getD n 0] : Bytes).size) := by
          simp; omega
        rw [ite_eq_right h1]
        by_cases hc : off ≤ i ∧ i < off + n ∧ mask.testBit (i - off) = true
        · rw [ite_eq_left hc, ite_eq_left ⟨hc.1, by omega, hc.2.2⟩]
        · rw [ite_eq_right hc, ite_eq_right]
          rintro ⟨h3, h4, h5⟩
          exact hc ⟨h3, by omega, h5⟩
    · simp only [hbit]
      show (applyLog (applyLog c (tornWrites off bytes mask n)) []).getD i 0 = _
      show (applyLog c (tornWrites off bytes mask n)).getD i 0 = _
      rw [ih]
      by_cases hc : off ≤ i ∧ i < off + n ∧ mask.testBit (i - off) = true
      · rw [ite_eq_left hc, ite_eq_left ⟨hc.1, by omega, hc.2.2⟩]
      · rw [ite_eq_right hc, ite_eq_right]
        rintro ⟨h3, h4, h5⟩
        by_cases hi : i = off + n
        · subst hi; rw [Nat.add_sub_cancel_left] at h5; exact hbit h5
        · exact hc ⟨h3, by omega, h5⟩

/-- The length after the landed bytes of a failed write: up to the last landed byte. -/
theorem size_applyLog_tornWrites (c : Bytes) (off : Nat) (bytes : Bytes) (mask n : Nat) :
    (applyLog c (tornWrites off bytes mask n)).size =
      max c.size (if keptEnd mask.testBit n = 0 then 0 else off + keptEnd mask.testBit n) := by
  induction n with
  | zero => simp [tornWrites, applyLog, keptEnd]
  | succ n ih =>
    rw [tornWrites_succ, applyLog_append]
    have hle := keptEnd_le mask.testBit n
    by_cases hbit : mask.testBit n = true
    · simp only [hbit, ite_true]
      show (applyWrite _ (off + n) #[bytes.getD n 0]).size = _
      rw [size_applyWrite, ih]
      simp only [keptEnd, hbit, ite_true, writeEnd]
      simp
      split <;> omega
    · simp only [hbit]
      show (applyLog (applyLog c (tornWrites off bytes mask n)) []).size = _
      show (applyLog c (tornWrites off bytes mask n)).size = _
      rw [ih]
      simp only [keptEnd, hbit]
      rfl

/--
The landed bytes of a failed write are a torn write: the same bytes as `writeMasked` with the
mask of the oracle and no extra tail.
-/
theorem applyLog_tornWrites (c : Bytes) (off : Nat) (bytes : Bytes) (mask : Nat) :
    applyLog c (tornWrites off bytes mask bytes.size) =
      writeMasked c off bytes mask.testBit 0 := by
  apply Bytes.ext_getD
  · rw [size_applyLog_tornWrites, size_writeMasked]
    have hle := keptEnd_le mask.testBit bytes.size
    unfold writeMaskedSize writeEnd
    split <;> split <;> omega
  · intro i
    rw [getD_applyLog_tornWrites, getD_writeMasked]

/-- An index in range reads the same through `getElem` and through `getD`. -/
theorem Bytes.getElem_eq_getD {a : Bytes} {i : Nat} (h : i < a.size) : a[i] = a.getD i 0 := by
  simp [Array.getD, h]

/-- Reading back the range of a complete write gives the written bytes. -/
theorem extract_applyWrite (c : Bytes) (off : Nat) (bytes : Bytes) :
    (applyWrite c off bytes).extract off (off + bytes.size) = bytes := by
  apply Array.ext
  · simp only [Array.size_extract, size_applyWrite, writeEnd]
    split <;> omega
  · intro i h1 h2
    rw [Array.getElem_extract, Bytes.getElem_eq_getD, getD_applyWrite, Bytes.getElem_eq_getD h2]
    have : off ≤ off + i ∧ off + i < off + bytes.size := by omega
    simp [this]

private theorem failedWrite_size_arith (cs K WE tail : Nat) (hK : K ≤ WE) :
    (max cs K < min WE tail → min WE tail = max cs (min WE (max K tail))) ∧
      (¬max cs K < min WE tail → max cs K = max cs (min WE (max K tail))) := by
  constructor <;> intro h <;> omega

/--
A failed write is exactly a torn write. Its visible effect is the landed bytes of the mask, and
the blob ends where `tail` says, between the last landed byte and the end of the write.
-/
theorem applyLog_failedWrite (c : Bytes) (off : Nat) (bytes : Bytes) (mask tail : Nat) :
    applyLog c (failedWrite c off bytes mask tail) = writeMasked c off bytes mask.testBit tail := by
  have hKW : (if keptEnd mask.testBit bytes.size = 0 then 0
      else off + keptEnd mask.testBit bytes.size) ≤ writeEnd off bytes.size := by
    have hle := keptEnd_le mask.testBit bytes.size
    unfold writeEnd
    split <;> split <;> omega
  have ar := failedWrite_size_arith c.size _ _ tail hKW
  have hsz := size_applyLog_tornWrites c off bytes mask bytes.size
  have hrhs := size_writeMasked c off bytes mask.testBit tail
  unfold writeMaskedSize at hrhs
  unfold failedWrite
  simp only [applyLog_append]
  split
  · rename_i hlt
    rw [hsz] at hlt
    have hres : applyLog (applyLog c (tornWrites off bytes mask bytes.size))
        [.resize (min (writeEnd off bytes.size) tail)] =
        applyResize (applyLog c (tornWrites off bytes mask bytes.size))
          (min (writeEnd off bytes.size) tail) := rfl
    rw [hres]
    have hs : (applyResize (applyLog c (tornWrites off bytes mask bytes.size))
        (min (writeEnd off bytes.size) tail)).size =
        (writeMasked c off bytes mask.testBit tail).size := by
      rw [size_applyResize, hrhs]
      exact ar.1 hlt
    apply Bytes.ext_getD hs
    intro i
    by_cases hi : i < min (writeEnd off bytes.size) tail
    · rw [getD_applyResize, ite_eq_left hi, getD_applyLog_tornWrites, getD_writeMasked]
    · rw [Bytes.getD_of_le (by rw [size_applyResize]; omega),
        Bytes.getD_of_le (by rw [← hs, size_applyResize]; omega)]
  · rename_i hge
    rw [hsz] at hge
    show applyLog c (tornWrites off bytes mask bytes.size) = _
    apply Bytes.ext_getD
    · rw [hsz, hrhs]
      exact ar.2 hge
    · intro i
      rw [getD_applyLog_tornWrites, getD_writeMasked]

end Commonware.Runtime
