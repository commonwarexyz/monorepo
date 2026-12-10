import Commonware.Proofs.PagedWriterOpenScan
import Commonware.Proofs.PagedWriterInvPages

/-!
# What `Recovery::open` leaves of the bytes of a blob

`open` (`runtime/src/utils/buffer/paged/writer.rs`) changes a blob with durable bytes `c0`
in two steps. Both depend only on `c0`, through the scan of `PagedWriterOpenScan.lean`.

```text
 c0          | page 0 | ... | page n-1 | invalid pages and a short tail |      n = keptPages
 trimmed     | page 0 | ... | page n-1 |                                 resize, then sync
 openImage   | page 0 | ... | page n-1'|       page n-1 with the slot that does not hold its
                                               checksum zeroed, if the page is partial and
                                               that slot is not inert
 OpenSafe c  a crash content on the way: c0 with part of the invalid tail cut off, or the
             trimmed bytes with any subset of the six zero bytes landed
```

Pages below `n - 1` are never read and never written.
-/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBuf)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync

/-! ## The images -/

/-- The number of pages `open` keeps: up to and including the last valid page. -/
def keptPages (ps : Nat) (c0 : Bytes) : Nat := lastValid ps c0 (c0.size / (ps + 12))

/-- The partial last valid page the scan finds, if there is one: its covered bytes, its
checksum and whether its other slot is inert. -/
def partScan (ps : Nat) (c0 : Bytes) : Option (Bytes × ActiveChecksum × Bool) :=
  if keptPages ps c0 = 0 then none else partBytes ps (pageAt ps c0 (keptPages ps c0 - 1))

/-- The bytes after the trim: the kept pages. -/
def trimmed (ps : Nat) (c0 : Bytes) : Bytes := applyResize c0 (keptPages ps c0 * (ps + 12))

/-- The offset in the blob of the slot that does not hold `a`, in the last of `n` pages. -/
def slotOff (ps n : Nat) (a : ActiveChecksum) : Nat :=
  n * (ps + 12) - 12 + 6 * slotIndex (otherSlot a.slot)

/-- The bytes `open` leaves when it returns Ok. -/
def openImage (ps : Nat) (c0 : Bytes) : Bytes :=
  match partScan ps c0 with
  | some (_, a, false) =>
    applyWrite (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
  | _ => trimmed ps c0

/-- `c` is `c0` with part of its invalid tail cut off: a resize is not atomic. -/
def TailCut (ps : Nat) (c0 c : Bytes) : Prop :=
  ∃ r, keptPages ps c0 * (ps + 12) ≤ r ∧ r ≤ c0.size ∧ c = applyResize c0 r

/--
What every crash content keeps of `c0` while `open` runs. Either part of the invalid tail is
cut off. Or the tail is gone, the last valid page is partial with a slot that is not inert,
and any subset of the six zero bytes landed on that slot.
-/
def OpenSafe (ps : Nat) (c0 c : Bytes) : Prop :=
  TailCut ps c0 c ∨
    ∃ buf a keep tail, partScan ps c0 = some (buf, a, false) ∧
      c = writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0) keep tail

/-- Every page below the last valid page is a full valid page. `open` reads none of them,
so it cannot establish this. -/
def PrefixFull (ps : Nat) (c0 : Bytes) : Prop :=
  ∀ i, i + 1 < keptPages ps c0 → FullPage ps (pageAt ps c0 i)

theorem keptPages_mul_le (ps : Nat) (c0 : Bytes) : keptPages ps c0 * (ps + 12) ≤ c0.size :=
  lastValid_mul_le ps c0 c0.size

theorem TailCut.refl (ps : Nat) (c0 : Bytes) : TailCut ps c0 c0 :=
  ⟨c0.size, keptPages_mul_le ps c0, Nat.le_refl _, (applyResize_self c0).symm⟩

theorem TailCut.trimmed (ps : Nat) (c0 : Bytes) : TailCut ps c0 (trimmed ps c0) :=
  ⟨_, Nat.le_refl _, keptPages_mul_le ps c0, rfl⟩

theorem OpenSafe.refl (ps : Nat) (c0 : Bytes) : OpenSafe ps c0 c0 := Or.inl (TailCut.refl ps c0)

@[simp] theorem trimmed_size (ps : Nat) (c0 : Bytes) :
    (trimmed ps c0).size = keptPages ps c0 * (ps + 12) := size_applyResize _ _

/-- With no invalid tail the trim changes nothing. -/
theorem trimmed_self {ps : Nat} {c0 : Bytes} (h : keptPages ps c0 * (ps + 12) = c0.size) :
    trimmed ps c0 = c0 := by
  unfold trimmed
  rw [h, applyResize_self]

/-! ## Pages under the trim -/

/-- A page inside a cut keeps its bytes. -/
theorem pageAt_applyResize (ps : Nat) (c : Bytes) (r i : Nat) (hi : (i + 1) * (ps + 12) ≤ r)
    (hr : r ≤ c.size) : pageAt ps (applyResize c r) i = pageAt ps c i :=
  pageAt_congr ps _ _ i (by rw [size_applyResize]; exact hi) (Nat.le_trans hi hr)
    (fun j _ hj => by rw [getD_applyResize, ite_eq_left (Nat.lt_of_lt_of_le hj hi)])

/-- The trim keeps every kept page. -/
theorem pageAt_trimmed (ps : Nat) (c0 : Bytes) (i : Nat) (hi : i < keptPages ps c0) :
    pageAt ps (trimmed ps c0) i = pageAt ps c0 i :=
  pageAt_applyResize ps c0 _ i (Nat.mul_le_mul_right _ hi) (keptPages_mul_le ps c0)

/-- A cut of the invalid tail keeps every kept page. -/
theorem TailCut.pageAt {ps : Nat} {c0 c : Bytes} (h : TailCut ps c0 c) (i : Nat)
    (hi : i < keptPages ps c0) : pageAt ps c i = pageAt ps c0 i := by
  obtain ⟨r, h1, h2, rfl⟩ := h
  exact pageAt_applyResize ps c0 r i (Nat.le_trans (Nat.mul_le_mul_right _ hi) h1) h2

/-- A kept page has the size of a physical page. -/
theorem keptPage_size (ps : Nat) (c0 : Bytes) (i : Nat) (hi : i < keptPages ps c0) :
    (pageAt ps c0 i).size = ps + 12 :=
  pageAt_size ps c0 i (Nat.le_trans (Nat.mul_le_mul_right _ hi) (keptPages_mul_le ps c0))

/-! ## What the scan says about the last kept page -/

/-- The last kept page is valid. -/
theorem lastPage_valid {ps : Nat} {c0 : Bytes} (hn : 0 < keptPages ps c0) :
    (pageResult (pageAt ps c0 (keptPages ps c0 - 1))).isSome = true := by
  rcases (lastValid_spec ps c0 (c0.size / (ps + 12))).1 with h | h
  · exact absurd h (Nat.pos_iff_ne_zero.mp hn)
  · exact h

/-- Every whole page after the kept ones is invalid. -/
theorem after_invalid (ps : Nat) (c0 : Bytes) (j : Nat) (h1 : keptPages ps c0 ≤ j)
    (h2 : j < c0.size / (ps + 12)) : pageResult (pageAt ps c0 j) = none :=
  (lastValid_spec ps c0 (c0.size / (ps + 12))).2 j h1 h2

theorem partScan_eq (ps : Nat) (c0 : Bytes) :
    partScan ps c0 = if keptPages ps c0 = 0 then none
      else partBytes ps (pageAt ps c0 (keptPages ps c0 - 1)) := rfl

/-- The scan of `read_last_valid_page` over all of `c0` finds the partial page of
`partScan`. -/
theorem scanOut_part (ps : Nat) (c0 : Bytes) : (scanOut ps c0 c0.size).1 = partScan ps c0 :=
  rfl

/-- A partial page the scan returns as a buffer comes from a partial page of `partScan` with
the same checksum and flag. -/
theorem partIn_some {w : World} {o : Option (Bytes × ActiveChecksum × Bool)} {buf : IoBuf}
    {a : ActiveChecksum} {i : Bool} (h : PartIn w o (some (buf, a, i))) :
    ∃ x, o = some (x, a, i) ∧ Buf.view w (.buf buf) = some x := by
  cases o with
  | none => exact h.elim
  | some y =>
    obtain ⟨x, a', i'⟩ := y
    obtain ⟨hv, rfl, rfl⟩ := h
    exact ⟨x, rfl, hv⟩

/-- A partial page in the scan result: the last kept page validates to its checksum, which
covers less than a page. The buffer holds the covered bytes and the flag is the inert test. -/
theorem partScan_some {ps : Nat} {c0 : Bytes} {x : Bytes × ActiveChecksum × Bool}
    (h : partScan ps c0 = some x) :
    0 < keptPages ps c0 ∧ pageResult (pageAt ps c0 (keptPages ps c0 - 1)) = some x.2.1 ∧
      x.2.1.len.toNat < ps ∧
      x.1 = (pageAt ps c0 (keptPages ps c0 - 1)).extract 0 x.2.1.len.toNat ∧
      x.2.2 = inertB (pageAt ps c0 (keptPages ps c0 - 1)) x.2.1 := by
  rw [partScan_eq] at h
  by_cases hn : keptPages ps c0 = 0
  · simp [hn] at h
  · rw [ite_eq_right hn] at h
    have hpos : 0 < keptPages ps c0 := Nat.pos_of_ne_zero hn
    obtain ⟨h1, h2, h3, h4⟩ := partBytes_some h
    have hsz := keptPage_size ps c0 (keptPages ps c0 - 1) (by omega)
    obtain ⟨⟨_, _, hle, _⟩, hslot⟩ := pageResult_sound _ _ h1
    rw [hslot, hsz] at hle
    have hle' : x.2.1.len.toNat ≤ ps := by simpa using hle
    exact ⟨hpos, h1, by omega, h3, h4⟩

/-- No partial page in the scan result: the last kept page, if there is one, is full. -/
theorem partScan_none {ps : Nat} {c0 : Bytes} (h : partScan ps c0 = none)
    (hn : 0 < keptPages ps c0) : FullPage ps (pageAt ps c0 (keptPages ps c0 - 1)) := by
  rw [partScan_eq, ite_eq_right (Nat.pos_iff_ne_zero.mp hn)] at h
  exact partBytes_none (lastPage_valid hn) h

/-! ## The zeroing write on the last kept page -/

/-- A write inside the file does not change its length, torn or complete. -/
theorem size_writeMasked_inside (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) (h : off + bytes.size ≤ c.size) :
    (writeMasked c off bytes keep tail).size = c.size := by
  rw [size_writeMasked]
  unfold writeMaskedSize writeEnd
  split <;> omega

/-- The last of `n` pages as a range of the file. -/
theorem pageAt_last (ps : Nat) (c : Bytes) (n : Nat) :
    pageAt ps c (n - 1) =
      c.extract ((n - 1) * (ps + 12)) ((n - 1) * (ps + 12) + (ps + 12)) := by
  unfold pageAt
  rw [Nat.add_mul, Nat.one_mul]

/-- The slot offset in the blob is the page offset plus the slot offset in the page. -/
theorem slotOff_eq (ps n : Nat) (a : ActiveChecksum) (hn : 0 < n) :
    slotOff ps n a = (n - 1) * (ps + 12) + slotAt (ps + 12) (otherSlot a.slot) := by
  have h : n * (ps + 12) = (n - 1) * (ps + 12) + (ps + 12) := by
    rw [← Nat.succ_mul]; congr 1; omega
  unfold slotOff slotAt
  omega

/-- The zeroing write lies inside the last kept page. -/
theorem slotOff_bounds (ps n : Nat) (a : ActiveChecksum) (hn : 0 < n) :
    (n - 1) * (ps + 12) + (ps + 12) = n * (ps + 12) ∧
      (n - 1) * (ps + 12) + ps ≤ slotOff ps n a ∧ slotOff ps n a + 6 ≤ n * (ps + 12) := by
  have h : n * (ps + 12) = (n - 1) * (ps + 12) + (ps + 12) := by
    rw [← Nat.succ_mul]; congr 1; omega
  have h6 := slotIndex_le (otherSlot a.slot)
  unfold slotOff
  omega

section zero

variable {ps : Nat} {c0 : Bytes} (a : ActiveChecksum)

/-- The last kept page after any part of the zeroing write landed: any subset of the six
zero bytes on the slot that does not hold `a`. -/
theorem zero_torn_page (hn : 0 < keptPages ps c0) (keep : Nat → Bool) (tail : Nat) :
    MixAt (pageAt ps c0 (keptPages ps c0 - 1)) (slotAt (ps + 12) (otherSlot a.slot))
      (slotBytes 0 0)
      (pageAt ps (writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
        keep tail) (keptPages ps c0 - 1)) := by
  have hb := slotOff_bounds ps (keptPages ps c0) a hn
  have h := page_writeMasked (trimmed ps c0) ((keptPages ps c0 - 1) * (ps + 12)) (ps + 12)
    (slotAt (ps + 12) (otherSlot a.slot)) (slotBytes 0 0) keep tail
    (by rw [trimmed_size, hb.1]; exact Nat.le_refl _)
  rw [← slotOff_eq ps _ a hn, ← pageAt_last ps _ _, ← pageAt_last ps _ _,
    pageAt_trimmed ps c0 _ (by omega)] at h
  exact h

/-- The last kept page after the whole zeroing write landed. -/
theorem zero_page (hn : 0 < keptPages ps c0) :
    Overlaid (pageAt ps c0 (keptPages ps c0 - 1)) (slotAt (ps + 12) (otherSlot a.slot))
      (slotBytes 0 0)
      (pageAt ps (applyWrite (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0))
        (keptPages ps c0 - 1)) := by
  have hb := slotOff_bounds ps (keptPages ps c0) a hn
  have h := page_applyWrite (trimmed ps c0) ((keptPages ps c0 - 1) * (ps + 12)) (ps + 12)
    (slotAt (ps + 12) (otherSlot a.slot)) (slotBytes 0 0)
    (by rw [trimmed_size, hb.1]; exact Nat.le_refl _)
  rw [← slotOff_eq ps _ a hn, ← pageAt_last ps _ _, ← pageAt_last ps _ _,
    pageAt_trimmed ps c0 _ (by omega)] at h
  exact h

/-- The zeroing write, torn or complete, keeps the length and every page below the last. -/
theorem zero_torn_below (hn : 0 < keptPages ps c0) (keep : Nat → Bool) (tail : Nat) :
    (writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
      keep tail).size = keptPages ps c0 * (ps + 12) ∧
    ∀ i, i + 1 < keptPages ps c0 →
      pageAt ps (writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
        keep tail) i = pageAt ps c0 i := by
  have hb := slotOff_bounds ps (keptPages ps c0) a hn
  refine ⟨?_, fun i hi => ?_⟩
  · rw [size_writeMasked_inside _ _ _ _ _ (by rw [trimmed_size, slotBytes_size]; exact hb.2.2),
      trimmed_size]
  · have h1 : (i + 1) * (ps + 12) ≤ (keptPages ps c0 - 1) * (ps + 12) :=
      Nat.mul_le_mul_right _ (by omega)
    rw [pageAt_writeMasked_below ps _ _ _ _ _ i (by omega) (by rw [trimmed_size]; omega),
      pageAt_trimmed ps c0 i (by omega)]

end zero

/-- A page whose slot that does not hold its checksum was replaced by zeros: only that slot
changed, the page validates to the same checksum, and the slot is inert. -/
theorem zeroed_page {p0 m : Bytes} {a : ActiveChecksum} (hres : pageResult p0 = some a)
    (h : Overlaid p0 (slotAt p0.size (otherSlot a.slot)) (slotBytes 0 0) m) :
    OnlySlot p0 m (otherSlot a.slot) ∧ pageResult m = some a ∧ inertB m a = true := by
  have h12 : 12 ≤ p0.size := (pageResult_sound p0 a hres).1.1
  have honly : OnlySlot p0 m (otherSlot a.slot) := h.onlySlot (by simp)
  have hslot : slotOf (footer m) (otherSlot a.slot) = (0, 0) := Overlaid.slot h12 h
  refine ⟨honly, pageResult_torn_exact p0 m a hres (honly.torn_other _) (fun hv => ?_),
    (inertB_iff m a (by rw [honly.1]; exact h12)).mpr (Or.inl hslot)⟩
  have := hv.2.1
  rw [hslot] at this
  exact absurd this (by simp)

/-! ## The image `open` leaves -/

theorem openImage_same {ps : Nat} {c0 : Bytes}
    (h : ∀ buf a, partScan ps c0 ≠ some (buf, a, false)) : openImage ps c0 = trimmed ps c0 := by
  unfold openImage
  split
  · rename_i buf a heq
    exact absurd heq (h buf a)
  · rfl

theorem openImage_zeroed {ps : Nat} {c0 : Bytes} {buf : Bytes} {a : ActiveChecksum}
    (h : partScan ps c0 = some (buf, a, false)) :
    openImage ps c0 =
      applyWrite (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0) := by
  unfold openImage
  rw [h]

/-- The image holds exactly the kept pages. -/
theorem openImage_size (ps : Nat) (c0 : Bytes) :
    (openImage ps c0).size = keptPages ps c0 * (ps + 12) := by
  unfold openImage
  split
  · rename_i buf a heq
    exact (zero_torn_below a (partScan_some heq).1 _ 0).1
  · exact trimmed_size ps c0

/-- Every page below the last kept page is as it was. -/
theorem openImage_below (ps : Nat) (c0 : Bytes) (i : Nat) (hi : i + 1 < keptPages ps c0) :
    pageAt ps (openImage ps c0) i = pageAt ps c0 i := by
  unfold openImage
  split
  · rename_i buf a heq
    exact (zero_torn_below a (partScan_some heq).1 _ 0).2 i hi
  · exact pageAt_trimmed ps c0 i (by omega)

/-- Without a zeroing write the last kept page is as it was. -/
theorem openImage_last_same {ps : Nat} {c0 : Bytes}
    (h : ∀ buf a, partScan ps c0 ≠ some (buf, a, false)) (hn : 0 < keptPages ps c0) :
    pageAt ps (openImage ps c0) (keptPages ps c0 - 1) = pageAt ps c0 (keptPages ps c0 - 1) := by
  rw [openImage_same h]
  exact pageAt_trimmed ps c0 _ (by omega)

/--
The partial last kept page of the image. Only the slot that does not hold its checksum can
differ from the page before, the page still validates to that checksum, and the other slot
is inert. If it was inert before, the page is as it was.
-/
theorem openImage_part {ps : Nat} {c0 : Bytes} {x : Bytes × ActiveChecksum × Bool}
    (h : partScan ps c0 = some x) :
    OnlySlot (pageAt ps c0 (keptPages ps c0 - 1))
        (pageAt ps (openImage ps c0) (keptPages ps c0 - 1)) (otherSlot x.2.1.slot) ∧
      pageResult (pageAt ps (openImage ps c0) (keptPages ps c0 - 1)) = some x.2.1 ∧
      inertB (pageAt ps (openImage ps c0) (keptPages ps c0 - 1)) x.2.1 = true ∧
      (x.2.2 = true → pageAt ps (openImage ps c0) (keptPages ps c0 - 1) =
        pageAt ps c0 (keptPages ps c0 - 1)) := by
  obtain ⟨hn, hres, _, _, hin⟩ := partScan_some h
  obtain ⟨buf, a, inert⟩ := x
  cases inert with
  | true =>
    have hsame := openImage_last_same (ps := ps) (c0 := c0)
      (fun buf' a' h' => by rw [h] at h'; cases h') hn
    rw [hsame]
    exact ⟨OnlySlot.refl _ _, hres, hin.symm, fun _ => rfl⟩
  | false =>
    have hz := zero_page (ps := ps) (c0 := c0) a hn
    rw [← keptPage_size ps c0 (keptPages ps c0 - 1) (by omega), ← openImage_zeroed h] at hz
    obtain ⟨h1, h2, h3⟩ := zeroed_page hres hz
    exact ⟨h1, h2, h3, fun hf => nomatch hf⟩

/--
What `open` retains of the bytes `c0`, as one statement about the image it leaves. The image
is exactly the kept pages. Every page below the last kept page is unchanged. A full last
kept page is unchanged. A partial last kept page differs from the page before at most inside
the slot that does not hold its checksum, validates to the same checksum, and that slot is
inert. No hypotheses.
-/
theorem open_retains (ps : Nat) (c0 : Bytes) :
    (openImage ps c0).size = keptPages ps c0 * (ps + 12) ∧
      (∀ i, i + 1 < keptPages ps c0 → pageAt ps (openImage ps c0) i = pageAt ps c0 i) ∧
      (partScan ps c0 = none → 0 < keptPages ps c0 →
        pageAt ps (openImage ps c0) (keptPages ps c0 - 1) =
            pageAt ps c0 (keptPages ps c0 - 1) ∧
          FullPage ps (pageAt ps c0 (keptPages ps c0 - 1))) ∧
      ∀ x, partScan ps c0 = some x →
        OnlySlot (pageAt ps c0 (keptPages ps c0 - 1))
            (pageAt ps (openImage ps c0) (keptPages ps c0 - 1)) (otherSlot x.2.1.slot) ∧
          pageResult (pageAt ps (openImage ps c0) (keptPages ps c0 - 1)) = some x.2.1 ∧
          inertB (pageAt ps (openImage ps c0) (keptPages ps c0 - 1)) x.2.1 = true :=
  ⟨openImage_size ps c0, openImage_below ps c0,
    fun h hn => ⟨openImage_last_same (fun buf a h' => by rw [h] at h'; cases h') hn,
      partScan_none h hn⟩,
    fun _ h => ⟨(openImage_part h).1, (openImage_part h).2.1, (openImage_part h).2.2.1⟩⟩

end Commonware.Proofs.PagedOpen
