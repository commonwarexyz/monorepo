import Commonware.Proofs.PagedWriterOpenPages

/-!
# A second `open` after a crash or an error of the first

`open` can stop with a crash or an error. Every crash content `c` then satisfies
`OpenSafe ps c0 c` for the bytes `c0` it started with (`open_spec`). This file says what the
scan of the next `open` finds on such a `c`. Everything here is about bytes.

```text
 c0   | page 0 | ... | page n-1  | invalid tail |
 c    | page 0 | ... | page n-1' | part of the tail, or nothing |
        same bytes     same, or only the slot that does not hold the checksum differs
 the scan of c keeps n pages again (reopen_kept)
```

If only the tail was cut, the second `open` leaves exactly the image of the first
(`reopen_tailCut`). If the zeroing write was torn, it does so, or the half-zeroed slot is a
CRC collision: it holds neither its contents of before nor zeros, and it verifies
(`reopen_torn`). No theorem here assumes a property of the CRC.
-/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBuf)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync

/-! ## The scan on bytes that agree on the kept pages -/

/-- Invalid pages at the end do not change the scan. -/
theorem lastValid_of_none {ps : Nat} {v : Bytes} {k K : Nat} (hk : k ≤ K)
    (h : ∀ j, k ≤ j → j < K → pageResult (pageAt ps v j) = none) :
    lastValid ps v K = lastValid ps v k := by
  induction K with
  | zero =>
    have : k = 0 := Nat.le_zero.mp hk
    rw [this]
  | succ K ih =>
    rcases Nat.lt_or_ge k (K + 1) with hlt | hge
    · rw [lastValid_none (h K (by omega) (by omega))]
      exact ih (by omega) fun j h1 h2 => h j h1 (by omega)
    · have : k = K + 1 := by omega
      rw [this]

/-- The scan of `n` pages whose last page is valid, or of no page, keeps `n` pages. -/
theorem lastValid_self {ps : Nat} {v : Bytes} {n : Nat}
    (h : 0 < n → (pageResult (pageAt ps v (n - 1))).isSome = true) : lastValid ps v n = n := by
  cases n with
  | zero => rfl
  | succ m =>
    have h1 := h (Nat.succ_pos m)
    rw [Nat.add_sub_cancel] at h1
    obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp h1
    exact lastValid_some ha

/--
The scan of `c` keeps `n` pages when `c` holds `n` whole pages, page `n - 1` is valid, and
every whole page of `c` from `n` on is invalid.
-/
theorem keptPages_eq {ps : Nat} {c : Bytes} {n : Nat} (hsz : n * (ps + 12) ≤ c.size)
    (hlast : 0 < n → (pageResult (pageAt ps c (n - 1))).isSome = true)
    (hrest : ∀ j, n ≤ j → j < c.size / (ps + 12) → pageResult (pageAt ps c j) = none) :
    keptPages ps c = n := by
  have hle : n ≤ c.size / (ps + 12) := (Nat.le_div_iff_mul_le (by omega)).mpr hsz
  unfold keptPages
  rw [lastValid_of_none hle hrest, lastValid_self hlast]

/-! ## After a cut of the invalid tail -/

/-- A cut of a cut is the shorter cut. -/
theorem applyResize_le (c : Bytes) (q r : Nat) (h : r ≤ q) :
    applyResize (applyResize c q) r = applyResize c r := by
  apply Bytes.ext_getD (by simp)
  intro i
  rw [getD_applyResize, getD_applyResize, getD_applyResize]
  by_cases hi : i < r
  · rw [ite_eq_left hi, ite_eq_left hi, ite_eq_left (Nat.lt_of_lt_of_le hi h)]
  · rw [ite_eq_right hi, ite_eq_right hi]

section tailCut

variable {ps : Nat} {c0 c : Bytes}

/-- The scan keeps the same number of pages after a cut of the invalid tail. -/
theorem tailCut_kept (h : TailCut ps c0 c) : keptPages ps c = keptPages ps c0 := by
  obtain ⟨r, h1, h2, rfl⟩ := h
  refine keptPages_eq (by rw [size_applyResize]; exact h1) (fun hn => ?_) (fun j hj1 hj2 => ?_)
  · rw [pageAt_applyResize ps c0 r _ (by rw [Nat.sub_add_cancel hn]; exact h1) h2]
    exact lastPage_valid hn
  · rw [size_applyResize] at hj2
    have hj3 : (j + 1) * (ps + 12) ≤ r := (Nat.le_div_iff_mul_le (by omega)).mp hj2
    rw [pageAt_applyResize ps c0 r j hj3 h2]
    exact after_invalid ps c0 j hj1 (Nat.lt_of_lt_of_le hj2 (Nat.div_le_div_right h2))

/-- The scan reports the same partial page after a cut of the invalid tail. -/
theorem tailCut_scan (h : TailCut ps c0 c) : partScan ps c = partScan ps c0 := by
  rw [partScan_eq, partScan_eq, tailCut_kept h]
  by_cases hn : keptPages ps c0 = 0
  · rw [ite_eq_left hn, ite_eq_left hn]
  · rw [ite_eq_right hn, ite_eq_right hn, h.pageAt _ (by omega)]

/-- The trim leaves the same bytes after a cut of the invalid tail. -/
theorem tailCut_trimmed (h : TailCut ps c0 c) : trimmed ps c = trimmed ps c0 := by
  unfold trimmed
  rw [tailCut_kept h]
  obtain ⟨r, h1, _, rfl⟩ := h
  exact applyResize_le c0 r _ h1

/--
A second `open` on bytes of which only part of the invalid tail was cut off: the scan
returns the same pages and the same partial page, and Ok leaves the same image. No
hypothesis on the CRC.
-/
theorem reopen_tailCut (h : TailCut ps c0 c) :
    keptPages ps c = keptPages ps c0 ∧ partScan ps c = partScan ps c0 ∧
      openImage ps c = openImage ps c0 := by
  refine ⟨tailCut_kept h, tailCut_scan h, ?_⟩
  unfold openImage
  rw [tailCut_scan h, tailCut_trimmed h, tailCut_kept h]

end tailCut

/-! ## After a torn zeroing write -/

section torn

variable {ps : Nat} {c0 c : Bytes} {buf : Bytes} {a : ActiveChecksum} {keep : Nat → Bool}
  {tail : Nat}

/-- The last kept page after a torn zeroing write: only the slot that does not hold the
checksum differs, so the page keeps its checksum and the bytes it covers (`Kept`). -/
theorem torn_onlySlot (hpart : partScan ps c0 = some (buf, a, false))
    (hc : c = writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
      keep tail) :
    OnlySlot (pageAt ps c0 (keptPages ps c0 - 1)) (pageAt ps c (keptPages ps c0 - 1))
      (otherSlot a.slot) := by
  have hn := (partScan_some hpart).1
  have hmix := zero_torn_page (ps := ps) (c0 := c0) a hn keep tail
  rw [← keptPage_size ps c0 (keptPages ps c0 - 1) (by omega), ← hc] at hmix
  exact hmix.onlySlot (by simp)

/-- The scan keeps the same number of pages after a torn zeroing write. No hypothesis on the
CRC: the kept slot still verifies. -/
theorem torn_kept (hpart : partScan ps c0 = some (buf, a, false))
    (hc : c = writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
      keep tail) : keptPages ps c = keptPages ps c0 := by
  obtain ⟨hn, hres, -⟩ := partScan_some hpart
  have hsz := (zero_torn_below (ps := ps) (c0 := c0) a hn keep tail).1
  rw [← hc] at hsz
  refine keptPages_eq (Nat.le_of_eq hsz.symm) (fun _ => ?_) (fun j hj1 hj2 => ?_)
  · obtain ⟨c', hc', -⟩ := pageResult_torn _ _ a hres ((torn_onlySlot hpart hc).torn_other _)
    rw [hc']; rfl
  · rw [hsz, Nat.mul_div_cancel _ (by omega)] at hj2
    omega

/--
The scan after a torn zeroing write, when the half-zeroed slot does not verify: the last
kept page validates to the same checksum and the scan reports the same covered bytes. Only
the inert flag can differ.
-/
theorem torn_scan (hpart : partScan ps c0 = some (buf, a, false))
    (hc : c = writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
      keep tail)
    (hv : ¬ SlotVerifies (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)) :
    partScan ps c = some (buf, a, inertB (pageAt ps c (keptPages ps c0 - 1)) a) := by
  obtain ⟨hn, hres, hlt, hbuf, -⟩ := partScan_some hpart
  have hlt : a.len.toNat < ps := hlt
  have hres : pageResult (pageAt ps c0 (keptPages ps c0 - 1)) = some a := hres
  have honly := torn_onlySlot hpart hc
  have hres' := pageResult_torn_exact _ _ a hres (honly.torn_other _) hv
  have hsz := keptPage_size ps c0 (keptPages ps c0 - 1) (by omega)
  rw [partScan_eq, torn_kept hpart hc, ite_eq_right (by omega)]
  unfold partBytes
  simp only [hres', ite_eq_right (Nat.ne_of_lt hlt)]
  congr 2
  simp only at hbuf
  rw [hbuf]
  apply Array.ext_getElem?
  intro j
  rw [Array.getElem?_extract, Array.getElem?_extract, honly.1]
  by_cases hj : j < min a.len.toNat (pageAt ps c0 (keptPages ps c0 - 1)).size - 0
  · rw [ite_eq_left hj, ite_eq_left hj, Nat.zero_add]
    refine honly.2 j (fun hin => ?_)
    have := hin.1
    rw [hsz] at this hj
    omega
  · rw [ite_eq_right hj, ite_eq_right hj]

end torn

/-! ## Bytes of a write over a torn write -/

/-- A byte of a range of an array. -/
theorem getD_extract (x : Bytes) (s e k : Nat) (h : s + k < min e x.size) :
    (x.extract s e).getD k 0 = x.getD (s + k) 0 := by
  have h3 : k < (x.extract s e).size := by simp only [Array.size_extract]; omega
  have h2 : (x.extract s e)[k]? = _ := Array.getElem?_extract
  rw [ite_eq_left (by omega), Bytes.getElem?_eq_getD h3, Bytes.getElem?_eq_getD (by omega)] at h2
  exact Option.some.inj h2

/-- A complete write over a torn write of the same bytes at the same place is the complete
write. -/
theorem applyWrite_writeMasked (c1 : Bytes) (off : Nat) (z : Bytes) (keep : Nat → Bool)
    (tail : Nat) (h : off + z.size ≤ c1.size) :
    applyWrite (writeMasked c1 off z keep tail) off z = applyWrite c1 off z := by
  apply Bytes.ext_getD
  · rw [size_applyWrite, size_applyWrite, size_writeMasked_inside _ _ _ _ _ h]
  · intro i
    rw [getD_applyWrite, getD_applyWrite, getD_writeMasked]
    by_cases hi : off ≤ i ∧ i < off + z.size
    · rw [ite_eq_left hi, ite_eq_left hi]
    · rw [ite_eq_right hi, ite_eq_right hi, ite_eq_right (fun h' => hi ⟨h'.1, h'.2.1⟩)]

/-- A torn write whose range holds the written bytes is the complete write. -/
theorem writeMasked_eq_applyWrite (c1 : Bytes) (off : Nat) (z : Bytes) (keep : Nat → Bool)
    (tail : Nat) (h : off + z.size ≤ c1.size)
    (hz : ∀ k, k < z.size → (writeMasked c1 off z keep tail).getD (off + k) 0 = z.getD k 0) :
    writeMasked c1 off z keep tail = applyWrite c1 off z := by
  apply Bytes.ext_getD
  · rw [size_writeMasked_inside _ _ _ _ _ h, size_applyWrite]
    unfold writeEnd
    split <;> omega
  · intro i
    rw [getD_applyWrite]
    by_cases hi : off ≤ i ∧ i < off + z.size
    · rw [ite_eq_left hi]
      have := hz (i - off) (by omega)
      rwa [show off + (i - off) = i by omega] at this
    · rw [ite_eq_right hi, getD_writeMasked, ite_eq_right (fun h' => hi ⟨h'.1, h'.2.1⟩)]

/-! ## The second `open` -/

/--
A second `open` on bytes `c` on which the zeroing write of the first was torn, when the
half-zeroed slot of the last kept page does not verify (`hv`): the scan returns the same
pages, the same covered bytes and the same checksum, and Ok leaves the image the first
`open` would have left. `reopen_torn` covers the slot that verifies.
-/
theorem reopen_torn_of_not_verifies {ps : Nat} {c0 c : Bytes} {buf : Bytes} {a : ActiveChecksum}
    {keep : Nat → Bool} {tail : Nat} (hpart : partScan ps c0 = some (buf, a, false))
    (hc : c = writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
      keep tail)
    (hv : ¬ SlotVerifies (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)) :
    keptPages ps c = keptPages ps c0 ∧ (∃ inert, partScan ps c = some (buf, a, inert)) ∧
      openImage ps c = openImage ps c0 := by
  have hk := torn_kept hpart hc
  have hs := torn_scan hpart hc hv
  refine ⟨hk, ⟨_, hs⟩, ?_⟩
  have hn := (partScan_some hpart).1
  have hb := slotOff_bounds ps (keptPages ps c0) a hn
  have hsz : c.size = keptPages ps c0 * (ps + 12) := by
    rw [hc]; exact (zero_torn_below a hn keep tail).1
  have htrim : trimmed ps c = c := trimmed_self (by rw [hk, hsz])
  have hin : slotOff ps (keptPages ps c0) a + (slotBytes 0 0).size ≤ (trimmed ps c0).size := by
    rw [trimmed_size, slotBytes_size]; exact hb.2.2
  rw [openImage_zeroed hpart]
  cases hi : inertB (pageAt ps c (keptPages ps c0 - 1)) a with
  | false =>
    rw [hi] at hs
    rw [openImage_zeroed hs, htrim, hk, hc]
    exact applyWrite_writeMasked _ _ _ _ _ hin
  | true =>
    rw [hi] at hs
    rw [openImage_same (fun buf' a' h => by rw [hs] at h; cases h), htrim, hc]
    refine writeMasked_eq_applyWrite _ _ _ _ _ hin (fun k hk6 => ?_)
    rw [← hc]
    have honly := torn_onlySlot hpart hc
    have hp0 := keptPage_size ps c0 (keptPages ps c0 - 1) (by omega)
    have hpsz : (pageAt ps c (keptPages ps c0 - 1)).size = ps + 12 := by rw [honly.1, hp0]
    have hslot : slotOf (footer (pageAt ps c (keptPages ps c0 - 1))) (otherSlot a.slot) =
        (0, 0) := by
      rcases (inertB_iff _ a (by omega)).mp hi with h | h
      · exact h
      · exact absurd h.1 hv
    have hfb := footer_slot_bytes (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)
      (by omega)
    rw [hslot, hpsz] at hfb
    have h6 := slotIndex_le (otherSlot a.slot)
    rw [slotBytes_size] at hk6
    have hbyte := congrArg (fun x => x.getD k 0) hfb
    simp only at hbyte
    rw [getD_extract _ _ _ _ (by rw [hpsz]; omega), pageAt_last,
      getD_extract _ _ _ _ (by rw [hsz, ← hb.1]; omega)] at hbyte
    rw [← hbyte]
    congr 1
    unfold slotOff
    omega

/--
What the scan of a second `open` finds on any content `OpenSafe` allows. No hypothesis on
the CRC. It keeps the same number of pages. Every page below the last kept page has the
same bytes. The last kept page keeps its checksum slot and the bytes that checksum covers
(`Kept`), so it validates again, to that checksum or to the other slot if that slot
verifies. Full pages below the last valid page stay full pages.
-/
theorem reopen_kept {ps : Nat} {c0 c : Bytes} (h : OpenSafe ps c0 c) :
    keptPages ps c = keptPages ps c0 ∧
      (∀ i, i + 1 < keptPages ps c0 → pageAt ps c i = pageAt ps c0 i) ∧
      (∀ a, 0 < keptPages ps c0 → pageResult (pageAt ps c0 (keptPages ps c0 - 1)) = some a →
        Kept (pageAt ps c0 (keptPages ps c0 - 1)) a (pageAt ps c (keptPages ps c0 - 1))) ∧
      (PrefixFull ps c0 → PrefixFull ps c) := by
  have key : keptPages ps c = keptPages ps c0 ∧
      (∀ i, i + 1 < keptPages ps c0 → pageAt ps c i = pageAt ps c0 i) ∧
      (∀ a, 0 < keptPages ps c0 → pageResult (pageAt ps c0 (keptPages ps c0 - 1)) = some a →
        Kept (pageAt ps c0 (keptPages ps c0 - 1)) a (pageAt ps c (keptPages ps c0 - 1))) := by
    rcases h with h | ⟨buf, a, keep, tail, hpart, hc⟩
    · refine ⟨tailCut_kept h, fun i hi => h.pageAt i (by omega), fun a hn _ => ?_⟩
      rw [h.pageAt _ (by omega)]
      exact TornRewrite.refl _ _ _
    · have hn := (partScan_some hpart).1
      refine ⟨torn_kept hpart hc, fun i hi => ?_, fun a' _ ha' => ?_⟩
      · rw [hc]; exact (zero_torn_below a hn keep tail).2 i hi
      · have hres : pageResult (pageAt ps c0 (keptPages ps c0 - 1)) = some a :=
          (partScan_some hpart).2.1
        rw [hres] at ha'
        cases ha'
        exact (torn_onlySlot hpart hc).torn_other _
  refine ⟨key.1, key.2.1, key.2.2, fun hfull i hi => ?_⟩
  rw [key.1] at hi
  rw [key.2.1 i hi]
  exact hfull i hi

/-- The CRC condition of `reopen_torn` holds when the whole zeroing write landed: a zero
slot does not verify. So the condition is satisfiable. -/
theorem landed_not_verifies {ps : Nat} {c0 : Bytes} {buf : Bytes} {a : ActiveChecksum}
    (hpart : partScan ps c0 = some (buf, a, false)) :
    ¬ SlotVerifies (pageAt ps (applyWrite (trimmed ps c0) (slotOff ps (keptPages ps c0) a)
      (slotBytes 0 0)) (keptPages ps c0 - 1)) (otherSlot a.slot) := by
  obtain ⟨hn, hres, -⟩ := partScan_some hpart
  have hres : pageResult (pageAt ps c0 (keptPages ps c0 - 1)) = some a := hres
  have hz := zero_page (ps := ps) (c0 := c0) a hn
  rw [← keptPage_size ps c0 (keptPages ps c0 - 1) (by omega)] at hz
  have hslot := Overlaid.slot (pageResult_sound _ a hres).1.1 hz
  intro hv
  have := hv.2.1
  rw [hslot] at this
  exact absurd this (by simp)

/-- A slot that the scan reports as not inert does not verify: if it verified it would be
the shorter of two verifying slots, which is inert. So the CRC condition of `reopen_torn`
holds for the page on which no zero byte landed. -/
theorem not_inert_not_verifies {p : Bytes} {a : ActiveChecksum} (hres : pageResult p = some a)
    (hin : inertB p a = false) : ¬ SlotVerifies p (otherSlot a.slot) := by
  intro hv
  obtain ⟨hva, hsl⟩ := pageResult_sound p a hres
  have hnot : ¬ (slotOf (footer p) (otherSlot a.slot)).1.toNat ≤ a.len.toNat := by
    intro hle
    have := (inertB_iff p a hva.1).mpr (Or.inr ⟨hv, hle⟩)
    rw [hin] at this
    cases this
  have hboth : SlotVerifies p .First ∧ SlotVerifies p .Second := by
    cases hs : a.slot with
    | First => rw [hs] at hva hv; exact ⟨hva, hv⟩
    | Second => rw [hs] at hva hv; exact ⟨hv, hva⟩
  obtain ⟨c, hc, hauth⟩ := pageResult_both p hboth.1 hboth.2
  rw [hres] at hc
  cases hc
  have hlen : (slotOf (footer p) a.slot).1 = a.len := by rw [hsl]
  apply hnot
  rw [← hlen, hauth]
  unfold authSlot
  split <;> simp [slotOf, otherSlot] <;> omega

/--
After a torn zeroing write, a half-zeroed slot that verifies is a CRC collision: it holds
neither what it held before the write nor zeros.
-/
theorem torn_verifies_collision {ps : Nat} {c0 c : Bytes} {buf : Bytes} {a : ActiveChecksum}
    {keep : Nat → Bool} {tail : Nat} (hpart : partScan ps c0 = some (buf, a, false))
    (hc : c = writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
      keep tail)
    (hv : SlotVerifies (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)) :
    SlotCollision (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)
      (slotOf (footer (pageAt ps c0 (keptPages ps c0 - 1))) (otherSlot a.slot)) (0, 0) := by
  obtain ⟨_, hres, -, -, hin⟩ := partScan_some hpart
  have hres : pageResult (pageAt ps c0 (keptPages ps c0 - 1)) = some a := hres
  have hin : inertB (pageAt ps c0 (keptPages ps c0 - 1)) a = false := hin.symm
  have honly := torn_onlySlot hpart hc
  refine ⟨fun hold => ?_, fun hz => not_verifies_of_len_zero hz hv, hv⟩
  apply not_inert_not_verifies hres hin
  obtain ⟨h12, hpos, hle, hcrc⟩ := hv
  rw [hold] at hpos hle hcrc
  rw [honly.1] at h12 hle
  refine ⟨h12, hpos, hle, ?_⟩
  rw [← (honly.torn_other (s := a.slot) _).prefix_eq hle]
  exact hcrc

/--
A second `open` on bytes `c` on which the zeroing write of the first was torn. Either the scan
returns the same pages, the same covered bytes and the same checksum, and Ok leaves the image
the first `open` would have left, or the half-zeroed slot of the last kept page is a CRC
collision: it holds neither its contents of before nor zeros, and it verifies. No property of
the CRC is assumed.
-/
theorem reopen_torn {ps : Nat} {c0 c : Bytes} {buf : Bytes} {a : ActiveChecksum}
    {keep : Nat → Bool} {tail : Nat} (hpart : partScan ps c0 = some (buf, a, false))
    (hc : c = writeMasked (trimmed ps c0) (slotOff ps (keptPages ps c0) a) (slotBytes 0 0)
      keep tail) :
    (keptPages ps c = keptPages ps c0 ∧ (∃ inert, partScan ps c = some (buf, a, inert)) ∧
        openImage ps c = openImage ps c0) ∨
      SlotCollision (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)
        (slotOf (footer (pageAt ps c0 (keptPages ps c0 - 1))) (otherSlot a.slot)) (0, 0) := by
  by_cases hv : SlotVerifies (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)
  · exact Or.inr (torn_verifies_collision hpart hc hv)
  · exact Or.inl (reopen_torn_of_not_verifies hpart hc hv)

/--
A second `open` on any content `c` that `OpenSafe` allows. Either it leaves the image of the
first and its scan returns the same pages, covered bytes and checksum, or the zeroing write
of the first was in flight and the half-zeroed slot of the last kept page is a CRC collision
(`reopen_torn`). No property of the CRC is assumed.
-/
theorem reopen_image {ps : Nat} {c0 c : Bytes} (h : OpenSafe ps c0 c) :
    (keptPages ps c = keptPages ps c0 ∧
      (partScan ps c).map (fun x => (x.1, x.2.1)) =
        (partScan ps c0).map (fun x => (x.1, x.2.1)) ∧
      openImage ps c = openImage ps c0) ∨
    ∃ buf a, partScan ps c0 = some (buf, a, false) ∧
      SlotCollision (pageAt ps c (keptPages ps c0 - 1)) (otherSlot a.slot)
        (slotOf (footer (pageAt ps c0 (keptPages ps c0 - 1))) (otherSlot a.slot)) (0, 0) := by
  rcases h with h | ⟨buf, a, keep, tail, hpart, hc⟩
  · obtain ⟨h1, h2, h3⟩ := reopen_tailCut h
    exact Or.inl ⟨h1, by rw [h2], h3⟩
  · rcases reopen_torn hpart hc with ⟨h1, ⟨inert, h2⟩, h3⟩ | hcol
    · exact Or.inl ⟨h1, by rw [h2, hpart]; rfl, h3⟩
    · exact Or.inr ⟨buf, a, hpart, hcol⟩

end Commonware.Proofs.PagedOpen
