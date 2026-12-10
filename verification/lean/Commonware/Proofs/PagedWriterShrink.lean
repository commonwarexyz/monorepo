import Commonware.Proofs.PagedWriterCrash

/-!
# Shrinking a page to a shorter partial length

`Recovery::sync_shrunk_page` in `runtime/src/utils/buffer/paged/writer.rs` rewrites the record
of a durable page in three writes with the SYNC option. `c` is the old checksum (length `L`,
slot `s`), `o` is the other slot, and the new checksum is `(newLen, newCrc)` with
`newLen < L` and `newCrc` the CRC of the first `newLen` bytes of the page.

```text
 write                             slot s         slot o               validate_page returns
 before                            (L, crc)       inert                c
 1  slot_bytes(0, newCrc) at o     (L, crc)       (0, newCrc)          c
 2  slot_len_bytes(newLen) at o    (L, crc)       (newLen, newCrc)     c    both slots verify
 3  slot_bytes(0, 0) at s          (0, 0)         (newLen, newCrc)     the new checksum
```

The module docs say: "Partial-page shrink first makes the shorter checksum durable in the
alternate slot, then invalidates the old longer checksum." The theorems below check this on
bytes (`shrink_published`, `shrink_retiring`, `shrink_retired`). The storage level is
`PagedWriterPathShrink.sync_shrunk_page_crashSafe`, for the extracted function.

A crash image of write 1 or 2 differs from the page before only in slot `o`, and a crash
image of write 3 only in slot `s`. `OnlySlot` states that. The CRC is uninterpreted: the
exact outcome of a torn slot includes a CRC collision (`SlotCollision`) as one case.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.Paged

open Commonware
open commonware_runtime.utils.buffer.paged

/-! ## Pages that differ in one slot -/

/-- `m` differs from `d` only inside slot `sl` of the record. -/
def OnlySlot (d m : Array U8) (sl : Slot) : Prop :=
  m.size = d.size ∧ ∀ i : Nat, ¬ InSlot d.size sl i → m[i]? = d[i]?

theorem OnlySlot.refl (d : Array U8) (sl : Slot) : OnlySlot d d sl := ⟨rfl, fun _ _ => rfl⟩

theorem OnlySlot.trans {d a m : Array U8} {sl : Slot} (h1 : OnlySlot d a sl)
    (h2 : OnlySlot a m sl) : OnlySlot d m sl :=
  ⟨h2.1.trans h1.1, fun i hi => (h2.2 i (by rw [h1.1]; exact hi)).trans (h1.2 i hi)⟩

/-- A change confined to the other slot is a torn rewrite that keeps slot `s`. -/
theorem OnlySlot.torn_other {d m : Array U8} {s : Slot} (h : OnlySlot d m (otherSlot s))
    (L : Nat) : TornRewrite d m L s :=
  ⟨h.1, fun i hne => Or.inr (Classical.byContradiction fun hn => hne (h.2 i hn))⟩

/-- A change confined to slot `s` is a torn rewrite that keeps the other slot. -/
theorem OnlySlot.torn_same {d m : Array U8} {s : Slot} (h : OnlySlot d m s) (L : Nat) :
    TornRewrite d m L (otherSlot s) :=
  ⟨h.1, fun i hne => Or.inr (by
    rw [otherSlot_otherSlot]
    exact Classical.byContradiction fun hn => hne (h.2 i hn))⟩

/-- A slot that verifies still verifies, with the same contents, after a torn rewrite that
keeps it and the bytes it covers. -/
theorem slotVerifies_torn {d m : Array U8} {s : Slot} (hv : SlotVerifies d s)
    (ht : TornRewrite d m (slotOf (footer d) s).1.toNat s) :
    SlotVerifies m s ∧ slotOf (footer m) s = slotOf (footer d) s := by
  obtain ⟨h12, hpos, hle, hcrc⟩ := hv
  obtain ⟨hs, hdiff⟩ := ht
  have hkeep : ∀ i : Nat, (i < (slotOf (footer d) s).1.toNat ∨ InSlot d.size s i) →
      m[i]? = d[i]? := by
    intro i hi
    apply Classical.byContradiction
    intro hne
    rcases hdiff i hne with h | h
    · rcases hi with hi | hi
      · omega
      · simp only [InSlot] at hi
        omega
    · rcases hi with hi | hi
      · simp only [InSlot] at h
        omega
      · exact inSlot_disjoint _ _ _ hi h
  have hslot : slotOf (footer m) s = slotOf (footer d) s :=
    footer_slot_congr d m s hs h12 (fun i h1 h2 => hkeep i (Or.inr ⟨h1, h2⟩))
  have hpre : m.extract 0 (slotOf (footer d) s).1.toNat =
      d.extract 0 (slotOf (footer d) s).1.toNat :=
    extract_congr m d 0 _ hs (fun i _ h2 => hkeep i (Or.inl h2))
  refine ⟨⟨by omega, ?_, ?_, ?_⟩, hslot⟩ <;> rw [hslot]
  · exact hpos
  · rw [hs]; exact hle
  · rw [hpre]; exact hcrc

/-- The slot with the longer length is the authoritative one. -/
theorem authSlot_of_len_lt (r : Checksum) (a : Slot)
    (h : (slotOf r (otherSlot a)).1.toNat < (slotOf r a).1.toNat) : authSlot r = a := by
  cases a <;> simp [authSlot, slotOf, otherSlot] at h ⊢ <;> omega

/-- When the kept slot is longer than the other slot, validation returns the kept checksum. -/
theorem pageResult_of_longer {d m : Array U8} {c : ActiveChecksum}
    (hc : pageResult d = some c) (ht : TornRewrite d m c.len.toNat c.slot)
    (hlt : (slotOf (footer m) (otherSlot c.slot)).1.toNat < c.len.toNat) :
    pageResult m = some c := by
  obtain ⟨h12, hcheck⟩ := checkSlot_torn d m c hc ht
  refine pageResult_same_footer hc ht (authSlot_of_len_lt _ _ ?_)
  rw [(checkSlot_sound m _ c h12 hcheck).2.2]
  exact hlt

/-! ## The three writes, on bytes -/

variable {d0 : Array U8} {c : ActiveChecksum} {newLen : U16} {newCrc : U32}

/--
Writes 1 and 2 leave the old checksum in charge. A page that differs from the durable page
only in the other slot, whose length field is below the old length, validates to the old
checksum `c`. This covers the page after write 1 (length 0) and after write 2 (length
`newLen`). No property of the CRC is assumed.
-/
theorem shrink_staged (hc : pageResult d0 = some c) {m : Array U8}
    (hm : OnlySlot d0 m (otherSlot c.slot))
    (hlt : (slotOf (footer m) (otherSlot c.slot)).1.toNat < c.len.toNat) :
    pageResult m = some c :=
  pageResult_of_longer hc (hm.torn_other _) hlt

/--
After write 2 the shorter checksum is in the alternate slot and verifies, while validation
still returns the old longer checksum. `p` is the durable page with `(newLen, newCrc)` in the
other slot, `newCrc` is the CRC of the first `newLen` bytes, and `0 < newLen < L`.
-/
theorem shrink_published (hc : pageResult d0 = some c) {p : Array U8}
    (hp : OnlySlot d0 p (otherSlot c.slot))
    (hslot : slotOf (footer p) (otherSlot c.slot) = (newLen, newCrc)) (hpos : 0 < newLen.toNat)
    (hlt : newLen.toNat < c.len.toNat)
    (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat)) :
    SlotVerifies p (otherSlot c.slot) ∧ pageResult p = some c := by
  obtain ⟨⟨h12, _, hlen0, _⟩, hsl⟩ := pageResult_sound d0 c hc
  rw [hsl] at hlen0
  have hlen : c.len.toNat ≤ d0.size - 12 := hlen0
  refine ⟨⟨by rw [hp.1]; exact h12, ?_, ?_, ?_⟩, shrink_staged hc hp (by rw [hslot]; exact hlt)⟩
  · rw [hslot]; exact hpos
  · rw [hslot, hp.1]
    show newLen.toNat ≤ d0.size - 12
    omega
  · rw [hslot]
    show Std.crc32 (p.extract 0 newLen.toNat) = newCrc
    rw [hcrc, (hp.torn_other newLen.toNat (s := c.slot)).prefix_eq (by omega)]

/--
A crash while write 3 clears the old slot. `p` is the page after write 2 and `m` differs
from it only in the old slot `s`. Validation never fails: it returns the new shorter checksum,
or the content of slot `s` when that still verifies. So the page is recoverable at every
point of the retiring write. No property of the CRC is assumed.
-/
theorem shrink_retiring (hc : pageResult d0 = some c) {p m : Array U8}
    (hp : OnlySlot d0 p (otherSlot c.slot))
    (hslot : slotOf (footer p) (otherSlot c.slot) = (newLen, newCrc)) (hpos : 0 < newLen.toNat)
    (hlt : newLen.toNat < c.len.toNat)
    (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat)) (hm : OnlySlot p m c.slot) :
    ∃ c', pageResult m = some c' ∧
      (c' = ⟨otherSlot c.slot, newLen, newCrc⟩ ∨
        (c'.slot = c.slot ∧ SlotVerifies m c.slot ∧
          slotOf (footer m) c.slot = (c'.len, c'.crc))) := by
  obtain ⟨hvp, _⟩ := shrink_published hc hp hslot hpos hlt hcrc
  obtain ⟨hvm, hsm⟩ := slotVerifies_torn hvp (hm.torn_same _)
  rw [hslot] at hsm
  cases hres : pageResult m with
  | none => exact absurd hvm ((pageResult_none_iff m).mp hres _)
  | some c' =>
    obtain ⟨hv', hs'⟩ := pageResult_sound m c' hres
    refine ⟨c', rfl, ?_⟩
    rcases slot_cases c.slot c'.slot with h | h
    · exact Or.inr ⟨h, h ▸ hv', h ▸ hs'⟩
    · left
      rw [h, hsm] at hs'
      cases c'
      simp only [Prod.mk.injEq] at hs'
      simp_all

/-- After write 3 the old slot is zero and validation returns exactly the new shorter
checksum. No property of the CRC is assumed. -/
theorem shrink_retired (hc : pageResult d0 = some c) {p m : Array U8}
    (hp : OnlySlot d0 p (otherSlot c.slot))
    (hslot : slotOf (footer p) (otherSlot c.slot) = (newLen, newCrc)) (hpos : 0 < newLen.toNat)
    (hlt : newLen.toNat < c.len.toNat)
    (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat)) (hm : OnlySlot p m c.slot)
    (hzero : slotOf (footer m) c.slot = (0, 0)) :
    pageResult m = some ⟨otherSlot c.slot, newLen, newCrc⟩ := by
  obtain ⟨c', hres, h | ⟨_, hv, _⟩⟩ := shrink_retiring hc hp hslot hpos hlt hcrc hm
  · rw [hres, h]
  · have := hv.2.1
    rw [hzero] at this
    simp at this

/-! ## Torn slot writes: old, new, or a CRC collision -/

theorem not_verifies_of_len_zero {m : Array U8} {sl : Slot} {k : U32}
    (h : slotOf (footer m) sl = (0, k)) : ¬ SlotVerifies m sl := by
  intro hv
  have := hv.2.1
  rw [h] at this
  simp at this

/--
A crash during write 1 leaves the old checksum or a CRC collision. `m` differs from the
durable page only in the other slot `o`, which was inert before (`hinert`, established by
`Recovery::open` for a partial last page). Then validation returns the old checksum `c`, or
the contents of slot `o` when they are neither what `d0` held there nor `(0, newCrc)` and
verify (a collision). No property of the CRC is assumed.
-/
theorem shrink_staging_old_or_collision (hc : pageResult d0 = some c)
    (hinert : inertB d0 c = true) {m : Array U8} (hm : OnlySlot d0 m (otherSlot c.slot)) :
    pageResult m = some c ∨
      (pageResult m = some (slotChecksum m (otherSlot c.slot)) ∧
        SlotCollision m (otherSlot c.slot) (slotOf (footer d0) (otherSlot c.slot))
          (0, newCrc)) := by
  have ht := hm.torn_other c.len.toNat
  obtain ⟨c', h', hc' | ⟨hs, hv, hsl⟩⟩ := pageResult_torn d0 m c hc ht
  · exact Or.inl (by rw [h', hc'])
  rw [hs] at hv hsl
  by_cases hold : slotOf (footer m) (otherSlot c.slot) = slotOf (footer d0) (otherSlot c.slot)
  · exact Or.inl (pageResult_other_unchanged hc ht hinert hold hv)
  by_cases hnew : slotOf (footer m) (otherSlot c.slot) = (0, newCrc)
  · exact absurd hv (not_verifies_of_len_zero hnew)
  · exact Or.inr ⟨by rw [h', eq_slotChecksum hs hsl], hold, hnew, hv⟩

/--
A crash during write 2 leaves the old checksum or a CRC collision. `m` differs from the
durable page only in the other slot `o`, and the new length is below the old one. Then
validation returns the old checksum `c`, or the contents of slot `o` when they are neither
`(0, newCrc)` nor `(newLen, newCrc)` and verify (a collision). A slot with length 0 never
verifies, and the complete new slot is shorter than the old one. No property of the CRC is
assumed.
-/
theorem shrink_publishing_old_or_collision (hc : pageResult d0 = some c)
    (hlt : newLen.toNat < c.len.toNat) {m : Array U8} (hm : OnlySlot d0 m (otherSlot c.slot)) :
    pageResult m = some c ∨
      (pageResult m = some (slotChecksum m (otherSlot c.slot)) ∧
        SlotCollision m (otherSlot c.slot) (0, newCrc) (newLen, newCrc)) := by
  have ht := hm.torn_other c.len.toNat
  obtain ⟨c', h', hc' | ⟨hs, hv, hsl⟩⟩ := pageResult_torn d0 m c hc ht
  · exact Or.inl (by rw [h', hc'])
  rw [hs] at hv hsl
  by_cases hold : slotOf (footer m) (otherSlot c.slot) = (0, newCrc)
  · exact absurd hv (not_verifies_of_len_zero hold)
  by_cases hnew : slotOf (footer m) (otherSlot c.slot) = (newLen, newCrc)
  · exact Or.inl (shrink_staged hc hm (by rw [hnew]; exact hlt))
  · exact Or.inr ⟨by rw [h', eq_slotChecksum hs hsl], hold, hnew, hv⟩

/--
A crash during write 3 leaves the old checksum, the new shorter one, or a CRC collision. `p`
is the page after write 2 and `m` differs from it only in the old slot `s`. Then validation
returns the old checksum `c`, the new one, or the contents of slot `s` when they are neither
`(c.len, c.crc)` nor `(0, 0)` and verify (a collision). No property of the CRC is assumed.
-/
theorem shrink_retiring_old_new_or_collision (hc : pageResult d0 = some c) {p m : Array U8}
    (hp : OnlySlot d0 p (otherSlot c.slot))
    (hslot : slotOf (footer p) (otherSlot c.slot) = (newLen, newCrc)) (hpos : 0 < newLen.toNat)
    (hlt : newLen.toNat < c.len.toNat)
    (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat)) (hm : OnlySlot p m c.slot) :
    pageResult m = some c ∨ pageResult m = some ⟨otherSlot c.slot, newLen, newCrc⟩ ∨
      (pageResult m = some (slotChecksum m c.slot) ∧
        SlotCollision m c.slot (c.len, c.crc) (0, 0)) := by
  obtain ⟨c', hres, h | ⟨hs, hv, hsl⟩⟩ := shrink_retiring hc hp hslot hpos hlt hcrc hm
  · exact Or.inr (Or.inl (by rw [hres, h]))
  by_cases hold : slotOf (footer m) c.slot = (c.len, c.crc)
  · left
    rw [hres]
    rw [hsl] at hold
    cases c'
    cases c
    simp only [Prod.mk.injEq] at hold
    simp_all
  by_cases hnew : slotOf (footer m) c.slot = (0, 0)
  · exact absurd hv (not_verifies_of_len_zero hnew)
  · exact Or.inr (Or.inr ⟨by rw [hres, eq_slotChecksum hs hsl], hold, hnew, hv⟩)

/-! ## Slot writes as page changes -/

theorem slotBytes_inj {l l' : U16} {k k' : U32} (h : slotBytes l k = slotBytes l' k') :
    (l, k) = (l', k') := by
  have hr : recordBytes ⟨l, k, 0, 0⟩ = recordBytes ⟨l', k', 0, 0⟩ := by
    simp only [recordBytes, h]
  have := congrArg decodeRecord hr
  rw [decodeRecord_recordBytes, decodeRecord_recordBytes] at this
  cases this
  rfl

/-- The slot whose bytes are the storage form of `(l, k)` holds `(l, k)`. -/
theorem slotOf_of_bytes {m : Array U8} {sl : Slot} {l : U16} {k : U32} (h12 : 12 ≤ m.size)
    (h : m.extract (m.size - 12 + 6 * slotIndex sl) (m.size - 12 + 6 * slotIndex sl + 6) =
      slotBytes l k) : slotOf (footer m) sl = (l, k) := by
  rw [footer_slot_bytes m sl h12] at h
  exact slotBytes_inj h

/-- The index of slot `sl` in a physical page of `n` bytes. -/
def slotAt (n : Nat) (sl : Slot) : Nat := n - 12 + 6 * slotIndex sl

theorem slotIndex_le (sl : Slot) : 6 * slotIndex sl + 6 ≤ 12 := by
  cases sl <;> simp [slotIndex]

/-- A torn write inside a slot changes only that slot. -/
theorem MixAt.onlySlot {a bytes m : Array U8} {sl : Slot} (h : MixAt a (slotAt a.size sl) bytes m)
    (hb : bytes.size ≤ 6) : OnlySlot a m sl := by
  refine ⟨h.1, fun i hi => ?_⟩
  rcases h.2 i with h' | ⟨h1, h2, _⟩
  · exact h'
  · exact absurd ⟨h1, by simp only [slotAt] at h2 ⊢; omega⟩ hi

/-- A complete write inside a slot changes only that slot. -/
theorem Overlaid.onlySlot {a bytes m : Array U8} {sl : Slot}
    (h : Overlaid a (slotAt a.size sl) bytes m) (hb : bytes.size ≤ 6) : OnlySlot a m sl := by
  refine ⟨h.1, fun i hi => ?_⟩
  by_cases hia : i < a.size
  · rw [h.2 i hia, ite_eq_right]
    intro hin
    exact hi ⟨hin.1, by have := hin.2; simp only [slotAt] at this ⊢; omega⟩
  · rw [Array.getElem?_eq_none (by rw [h.1]; omega), Array.getElem?_eq_none (by omega)]

/-- After a complete write of a whole slot, the slot holds what was written. -/
theorem Overlaid.slot {a m : Array U8} {sl : Slot} {l : U16} {k : U32} (h12 : 12 ≤ a.size)
    (h : Overlaid a (slotAt a.size sl) (slotBytes l k) m) : slotOf (footer m) sl = (l, k) := by
  have h6 := slotIndex_le sl
  apply slotOf_of_bytes (by rw [h.1]; exact h12)
  rw [h.1]
  apply Array.ext_getElem?
  intro j
  rw [Array.getElem?_extract]
  by_cases hj : j < 6
  · rw [ite_eq_left (by rw [h.1]; omega), h.2 _ (by omega),
      ite_eq_left ⟨by simp only [slotAt]; omega, by simp only [slotAt, slotBytes_size]; omega⟩]
    congr 1
    simp only [slotAt]
    omega
  · rw [ite_eq_right (by rw [h.1]; omega), Array.getElem?_eq_none (by simp; omega)]

theorem slotBytes_tail (l l' : U16) (k : U32) (j : Nat) (hj : 2 ≤ j) :
    (slotBytes l k)[j]? = (slotBytes l' k)[j]? := by
  simp only [slotBytes]
  rw [Array.getElem?_append_right (by simp; omega), Array.getElem?_append_right (by simp; omega)]
  simp

/-- After a complete write of the length field of a slot, the slot holds the new length and
the CRC it held before. This is how write 2 publishes the staged checksum. -/
theorem Overlaid.slot_len {a m : Array U8} {sl : Slot} {l0 l : U16} {k : U32}
    (h12 : 12 ≤ a.size) (ha : slotOf (footer a) sl = (l0, k))
    (h : Overlaid a (slotAt a.size sl) ((slotBytes l k).extract 0 2) m) :
    slotOf (footer m) sl = (l, k) := by
  have h6 := slotIndex_le sl
  have hab := footer_slot_bytes a sl h12
  rw [ha] at hab
  apply slotOf_of_bytes (by rw [h.1]; exact h12)
  rw [h.1]
  apply Array.ext_getElem?
  intro j
  rw [Array.getElem?_extract]
  by_cases hj : j < 6
  · rw [ite_eq_left (by rw [h.1]; omega), h.2 _ (by omega)]
    have he : ((slotBytes l k).extract 0 2).size = 2 := by simp
    by_cases hj2 : j < 2
    · rw [ite_eq_left ⟨by simp only [slotAt]; omega, by rw [he]; simp only [slotAt]; omega⟩,
        show a.size - 12 + 6 * slotIndex sl + j - slotAt a.size sl = j by
          simp only [slotAt]; omega,
        Array.getElem?_extract, ite_eq_left (by simp; omega), Nat.zero_add]
    · rw [ite_eq_right (by rw [he]; simp only [slotAt]; omega)]
      have hj' := congrArg (fun x => x[j]?) hab
      simp only [Array.getElem?_extract] at hj'
      rw [ite_eq_left (by omega)] at hj'
      rw [hj']
      exact slotBytes_tail l0 l k j (by omega)
  · rw [ite_eq_right (by rw [h.1]; omega), Array.getElem?_eq_none (by simp; omega)]

/-! ## A plain handle after logged mutations -/

open Commonware.Runtime Commonware.Glue

/-- Mutations appended to the log of a plain handle leave a plain handle. -/
theorem Plain.logMuts {d : Disk} {id : Nat} {f : File} {nm : BlobName} (hp : Plain d id f nm)
    (ms : List Mutation) : Plain (d.logMuts id ms) id { f with log := f.log ++ ms } nm := by
  have hlease : f.lease ≠ .absent := by
    have hh := hp.handle
    unfold Disk.handle? at hh
    rw [hp.file] at hh
    intro hl
    simp [hl] at hh
  refine ⟨?_, hp.name, hp.settled, hp.committed, hp.held⟩
  unfold Disk.handle?
  rw [Disk.logMuts_file hp.file ms]
  simp [hlease]

/-! ## The pages of the three writes -/

/-- The page after write 2: the durable page with the new checksum in the other slot. -/
def Published (d0 : Array U8) (c : ActiveChecksum) (newLen : U16) (newCrc : U32)
    (p : Array U8) : Prop :=
  OnlySlot d0 p (otherSlot c.slot) ∧ slotOf (footer p) (otherSlot c.slot) = (newLen, newCrc)

/-- A page at any point of the three writes: only the other slot differs from the durable
page, or the page after write 2 with only the old slot changed. -/
def Shrinking (d0 : Array U8) (c : ActiveChecksum) (newLen : U16) (newCrc : U32)
    (m : Array U8) : Prop :=
  OnlySlot d0 m (otherSlot c.slot) ∨ ∃ p, Published d0 c newLen newCrc p ∧ OnlySlot p m c.slot

/-- The page after write 3: the page after write 2 with a zero old slot. -/
def Retired (d0 : Array U8) (c : ActiveChecksum) (newLen : U16) (newCrc : U32)
    (m : Array U8) : Prop :=
  ∃ p, Published d0 c newLen newCrc p ∧ OnlySlot p m c.slot ∧ slotOf (footer m) c.slot = (0, 0)

/-- At every point of the three writes the page validates. Before write 3 it validates to the
old checksum or to the other slot when that verifies. From write 3 on it validates to the new
checksum or to the old slot when that still verifies. -/
theorem Shrinking.validates (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hlt : newLen.toNat < c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    {m : Array U8} (h : Shrinking d0 c newLen newCrc m) : ∃ c', pageResult m = some c' := by
  rcases h with h | ⟨p, ⟨hp, hslot⟩, hm⟩
  · obtain ⟨c', hc', _⟩ := pageResult_torn d0 m c hc (h.torn_other _)
    exact ⟨c', hc'⟩
  · obtain ⟨c', hc', _⟩ := shrink_retiring hc hp hslot hpos hlt hcrc hm
    exact ⟨c', hc'⟩

/-- After the three writes the page validates to exactly the new shorter checksum. -/
theorem Retired.validates (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hlt : newLen.toNat < c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    {m : Array U8} (h : Retired d0 c newLen newCrc m) :
    pageResult m = some ⟨otherSlot c.slot, newLen, newCrc⟩ := by
  obtain ⟨p, ⟨hp, hslot⟩, hm, hz⟩ := h
  exact shrink_retired hc hp hslot hpos hlt hcrc hm hz

end Commonware.Proofs.Paged
