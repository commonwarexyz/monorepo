import Commonware.Proofs.PagedValidate
import Commonware.Proofs.PagedWriterImage

/-!
# A torn partial-page rewrite keeps the durable prefix valid

Byte level, no storage model. `d` is the durable physical page, validated to checksum `c`
(length `L` in slot `s`). `img` is the page a flush submits for the same page
(`PagedImage.pageImage`, the result of `Writer::to_physical_pages`). `m` is a crash image.

```text
 index     0        L          pageSize      +6        +12
 d         | prefix | old tail | kept slot s | other   |     (slot order depends on s)
 img       | prefix | new tail | kept slot s | new crc |     equal to d on prefix and slot s
 m         | prefix | any mix  | kept slot s | any mix |     every byte is the byte of d or img
```

1. `pageImage_tornRewrite`: `img` differs from `d` only where `TornRewrite` allows.
2. `TornRewrite.mix`: a byte-wise mix of two torn rewrites of `d` is a torn rewrite of `d`.
3. `rewrite_crash_validates`: so `validate_page m` returns `c`, or the other slot when that
   slot verifies over `m`.
4. `rewrite_crash_old_new_or_collision` and `rewrite_crash_bytes_old_new_or_collision`: with
   an inert other slot, the old checksum, the new one, or a CRC collision, named exactly.

The CRC is uninterpreted. A collision is an outcome of the statements, never a premise.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.Paged

open Commonware
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.PagedImage

/-! ## Slots as Booleans -/

/-- The Boolean of `PagedImage` for a slot: `false` is the first slot. -/
def isSecond : Slot → Bool
  | .First => false
  | .Second => true

/-- A validated checksum in the form `PagedImage.pageImage` takes. -/
def oldOf (c : ActiveChecksum) : Option (Bool × U16 × U32) := some (isSecond c.slot, c.len, c.crc)

theorem slotImage_eq (len : U16) (crc : U32) : slotImage len crc = slotBytes len crc := rfl

/-! ## Crash images -/

/-- `m` is `a` after any subset of the bytes of `b` landed on it, for pages of one size:
every byte of `m` is the byte of `a` or the byte of `b` at that index. -/
def Mix (a b m : Array U8) : Prop :=
  m.size = a.size ∧ ∀ i : Nat, m[i]? = a[i]? ∨ m[i]? = b[i]?

theorem Mix.left (a b : Array U8) : Mix a b a := ⟨rfl, fun _ => Or.inl rfl⟩

theorem Mix.right (a b : Array U8) (h : b.size = a.size) : Mix a b b := ⟨h, fun _ => Or.inr rfl⟩

/-- A page is a torn rewrite of itself. -/
theorem TornRewrite.refl (d : Array U8) (L : Nat) (s : Slot) : TornRewrite d d L s :=
  ⟨rfl, fun _ h => absurd rfl h⟩

/-- A byte-wise mix of two torn rewrites of `d` is a torn rewrite of `d`. -/
theorem TornRewrite.mix {d a b m : Array U8} {L : Nat} {s : Slot}
    (ha : TornRewrite d a L s) (hb : TornRewrite d b L s) (hm : Mix a b m) :
    TornRewrite d m L s := by
  refine ⟨hm.1.trans ha.1, fun i hne => ?_⟩
  rcases hm.2 i with h | h
  · exact ha.2 i (by rw [← h]; exact hne)
  · exact hb.2 i (by rw [← h]; exact hne)

/-- Two arrays with an equal slice agree at every index of the slice. -/
theorem getElem?_of_extract_eq {a b : Array U8} {lo hi i : Nat}
    (h : a.extract lo hi = b.extract lo hi) (ha : hi ≤ a.size) (hb : hi ≤ b.size)
    (h1 : lo ≤ i) (h2 : i < hi) : a[i]? = b[i]? := by
  have key := congrArg (fun x => x[i - lo]?) h
  simp only [Array.getElem?_extract] at key
  rw [ite_eq_left (by omega), ite_eq_left (by omega)] at key
  rwa [show lo + (i - lo) = i by omega] at key

/-! ## The page a rewrite submits -/

/-- A slot of the page image is a slice of its record. -/
theorem pageImage_slot (pageSize : Nat) (payload : Array U8) (old : Option (Bool × U16 × U32))
    (hle : payload.size ≤ pageSize) (s : Slot) :
    (pageImage pageSize payload old).extract (pageSize + 6 * slotIndex s)
        (pageSize + 6 * slotIndex s + 6) =
      (recordImage old (newLen payload) (Std.crc32 payload)).extract (6 * slotIndex s)
        (6 * slotIndex s + 6) := by
  have h6 : 6 * slotIndex s + 6 ≤ 12 := by cases s <;> simp [slotIndex]
  rw [← pageImage_footer pageSize payload old hle, Array.extract_extract]
  congr 1
  omega

/-- The page image keeps the old checksum in its slot. -/
theorem pageImage_kept_slot (pageSize : Nat) (payload : Array U8) (c : ActiveChecksum)
    (hle : payload.size ≤ pageSize) :
    (pageImage pageSize payload (oldOf c)).extract (pageSize + 6 * slotIndex c.slot)
        (pageSize + 6 * slotIndex c.slot + 6) = slotBytes c.len c.crc := by
  rw [pageImage_slot pageSize payload _ hle]
  cases hs : c.slot
  · simpa [slotIndex, oldOf, hs, isSecond, slotImage_eq] using recordImage_first (oldOf c) _ _
  · simpa [slotIndex, oldOf, hs, isSecond, slotImage_eq] using recordImage_second (oldOf c) _ _

/-- The page image holds the new checksum in the other slot. -/
theorem pageImage_new_slot (pageSize : Nat) (payload : Array U8) (c : ActiveChecksum)
    (hle : payload.size ≤ pageSize) :
    (pageImage pageSize payload (oldOf c)).extract (pageSize + 6 * slotIndex (otherSlot c.slot))
        (pageSize + 6 * slotIndex (otherSlot c.slot) + 6) =
      slotBytes (newLen payload) (Std.crc32 payload) := by
  rw [pageImage_slot pageSize payload _ hle]
  cases hs : c.slot
  · simpa [slotIndex, otherSlot, oldOf, hs, isSecond, slotImage_eq] using
      recordImage_second (oldOf c) _ _
  · simpa [slotIndex, otherSlot, oldOf, hs, isSecond, slotImage_eq] using
      recordImage_first (oldOf c) _ _

/-- The bytes a rewrite submits differ from the durable page only where a torn rewrite may:
at payload bytes at or beyond the durable length and in the other slot. `d` is the durable
page with validated checksum `c`, `payload` is the partial page in the tip buffer, which
extends the durable prefix (`hpre`). -/
theorem pageImage_tornRewrite (d : Array U8) (c : ActiveChecksum) (hc : pageResult d = some c)
    (pageSize : Nat) (hsz : d.size = pageSize + 12) (payload : Array U8)
    (hle : payload.size ≤ pageSize)
    (hpre : ∀ i : Nat, i < c.len.toNat → payload[i]? = d[i]?) :
    TornRewrite d (pageImage pageSize payload (oldOf c)) c.len.toNat c.slot := by
  obtain ⟨⟨h12, hpos, hlen, _⟩, hslot⟩ := pageResult_sound d c hc
  rw [hslot] at hpos hlen
  have himg := pageImage_size pageSize payload (oldOf c) hle
  have hL : c.len.toNat ≤ payload.size := by
    apply Classical.byContradiction
    intro hlt
    have h := hpre payload.size (by omega)
    rw [Array.getElem?_eq_none (Nat.le_refl _)] at h
    have hd : payload.size < d.size := by omega
    simp [Array.getElem?_eq_getElem hd] at h
  refine ⟨by rw [himg, hsz], fun i hne => ?_⟩
  by_cases h1 : i < c.len.toNat
  · exact absurd ((pageImage_payload pageSize payload _ i (by omega)).trans (hpre i h1)) hne
  by_cases h2 : i < pageSize
  · exact Or.inl ⟨by omega, by omega⟩
  by_cases h3 : i < pageSize + 12
  · by_cases hk : InSlot d.size c.slot i
    · exfalso
      apply hne
      have hd := footer_slot_bytes d c.slot h12
      rw [hslot, show d.size - 12 = pageSize by omega] at hd
      have hi := pageImage_kept_slot pageSize payload c hle
      have h6 : 6 * slotIndex c.slot + 6 ≤ 12 := by cases c.slot <;> simp [slotIndex]
      simp only [InSlot, show d.size - 12 = pageSize by omega] at hk
      exact getElem?_of_extract_eq (hi.trans hd.symm) (by omega) (by omega) hk.1 hk.2
    · right
      revert hk
      cases c.slot <;> simp [InSlot, slotIndex, otherSlot] <;> omega
  · exfalso
    apply hne
    rw [Array.getElem?_eq_none (by omega), Array.getElem?_eq_none (by omega)]

/-! ## Crash images validate -/

theorem pageResult_of_validate {d : Array U8} (hd : d.size < 2 ^ 64) {c : ActiveChecksum}
    (hc : Checksum.validate_page d = pure (some c)) : pageResult d = some c := by
  rw [Checksum.validate_page_eq d hd] at hc
  exact pure_inj hc

/-- A torn rewrite keeps the logical bytes below the kept length. -/
theorem TornRewrite.prefix_eq {d m : Array U8} {L : Nat} {s : Slot} (ht : TornRewrite d m L s)
    (hL : L ≤ d.size - 12) : m.extract 0 L = d.extract 0 L := by
  refine extract_congr m d 0 L ht.1 (fun i _ hi => ?_)
  apply Classical.byContradiction
  intro hne
  rcases ht.2 i hne with h | h
  · omega
  · simp only [InSlot] at h
    omega

/-- Every crash image of a rewrite is a torn rewrite of the durable page. -/
theorem rewrite_crash_tornRewrite (d : Array U8) (c : ActiveChecksum)
    (hc : pageResult d = some c) (pageSize : Nat) (hsz : d.size = pageSize + 12)
    (payload : Array U8) (hle : payload.size ≤ pageSize)
    (hpre : ∀ i : Nat, i < c.len.toNat → payload[i]? = d[i]?) (m : Array U8)
    (hm : Mix d (pageImage pageSize payload (oldOf c)) m) :
    TornRewrite d m c.len.toNat c.slot :=
  TornRewrite.mix (TornRewrite.refl d _ _)
    (pageImage_tornRewrite d c hc pageSize hsz payload hle hpre) hm

/--
Torn partial-page rewrite, byte level. Take a durable physical page `d` that `validate_page`
accepts with checksum `c`, and the page a flush submits for it: the buffered partial page
`payload`, which starts with the durable bytes, zero padding, and a record that keeps `c` in
its slot (`build_crc_record` with `old_checksum = Some(c)`). Let `m` be the page after any
subset of the submitted bytes landed. Then `validate_page m` returns a checksum. It is `c`,
or it is the content of the other slot, which then verifies over `m`. When it is `c`, the
logical bytes it covers are the durable ones. No property of the CRC is assumed.

Not covered: that the writer passes these arguments (`flush_internal`), a rewrite whose first
page is full (`append_full_pages`), and which bytes the other slot covers when it wins.
-/
theorem rewrite_crash_validates (d : Array U8) (hd : d.size < 2 ^ 64) (c : ActiveChecksum)
    (hc : Checksum.validate_page d = pure (some c)) (pageSize : Nat)
    (hsz : d.size = pageSize + 12) (payload : Array U8) (hle : payload.size ≤ pageSize)
    (hpre : ∀ i : Nat, i < c.len.toNat → payload[i]? = d[i]?) (m : Array U8)
    (hm : Mix d (pageImage pageSize payload (oldOf c)) m) (w : World) :
    wp (Checksum.validate_page m)
      { ok := fun res w' => w' = w ∧ ∃ c', res = some c' ∧
          ((c' = c ∧ m.extract 0 c.len.toNat = d.extract 0 c.len.toNat) ∨
            (c'.slot = otherSlot c.slot ∧ SlotVerifies m c'.slot ∧
              slotOf (footer m) c'.slot = (c'.len, c'.crc))) } w := by
  have hres := pageResult_of_validate hd hc
  have ht := rewrite_crash_tornRewrite d c hres pageSize hsz payload hle hpre m hm
  obtain ⟨⟨_, _, hlen, _⟩, hslot⟩ := pageResult_sound d c hres
  rw [hslot] at hlen
  refine wp_mono (Checksum.validate_page_torn d m hd c hc ht w) ?_ ?_ ?_ ?_
  · rintro res w' ⟨hw, c', hr, h | h⟩
    · exact ⟨hw, c', hr, Or.inl ⟨h, ht.prefix_eq hlen⟩⟩
    · exact ⟨hw, c', hr, Or.inr h⟩
  all_goals intros; assumption

/-! ## The record of a rewrite -/

/-- The record of a rewrite that keeps `c`: `build_crc_record new_len new_crc (Some c)`. -/
def rewriteRecord (c : ActiveChecksum) (len : U16) (crc : U32) : Checksum :=
  match c.slot with
  | .First => ⟨c.len, c.crc, len, crc⟩
  | .Second => ⟨len, crc, c.len, c.crc⟩

theorem recordImage_oldOf (c : ActiveChecksum) (len : U16) (crc : U32) :
    recordImage (oldOf c) len crc = recordBytes (rewriteRecord c len crc) := by
  cases hs : c.slot <;>
    simp [oldOf, hs, isSecond, recordImage, rewriteRecord, recordBytes, slotImage_eq]

theorem slotOf_rewriteRecord_kept (c : ActiveChecksum) (len : U16) (crc : U32) :
    slotOf (rewriteRecord c len crc) c.slot = (c.len, c.crc) := by
  cases hs : c.slot <;> simp [rewriteRecord, hs, slotOf]

theorem slotOf_rewriteRecord_new (c : ActiveChecksum) (len : U16) (crc : U32) :
    slotOf (rewriteRecord c len crc) (otherSlot c.slot) = (len, crc) := by
  cases hs : c.slot <;> simp [rewriteRecord, hs, slotOf, otherSlot]

/-- A record is its two slots. -/
theorem checksum_ext {r r' : Checksum} (h1 : slotOf r .First = slotOf r' .First)
    (h2 : slotOf r .Second = slotOf r' .Second) : r = r' := by
  cases r
  cases r'
  simp only [slotOf, Prod.mk.injEq] at h1 h2
  simp [h1, h2]

/-- The footer of the page image is the record of the rewrite. -/
theorem footer_pageImage (pageSize : Nat) (payload : Array U8) (c : ActiveChecksum)
    (hle : payload.size ≤ pageSize) :
    footer (pageImage pageSize payload (oldOf c)) =
      rewriteRecord c (newLen payload) (Std.crc32 payload) := by
  unfold footer
  rw [pageImage_size _ _ _ hle, show pageSize + 12 - 12 = pageSize by omega,
    pageImage_footer _ _ _ hle, recordImage_oldOf, decodeRecord_recordBytes]

/-- The first bytes of the page image are the payload. -/
theorem pageImage_extract_payload (pageSize : Nat) (payload : Array U8)
    (old : Option (Bool × U16 × U32)) :
    (pageImage pageSize payload old).extract 0 payload.size = payload := by
  apply Array.ext_getElem?
  intro i
  rw [Array.getElem?_extract]
  by_cases hi : i < payload.size
  · rw [ite_eq_left (by simp [pageImage]; omega), Nat.zero_add]
    exact pageImage_payload pageSize payload old i hi
  · rw [ite_eq_right (by simp [pageImage]; omega), Array.getElem?_eq_none (by omega)]

theorem newLen_toNat (payload : Array U8) (h : payload.size < 65536) :
    (newLen payload).toNat = payload.size := by
  simp [newLen]
  omega

/-! ## The complete rewrite -/

/--
A rewrite that landed in full validates to the new checksum: the length of the buffered
partial page, in the slot the old checksum does not use. `c` is the kept checksum and the
payload is longer than what `c` covers, which is the only case in which an append-only
writer rewrites a page that has a durable checksum.
-/
theorem pageImage_validates_new (pageSize : Nat) (payload : Array U8) (c : ActiveChecksum)
    (hle : payload.size ≤ pageSize) (h16 : pageSize < 65536)
    (hgrow : c.len.toNat < payload.size) :
    pageResult (pageImage pageSize payload (oldOf c)) =
      some ⟨otherSlot c.slot, newLen payload, Std.crc32 payload⟩ := by
  have hsz := pageImage_size pageSize payload (oldOf c) hle
  have hf := footer_pageImage pageSize payload c hle
  have hnl := newLen_toNat payload (by omega)
  have hauth : authSlot (rewriteRecord c (newLen payload) (Std.crc32 payload)) =
      otherSlot c.slot := by
    cases hs : c.slot <;> simp [authSlot, rewriteRecord, hs, otherSlot, hnl] <;> omega
  have hcheck : checkSlot (rewriteRecord c (newLen payload) (Std.crc32 payload))
      (otherSlot c.slot) (pageImage pageSize payload (oldOf c)) (pageSize + 12 - 12) =
      some ⟨otherSlot c.slot, newLen payload, Std.crc32 payload⟩ := by
    rw [checkSlot_some_iff, slotOf_rewriteRecord_new]
    refine ⟨rfl, by simp only [hnl]; omega, by simp only [hnl]; omega, ?_⟩
    simp only [hnl]
    rw [pageImage_extract_payload]
  unfold pageResult
  rw [ite_eq_right (by omega), hf, hauth, hsz, hcheck]

/-! ## Exact outcomes, with a CRC collision as one of them -/

/--
A CRC collision in slot `o` of `m`: the slot holds neither `old` nor `new`, so a write left it
in part, and it verifies all the same. A CRC-32C makes this rare. It is not impossible.
-/
def SlotCollision (m : Array U8) (o : Slot) (old new : U16 × U32) : Prop :=
  slotOf (footer m) o ≠ old ∧ slotOf (footer m) o ≠ new ∧ SlotVerifies m o

/-- The checksum that slot `o` of `m` holds, in the form `validate_page` returns it. -/
def slotChecksum (m : Array U8) (o : Slot) : ActiveChecksum :=
  ⟨o, (slotOf (footer m) o).1, (slotOf (footer m) o).2⟩

/-- A checksum in slot `o` that repeats the contents of slot `o` is `slotChecksum m o`. -/
theorem eq_slotChecksum {m : Array U8} {o : Slot} {c' : ActiveChecksum} (hs : c'.slot = o)
    (hsl : slotOf (footer m) o = (c'.len, c'.crc)) : c' = slotChecksum m o := by
  cases c'
  simp only at hs
  subst hs
  simp [slotChecksum, hsl]

/-- A kept slot that decides validation in `d` decides it in every torn rewrite whose footer
has the same contents. -/
theorem pageResult_same_footer {d m : Array U8} {c : ActiveChecksum}
    (hc : pageResult d = some c) (ht : TornRewrite d m c.len.toNat c.slot)
    (hauth : authSlot (footer m) = c.slot) : pageResult m = some c := by
  obtain ⟨h12, hcheck⟩ := checkSlot_torn d m c hc ht
  unfold pageResult
  rw [ite_eq_right (by omega), hauth, hcheck]

/-- With an inert other slot in `d`, the kept slot is the authoritative one. -/
theorem authSlot_of_inert {d : Array U8} {c : ActiveChecksum} (hc : pageResult d = some c)
    (hinert : inertB d c = true)
    (hnz : slotOf (footer d) (otherSlot c.slot) ≠ (0, 0)) : authSlot (footer d) = c.slot := by
  obtain ⟨⟨h12, _⟩, _⟩ := pageResult_sound d c hc
  rcases slot_cases (authSlot (footer d)) c.slot with h | h
  · exact h.symm
  · exfalso
    have ha : authSlot (footer d) = otherSlot c.slot := by rw [h, otherSlot_otherSlot]
    rcases (inertB_iff d c h12).mp hinert with hz | ⟨hvd, _⟩
    · exact hnz hz
    · have hne := (slotVerifies_iff d _ h12).mp hvd
      unfold pageResult at hc
      rw [ite_eq_right (by omega), ha] at hc
      cases hx : checkSlot (footer d) (otherSlot c.slot) d (d.size - 12) with
      | none => exact hne hx
      | some x =>
        rw [hx] at hc
        have hsl := (checkSlot_sound d _ x h12 hx).1
        have : x = c := by simpa using hc
        rw [this] at hsl
        exact otherSlot_ne c.slot hsl.symm

/-- A torn rewrite whose other slot still holds what it held in `d`, where it was inert,
validates to the kept checksum. -/
theorem pageResult_other_unchanged {d m : Array U8} {c : ActiveChecksum}
    (hc : pageResult d = some c) (ht : TornRewrite d m c.len.toNat c.slot)
    (hinert : inertB d c = true)
    (hold : slotOf (footer m) (otherSlot c.slot) = slotOf (footer d) (otherSlot c.slot))
    (hv : SlotVerifies m (otherSlot c.slot)) : pageResult m = some c := by
  obtain ⟨h12, hcheck⟩ := checkSlot_torn d m c hc ht
  have hkept : slotOf (footer m) c.slot = slotOf (footer d) c.slot := by
    rw [(checkSlot_sound m _ c h12 hcheck).2.2, (pageResult_sound d c hc).2]
  have hfoot : footer m = footer d := by
    apply checksum_ext <;> cases hs' : c.slot <;> simp_all [otherSlot]
  have hnz : slotOf (footer d) (otherSlot c.slot) ≠ (0, 0) := by
    intro hz
    have := hv.2.1
    rw [hold, hz] at this
    simp at this
  exact pageResult_same_footer hc ht (by rw [hfoot]; exact authSlot_of_inert hc hinert hnz)

/--
A crash in a partial-page rewrite leaves the old checksum, the new one, or a CRC collision.
Same setting as `rewrite_crash_validates`, plus `hinert`: the other slot of the durable page is
inert, which `Recovery::open` establishes by zeroing it (`Checksum::other_slot_is_inert`).
Then `pageResult m` is one of three values.

- Old: the kept checksum `c`.
- New: the checksum of the buffered partial page in the other slot `o`.
- Collision: the contents of slot `o`, which hold neither what `d` held there nor the new
  checksum, so the slot was written in part, and which verify over `m`.

No property of the CRC is assumed.
-/
theorem rewrite_crash_old_new_or_collision (d : Array U8) (c : ActiveChecksum)
    (hc : pageResult d = some c) (pageSize : Nat) (hsz : d.size = pageSize + 12)
    (payload : Array U8) (hle : payload.size ≤ pageSize)
    (hpre : ∀ i : Nat, i < c.len.toNat → payload[i]? = d[i]?) (hinert : inertB d c = true)
    (m : Array U8) (hm : Mix d (pageImage pageSize payload (oldOf c)) m) :
    pageResult m = some c ∨
      pageResult m = some ⟨otherSlot c.slot, newLen payload, Std.crc32 payload⟩ ∨
      (pageResult m = some (slotChecksum m (otherSlot c.slot)) ∧
        SlotCollision m (otherSlot c.slot) (slotOf (footer d) (otherSlot c.slot))
          (newLen payload, Std.crc32 payload)) := by
  have ht := rewrite_crash_tornRewrite d c hc pageSize hsz payload hle hpre m hm
  obtain ⟨c', h', hc' | ⟨hs, hv, hsl⟩⟩ := pageResult_torn d m c hc ht
  · exact Or.inl (by rw [h', hc'])
  rw [hs] at hv hsl
  by_cases hnew : slotOf (footer m) (otherSlot c.slot) = (newLen payload, Std.crc32 payload)
  · refine Or.inr (Or.inl ?_)
    rw [hsl] at hnew
    rw [h']
    cases c'
    simp only [Prod.mk.injEq] at hnew
    simp_all
  by_cases hold : slotOf (footer m) (otherSlot c.slot) = slotOf (footer d) (otherSlot c.slot)
  · exact Or.inl (pageResult_other_unchanged hc ht hinert hold hv)
  · exact Or.inr (Or.inr ⟨by rw [h', eq_slotChecksum hs hsl], hold, hnew, hv⟩)

/--
After a crash in a partial-page rewrite, `validate_page` returns the old bytes, the new bytes,
or a CRC collision. Premises: those of `rewrite_crash_old_new_or_collision`, plus `hd` (holds
for every Rust slice) and `h16` (the page size fits the 16-bit length of a slot). The call
returns in the same world. It never panics, never crashes and always terminates. Its value is
one of four.

- Old bytes: the old checksum `c`, and `m` holds the durable bytes that `c` covers.
- New bytes: the new checksum, and `m` starts with exactly the buffered partial page.
- Collision in the record: the new checksum, but the first bytes of `m` differ from the
  partial page and have the same CRC.
- Collision in the slot: the case of the same name of `rewrite_crash_old_new_or_collision`.

No property of the CRC is assumed.
-/
theorem rewrite_crash_bytes_old_new_or_collision (d : Array U8) (hd : d.size < 2 ^ 64)
    (c : ActiveChecksum) (hc : Checksum.validate_page d = pure (some c)) (pageSize : Nat)
    (hsz : d.size = pageSize + 12) (h16 : pageSize < 65536) (payload : Array U8)
    (hle : payload.size ≤ pageSize)
    (hpre : ∀ i : Nat, i < c.len.toNat → payload[i]? = d[i]?) (hinert : inertB d c = true)
    (m : Array U8) (hm : Mix d (pageImage pageSize payload (oldOf c)) m) (w : World) :
    wp (Checksum.validate_page m)
      { ok := fun res w' => w' = w ∧
          ((res = some c ∧ m.extract 0 c.len.toNat = d.extract 0 c.len.toNat) ∨
            (res = some ⟨otherSlot c.slot, newLen payload, Std.crc32 payload⟩ ∧
              m.extract 0 payload.size = payload) ∨
            (res = some ⟨otherSlot c.slot, newLen payload, Std.crc32 payload⟩ ∧
              m.extract 0 payload.size ≠ payload ∧
              Std.crc32 (m.extract 0 payload.size) = Std.crc32 payload) ∨
            (res = some (slotChecksum m (otherSlot c.slot)) ∧
              SlotCollision m (otherSlot c.slot) (slotOf (footer d) (otherSlot c.slot))
                (newLen payload, Std.crc32 payload))) } w := by
  have hres := pageResult_of_validate hd hc
  have ht := rewrite_crash_tornRewrite d c hres pageSize hsz payload hle hpre m hm
  obtain ⟨⟨_, _, hlen, _⟩, hslot⟩ := pageResult_sound d c hres
  rw [hslot] at hlen
  rw [Checksum.validate_page_eq m (by rw [ht.1]; exact hd), wp_pure]
  refine ⟨rfl, ?_⟩
  rcases rewrite_crash_old_new_or_collision d c hres pageSize hsz payload hle hpre hinert m hm
    with h | h | h
  · exact Or.inl ⟨h, ht.prefix_eq hlen⟩
  · have hcrc : Std.crc32 (m.extract 0 payload.size) = Std.crc32 payload := by
      obtain ⟨⟨_, _, _, hcrc'⟩, hslot'⟩ := pageResult_sound m _ h
      simp only at hslot' hcrc'
      rw [hslot'] at hcrc'
      simpa [newLen_toNat payload (by omega)] using hcrc'
    by_cases hb : m.extract 0 payload.size = payload
    · exact Or.inr (Or.inl ⟨h, hb⟩)
    · exact Or.inr (Or.inr (Or.inl ⟨h, hb, hcrc⟩))
  · exact Or.inr (Or.inr (Or.inr h))

end Commonware.Proofs.Paged
