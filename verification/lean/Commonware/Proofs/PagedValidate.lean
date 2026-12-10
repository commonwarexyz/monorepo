import Commonware.Std.WrapperLaws
import Commonware.Proofs.PagedCodec

/-!
# Page validation of the paged buffer

Proofs about `Checksum::validate_slot`, `Checksum::validate_page` and
`Checksum::other_slot_is_inert` in `runtime/src/utils/buffer/paged/mod.rs`.

The CRC is `Commonware.Std.crc32`, an uninterpreted function. No theorem here assumes it is
collision free: a slot verifies when its stored CRC equals `crc32` of the prefix it claims,
and that is all the code checks.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.Paged

open Commonware
open commonware_runtime.utils.buffer.paged

/-! ## Pure meaning -/

/-- The record stored in the last 12 bytes of a physical page. -/
def footer (buf : Array U8) : Checksum := decodeRecord (buf.extract (buf.size - 12) buf.size)

/-- What `validate_slot` returns for slot `s` when the logical page holds `n` bytes. -/
def checkSlot (r : Checksum) (s : Slot) (buf : Array U8) (n : Nat) : Option ActiveChecksum :=
  if (slotOf r s).1.toNat = 0 then none
  else if n < (slotOf r s).1.toNat then none
  else if Std.crc32 (buf.extract 0 (slotOf r s).1.toNat) = (slotOf r s).2 then
    some ⟨s, (slotOf r s).1, (slotOf r s).2⟩
  else none

/-- What `validate_page` returns. -/
def pageResult (buf : Array U8) : Option ActiveChecksum :=
  if buf.size < 12 then none
  else
    match checkSlot (footer buf) (authSlot (footer buf)) buf (buf.size - 12) with
    | some c => some c
    | none => checkSlot (footer buf) (otherSlot (authSlot (footer buf))) buf (buf.size - 12)

/-- Slot `s` of a physical page verifies: its length is nonzero and inside the logical page,
and its CRC is `crc32` of that prefix of the page. -/
def SlotVerifies (buf : Array U8) (s : Slot) : Prop :=
  12 ≤ buf.size ∧ 0 < (slotOf (footer buf) s).1.toNat ∧
    (slotOf (footer buf) s).1.toNat ≤ buf.size - 12 ∧
    Std.crc32 (buf.extract 0 (slotOf (footer buf) s).1.toNat) = (slotOf (footer buf) s).2

theorem checkSlot_some_iff (r : Checksum) (s : Slot) (buf : Array U8) (n : Nat)
    (c : ActiveChecksum) :
    checkSlot r s buf n = some c ↔
      c = ⟨s, (slotOf r s).1, (slotOf r s).2⟩ ∧ 0 < (slotOf r s).1.toNat ∧
        (slotOf r s).1.toNat ≤ n ∧
        Std.crc32 (buf.extract 0 (slotOf r s).1.toNat) = (slotOf r s).2 := by
  unfold checkSlot
  by_cases h0 : (slotOf r s).1.toNat = 0 <;> by_cases h1 : n < (slotOf r s).1.toNat <;>
    by_cases h2 : Std.crc32 (buf.extract 0 (slotOf r s).1.toNat) = (slotOf r s).2 <;>
    simp [h0, h1, h2, eq_comm] <;> omega

theorem checkSlot_none_iff (r : Checksum) (s : Slot) (buf : Array U8) (n : Nat) :
    checkSlot r s buf n = none ↔
      ¬ (0 < (slotOf r s).1.toNat ∧ (slotOf r s).1.toNat ≤ n ∧
        Std.crc32 (buf.extract 0 (slotOf r s).1.toNat) = (slotOf r s).2) := by
  cases h : checkSlot r s buf n with
  | none =>
    simp only [true_iff]
    intro hv
    have := (checkSlot_some_iff r s buf n _).mpr ⟨rfl, hv⟩
    rw [h] at this; cases this
  | some c =>
    have := (checkSlot_some_iff r s buf n c).mp h
    simp only [reduceCtorEq, false_iff, Classical.not_not]
    exact this.2

theorem slotVerifies_iff (buf : Array U8) (s : Slot) (h : 12 ≤ buf.size) :
    SlotVerifies buf s ↔ checkSlot (footer buf) s buf (buf.size - 12) ≠ none := by
  rw [Ne, checkSlot_none_iff, Classical.not_not, SlotVerifies]
  simp [h]

/-! ## `validate_slot` -/

theorem toNat_cast_U16_Usize (x : U16) : (RInt.cast x : Usize).val.toNat = x.toNat := by
  have := RInt.toInt_cast_of_inRange (U := Usize) x (by rint_omega)
  have h1 : RInt.toInt (RInt.cast x : Usize) = ((RInt.cast x : Usize).val.toNat : Int) := rfl
  rw [h1, toInt_U16] at this
  omega

theorem cast_U16_Usize_beq_zero (x : U16) :
    ((RInt.cast x : Usize) == 0) = decide (x.toNat = 0) := by
  have h := toNat_cast_U16_Usize x
  have key : ∀ a : Usize, a = 0 ↔ a.val.toNat = 0 := by
    intro a
    cases a with
    | mk v =>
      constructor
      · intro hv; cases hv; rfl
      · intro hv
        have : v = 0 := UInt64.toNat_inj.mp (by simpa using hv)
        subst this; rfl
  by_cases hx : x.toNat = 0
  · have : (RInt.cast x : Usize) = 0 := (key _).mpr (by omega)
    simp [this, hx]
  · have : (RInt.cast x : Usize) ≠ 0 := fun hc => hx (by rw [← h]; exact (key _).mp hc)
    simp [this, hx]

theorem toInt_Usize (x : Usize) : RInt.toInt x = (x.val.toNat : Int) := rfl

/-- `validate_slot` computes `checkSlot` when the logical page lies inside the buffer. -/
theorem Checksum.validate_slot_eq (r : Checksum) (s : Slot) (buf : Array U8) (c : Usize)
    (h : c.val.toNat ≤ buf.size) :
    Checksum.validate_slot r s buf c = pure (checkSlot r s buf c.val.toNat) := by
  simp only [Checksum.validate_slot, Checksum.get_slot_eq, ActiveChecksum.new, pure_bind,
    core.ops.index.Index.index, commonware_cryptography.crc32.Crc32.checksum_eq, checkSlot,
    Usize.gt, RInt.gt, toInt_Usize, U16.toUsize, toNat_cast_U16_Usize, cast_U16_Usize_beq_zero]
  by_cases h0 : (slotOf r s).1.toNat = 0
  · simp [h0]
  · by_cases h1 : c.val.toNat < (slotOf r s).1.toNat
    · simp [h0, h1]
    · have h2 : (slotOf r s).1.toNat ≤ buf.size := by omega
      by_cases h3 : Std.crc32 (buf.extract 0 (slotOf r s).1.toNat) = (slotOf r s).2 <;>
        simp [h0, h1, h2, h3]

/-! ## `validate_page` -/

theorem toInt_raw_len (buf : Array U8) (hsz : buf.size < 2 ^ 64) :
    RInt.toInt (core.slice.raw_len buf) = (buf.size : Int) := by
  simp only [core.slice.raw_len, toInt_Usize, Nat.toUInt64_eq, UInt64.toNat_ofNat']
  omega

theorem toInt_cast_Usize_U64 (x : Usize) : RInt.toInt (RInt.cast x : U64) = RInt.toInt x :=
  RInt.toInt_cast_of_inRange x (by rint_omega)

theorem toNat_cast_U64_Usize (x : U64) : (RInt.cast x : Usize).val.toNat = x.toNat := by
  have := RInt.toInt_cast_of_inRange (U := Usize) x (by rint_omega)
  rw [toInt_Usize, toInt_U64] at this
  omega

/-- `validate_page` computes `pageResult` and never panics, for every buffer a Rust slice can
be. -/
theorem Checksum.validate_page_eq (buf : Array U8) (hsz : buf.size < 2 ^ 64) :
    Checksum.validate_page buf = pure (pageResult buf) := by
  have hlen := toInt_raw_len buf hsz
  unfold Checksum.validate_page pageResult
  simp only [core.slice.Slice.len, pure_bind, Usize.toU64, U64.lt, RInt.lt, toInt_cast_Usize_U64,
    hlen]
  by_cases h12 : buf.size < 12
  · have : ¬ (12 ≤ (buf.size : Int)) := by omega
    simp [h12, this]
  · have hsub : (RInt.cast (core.slice.raw_len buf) : U64).sub 12 =
        pure (RInt.ofInt ((buf.size : Int) - 12)) := by
      have hin : RInt.InRange U64 ((buf.size : Int) - RInt.toInt (12 : U64)) := by
        simp [RInt.InRange]; omega
      simp only [U64.sub, RInt.sub, RInt.check, toInt_cast_Usize_U64, hlen, hin, ite_true]
      rfl
    have hcs : (RInt.cast (RInt.ofInt ((buf.size : Int) - 12) : U64) : Usize).val.toNat =
        buf.size - 12 := by
      rw [toNat_cast_U64_Usize]
      have := RInt.toInt_ofInt_of_inRange (T := U64) (i := (buf.size : Int) - 12)
        (by simp [RInt.InRange]; omega)
      rw [toInt_U64] at this
      omega
    have hread : ∀ b : Array U8, b.size = 12 →
        commonware_codec.extensions.ReadExt.read (Self := Checksum)
          (commonware_codec.buf.Copying.mk b) =
        pure (.Ok (decodeRecord b), commonware_codec.buf.Copying.mk (b.extract 12 b.size)) :=
      fun b hb => Checksum.readExt_eq b (by omega) (by omega)
    have hb : (buf.extract (buf.size - 12) buf.size).size = 12 := by simp; omega
    have hnot : ¬ ((buf.size : Int) < RInt.toInt (12 : U64)) := by simp; omega
    simp only [h12, hnot, decide_false, Bool.false_eq_true, ite_false, hsub, pure_bind,
      U64.toUsize, core.ops.index.Index.index, hcs,
      show buf.size - 12 ≤ buf.size by omega, ite_true, hread _ hb,
      core.result.Result.expect, Checksum.authoritative_eq,
      Checksum.validate_slot_eq _ _ buf _ (show _ ≤ buf.size by rw [hcs]; omega), hcs,
      Slot.other_eq, core.option.Option.is_none]
    simp only [footer]
    cases checkSlot (decodeRecord (buf.extract (buf.size - 12) buf.size))
      (authSlot (decodeRecord (buf.extract (buf.size - 12) buf.size))) buf (buf.size - 12) <;>
      simp

/-! ## What `validate_page` returns -/

theorem slot_cases (a s : Slot) : s = a ∨ s = otherSlot a := by
  cases a <;> cases s <;> simp [otherSlot]

/-- A checksum `checkSlot` accepts verifies in its slot and repeats that slot's contents. -/
theorem checkSlot_sound (buf : Array U8) (s : Slot) (c : ActiveChecksum) (h12 : 12 ≤ buf.size)
    (h : checkSlot (footer buf) s buf (buf.size - 12) = some c) :
    c.slot = s ∧ SlotVerifies buf c.slot ∧ slotOf (footer buf) c.slot = (c.len, c.crc) := by
  obtain ⟨rfl, hv⟩ := (checkSlot_some_iff _ _ _ _ _).mp h
  exact ⟨rfl, ⟨h12, hv⟩, rfl⟩

theorem pageResult_sound (buf : Array U8) (c : ActiveChecksum) (h : pageResult buf = some c) :
    SlotVerifies buf c.slot ∧ slotOf (footer buf) c.slot = (c.len, c.crc) := by
  unfold pageResult at h
  by_cases h12 : buf.size < 12
  · simp [h12] at h
  · simp only [h12, ite_false] at h
    split at h
    · cases h; exact (checkSlot_sound buf _ _ (by omega) ‹_›).2
    · exact (checkSlot_sound buf _ _ (by omega) h).2

theorem pageResult_none_iff (buf : Array U8) :
    pageResult buf = none ↔ ∀ s, ¬ SlotVerifies buf s := by
  by_cases h12 : buf.size < 12
  · simp [pageResult, h12, SlotVerifies]; intro _; omega
  · have h12' : 12 ≤ buf.size := by omega
    have ha := (slotVerifies_iff buf (authSlot (footer buf)) h12')
    have hb := (slotVerifies_iff buf (otherSlot (authSlot (footer buf))) h12')
    unfold pageResult
    simp only [h12, ite_false]
    constructor
    · intro h s hs
      split at h
      · cases h
      · rename_i hnone
        rcases slot_cases (authSlot (footer buf)) s with hs' | hs'
        · rw [hs'] at hs; exact ha.mp hs hnone
        · rw [hs'] at hs; exact hb.mp hs h
    · intro h
      split
      · rename_i c hc
        exact absurd (ha.mpr (by rw [hc]; exact Option.some_ne_none c)) (h _)
      · exact Classical.byContradiction fun hn => h _ (hb.mpr hn)

/-- When both slots verify, `validate_page` returns the authoritative one. -/
theorem pageResult_both (buf : Array U8) (h1 : SlotVerifies buf .First)
    (h2 : SlotVerifies buf .Second) :
    ∃ c, pageResult buf = some c ∧ c.slot = authSlot (footer buf) := by
  have h12 := h1.1
  have ha : SlotVerifies buf (authSlot (footer buf)) := by
    cases authSlot (footer buf) <;> assumption
  have := (slotVerifies_iff buf _ h12).mp ha
  unfold pageResult
  simp only [show ¬ buf.size < 12 by omega, ite_false]
  split
  · rename_i c hc
    exact ⟨c, rfl, (checkSlot_sound buf _ _ h12 hc).1⟩
  · contradiction

/-! ## Torn rewrites -/

/-- Byte `i` of a physical page of `n` bytes lies in slot `o` of the CRC record. -/
def InSlot (n : Nat) (o : Slot) (i : Nat) : Prop :=
  n - 12 + 6 * slotIndex o ≤ i ∧ i < n - 12 + 6 * slotIndex o + 6

/-- `buf'` is `buf` after a torn rewrite that keeps the first `L` bytes and slot `s`: it has the
same size, and a byte differs only when it is a payload byte at or beyond `L` or a byte of the
other slot. Any value of the changed bytes is allowed. -/
def TornRewrite (buf buf' : Array U8) (L : Nat) (s : Slot) : Prop :=
  buf'.size = buf.size ∧
    ∀ i, buf'[i]? ≠ buf[i]? → (L ≤ i ∧ i < buf.size - 12) ∨ InSlot buf.size (otherSlot s) i

theorem inSlot_disjoint (n i : Nat) (s : Slot) (h : InSlot n s i) (h' : InSlot n (otherSlot s) i) :
    False := by
  cases s <;> simp [InSlot, slotIndex, otherSlot] at h h' <;> omega

theorem extract_congr {α : Type} (a b : Array α) (lo hi : Nat) (hs : a.size = b.size)
    (h : ∀ i, lo ≤ i → i < hi → a[i]? = b[i]?) : a.extract lo hi = b.extract lo hi := by
  apply Array.ext_getElem?
  intro i
  simp only [Array.getElem?_extract, hs]
  split
  · exact h _ (by omega) (by omega)
  · rfl

theorem footer_slot_congr (buf buf' : Array U8) (s : Slot) (hs : buf'.size = buf.size)
    (h12 : 12 ≤ buf.size)
    (h : ∀ i, buf.size - 12 + 6 * slotIndex s ≤ i → i < buf.size - 12 + 6 * slotIndex s + 6 →
      buf'[i]? = buf[i]?) :
    slotOf (footer buf') s = slotOf (footer buf) s := by
  cases s <;>
  simp (disch := omega) only [footer, decodeRecord, slotOf, Array.extract_extract, hs,
    Nat.min_eq_left, slotIndex] at h ⊢
  · rw [extract_congr buf' buf _ _ hs (fun i h1 h2 => h i (by omega) (by omega)),
      extract_congr buf' buf (buf.size - 12 + 2) _ hs (fun i h1 h2 => h i (by omega) (by omega))]
  · rw [extract_congr buf' buf _ _ hs (fun i h1 h2 => h i (by omega) (by omega)),
      extract_congr buf' buf (buf.size - 12 + 8) _ hs (fun i h1 h2 => h i (by omega) (by omega))]

/-- After a torn rewrite that keeps the bytes a validated checksum covers and its slot, that slot
still yields the same checksum. -/
theorem checkSlot_torn (buf buf' : Array U8) (c : ActiveChecksum) (hc : pageResult buf = some c)
    (ht : TornRewrite buf buf' c.len.toNat c.slot) :
    12 ≤ buf'.size ∧ checkSlot (footer buf') c.slot buf' (buf'.size - 12) = some c := by
  obtain ⟨⟨h12, hpos, hle, hcrc⟩, hslot⟩ := pageResult_sound buf c hc
  obtain ⟨hs, hdiff⟩ := ht
  have hkeep : ∀ i, (i < c.len.toNat ∨ InSlot buf.size c.slot i) → buf'[i]? = buf[i]? := by
    intro i hi
    apply Classical.byContradiction
    intro hne
    rcases hdiff i hne with h | h
    · rcases hi with hi | hi
      · omega
      · simp [InSlot] at hi; omega
    · rcases hi with hi | hi
      · cases c.slot <;> simp [InSlot, slotIndex, otherSlot, hslot] at h <;> rw [hslot] at hle <;>
          simp at hle <;> omega
      · exact inSlot_disjoint _ _ _ hi h
  have hslot' : slotOf (footer buf') c.slot = slotOf (footer buf) c.slot :=
    footer_slot_congr buf buf' c.slot hs h12 (fun i h1 h2 => hkeep i (Or.inr ⟨h1, h2⟩))
  have hpre : buf'.extract 0 c.len.toNat = buf.extract 0 c.len.toNat :=
    extract_congr buf' buf 0 _ hs (fun i _ h2 => hkeep i (Or.inl h2))
  refine ⟨by omega, (checkSlot_some_iff _ _ _ _ _).mpr ?_⟩
  rw [hslot', hslot, hs, hpre]
  rw [hslot] at hpos hle hcrc
  exact ⟨rfl, hpos, hle, hcrc⟩

theorem pageResult_torn (buf buf' : Array U8) (c : ActiveChecksum)
    (hc : pageResult buf = some c) (ht : TornRewrite buf buf' c.len.toNat c.slot) :
    ∃ c', pageResult buf' = some c' ∧
      (c' = c ∨ (c'.slot = otherSlot c.slot ∧ SlotVerifies buf' c'.slot ∧
        slotOf (footer buf') c'.slot = (c'.len, c'.crc))) := by
  obtain ⟨h12, hcheck⟩ := checkSlot_torn buf buf' c hc ht
  unfold pageResult
  simp only [show ¬ buf'.size < 12 by omega, ite_false]
  rcases slot_cases (authSlot (footer buf')) c.slot with ha | ha
  · -- The kept slot is authoritative, so it is tried first and returned.
    rw [← ha, hcheck]
    exact ⟨c, rfl, Or.inl rfl⟩
  · -- The rewritten slot is authoritative. It is returned if it verifies, else the kept one.
    split
    · rename_i c' hc'
      obtain ⟨hs', hv, hsl⟩ := checkSlot_sound buf' _ _ h12 hc'
      refine ⟨c', rfl, Or.inr ⟨?_, hv, hsl⟩⟩
      rw [hs', ha, otherSlot_otherSlot]
    · rw [← ha, hcheck]
      exact ⟨c, rfl, Or.inl rfl⟩

theorem pageResult_torn_exact (buf buf' : Array U8) (c : ActiveChecksum)
    (hc : pageResult buf = some c) (ht : TornRewrite buf buf' c.len.toNat c.slot)
    (hother : ¬ SlotVerifies buf' (otherSlot c.slot)) :
    pageResult buf' = some c := by
  obtain ⟨c', h', hc' | ⟨hs, hv, _⟩⟩ := pageResult_torn buf buf' c hc ht
  · rw [h', hc']
  · rw [hs] at hv; exact absurd hv hother

/-- Slot `s` of the footer is stored at bytes
`[n - 12 + Slot::offset(s), n - 12 + Slot::offset(s) + 6)`
of a physical page of `n` bytes. -/
theorem footer_slot_bytes (buf : Array U8) (s : Slot) (h12 : 12 ≤ buf.size) :
    buf.extract (buf.size - 12 + 6 * slotIndex s) (buf.size - 12 + 6 * slotIndex s + 6) =
      slotBytes (slotOf (footer buf) s).1 (slotOf (footer buf) s).2 := by
  have hx : (buf.extract (buf.size - 12) buf.size).size = 12 := by simp; omega
  rw [← recordBytes_slot, footer, recordBytes_decodeRecord _ hx, Array.extract_extract]
  have : 6 * slotIndex s + 6 ≤ 12 := by cases s <;> simp [slotIndex]
  congr 1
  omega

/-! ## Headline theorems -/

theorem pure_inj {α : Type} {a b : α} (h : (pure a : M α) = pure b) : a = b := by
  have := congrArg (fun m => m.tree 0) h
  simpa using this

/-- `validate_slot` never panics when `crc_start_idx` is inside the buffer. It returns a
checksum exactly when the slot's length is nonzero, at most `crc_start_idx`, and the slot's
CRC equals `crc32` of that prefix of the buffer. The checksum it returns names the slot and
repeats its length and CRC. Not covered: a `crc_start_idx` past the end of the buffer, where
the slice index can panic. -/
theorem Checksum.validate_slot_spec (r : Checksum) (s : Slot) (buf : Array U8) (cs : Usize)
    (h : cs.val.toNat ≤ buf.size) (w : World) :
    wp (Checksum.validate_slot r s buf cs)
      { ok := fun res w' => w' = w ∧
          (∀ c, res = some c → c.slot = s ∧ (c.len, c.crc) = slotOf r s ∧ 0 < c.len.toNat ∧
            c.len.toNat ≤ cs.val.toNat ∧ c.crc = Std.crc32 (buf.extract 0 c.len.toNat)) ∧
          (res = none ↔ ¬ (0 < (slotOf r s).1.toNat ∧ (slotOf r s).1.toNat ≤ cs.val.toNat ∧
            Std.crc32 (buf.extract 0 (slotOf r s).1.toNat) = (slotOf r s).2)) } w := by
  rw [Checksum.validate_slot_eq r s buf cs h, wp_pure]
  refine ⟨rfl, fun c hc => ?_, checkSlot_none_iff _ _ _ _⟩
  obtain ⟨rfl, hpos, hle, hcrc⟩ := (checkSlot_some_iff _ _ _ _ _).mp hc
  exact ⟨rfl, rfl, hpos, hle, hcrc.symm⟩

/-- `validate_page` never panics and leaves the world unchanged.
* A returned checksum has a nonzero length inside the logical page, its CRC is `crc32` of that
  prefix of the page, and the bytes of the slot it names, at `Slot::offset` in the footer,
  are the storage form of that length and CRC.
* It returns none exactly when neither slot verifies. A slot of length 0 never verifies.
* When both slots verify it returns the authoritative one.
`hsz` holds for every Rust slice. Not covered: which of two verifying slots is the one the
writer meant, which needs a collision free CRC. -/
theorem Checksum.validate_page_spec (buf : Array U8) (hsz : buf.size < 2 ^ 64) (w : World) :
    wp (Checksum.validate_page buf)
      { ok := fun res w' => w' = w ∧
          (∀ c, res = some c → 12 ≤ buf.size ∧ 0 < c.len.toNat ∧
            c.len.toNat ≤ buf.size - 12 ∧ c.crc = Std.crc32 (buf.extract 0 c.len.toNat) ∧
            slotOf (footer buf) c.slot = (c.len, c.crc) ∧
            buf.extract (buf.size - 12 + 6 * slotIndex c.slot)
              (buf.size - 12 + 6 * slotIndex c.slot + 6) = slotBytes c.len c.crc) ∧
          (res = none ↔ ∀ s, ¬ SlotVerifies buf s) ∧
          (SlotVerifies buf .First → SlotVerifies buf .Second →
            ∃ c, res = some c ∧ c.slot = authSlot (footer buf)) } w := by
  rw [Checksum.validate_page_eq buf hsz, wp_pure]
  refine ⟨rfl, fun c hc => ?_, pageResult_none_iff buf, pageResult_both buf⟩
  obtain ⟨⟨h12, hpos, hle, hcrc⟩, hslot⟩ := pageResult_sound buf c hc
  have hbytes := footer_slot_bytes buf c.slot h12
  rw [hslot] at hpos hle hcrc hbytes
  exact ⟨h12, hpos, hle, hcrc.symm, hslot, hbytes⟩

/-- Torn rewrite. Take a page that `validate_page` accepts with checksum `c` (length `L` in
slot `s`). Change, in any way, only payload bytes at or beyond `L` and bytes of the other slot.
Then `validate_page` still returns a checksum: either `c` itself, or the contents of the other
slot, which then verifies over the new page. No collision freedom of the CRC is assumed. Not
covered: a rewrite that changes the page size, the kept slot or a byte below `L`. -/
theorem Checksum.validate_page_torn (buf buf' : Array U8) (hsz : buf.size < 2 ^ 64)
    (c : ActiveChecksum) (hc : Checksum.validate_page buf = pure (some c))
    (ht : TornRewrite buf buf' c.len.toNat c.slot) (w : World) :
    wp (Checksum.validate_page buf')
      { ok := fun res w' => w' = w ∧ ∃ c', res = some c' ∧
          (c' = c ∨ (c'.slot = otherSlot c.slot ∧ SlotVerifies buf' c'.slot ∧
            slotOf (footer buf') c'.slot = (c'.len, c'.crc))) } w := by
  have hres : pageResult buf = some c := by
    rw [Checksum.validate_page_eq buf hsz] at hc; exact pure_inj hc
  rw [Checksum.validate_page_eq buf' (by rw [ht.1]; exact hsz), wp_pure]
  exact ⟨rfl, pageResult_torn buf buf' c hres ht⟩

/-- Torn rewrite with an inert other slot. Under the same premises as `validate_page_torn`, if
the other slot of the new page does not verify, `validate_page` returns exactly the old
checksum. -/
theorem Checksum.validate_page_torn_exact (buf buf' : Array U8) (hsz : buf.size < 2 ^ 64)
    (c : ActiveChecksum) (hc : Checksum.validate_page buf = pure (some c))
    (ht : TornRewrite buf buf' c.len.toNat c.slot)
    (hother : ¬ SlotVerifies buf' (otherSlot c.slot)) (w : World) :
    wp (Checksum.validate_page buf') { ok := fun res w' => w' = w ∧ res = some c } w := by
  have hres : pageResult buf = some c := by
    rw [Checksum.validate_page_eq buf hsz] at hc; exact pure_inj hc
  rw [Checksum.validate_page_eq buf' (by rw [ht.1]; exact hsz), wp_pure]
  exact ⟨rfl, pageResult_torn_exact buf buf' c hres ht hother⟩

/-! ## `other_slot_is_inert` -/

/-- What `other_slot_is_inert` returns: the slot not holding `a` is all zero, or it verifies
with a length at most `a`'s. -/
def inertB (buf : Array U8) (a : ActiveChecksum) : Bool :=
  decide (slotOf (footer buf) (otherSlot a.slot) = (0, 0)) ||
    match checkSlot (footer buf) (otherSlot a.slot) buf (buf.size - 12) with
    | some c => decide (c.len.toNat ≤ a.len.toNat)
    | none => false

theorem Checksum.other_slot_is_inert_eq (buf : Array U8) (a : ActiveChecksum)
    (hsz : buf.size < 2 ^ 64) (h12 : 12 ≤ buf.size) :
    Checksum.other_slot_is_inert buf a = pure (inertB buf a) := by
  have hlen := toInt_raw_len buf hsz
  have h12' : RInt.toInt (12 : Usize) = 12 := by simp
  have hin : RInt.InRange Usize ((buf.size : Int) - 12) := by
    simp [RInt.InRange]; omega
  have hsub : Usize.sub (core.slice.raw_len buf) 12 =
      pure (RInt.ofInt ((buf.size : Int) - 12)) := by
    simp only [Usize.sub, RInt.sub, RInt.check, hlen, h12', hin, ite_true]
  have hcs : (RInt.ofInt ((buf.size : Int) - 12) : Usize).val.toNat = buf.size - 12 := by
    have := RInt.toInt_ofInt_of_inRange hin
    rw [toInt_Usize] at this
    omega
  have hb : (buf.extract (buf.size - 12) buf.size).size = 12 := by simp; omega
  have hread : ∀ b : Array U8, b.size = 12 →
      commonware_codec.extensions.ReadExt.read (Self := Checksum)
        (commonware_codec.buf.Copying.mk b) =
      pure (.Ok (decodeRecord b), commonware_codec.buf.Copying.mk (b.extract 12 b.size)) :=
    fun b hb => Checksum.readExt_eq b (by omega) (by omega)
  simp only [Checksum.other_slot_is_inert, core.slice.Slice.len, pure_bind, hsub,
    core.ops.index.Index.index, hcs, show buf.size - 12 ≤ buf.size by omega, ite_true,
    hread _ hb, core.result.Result.expect, Slot.other_eq, Checksum.get_slot_eq,
    Checksum.validate_slot_eq _ _ buf _ (show _ ≤ buf.size by rw [hcs]; omega)]
  have eq16 : ∀ x y : U16, core.cmp.PartialEq.eq x y = pure (x == y) := fun _ _ => rfl
  have eq32 : ∀ x y : U32, core.cmp.PartialEq.eq x y = pure (x == y) := fun _ _ => rfl
  simp only [core.cmp.PartialEq.eq, eq16, eq32, pure_bind, inertB, footer,
    core.option.Option.is_some_and, Checksum.other_slot_is_inert.closure_0, U16.le, RInt.le,
    toInt_U16, bind_pure]
  cases checkSlot (decodeRecord (buf.extract (buf.size - 12) buf.size)) (otherSlot a.slot) buf
      (buf.size - 12) <;>
    by_cases hl : (slotOf (decodeRecord (buf.extract (buf.size - 12) buf.size))
      (otherSlot a.slot)).1 = 0 <;>
    by_cases hk : (slotOf (decodeRecord (buf.extract (buf.size - 12) buf.size))
      (otherSlot a.slot)).2 = 0 <;>
    simp [hl, hk, Prod.ext_iff]

theorem inertB_iff (buf : Array U8) (a : ActiveChecksum) (h12 : 12 ≤ buf.size) :
    inertB buf a = true ↔
      (slotOf (footer buf) (otherSlot a.slot) = (0, 0) ∨
        (SlotVerifies buf (otherSlot a.slot) ∧
          (slotOf (footer buf) (otherSlot a.slot)).1.toNat ≤ a.len.toNat)) := by
  have hv := slotVerifies_iff buf (otherSlot a.slot) h12
  unfold inertB
  rw [Bool.or_eq_true, decide_eq_true_iff]
  apply or_congr Iff.rfl
  split
  · rename_i c hc
    obtain ⟨rfl, _⟩ := (checkSlot_some_iff _ _ _ _ _).mp hc
    simp only [decide_eq_true_eq]
    exact ⟨fun h => ⟨hv.mpr (by rw [hc]; exact Option.some_ne_none _), h⟩, fun h => h.2⟩
  · rename_i hc
    simp only [Bool.false_eq_true, false_iff, not_and]
    intro h; exact absurd hc (hv.mp h)

/-- `other_slot_is_inert` panics on a buffer shorter than the 12 byte record. Otherwise it
returns true exactly when the slot not holding `a` is all zero, or verifies with a length at
most `a`'s, so that its CRC covers a prefix of the bytes `a` covers. -/
theorem Checksum.other_slot_is_inert_spec (buf : Array U8) (a : ActiveChecksum)
    (hsz : buf.size < 2 ^ 64) (w : World) :
    wp (Checksum.other_slot_is_inert buf a)
      { ok := fun b w' => w' = w ∧ 12 ≤ buf.size ∧
          (b = true ↔ (slotOf (footer buf) (otherSlot a.slot) = (0, 0) ∨
            (SlotVerifies buf (otherSlot a.slot) ∧
              (slotOf (footer buf) (otherSlot a.slot)).1.toNat ≤ a.len.toNat)))
        panic := buf.size < 12 } w := by
  by_cases h12 : 12 ≤ buf.size
  · rw [Checksum.other_slot_is_inert_eq buf a hsz h12, wp_pure]
    exact ⟨rfl, h12, inertB_iff buf a h12⟩
  · have hlen := toInt_raw_len buf hsz
    have hout : ¬ RInt.InRange Usize ((buf.size : Int) - RInt.toInt (12 : Usize)) := by
      simp [RInt.InRange]; omega
    simp only [Checksum.other_slot_is_inert, core.slice.Slice.len, pure_bind, Usize.sub,
      RInt.sub, RInt.check, hlen, hout, ite_false, wp_bind, wp_panic, Post.bind_panic]
    omega

end Commonware.Proofs.Paged
