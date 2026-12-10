import Commonware.Proofs.JournalRealClauses
import Commonware.Proofs.PagedValidate

/-!
# The page check of the journal interface is the check of the generated paged code

`CrcOf` of the journal interface (`Interface/JournalSpec.lean`) says that a disk passes the
check of a reopen. Its page member, `SlotCrc`, is written from the documented format of a
page (paged/mod.rs). This file shows that it is the check that the generated
`Checksum::validate_page` makes: a slot verifies by `SlotCrc` exactly when it verifies by
`SlotVerifies`, the meaning of `Checksum::validate_slot` (`Proofs/PagedValidate.lean`), and a
physical page passes `SlotCrc` in some slot exactly when `validate_page` returns a checksum.

The checkpoint member of `CrcOf` is `CrcEnds` of the interface of `Metadata`, the check of a
copy (`Verifies`). Every exception of the generated `Journal::init` (`InitTorn`) passes it: a
stopped reset of a copy that fails validation leaves a prefix that verifies, and a torn image of
the commit of `finish_clear` or of `repair_to` collides in its target copy, which verifies
(`initTorn_crc`). So the bound `Spec.open_torn_crc` holds of the exception of the generated open.

```text
 SlotCrc pg j                       SlotVerifies pg s                 slot j = slotIndex s
 12 <= size                         12 <= size
 0 < slotLen pg j                   0 < len of slot s of footer pg    footer = the last 12
 slotLen pg j <= size - 12          len <= size - 12                  bytes, decoded
 crc32 (first slotLen bytes)        crc32 (first len bytes)           big-endian
   = slotSum pg j                     = crc of slot s
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Proofs.Paged
open commonware_runtime.utils.buffer.paged

/-- The big-endian value of `n` bytes is below `256 ^ n`. -/
theorem beValue_lt (b : Bytes) : Std.beValue b < 256 ^ b.size := by
  unfold Std.beValue
  refine Array.foldl_induction (fun i acc => acc < 256 ^ i) (by simp) fun i acc hacc => ?_
  have hb : (b[i.1]'i.2).toNat < 256 := (b[i.1]'i.2).toNat_lt
  have h1 : acc + 1 ≤ 256 ^ i.1 := hacc
  have h2 := Nat.mul_le_mul_right 256 h1
  show acc * 256 + (b[i.1]'i.2).toNat < 256 ^ (i.1 + 1)
  rw [Nat.pow_succ]
  omega

/-- The length a slot of a decoded record holds is the big-endian value of its two bytes. -/
theorem len_toNat (r : Bytes) (hr : r.size = 12) (j : Nat) (hj : j < 2) :
    (UInt16.ofNat (Std.beValue (r.extract (6 * j) (6 * j + 2)))).toNat =
      Std.beValue (r.extract (6 * j) (6 * j + 2)) := by
  have h := beValue_lt (r.extract (6 * j) (6 * j + 2))
  have hs : (r.extract (6 * j) (6 * j + 2)).size = 2 := by simp [hr]; omega
  rw [hs] at h
  rw [UInt16.toNat_ofNat']
  exact Nat.mod_eq_of_lt (by simpa using h)

/-- Slot `s` of a physical page verifies by the documented format (`SlotCrc`) exactly when it
verifies by the check of `Checksum::validate_slot` (`SlotVerifies`). -/
theorem slotCrc_iff (pg : Bytes) (s : Slot) : SlotCrc pg (slotIndex s) ↔ SlotVerifies pg s := by
  by_cases h12 : 12 ≤ pg.size
  · have hr : (pg.extract (pg.size - 12) pg.size).size = 12 := by simp; omega
    have h0 := len_toNat _ hr 0 (by decide)
    have h1 := len_toNat _ hr 1 (by decide)
    simp only [Nat.reduceMul, Nat.reduceAdd] at h0 h1
    cases s
    · simp only [SlotCrc, SlotVerifies, slotLen, slotSum, slotIndex, slotOf, footer,
        decodeRecord, Nat.reduceMul, Nat.reduceAdd, h0]
      exact ⟨fun ⟨a, b, c, d⟩ => ⟨a, b, c, d.symm⟩, fun ⟨a, b, c, d⟩ => ⟨a, b, c, d.symm⟩⟩
    · simp only [SlotCrc, SlotVerifies, slotLen, slotSum, slotIndex, slotOf, footer,
        decodeRecord, Nat.reduceMul, Nat.reduceAdd, h1]
      exact ⟨fun ⟨a, b, c, d⟩ => ⟨a, b, c, d.symm⟩, fun ⟨a, b, c, d⟩ => ⟨a, b, c, d.symm⟩⟩
  · exact ⟨fun h => absurd h.1 h12, fun h => absurd h.1 h12⟩

/-- A physical page passes the page check of `CrcOf` in some slot exactly when the generated
`Checksum::validate_page` returns a checksum for it: `validate_page` computes `pageResult`
(`Checksum.validate_page_eq`), and `pageResult` returns one exactly when a slot verifies. -/
theorem slotCrc_iff_validate (pg : Bytes) (hsz : pg.size < 2 ^ 64) :
    Checksum.validate_page pg = pure (pageResult pg) ∧
      ((pageResult pg).isSome ↔ ∃ j, j < 2 ∧ SlotCrc pg j) := by
  refine ⟨Checksum.validate_page_eq pg hsz, ?_⟩
  constructor
  · intro h
    cases hp : pageResult pg with
    | none => rw [hp] at h; cases h
    | some c =>
      refine ⟨slotIndex c.slot, by cases c.slot <;> decide, ?_⟩
      exact (slotCrc_iff pg c.slot).mpr (pageResult_sound pg c hp).1
  · rintro ⟨j, hj, h⟩
    cases hp : pageResult pg with
    | some c => rfl
    | none =>
      have hn := (pageResult_none_iff pg).mp hp
      have hj' : j = 0 ∨ j = 1 := by omega
      rcases hj' with rfl | rfl
      · exact absurd ((slotCrc_iff pg .First).mp h) (hn .First)
      · exact absurd ((slotCrc_iff pg .Second).mp h) (hn .Second)

/-- The big-endian value of bytes that are all zero is 0. -/
theorem beValue_zeros (b : Bytes) (h : ∀ (i : Nat) (hi : i < b.size), b[i] = 0) :
    Std.beValue b = 0 := by
  unfold Std.beValue
  exact Array.foldl_induction (fun _ acc => acc = 0) rfl fun i acc hacc => by
    simp [hacc, h i.1 i.2]

/-- No slot of a page of zeros verifies: its length is 0. -/
theorem not_slotCrc_zeros (pg : Bytes) (h : ∀ (i : Nat) (hi : i < pg.size), pg[i] = 0)
    (j : Nat) : ¬ SlotCrc pg j := by
  rintro ⟨-, hl, -⟩
  unfold slotLen at hl
  rw [beValue_zeros _ fun i hi => by simp only [Array.getElem_extract]; apply h] at hl
  exact Nat.lt_irrefl 0 hl

/-- The CRC-32C of no byte is 0. -/
theorem crc32_empty : Std.crc32 #[] = 0 := by decide

/-- Why `SlotCrc` asks a length that is not zero: on a page of zeros, which unwritten storage
reads as, every slot holds length 0 and CRC 0, and the CRC-32C of the first 0 bytes is 0. So
the CRC equation alone accepts such a page, and `Checksum::validate_slot` rejects it by its
length only. -/
theorem zero_slot_sum (pg : Bytes) (h : ∀ (i : Nat) (hi : i < pg.size), pg[i] = 0) (j : Nat) :
    UInt32.ofNat (slotSum pg j) = Std.crc32 (pg.extract 0 (slotLen pg j)) := by
  have hz : ∀ a b, Std.beValue ((pg.extract (pg.size - 12) pg.size).extract a b) = 0 :=
    fun a b => beValue_zeros _ fun i hi => by
      simp only [Array.getElem_extract]
      apply h
  simp only [slotSum, slotLen, hz, Array.extract_zero, crc32_empty]
  rfl

/-! ## The exceptions of the generated open pass the check of a reopen -/

open Commonware.Proofs.Metadata.Real (copyBytes copiesView copyIn_copiesView Verifies tgt_lt_two
  nameOf)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg TornView InitTorn)

/-- A copy of the checkpoint store that verifies passes the check of a reopen of its blob. -/
theorem crcEnds_of_verifies {d : Disk} {part : String} {i : Nat} (hi : i < 2)
    (h : Verifies (copyBytes d part i)) :
    ∃ n ∈ Metadata.blobNames, Metadata.CrcEnds (Metadata.blobBytes d part n) :=
  ⟨nameOf i, Interface.Metadata.Real.nameOf_mem_blobNames hi, h⟩

/-- A torn image of a commit of the checkpoint store passes the check of a reopen: its target
copy verifies. -/
theorem tornView_crc {s : Commonware.Proofs.Metadata.Real.Store} {w : World} {part : String}
    {d : Disk} (h : TornView s w (copiesView part d)) :
    ∃ n ∈ Metadata.blobNames, Metadata.CrcEnds (Metadata.blobBytes d part n) := by
  have hv := h.1.verifies
  rw [copyIn_copiesView (tgt_lt_two _)] at hv
  exact crcEnds_of_verifies (tgt_lt_two _) hv

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-- The exception of the generated `Journal::init` passes the check of a reopen. `InitTorn`: a
stopped reset of a copy that fails validation, or a torn image of the commit of `finish_clear`
or of `repair_to`, whose copy verifies. In each a copy of the checkpoint verifies. -/
theorem initTorn_crc
    {n : Nat} {home : commonware_storage.metadata.Config Unit} {ctx : Storage}
    {cfg : JCfg} {w : World} {d : Disk}
    (h : InitTorn (A := A) n home ctx cfg w (copiesView home.partition d)) :
    ∃ m ∈ Metadata.blobNames, Metadata.CrcEnds (Metadata.blobBytes d home.partition m) := by
  rcases h with ⟨d0, d', -, ⟨i, hi, -, k, -, -, -, hv, -⟩, hc⟩ | ⟨-, cp, w₁, -, -, -, t, -, ht⟩ |
    ⟨-, cp, w₁, r, w₂, -, -, -, -, -, ht⟩
  · have he : copyBytes d' home.partition i = copyBytes d home.partition i := by
      rw [← copyIn_copiesView hi, ← copyIn_copiesView hi, hc]
    rw [he] at hv
    exact crcEnds_of_verifies hi hv
  · exact tornView_crc ht
  · exact tornView_crc ht

open Commonware.Proofs.FixedJournal.R3Pub (homeOf)

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- The exception of the open of the generated journal with configuration `cfg` from world `w`:
`InitTorn` at the checkpoint of `{p}-metadata`, with room for four commits, on the copies of
disk `d`, for some context. `init_keepsS` (`JournalRealScope.lean`) bounds every crash state of
the open by it. -/
def RealOpenTorn
    (cfg : JCfg) (w : World) (d : Disk) : Prop :=
  ∃ ctx : Storage, InitTorn (A := A) 4 (homeOf cfg.partition) ctx cfg w
    (copiesView (homeOf cfg.partition).partition d)

/-- The bound `Spec.open_torn_crc` at the generated journal: the exception of its open passes the
check of a reopen, a copy of the checkpoint in `{p}-metadata` verifies (`initTorn_crc`). -/
theorem open_torn_crc_clause
    (cfg : JCfg) (w : World) (d : Disk)
    (h : RealOpenTorn (A := A) cfg w d) : CrcOf (realOps (A := A)) cfg d := by
  obtain ⟨ctx, ht⟩ := h
  exact ⟨_, rfl, .inl (initTorn_crc ht)⟩

end Commonware.Proofs.Interface.Journal.Real
