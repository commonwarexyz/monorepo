import Commonware.Proofs.PagedValidate

/-!
# The hypotheses of the paged buffer theorems are satisfiable

Each example instantiates the hypotheses of a headline theorem, so none of them is vacuous.
The page used below holds one payload byte, protected by the first slot, with the second slot
zero. Its CRC is `crc32` of that byte, whatever value the uninterpreted `crc32` takes.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.Paged

open Commonware
open commonware_runtime.utils.buffer.paged

/-- `page_size` accepts 4096, the default blob page size. -/
example : PhysicalSizeOk 4096 := ⟨⟨12, by decide⟩, by decide, by decide⟩

/-- `page_size` rejects 12, which leaves no logical page. -/
example : ¬ PhysicalSizeOk 12 := fun h => by have := h.2.1; simp at this

/-- The record of the example page. -/
def exRecord : Checksum := ⟨1, Std.crc32 #[1], 0, 0⟩

/-- A 13 byte physical page: the payload byte 1, then `exRecord`. -/
def exPage : Array U8 := #[1] ++ recordBytes exRecord

/-- The checksum `validate_page` returns for `exPage`. -/
def exChecksum : ActiveChecksum := ⟨.First, 1, Std.crc32 #[1]⟩

theorem exPage_size : exPage.size = 13 := by simp [exPage]

theorem exPage_footer : footer exPage = exRecord := by
  simp [footer, exPage, Array.extract_append, Array.extract_eq_empty_of_le,
    Array.extract_eq_self_of_le, decodeRecord_recordBytes]

theorem exPage_prefix : exPage.extract 0 1 = #[1] := by
  simp [exPage, Array.extract_append, Array.extract_eq_empty_of_le]

theorem exPage_result : pageResult exPage = some exChecksum := by
  simp [pageResult, exPage_size, exPage_footer, authSlot, exRecord, checkSlot, slotOf,
    exPage_prefix, exChecksum]

/-- The premise of `validate_page_torn` and `validate_page_torn_exact`. -/
theorem exPage_validates : Checksum.validate_page exPage = pure (some exChecksum) := by
  rw [Checksum.validate_page_eq exPage (by rw [exPage_size]; decide), exPage_result]

/-- Leaving the page as it is is a torn rewrite. -/
theorem tornRewrite_refl (buf : Array U8) (L : Nat) (s : Slot) : TornRewrite buf buf L s :=
  ⟨rfl, fun _ h => absurd rfl h⟩

/-- The other slot of the example page has length 0, so it does not verify. -/
theorem exPage_other_inert : ¬ SlotVerifies exPage (otherSlot exChecksum.slot) := by
  intro h
  have := h.2.1
  simp [exPage_footer, exChecksum, otherSlot, slotOf, exRecord] at this

/-- Every premise of `validate_page_torn_exact` holds at once. -/
example (w : World) :
    wp (Checksum.validate_page exPage)
      { ok := fun res w' => w' = w ∧ res = some exChecksum } w :=
  Checksum.validate_page_torn_exact exPage exPage (by rw [exPage_size]; decide) exChecksum
    exPage_validates (tornRewrite_refl _ _ _) exPage_other_inert w

/-- A real torn rewrite: byte 7, the first length byte of the second slot, set to 5. -/
theorem exPage_torn :
    TornRewrite exPage (exPage.set! 7 5) exChecksum.len.toNat exChecksum.slot := by
  refine ⟨by simp, fun i h => Or.inr ?_⟩
  by_cases hi : i = 7
  · subst hi; simp [InSlot, exPage_size, exChecksum, otherSlot, slotIndex]
  · exact absurd (by simp [Array.set!, Array.getElem?_setIfInBounds_ne (Ne.symm hi)]) h

example (w : World) :
    wp (Checksum.validate_page (exPage.set! 7 5))
      { ok := fun res w' => w' = w ∧ ∃ c', res = some c' ∧
          (c' = exChecksum ∨ (c'.slot = otherSlot exChecksum.slot ∧
            SlotVerifies (exPage.set! 7 5) c'.slot ∧
            slotOf (footer (exPage.set! 7 5)) c'.slot = (c'.len, c'.crc))) } w :=
  Checksum.validate_page_torn exPage _ (by rw [exPage_size]; decide) exChecksum
    exPage_validates exPage_torn w

/-- The premises of `validate_slot_spec`, `validate_page_spec` and `other_slot_is_inert_spec`
hold for the example page. -/
example : (⟨0⟩ : Usize).val.toNat ≤ exPage.size ∧ exPage.size < 2 ^ 64 := by
  rw [exPage_size]; decide

end Commonware.Proofs.Paged
