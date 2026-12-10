import Commonware.Proofs.MetadataRealExamples
import Commonware.Proofs.PagedCodec

/-!
# The checksum as a parameter

`Verifies` and `TornFree` are stated with `Commonware.Std.crc32`, the CRC-32C of the Rust.
Here the checksum function is a parameter (`VerifiesWith`, `TornFreeWith`), with the byte
lemmas of a torn image that do not depend on it.

```text
 torn image t     | t[0] ... t[p-1] | t[p] t[p+1] t[p+2] t[p+3] |    p = size - 4
                    body (bodyOf)       stored checksum (sumOf)
 each t[i] is old[i], new[i] or 0 (torn_byte)
```

`MetadataRealCollisionAffine.lean` uses them: the proviso fails for every affine checksum on a
commit that changes 34 or more body bytes, and holds for every checksum when the bodies differ
in at most one byte.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware.Runtime
open Commonware.Std (beValue beBytes crc32)

/-- `Verifies` with the checksum function a parameter. -/
def VerifiesWith (crc : Bytes → UInt32) (b : Bytes) : Prop :=
  12 ≤ b.size ∧
    UInt32.ofNat (beValue (b.extract (b.size - 4) b.size)) = crc (b.extract 0 (b.size - 4))

/-- `TornFree` with the checksum function a parameter. -/
def TornFreeWith (crc : Bytes → UInt32) (old new : Bytes) : Prop :=
  ∀ t, crashContents old (commitLog old new) t → VerifiesWith crc t → t = old ∨ t = new

theorem verifies_iff (b : Bytes) : Verifies b ↔ VerifiesWith crc32 b := Iff.rfl

theorem tornFree_iff (old new : Bytes) : TornFree old new ↔ TornFreeWith crc32 old new :=
  Iff.rfl

/-- Every byte of a torn image of a commit is the byte of the old copy, of the new copy, or
zero. -/
theorem torn_byte {old new t : Bytes} (h : crashContents old (commitLog old new) t) (p : Nat) :
    t.getD p 0 = old.getD p 0 ∨ t.getD p 0 = new.getD p 0 ∨ t.getD p 0 = 0 := by
  have hw : ∀ c, crashContents old [.write 0 new false] c →
      c.getD p 0 = old.getD p 0 ∨ c.getD p 0 = new.getD p 0 := by
    intro c hc
    obtain ⟨keep, tail, rfl⟩ := (crashContents_unsynced_write old 0 new c).mp hc
    rw [getD_writeMasked]
    split
    · exact .inr (by simp)
    · exact .inl rfl
  unfold commitLog at h
  split at h
  · have h' : crashContents old ([.write 0 new false] ++ [.resize new.size]) t := h
    obtain ⟨c, hc, hr⟩ := (crashContents_append _ _ _ t).mp h'
    obtain ⟨r, _, _, rfl⟩ := (crashContents_resize c new.size _).mp hr
    rw [getD_applyResize]
    split
    · rcases hw c hc with e | e
      · exact .inl e
      · exact .inr (.inl e)
    · exact .inr (.inr rfl)
  · rcases hw t h with e | e
    · exact .inl e
    · exact .inr (.inl e)

/-- The bytes a checksum covers. -/
def bodyOf (b : Bytes) : Bytes := b.extract 0 (b.size - 4)

/-- The stored checksum. -/
def sumOf (b : Bytes) : UInt32 := UInt32.ofNat (beValue (b.extract (b.size - 4) b.size))

theorem size_bodyOf (b : Bytes) : (bodyOf b).size = b.size - 4 := by
  simp [bodyOf]

theorem size_trailer {b : Bytes} (h : 4 ≤ b.size) : (b.extract (b.size - 4) b.size).size = 4 := by
  simp only [Array.size_extract]
  omega

/-- The stored checksum determines the four bytes that hold it. -/
theorem trailer_eq {b : Bytes} (h : 4 ≤ b.size) :
    b.extract (b.size - 4) b.size = beBytes 4 (sumOf b).toNat :=
  (Commonware.Proofs.Paged.beBytes_beValue4 _ (size_trailer h)).symm

theorem body_append (b : Bytes) : bodyOf b ++ b.extract (b.size - 4) b.size = b := by
  simp [bodyOf, Array.extract_append_extract]

/-- Two images of at least 12 bytes with the same body and the same stored checksum agree. -/
theorem eq_of_parts {a b : Bytes} (ha : 12 ≤ a.size) (hb : bodyOf a = bodyOf b)
    (hs : sumOf a = sumOf b) : a = b := by
  have hsz := congrArg Array.size hb
  rw [size_bodyOf, size_bodyOf] at hsz
  have hab : a.size = b.size := by omega
  rw [← body_append a, ← body_append b, hb, trailer_eq (by omega), trailer_eq (by omega), hs]

end Commonware.Proofs.Metadata.Real
