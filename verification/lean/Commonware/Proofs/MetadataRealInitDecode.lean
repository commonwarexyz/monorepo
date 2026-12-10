import Commonware.Proofs.MetadataRealInit
import Commonware.Proofs.MetadataRealVarint
import Commonware.Glue.ReadLaws
import Commonware.Std.FormatterCodec

/-!
# One round of the decode loop of `load`

```text
 bytes   | version | entry | entry | ... | crc |
         0         8       c       c + 17      ci        ci = size - 4

 round at c < ci      key    Copying(bytes[c .. ci])        eight bytes
                      value  Copying(bytes[c + 8 .. ci])    the byte 8, then eight bytes
```

`read_key` (`MetadataRealCodecCalls.lean`) and `read_value` (`MetadataRealVarint.lean`) say
when the two reads of the generated codec succeed. `decBody_step` says that `decBody` on
`bytes[c .. ci]` does the same: it takes the entry when both reads succeed and goes on at
`c + 17`, and it fails when one of them fails.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std (beBytes beValue crc32)
open commonware_codec.buf (Copying)
open commonware_storage.metadata.storage (Inner)

/-- `decBody` at position `c` of a body that ends at `ci`: one round of the loop. -/
theorem decBody_step (bytes : Bytes) (c ci : Nat) (hc : c < ci) (hci : ci ≤ bytes.size) :
    decBody (bytes.extract c ci) =
      if 8 ≤ (bytes.extract c ci).size ∧ 9 ≤ (bytes.extract (c + 8) ci).size ∧
          (bytes.extract (c + 8) ci).getD 0 0 = 8 then
        (decBody (bytes.extract (c + 17) ci)).map fun rest =>
          (keyOf (bytes.extract c ci), valOf (bytes.extract (c + 8) ci)) :: rest
      else none := by
  have hs : (bytes.extract c ci).size = ci - c := by rw [Array.size_extract]; omega
  have hs2 : (bytes.extract (c + 8) ci).size = ci - (c + 8) := by rw [Array.size_extract]; omega
  rw [decBody, ite_eq_right (by rw [hs]; omega)]
  by_cases h17 : 17 ≤ ci - c
  · have hg : (bytes.extract c ci).getD 8 0 = (bytes.extract (c + 8) ci).getD 0 0 := by
      simp only [Array.getD_eq_getD_getElem?, Array.getElem?_extract]
      rw [ite_eq_left (by omega), ite_eq_left (by omega)]
    by_cases h8 : (bytes.extract (c + 8) ci).getD 0 0 = 8
    · rw [dite_eq_left ⟨by rw [hs]; exact h17, by rw [hg]; exact h8⟩,
        ite_eq_left ⟨by rw [hs]; omega, by rw [hs2]; omega, h8⟩]
      have e1 : (bytes.extract c ci).extract 17 (bytes.extract c ci).size =
          bytes.extract (c + 17) ci := by
        have m0 : min (c + (ci - c)) ci = ci := by omega
        simp only [Array.extract_extract, hs, m0]
      have e2 : entryAt (bytes.extract c ci) =
          (keyOf (bytes.extract c ci), valOf (bytes.extract (c + 8) ci)) := by
        unfold entryAt keyOf valOf
        rw [Array.extract_extract, Array.extract_extract, Array.extract_extract]
      rw [e1, e2]
    · rw [dite_eq_right (fun h => h8 (by rw [← hg]; exact h.2)),
        ite_eq_right (fun h => h8 h.2.2)]
  · rw [dite_eq_right (fun h => h17 (by rw [← hs]; exact h.1)),
      ite_eq_right (fun h => h17 (by rw [hs2] at h; omega))]

/-! ## The other pure calls of `load` -/

theorem read_dont_cache : commonware_runtime.ReadOptions.DONT_CACHE = pure ⟨1⟩ := by
  unfold commonware_runtime.ReadOptions.DONT_CACHE
  rfl

theorem from_runtime (e : commonware_runtime.Error) :
    commonware_storage.metadata.Error.From_commonware_runtime_Error.from e =
      pure (.Runtime e) := rfl

theorem usize_add_8_4 : Usize.add 8 4 = pure 12 := by rfl

theorem usize_add_nat {a c : Nat} (y : Usize) (hy : RInt.toInt y = c) (h : a + c < 2 ^ 64) :
    Usize.add ⟨a.toUInt64⟩ y = pure ⟨(a + c).toUInt64⟩ := by
  show RInt.check (RInt.toInt (⟨a.toUInt64⟩ : Usize) + RInt.toInt y) = _
  rw [usize_toInt (by omega), hy]
  have hr : RInt.InRange Usize ((a : Int) + c) := by
    simp only [RInt.inRange_iff, RInt.minVal_Usize, RInt.maxVal_Usize]; omega
  unfold RInt.check
  rw [ite_eq_left hr]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr, usize_toInt h]
  omega

theorem usize_sub_nat {a c : Nat} (y : Usize) (hy : RInt.toInt y = c) (h : c ≤ a)
    (ha : a < 2 ^ 64) : Usize.sub ⟨a.toUInt64⟩ y = pure ⟨(a - c).toUInt64⟩ := by
  show RInt.check (RInt.toInt (⟨a.toUInt64⟩ : Usize) - RInt.toInt y) = _
  rw [usize_toInt ha, hy]
  have hr : RInt.InRange Usize ((a : Int) - c) := by
    simp only [RInt.inRange_iff, RInt.minVal_Usize, RInt.maxVal_Usize]; omega
  unfold RInt.check
  rw [ite_eq_left hr]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr, usize_toInt (by omega)]
  omega

/-- The closure `corrupt` of `load` turns a codec error into `Error::Corruption`. -/
theorem corrupt_pure (e : commonware_codec.error.Error) :
    ∃ msg, Inner.load.closure_0.closure_0 (E := Storage) (K := U64) (V := V64) e =
      pure (.Corruption msg) := by
  unfold Inner.load.closure_0.closure_0
  simp only [core.fmt.rt.Argument.new_display, core.fmt.Arguments.new, pure_bind,
    core.hint.must_use]
  rw [Commonware.Std.Fmt.format_codecError]
  case h => rfl
  simp only [pure_bind]
  exact ⟨_, rfl⟩

end Commonware.Proofs.Metadata.Real
