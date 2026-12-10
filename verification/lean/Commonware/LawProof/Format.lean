import Commonware.LawProof.Vocab

/-!
# The descriptor format over the generated `owner.rs`

An `IoBufMut` that owns its block alone keeps the layout in its owner word, packed by
`Format::pack` of `FORMAT_64`. `Rep` (`Core/RawRep.lean`) reads such a word through `unpack64`.
This file proves that the generated `Format::unpack` computes `unpack64`, so a release
recovers the layout and base that `Rep` names.

```text
 bit   0      1 ..= 6         7 ..= 23     24 ..= 63
       tag    log2 align      tail         size
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The 64-bit format of the generated code. -/
abbrev F64 : Format := ⟨6, 17, 40⟩

theorem tail_shift_eq : Format.tail_shift F64 = pure 7 := by
  simp [Format.tail_shift, RInt.add, RInt.check, RInt.InRange]; rfl

theorem size_shift_eq : Format.size_shift F64 = pure 24 := by
  simp [Format.size_shift, tail_shift_eq, RInt.add, RInt.check, RInt.InRange]; rfl

theorem tail_mask_eq : Format.tail_mask F64 = pure 16777088 := by
  simp [Format.tail_mask, tail_shift_eq, RInt.shl, RInt.sub, RInt.check, RInt.InRange, massert]
  rfl

theorem toInt_u64 (x : UInt64) : RInt.toInt x = (x.toNat : Int) := rfl
theorem toInt_u32 (x : UInt32) : RInt.toInt x = (x.toNat : Int) := rfl
theorem toInt_usize (x : Usize) : RInt.toInt x = (x.val.toNat : Int) := rfl

theorem ofInt_u64 (n : Nat) : (RInt.ofInt (n : Int) : UInt64) = UInt64.ofNat n := by
  apply UInt64.toNat_inj.mp
  show (UInt64.ofInt n).toNat = _
  simp [UInt64.ofInt, UInt64.toNat_ofNat']
  omega

theorem toNat_ofInt_nat (n : Nat) : UInt64.toNat (RInt.ofInt (n : Int)) = n % 2 ^ 64 := by
  rw [ofInt_u64]; exact UInt64.toNat_ofNat'

theorem and_63 (x : Nat) : x &&& 63 = x % 64 := Nat.and_two_pow_sub_one_eq_mod x 6

theorem and_tail (x : Nat) : (x &&& 16777088) / 128 = x / 128 % 131072 := by
  have h1 : (x &&& 16777088) / 128 = (x &&& 16777088) >>> 7 := (Nat.shiftRight_eq_div_pow _ 7).symm
  rw [h1, Nat.shiftRight_and_distrib, Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
  exact Nat.and_two_pow_sub_one_eq_mod _ 17

theorem ofInt_usize (n : Nat) : (RInt.ofInt (n : Int) : Usize) = ⟨UInt64.ofNat n⟩ := by
  show (⟨RInt.ofInt (n : Int)⟩ : Usize) = _
  rw [ofInt_u64]

theorem c63 :
    UInt64.toNat (RInt.ofInt (↑(UInt64.toNat (RInt.ofInt 64 : UInt64)) - 1) : UInt64) = 63 :=
  rfl

/-- The fields of a descriptor word as `Rep` reads them, as `usize` values. -/
def fieldsOf (n : Nat) : Fields :=
  ⟨⟨UInt64.ofNat (unpack64 n).size⟩, ⟨UInt64.ofNat (unpack64 n).align⟩,
    ⟨UInt64.ofNat (unpack64 n).tail⟩⟩

/--
(P) The generated `Format::unpack` of `FORMAT_64` computes `unpack64`.
Premises: none.
Outcomes: ok with the fields. No panic (every shift amount is a constant below 64), UB, crash
or divergence.
-/
theorem unpack_eq (u : UInt64) : Format.unpack F64 u = pure (fieldsOf u.toNat) := by
  unfold Format.unpack
  simp only [size_shift_eq, tail_mask_eq, tail_shift_eq, pure_bind, massert, U64.shr, U64.shl,
    U64.sub, Usize.shl, RInt.shr, RInt.shl, RInt.sub, RInt.check, toInt_u64, toInt_u32,
    toInt_usize, U64.and, U64.toUsize, RInt.cast]
  simp (config := { decide := true }) [RInt.bits, RInt.lt, toInt_u64]
  have hu := u.toNat_lt
  have e1 : ((u.toNat : Int) / 2) = ((u.toNat / 2 : Nat) : Int) := by omega
  have e2 : ((u.toNat : Int) / 16777216) = ((u.toNat / 16777216 : Nat) : Int) := by omega
  have e3 : ((u.toNat &&& 16777088 : Nat) : Int) / 128
      = (((u.toNat &&& 16777088) / 128 : Nat) : Int) := by omega
  simp only [e1, e2, e3, toNat_ofInt_nat, and_tail, c63]
  have m1 : u.toNat / 2 % 2 ^ 64 = u.toNat / 2 := Nat.mod_eq_of_lt (by omega)
  have m2 : u.toNat / 16777216 % 2 ^ 64 = u.toNat / 16777216 := Nat.mod_eq_of_lt (by omega)
  have m3 : u.toNat / 128 % 131072 % 2 ^ 64 = u.toNat / 128 % 131072 := Nat.mod_eq_of_lt (by omega)
  have h64 : ((u.toNat / 2 % 64 : Nat) : Int) < 64 := by omega
  have one : (Usize.val 1).toNat = 1 := rfl
  simp only [m1, m2, m3, and_63, h64, ite_true, one, pure_bind]
  have e4 : ((1 : Nat) : Int) * 2 ^ (u.toNat / 2 % 64)
      = ((2 ^ (u.toNat / 2 % 64) : Nat) : Int) := by
    simp
  rw [e4]
  simp only [ofInt_usize]
  rfl

/-- `Descriptor::fields` of the word `u` unpacks it with `FORMAT_64`. -/
theorem fields_eq (u : UInt64) : Descriptor.fields ⟨⟨u⟩⟩ = pure (fieldsOf u.toNat) := by
  unfold Descriptor.fields FORMAT FORMAT_64
  have hc : (Usize.toU64 ⟨u⟩ : U64) = u := by
    apply UInt64.toNat_inj.mp
    show UInt64.toNat (RInt.ofInt (u.toNat : Int)) = _
    rw [toNat_ofInt_nat]; exact Nat.mod_eq_of_lt u.toNat_lt
  simp only [hc, pure_bind]
  exact unpack_eq u

end Commonware.LawProof
