import Commonware.Proofs.MetadataRealCodecLaws
import Commonware.Extracted.commonware_utils.Funs
import Commonware.Core.Tactics

/-!
# The generated codec on keys and values

The store of the checkpoint has `u64` keys and `VecU64` values. This file says what the
generated codec of `commonware_codec` and `commonware_utils` does for them, except for the
read of a value, which is in `MetadataRealVarint.lean`.

```text
 key     encode_size = 8     write = put (encKey k)                 one put of eight bytes
 value   encode_size = 9     write = put #[8], put (8 bytes)        length varint, then bytes
 Copying(r)                  remaining = |r|, a read takes bytes from the front of r
```

The length 8 is below 128, so its varint is the one byte 8 and `varint::write` never enters
its loop.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std (beBytes beValue)
open commonware_codec.buf (Copying)

/-! ## Machine integers built from naturals -/

theorem u64_toNat {n : Nat} (h : n < 2 ^ 64) : n.toUInt64.toNat = n := by
  simp [Nat.mod_eq_of_lt h]

theorem usize_toInt {n : Nat} (h : n < 2 ^ 64) : RInt.toInt (⟨n.toUInt64⟩ : Usize) = n := by
  show ((n.toUInt64.toNat : Nat) : Int) = n
  simp [Nat.mod_eq_of_lt h]

theorem usize_val {n : Nat} (h : n < 2 ^ 64) : (⟨n.toUInt64⟩ : Usize).val.toNat = n := by
  simp [Nat.mod_eq_of_lt h]

theorem usize_lt {a c : Nat} (ha : a < 2 ^ 64) (hc : c < 2 ^ 64) :
    Usize.lt ⟨a.toUInt64⟩ ⟨c.toUInt64⟩ = decide (a < c) := by
  show decide (RInt.toInt (⟨a.toUInt64⟩ : Usize) < RInt.toInt (⟨c.toUInt64⟩ : Usize)) = _
  rw [usize_toInt ha, usize_toInt hc]
  simp

/-! ## Widening -/

/-- `Widen<usize> for u32` keeps the number. -/
theorem widen_u32 (x : U32) :
    commonware_utils.Widen.widen (T := Usize) x = pure ⟨x.toUInt64⟩ := by
  show (pure (U32.toUsize x) : M Usize) = _
  congr 1
  apply RInt.toInt_inj.mp
  have hr : RInt.InRange Usize (RInt.toInt x) := by
    have := RInt.inRange_toInt x
    simp only [RInt.inRange_iff, RInt.minVal_U32, RInt.maxVal_U32, RInt.minVal_Usize,
      RInt.maxVal_Usize] at this ⊢
    omega
  rw [RInt.toInt_cast_of_inRange x hr]
  show (x.toNat : Int) = ((x.toUInt64.toNat : Nat) : Int)
  rw [UInt32.toNat_toUInt64]

/-- `Widen<u64> for usize` keeps the number. -/
theorem widen_usize (x : Usize) : commonware_utils.Widen.widen (T := U64) x = pure x.val := by
  show (pure (Usize.toU64 x) : M U64) = _
  congr 1
  exact RInt.ofInt_toInt x.val

/-! ## Sizes -/

theorem encode_size_key (k : U64) :
    commonware_codec.codec.EncodeSize.encode_size k = pure (8 : Usize) := rfl

/-- The varint of the length 8 takes one byte. -/
theorem encode_size_len8 :
    commonware_codec.codec.EncodeSize.encode_size (⟨Nat.toUInt64 8⟩ : Usize) =
      pure (⟨1⟩ : Usize) := rfl

theorem encode_size_val (v : V64) :
    commonware_codec.codec.EncodeSize.encode_size v = pure (⟨9⟩ : Usize) := by
  show commonware_utils.sequence.vec_u64.VecU64.EncodeSize.encode_size v = _
  unfold commonware_utils.sequence.vec_u64.VecU64.EncodeSize.encode_size
  simp only [core.num.U64.to_be_bytes, core.slice.Slice.len, core.slice.raw_len, pure_bind,
    beBytes_size, encode_size_len8]
  rfl

/-! ## Writes -/

/-- The codec of a key puts its eight bytes. -/
theorem write_key_put {B : Type} [bytes.buf.buf_mut.BufMut B] (k : U64) (b : B) :
    commonware_codec.codec.Write.write k b = bytes.buf.buf_mut.BufMut.put_slice b (encKey k) := by
  show commonware_codec.types.primitives.U64.Write.write k b = _
  unfold commonware_codec.types.primitives.U64.Write.write
  simp only [bytes.buf.buf_mut.BufMut.put_u64, encKey]
  exact bind_pure _

/-- The codec of the length 8 puts the one byte 8. -/
theorem write_len8 {B : Type} [bytes.buf.buf_mut.BufMut B] (b : B) :
    commonware_codec.codec.Write.write (⟨Nat.toUInt64 8⟩ : Usize) b =
      bytes.buf.buf_mut.BufMut.put_slice b #[8] := by
  show commonware_codec.types.primitives.Usize.Write.write _ b = _
  unfold commonware_codec.types.primitives.Usize.Write.write
  have h1 : core.convert.TryFrom.try_from (Self := U32) (⟨Nat.toUInt64 8⟩ : Usize) =
      pure (.Ok 8) := rfl
  simp only [h1, pure_bind, core.result.Result.expect]
  show (do let x ← commonware_codec.varint.UInt.Write.write _ b; _) = _
  unfold commonware_codec.varint.UInt.Write.write commonware_codec.varint.write
  have h2 : Usize.le (commonware_codec.varint.sealed.UPrim.BITS (Self := U32)) 7 = false := rfl
  have h3 : commonware_codec.varint.sealed.UPrim.from_u8 (Self := U32) 128 = pure 128 := rfl
  have h4 : core.cmp.PartialOrd.lt (8 : U32) (128 : U32) = pure true := rfl
  have h5 : commonware_codec.varint.sealed.UPrim.as_u8 (8 : U32) = pure 8 := rfl
  simp only [h2, h3, h4, h5, Bool.false_eq_true, ite_false, ite_true, pure_bind, bind_assoc,
    bytes.buf.buf_mut.BufMut.put_u8]
  exact bind_pure _

/-- The codec of a value puts the length byte, then the eight bytes. -/
theorem write_val_put {B : Type} [bytes.buf.buf_mut.BufMut B] (v : V64) (b : B) :
    commonware_codec.codec.Write.write v b = (do
      let r ← bytes.buf.buf_mut.BufMut.put_slice b #[8]
      bytes.buf.buf_mut.BufMut.put_slice r.2 (beBytes 8 v._0.toNat)) := by
  show commonware_utils.sequence.vec_u64.VecU64.Write.write v b = _
  unfold commonware_utils.sequence.vec_u64.VecU64.Write.write
  simp only [core.num.U64.to_be_bytes, core.slice.Slice.len, core.slice.raw_len, pure_bind,
    beBytes_size, write_len8]
  refine congrArg (_ >>= ·) (funext fun r => ?_)
  exact bind_pure _


/-! ## The slice reader -/

theorem copying_remaining (r : Bytes) :
    bytes.buf.buf_impl.Buf.remaining (⟨r⟩ : Copying) = pure ⟨r.size.toUInt64⟩ := rfl

theorem copying_chunk (r : Bytes) :
    bytes.buf.buf_impl.Buf.chunk (⟨r⟩ : Copying) = pure r := rfl

/-- Advancing within the slice drops bytes from its front. -/
theorem copying_advance (r : Bytes) (n : Nat) (hn : n < 2 ^ 64) (h : n ≤ r.size) :
    bytes.buf.buf_impl.Buf.advance (⟨r⟩ : Copying) ⟨n.toUInt64⟩ =
      pure ((), ⟨r.extract n r.size⟩) := by
  show commonware_codec.buf.Copying.Buf.advance _ _ = _
  unfold commonware_codec.buf.Copying.Buf.advance
  simp only [bytes.buf.buf_impl.Buf.advance, u64_toNat hn, Nat.not_lt.mpr h, ite_false,
    pure_bind]

/-- A slice reader fills a slice that is not longer than what is left. -/
theorem copying_copy (r dst : Bytes) (h : dst.size ≤ r.size) :
    bytes.buf.buf_impl.Buf.copy_to_slice (⟨r⟩ : Copying) dst =
      pure ((), ⟨r.extract dst.size r.size⟩, r.extract 0 dst.size) := by
  show commonware_codec.buf.Copying.Buf.copy_to_slice _ _ = _
  unfold commonware_codec.buf.Copying.Buf.copy_to_slice
  simp only [bytes.buf.buf_impl.Buf.copy_to_slice, Nat.not_lt.mpr h, ite_false, pure_bind]

/-- One byte from a slice reader: the first byte, or the end of the buffer. -/
theorem copying_try_get_u8 (r : Bytes) (hr : r.size < 2 ^ 64) :
    bytes.buf.buf_impl.Buf.try_get_u8 (⟨r⟩ : Copying) =
      pure (match r[0]? with
        | some b => (.Ok b, ⟨r.extract 1 r.size⟩)
        | none => (.Err ⟨⟨1⟩, ⟨r.size.toUInt64⟩⟩, ⟨r⟩)) := by
  unfold bytes.buf.buf_impl.Buf.try_get_u8
  simp only [copying_remaining, pure_bind, u64_toNat hr, copying_chunk]
  by_cases h : r.size < 1
  · have h0 : r[0]? = none := Array.getElem?_eq_none (by omega)
    simp only [h, ite_true, h0]
  · have h0 : r[0]? = some (r[0]'(by omega)) := Array.getElem?_eq_getElem (by omega)
    simp only [h, ite_false, h0]
    have := copying_advance r 1 (by decide) (by omega)
    simp only [show (⟨Nat.toUInt64 1⟩ : Usize) = ⟨1⟩ from rfl] at this
    simp only [this, pure_bind]

/-! ## Results, residuals and `ReadExt` -/

theorem try_branch_ok {T E : Type} (v : T) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Ok v) =
      pure (.Continue v) := rfl

theorem try_branch_err {T E : Type} (e : E) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Err e) =
      pure (.Break (.Err e)) := rfl

theorem residual_keep {T E : Type} (e : E) :
    core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T E)
      (R := core.result.Result Empty E) (.Err e) = pure (.Err e) := by
  simp only [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, pure_bind]

/-- `ReadExt::read` is `read_cfg` with the unit configuration. -/
theorem read_ext_eq {T B : Type} [commonware_codec.codec.Read.Cfg_Unit T]
    [commonware_codec.buf.Buf B] [bytes.buf.buf_impl.Buf B] (buf : B) :
    commonware_codec.extensions.ReadExt.read (Self := T) buf =
      commonware_codec.codec.Read.Cfg_Unit.read_cfg buf () := by
  unfold commonware_codec.extensions.ReadExt.read
  exact bind_pure _

/-! ## The read of a key -/

/-- The key that the loop of `load` reads from the slice `r`. -/
def keyOf (r : Bytes) : U64 := UInt64.ofNat (beValue (r.extract 0 8))

/--
The read of a key from a slice succeeds exactly when eight bytes are left. The length of a
Rust slice fits `usize`, which is the bound on `r`.
-/
theorem read_key (r : Bytes) (hr : r.size < 2 ^ 64) :
    ∃ x, commonware_codec.extensions.ReadExt.read (Self := U64) (⟨r⟩ : Copying) = pure x ∧
      if 8 ≤ r.size then x.1 = .Ok (keyOf r) else ∃ e, x.1 = .Err e := by
  rw [read_ext_eq]
  show ∃ x, commonware_codec.types.primitives.U64.Read.read_cfg _ _ = pure x ∧ _
  unfold commonware_codec.types.primitives.U64.Read.read_cfg
    bytes.buf.buf_impl.Buf.try_get_u64 Commonware.Std.bufTryGet
  simp only [copying_remaining, pure_bind, u64_toNat hr, copying_chunk]
  by_cases h : 8 ≤ r.size
  · have := copying_advance r 8 (by decide) h
    simp only [Nat.not_lt.mpr h, ite_false, h, ite_true, this, pure_bind,
      core.result.Result.map_err]
    exact ⟨_, rfl, rfl⟩
  · simp only [Nat.not_le.mp h, ite_true, h, ite_false, pure_bind, core.result.Result.map_err,
      commonware_codec.types.primitives.U64.Read.read_cfg.closure_0]
    exact ⟨_, rfl, _, rfl⟩

end Commonware.Proofs.Metadata.Real
