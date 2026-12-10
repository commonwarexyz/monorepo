import Commonware.Proofs.PagedArith

/-!
# The CRC record of the paged buffer

Proofs about `Checksum` in `runtime/src/utils/buffer/paged/mod.rs`: its constructor, slot
access, authority rule and its 12 byte storage form.

```text
 byte   0      2          6      8          12
        | len1 | crc1     | len2 | crc2     |
        | first slot      | second slot     |     integers are big-endian
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.Paged

open Commonware
open Commonware.Std (beBytes beValue)
open commonware_runtime.utils.buffer.paged

/-! ## Byte strings -/

theorem range2 : Array.range 2 = #[0, 1] := rfl
theorem range4 : Array.range 4 = #[0, 1, 2, 3] := rfl

@[simp] theorem beBytes_size (n x : Nat) : (beBytes n x).size = n := by
  simp [beBytes]

theorem beValue_beBytes2 (x : Nat) : beValue (beBytes 2 x) = x % 65536 := by
  simp [beBytes, beValue, range2, Nat.shiftRight_eq_div_pow]
  omega

theorem beValue_beBytes4 (x : Nat) : beValue (beBytes 4 x) = x % 4294967296 := by
  simp [beBytes, beValue, range4, Nat.shiftRight_eq_div_pow]
  omega

/-- Writing `c` at the front of the zero tail of a `&mut [u8]` window. -/
theorem put_zeros (p c : Array U8) (n k : Nat) (hk : k = p.size) (h : c.size ≤ n) :
    bytes.buf.buf_mut.BufMut.put_slice (core.slice.MutSlice.mk (p ++ Array.replicate n 0) k) c =
      pure ((), core.slice.MutSlice.mk ((p ++ c) ++ Array.replicate (n - c.size) 0)
        (k + c.size)) := by
  subst hk
  simp [bytes.buf.buf_mut.BufMut.put_slice, Commonware.Std.mutSlicePutSlice, Nat.not_lt.mpr h,
    Array.extract_eq_empty_of_le]

/-- Writing `c` at the start of a zeroed `&mut [u8]`. -/
theorem put_start (c : Array U8) (n : Nat) (h : c.size ≤ n) :
    bytes.buf.buf_mut.BufMut.put_slice (core.slice.MutSlice.mk (Array.replicate n 0) 0) c =
      pure ((), core.slice.MutSlice.mk (c ++ Array.replicate (n - c.size) 0) c.size) := by
  have := put_zeros #[] c n 0 rfl h
  simpa using this

theorem usize12 : (Usize.val 12).toNat = 12 := rfl

/-! ## The integer codecs -/

theorem prim_write_u16 {B : Type} [bytes.buf.buf_mut.BufMut B] (x : U16) (buf : B) :
    commonware_codec.types.primitives.U16.Write.write x buf =
      bytes.buf.buf_mut.BufMut.put_slice buf (beBytes 2 x.toNat) := by
  simp only [commonware_codec.types.primitives.U16.Write.write, bytes.buf.buf_mut.BufMut.put_u16]
  exact bind_pure _

theorem prim_write_u32 {B : Type} [bytes.buf.buf_mut.BufMut B] (x : U32) (buf : B) :
    commonware_codec.types.primitives.U32.Write.write x buf =
      bytes.buf.buf_mut.BufMut.put_slice buf (beBytes 4 x.toNat) := by
  simp only [commonware_codec.types.primitives.U32.Write.write, bytes.buf.buf_mut.BufMut.put_u32]
  exact bind_pure _

/-- `Write for u16` puts the two big-endian bytes. -/
theorem write_u16 {B : Type} [bytes.buf.buf_mut.BufMut B] (x : U16) (buf : B) :
    commonware_codec.codec.Write.write x buf =
      bytes.buf.buf_mut.BufMut.put_slice buf (beBytes 2 x.toNat) :=
  prim_write_u16 x buf

/-- `Write for u32` puts the four big-endian bytes. -/
theorem write_u32 {B : Type} [bytes.buf.buf_mut.BufMut B] (x : U32) (buf : B) :
    commonware_codec.codec.Write.write x buf =
      bytes.buf.buf_mut.BufMut.put_slice buf (beBytes 4 x.toNat) :=
  prim_write_u32 x buf

/-- A `try_get_` read of `n` bytes from a `Copying` reader that holds at least `n` of them. -/
theorem copying_tryGet {T : Type} (n : Nat) (ofNat : Nat → T) (b : Array U8) (hn : n ≤ b.size)
    (hs : b.size < 2 ^ 64) :
    Commonware.Std.bufTryGet n ofNat (commonware_codec.buf.Copying.mk b) =
      pure (.Ok (ofNat (beValue (b.extract 0 n))),
        commonware_codec.buf.Copying.mk (b.extract n b.size)) := by
  have hn' : n % 2 ^ 64 = n := Nat.mod_eq_of_lt (by omega)
  simp [Commonware.Std.bufTryGet, bytes.buf.buf_impl.Buf.remaining, bytes.buf.buf_impl.Buf.chunk,
    bytes.buf.buf_impl.Buf.advance, commonware_codec.buf.Copying.Buf.remaining,
    commonware_codec.buf.Copying.Buf.chunk, commonware_codec.buf.Copying.Buf.advance,
    Nat.mod_eq_of_lt hs, hn', hn, Nat.not_lt.mpr hn]

/-- `u16::read` from a `Copying` reader takes two big-endian bytes. -/
theorem read_u16 (b : Array U8) (hn : 2 ≤ b.size) (hs : b.size < 2 ^ 64) :
    commonware_codec.extensions.ReadExt.read (Self := U16) (commonware_codec.buf.Copying.mk b) =
      pure (.Ok (UInt16.ofNat (beValue (b.extract 0 2))),
        commonware_codec.buf.Copying.mk (b.extract 2 b.size)) := by
  simp [commonware_codec.extensions.ReadExt.read, commonware_codec.codec.Read.read_cfg,
    commonware_codec.codec.Read.Cfg_Unit.read_cfg,
    commonware_codec.types.primitives.U16.Read.read_cfg, bytes.buf.buf_impl.Buf.try_get_u16,
    copying_tryGet 2 _ b hn hs, core.result.Result.map_err]

/-- `u32::read` from a `Copying` reader takes four big-endian bytes. -/
theorem read_u32 (b : Array U8) (hn : 4 ≤ b.size) (hs : b.size < 2 ^ 64) :
    commonware_codec.extensions.ReadExt.read (Self := U32) (commonware_codec.buf.Copying.mk b) =
      pure (.Ok (UInt32.ofNat (beValue (b.extract 0 4))),
        commonware_codec.buf.Copying.mk (b.extract 4 b.size)) := by
  simp [commonware_codec.extensions.ReadExt.read, commonware_codec.codec.Read.read_cfg,
    commonware_codec.codec.Read.Cfg_Unit.read_cfg,
    commonware_codec.types.primitives.U32.Read.read_cfg, bytes.buf.buf_impl.Buf.try_get_u32,
    copying_tryGet 4 _ b hn hs, core.result.Result.map_err]

/-! ## Storage form -/

/-- The storage form of one slot: `[len: u16][crc: u32]`, big-endian. -/
def slotBytes (len : U16) (crc : U32) : Array U8 := beBytes 2 len.toNat ++ beBytes 4 crc.toNat

/-- The storage form of a record: the first slot, then the second. -/
def recordBytes (r : Checksum) : Array U8 := slotBytes r.len1 r.crc1 ++ slotBytes r.len2 r.crc2

/-- The record that 12 bytes decode to. -/
def decodeRecord (b : Array U8) : Checksum :=
  ⟨UInt16.ofNat (beValue (b.extract 0 2)), UInt32.ofNat (beValue (b.extract 2 6)),
    UInt16.ofNat (beValue (b.extract 6 8)), UInt32.ofNat (beValue (b.extract 8 12))⟩

/-- The length and CRC a slot holds. -/
def slotOf (r : Checksum) : Slot → U16 × U32
  | .First => (r.len1, r.crc1)
  | .Second => (r.len2, r.crc2)

@[simp] theorem slotBytes_size (len : U16) (crc : U32) : (slotBytes len crc).size = 6 := by
  simp [slotBytes]

@[simp] theorem recordBytes_size (r : Checksum) : (recordBytes r).size = 12 := by
  simp [recordBytes]

/-! ## Encoding -/

/-- `Write for Checksum` puts `len1`, `crc1`, `len2` and `crc2` into any buffer, in that
order, each big-endian. -/
theorem Checksum.write_eq {B : Type} [bytes.buf.buf_mut.BufMut B] (r : Checksum) (buf : B) :
    Checksum.Write.write r buf = (do
      let b ← bytes.buf.buf_mut.BufMut.put_slice buf (beBytes 2 r.len1.toNat)
      let b ← bytes.buf.buf_mut.BufMut.put_slice b.2 (beBytes 4 r.crc1.toNat)
      let b ← bytes.buf.buf_mut.BufMut.put_slice b.2 (beBytes 2 r.len2.toNat)
      bytes.buf.buf_mut.BufMut.put_slice b.2 (beBytes 4 r.crc2.toNat)) := by
  simp only [Checksum.Write.write, write_u16, write_u32]
  refine congrArg (_ >>= ·) (funext fun b => ?_)
  refine congrArg (_ >>= ·) (funext fun b => ?_)
  refine congrArg (_ >>= ·) (funext fun b => ?_)
  exact bind_pure _

/-- `FixedSize for Checksum` says 12 bytes, the size of the storage form. -/
theorem Checksum.size_eq (r : Checksum) :
    (commonware_codec.codec.FixedSize.SIZE Checksum).val.toNat = (recordBytes r).size := by
  simp; rfl

/-- `Checksum::to_bytes` returns the 12 byte storage form in the documented layout and never
panics. -/
theorem Checksum.to_bytes_eq (r : Checksum) : Checksum.to_bytes r = pure (recordBytes r) := by
  simp only [Checksum.to_bytes, commonware_codec.codec.EncodeFixed.encode_fixed,
    Checksum.Write.write, commonware_codec.codec.Write.write, core.slice.MutSlice.new,
    prim_write_u16, prim_write_u32, core.ops.index.IndexMut.index_mut]
  simp only [commonware_codec.codec.FixedSize.SIZE, usize12, beq_self_eq_true,
    ite_true, pure_bind, bind_assoc]
  rw [put_start _ _ (by simp), pure_bind, put_zeros _ _ _ _ rfl (by simp), pure_bind,
    put_zeros _ _ _ _ (by simp) (by simp), pure_bind, put_zeros _ _ _ _ (by simp) (by simp)]
  simp [recordBytes, slotBytes, Commonware.Std.spliceBack, massert, core.slice.MutSlice.view,
    core.slice.Slice.len, core.slice.raw_len, Array.extract_eq_empty_of_le]
  intro h; exact absurd rfl h

/-- `Checksum::slot_bytes` is the storage form of one slot. -/
theorem Checksum.slot_bytes_eq (len : U16) (crc : U32) :
    Checksum.slot_bytes len crc = pure (slotBytes len crc) := by
  simp only [Checksum.slot_bytes, commonware_codec.codec.Write.write, core.slice.MutSlice.new,
    prim_write_u16, prim_write_u32, pure_bind, bind_assoc, put_start, put_zeros, beBytes_size,
    Nat.reduceLeDiff, Nat.reduceSub,
    Nat.le_refl]
  simp [slotBytes]

/-- `Checksum::slot_len_bytes` is the first 2 bytes of `slot_bytes`: the length alone. -/
theorem Checksum.slot_len_bytes_eq (len : U16) (crc : U32) :
    Checksum.slot_len_bytes len = pure ((slotBytes len crc).extract 0 2) := by
  simp only [Checksum.slot_len_bytes, commonware_codec.codec.Write.write,
    core.slice.MutSlice.new, prim_write_u16, pure_bind, bind_assoc, put_start, beBytes_size,
    Nat.le_refl]
  simp [slotBytes, Array.extract_append, Array.extract_eq_self_of_le, Array.extract_eq_empty_of_le]

/-! ## Decoding -/

/-- `Read for Checksum` over a borrowed slice of at least 12 bytes decodes its first 12 bytes in
the documented layout and leaves the rest. `hs` holds for every Rust slice: the model of
`<&[u8] as Buf>::remaining` reads the length modulo 2^64. Not covered: shorter slices and other
readers. -/
theorem Checksum.read_eq (b : Array U8) (h : 12 ≤ b.size) (hs : b.size < 2 ^ 64) :
    Checksum.Read.read_cfg (commonware_codec.buf.Copying.mk b) () =
      pure (.Ok (decodeRecord b), commonware_codec.buf.Copying.mk (b.extract 12 b.size)) := by
  simp only [Checksum.Read.read_cfg]
  rw [read_u16 _ (by omega) hs]
  simp only [pure_bind, core.ops.try_trait.Try.branch]
  rw [read_u32 _ (by simp; omega) (by simp; omega)]
  simp only [pure_bind, core.ops.try_trait.Try.branch]
  rw [read_u16 _ (by simp; omega) (by simp; omega)]
  simp only [pure_bind, core.ops.try_trait.Try.branch]
  rw [read_u32 _ (by simp; omega) (by simp; omega)]
  simp (disch := omega) [Array.extract_extract, decodeRecord, Nat.min_eq_left]
  done

/-- `Checksum::read` (`ReadExt`) is `read_eq`. -/
theorem Checksum.readExt_eq (b : Array U8) (h : 12 ≤ b.size) (hs : b.size < 2 ^ 64) :
    commonware_codec.extensions.ReadExt.read (Self := Checksum)
        (commonware_codec.buf.Copying.mk b) =
      pure (.Ok (decodeRecord b), commonware_codec.buf.Copying.mk (b.extract 12 b.size)) := by
  simp only [commonware_codec.extensions.ReadExt.read, commonware_codec.codec.Read.read_cfg,
    commonware_codec.codec.Read.Cfg_Unit.read_cfg]
  rw [Checksum.read_eq b h hs]
  simp

/-- The bound `hs` of `read_eq` is needed: on a byte string of 2^64 bytes the model of
`remaining` reads 0, so `Read for Checksum` reports the end of the buffer. No Rust slice is
that long. -/
theorem Checksum.read_eq_needs_bound :
    ¬ ∀ b : Array U8, 12 ≤ b.size →
      Checksum.Read.read_cfg (commonware_codec.buf.Copying.mk b) () =
        pure (.Ok (decodeRecord b), commonware_codec.buf.Copying.mk (b.extract 12 b.size)) := by
  intro h
  have := congrArg (fun m => m.tree 0) (h (Array.replicate (2 ^ 64) 0) (by simp))
  simp [Checksum.Read.read_cfg, commonware_codec.extensions.ReadExt.read,
    commonware_codec.codec.Read.read_cfg, commonware_codec.codec.Read.Cfg_Unit.read_cfg,
    commonware_codec.types.primitives.U16.Read.read_cfg, bytes.buf.buf_impl.Buf.try_get_u16,
    Commonware.Std.bufTryGet, bytes.buf.buf_impl.Buf.remaining,
    commonware_codec.buf.Copying.Buf.remaining, core.result.Result.map_err,
    core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
    core.convert.From.from, commonware_codec.types.primitives.U16.Read.read_cfg.closure_0] at this

/-- Decoding the storage form of a record gives the record back. -/
theorem decodeRecord_recordBytes (r : Checksum) : decodeRecord (recordBytes r) = r := by
  have h16 : ∀ x : U16, UInt16.ofNat (x.toNat % 65536) = x := fun x => by
    rw [Nat.mod_eq_of_lt x.toNat_lt]; simp
  have h32 : ∀ x : U32, UInt32.ofNat (x.toNat % 4294967296) = x := fun x => by
    rw [Nat.mod_eq_of_lt x.toNat_lt]; simp
  simp [decodeRecord, recordBytes, slotBytes, Array.extract_append, Array.extract_eq_self_of_le,
    Array.extract_eq_empty_of_le, beValue_beBytes2, beValue_beBytes4, h16, h32]

/-- `Read for Checksum` over the bytes `Write` produced returns the record and consumes all
12 bytes. -/
theorem Checksum.read_to_bytes (r : Checksum) :
    (do let b ← Checksum.to_bytes r
        Checksum.Read.read_cfg (commonware_codec.buf.Copying.mk b) ()) =
      pure (.Ok r, commonware_codec.buf.Copying.mk #[]) := by
  rw [Checksum.to_bytes_eq, pure_bind, Checksum.read_eq _ (by simp) (by simp),
    decodeRecord_recordBytes]
  simp [Array.extract_eq_empty_of_le]

/-- Slot `s` occupies bytes `[Slot::offset(s), Slot::offset(s) + 6)` of the storage form. -/
theorem recordBytes_slot (r : Checksum) (s : Slot) :
    (recordBytes r).extract (6 * slotIndex s) (6 * slotIndex s + 6) =
      slotBytes (slotOf r s).1 (slotOf r s).2 := by
  cases s <;>
    simp [recordBytes, slotIndex, slotOf, Array.extract_append, Array.extract_eq_self_of_le,
      Array.extract_eq_empty_of_le]

/-! ## Every 12 bytes are the storage form of their decoding -/
theorem arr2 (a : Array U8) (h : a.size = 2) : a = #[a[0], a[1]] := by
  apply Array.ext <;> simp [h]
  intro i h1 h2
  match i with
  | 0 => rfl
  | 1 => rfl

theorem arr4 (a : Array U8) (h : a.size = 4) : a = #[a[0], a[1], a[2], a[3]] := by
  apply Array.ext <;> simp [h]
  intro i h1 h2
  match i with
  | 0 => rfl
  | 1 => rfl
  | 2 => rfl
  | 3 => rfl

theorem u8_eq (x : U8) (n : Nat) (h : n % 256 = x.toNat) : UInt8.ofNat n = x := by
  apply UInt8.toNat_inj.mp; simp; omega

theorem beBytes_beValue2 (a : Array U8) (h : a.size = 2) :
    beBytes 2 (UInt16.ofNat (beValue a)).toNat = a := by
  rw [arr2 a h]
  have h0 := (a[0]).toNat_lt
  have h1 := (a[1]).toNat_lt
  simp [beBytes, beValue, range2, Nat.shiftRight_eq_div_pow]
  constructor <;> apply u8_eq <;> omega

theorem beBytes_beValue4 (a : Array U8) (h : a.size = 4) :
    beBytes 4 (UInt32.ofNat (beValue a)).toNat = a := by
  rw [arr4 a h]
  have h0 := (a[0]).toNat_lt
  have h1 := (a[1]).toNat_lt
  have h2 := (a[2]).toNat_lt
  have h3 := (a[3]).toNat_lt
  simp [beBytes, beValue, range4, Nat.shiftRight_eq_div_pow]
  refine ⟨?_, ?_, ?_, ?_⟩ <;> apply u8_eq <;> omega

/-- Every 12 byte string is the storage form of the record it decodes to. -/
theorem recordBytes_decodeRecord (b : Array U8) (h : b.size = 12) :
    recordBytes (decodeRecord b) = b := by
  simp only [recordBytes, slotBytes, decodeRecord]
  rw [beBytes_beValue2 _ (by simp; omega), beBytes_beValue4 _ (by simp; omega),
    beBytes_beValue2 _ (by simp; omega), beBytes_beValue4 _ (by simp; omega)]
  simp [Array.extract_append_extract, Array.extract_eq_self_of_le, h]

/-! ## Record methods -/

/-- `Checksum::get_slot` returns the length and CRC of the slot it is given. -/
theorem Checksum.get_slot_eq (r : Checksum) (s : Slot) :
    Checksum.get_slot r s = pure (slotOf r s) := by
  cases s <;> simp [Checksum.get_slot, slotOf]

/-- `Checksum::new` stores the checksum in the first slot and zeroes the second. -/
theorem Checksum.new_eq (len : U16) (crc : U32) :
    Checksum.new len crc = pure ⟨len, crc, 0, 0⟩ := by
  simp [Checksum.new]

/-- The slot `authoritative` picks: the second only when its length is strictly larger. -/
def authSlot (r : Checksum) : Slot := if r.len2.toNat ≤ r.len1.toNat then .First else .Second

theorem Checksum.authoritative_eq (r : Checksum) :
    Checksum.authoritative r = pure (authSlot r) := by
  have hge : U16.ge r.len1 r.len2 = decide (r.len2.toNat ≤ r.len1.toNat) := by
    simp only [U16.ge, RInt.ge, toInt_U16]
    by_cases h : r.len2.toNat ≤ r.len1.toNat <;> simp [h]
  simp only [Checksum.authoritative, authSlot, hge]
  by_cases h : r.len2.toNat ≤ r.len1.toNat <;> simp [h]

/-- `Checksum::authoritative` picks the slot with the larger length, and the first slot on a
tie: the length it picks is at least the other slot's length, and it picks the second slot only
when the second length is strictly larger. -/
theorem Checksum.authoritative_spec (r : Checksum) (w : World) :
    wp (Checksum.authoritative r)
      { ok := fun s w' => w' = w ∧
          (slotOf r (otherSlot s)).1.toNat ≤ (slotOf r s).1.toNat ∧
          (s = .Second ↔ r.len1.toNat < r.len2.toNat) } w := by
  rw [Checksum.authoritative_eq, wp_pure]
  simp only [authSlot]
  by_cases h : r.len2.toNat ≤ r.len1.toNat
  · simp only [h, ite_true, slotOf, otherSlot]; simp; omega
  · simp only [h, ite_false, slotOf, otherSlot]; simp; omega

/-- With both lengths zero, `authoritative` picks the first slot, whose length is 0.
`validate_slot` rejects that slot, so a zero length is never accepted, but it can be
authoritative. -/
theorem authSlot_zero (crc1 crc2 : U32) : authSlot ⟨0, crc1, 0, crc2⟩ = .First := by
  simp [authSlot]

/-- `ActiveChecksum::new` stores its three arguments. -/
theorem ActiveChecksum.new_eq (s : Slot) (len : U16) (crc : U32) :
    ActiveChecksum.new s len crc = pure ⟨s, len, crc⟩ := by
  simp [ActiveChecksum.new]

/-- A record built by `Checksum::new` has the first slot authoritative. -/
theorem authSlot_new (len : U16) (crc : U32) : authSlot ⟨len, crc, 0, 0⟩ = .First := by
  simp [authSlot]

end Commonware.Proofs.Paged
