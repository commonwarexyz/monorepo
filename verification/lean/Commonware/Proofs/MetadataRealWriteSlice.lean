import Commonware.Proofs.MetadataRealWriteState
import Commonware.Proofs.MetadataRealWriteBytes

/-!
# Mutable sub-slices of a byte slice, as equations

```text
 Rust                                   model
 &mut a[i..j], &mut a[i..]              a.extract i j, write-back: spliceBack
 (&mut slice).put(b), b fills it        the slice becomes b
 two puts that together fill it         the slice becomes both pieces
 the three together                     writeAt a i b
```

The slice is the readable bytes of a buffer, which `as_mut` of `IoBufMut` hands out
(`MetadataRealWriteSliceLaws.lean` states that step through the buffer laws). Each lemma
takes its side condition as an argument, so a proof instantiates it for the slice at hand and
rewrites with the instance.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime

theorem toNat_toUInt64 {n : Nat} (h : n < 2 ^ 64) : n.toUInt64.toNat = n :=
  UInt64.toNat_ofNat_of_lt' h

theorem usize_ext {x y : Usize} (h : x.val.toNat = y.val.toNat) : x = y := by
  cases x; cases y
  simp only [Usize.mk.injEq]
  exact UInt64.toNat_inj.mp h

/-- A checked subtraction that does not underflow. -/
theorem usize_sub (x y : Usize) (h : y.val.toNat ≤ x.val.toNat) :
    Usize.sub x y = pure ⟨(x.val.toNat - y.val.toNat).toUInt64⟩ := by
  have hx := x.val.toNat_lt
  have hi : RInt.InRange Usize (RInt.toInt x - RInt.toInt y) := by
    show (0 : Int) ≤ (x.val.toNat : Int) - (y.val.toNat : Int) ∧
      (x.val.toNat : Int) - (y.val.toNat : Int) ≤ 2 ^ 64 - 1
    omega
  show RInt.check _ = _
  rw [RInt.check, ite_eq_left hi]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hi]
  show (x.val.toNat : Int) - (y.val.toNat : Int) =
    ((x.val.toNat - y.val.toNat).toUInt64.toNat : Int)
  rw [toNat_toUInt64 (by omega)]
  omega

/-- A checked addition that does not overflow. -/
theorem usize_add (x y : Usize) (h : x.val.toNat + y.val.toNat < 2 ^ 64) :
    Usize.add x y = pure ⟨(x.val.toNat + y.val.toNat).toUInt64⟩ := by
  have hi : RInt.InRange Usize (RInt.toInt x + RInt.toInt y) := by
    show (0 : Int) ≤ (x.val.toNat : Int) + (y.val.toNat : Int) ∧
      (x.val.toNat : Int) + (y.val.toNat : Int) ≤ 2 ^ 64 - 1
    omega
  show RInt.check _ = _
  rw [RInt.check, ite_eq_left hi]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hi]
  show (x.val.toNat : Int) + (y.val.toNat : Int) =
    ((x.val.toNat + y.val.toNat).toUInt64.toNat : Int)
  rw [toNat_toUInt64 h]
  omega

/-- An index below 2 passes the bounds check of the two copies. -/
theorem usize_lt_two {x : Usize} (h : x.val.toNat < 2) : Usize.lt x 2 = true := by
  simp only [Usize.lt, RInt.lt, decide_eq_true_eq]
  show (x.val.toNat : Int) < ((2 : Usize).val.toNat : Int)
  have : (2 : Usize).val.toNat = 2 := rfl
  omega

theorem u64_lt_true {a b : U64} (h : a < b) : U64.lt a b = true := by
  simp only [U64.lt, RInt.lt, decide_eq_true_eq]
  exact Int.ofNat_lt.mpr (UInt64.lt_iff_toNat_lt.mp h)

theorem u64_lt_false {a b : U64} (h : ¬a < b) : U64.lt a b = false := by
  simp only [U64.lt, RInt.lt, decide_eq_false_iff_not]
  exact fun hlt => h (UInt64.lt_iff_toNat_lt.mpr (Int.ofNat_lt.mp hlt))

theorem extract_zero_zero (x : Bytes) : x.extract 0 0 = #[] :=
  Array.extract_eq_empty_of_le (by omega)

theorem extract_size_size (x : Bytes) : x.extract x.size x.size = #[] :=
  Array.extract_eq_empty_of_le (by omega)

theorem index_mut_range (a : Bytes) (i j : Usize)
    (h : i.val.toNat ≤ j.val.toNat ∧ j.val.toNat ≤ a.size) :
    core.ops.index.IndexMut.index_mut a (core.ops.range.Range.mk i j) =
      pure (a.extract i.val.toNat j.val.toNat,
        Commonware.Std.spliceBack a i.val.toNat j.val.toNat) := by
  simp only [core.ops.index.IndexMut.index_mut, core.ops.index.Index.index, h, and_self,
    ite_true, pure_bind]

theorem index_mut_from (a : Bytes) (i : Usize) (h : i.val.toNat ≤ a.size) :
    core.ops.index.IndexMut.index_mut a (core.ops.range.RangeFrom.mk i) =
      pure (a.extract i.val.toNat a.size, Commonware.Std.spliceBack a i.val.toNat a.size) := by
  simp only [core.ops.index.IndexMut.index_mut, core.ops.index.Index.index, h, ite_true,
    pure_bind]

theorem index_to (a : Bytes) (i : Usize) (h : i.val.toNat ≤ a.size) :
    core.ops.index.Index.index a (core.ops.range.RangeTo.mk i) =
      pure (a.extract 0 i.val.toNat) := by
  simp only [core.ops.index.Index.index, h, ite_true]

/-- A `put_slice` that fills a mutable slice leaves the bytes it put. -/
theorem put_whole (x b : Bytes) (h : b.size = x.size) :
    bytes.buf.buf_mut.BufMut.put_slice (core.slice.MutSlice.new x) b = pure ((), ⟨b, b.size⟩) := by
  simp only [bytes.buf.buf_mut.BufMut.put_slice, Commonware.Std.mutSlicePutSlice,
    core.slice.MutSlice.new, Nat.zero_add, Nat.sub_zero, h, Nat.lt_irrefl, ite_false,
    extract_zero_zero, extract_size_size, Array.empty_append, Array.append_empty]

/-- Two `put_slice`s that together fill a mutable slice leave both pieces. -/
theorem put_whole2 (x b c : Bytes) (h : b.size + c.size = x.size) :
    (do let s ← bytes.buf.buf_mut.BufMut.put_slice (core.slice.MutSlice.new x) b
        bytes.buf.buf_mut.BufMut.put_slice s.2 c) = pure ((), ⟨b ++ c, (b ++ c).size⟩) := by
  have hb : ¬x.size < b.size := by omega
  have hsz : (b ++ x.extract b.size x.size).size = x.size := by
    rw [Array.size_append, Array.size_extract]; omega
  have hfit : ¬(b ++ x.extract b.size x.size).size - b.size < c.size := by rw [hsz]; omega
  simp only [bytes.buf.buf_mut.BufMut.put_slice, Commonware.Std.mutSlicePutSlice,
    core.slice.MutSlice.new, Nat.zero_add, Nat.sub_zero, hb, ite_false,
    extract_zero_zero, Array.empty_append, pure_bind, hfit]
  have h1 : (b ++ x.extract b.size x.size).extract 0 b.size = b := extract_left _ _ rfl
  have h2 : (b ++ x.extract b.size x.size).extract (b.size + c.size)
      (b ++ x.extract b.size x.size).size = #[] := by
    apply Array.eq_empty_of_size_eq_zero
    rw [Array.size_extract, hsz]; omega
  rw [h1, h2, Array.append_empty, Array.size_append]

/-- The codec of a value fills a mutable slice of nine bytes with its encoding. -/
theorem write_val_whole (v : V64) (x : Bytes) (h : x.size = 9) :
    commonware_codec.codec.Write.write v (core.slice.MutSlice.new x) =
      pure ((), ⟨#[8] ++ Commonware.Std.beBytes 8 v._0.toNat,
        (#[8] ++ Commonware.Std.beBytes 8 v._0.toNat).size⟩) := by
  have h2 := put_whole2 x #[8] (Commonware.Std.beBytes 8 v._0.toNat) (by
    rw [beBytes_size, h]; rfl)
  rw [write_val_put, h2]

/-- The write-back of a sub-slice that was filled with `b`. -/
theorem splice_eq (a : Bytes) (i j : Nat) (b : Bytes) (h : i + b.size = j) :
    Commonware.Std.spliceBack a i j b = pure (writeAt a i b) := by
  subst h
  simp only [Commonware.Std.spliceBack, Nat.add_sub_cancel_left, decide_true, massert,
    ite_true, pure_bind, writeAt]

end Commonware.Proofs.Metadata.Real
