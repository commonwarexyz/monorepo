import Commonware.Std.BufferLaws

/-!
# Laws of the other buffer operations that proofs use

The companion of `Std/BufferLaws.lean`, with the same rules: each law is a theorem of
`LawProof/` about the generated operation, stated only through `Bufs`, `view`, `foot`, `len`,
`cap`, `blen`, `Keeps` and `Unmoved`, so its post is kept by `rely` when other tasks act. An
operation that reads no cell has an equation. One that reads or writes cells, or makes or ends
a handle, has a `wp` law. No law assumes that the handle is the only one of its allocation.

The right column names the file of `LawProof/` that proves the law from the generated body.

```text
 law                          operation (Rust)                       proved in LawProof/
 view_isSome, buf_view        the views of valid handles             VocabMore (Inv: viewBytes
                                                                       is some)
 buf_len'_eq, buf_is_empty_eq IoBuf::len, is_empty                   Reads (field reads)
 mut_len'_eq                  IoBufMut::len                          Reads
 clear_eq                     IoBufMut::clear                        Trunc
 default_mut                  Default for IoBufMut                   Extend
 zeroed                       IoBufMut::zeroed                       BlockRec
 put_slice                    BufMut::put_slice for IoBufMut         PutSlice
 put_bytes                    BufMut::put_bytes for IoBufMut         PutBytes
 default_buf                  Default for IoBuf                      Grow
 copy_from_slice              IoBuf::copy_from_slice                 FreezeLaw
 buf_as_ref                   AsRef<[u8]> for IoBuf                  Reads
 slice                        IoBuf::slice                           SliceLaw
 Lone, freeze_lone            the word after freeze                  Vocab, FreezeLaw
 startOf, endOf               resolve_range (buf.rs)                 SliceLaw
 slice_to                     IoBuf::slice(..n)                      SliceLawFoot, with the
                                                                       RangeBounds impl of
                                                                       RangeTo (core)
 clone_spared                 Clone for IoBuf                        CloneLawDesc
 drop_buf, drop_mut           Drop for IoBuf, IoBufMut               ShareRelease, DropMut
 drop_bufs                    Drop for IoBufs                        Chunks
 into_mut_spared              From<IoBuf> for IoBufMut               IntoMutSpared (it reuses
                                                                       the block or copies)
 buf_into_bufs                From<IoBuf> for IoBufs                 Chunks
 bufs_from_vec                From<Vec<u8>> for IoBufs               FromVec
 bufs_default, bufs_len,      Default, len, is_empty, append of      Chunks, BufsLen, Chunks,
   bufs_is_empty, append        IoBufs                                 Append
 coalesce                     IoBufsMut::coalesce                    Coalesce
```

`clone_spared` and `slice` may abort the process when the share count would overflow (the
abort of the generated `Owner::clone_shared`, owner.rs). The abort comes after the increment,
so the laws allow a crash in a world that differs from the start only in the cells of the
handle taken (`Stays`).

A call that takes or releases a reference of a shared record (`clone_spared`, `slice`,
`drop_buf`, `drop_bufs`, `into_mut_spared`, `into_bytes_view`, `append`) moves the record's count,
and every other handle of the record reaches that count. So these laws give `Spared hs` for the
handles they do not take, not `Keeps (foot w hs)`. Calls on `IoBufMut` and `IoBufsMut` give
`Keeps`: no other handle reaches their blocks or records.
-/

namespace Commonware.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The frame of an operation that changes no cell. -/
private theorem same {w : World} {hs : List Handle} :
    Keeps (foot w hs) w w ∧ Unmoved hs w w :=
  ⟨keeps_refl _ _, fun _ _ => rfl⟩

/-! ## Views -/

/-- A valid handle has readable bytes. -/
theorem view_isSome {w : World} {h : Handle} {hs : List Handle} (_hb : Bufs w (h :: hs)) :
    (view w h).isSome := by
  first
  | exact Commonware.LawProof.view_isSome
  | (apply Commonware.LawProof.view_isSome <;> assumption)
  | (apply Commonware.LawProof.view_isSome; done)

/-- The readable bytes of a valid `IoBuf` are `blen` bytes. -/
theorem buf_view {w : World} {b : IoBuf} {hs : List Handle} (_hb : Bufs w (.buf b :: hs)) :
    ∃ a, view w (.buf b) = some a ∧ a.size = blen b := by
  first
  | exact Commonware.LawProof.buf_view
  | (apply Commonware.LawProof.buf_view <;> assumption)
  | (apply Commonware.LawProof.buf_view; done)

/-! ## Operations that read no cell -/

/-- `IoBuf::len`. Every crate names it `len'`: the type has a field `len`. -/
theorem buf_len'_eq (b : IoBuf) : IoBuf.len' b = pure ⟨(blen b).toUInt64⟩ := by
  first
  | exact Commonware.LawProof.buf_len'_eq
  | (apply Commonware.LawProof.buf_len'_eq <;> assumption)
  | (apply Commonware.LawProof.buf_len'_eq; done)

/-- `IoBuf::is_empty`. -/
theorem buf_is_empty_eq (b : IoBuf) : IoBuf.is_empty b = pure (blen b == 0) := by
  first
  | exact Commonware.LawProof.buf_is_empty_eq
  | (apply Commonware.LawProof.buf_is_empty_eq <;> assumption)
  | (apply Commonware.LawProof.buf_is_empty_eq; done)

/-- `IoBufMut::len`. Every crate names it `len'`: the type has a field `len`. -/
theorem mut_len'_eq (b : IoBufMut) : IoBufMut.len' b = pure ⟨(len b).toUInt64⟩ := by
  first
  | exact Commonware.LawProof.mut_len'_eq
  | (apply Commonware.LawProof.mut_len'_eq <;> assumption)
  | (apply Commonware.LawProof.mut_len'_eq; done)

/-- `IoBufMut::clear` is `truncate(0)`. -/
theorem clear_eq (b : IoBufMut) {lent : List (IoBufMut → M Unit)} :
    IoBufMut.clear b lent = pure ((), truncTo b 0) := by
  first
  | exact Commonware.LawProof.clear_eq
  | (apply Commonware.LawProof.clear_eq <;> assumption)
  | (apply Commonware.LawProof.clear_eq; done)

/-! ## Constructors -/

/-- `Default for IoBufMut`: an empty handle without capacity. -/
theorem default_mut {w : World} {hs : List Handle} (hb : Bufs w hs) :
    wp (core.default.Default.default (Self := IoBufMut))
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = 0 ∧ cap b = 0
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.default_mut
  | (apply Commonware.LawProof.default_mut <;> assumption)
  | (apply Commonware.LawProof.default_mut; done)

/-- `IoBufMut::zeroed(n)`: `n` readable zero bytes and capacity `n`. It panics exactly when
`n` exceeds `isize::MAX`. -/
theorem zeroed {w : World} {hs : List Handle} (n : Usize) (hb : Bufs w hs) :
    wp (IoBufMut.zeroed n)
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = n.val.toNat ∧ cap b = n.val.toNat
          ∧ view w' (.mut b) = some (Array.replicate n.val.toNat 0) ∧ n.val.toNat < 2 ^ 63
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := ¬ n.val.toNat < 2 ^ 63 } w := by
  first
  | exact Commonware.LawProof.zeroed
  | (apply Commonware.LawProof.zeroed <;> assumption)
  | (apply Commonware.LawProof.zeroed; done)

/-- `Default for IoBuf`: a handle without bytes. -/
theorem default_buf {w : World} {hs : List Handle} (hb : Bufs w hs) :
    wp (core.default.Default.default (Self := IoBuf))
      { ok := fun b w' => Bufs w' (.buf b :: hs) ∧ view w' (.buf b) = some #[]
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.default_buf
  | (apply Commonware.LawProof.default_buf <;> assumption)
  | (apply Commonware.LawProof.default_buf; done)

/-- `IoBuf::copy_from_slice(data)`: a handle of a copy of `data`. Premise: `data` has fewer
than `2 ^ 63` bytes, as every Rust slice. The generated code takes the length of `data` modulo
`2 ^ 64` (`core.slice.raw_len`), so past that bound it would copy a short slice. Outcomes: ok
only. -/
theorem copy_from_slice {w : World} {hs : List Handle} (data : Array U8) (hb : Bufs w hs)
    (_hdata : data.size < 2 ^ 63) :
    wp (IoBuf.copy_from_slice data)
      { ok := fun b w' => Bufs w' (.buf b :: hs) ∧ view w' (.buf b) = some data
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.copy_from_slice
  | (apply Commonware.LawProof.copy_from_slice <;> assumption)
  | (apply Commonware.LawProof.copy_from_slice; done)

/-! ## Writes and reads -/

private theorem panic_bind' {α β : Type} (f : α → M β) : (M.panic : M α) >>= f = M.panic :=
  M.ext fun _ => rfl

set_option linter.unusedVariables false in
/-- `BufMut::put_slice` of `IoBufMut`: `src` follows the readable bytes, capacity kept, and
the call returns the new buffer `r.2`. It panics exactly when `src` does not fit. Premise:
`src` has fewer than `2 ^ 63` bytes, as every Rust slice. The generated code takes the length
of `src` modulo `2 ^ 64` (`core.slice.raw_len`), so past that bound it would copy a short
slice. -/
theorem put_slice {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hsrc : src.size < 2 ^ 63) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src)
      { ok := fun r w' => Bufs w' (.mut r.2 :: hs)
          ∧ view w' (.mut r.2) = (view w (.mut b)).map (· ++ src)
          ∧ len r.2 = len b + src.size ∧ cap r.2 = cap b
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := cap b < len b + src.size } w := by
  first
  | exact Commonware.LawProof.put_slice
  | (apply Commonware.LawProof.put_slice <;> assumption)
  | (apply Commonware.LawProof.put_slice; done)

/-- `BufMut::put_bytes` of `IoBufMut`: `cnt` copies of `val` follow the readable bytes,
capacity kept, and the call returns the new buffer `r.2`. It panics exactly when they do not
fit. Premise: `b` is valid. -/
theorem put_bytes {w : World} {b : IoBufMut} {hs : List Handle} (val : U8) (cnt : Usize)
    (hb : Bufs w (.mut b :: hs)) :
    wp (bytes.buf.buf_mut.BufMut.put_bytes b val cnt)
      { ok := fun r w' => Bufs w' (.mut r.2 :: hs)
          ∧ view w' (.mut r.2) = (view w (.mut b)).map (· ++ Array.replicate cnt.val.toNat val)
          ∧ len r.2 = len b + cnt.val.toNat ∧ cap r.2 = cap b
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := cap b < len b + cnt.val.toNat } w := by
  first
  | exact Commonware.LawProof.put_bytes
  | (apply Commonware.LawProof.put_bytes <;> assumption)
  | (apply Commonware.LawProof.put_bytes; done)

/-- `AsRef<[u8]>` of `IoBuf`: the readable bytes, read in place. -/
theorem buf_as_ref {w : World} {b : IoBuf} {hs : List Handle} (_hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b)
      { ok := fun a w' => w' = w ∧ view w (.buf b) = some a } w := by
  first
  | exact Commonware.LawProof.buf_as_ref
  | (apply Commonware.LawProof.buf_as_ref <;> assumption)
  | (apply Commonware.LawProof.buf_as_ref; done)

set_option linter.unusedVariables false in
/-- `IoBufMut::freeze` returns the only handle of its allocation: a descriptor, a new record
with count 1, or an empty word (owner.rs:776-787). Premise: `b` is valid. An `IoBufMut` whose
word names no record would freeze into an `IoBuf` that is not the only handle. -/
theorem freeze_lone {w : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b)
      { ok := fun y w' => Lone w' y, panic := True, crash := fun _ => True, div := True } w := by
  first
  | exact Commonware.LawProof.freeze_lone_of
  | (apply Commonware.LawProof.freeze_lone_of <;> assumption)
  | (apply Commonware.LawProof.freeze_lone_of; done)

/-- `IoBuf::slice(range)`: a new handle of the bytes `[i, j)`, `i` and `j` the indices
`resolve_range` makes of the bounds `s` and `e`. Premises: `b` valid with `hs`, the bounds
and the drop of the range are plain values (as for every range type of core). Outcomes: ok with
`i <= j <= blen b`, the new handle valid beside `b` and `hs`, the other handles spared and
unmoved. A panic exactly when a bound overflows, `i > j` or `j > blen b`. A crash only for a
nonempty range when `b` is not `Lone` (the share count would overflow), in a world that
differs from the start only in the cells of `b`. Never divergence. -/
theorem slice {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {w : World} {b : IoBuf} {hs : List Handle} {s e : core.ops.range.Bound Usize} (r : R)
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r)
      { ok := fun c w' => ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j
          ∧ i ≤ j ∧ j ≤ blen b ∧ Bufs w' (.buf c :: .buf b :: hs)
          ∧ view w' (.buf c) = (view w (.buf b)).map (·.extract i j)
          ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
        panic := ¬ ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j ∧ i ≤ j ∧ j ≤ blen b
        crash := fun w' => ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j ∧ i ≠ j
          ∧ ¬ Lone w b ∧ Stays (foot w [.buf b]) w w' } w := by
  first
  | exact Commonware.LawProof.slice
  | (apply Commonware.LawProof.slice <;> assumption)
  | (apply Commonware.LawProof.slice; done)

/-- `IoBuf::slice(..n)`: `slice` at a `RangeTo`, the bytes `[0, n)`. Premise: `b` valid
with `hs`. Outcomes: ok with `n <= blen b` as `slice`. A panic exactly when `n > blen b`. A
crash only when `n` is not 0 and `b` is not `Lone`, as `slice`. Never divergence. -/
theorem slice_to {w : World} {b : IoBuf} {hs : List Handle} (n : Usize)
    (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b (core.ops.range.RangeTo.mk n))
      { ok := fun c w' => n.val.toNat ≤ blen b ∧ Bufs w' (.buf c :: .buf b :: hs)
          ∧ view w' (.buf c) = (view w (.buf b)).map (·.extract 0 n.val.toNat)
          ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
        panic := ¬ n.val.toNat ≤ blen b
        crash := fun w' => n.val.toNat ≠ 0 ∧ ¬ Lone w b ∧ Stays (foot w [.buf b]) w w' } w := by
  first
  | exact Commonware.LawProof.slice_to
  | (apply Commonware.LawProof.slice_to <;> assumption)
  | (apply Commonware.LawProof.slice_to; done)

/-! ## Handles made and ended -/

/-- `Clone for IoBuf`: a second handle of the same bytes, the other handles spared. It may abort
the process when the share count would overflow, in a world that differs from the start only
in the cells of `b` (the count was incremented). -/
theorem clone_spared {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b)
      { ok := fun c w' => Bufs w' (.buf c :: .buf b :: hs) ∧ view w' (.buf c) = view w (.buf b)
          ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
        crash := fun w' => Stays (foot w [.buf b]) w w' } w := by
  first
  | exact Commonware.LawProof.clone_spared
  | (apply Commonware.LawProof.clone_spared <;> assumption)
  | (apply Commonware.LawProof.clone_spared; done)

/-- `Drop for IoBuf`: the other handles stay valid, keep their bytes and are spared. -/
theorem drop_buf {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.drop_buf_law
  | (apply Commonware.LawProof.drop_buf_law <;> assumption)
  | (apply Commonware.LawProof.drop_buf_law; done)

/-- `Drop for IoBufMut`: the other handles stay valid and keep their bytes. -/
theorem drop_mut {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.drop_mut
  | (apply Commonware.LawProof.drop_mut <;> assumption)
  | (apply Commonware.LawProof.drop_mut; done)

/-- `Drop for IoBufs`: the other handles stay valid, keep their bytes and are spared. -/
theorem drop_bufs {w : World} {b : IoBufs} {hs : List Handle} (hb : Bufs w (.bufs b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.drop_bufs
  | (apply Commonware.LawProof.drop_bufs <;> assumption)
  | (apply Commonware.LawProof.drop_bufs; done)

/-! ## Conversions -/

/-- `From<IoBuf> for IoBufMut`: a mutable handle of the same readable bytes, whether the
block is reused or copied. A shared `b` is copied and then dropped, so the others are spared. -/
theorem into_mut_spared {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufMut) b)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.buf b)
          ∧ len m = blen b ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.into_mut_spared
  | (apply Commonware.LawProof.into_mut_spared <;> assumption)
  | (apply Commonware.LawProof.into_mut_spared; done)

/-- `From<IoBuf> for IoBufs`: one chunk of the same bytes. -/
theorem buf_into_bufs {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b)
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = view w (.buf b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.buf_into_bufs
  | (apply Commonware.LawProof.buf_into_bufs <;> assumption)
  | (apply Commonware.LawProof.buf_into_bufs; done)

/-- `From<Vec<u8>> for IoBufs`: one chunk of the bytes of the vector. The vector holds fewer
than 2^63 bytes, as every Rust `Vec<u8>` does. -/
theorem bufs_from_vec {w : World} {hs : List Handle} (v : alloc.vec.Vec U8 alloc.alloc.Global)
    (hb : Bufs w hs) (_hv : v.size < 2 ^ 63) :
    wp (core.convert.From.«from» (Self := IoBufs) v)
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = some v
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.bufs_from_vec_of
  | (apply Commonware.LawProof.bufs_from_vec_of <;> assumption)
  | (apply Commonware.LawProof.bufs_from_vec_of; done)

/-! ## IoBufs and IoBufsMut -/

/-- `Default for IoBufs`: no bytes. -/
theorem bufs_default {w : World} {hs : List Handle} (hb : Bufs w hs) :
    wp (core.default.Default.default (Self := IoBufs))
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = some #[]
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.bufs_default
  | (apply Commonware.LawProof.bufs_default <;> assumption)
  | (apply Commonware.LawProof.bufs_default; done)

/-- `IoBufs::len`: the number of readable bytes when it fits a `usize`, nothing changed.
`IoBufs::len` adds the chunk sizes with `saturating_add` (bufs.rs `remaining`), and clones
of one block can show more than `2 ^ 64` bytes in total, so the law says nothing past that. -/
theorem bufs_len {w : World} {b : IoBufs} {hs : List Handle} (_hb : Bufs w (.bufs b :: hs)) :
    wp (IoBufs.len b)
      { ok := fun n w' => w' = w
          ∧ ∃ a, view w (.bufs b) = some a ∧ (a.size < 2 ^ 64 → n = ⟨a.size.toUInt64⟩) } w := by
  first
  | exact Commonware.LawProof.bufs_len
  | (apply Commonware.LawProof.bufs_len <;> assumption)
  | (apply Commonware.LawProof.bufs_len; done)

/-- `IoBufs::is_empty`: whether no byte is readable, nothing changed. -/
theorem bufs_is_empty {w : World} {b : IoBufs} {hs : List Handle}
    (_hb : Bufs w (.bufs b :: hs)) :
    wp (IoBufs.is_empty b)
      { ok := fun e w' => w' = w
          ∧ ∃ a, view w (.bufs b) = some a ∧ e = (a.size == 0) } w := by
  first
  | exact Commonware.LawProof.bufs_is_empty
  | (apply Commonware.LawProof.bufs_is_empty <;> assumption)
  | (apply Commonware.LawProof.bufs_is_empty; done)

/-- `IoBufs::append(c)`: the bytes of `c` follow the bytes of `b`, and `c` is consumed. An
empty `c` or an empty chunk of `b` is dropped, so the others are spared. It holds under any
cleanups `lent` of the caller: they run only at a panic, and the call does not panic. -/
theorem append {w : World} {b : IoBufs} {c : IoBuf} {hs : List Handle}
    {lent : List (IoBufs → M Unit)} (hb : Bufs w (.bufs b :: .buf c :: hs)) :
    wp (IoBufs.append b c lent)
      { ok := fun r w' => Bufs w' (.bufs r.2 :: hs)
          ∧ view w' (.bufs r.2)
            = (view w (.bufs b)).bind (fun x => (view w (.buf c)).map (x ++ ·))
          ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.append
  | (apply Commonware.LawProof.append <;> assumption)
  | (apply Commonware.LawProof.append; done)

/-- `IoBufsMut::coalesce`: one `IoBufMut` of the readable bytes, and `b` is consumed. `b`
shows fewer than 2^63 bytes (a read reply does: `ReadResult.size_lt`). -/
theorem coalesce {w : World} {b : IoBufsMut} {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) (_hn : ∀ v, view w (.muts b) = some v → v.size < 2 ^ 63) :
    wp (IoBufsMut.coalesce b)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.muts b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.coalesce_of
  | (apply Commonware.LawProof.coalesce_of <;> assumption)
  | (apply Commonware.LawProof.coalesce_of; done)

/-! ## The premises of the laws hold of runs of the generated code -/

/-- From any world, the generated `IoBufMut::with_capacity(4)`, `put_slice` of at most four
bytes and `freeze` end with a valid buffer that shows those bytes. So the premise
`Bufs w (.mut b :: hs)` of the laws on an `IoBufMut` and `Bufs w (.buf y :: hs)` of those on
an `IoBuf` hold of real runs, read through the laws alone. Premise: `src` has at most four
bytes. Each of the three runs ends in ok: the laws exclude a panic, a crash and divergence
there. -/
theorem laws_met (w : World) (src : Array U8) (hsrc : src.size ≤ 4) :
    ∃ w₁ b, Bufs w₁ [.mut b] ∧ view w₁ (.mut b) = some src ∧
      ∃ w₂ y, Bufs w₂ [.buf y] ∧ view w₂ (.buf y) = some src := by
  have h1 := with_capacity (w := w) (hs := []) ⟨4⟩ (bufs_nil w)
  simp only [wp] at h1
  cases hr1 : (IoBufMut.with_capacity ⟨4⟩).result w with
  | ok b w0 =>
    rw [hr1] at h1
    obtain ⟨hb0, hlen, hcap, -, -, -⟩ := h1
    obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp (view_isSome hb0)
    have ha0 : a = #[] := Array.eq_empty_of_size_eq_zero (by rw [view_size hb0 ha, hlen])
    subst ha0
    have h2 := put_slice (w := w0) (b := b) (hs := []) src hb0 (by omega)
    simp only [wp] at h2
    cases hr2 : (bytes.buf.buf_mut.BufMut.put_slice b src).result w0 with
    | ok r w1 =>
      rw [hr2] at h2
      obtain ⟨hb1, hv1, -, -, -, -⟩ := h2
      rw [ha] at hv1
      have hv1' : view w1 (.mut r.2) = some src := by simpa using hv1
      have h3 := freeze (w := w1) (b := r.2) (hs := []) hb1
      simp only [wp] at h3
      cases hr3 : (IoBufMut.freeze r.2).result w1 with
      | ok y w2 =>
        rw [hr3] at h3
        obtain ⟨hb2, hv2, -, -⟩ := h3
        exact ⟨w1, r.2, hb1, hv1', w2, y, hb2, by rw [hv2, hv1']⟩
      | _ => rw [hr3] at h3; simp [Post.holds] at h3
    | _ =>
      rw [hr2] at h2
      simp [Post.holds, hcap, hlen] at h2 <;> omega
  | _ => rw [hr1] at h1; simp [Post.holds] at h1

end Commonware.Buf
