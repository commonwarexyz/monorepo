import Commonware.Core.Run
import Commonware.Std.Bytes
import Commonware.Std.BytesMutRaw
import Commonware.Std.IterPinned
import Commonware.Std.Format
import Commonware.Std.Formatter
import Commonware.Std.FormatterLaws
import Commonware.Std.Panicking
import Commonware.Std.HashTableOps
import Commonware.Std.CoreOps
import Commonware.Std.NonZeroLaws

/-!
# Kernel cases of Std models against what Rust does

Each test states one behaviour of the Rust dependency, read from its source and seen in a run of
a program outside Commonware, at an input
where an earlier model gave another answer.

```text
 range_steps_past_end       1..=3 walked by next ends at 4..=3, end_bound Included(3)
 range_wraps_at_max         MAX..=MAX: next yields MAX, start wraps to 0 and sets exhausted,
                            end_bound Excluded(0)
 nonzero_new_zero           NonZero::new(0) is None, and no NonZero value holds 0
 io_errors_differ           two io::Error values with other contents are not equal
 pinned_ref_item_quiet      an item of the impl of IntoIterator for &C drops nothing
 pinned_owned_item_drops    an item of the impl by value drops as its type
 copy_to_bytes_overflow     copy_to_bytes(2^63) of a buffer that claims usize::MAX bytes
                            panics in BytesMut::with_capacity ("capacity overflow")
 utf8_pieces                literal pieces of 2, 3 and 4 byte characters decode
```

The cases of the last section run a model on a value whose trait methods or drop leave a
trace, and state what the dependency's source does with that value:

```text
 put_cuts_chunk_at_room               put into &mut [u8] takes min(chunk, room) per step
 put_too_long_asks_remaining_twice    put that does not fit asks src.remaining() twice
 write_fmt_argument_default_options   an argument of write_fmt sees no #, f keeps it
 display_u32_alt_writes_prefix        Display of 42u32 under # writes "", then "42"
 display_u32_alt_refused_prefix       a writer that refuses the "" gets no digits
 fold_drops_the_rest                  fold drops the Take it ends with, and its elements
 unwrap_err_runs_debug                Err(e).unwrap() runs e's Debug in the panic hook, on the
                                      message so far, then drops e while the panic unwinds
 unwrap_err_of_ok_runs_debug          Ok(t).unwrap_err() runs t's Debug and drops t the same way
 expect_err_message                   expect(msg) gives Debug the text "msg: "
 unwrap_err_debug_panic_aborts        a Debug that panics there aborts the process, no drop
 unwrap_err_debug_loops               a Debug that never returns: unwrap never returns
 unwrap_err_drop_panic_aborts         a drop of e that panics while unwinding aborts
 option_expect_none_panics            Option::expect formats only its &str: a panic at once
 try_from_u32_past_max                u32::try_from(2^32 as usize) is TryFromIntError(PosOverflow)
 try_from_int_error_text              its Debug writes TryFromIntError(PosOverflow)
 expect_try_from_u32_past_max         expect of it: that Debug, then a panic and nothing else
 try_from_slice_error_text            Debug of TryFromSliceError(()) writes TryFromSliceError(())
 unwrap_try_from_slice_short          <[u8; 4]>::try_from of 3 bytes, unwrapped: a panic
 absent_entry_text                    Debug of a hashbrown AbsentEntry writes AbsentEntry
```

The cases of the bytes section run the model of `Bytes` and `BytesMut` over raw memory in an
empty world (a Rust program runs the same inputs on bytes 1.12.1):

```text
 from_vec_empty_spare_counts       From<Vec<u8>> of an empty vector of capacity 10: a counted
                                   empty view of its buffer
 from_vec_no_capacity_is_new       ... of a vector of capacity 0: Bytes::new
 copy_from_slice_empty_is_new      copy_from_slice(&[]): to_vec has capacity 0, Bytes::new
 freeze_empty_with_capacity_counts BytesMut::with_capacity(10).freeze(): a counted empty view
 freeze_no_capacity_is_new         BytesMut::with_capacity(0).freeze(): Bytes::new
 extend_grows_by_raw_vec           capacities 3, 8, 24 for extends of 2, 2 and 20 bytes
 copy_to_bytes_empty_keeps_block   copy_to_bytes(3) whose put finds nothing left: a counted
                                   empty view of the block of 3 bytes
```
-/

namespace Commonware.Std.ModelTests

open Commonware core.iter.traits.iterator core.iter.traits.collect

/-- `1..=3` walked by `next`: 1, 2, 3, then `start` is 4 and the range is not exhausted. -/
theorem range_steps_past_end :
    Iterator.next (⟨3, 3, false⟩ : core.ops.range.RangeInclusive U64) =
        pure (some (3 : U64), ⟨4, 3, false⟩) ∧
      Iterator.next (⟨4, 3, false⟩ : core.ops.range.RangeInclusive U64) =
        pure (none, ⟨4, 3, false⟩) ∧
      core.ops.range.RangeBounds.end_bound (T := U64)
        (⟨4, 3, false⟩ : core.ops.range.RangeInclusive U64) = pure (.Included 3) :=
  ⟨rfl, rfl, rfl⟩

/-- `u64::MAX..=u64::MAX`: the step past the end wraps to 0 and sets `exhausted`, and the
exhausted range answers `Excluded(start)`. -/
theorem range_wraps_at_max :
    Iterator.next (⟨18446744073709551615, 18446744073709551615, false⟩ :
        core.ops.range.RangeInclusive U64) =
        pure (some (18446744073709551615 : U64), ⟨0, 18446744073709551615, true⟩) ∧
      core.ops.range.RangeBounds.end_bound (T := U64)
        (⟨0, 18446744073709551615, true⟩ : core.ops.range.RangeInclusive U64) =
        pure (.Excluded 0) :=
  ⟨rfl, rfl⟩

/-- `NonZero::new(0)` is `None`, and every `NonZero<u64>` holds a value that is not 0. -/
theorem nonzero_new_zero :
    core.num.nonzero.NonZero.new (0 : U64) = pure none ∧
      ∀ x : core.num.nonzero.NonZero U64, x.val ≠ 0 :=
  ⟨core.num.nonzero.NonZero.new_zero, fun x => x.ne⟩

/-- Two I/O errors whose contents differ are different values. -/
theorem io_errors_differ : (⟨0⟩ : core.io.error.Error) ≠ ⟨1⟩ := by decide

/-- An element whose drop writes a note. -/
private structure Loud where
  tag : Nat

private instance : core.marker.Destruct Loud := ⟨fun x => M.emit (.note "drop" [x.tag])⟩

/-- An item of the impl of `IntoIterator` for `&Vec<Loud>` is a reference: its drop runs
nothing. -/
theorem pinned_ref_item_quiet (x : Loud) :
    @core.mem.drop_glue (Iterator.Item (IntoIterator.IntoIter (Array Loud)))
      (@instDestructItemIntoIterPinned (Array Loud) Loud
        (IntoIterator.Pinned.ofRef (C := Array Loud)))
      x = pure () := rfl

/-- An item of the impl of `IntoIterator` for `Vec<Loud>` is owned: it drops as a `Loud`. -/
theorem pinned_owned_item_drops (x : Loud) :
    @core.mem.drop_glue (Iterator.Item (IntoIterator.IntoIter (Array Loud)))
      (@instDestructItemIntoIterPinned (Array Loud) Loud instIntoIteratorPinnedArray)
      x = M.emit (.note "drop" [x.tag]) := rfl

/-- A buffer that claims `usize::MAX` bytes and hands out zeros: `copy_to_bytes(2^63)`
passes the length check and panics at `BytesMut::with_capacity`. -/
theorem copy_to_bytes_overflow :
    (Commonware.Std.bufCopyToBytes (Self := Unit) (fun _ => pure ⟨18446744073709551615⟩)
        (fun _ => pure #[0, 0, 0, 0]) (fun s _ => pure ((), s)) () ⟨9223372036854775808⟩).run 10
        (World.init []) = .panic := by
  rfl

/-- Literal pieces with characters of 2, 3 and 4 bytes decode to those characters. -/
theorem utf8_pieces :
    Commonware.Std.Fmt.utf8 [0xC3, 0xA9] = "é" ∧
      Commonware.Std.Fmt.utf8 [0xE2, 0x82, 0xAC] = "€" ∧
      Commonware.Std.Fmt.utf8 [0xF0, 0x9D, 0x84, 0x9E] = "𝄞" := by
  decide

/-! ## The code of type parameters that a model runs -/

/-- A `Buf` whose `remaining` is always 2 and whose `chunk` is five bytes until the first
`advance`. -/
private structure LongChunk where
  done : Bool

private instance : bytes.buf.buf_impl.Buf LongChunk where
  remaining _ := pure ⟨2⟩
  has_remaining b := pure (!b.done)
  chunk _ := pure #[1, 2, 3, 4, 5]
  advance _ _ := pure ((), ⟨true⟩)

private instance : core.marker.Destruct LongChunk := ⟨fun _ => pure ()⟩

/-- `put` into a `&mut [u8]` of four bytes takes four bytes of the five-byte chunk and fills
the window. bytes 1.12.1 leaves `[1, 2, 3, 4]` and `remaining_mut() == 0`, with no panic. -/
theorem put_cuts_chunk_at_room :
    (bytes.buf.buf_mut.BufMut.put (⟨#[0, 0, 0, 0], 0⟩ : core.slice.MutSlice U8)
        (⟨false⟩ : LongChunk)).run 10 (World.init []) =
      .ok ((), ⟨#[1, 2, 3, 4], 4⟩) (World.init []) := by
  rfl

/-- A `Buf` of `n` bytes whose `remaining` writes a note. -/
private structure CountRem where
  n : Nat

private instance : bytes.buf.buf_impl.Buf CountRem where
  remaining b := do
    M.emit (.note "remaining" [])
    pure ⟨b.n.toUInt64⟩
  chunk b := pure (Array.replicate b.n 7)
  advance b k := pure ((), ⟨b.n - k.val.toNat⟩)

private instance : core.marker.Destruct CountRem := ⟨fun _ => pure ()⟩

/-- `put` of five bytes into a window of four asks `remaining` for the check and once more for
the panic's message, then panics. -/
theorem put_too_long_asks_remaining_twice (n : Nat) :
    (bytes.buf.buf_mut.BufMut.put (⟨#[0, 0, 0, 0], 0⟩ : core.slice.MutSlice U8)
        (⟨5⟩ : CountRem)).tree n =
      .op (.emit (.note "remaining" [])) fun _ =>
      .op (.emit (.note "remaining" [])) fun _ => .panic := by
  rfl

/-- An argument that writes `ALT` on a formatter with `#` and `COMPACT` otherwise. -/
private def altProbe : core.fmt.rt.Argument :=
  ⟨fun f => do f.write_str (if ← f.alternate then "ALT" else "COMPACT")⟩

/-- `write!(f, "{:?}", x)` in a `fmt` called under `{:#?}`: core formats `x` on a new
formatter of default options, so `x` writes `COMPACT`, and `f` keeps its `#`. -/
theorem write_fmt_argument_default_options :
    (do
      let (r, f) ← core.fmt.Formatter.write_fmt
        { core.fmt.Formatter.ofString "" with alt := true } ⟨#[0xc0, 0x00], #[altProbe]⟩
      pure (r, f.stringOut, f.alt)).run 5 (World.init []) =
      .ok (.Ok (), "COMPACT", true) (World.init []) := by
  rfl

/-- A writer that keeps each write, and refuses the write with index `fail`. -/
private structure Log where
  writes : List String
  fail : Nat

private instance : Cell Log where
  enc l := Cell.enc (l.writes, l.fail)
  dec v := (Cell.dec (T := List String × Nat) v).map fun p => ⟨p.1, p.2⟩
  dec_enc l := by cases l; simp

private instance : core.fmt.Write Log where
  write_str l s :=
    if l.writes.length = l.fail then pure (.Err ⟨⟩, l)
    else pure (.Ok (), { l with writes := l.writes ++ [s] })

/-- `Display::fmt(&42u32, f)` on a formatter with `#`: `pad_integral` writes the empty prefix,
then the digits. -/
theorem display_u32_alt_writes_prefix :
    (do
      let (r, f) ← core.fmt.Display.fmt (42 : U32)
        { core.fmt.Formatter.ofWriter (⟨[], 9⟩ : Log) with alt := true }
      pure (r, (Cell.dec (T := Log) f.state).map Log.writes)).run 5 (World.init []) =
      .ok (.Ok (), some ["", "42"]) (World.init []) := by
  rfl

/-- The same on a writer that refuses its first write: the `Err` of the empty prefix is the
answer, and the digits are not written. -/
theorem display_u32_alt_refused_prefix :
    (do
      let (r, f) ← core.fmt.Display.fmt (42 : U32)
        { core.fmt.Formatter.ofWriter (⟨[], 0⟩ : Log) with alt := true }
      pure (r, (Cell.dec (T := Log) f.state).map Log.writes)).run 5 (World.init []) =
      .ok (.Err ⟨⟩, some []) (World.init []) := by
  rfl

/-- `vec![Loud(1)].into_iter().take(0).fold(0, |a, _| a)`: `next` of the `Take` is `None` at
once, and `fold` drops the `Take` at its end, which drops the element it did not reach. -/
theorem fold_drops_the_rest :
    (Iterator.fold (⟨⟨[⟨1⟩]⟩, 0⟩ : core.iter.adapters.take.Take
        (alloc.vec.into_iter.IntoIter Loud alloc.alloc.Global)) (0 : U32)
        (fun acc _ => pure acc)).tree 5 =
      .op (.emit (.note "drop" [1])) fun _ => .ret 0 := by
  rfl

/-! ## `Bytes` and `BytesMut` over raw memory -/

section RawBytes

open Commonware.RawBytes

/-- What a run in an empty world returns: the length of the view, and whether a count keeps its
storage alive (`Bytes::new` and static views have none). -/
private def shape (m : M Bytes) : Option (Nat × Bool) :=
  match m.run 10 (World.init []) with
  | .ok b _ => some (b.len, b.kind.count?.isSome)
  | _ => none

/-- `From<Vec<u8>>` of an empty vector of capacity 10: `bytes` makes a `Shared` over its
buffer (`len != cap`), so the empty view is counted and its last drop frees the buffer. -/
theorem from_vec_empty_spare_counts : shape (Bytes.fromVecCap #[] 10) = some (0, true) := rfl

/-- A vector of capacity 0 owns no buffer: `Bytes::new`. -/
theorem from_vec_no_capacity_is_new : Bytes.fromVecCap #[] 0 = pure Bytes.new := rfl

/-- `copy_from_slice(&[])`: `to_vec` of an empty slice has capacity 0, so `Bytes::new`. -/
theorem copy_from_slice_empty_is_new : Bytes.copyFromSlice #[] = pure Bytes.new := rfl

/-- `BytesMut::with_capacity(10).freeze()`: `From<Vec<u8>>` of the empty vector of capacity
10, a counted empty view. -/
theorem freeze_empty_with_capacity_counts :
    shape (do let m ← BytesMut.withCapacity ⟨10⟩; m.freeze) = some (0, true) := rfl

/-- `BytesMut::with_capacity(0).freeze()`: `Bytes::new`. -/
theorem freeze_no_capacity_is_new :
    shape (do let m ← BytesMut.withCapacity ⟨0⟩; m.freeze) = some (0, false) := rfl

/-- From capacity 3: a reserve of 2 bytes on the empty vector fits, one of 2 more after 2 bytes
grows it to 8 (the minimum of `grow_amortized`), one of 20 more after 4 bytes grows it to 24
(`len + additional` beats `2 * cap`). -/
theorem extend_grows_by_raw_vec :
    (({ data := #[], cap := 3 } : BytesMut).reserved 2).cap = 3 ∧
      (({ data := #[1, 2], cap := 3 } : BytesMut).reserved 2).cap = 8 ∧
      (({ data := #[1, 2, 3, 4], cap := 8 } : BytesMut).reserved 20).cap = 24 :=
  ⟨rfl, rfl, rfl⟩

/-- A buffer over three bytes whose `remaining` answers 3 at its first call and 0 at every
later one: the cell counts the calls. -/
private structure Fade where
  asked : Sync.Atomic U64

private instance : bytes.buf.buf_impl.Buf Fade where
  remaining b := do
    let k ← Sync.Atomic.fetch_add b.asked 1
    pure (if k = 0 then ⟨3⟩ else ⟨0⟩)
  chunk _ := pure #[7, 7, 7]
  advance b _ := pure ((), b)

/-- `copy_to_bytes(3)` of it: the check sees 3 bytes, `put` sees none and appends nothing,
and `freeze` makes a counted empty view of the block of capacity 3, not `Bytes::new`. -/
theorem copy_to_bytes_empty_keeps_block :
    shape (do
      let f : Fade := ⟨← Sync.Atomic.new (0 : U64)⟩
      let (b, _) ← bytes.buf.buf_impl.Buf.copy_to_bytes f ⟨3⟩
      pure b) = some (0, true) := rfl

end RawBytes

/-! ## Panics that format a value -/

/-- An error whose `Debug` writes a note with the text before it and its number, and whose drop
writes the note `drop` with its number. -/
private structure NoteDebug where
  v : Nat

private instance : core.fmt.Debug NoteDebug :=
  ⟨fun x f => do M.emit (.note f.stringOut [x.v]); pure (.Ok (), f)⟩

private instance : core.marker.Destruct NoteDebug := ⟨fun x => M.emit (.note "drop" [x.v])⟩

/-- `Err(e).unwrap()`: core formats `e` with its `Debug` in the panic hook, on a formatter
over the message so far, then the panic unwinds and `unwrap_failed` drops `e`. -/
theorem unwrap_err_runs_debug (n : Nat) :
    ((core.result.Result.unwrap (.Err ⟨7⟩ : core.result.Result Unit NoteDebug)).tree n).erase =
      .op (.emit (.note "called `Result::unwrap()` on an `Err` value: " [7])) fun _ =>
        .op (.emit (.note "drop" [7])) fun _ => .panic := by
  rfl

/-- `Ok(t).unwrap_err()` formats and drops the `Ok` value the same way. -/
theorem unwrap_err_of_ok_runs_debug (n : Nat) :
    ((core.result.Result.unwrap_err (.Ok ⟨3⟩ : core.result.Result NoteDebug Unit)).tree n).erase =
      .op (.emit (.note "called `Result::unwrap_err()` on an `Ok` value: " [3])) fun _ =>
        .op (.emit (.note "drop" [3])) fun _ => .panic := by
  rfl

/-- `Err(e).expect(msg)`: the message is `msg`, then `": "`, then the error. -/
theorem expect_err_message (n : Nat) :
    ((core.result.Result.expect (.Err ⟨1⟩ : core.result.Result Unit NoteDebug) "m").tree n).erase =
      .op (.emit (.note "m: " [1])) fun _ => .op (.emit (.note "drop" [1])) fun _ => .panic := by
  rfl

/-- An error whose `Debug` panics, and whose drop writes a note. -/
private structure PanicDebug where

private instance : core.fmt.Debug PanicDebug := ⟨fun _ _ => M.panic⟩

private instance : core.marker.Destruct PanicDebug := ⟨fun _ => M.emit (.note "drop" [])⟩

/-- A panic while std's panic hook runs aborts the process at once: no unwinding, so the error
is never dropped. -/
theorem unwrap_err_debug_panic_aborts (n : Nat) :
    (core.result.Result.unwrap (.Err ⟨⟩ : core.result.Result Unit PanicDebug)).tree n =
      .abort := by
  rfl

/-- An error whose `Debug` never returns. -/
private structure LoopDebug where

private instance : core.fmt.Debug LoopDebug := ⟨fun _ _ => M.div⟩

private instance : core.marker.Destruct LoopDebug := ⟨fun _ => pure ()⟩

/-- Then `unwrap` never returns either: it does not panic. -/
theorem unwrap_err_debug_loops (n : Nat) :
    (core.result.Result.unwrap (.Err ⟨⟩ : core.result.Result Unit LoopDebug)).tree n = .div := by
  rfl

/-- An error whose `Debug` writes nothing and whose drop panics. -/
private structure BoomDrop where

private instance : core.fmt.Debug BoomDrop := ⟨fun _ f => pure (.Ok (), f)⟩

private instance : core.marker.Destruct BoomDrop := ⟨fun _ => M.panic⟩

/-- The drop of the error runs while the panic unwinds, so a panic in it aborts the process
("panic in a destructor during cleanup"). -/
theorem unwrap_err_drop_panic_aborts (n : Nat) :
    ((core.result.Result.unwrap (.Err ⟨⟩ : core.result.Result Unit BoomDrop)).tree n).erase =
      .abort := by
  rfl

/-- `Option::expect` on `None` formats only its `&str` message (Display of str, no caller code),
and `None` owns nothing: it panics at once. -/
theorem option_expect_none_panics :
    core.option.Option.expect (none : Option Nat) "m" = M.panic := rfl

/-- `u32::try_from` of a `usize` past `u32::MAX` is `Err(TryFromIntError(PosOverflow))`
(core/src/convert/num.rs `impl_try_from_upper_bounded!`). -/
theorem try_from_u32_past_max :
    core.convert.TryFrom.try_from (Self := U32) (⟨4294967296⟩ : Usize) =
      (pure (.Err ⟨.PosOverflow⟩) : M (core.result.Result U32 core.num.error.TryFromIntError)) :=
  rfl

/-- The derived `Debug` of that error on the message so far. -/
theorem try_from_int_error_text :
    core.fmt.Debug.fmt (⟨.PosOverflow⟩ : core.num.error.TryFromIntError)
      (core.fmt.Formatter.ofString "m: ") =
      pure (.Ok (), core.fmt.Formatter.ofString "m: TryFromIntError(PosOverflow)") := by
  rw [Commonware.Std.Fmt.debug_tryFromIntError_ofString]
  rfl

/-- `u32::try_from(x).expect("m")` for `x = 2^32`: the `Debug` of the error writes to the
message, which has no other effect, and the error's drop runs no code: a panic. -/
theorem expect_try_from_u32_past_max (n : Nat) :
    (do
      let r ← core.convert.TryFrom.try_from (Self := U32) (⟨4294967296⟩ : Usize)
      core.result.Result.expect (E := core.num.error.TryFromIntError) r "m" : M U32).tree n =
      .panic := by
  rfl

/-- The derived `Debug` of `TryFromSliceError(())`. -/
theorem try_from_slice_error_text :
    core.fmt.Debug.fmt (⟨⟩ : core.array.TryFromSliceError) (core.fmt.Formatter.ofString "") =
      pure (.Ok (), core.fmt.Formatter.ofString "TryFromSliceError(())") := by
  rw [Commonware.Std.Fmt.debug_tryFromSliceError_ofString]
  rfl

/-- `<[u8; 4]>::try_from(&[1, 2, 3][..]).unwrap()`: the slice is too short, the error's
`Debug` writes to the message, and the panic follows. -/
theorem unwrap_try_from_slice_short (n : Nat) :
    (core.result.Result.unwrap (core.array.try_from_slice (4 : Usize) #[(1 : U8), 2, 3])).tree n =
      .panic := by
  rfl

/-- The `Debug` of a hashbrown `AbsentEntry` writes its name and reads nothing of the table. -/
theorem absent_entry_text (e : hashbrown.table.AbsentEntry U64 Unit) :
    core.fmt.Debug.fmt e (core.fmt.Formatter.ofString "m: ") =
      pure (.Ok (), core.fmt.Formatter.ofString "m: AbsentEntry") :=
  Commonware.Std.Fmt.debug_absentEntry_ofString e "m: "


/-! ## core::panicking: panics whose message formats a value (Std/Panicking.lean) -/

/-- A value whose `Debug` writes a note with its number and returns `Err`. -/
private structure ErrDebug where
  v : Nat

private instance : core.fmt.Debug ErrDebug :=
  ⟨fun x f => do M.emit (.note "err" [x.v]); pure (.Err ⟨⟩, f)⟩

/-- A failed `assert_eq!(a, b)`: core formats `a`, then `b`, each after its label, in the hook,
then the panic unwinds. -/
theorem assert_failed_formats_both (n : Nat) :
    (core.panicking.assert_failed .Eq (⟨1⟩ : NoteDebug) (⟨2⟩ : NoteDebug) none).tree n =
      .op (.emit (.note "assertion `left == right` failed\n  left: " [1])) fun _ =>
        .op (.emit (.note "assertion `left == right` failed\n  left: \n right: " [2])) fun _ =>
          .panic := by
  rfl

/-- `assert_ne!` writes its operator. -/
theorem assert_failed_ne_text (n : Nat) :
    (core.panicking.assert_failed .Ne (⟨1⟩ : NoteDebug) () none).tree n =
      .op (.emit (.note "assertion `left != right` failed\n  left: " [1])) fun _ => .panic := by
  rfl

/-- A `Debug` of the left value that returns `Err` ends the message: the right value is not
formatted. -/
theorem assert_failed_err_stops (n : Nat) :
    (core.panicking.assert_failed .Eq (⟨1⟩ : ErrDebug) (⟨2⟩ : NoteDebug) none).tree n =
      .op (.emit (.note "err" [1])) fun _ => .panic := by
  rfl

/-- A `Debug` that panics in the hook aborts the process. -/
theorem assert_failed_debug_panic_aborts (n : Nat) :
    (core.panicking.assert_failed .Eq (⟨⟩ : PanicDebug) (⟨2⟩ : NoteDebug) none).tree n =
      .abort := by
  rfl

/-- A `Debug` that never returns: the panic never happens. -/
theorem assert_failed_debug_loops (n : Nat) :
    (core.panicking.assert_failed .Eq (⟨⟩ : LoopDebug) (⟨2⟩ : NoteDebug) none).tree n = .div := by
  rfl

/-- A failed `assert_eq!(a, b, "{}", x)`: the message's own arguments come first. -/
theorem assert_failed_args_first (n : Nat) :
    (core.panicking.assert_failed .Eq (⟨1⟩ : NoteDebug) (⟨2⟩ : NoteDebug)
        (some ⟨#[0xC0, 0], #[⟨core.fmt.Debug.fmt (⟨3⟩ : NoteDebug)⟩]⟩)).tree n =
      .op (.emit (.note "assertion `left == right` failed: " [3])) fun _ =>
        .op (.emit (.note "assertion `left == right` failed: \n  left: " [1])) fun _ =>
          .op (.emit (.note "assertion `left == right` failed: \n  left: \n right: " [2]))
            fun _ => .panic := by
  rfl

/-- `panic!("{x:?}")`: `panic_fmt` formats `x` in the hook, then panics. -/
theorem panic_fmt_runs_debug (n : Nat) :
    (core.panicking.panic_fmt ⟨#[0xC0, 0], #[⟨core.fmt.Debug.fmt (⟨5⟩ : NoteDebug)⟩]⟩).tree n =
      .op (.emit (.note "" [5])) fun _ => .panic := by
  rfl

/-- `panic!("{x:?}")` of a value whose `Debug` panics aborts. -/
theorem panic_fmt_debug_panic_aborts (n : Nat) :
    (core.panicking.panic_fmt ⟨#[0xC0, 0], #[⟨core.fmt.Debug.fmt (⟨⟩ : PanicDebug)⟩]⟩).tree n =
      .abort := by
  rfl

/-- `panic!("{}", x)`: `panic_display` runs the `Display` of `x`. A string displays with no code of
the caller, and the panic follows. -/
theorem panic_display_str_panics : core.panicking.panic_display "boom" = (M.panic : M Empty) :=
  M.ext fun _ => rfl

/-- A non-unwinding panic aborts after its message. -/
theorem panic_nounwind_fmt_aborts (n : Nat) :
    (core.panicking.panic_nounwind_fmt ⟨#[0xC0, 0], #[⟨core.fmt.Debug.fmt (⟨4⟩ : NoteDebug)⟩]⟩
        false).tree n =
      .op (.emit (.note "" [4])) fun _ => .abort := by
  rfl


/-! ## hashbrown tables (Std/HashTableOps.lean) -/

section HashTableOps
open Commonware.Std.HashTable

/-- The generic group code reports a byte one bit away from the tag after a true match. On a
little endian target that byte comes after the match, on a big endian one before it. SSE2 and
NEON match exactly. -/
theorem generic_tag_match_false_positive :
    Group.matchTag (.generic true) [0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] 0 = [0, 1] ∧
    Group.matchTag (.generic true) [1, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] 0 = [1] ∧
    Group.matchTag (.generic false) [1, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] 0 = [0, 1] ∧
    Group.matchTag .neon [0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] 0 = [0] := by
  decide

/-- A table of fewer buckets than a group reads padding `EMPTY` bytes, then the copy of its first
bytes: 4 buckets under SSE2, read from bucket 2. -/
theorem small_group_wraps :
    groupAt 16 #[1, 0xFF, 2, 0x80] 2 =
      [2, 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1, 0xFF] := by
  decide

/-- The rule of `erase` with SSE2 in a table of 32 buckets: a bucket in a run of 16 or more bytes
without `EMPTY` (here bucket 15 of 16 full ones) becomes `DELETED`, so that a probe goes on past it. -/
theorem erase_in_full_run_deletes :
    let c := (List.replicate 16 0 ++ List.replicate 16 0xFF).toArray
    16 ≤ leadingZeros 16 (matchEmpty (groupAt 16 c ((15 + 32 * 16 - 16) % 32))) +
      trailingZeros 16 (matchEmpty (groupAt 16 c 15)) := by
  decide

/-- With an `EMPTY` byte within reach (bucket 14 of 15 full ones) the bucket becomes `EMPTY`. -/
theorem erase_near_empty_empties :
    let c := (List.replicate 15 0 ++ List.replicate 17 0xFF).toArray
    leadingZeros 16 (matchEmpty (groupAt 16 c ((14 + 32 * 16 - 16) % 32))) +
      trailingZeros 16 (matchEmpty (groupAt 16 c 14)) < 16 := by
  decide

end HashTableOps

set_option maxRecDepth 20000 in
/-- The text that the `Display` of a `TryGetError` writes on an empty `String`. -/
example :
    (match (core.fmt.Display.fmt (bytes.TryGetError.mk ⟨5⟩ ⟨3⟩)
        (core.fmt.Formatter.ofString "")).run 20 (World.init []) with
      | .ok (_, f) _ => some f.stringOut
      | _ => none) =
    some "Not enough bytes remaining in buffer to read value (requested 5 but only 3 available)" := by
  rfl

end Commonware.Std.ModelTests
