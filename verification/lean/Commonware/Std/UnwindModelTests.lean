import Commonware.Std.VecDrain
import Commonware.Std.BytesAdapters
import Commonware.Std.FnState
import Commonware.Std.BytesMutRaw
import Commonware.Std.Hex
import Commonware.Std.CoreArray
import Commonware.Std.Adapters
import Commonware.Std.VecBufMut
import Commonware.Std.Deque

/-!
# Kernel tests: a model drops what it owns while a panic unwinds

Each case gives a model a value whose destructor aborts the process, and makes something panic
first. Rust drops the value while that panic unwinds, so the process aborts: the model ends in
`crash`, where a model that skipped the drop would end in a plain panic. The cases of `Vec::push`
and `BytesMut::extend_from_slice` are the capacity overflow of a growth.

```text
 model                         panics first              then drops         outcome
 Vec::drain                    start_bound or end_bound  the range          crash
 drop of a bytes Chain         the drop of a             b                  crash
 Option::map'lend              the callable's call       the callable       crash
 Option::map_or                f                         default            crash
 Option::filter                the predicate             the value          crash
 const_hex::encode             as_ref                    data               crash
 BufMut::put (default, &mut)   src.remaining()           src                crash
 array::from_fn'lend           the second call           the callable       crash
 array::from_fn'lend           the second call           the first element  crash
 <[T]>::to_vec                 the second clone          the first clone    crash
 drop of a Range              the drop of start         end                crash
 drop of a pair                the drop of the first     the second         crash
 drop of ((a, b), c)           the drop of a             b, then c          crash
 drop of (a, (b, c))           the drop of b             c                  crash
 drop of Some((a, b))          the drop of a             b                  crash
 Bytes::from_owner             as_ref                    the owner (table)  crash
 Vec::push                     the capacity at usize::MAX  the value        a panic that
                                                                            drops the value
 BytesMut::extend_from_slice   a growth past isize::MAX  -                  panic
 drop of [a, b, c]: a          the drop of a             b, then c          crash
   VecDeque, a BTreeMap, a
   vec::IntoIter, Vec::truncate
```
-/

namespace Commonware.Std.UnwindModelTests

open Commonware Commonware.Runtime

/-- A range whose bounds panic as its flags say, and whose drop aborts the process. -/
structure LoudRange where
  startPanics : Bool
  endPanics : Bool

instance : core.ops.range.RangeBounds LoudRange Usize where
  start_bound r := if r.startPanics then M.panic else pure .Unbounded
  end_bound r := if r.endPanics then M.panic else pure .Unbounded

instance : core.marker.Destruct LoudRange := ⟨fun _ => M.abort⟩

/-- A value whose drop panics. -/
structure PanicDrop where
  id : Nat

/-- A value whose drop aborts the process. -/
structure AbortDrop where
  id : Nat

instance : core.marker.Destruct PanicDrop := ⟨fun _ => M.panic⟩
instance : core.marker.Destruct AbortDrop := ⟨fun _ => M.abort⟩

/-- `v.drain(r)` where `r.start_bound()` panics: `slice::range` owns `r` and drops it while
the panic unwinds. -/
theorem drain_drops_range_when_start_bound_panics (w : World) :
    (alloc.vec.Vec.drain (T := U8) (A := alloc.alloc.Global) #[1, 2, 3]
      (LoudRange.mk true false)).result w = .crash w := by
  have h : (alloc.vec.Vec.drain (T := U8) (A := alloc.alloc.Global) #[1, 2, 3]
      (LoudRange.mk true false)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- `v.drain(r)` where `r.end_bound()` panics: the same drop of `r`. -/
theorem drain_drops_range_when_end_bound_panics (w : World) :
    (alloc.vec.Vec.drain (T := U8) (A := alloc.alloc.Global) #[1, 2, 3]
      (LoudRange.mk false true)).result w = .crash w := by
  have h : (alloc.vec.Vec.drain (T := U8) (A := alloc.alloc.Global) #[1, 2, 3]
      (LoudRange.mk false true)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- Dropping `Chain { a, b }` where the drop of `a` panics: drop glue still drops `b`, whose
drop aborts. -/
theorem chain_drops_b_when_a_panics (w : World) :
    (core.mem.drop_glue (bytes.buf.chain.Chain.mk (PanicDrop.mk 0) (AbortDrop.mk 0))).result w
      = .crash w := by
  have h : (core.mem.drop_glue (bytes.buf.chain.Chain.mk (PanicDrop.mk 0)
      (AbortDrop.mk 0))).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- A callable that panics at every call, after the drops its caller lends it, and whose drop
aborts. -/
def alwaysPanics : Commonware.Std.FnSt Unit (Unit → U32 → M (U32 × Unit)) :=
  Commonware.Std.FnSt.ofParts (fun lent s _ => M.unwinding (lent.map (· s)) M.panic) ()
    (fun _ => M.abort)

/-- `Some(1).map(f)` where the call of `f` panics: `map` owns `f` and drops it while the
panic unwinds. -/
theorem map_lend_drops_callable_when_call_panics (w : World) :
    (core.option.Option.map'lend (some (1 : U32)) alwaysPanics).result w = .crash w := by
  have h : (core.option.Option.map'lend (some (1 : U32)) alwaysPanics).run 0 w = .crash w :=
    rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

open Commonware.RawBytes in
/-- `b.extend_from_slice(s)` on a vector of capacity `2^62 + 1` holding one byte, with
`2^62 + 1` more bytes: `reserve` grows to `max(2 cap, len + s.len(), 8) = 2^63 + 2` bytes,
past `isize::MAX`, and panics before any byte is written. -/
theorem extend_from_slice_panics_past_isize_max (s : Array U8) (hs : s.size = 2 ^ 62 + 1) :
    BytesMut.extendFromSlice { data := #[1], cap := 2 ^ 62 + 1 } s = M.panic := by
  have hadd : (Commonware.Raw.usize s.size).val.toNat = 2 ^ 62 + 1 := by rw [hs]; rfl
  have hr : BytesMut.reserve { data := #[1], cap := 2 ^ 62 + 1 } (Commonware.Raw.usize s.size) =
      M.panic := by
    simp only [BytesMut.reserve, hadd]
    rfl
  simp only [BytesMut.extendFromSlice, hr]
  exact M.ext fun _ => rfl

open Commonware.RawBytes in
/-- Within its capacity the same call writes the bytes and keeps the capacity. -/
theorem extend_from_slice_within_capacity :
    BytesMut.extendFromSlice { data := #[1], cap := 4 } #[2, 3] =
      pure ((), { data := #[1, 2, 3], cap := 4 }) := rfl

/-- A value whose `as_ref` panics and whose drop aborts. -/
structure LoudSrc where
  id : Nat

instance : core.convert.AsRef LoudSrc (Array U8) := ⟨fun _ => M.panic⟩
instance : core.marker.Destruct LoudSrc := ⟨fun _ => M.abort⟩

/-- A buffer whose `remaining` panics and whose drop aborts. -/
instance : bytes.buf.buf_impl.Buf LoudSrc where
  remaining _ := M.panic
  chunk _ := pure #[]
  advance s _ := pure ((), s)

/-- `Some(1).map_or(d, f)` where `f` panics: `map_or` owns `d` and drops it. -/
theorem map_or_drops_default_when_f_panics (w : World) :
    (core.option.Option.map_or (some (1 : U32)) (AbortDrop.mk 0)
      (fun _ => (M.panic : M AbortDrop))).result w = .crash w := by
  have h : (core.option.Option.map_or (some (1 : U32)) (AbortDrop.mk 0)
      (fun _ => (M.panic : M AbortDrop))).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- `Some(x).filter(p)` where `p` panics: `filter` owns `x` and drops it. -/
theorem filter_drops_value_when_predicate_panics (w : World) :
    (core.option.Option.filter (some (AbortDrop.mk 0))
      (fun _ => (M.panic : M Bool))).result w = .crash w := by
  have h : (core.option.Option.filter (some (AbortDrop.mk 0))
      (fun _ => (M.panic : M Bool))).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- `const_hex::encode(data)` where `data.as_ref()` panics: `encode` owns `data`. -/
theorem encode_drops_data_when_as_ref_panics (w : World) :
    (const_hex.encode (LoudSrc.mk 0)).result w = .crash w := by
  have h : (const_hex.encode (LoudSrc.mk 0)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- The provided `BufMut::put(src)` where `src.remaining()` panics: `put` owns `src`. -/
theorem put_drops_src_when_remaining_panics (w : World) :
    (Commonware.Std.putDefault (Self := Unit) (fun _ => pure ⟨8⟩) (fun s _ => pure ((), s))
      (fun _ => M.panic) () (LoudSrc.mk 0)).result w = .crash w := by
  have h : (Commonware.Std.putDefault (Self := Unit) (fun _ => pure ⟨8⟩)
      (fun s _ => pure ((), s)) (fun _ => M.panic) () (LoudSrc.mk 0)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- `put` into `&mut [u8]` where `src.remaining()` panics: the same drop of `src`. -/
theorem mut_slice_put_drops_src_when_remaining_panics (w : World) :
    (Commonware.Std.mutSlicePut ⟨#[0, 0], 0⟩ (LoudSrc.mk 0)).result w = .crash w := by
  have h : (Commonware.Std.mutSlicePut ⟨#[0, 0], 0⟩ (LoudSrc.mk 0)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- The callable of `from_fn`: index 0 gives 7, index 1 panics after the drops its caller lends
it, and its drop aborts. -/
def secondPanics : Commonware.Std.FnSt Unit (Unit → Usize → M (U64 × Unit)) :=
  Commonware.Std.FnSt.ofParts
    (fun lent s i => if i.val = 0 then pure (7, ()) else M.unwinding (lent.map (· s)) M.panic) ()
    (fun _ => M.abort)

/-- `array::from_fn` of length 2 whose second call panics: the generator drops the callable. -/
theorem from_fn_drops_callable_when_call_panics (w : World) :
    (core.array.from_fn'lend (T := U64) (N := ⟨2⟩) secondPanics).result w = .crash w := by
  have h : (core.array.from_fn'lend (T := U64) (N := ⟨2⟩) secondPanics).run 0 w
      = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- An endpoint whose drop panics, or aborts the process when `abort` is set. -/
structure LoudEnd where
  abort : Bool

instance : core.marker.Destruct LoudEnd := ⟨fun e => if e.abort then M.abort else M.panic⟩

/-- The callable of `from_fn`: index 0 gives an element whose drop aborts, index 1 panics after
the drops its caller lends it, and its drop runs nothing. -/
def secondPanicsLoud : Commonware.Std.FnSt Unit (Unit → Usize → M (LoudEnd × Unit)) :=
  Commonware.Std.FnSt.ofParts
    (fun lent s i => if i.val = 0 then pure (⟨true⟩, ()) else M.unwinding (lent.map (· s)) M.panic)
    () (fun _ => pure ())

/-- `array::from_fn` of length 2 whose second call panics: the `Guard` drops the first element. -/
theorem from_fn_drops_made_when_call_panics (w : World) :
    (core.array.from_fn'lend (T := LoudEnd) (N := ⟨2⟩) secondPanicsLoud).result w = .crash w := by
  have h : (core.array.from_fn'lend (T := LoudEnd) (N := ⟨2⟩) secondPanicsLoud).run 0 w
      = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- An element whose clone panics when `boom` is set and whose drop aborts the process. -/
structure LoudClone where
  boom : Bool

instance : core.clone.Clone LoudClone := ⟨fun c => if c.boom then M.panic else pure c⟩
instance : core.marker.Destruct LoudClone := ⟨fun _ => M.abort⟩

/-- `<[T]>::to_vec` whose second clone panics: `DropGuard` leaves the first clone to the drop of
the vector. -/
theorem to_vec_drops_made_when_clone_panics (w : World) :
    (alloc.slice.Slice.to_vec #[LoudClone.mk false, LoudClone.mk true]).result w = .crash w := by
  have h : (alloc.slice.Slice.to_vec #[LoudClone.mk false, LoudClone.mk true]).run 0 w
      = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- Dropping `start..end` where the drop of `start` panics: drop glue still drops `end`. -/
theorem range_drops_end_when_start_panics (w : World) :
    (core.mem.drop_glue (core.ops.range.Range.mk (LoudEnd.mk false) (LoudEnd.mk true))).result w
      = .crash w := by
  have h : (core.mem.drop_glue (core.ops.range.Range.mk (LoudEnd.mk false)
      (LoudEnd.mk true))).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- Dropping `(a, b)` where the drop of `a` panics: tuple drop glue still drops `b`. -/
theorem pair_drops_second_when_first_panics (w : World) :
    (core.mem.drop_glue (PanicDrop.mk 0, AbortDrop.mk 1)).result w = .crash w := by
  have h : (core.mem.drop_glue (PanicDrop.mk 0, AbortDrop.mk 1)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- A part whose drop does nothing. -/
structure QuietPart where
  id : Nat

instance : core.marker.Destruct QuietPart := ⟨fun _ => pure ()⟩

/-- Dropping `((a, b), c)` where the drop of `a` panics: the inner pair drops `b`, then the
outer pair drops `c`. -/
theorem nested_pair_drops_outer_second_when_inner_first_panics (w : World) :
    (core.mem.drop_glue ((PanicDrop.mk 0, QuietPart.mk 1), AbortDrop.mk 2)).result w
      = .crash w := by
  have h : (core.mem.drop_glue ((PanicDrop.mk 0, QuietPart.mk 1), AbortDrop.mk 2)).run 0 w
      = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- Dropping `(a, (b, c))` where the drop of `b` panics: the inner pair still drops `c`. -/
theorem nested_pair_drops_last_when_middle_panics (w : World) :
    (core.mem.drop_glue (QuietPart.mk 0, (PanicDrop.mk 1, AbortDrop.mk 2))).result w
      = .crash w := by
  have h : (core.mem.drop_glue (QuietPart.mk 0, (PanicDrop.mk 1, AbortDrop.mk 2))).run 0 w
      = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- Dropping `Some((a, b))` where the drop of `a` panics: the pair inside still drops `b`. -/
theorem option_pair_drops_second_when_first_panics (w : World) :
    (core.mem.drop_glue (some (PanicDrop.mk 0, AbortDrop.mk 1))).result w = .crash w := by
  have h : (core.mem.drop_glue (some (PanicDrop.mk 0, AbortDrop.mk 1))).run 0 w = .crash w :=
    rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- A table of owner destructors each of which aborts the process. -/
def abortingOwners : Commonware.RawBytes.OwnerDrops := ⟨fun _ _ => M.abort⟩

/-- `Bytes::from_owner(o)` where `o.as_ref()` panics: the `Bytes` that holds the box drops
while the panic unwinds, its count goes from 1 to 0, and the table runs the owner's destructor. -/
theorem from_owner_drops_owner_when_as_ref_panics :
    ∃ w', (letI := abortingOwners
      Commonware.RawBytes.Bytes.fromOwner (T := U8) (fun _ => M.panic) 9 7).result
        (World.init []) = .crash w' := by
  obtain ⟨w', h⟩ : ∃ w', (letI := abortingOwners
      Commonware.RawBytes.Bytes.fromOwner (T := U8) (fun _ => M.panic) 9 7).run 0
        (World.init []) = .crash w' := ⟨_, rfl⟩
  exact ⟨w', (M.result_eq_run _ _ 0 (by rw [h]; intro e; cases e)).trans h⟩

/-- `v.push(x)` at length `usize::MAX` (a zero-sized element): the capacity panic drops `x`. -/
theorem push_drops_value_at_capacity_overflow {T : Type} [core.marker.Destruct T]
    (v : alloc.vec.Vec T alloc.alloc.Global) (x : T) (h : ¬ v.size + 1 < 2 ^ 64) :
    alloc.vec.Vec.push v x = M.unwinding [core.mem.drop_glue x] M.panic := by
  simp [alloc.vec.Vec.push, h]

/-- `put` of a `Vec<u8>` where `src.remaining()` panics: the impl's own `put` owns `src`. -/
theorem vec_put_drops_src_when_remaining_panics (w : World) :
    (bytes.buf.buf_mut.BufMut.put (Self := alloc.vec.Vec U8 alloc.alloc.Global) #[1]
      (LoudSrc.mk 0)).result w = .crash w := by
  have h : (bytes.buf.buf_mut.BufMut.put (Self := alloc.vec.Vec U8 alloc.alloc.Global) #[1]
      (LoudSrc.mk 0)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- An element whose drop panics, aborts the process or does nothing, as its tag says. -/
inductive SliceElem where
  | panics
  | aborts
  | quiet

instance : core.marker.Destruct SliceElem := ⟨fun
  | .panics => M.panic
  | .aborts => M.abort
  | .quiet => pure ()⟩

/-- The elements `[panics, quiet, aborts]`. -/
def sliceElems : List SliceElem := [.panics, .quiet, .aborts]

/-- A `VecDeque` whose first element panics in its drop: the later ones still drop while the
panic unwinds (its halves drop as one slice each, `Dropper`), so the third aborts the process. -/
theorem deque_drops_rest_when_an_element_panics (w : World) :
    (core.mem.drop_glue (⟨sliceElems⟩ :
      alloc.collections.vec_deque.VecDeque SliceElem alloc.alloc.Global)).result w = .crash w := by
  have h : (core.mem.drop_glue (⟨sliceElems⟩ :
      alloc.collections.vec_deque.VecDeque SliceElem alloc.alloc.Global)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- A `BTreeMap` whose first key panics in its drop: its value, then the later entries still
drop (`drop_key_val`, `DropGuard`). -/
theorem btree_map_drops_rest_when_a_key_panics (w : World) :
    (core.mem.drop_glue (⟨[(SliceElem.panics, SliceElem.quiet), (.quiet, .aborts)]⟩ :
      alloc.collections.btree.map.BTreeMap SliceElem SliceElem alloc.alloc.Global)).result w =
      .crash w := by
  have h : (core.mem.drop_glue (⟨[(SliceElem.panics, SliceElem.quiet), (.quiet, .aborts)]⟩ :
      alloc.collections.btree.map.BTreeMap SliceElem SliceElem alloc.alloc.Global)).run 0 w =
      .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- A `vec::IntoIter` drops the elements it has not yielded as a slice. -/
theorem into_iter_drops_rest_when_an_element_panics (w : World) :
    (core.mem.drop_glue (⟨sliceElems⟩ :
      alloc.vec.into_iter.IntoIter SliceElem alloc.alloc.Global)).result w = .crash w := by
  have h : (core.mem.drop_glue (⟨sliceElems⟩ :
      alloc.vec.into_iter.IntoIter SliceElem alloc.alloc.Global)).run 0 w = .crash w := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

/-- `Vec::truncate(0)` drops the tail as a slice: the same three elements end in an abort. -/
theorem truncate_drops_rest_when_an_element_panics (w : World) :
    ∃ w', (alloc.vec.Vec.truncate (A := alloc.alloc.Global) sliceElems.toArray ⟨0⟩).result w =
      .crash w' := by
  obtain ⟨w', h⟩ : ∃ w', (alloc.vec.Vec.truncate (A := alloc.alloc.Global) sliceElems.toArray
      ⟨0⟩).run 0 w = .crash w' := ⟨_, rfl⟩
  exact ⟨w', (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h⟩

/-- The loop of drops that the slice drop replaced stops at the first panic: on the same
elements it panics and never reaches the abort, so each test above refuses it. -/
theorem dropAll_stops_at_the_first_panic (w : World) :
    (Commonware.Std.dropAll sliceElems).result w = .panic := by
  have h : (Commonware.Std.dropAll sliceElems).run 0 w = .panic := rfl
  exact (M.result_eq_run _ w 0 (by rw [h]; intro e; cases e)).trans h

end Commonware.Std.UnwindModelTests
