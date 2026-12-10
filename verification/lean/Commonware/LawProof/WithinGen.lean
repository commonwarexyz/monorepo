import Commonware.LawProof.WithinCalc

/-!
# `Within BufRunEff` of every generated `iobuf` function

Two lemmas per function of `runtime/src/iobuf` (owner.rs, buf.rs) in the generated Lean,
callees first: `f.within_run`, proved by `within_walk`, says that every effect of `f` is a
cell operation other than `lock` and `rlock`, or a draw, so `f` never stops a poll.
`f.within_buf` is its weakening to `BufEff`. The lines marked `(ownerDrops)` hold for every
`OwnerDrops` table that meets `OwnerDropsRun`: the walk reaches the drop of a `Bytes`, whose
last drop runs the destructor the table gives its owner. The runtime's table meets it whenever
the table of the owner types it does not decode does (`ownerDropsOver_run`). The rest hold for
every table.

```text
 not here                              the walk stops at
 BufMut::put (generic T)               T's Buf methods and drop glue: put_within_of below
 resolve_range, IoBuf::slice           R's RangeBounds methods and drop glue: the _within_of
                                       lemmas below
 try_with_alignment, with_alignment,   Std.unknown_drop of a LayoutError: Result::ok drops the
 with_capacity, From<&[u8]>,           error, LayoutError has no Destruct instance, and the
 copy_from_slice                       fallback instance is an opaque
```

The walk accepts the `panic`, `ub`, `abort` and `div` leaves as `Within` does: they perform
no effect. Allocation failure (`handle_alloc_error`) and a count overflow are `M.abort`.
-/

namespace Commonware.LawProof

open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

within_lemma commonware_runtime.iobuf.buf.IoBufMut.AsRef_Slice.as_ref
within_lemma Owner.From_commonware_runtime_iobuf_owner_Descriptor.«from»
within_lemma commonware_runtime.iobuf.owner.Owner.empty
within_lemma commonware_runtime.iobuf.buf.IoBufMut.Default.default
within_lemma commonware_runtime.iobuf.owner.OwnerCell.new
within_lemma commonware_runtime.iobuf.owner.OwnerCell.empty
within_lemma commonware_runtime.iobuf.buf.IoBuf.Default.default
within_lemma commonware_runtime.iobuf.buf.IoBufMut.BufMut.remaining_mut
within_lemma commonware_runtime.iobuf.panic_advance
within_lemma commonware_runtime.iobuf.buf.IoBufMut.BufMut.advance_mut
within_lemma commonware_runtime.iobuf.buf.IoBufMut.BufMut.chunk_mut
/-- `BufMut::put_slice` of `IoBufMut` never stops a poll, when the drops its caller lends do not
either. Premise: each lent drop, at every buffer, is a buffer effect that is no lock. The length
check panics before any write, and the lent drops run there. -/
theorem _root_.commonware_runtime.iobuf.buf.IoBufMut.BufMut.put_slice.within_run (self : IoBufMut)
    (src : Array U8) (lent : List (IoBufMut → M Unit))
    (hl : ∀ x, M.AllWithin BufRunEff (lent.map fun e => e x)) :
    (IoBufMut.BufMut.put_slice self src lent).Within BufRunEff := by
  within_walk
  all_goals exact hl _

theorem _root_.commonware_runtime.iobuf.buf.IoBufMut.BufMut.put_slice.within_buf (self : IoBufMut)
    (src : Array U8) (lent : List (IoBufMut → M Unit))
    (hl : ∀ x, M.AllWithin BufRunEff (lent.map fun e => e x)) :
    (IoBufMut.BufMut.put_slice self src lent).Within BufEff :=
  within_buf_of_run (IoBufMut.BufMut.put_slice.within_run self src lent hl)

/-- `BufMut::put_bytes` of `IoBufMut`, as `put_slice`. -/
theorem _root_.commonware_runtime.iobuf.buf.IoBufMut.BufMut.put_bytes.within_run (self : IoBufMut)
    (val : U8) (cnt : Usize) (lent : List (IoBufMut → M Unit))
    (hl : ∀ x, M.AllWithin BufRunEff (lent.map fun e => e x)) :
    (IoBufMut.BufMut.put_bytes self val cnt lent).Within BufRunEff := by
  within_walk
  all_goals exact hl _

theorem _root_.commonware_runtime.iobuf.buf.IoBufMut.BufMut.put_bytes.within_buf (self : IoBufMut)
    (val : U8) (cnt : Usize) (lent : List (IoBufMut → M Unit))
    (hl : ∀ x, M.AllWithin BufRunEff (lent.map fun e => e x)) :
    (IoBufMut.BufMut.put_bytes self val cnt lent).Within BufEff :=
  within_buf_of_run (IoBufMut.BufMut.put_bytes.within_run self val cnt lent hl)

-- stopped: commonware_runtime.iobuf.buf.IoBufMut.BufMut.put
within_lemma commonware_runtime.iobuf.buf.IoBuf.AsRef_Slice.as_ref
within_lemma commonware_runtime.iobuf.buf.IoBuf.is_empty
within_lemma commonware_runtime.iobuf.owner.BytesOwner.AsRef_Slice.as_ref
within_lemma commonware_runtime.iobuf.owner.BytesOwner.as_ref_at
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.Owner.into_bytes

/-- `OwnerCell::get` reads the owner word and never stops a poll, when the drops its caller lends
do not either. Premise: each lent drop, at every cell, is a buffer effect that is no lock. A
read of a cell the world lacks, or of a word that does not decode, panics in the model
(`decode`), and the lent drops run there. -/
theorem _root_.commonware_runtime.iobuf.owner.OwnerCell.get.within_run (self : OwnerCell)
    (lent : List (OwnerCell → M Unit))
    (hl : ∀ x, M.AllWithin BufRunEff (lent.map fun e => e x)) :
    (OwnerCell.get self lent).Within BufRunEff := by
  within_walk
  all_goals exact hl _

theorem _root_.commonware_runtime.iobuf.owner.OwnerCell.get.within_buf (self : OwnerCell)
    (lent : List (OwnerCell → M Unit))
    (hl : ∀ x, M.AllWithin BufRunEff (lent.map fun e => e x)) :
    (OwnerCell.get self lent).Within BufEff :=
  within_buf_of_run (OwnerCell.get.within_run self lent hl)

within_lemma commonware_runtime.iobuf.owner.Owner.descriptor
within_lemma commonware_runtime.iobuf.owner.Owner.is_empty
within_lemma commonware_runtime.iobuf.owner.Owner.record
within_lemma commonware_runtime.iobuf.owner.Owner.storage
within_lemma commonware_runtime.iobuf.owner.Owner.refs
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.Owner.release_record
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.Owner.drop_shared_race_final
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.Owner.drop_unless_unique
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.Owner.drop_view
within_lemma commonware_runtime.iobuf.owner.FORMAT_64
within_lemma commonware_runtime.iobuf.owner.FORMAT
within_lemma commonware_runtime.iobuf.owner.Format.tail_shift
within_lemma commonware_runtime.iobuf.owner.Format.size_shift
within_lemma commonware_runtime.iobuf.owner.Format.tail_mask
within_lemma commonware_runtime.iobuf.owner.Format.unpack
within_lemma commonware_runtime.iobuf.owner.Descriptor.fields
within_lemma commonware_runtime.iobuf.owner.Descriptor.base
within_lemma commonware_runtime.iobuf.owner.Descriptor.layout
within_lemma commonware_runtime.iobuf.owner.Descriptor.release
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.Owner.release_unique
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBuf.Drop.drop
within_lemma (ownerDrops) Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from»
within_lemma commonware_runtime.iobuf.owner.Owner.allocate.closure_0
within_lemma commonware_runtime.iobuf.owner.Format.tail_field
within_lemma commonware_runtime.iobuf.owner.Format.pack
within_lemma commonware_runtime.iobuf.owner.Descriptor.new
within_lemma commonware_runtime.iobuf.owner.Owner.with_refs
within_lemma commonware_runtime.iobuf.owner.Owner.new
within_lemma commonware_runtime.iobuf.owner.native_record
within_lemma commonware_runtime.iobuf.owner.Owner.native.closure_0
within_lemma commonware_runtime.iobuf.owner.Owner.native
within_lemma commonware_runtime.iobuf.owner.Owner.allocate
within_lemma commonware_runtime.iobuf.buf.IoBufMut.try_with_alignment
within_lemma commonware_runtime.iobuf.buf.IoBufMut.with_alignment
within_lemma commonware_runtime.iobuf.buf.IoBufMut.with_capacity
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBufMut.From_RefSlice.«from»
within_lemma commonware_runtime.iobuf.owner.OwnerCell.load
within_lemma commonware_runtime.iobuf.owner.Descriptor.into_record_inline
within_lemma commonware_runtime.iobuf.owner.Owner.discard
within_lemma commonware_runtime.iobuf.owner.Owner.clone_shared
within_lemma commonware_runtime.iobuf.owner.OwnerCell.promote
within_lemma commonware_runtime.iobuf.buf.IoBuf.promote
within_lemma commonware_runtime.iobuf.buf.IoBuf.retain
within_lemma commonware_runtime.iobuf.buf.IoBuf.Clone.clone
within_lemma commonware_runtime.iobuf.buf.IoBufMut.AsMut_Slice.as_mut
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.Owner.release_view
within_lemma (ownerDrops) commonware_runtime.iobuf.owner.BytesOwner.Drop.drop

/-- The runtime's table meets the premise whenever the table of the other owner types does: the
destructor of its own owner type, `BytesOwner`, performs only buffer effects that are no lock,
given that the drops it reaches do (`BytesOwner.Drop.drop.within_run`). -/
instance ownerDropsOver_run (other : Commonware.RawBytes.OwnerDrops) [OwnerDropsRun other] :
    OwnerDropsRun (commonware_runtime.ownerDropsOver other) where
  run _ _ := by within_walk

/-- The table of owner types whose drop runs no code in the model, such as a static slice, an
array or a vector of bytes given to `Bytes::from_owner`. -/
def quietOwners : Commonware.RawBytes.OwnerDrops := ⟨fun _ _ => pure ()⟩

instance quietOwners_run : OwnerDropsRun quietOwners where
  run _ _ := M.within_pure _

/-- The premise holds at the runtime's generated table for a caller whose owner types drop
nothing: it is no empty assumption. -/
theorem ownerDropsOver_quiet_run : OwnerDropsRun (commonware_runtime.ownerDropsOver quietOwners) :=
  inferInstance

/-- At the runtime's own table the premise follows from the one about a caller's owner types.
Type class search does not unfold the instance `commonware_runtime.ownerDrops` to its table, so
this instance names it. -/
instance ownerDrops_run [OwnerDropsRun Commonware.RawBytes.callerOwners] :
    OwnerDropsRun commonware_runtime.ownerDrops :=
  ownerDropsOver_run Commonware.RawBytes.callerOwners
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBufMut.Drop.drop
within_lemma commonware_runtime.iobuf.buf.IoBufMut.len'
within_lemma commonware_runtime.iobuf.buf.IoBufMut.capacity
within_lemma commonware_runtime.iobuf.buf.IoBufMut.truncate
within_lemma commonware_runtime.iobuf.owner.Format.with_tail
within_lemma commonware_runtime.iobuf.owner.Descriptor.with_tail
within_lemma commonware_runtime.iobuf.owner.Descriptor.into_record
within_lemma commonware_runtime.iobuf.owner.Owner.frozen.closure_0
within_lemma commonware_runtime.iobuf.owner.Owner.frozen
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBufMut.freeze
within_lemma commonware_runtime.iobuf.buf.IoBuf.len'
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBuf.copy_from_slice
within_lemma commonware_runtime.iobuf.buf.IoBufMut.clear
-- stopped: commonware_runtime.iobuf.buf.resolve_range
-- stopped: commonware_runtime.iobuf.buf.IoBuf.slice
within_lemma commonware_runtime.iobuf.buf.IoBufMut.zeroed_with_alignment
within_lemma commonware_runtime.iobuf.buf.IoBufMut.zeroed
within_lemma commonware_runtime.iobuf.buf.IoBufMut.set_len

/-! ## Generic functions

A generic function calls the methods of its type parameter's instance. Its effects are buffer
effects when those of the methods are: the premises name each method the walk reaches.
-/

/-- `BufMut::put` of `IoBufMut` over a source of any type `T`. -/
theorem put_within_of {T : Type} [bytes.buf.buf_impl.Buf T] [core.marker.Destruct T]
    (hr : ∀ x : T, (bytes.buf.buf_impl.Buf.remaining x).Within BufEff)
    (hh : ∀ x : T, (bytes.buf.buf_impl.Buf.has_remaining x).Within BufEff)
    (hc : ∀ x : T, (bytes.buf.buf_impl.Buf.chunk x).Within BufEff)
    (ha : ∀ (x : T) n, (bytes.buf.buf_impl.Buf.advance x n).Within BufEff)
    (hd : ∀ x : T, (core.marker.Destruct.drop_glue x).Within BufEff)
    (b : IoBufMut) (src : T) : (IoBufMut.BufMut.put b src).Within BufEff := by
  within_walk

/-- `resolve_range` over a range of any type `R`. -/
theorem resolve_range_within_of {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize]
    (hs : ∀ r : R, (core.ops.range.RangeBounds.start_bound (T := Usize) r).Within BufEff)
    (he : ∀ r : R, (core.ops.range.RangeBounds.end_bound (T := Usize) r).Within BufEff)
    (hd : ∀ r : R, (core.marker.Destruct.drop_glue r).Within BufEff)
    (n : Usize) (r : R) : (resolve_range n r).Within BufEff := by
  within_walk

/-- `IoBuf::slice` over a range of any type `R`. -/
theorem slice_within_of {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize]
    (hs : ∀ r : R, (core.ops.range.RangeBounds.start_bound (T := Usize) r).Within BufEff)
    (he : ∀ r : R, (core.ops.range.RangeBounds.end_bound (T := Usize) r).Within BufEff)
    (hd : ∀ r : R, (core.marker.Destruct.drop_glue r).Within BufEff)
    (b : IoBuf) (r : R) : (IoBuf.slice b r).Within BufEff := by
  within_walk

-- Each call of these two has the cleanups of its unwind edge: the walk is longer.
set_option maxHeartbeats 1000000 in
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBuf.From_bytes_bytes_Bytes.«from»
set_option maxHeartbeats 1000000 in
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBuf.From_bytes_bytes_mut_BytesMut.«from»

end Commonware.LawProof
