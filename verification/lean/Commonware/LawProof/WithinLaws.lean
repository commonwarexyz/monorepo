import Commonware.LawProof.WithinGen

/-!
# The `X_within` and `X_noIssue` companions over the generated `iobuf`

Each `X_within` of `Std/BufferLawsAlways.lean` and `Std/BufferLawsBytes.lean`, stated over
the names of the generated code, is one call of `within_walk`: the walk unfolds the class method to the
generated function and closes it with that function's lemma of `WithinGen.lean`. Each
`X_noIssue` follows by `noIssue_of_within`.

```text
 law                    computation over the generated code           instance
 as_ref                 AsRef<[u8]> for IoBufMut                      generated
 freeze                 IoBufMut::freeze                              premise OwnerDropsRun
 default_mut            Default for IoBufMut                          generated
 zeroed                 IoBufMut::zeroed                              generated
 with_capacity          IoBufMut::with_capacity                       generated, Std/RawDrops
 copy_from_slice        IoBuf::copy_from_slice                        premise OwnerDropsRun,
                                                                      Std/RawDrops
 default_buf            Default for IoBuf                             generated
 put                    BufMut::put_slice                             generated
 buf_as_ref             AsRef<[u8]> for IoBuf                         generated
 slice                  IoBuf::slice, range type R: RangeInclusive    Std instances
                        and RangeFull (Range, RangeTo, RangeFrom
                        have opaque RangeBounds methods)
 clone                  Clone for IoBuf                               generated
 drop_buf, drop_mut,    drop glue of IoBuf, IoBufMut                  premise OwnerDropsRun
 drop_mut_within_run    (BufRunEff: never stops a poll)
 into_bytes             From<IoBuf> for Bytes                         premise OwnerDropsRun
 as_mut                 AsMut<[u8]> for IoBufMut                      generated
 bytes_as_ref,          RawBytes.Bytes: asRef, clone, drop glue       Std (bytes), generated
 bytes_clone, bytes_drop                                              OwnerDrops for the drop
```

The `IoBufs` companions are in `Chunks.lean`, `into_mut_within` in `BytesAlways.lean`.
-/

namespace Commonware.LawProof

open Commonware commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

theorem as_ref_within (b : IoBufMut) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Within BufEff := by within_walk

theorem freeze_within [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufMut) : (IoBufMut.freeze b).Within BufEff := by within_walk

theorem default_mut_within :
    (core.default.Default.default (Self := IoBufMut)).Within BufEff := by within_walk

theorem zeroed_within (n : Usize) : (IoBufMut.zeroed n).Within BufEff := by within_walk

theorem with_capacity_within (n : Usize) : (IoBufMut.with_capacity n).Within BufEff := by
  within_walk

theorem copy_from_slice_within [OwnerDropsRun RawBytes.callerOwners] (data : Array U8) :
    (IoBuf.copy_from_slice data).Within BufEff := by within_walk

theorem default_buf_within :
    (core.default.Default.default (Self := IoBuf)).Within BufEff := by within_walk

theorem put_within (b : IoBufMut) (src : Array U8) :
    (bytes.buf.buf_mut.BufMut.put_slice b src).Within BufEff := by within_walk

theorem buf_as_ref_within (b : IoBuf) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Within BufEff := by within_walk

theorem slice_incl_within (b : IoBuf) (r : core.ops.range.RangeInclusive Usize) :
    (IoBuf.slice b r).Within BufEff := by
  apply slice_within_of <;> within_walk

/-- `slice_noIssue_of` of `Std/BufferLawsAlways.lean`: `IoBuf::slice` issues no request, for
every range type whose bounds and drop glue stay within the buffer effects. -/
theorem slice_noIssue_of {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize]
    (hs : ∀ r : R, (core.ops.range.RangeBounds.start_bound (T := Usize) r).Within BufEff)
    (he : ∀ r : R, (core.ops.range.RangeBounds.end_bound (T := Usize) r).Within BufEff)
    (hd : ∀ r : R, (core.marker.Destruct.drop_glue r).Within BufEff)
    (b : IoBuf) (r : R) : (IoBuf.slice b r).NoIssue :=
  noIssue_of_within (slice_within_of hs he hd b r)

theorem slice_full_within (b : IoBuf) (r : core.ops.range.RangeFull) :
    (IoBuf.slice b r).Within BufEff := by
  apply slice_within_of <;> within_walk

theorem clone_within (b : IoBuf) : (core.clone.Clone.clone b).Within BufEff := by within_walk

/-- The generated drop of an `IoBuf` never stops a poll. Its effects are cell operations other
than `lock` and `rlock`: a read of the owner word, for a record a read of the count and,
unless it is 1, its decrement. The final owner frees what the word owns: the block of a
descriptor, or a record with its block or its `Bytes`, whose last drop runs the destructor of
its owner: the premise covers the owner types of a caller. -/
theorem drop_buf_within_run [OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.marker.Destruct.drop_glue b).Within BufRunEff := by within_walk

/-- `drop_mut_within_run` of `Std/BufferLawsAlways.lean`: the generated drop of an `IoBufMut`
never stops a poll. Its effects are cell operations other than `lock` and `rlock`: it frees
the block of a descriptor, or reads the count of its record and frees the record with what it
holds. -/
theorem drop_mut_within_run [OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.marker.Destruct.drop_glue b).Within BufRunEff := by within_walk

theorem drop_buf_within [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBuf) : (core.marker.Destruct.drop_glue b).Within BufEff :=
  within_buf_of_run (drop_buf_within_run b)

theorem drop_mut_within [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufMut) : (core.marker.Destruct.drop_glue b).Within BufEff :=
  within_buf_of_run (drop_mut_within_run b)

theorem into_bytes_within [OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := RawBytes.Bytes) b).Within BufEff := by within_walk

theorem as_mut_within (b : IoBufMut) :
    (core.convert.AsMut.as_mut (T := Array U8) b).Within BufEff := by within_walk

theorem bytes_as_ref_within (b : RawBytes.Bytes) :
    (RawBytes.Bytes.asRef b).Within BufEff := by within_walk

theorem bytes_clone_within (b : RawBytes.Bytes) :
    (RawBytes.Bytes.clone b).Within BufEff := by within_walk

theorem bytes_drop_within [OwnerDropsRun RawBytes.callerOwners] (b : RawBytes.Bytes) :
    (core.mem.drop_glue (T := RawBytes.Bytes) b).Within BufEff := by within_walk

/-! ## No storage request -/

theorem as_ref_noIssue (b : IoBufMut) :
    (core.convert.AsRef.as_ref (T := Array U8) b).NoIssue := noIssue_of_within (as_ref_within b)
theorem freeze_noIssue
    [OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) : (IoBufMut.freeze b).NoIssue :=
  noIssue_of_within (freeze_within b)
theorem default_mut_noIssue : (core.default.Default.default (Self := IoBufMut)).NoIssue :=
  noIssue_of_within default_mut_within
theorem zeroed_noIssue (n : Usize) : (IoBufMut.zeroed n).NoIssue :=
  noIssue_of_within (zeroed_within n)
theorem with_capacity_noIssue (n : Usize) : (IoBufMut.with_capacity n).NoIssue :=
  noIssue_of_within (with_capacity_within n)
theorem copy_from_slice_noIssue [OwnerDropsRun RawBytes.callerOwners]
    (data : Array U8) : (IoBuf.copy_from_slice data).NoIssue :=
  noIssue_of_within (copy_from_slice_within data)
theorem default_buf_noIssue : (core.default.Default.default (Self := IoBuf)).NoIssue :=
  noIssue_of_within default_buf_within
theorem put_noIssue (b : IoBufMut) (src : Array U8) :
    (bytes.buf.buf_mut.BufMut.put_slice b src).NoIssue := noIssue_of_within (put_within b src)
theorem buf_as_ref_noIssue (b : IoBuf) :
    (core.convert.AsRef.as_ref (T := Array U8) b).NoIssue := noIssue_of_within (buf_as_ref_within b)
theorem slice_incl_noIssue (b : IoBuf) (r : core.ops.range.RangeInclusive Usize) :
    (IoBuf.slice b r).NoIssue := noIssue_of_within (slice_incl_within b r)
theorem slice_full_noIssue (b : IoBuf) (r : core.ops.range.RangeFull) :
    (IoBuf.slice b r).NoIssue := noIssue_of_within (slice_full_within b r)
theorem clone_noIssue (b : IoBuf) : (core.clone.Clone.clone b).NoIssue :=
  noIssue_of_within (clone_within b)
theorem drop_buf_noIssue [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBuf) : (core.marker.Destruct.drop_glue b).NoIssue :=
  noIssue_of_within (drop_buf_within b)
theorem drop_mut_noIssue [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufMut) : (core.marker.Destruct.drop_glue b).NoIssue :=
  noIssue_of_within (drop_mut_within b)
theorem into_bytes_noIssue [OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := RawBytes.Bytes) b).NoIssue :=
  noIssue_of_within (into_bytes_within b)
theorem as_mut_noIssue (b : IoBufMut) : (core.convert.AsMut.as_mut (T := Array U8) b).NoIssue :=
  noIssue_of_within (as_mut_within b)
theorem bytes_as_ref_noIssue (b : RawBytes.Bytes) : (RawBytes.Bytes.asRef b).NoIssue :=
  noIssue_of_within (bytes_as_ref_within b)
theorem bytes_clone_noIssue (b : RawBytes.Bytes) : (RawBytes.Bytes.clone b).NoIssue :=
  noIssue_of_within (bytes_clone_within b)
theorem bytes_drop_noIssue [OwnerDropsRun RawBytes.callerOwners] (b : RawBytes.Bytes) :
    (core.mem.drop_glue (T := RawBytes.Bytes) b).NoIssue := noIssue_of_within (bytes_drop_within b)

end Commonware.LawProof
