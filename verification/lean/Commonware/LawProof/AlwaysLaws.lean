import Commonware.LawProof.AlwaysCalc

/-!
# The `X_always` companions over the generated `iobuf`

`X_always` of `Std/BufferLawsAlways.lean`: every world the run of the call passes through
`Stays (foot w hs) w` for the handles `hs` it takes. Over the generated code each one is a walk
with `BufIn` (`AlwaysCalc.lean`):

```text
 call                                   cells it writes      proof
 as_ref, buf_as_ref, as_mut, len',      none (zeroed and     always_stays_read: a walk with
 capacity, truncate, clear, set_len,    the defaults make    BufIn []
 IoBuf len', is_empty, Bytes asRef,     new cells only)
 default_mut, zeroed, default_buf,
 with_capacity
 put_slice (BufMut::put_slice)         the block of b.ptr   a walk with BufIn [a], a in foot
```

Every statement holds in every world: the premise `Bufs` that the law files state is kept and
not used. Each holds with the outcome of the call left open (ok, panic, UB, abort, divergence): a
run that ends in UB or an abort passes through no more worlds.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw.Rep commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

theorem as_ref_always {w : World} {hs : List Handle} (b : IoBufMut)
    (_hb : Bufs w (.mut b :: hs)) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Always (Stays (foot w [.mut b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem buf_as_ref_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Always (Stays (foot w [.buf b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem as_mut_always {w : World} {hs : List Handle} (b : IoBufMut)
    (_hb : Bufs w (.mut b :: hs)) :
    (core.convert.AsMut.as_mut (T := Array U8) b).Always (Stays (foot w [.mut b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem len_always {w : World} (b : IoBufMut) :
    (IoBufMut.len' b).Always (Stays (foot w [.mut b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem capacity_always {w : World} (b : IoBufMut) :
    (IoBufMut.capacity b).Always (Stays (foot w [.mut b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem truncate_always {w : World} (b : IoBufMut) (n : Usize) :
    (IoBufMut.truncate b n).Always (Stays (foot w [.mut b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem clear_always {w : World} (b : IoBufMut) :
    (IoBufMut.clear b).Always (Stays (foot w [.mut b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem set_len_always {w : World} (b : IoBufMut) (n : Usize) :
    (IoBufMut.set_len b n).Always (Stays (foot w [.mut b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem buf_len_always {w : World} (b : IoBuf) :
    (IoBuf.len' b).Always (Stays (foot w [.buf b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem buf_is_empty_always {w : World} (b : IoBuf) :
    (IoBuf.is_empty b).Always (Stays (foot w [.buf b]) w) w :=
  always_stays_read (by within_walk) _ _

theorem default_mut_always {w : World} {hs : List Handle} (_hb : Bufs w hs) :
    (core.default.Default.default (Self := IoBufMut)).Always (Stays (foot w []) w) w :=
  always_stays_read (by within_walk) _ _

theorem zeroed_always {w : World} {hs : List Handle} (n : Usize) (_hb : Bufs w hs) :
    (IoBufMut.zeroed n).Always (Stays (foot w []) w) w :=
  always_stays_read (by within_walk) _ _

theorem with_capacity_always {w : World} {hs : List Handle} (n : Usize) (_hb : Bufs w hs) :
    (IoBufMut.with_capacity n).Always (Stays (foot w []) w) w :=
  always_stays_read (by within_walk) _ _

theorem default_buf_always {w : World} {hs : List Handle} (_hb : Bufs w hs) :
    (core.default.Default.default (Self := IoBuf)).Always (Stays (foot w []) w) w :=
  always_stays_read (by within_walk) _ _

theorem bytes_as_ref_always {w : World} (b : RawBytes.Bytes) :
    (RawBytes.Bytes.asRef b).Always (Stays (foot w [.bytes b]) w) w :=
  always_stays_read (by within_walk) _ _

/-- `put_slice` writes only the block of its pointer. -/
theorem put_slice_within_block (p : Raw.Ptr) (len cap : Usize) (o : Owner) (src : Array U8) :
    (bytes.buf.buf_mut.BufMut.put_slice (⟨p, len, cap, o⟩ : IoBufMut) src).Within
      (BufIn (allocId p).toList) := by
  show (IoBufMut.BufMut.put_slice ⟨p, len, cap, o⟩ src []).Within _
  unfold IoBufMut.BufMut.put_slice
  simp only [List.map_nil, M.unwinding_nil]
  cases p <;> simp only [allocId, Option.toList] <;> within_walk

/--
`put_always` of `Std/BufferLawsAlways.lean` over the generated `put_slice`: every world the
run passes through changed only the cells of `b`'s footprint, new cells and the oracle
position. Premise: none (the law's `Bufs` is kept). Outcomes: all, as the run passes through
no world after a panic, UB or an abort.
-/
theorem put_always {w : World} {hs : List Handle} (b : IoBufMut) (src : Array U8)
    (_hb : Bufs w (.mut b :: hs)) :
    (bytes.buf.buf_mut.BufMut.put_slice b src).Always (Stays (foot w [.mut b]) w) w := by
  refine always_stays_of_within (M.Within.mono (fun _ => bufIn_mono ?_)
    (put_slice_within_block b.ptr b.len b.cap b.owner src)) (stays_refl _ w)
  intro c hc
  simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil, Handle.h, footH]
  exact List.mem_append_left _ hc

end Commonware.LawProof
