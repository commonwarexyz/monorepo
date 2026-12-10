import Commonware.Proofs.PagedWriterFootOpsRead
import Commonware.Proofs.PagedWriterOpen

/-!
# `Recovery::open` works on its blob and takes one id from the cache

The generated `open` (`runtime/src/utils/buffer/paged/writer.rs`), through its normal form
`openM`, issues requests on the blob it is given and on nothing else. Its only other effect is
the one `fetch_add` of `CacheRef::next_id` on the id counter of the cache, a weak access that is
its last effect. The parts before it have their footprints in
`PagedWriterFootOpsRead.lean`.

```text
 Arc::new               the count cell of the blob's Arc     a new cell
 read_last_valid_page   reads of the blob, a loop           ReadOwn
 trim                   resize and sync of the blob          OwnBlob
 zero the other slot    one SYNC write of the blob           OwnBlob
 finish                 Buffer::from (no effect), next_id    the weak access to the counter
```
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open commonware_runtime.iobuf.bufs (IoBufs IoBufsMut)
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv Commonware.Proofs.PagedOpen
open Commonware.Proofs.PagedTip (un uz)


/-! ## `open` -/

/-- The effect of `CacheRef::next_id` on the counter at location `a` of the weak memory: one
Relaxed RMW that adds 1, wrapping, with the choice `k` the oracle gave the access. -/
def CounterOp (a : Nat) (e : Eff) : Prop :=
  ∃ k, e = .weak [] (.access (.rmw a (.add (RInt.toInt (1 : U64)) (RInt.signed U64)
    (RInt.bits U64)) .rlx) k)

section open_

variable {A B : Eff → Prop}

theorem within_decode {T : Type} [Cell T] (v : Option Val) :
    (Commonware.Sync.decode (T := T) v).Within A := by
  unfold Commonware.Sync.decode
  split
  · split
    · exact M.within_pure _
    · exact M.within_panic
  · exact M.within_panic

/-- `fetch_add(1, Relaxed)` on a counter: an oracle draw, then its one weak access, allowed or
blocked. -/
theorem until_fetch_add (x : Commonware.Sync.Atomic U64) (hd : A .draw)
    (hc : (∀ e, CounterOp x.id e → A e) ∨ ∀ e, CounterOp x.id e → B e) :
    (Commonware.Sync.Weak.fetch_add x 1 Commonware.Weak.Ord.rlx).Until A B (fun _ => True) := by
  unfold Commonware.Sync.Weak.fetch_add Commonware.Sync.Weak.rmw Commonware.Sync.Weak.access
  simp only [bind_assoc]
  refine M.Until.bind (P := fun _ => True) (M.within_draw hd).until fun k _ => ?_
  have he : CounterOp x.id (.weak [] (.access (.rmw x.id (.add (RInt.toInt (1 : U64))
      (RInt.signed U64) (RInt.bits U64)) .rlx) k)) := ⟨k, rfl⟩
  rcases hc with h | h
  · refine M.until_op _ (h _ he) fun r => ?_
    split
    · split
      · exact M.until_panic
      · exact (within_decode _).until
    · exact M.until_ub
  · exact M.until_stop _ (h _ he) _

/-- `Option::unwrap_or_default` of a buffer performs buffer effects only. -/
theorem within_unwrap_buf (o : Option IoBuf) :
    (core.option.Option.unwrap_or_default o).Within Buf.BufEff := by
  rw [core.option.Option.unwrap_or_default_eq]
  cases o with
  | some _ => exact M.within_pure _
  | none => exact Buf.default_buf_within

/-- `finish`: buffer effects (the bytes of the partial page, `Buffer::from`), then the
`fetch_add` on the id counter of the cache. -/
theorem until_finish [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Std.Arc Blob) (cr : cache.CacheRef) (ps pages : U64) (cap : Usize)
    (st : SyncState) (part : Option (IoBuf × ActiveChecksum × Bool))
    (hA : ∀ e, Buf.BufEff e → A e)
    (hc : (∀ e, CounterOp (OpenEnv.counter cr).id e → A e) ∨
      ∀ e, CounterOp (OpenEnv.counter cr).id e → B e) :
    (finish b cr ps pages cap st part).Until A B (fun _ => True) := by
  unfold finish
  rw [OpenEnv.next_id]
  refine M.Until.bind (P := fun _ => True) ?_ fun _ _ => ?_
  · split
    · exact (within_sub (T := U64) _ _).until
    · exact M.until_pure _ trivial
  refine M.Until.bind (P := fun _ => True) (within_mul (T := U64) _ _).until fun _ _ => ?_
  refine M.Until.bind (P := fun _ => True) ((within_unwrap_buf _).mono hA).until fun _ _ => ?_
  refine M.Until.bind (P := fun _ => True) ((Buf.buf_as_ref_within _).mono hA).until
    fun _ _ => ?_
  refine M.Until.bind (P := fun _ => True) (within_buffer_from _ _ _ _).until fun _ _ => ?_
  refine M.Until.bind (P := fun _ => True) ((Buf.drop_buf_within _).mono hA).until fun _ _ => ?_
  exact (until_fetch_add _ (hA _ trivial) hc).bind fun _ _ => M.until_pure _ trivial

theorem within_next_multiple_of (a b : Usize) :
    (core.num.Usize.next_multiple_of a b).Within A := by
  rw [core.num.Usize.next_multiple_of_eq]; wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_next_multiple_of _ _)

theorem within_usize_max (a b : Usize) : (core.cmp.Ord.max (Self := Usize) a b).Within A :=
  M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_usize_max _ _)

/-- `adjusted_capacity` has no effect, for every capacity and page size. -/
theorem within_adjusted_capacity (cap : Usize) (ps : U64) :
    (adjusted_capacity cap ps).Within A := by
  unfold adjusted_capacity; wauto

theorem tkOk_ite (c : Bool) : TkOk (if c then SyncState.Clean else SyncState.Dirty) := by
  cases c <;> intro _ h <;> cases h

variable [core.marker.Destruct Blob]

/-- The drop of the counted `Arc` of the blob handle: one update of its count cell, then the
drop of the blob handle. It is the cleanup of the scan's await in `open` and ends the cleanup
of the later ones (`within_drop_part_arc`). -/
theorem within_drop_arc (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Std.Arc Blob) : (core.mem.drop_glue b).Within (OwnBlob b.val.id) := by
  rw [Std.Arc.drop_glue_eq]
  exact Std.Arc.within_drop b (fun _ => trivial) (hdrop b.val)

/-- The error exit of `open`: the drop of the counted `Arc` of the blob handle. -/
theorem within_failOpen (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Std.Arc Blob) (e : RErr) : (failOpen b e).Within (OwnBlob b.val.id) := by
  unfold failOpen
  exact (within_drop_arc hdrop b).bind fun _ => M.within_pure _

/-- The drop of the partial page that the scan returned works on buffer memory only. -/
theorem within_drop_part [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (part : Option (IoBuf × ActiveChecksum × Bool)) {id : Nat} :
    (core.mem.drop_glue part).Within (OwnBlob id) := by
  cases part with
  | none => exact M.within_pure _
  | some x =>
    obtain ⟨buf, a, i⟩ := x
    show (M.dropParts [core.mem.drop_glue buf,
      M.dropParts [core.mem.drop_glue a, core.mem.drop_glue i]]).Within _
    refine M.within_dropParts fun c hc => ?_
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hc
    rcases hc with rfl | rfl
    · exact PagedFoot.within_ownBlob_of_buf (Buf.drop_buf_within buf)
    · refine M.within_dropParts fun c hc => ?_
      simp only [List.mem_cons, List.mem_nil_iff, or_false] at hc
      rcases hc with rfl | rfl <;> exact M.within_pure _

/-- The cleanups of an await of `open` after the scan, one stack entry each: the drop of the
partial page, then that of the counted `Arc` of the blob handle. -/
theorem within_drop_part_arc [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Std.Arc Blob) (part : Option (IoBuf × ActiveChecksum × Bool)) :
    ∀ c ∈ [core.mem.drop_glue part, core.mem.drop_glue b], c.Within (OwnBlob b.val.id) :=
  M.forall_within_cons (within_drop_part part)
    (M.forall_within_cons (within_drop_arc hdrop b) M.forall_within_nil)

/-- The error exit of `open` after the scan: the drop of the partial page, then `failOpen`. -/
theorem within_failPart [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Std.Arc Blob) (part : Option (IoBuf × ActiveChecksum × Bool)) (e : RErr) :
    (failPart b part e).Within (OwnBlob b.val.id) := by
  unfold failPart
  exact (within_drop_part part).bind fun _ => within_failOpen hdrop b e

/-- `open` after the trim: the capacity, the zeroing of a slot, `finish`. -/
theorem until_openTail [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Std.Arc Blob) (hA : ∀ e, OwnBlob b.val.id e → A e) (cr : cache.CacheRef)
    (hc : (∀ e, CounterOp (OpenEnv.counter cr).id e → A e) ∨
      ∀ e, CounterOp (OpenEnv.counter cr).id e → B e)
    (ps : U64) (cap : Usize) (x : Scan) {st0 : SyncState} (hst : TkOk st0) :
    (openTail b cr ps cap x st0).Until A B (fun _ => True) := by
  unfold openTail
  refine M.Until.bind (P := fun _ => True) (within_adjusted_capacity _ _).until fun _ _ => ?_
  refine M.Until.bind (P := fun _ => True) ?_ fun z _ => ?_
  · split
    · exact ((within_zeroSlot (within_drop_part_arc hdrop b _) hst _ _ _).mono hA).until
    · exact M.until_pure _ trivial
  · obtain ⟨r, st⟩ := z
    cases r with
    | Err e => exact ((within_failPart hdrop b _ e).mono hA).until
    | Ok _ =>
      exact until_finish b cr _ _ _ _ _ (fun _ h => hA _ (PagedFoot.ownBlob_of_bufEff h)) hc

/-- `openM`: the scan, maybe the trim, then `openTail`. -/
theorem until_openM [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Std.Arc Blob) (hA : ∀ e, OwnBlob b.val.id e → A e) (size : U64) (cap : Usize)
    (cr : cache.CacheRef)
    (hc : (∀ e, CounterOp (OpenEnv.counter cr).id e → A e) ∨
      ∀ e, CounterOp (OpenEnv.counter cr).id e → B e) :
    (openM b size cap cr).Until A B (fun _ => True) := by
  unfold openM
  refine M.Until.bind (P := fun _ => True) ((M.within_withDrop (within_drop_arc hdrop b)
    (within_read_last_valid_page b.val size _)).mono hA).until fun r _ => ?_
  cases r with
  | Err e => exact ((within_failOpen hdrop b e).mono hA).until
  | Ok x =>
    refine M.Until.bind (P := fun _ => True) ?_ fun t _ => ?_
    · split
      · exact ((within_trim (within_drop_part_arc hdrop b _) _ _).mono hA).until
      · exact M.until_pure _ trivial
    · cases t with
      | Err e => exact ((within_failPart hdrop b _ e).mono hA).until
      | Ok _ => exact until_openTail hdrop b hA cr hc _ cap x (tkOk_ite _)

/-- `Arc::new` of the blob handle: one new cell, the count, and the `Arc` holds the handle. -/
theorem until_arc_new (b : Blob) (hc : ∀ v, A (.cell (.new v))) :
    (Std.Arc.new b).Until A B (fun a => a.val = b) := by
  unfold Std.Arc.new Commonware.Sync.Atomic.new
  exact M.Until.bind (P := fun _ => True)
    (M.Within.bind (M.within_cell (hc _)) fun _ => M.within_pure _).until
    fun _ _ => M.until_pure _ rfl

/--
`Recovery::open` on the model blob issues requests on that blob only. Its one other effect is
the `fetch_add` of `CacheRef::next_id` on the id counter of the cache, one weak access.
For every size, capacity and cache, and every reply of the blob.
Premise: `hdrop`, the destructor of the blob handle stays on its blob (`within_drop_close`).
-/
theorem within_open [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) :
    (Writer_Recovering.«open».closure_0 b size cap cr).Within
      (fun e => OwnBlob b.id e ∨ CounterOp (OpenEnv.counter cr).id e) := by
  rw [open_eq]
  refine M.within_onDrop ((hdrop b).mono fun _ h => Or.inl h) (within_of_until (P := fun _ => True)
    (M.Until.bind (until_arc_new b fun _ => Or.inl trivial) fun a ha => ?_))
  exact until_openM (B := fun _ => False) hdrop a (fun _ h => Or.inl (by rw [← ha]; exact h))
    size cap cr (Or.inl fun _ h => Or.inr h)

/--
Up to the `fetch_add` on the id counter, `Recovery::open` is within `OwnBlob`: every effect
before the first access to the counter is a request on the blob, a wait, a poll, a draw or a
cell operation (of a buffer, or the count cell of the blob's `Arc`). Premise: `hdrop`, as
`within_open`.
-/
theorem until_open_counter [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) :
    (Writer_Recovering.«open».closure_0 b size cap cr).Until (OwnBlob b.id)
      (CounterOp (OpenEnv.counter cr).id) (fun _ => True) := by
  rw [open_eq]
  refine M.until_onDrop (hdrop b) (M.Until.bind (until_arc_new b fun _ => trivial) fun a ha => ?_)
  exact until_openM hdrop a (fun _ h => by rw [← ha]; exact h) size cap cr (Or.inr fun _ h => h)

end open_

/-- `within_open` with the real destructor of the blob handle, `Blob.close`. No premise. -/
theorem within_open_close [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) :
    (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
      Writer_Recovering.«open».closure_0 b size cap cr).Within
      (fun e => OwnBlob b.id e ∨ CounterOp (OpenEnv.counter cr).id e) :=
  @within_open ⟨Blob.close⟩ _ within_drop_close b size cap cr

end Commonware.Proofs.PagedFootOps
