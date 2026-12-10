import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Glue.Fresh
import Commonware.Std.ArcLaws

/-!
# A blob behind a counted `Arc`

The paged writer, its sealed handles and its readers hold their blob as an `Arc<B>`, and
`impl<B: Blob> Blob for Arc<B>` (runtime `lib.rs:1068`) forwards every method to the blob
the `Arc` holds. The generated instance reads the content (`Arc.val`) and calls the method
of `B` on it. So a method called through the `Arc` is the method of its content: no step on
the count cell and no other effect.

```text
 Rust                          generated                              here
 self.as_ref().sync()          pure a.val >>= Blob.sync (Self := B)    Blob.sync a = Blob.sync a.val
```

`read_many` forwards as well: its result is the hidden `impl Stream` of the content's method
(the class field `read_many_Hidden`), which the model leaves uninterpreted.
-/

namespace Commonware.Proofs.ArcBlob

open Commonware
open commonware_runtime (Blob ReadOptions WriteOptions)
open commonware_runtime.iobuf.bufs (IoBufs IoBufsMut)

variable {B : Type} [Blob B] (a : Std.Arc B)

@[simp] theorem start_sync_eq : Blob.start_sync a = Blob.start_sync a.val := by
  show commonware_runtime.Arc_Global.Blob.start_sync a = _
  simp only [commonware_runtime.Arc_Global.Blob.start_sync, pure_bind, bind_pure]

@[simp] theorem sync_eq : Blob.sync a = Blob.sync a.val := by
  show commonware_runtime.Arc_Global.Blob.sync a = _
  simp only [commonware_runtime.Arc_Global.Blob.sync, pure_bind, bind_pure]

@[simp] theorem resize_eq (len : U64) : Blob.resize a len = Blob.resize a.val len := by
  show commonware_runtime.Arc_Global.Blob.resize a len = _
  simp only [commonware_runtime.Arc_Global.Blob.resize, pure_bind, bind_pure]

@[simp] theorem write_at_eq {Impl1 : Type} [core.convert.Into Impl1 IoBufs] (off : U64)
    (bufs : Impl1) (o : WriteOptions) : Blob.write_at a off bufs o = Blob.write_at a.val off bufs o := by
  show commonware_runtime.Arc_Global.Blob.write_at a off bufs o = _
  simp only [commonware_runtime.Arc_Global.Blob.write_at, pure_bind, bind_pure]

@[simp] theorem start_read_many_eq (ranges : Array (U64 × Usize)) (o : ReadOptions) :
    Blob.start_read_many a ranges o = Blob.start_read_many a.val ranges o := by
  show commonware_runtime.Arc_Global.Blob.start_read_many a ranges o = _
  simp only [commonware_runtime.Arc_Global.Blob.start_read_many, pure_bind, bind_pure]

@[simp] theorem read_at_eq (off : U64) (len : Usize) (o : ReadOptions) :
    Blob.read_at a off len o = Blob.read_at a.val off len o := by
  show commonware_runtime.Arc_Global.Blob.read_at a off len o = _
  simp only [commonware_runtime.Arc_Global.Blob.read_at, pure_bind, bind_pure]

@[simp] theorem read_many_eq (ranges : Array (U64 × Usize)) (o : ReadOptions) :
    Blob.read_many a ranges o = Blob.read_many a.val ranges o := by
  show commonware_runtime.Arc_Global.Blob.read_many a ranges o = _
  simp only [commonware_runtime.Arc_Global.Blob.read_many, pure_bind, bind_pure]

@[simp] theorem read_at_buf_eq {Impl1 : Type} [core.convert.Into Impl1 IoBufsMut] (off : U64)
    (len : Usize) (bufs : Impl1) (o : ReadOptions) :
    Blob.read_at_buf a off len bufs o = Blob.read_at_buf a.val off len bufs o := by
  show commonware_runtime.Arc_Global.Blob.read_at_buf a off len bufs o = _
  simp only [commonware_runtime.Arc_Global.Blob.read_at_buf, pure_bind, bind_pure]

/-- `SyncState::write_at` (buffer/mod.rs) on the `Arc` is the same call on the blob it holds:
its only blob calls are `write_at` and `sync`, and both forward. -/
theorem syncState_write_at_eq {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] (st : commonware_runtime.utils.buffer.SyncState)
    (off : U64) (bufs : Impl1) (o : WriteOptions) :
    commonware_runtime.utils.buffer.SyncState.write_at.closure_0 st a off bufs o =
      commonware_runtime.utils.buffer.SyncState.write_at.closure_0 st a.val off bufs o := by
  simp only [commonware_runtime.utils.buffer.SyncState.write_at.closure_0, write_at_eq, sync_eq]

/-- The page read of the paged buffers (`get_page_with_checksum_from_blob`) on the `Arc` is the
same call on the blob it holds: its only blob call is `read_at`, which forwards. -/
theorem get_page_eq (q ps : U64) (o : ReadOptions) :
    commonware_runtime.utils.buffer.paged.get_page_with_checksum_from_blob.closure_0 a q ps o =
      commonware_runtime.utils.buffer.paged.get_page_with_checksum_from_blob.closure_0 a.val q ps
        o := by
  simp only [commonware_runtime.utils.buffer.paged.get_page_with_checksum_from_blob.closure_0,
    read_at_eq]

/-! ## A step on a count cell

A clone or drop of a counted `Arc` sets its count cell and nothing else of the world: the disk,
the requests in flight and done, the ticket counter, the oracle and the trace stay
(`World.setCell_*`). So every fact about storage holds after it as before. -/

theorem fresh_setCell {w : World} (h : w.Fresh) (i : Nat) (s : CellSlot) :
    (w.setCell i s).Fresh :=
  ⟨by simpa using h.done, by simpa using h.pending⟩

theorem crashStates_setCell (w : World) (i : Nat) (s : CellSlot) :
    Runtime.crashStates (w.setCell i s) = Runtime.crashStates w := by
  funext d
  simp [Runtime.crashStates, Runtime.inflight]

theorem crashSafe_setCell {I : Runtime.Disk → Prop} {w : World} (h : Runtime.CrashSafe I w)
    (i : Nat) (s : CellSlot) : Runtime.CrashSafe I (w.setCell i s) := fun d hd =>
  h d (by rwa [crashStates_setCell] at hd)

end Commonware.Proofs.ArcBlob
