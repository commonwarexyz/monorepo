import Commonware.Glue.Transport
import Commonware.Glue.ReadMany
import Commonware.Extracted.commonware_runtime.Decls

/-!
# The storage model as an instance of the extracted trait classes

Extracted code is generic over `commonware_runtime.Storage` and `commonware_runtime.Blob`
(`Extracted/commonware_runtime/Decls.lean`). These instances put the model behind them:

```text
 extracted code:   Blob.read_at (Self := B) b off len opts   then   Future.await fut
                        |  instance B := Runtime.Blob  (blob_read_at_world, by rfl)
                        v
 glue:             pure (readAtFut b off len)                       Glue/Model.lean
                        |  wp_readAtFut                             Glue/Transport.lean
                        v
 model:            Disk.complete (read b.id off len)                Runtime/BlobLaws.lean
```

Calling a method returns its future and runs nothing. Read options and the DONT_CACHE write
option have no effect in the model: "It does not change visibility or durability".

The futures of the instances keep buffers in the memory of the world: a read hands back new
memory (`readAtFut`, `startReadManyAtFut`) and a write sends the bytes it reads from the
buffers it is given (`writeAtFut`), both through `Std/BufferLawsIO.lean`. The rules
`blob_read_at_world`, `blob_start_read_many_world` and `blob_write_at_world` say so.

One method has no model: `read_at_buf` is uninterpreted (`Runtime` does not model it).
`Handle` is the model of `Std/Handle.lean`: the handle of a started sync holds the future that
awaits its ticket, and the handle of `start_read_many` holds the future that awaits the
tickets of its reads (`Glue/ReadMany.lean`).
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- Whether the write options ask for `WriteOptions::SYNC`, which is bit 0. -/
def syncBit (options : commonware_runtime.WriteOptions) : Bool := options._0 &&& 1 != 0

/--
The future of `Blob::start_sync`. Awaiting it issues the sync and returns the handle. The
handle holds the future that awaits the ticket. Contract of `Blob::start_sync`: "Awaiting
that handle waits for the same durability guarantee as `Blob::sync`."
-/
def startSyncFut (b : Blob) : Future (commonware_runtime.utils.handle.Handle Unit) := do
  let ticket ← b.start_sync
  pure ⟨syncHandleFut ticket⟩

/-- The future of `Blob::write_at` for any argument that converts into `IoBufs`: the write of
the readable bytes of the converted buffers, read from memory. -/
def writeAtFut {Impl1 : Type} [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs]
    (b : Blob) (offset : U64) (bufs : Impl1) (options : commonware_runtime.WriteOptions) :
    Future (RRes Unit) := do
  let io ← core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs
  let bytes ← Buf.ioBytes io
  writeFut b offset bytes (syncBit options)

/--
`Blob::write_at`: the conversion into `IoBufs`, then the write of the bytes the converted
buffers show. Premise: in every world where the conversion returns `io`, valid with some
handles, the write of the bytes `io` shows meets `Q`. Outcomes: those of the conversion
(panic, crash, divergence as `Q` accepts them) and of the write. Reading the bytes adds none.
-/
theorem wp_writeAtFut {Impl1 : Type} [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs]
    (b : Blob) (offset : U64) (bufs : Impl1) (options : commonware_runtime.WriteOptions)
    {Q : Post (RRes Unit)} {w : World}
    (h : wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
      { ok := fun io w1 => ∃ hs, Buf.Bufs w1 (.bufs io :: hs) ∧ ∀ bytes,
          Buf.view w1 (.bufs io) = some bytes →
            wp (writeFut b offset bytes (syncBit options)) Q w1
        panic := Q.panic, crash := Q.crash, div := Q.div } w) :
    wp (writeAtFut b offset bufs options) Q w := by
  unfold writeAtFut
  rw [wp_bind]
  refine wp_mono h ?_ id (fun _ h => h) id
  rintro io w1 ⟨hs, hb, hk⟩
  rw [Post.bind_ok, wp_bind]
  refine wp_mono (Buf.ioBytes_spec hb) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro bytes w2 ⟨rfl, hv⟩
  rw [Post.bind_ok]
  exact hk bytes hv

instance : commonware_runtime.Blob Blob where
  read_at_buf := Commonware.Std.Opaque.pick "Blob::read_at_buf is not modelled"
  read_at b offset len _ := pure (readAtFut b offset len)
  start_read_many b ranges _ := pure (startReadManyAtFut b ranges)
  write_at b offset bufs options := pure (writeAtFut b offset bufs options)
  resize b len := pure (resizeFut b len)
  sync b := pure (syncFut b)
  start_sync b := pure (startSyncFut b)

instance : commonware_runtime.Storage Storage where
  Blob := Blob
  «open» s partition name := pure (openFut s partition name)
  open_versioned s partition name versions := pure (openVersionedFut s partition name versions)
  remove s partition name := pure (removeFut s partition name)
  scan s partition := pure (scanFut s partition)

/-! ## Transport: each class method is the future of its model operation -/

@[simp] theorem storage_blob : commonware_runtime.Storage.Blob Storage = Blob := rfl

@[simp, wp_simps] theorem blob_read_at_world (b : Blob) (offset : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) :
    commonware_runtime.Blob.read_at b offset len options = pure (readAtFut b offset len) := rfl

@[simp, wp_simps] theorem blob_start_read_many_world (b : Blob) (ranges : Array (U64 × Usize))
    (options : commonware_runtime.ReadOptions) :
    commonware_runtime.Blob.start_read_many b ranges options =
      pure (startReadManyAtFut b ranges) := rfl

@[simp, wp_simps] theorem blob_write_at_world {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (b : Blob) (offset : U64)
    (bufs : Impl1) (options : commonware_runtime.WriteOptions) :
    commonware_runtime.Blob.write_at b offset bufs options =
      pure (writeAtFut b offset bufs options) := rfl

@[simp, wp_simps] theorem blob_resize (b : Blob) (len : U64) :
    commonware_runtime.Blob.resize b len = pure (resizeFut b len) := rfl

@[simp, wp_simps] theorem blob_sync (b : Blob) :
    commonware_runtime.Blob.sync b = pure (syncFut b) := rfl

@[simp, wp_simps] theorem blob_start_sync (b : Blob) :
    commonware_runtime.Blob.start_sync b = pure (startSyncFut b) := rfl

@[simp, wp_simps] theorem storage_open (s : Storage) (partition : String) (name : Array U8) :
    commonware_runtime.Storage.«open» s partition name = pure (openFut s partition name) := rfl

@[simp, wp_simps] theorem storage_open_versioned (s : Storage) (partition : String)
    (name : Array U8) (versions : core.ops.range.RangeInclusive commonware_runtime.BlobVersion) :
    commonware_runtime.Storage.open_versioned s partition name versions =
      pure (openVersionedFut s partition name versions) := rfl

@[simp, wp_simps] theorem storage_remove (s : Storage) (partition : String)
    (name : Option (Array U8)) :
    commonware_runtime.Storage.remove s partition name = pure (removeFut s partition name) := rfl

@[simp, wp_simps] theorem storage_scan (s : Storage) (partition : String) :
    commonware_runtime.Storage.scan s partition = pure (scanFut s partition) := rfl

end Commonware.Glue
