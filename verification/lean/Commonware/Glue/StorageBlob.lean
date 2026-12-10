import Commonware.Glue.Instances

/-!
# The blob type of the model storage

Extracted code that is generic over a storage `E` names its blobs `Storage.Blob E`. For the
model storage that type is the model blob, but instance search does not unfold the class field.
This file gives the instance and the transport lemmas at that spelling.

```text
 commonware_runtime.Storage.Blob Storage   =   Commonware.Runtime.Blob      (by rfl)
 Blob.read_at (Self := StorageBlob) b ..   =   pure (readAtFut b ..)        (by rfl)
```
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- The blob type of the model storage is the model blob. -/
instance : commonware_runtime.Blob (commonware_runtime.Storage.Blob Storage) :=
  inferInstanceAs (commonware_runtime.Blob Blob)

/-- The blob type of the model storage, as generic extracted code spells it. -/
abbrev StorageBlob := commonware_runtime.Storage.Blob Storage

theorem storageBlob_read_at_world (b : Blob) (offset : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) :
    commonware_runtime.Blob.read_at (Self := StorageBlob) b offset len options =
      pure (readAtFut b offset len) := rfl

theorem storageBlob_write_at_world {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (b : Blob) (offset : U64)
    (bufs : Impl1) (options : commonware_runtime.WriteOptions) :
    commonware_runtime.Blob.write_at (Self := StorageBlob) b offset bufs options =
      pure (writeAtFut b offset bufs options) := rfl

@[simp, wp_simps] theorem storageBlob_resize (b : Blob) (len : U64) :
    commonware_runtime.Blob.resize (Self := StorageBlob) b len = pure (resizeFut b len) := rfl

@[simp, wp_simps] theorem storageBlob_sync (b : Blob) :
    commonware_runtime.Blob.sync (Self := StorageBlob) b = pure (syncFut b) := rfl

@[simp, wp_simps] theorem storageBlob_start_sync (b : Blob) :
    commonware_runtime.Blob.start_sync (Self := StorageBlob) b = pure (startSyncFut b) := rfl

end Commonware.Glue
