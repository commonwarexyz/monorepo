import Commonware.Proofs.MetadataRealFrame
import Commonware.Proofs.MetadataRealStore

/-!
# The frame of a commit at a real store, without a premise on the owner destructors

`sync_framed` and `dropStore_keeps` take no premise on the destructors of the owner types of a
caller: the buffers of the copies are valid (`Buf.Bufs`), and the counting layer holds only
buffers the runtime made. The live store of `MetadataRealExamples.lean` meets every premise,
so both apply to a store the generated code makes.

```text
 example                      what it shows at liveStore in liveWorld
 drop of the store            every visited world keeps every crash invariant (closes, releases)
 sync and the frame           every stop keeps the frame of every other partition
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime

/-- The drop of the real store, then a return, keeps every crash invariant in every world it
passes through. -/
example (I : Disk → Prop) (hs : SafeAt I liveWorld) :
    (core.mem.drop_glue (⟨liveStore._0⟩ : Store) >>= fun _ => pure ()).Always (SafeAt I)
      liveWorld :=
  dropStore_keeps (fun _ _ => Buf.safeAt_staysStable _ I) liveStore._0 ()
    (fun wr _ _ hv => Blob.always_close wr.blob hv) liveStore_valid.two liveStore_bufs hs

/-- `sync` of the real store keeps the frame of every other partition wherever it stops. -/
example (q : String) (hq : q ≠ liveStore._0.partition) :
    wp (commonware_storage.metadata.storage.Metadata.sync.closure_0 liveStore)
      (framePost q (liveWorld.disk.partIdx q) liveWorld.disk) liveWorld := by
  obtain ⟨hl, hroom, hfit⟩ := liveStore_live
  obtain ⟨hX, hf⟩ := hl.framed linksAgree_liveWorld hq
  exact sync_framed writeRule hl hroom hfit hX hf

end Commonware.Proofs.Metadata.Real
