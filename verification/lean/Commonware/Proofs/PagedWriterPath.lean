import Commonware.Proofs.PagedWriterJournal
import Commonware.Proofs.PagedWriterPathSync
import Commonware.Proofs.PagedWriterPathAppend
import Commonware.Proofs.PagedWriterPathTruncateSync
import Commonware.Proofs.PagedWriterOpenNew
import Commonware.Proofs.PagedWriterOpenAgain
import Commonware.Proofs.PagedWriterOpenExamples

/-!
# The call path of the paged writer: entry point

This module imports every proof about the extracted `Writer` of
`runtime/src/utils/buffer/paged/writer.rs` on the storage model and joins two of them.

```text
 file                           what it proves
 PagedWriterSync                SyncState as equations (any blob type, no hypotheses)
 PagedWriterSyncRules           SyncState on the model blob: write_at, sync, resize, start_sync
 PagedWriterInv                 the invariant Inv, AllFull, the contract of sync (SyncSpec)
 PagedWriterInvPages            pages of a file under writes
 PagedWriterPathFlush, FlushSpec  flush_internal for a tip of less than one page, size
 PagedWriterPathSync            sync, start_sync, wait_for_sync
 PagedWriterPathAppend          try_append, append that only buffers
 PagedWriterOpen*               read_last_valid_page, Recovery::open, From, Writer::new
 PagedWriterPathShrink*         sync_shrunk_page, shrink_to_partial, shrink
 PagedWriterPathTruncate*       Recovery::truncate
 PagedWriterJournal             what a crash state holds: ValidPrefix, PrefixHeld, DurableLen
```
-/

namespace Commonware.Proofs.PagedPath

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedJournal

/--
After `Writer::sync` returns Ok every byte the writer holds is durable. Wherever it stops
otherwise, what was durable before still is.

Premises: `Inv` with valid pages (`AllFull`), `SmallTip` (less than one page buffered: a
flush with a full page is not proved), `Fits` (file limit of the model), `hdrop`
(`BlobDropSafe`, the destructor of the blob handle, `Blob.close` meets it). Other tasks with
pending requests on the blob are not covered.

Outcomes.
- Ok: the whole logical length is durable (`DurableLen` of `sizeOf`), so every crash state
  has a valid prefix of that length. Err: every crash state has a valid prefix of the length
  that was durable before.
- Panic: never.
- Crash: as Err.
- Divergence: never.
-/
theorem sync_durable [core.marker.Destruct Blob] (hdrop : BlobDropSafe)
    {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) (hfits : Fits s) (hsmall : SmallTip s) :
    wp (Writer.sync.closure_0 s) (journalSyncPost w s g) w :=
  sync_journal h hfull (sync_spec hdrop s w g h hfits hsmall)

end Commonware.Proofs.PagedPath
