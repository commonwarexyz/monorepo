import Commonware.Proofs.PagedWriterPathTruncate
import Commonware.Proofs.PagedWriterPathSync

/-!
# `Recovery::truncate` with the proved contract of `Writer::sync`

`truncate_spec` calls `sync_spec` of `PagedWriterPathSync.lean` for the sync of a tip buffer
of less than one page. The only hypotheses left are the destructor of the blob and the state
of the writer. No page below `current_page` is assumed
valid.
-/

namespace Commonware.Proofs.PagedShrink

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.PagedJournal (synced PrefixHeld)

variable [core.marker.Destruct Blob]

/--
`Recovery::truncate` keeps the writer invariant and loses nothing below the new size:
`truncate_spec` with `sync_spec` in place of the hypothesis on `Writer::sync`. See
`truncatePost` for the three outcomes.

Hypotheses: `BlobDropSafe` (the destructor of the blob),
`Inv`, `SmallTip` (less than one page buffered), `Fits` (file limit of the model).
-/
theorem truncate_sync_spec (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {w : World}
    {g : Ghost} (size : U64) (hinv : Inv s w g) (hsmall : SmallTip s) (hfits : Fits s) :
    wp (Writer_Recovering.truncate.closure_0 s size) (truncatePost w s g size) w :=
  truncate_spec hdrop size hinv hsmall hfits

/--
`Recovery::truncate(size)` keeps the synced bytes below `size`: wherever it stops, a crash
leaves them recoverable.

Premises: `hdrop` (`BlobDropSafe`, the destructor of the blob handle), `Inv`, `SmallTip`
(less than one page buffered), `Fits` (file limit of the model), and `hfullB`, `hlastB`: the pages of the old file below the new size are valid, which
is what a forward scan up to the new size establishes.

Outcomes.
- Ok: `truncatePost` (the invariant at the new size). Err: every crash state holds the first
  `min size syncedLen` synced bytes as a recoverable prefix (`PrefixHeld`).
- Panic: never.
- Crash: as Err.
- Divergence: never.
Bytes that were not synced before the call are not covered.
-/
theorem truncate_keeps_synced_prefix (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {w : World}
    {g : Ghost} (size : U64) (hinv : Inv s w g) (hsmall : SmallTip s) (hfits : Fits s)
    (hfullB : FullBelow (psOf s) g.f.visible (min size.toNat (PagedInv.sizeOf s)))
    (hlastB : LastCovers (psOf s) g.f.visible (cpOf s)
      (min size.toNat (PagedInv.sizeOf s))) :
    wp (Writer_Recovering.truncate.closure_0 s size)
      { ok := fun r w' =>
          match r with
          | .Ok s' => (truncatePost w s g size).ok (.Ok s') w'
          | .Err _ => CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
              ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
          ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))) w'
        div := False } w := by
  refine wp_mono (truncate_sync_spec hdrop size hinv hsmall hfits) (fun r w' h => ?_) id
    (fun w' h => truncate_crash_durable hinv hfullB hlastB h) id
  cases r with
  | Ok s' => exact h
  | Err e => exact truncate_crash_durable hinv hfullB hlastB h

/-- The old name of `truncate_keeps_synced_prefix`. It claimed more than the statement. Kept
until `Proofs/Headlines.lean` names the new one. -/
theorem truncate_loses_nothing (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {w : World}
    {g : Ghost} (size : U64) (hinv : Inv s w g) (hsmall : SmallTip s) (hfits : Fits s)
    (hfullB : FullBelow (psOf s) g.f.visible (min size.toNat (PagedInv.sizeOf s)))
    (hlastB : LastCovers (psOf s) g.f.visible (cpOf s)
      (min size.toNat (PagedInv.sizeOf s))) :
    wp (Writer_Recovering.truncate.closure_0 s size)
      { ok := fun r w' =>
          match r with
          | .Ok s' => (truncatePost w s g size).ok (.Ok s') w'
          | .Err _ => CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
              ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
          ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))) w'
        div := False } w :=
  truncate_keeps_synced_prefix hdrop size hinv hsmall hfits hfullB hlastB

end Commonware.Proofs.PagedShrink
