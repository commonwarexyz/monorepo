import Commonware.Proofs.MetadataRealCheckpoint

/-!
# Crash safety of the checkpoint over the extracted store

The crash safety forms of `CheckpointCrash.lean` at the contract instance of the extracted
`Metadata`. Each says: an invariant `P` of the durable entries that holds in every crash state
before the call, and that the entries the call commits satisfy, holds in every crash state of
every world the call can leave. No panic and no divergence.

No statement has a hypothesis about the code or the checksum. A crash state of a commit may
instead hold on the target blob a torn image of the commit whose CRC-32C verifies (`tornAt`),
so each commit concludes `P` or `tornAt` per crash state. A commit assumes that the checkpoint
uses only the keys 1, 2 and 3 (`CpKeys`), so that its entries fit one blob page: the proofs
cover at most 240 entries. The `_small` forms assume `Small` of the handle the call commits
instead. `open` assumes `Openable` and the reset proviso. With `P := CpKeys` the crash
safety forms carry `CpKeys` of the durable entries to the next `open`
(`openedPost_cpKeys`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Proofs.Checkpoint (persistS clearS finishS raiseS persisted clearStaged
  clearFinished raised safePost CpEntries CpKeys Staged staged_persistS staged_clearS
  staged_finishS staged_raiseS)

/-- The contract instance of the extracted store. -/
local notation "RC" => realContract

/-- `sync` keeps every invariant of the durable entries that the staged entries satisfy. Assumed:
the staged entries fit one blob page. A crash state may instead hold a verifying torn image of the
commit (`tornAt`). -/
theorem checkpoint_sync_crashSafe_small
    (cp : Checkpoint Storage) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small cp.metadata._0) {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (absOf cp.metadata).staged) :
    wp (Checkpoint.sync.closure_0 cp)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt cp.metadata w d) w :=
  Proofs.Checkpoint.sync_crashSafe RC cp hlive hroom hfit hold hnew

/-- `persist` keeps every invariant of the durable entries that the persisted entries satisfy.
Assumed: those entries fit one blob page. A crash state may instead hold a verifying torn image of
the commit (`tornAt`). -/
theorem checkpoint_persist_crashSafe_small
    (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (persistS RC cp ipb b wm).metadata._0)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (persisted (absOf cp.metadata).staged ipb b wm)) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (persistS RC cp ipb b wm).metadata w d) w :=
  Proofs.Checkpoint.persist_crashSafe RC cp ipb b wm hlive hroom hfit hold hnew

/-- `stage_clear` keeps every invariant of the durable entries that the entries with the lowered
watermark and the target satisfy. Assumed: those entries fit one blob page. A crash state may
instead hold a verifying torn image of the commit (`tornAt`). -/
theorem checkpoint_stage_clear_crashSafe_small
    (cp : Checkpoint Storage) (target : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (clearS RC cp target).metadata._0)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (clearStaged (absOf cp.metadata).staged target)) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (clearS RC cp target).metadata w d) w :=
  Proofs.Checkpoint.stage_clear_crashSafe RC cp target hlive hroom hfit hold hnew

/-- `finish_clear` keeps every invariant of the durable entries that the finished entries satisfy.
Assumed: those entries fit one blob page. A crash state may instead hold a verifying torn image of
the commit (`tornAt`). -/
theorem checkpoint_finish_clear_crashSafe_small
    (cp : Checkpoint Storage) (ipb target : U64)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (finishS RC cp ipb target).metadata._0)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (clearFinished (absOf cp.metadata).staged ipb target)) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (finishS RC cp ipb target).metadata w d) w :=
  Proofs.Checkpoint.finish_clear_crashSafe RC cp ipb target hlive hroom hfit hold hnew

/-- `start_watermark_sync` keeps every invariant of the durable entries that the entries with the
requested watermark satisfy. Assumed: those entries fit one blob page. A crash state may instead
hold a verifying torn image of the advance (`tornAt`). -/
theorem checkpoint_start_watermark_sync_crashSafe_small
    (cp : Checkpoint Storage) (wm : U64)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (raiseS RC cp wm).metadata._0)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (raised (absOf cp.metadata).staged wm)) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (raiseS RC cp wm).metadata w d) w :=
  Proofs.Checkpoint.start_watermark_sync_crashSafe RC cp wm hlive hroom hfit hold hnew

/-- `wait_for_sync` stages nothing and keeps every invariant of the durable entries.
Assumed: only a live handle. -/
theorem checkpoint_wait_for_sync_crashSafe
    (cp : Checkpoint Storage) {w : World}
    (hlive : Live cp.metadata w) {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w) :
    wp (Checkpoint.wait_for_sync.closure_0 cp)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w :=
  Proofs.Checkpoint.wait_for_sync_crashSafe RC cp hlive hold

/-- `destroy` keeps every invariant of the durable entries that the empty store satisfies.
Assumed: only a live handle, no CRC proviso. -/
theorem checkpoint_destroy_crashSafe
    (cp : Checkpoint Storage) {w : World}
    (hlive : Live cp.metadata w) {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P noEntries) :
    wp (Checkpoint.destroy.closure_0 cp)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w :=
  Proofs.Checkpoint.destroy_crashSafe RC cp hlive hold hnew

/-- `open` stages nothing. In a world that admits the open of the store of `{p}-metadata`
and meets the reset proviso, an invariant of the durable entries of that store that held
before holds in every crash state of every world the call can leave. Panic and divergence:
never. -/
theorem checkpoint_open_crashSafe
    (context : Storage) (partition_prefix : String) (w : World)
    (P : CpEntries → Prop) (ho : Openable (partition_prefix ++ "-metadata") w)
    (hrs : ResetHarmless (partition_prefix ++ "-metadata") w)
    (hold : CrashSafe (fun d => P (durableAt ⟨partition_prefix ++ "-metadata", ()⟩ d)) w) :
    wp (Checkpoint.«open».closure_0 context partition_prefix)
      (safePost fun d => P (durableAt ⟨partition_prefix ++ "-metadata", ()⟩ d)) w :=
  Proofs.Checkpoint.open_crashSafe RC context partition_prefix w P ho hrs hold

/-! ## Commits of a checkpoint that uses its three keys -/

/-- `sync` on a checkpoint that uses only the keys 1, 2 and 3 keeps every invariant of the durable
entries that the staged entries satisfy. A crash state may instead hold a verifying torn image of
the commit (`tornAt`). -/
theorem checkpoint_sync_crashSafe
    (cp : Checkpoint Storage) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (absOf cp.metadata).staged) :
    wp (Checkpoint.sync.closure_0 cp)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt cp.metadata w d) w :=
  checkpoint_sync_crashSafe_small cp hlive hroom
    (small_of_staged (Staged.refl RC cp) hlive hkeys) hold hnew

/--
`persist` keeps every invariant `P` of the durable entries that held before and that the
persisted entries satisfy, in every crash state of every world it can leave, except a crash
state that holds a torn image of this commit whose CRC-32C verifies.

Premises: a live handle, room for one more version, staged entries with the keys 1, 2 and 3
only (so the commit fits one blob page: the proofs cover at most 240 entries), `P` in every
crash state before, `P` of the persisted entries.

* Ok: every crash state satisfies `P`.
* Err: every crash state satisfies `P` or `tornAt` of the commit.
* panic: none.
* crash: every crash state satisfies `P` or `tornAt` of the commit.
* divergence: none.
-/
theorem checkpoint_persist_crashSafe
    (cp : Checkpoint Storage) (ipb b wm : U64)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (persisted (absOf cp.metadata).staged ipb b wm)) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (persistS RC cp ipb b wm).metadata w d) w :=
  checkpoint_persist_crashSafe_small cp ipb b wm hlive hroom
    (small_of_staged (staged_persistS RC cp ipb b wm) hlive (hkeys.persisted ipb b wm))
    hold hnew

/-- `stage_clear` on a checkpoint that uses only the keys 1, 2 and 3 keeps every invariant of the
durable entries that the entries with the lowered watermark and the target satisfy. A crash state
may instead hold a verifying torn image of the commit (`tornAt`). -/
theorem checkpoint_stage_clear_crashSafe
    (cp : Checkpoint Storage) (target : U64)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (clearStaged (absOf cp.metadata).staged target)) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (clearS RC cp target).metadata w d) w :=
  checkpoint_stage_clear_crashSafe_small cp target hlive hroom
    (small_of_staged (staged_clearS RC cp target) hlive (hkeys.clearStaged target)) hold hnew

/-- `finish_clear` on a checkpoint that uses only the keys 1, 2 and 3 keeps every invariant of the
durable entries that the finished entries satisfy. A crash state may instead hold a verifying torn
image of the commit (`tornAt`). -/
theorem checkpoint_finish_clear_crashSafe
    (cp : Checkpoint Storage) (ipb target : U64)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (clearFinished (absOf cp.metadata).staged ipb target)) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (finishS RC cp ipb target).metadata w d) w :=
  checkpoint_finish_clear_crashSafe_small cp ipb target hlive hroom
    (small_of_staged (staged_finishS RC cp ipb target) hlive (hkeys.clearFinished ipb target))
    hold hnew

/-- `start_watermark_sync` on a checkpoint that uses only the keys 1, 2 and 3 keeps every invariant
of the durable entries that the entries with the requested watermark satisfy. A crash state may
instead hold a verifying torn image of the advance (`tornAt`). -/
theorem checkpoint_start_watermark_sync_crashSafe
    (cp : Checkpoint Storage) (wm : U64)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (raised (absOf cp.metadata).staged wm)) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (raiseS RC cp wm).metadata w d) w :=
  checkpoint_start_watermark_sync_crashSafe_small cp wm hlive hroom
    (small_of_staged (staged_raiseS RC cp wm) hlive (hkeys.raised wm)) hold hnew
end Commonware.Proofs.Metadata.Real
