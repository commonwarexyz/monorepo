import Commonware.Proofs.MetadataRealMain
import Commonware.Proofs.CheckpointCrash
import Commonware.Proofs.CheckpointKeys

/-!
# The checkpoint over the extracted store

The headline theorems of `CheckpointCommit.lean` and `CheckpointAsync.lean` at the contract
instance of the extracted `Metadata` on the model storage (`realContract`). No statement
here has a contract variable or a hypothesis about the code.

The premises are those of the real store: `Live` and room for a commit. No premise is about
the checksum: on an error or a crash of a commit a crash state shows old entries, the new
entries, or holds on the target blob a torn image of the commit whose CRC-32C verifies
(`tornAt`). The proofs also need the entries to fit one blob page (`Small`, at most 240
entries), a limit of the proofs: the multi-page write of `write_next_version` is not
covered. A checkpoint writes only the keys 1, 2 and 3, so a valid handle whose staged
entries have `CpKeys` is `Small` (`small_of_cpKeys`), and the headline theorems ask
`CpKeys` of the entries staged before the call. The `_small` forms ask `Small` of the handle the call commits instead.
They also cover a store that holds other keys.

```text
 carry CpKeys along             lemma (CheckpointKeys.lean)
 Ok of sync, persist,           commitPost_cpKeys with CpKeys.persisted, .clearStaged,
 stage_clear, finish_clear      .clearFinished
 Ok of start_watermark_sync     startedPost_cpKeys with CpKeys.raised (ignored: same cp)
 Ok of wait_for_sync            waitedPost_cpKeys
 Ok of open                     openedPost_cpKeys: CpKeys of the durable entries of every
                                crash state before
```

`RC` names the contract instance in one place.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Proofs.Checkpoint (persistS clearS finishS raiseS persisted clearStaged
  clearFinished raised wmOf CpKeys Staged staged_persistS staged_clearS staged_finishS
  staged_raiseS)

/-- The contract instance of the extracted store. -/
local notation "RC" => realContract

/-! ## Three keys fit one blob page -/

/-- Distinct ascending keys in `[a, b)` number at most `b - a`. -/
theorem length_le_of_asc : ∀ {l : List U64} {a b : Nat}, l.Pairwise (· < ·) →
    (∀ x ∈ l, a ≤ x.toNat ∧ x.toNat < b) → l.length ≤ b - a
  | [], _, _, _, _ => Nat.zero_le _
  | x :: t, a, b, hp, hr => by
    rw [List.pairwise_cons] at hp
    have hx := hr x List.mem_cons_self
    have ht : t.length ≤ b - (x.toNat + 1) := length_le_of_asc hp.2 fun y hy =>
      ⟨UInt64.lt_iff_toNat_lt.mp (hp.1 y hy), (hr y (List.mem_cons_of_mem _ hy)).2⟩
    simp only [List.length_cons]
    omega

/-- A valid handle that stages only the keys 1, 2 and 3 has at most three entries, so they
fit one blob page. -/
theorem small_of_cpKeys {s : InnerS} {cb : Copies} (hv : ValidAt s cb)
    (hk : CpKeys (stagedOf s)) : Small s := by
  have hr : ∀ x ∈ s.map.entries.map Prod.fst, 1 ≤ x.toNat ∧ x.toNat < 4 := by
    intro x hx
    obtain ⟨⟨k, v⟩, hm, rfl⟩ := List.mem_map.mp hx
    have hs : stagedOf s k ≠ none := by
      simp only [stagedOf, Commonware.Std.CollectionsLaws.lookup_u64, lookup_of_mem hv.sorted hm]
      exact Option.some_ne_none v
    rcases hk k hs with h | h | h <;> subst h <;> dsimp only <;> decide
  have := length_le_of_asc hv.sorted hr
  simp only [List.length_map] at this
  unfold Small
  omega

/-- A checkpoint staged from a live one with `CpKeys` entries commits a `Small` handle. -/
theorem small_of_staged
    {cp cp' : Checkpoint Storage} {new : Proofs.Checkpoint.CpEntries}
    (hs : Staged RC cp cp' new) {w : World} (hlive : Live cp.metadata w) (hk : CpKeys new) :
    Small cp'.metadata._0 := by
  have hv : ∃ cb, ValidAt cp.metadata._0 cb := valid_of_live _ _ hlive
  refine small_of_cpKeys (hs.2.2 hv).choose_spec ?_
  show CpKeys (realContract.abs cp'.metadata).staged
  rw [hs.staged hv]
  exact hk

/-! ## Commits of a handle that fits one blob page -/

/--
`Checkpoint::sync` on a live handle with room for a commit whose entries fit one blob page. After Ok
every crash state shows the staged entries. After an error or a crash, every crash state shows old
entries or the staged entries, or a verifying torn image of the commit (`tornAt`).
-/
theorem checkpoint_sync_spec_small
    (cp : Checkpoint Storage) {w : World}
    (hlive : Live cp.metadata w)
    (hroom : 0 < (absOf cp.metadata).headroom) (hfit : Small cp.metadata._0) :
    wp (Checkpoint.sync.closure_0 cp)
      (Proofs.Checkpoint.commitPostSafe RC cp w (absOf cp.metadata).staged
        (tornAt cp.metadata w)) w :=
  Proofs.Checkpoint.sync_safe RC cp hlive hroom hfit

/--
`Checkpoint::persist` commits the boundary and the watermark with everything staged before. Assumed:
the entries after the two puts fit one blob page. After Ok every crash state shows `persisted` of
the entries staged before. After an error or a crash, every crash state shows old entries or those,
or a verifying torn image of the commit (`tornAt`).
-/
theorem checkpoint_persist_spec_small
    (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (persistS RC cp ipb b wm).metadata._0) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (Proofs.Checkpoint.commitPostSafe RC cp w (persisted (absOf cp.metadata).staged ipb b wm)
        (tornAt (persistS RC cp ipb b wm).metadata w)) w :=
  Proofs.Checkpoint.persist_safe RC cp ipb b wm hlive hroom hfit

/--
`Checkpoint::stage_clear` commits the lowered watermark and the clear target in one sync. Assumed:
the entries after the puts fit one blob page. After Ok every crash state shows both. After an error
or a crash, every crash state shows old entries or both, never the target without the lowered
watermark, or a verifying torn image of the commit (`tornAt`).
-/
theorem checkpoint_stage_clear_spec_small
    (cp : Checkpoint Storage) (target : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (clearS RC cp target).metadata._0) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (Proofs.Checkpoint.commitPostSafe RC cp w (clearStaged (absOf cp.metadata).staged target)
        (tornAt (clearS RC cp target).metadata w)) w :=
  Proofs.Checkpoint.stage_clear_safe RC cp target hlive hroom hfit

/--
`Checkpoint::finish_clear` commits the removal of the clear target with `target` as boundary and
watermark. Assumed: the entries after the changes fit one blob page. After Ok every crash state
shows that. After an error or a crash, every crash state shows old entries or that, or a verifying
torn image of the commit (`tornAt`).
-/
theorem checkpoint_finish_clear_spec_small
    (cp : Checkpoint Storage) (ipb target : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (finishS RC cp ipb target).metadata._0) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (Proofs.Checkpoint.commitPostSafe RC cp w
        (clearFinished (absOf cp.metadata).staged ipb target)
        (tornAt (finishS RC cp ipb target).metadata w)) w :=
  Proofs.Checkpoint.finish_clear_safe RC cp ipb target hlive hroom hfit

/-! ## The started advance, wait, open, destroy -/

/--
`start_watermark_sync` ignores a watermark at or below the current one: same checkpoint, a
ready handle, no effect on the world. A drop of the future before its first poll drops `cp`.
Assumed: the handle is well formed. The proof goes through the contract instance, so it carries
its two assumptions.
-/
theorem checkpoint_start_watermark_sync_ignored
    (cp : Checkpoint Storage) {wm cur : U64}
    (hcur : wmOf (absOf cp.metadata).staged = some cur)
    (hge : RInt.toInt wm ≤ RInt.toInt cur) {w : World} (hv : Valid w cp.metadata._0) :
    Checkpoint.start_watermark_sync.closure_0 cp wm =
      M.onDrop (core.mem.drop_glue cp) (pure (.Ok (cp, Proofs.Checkpoint.readyOk))) :=
  Proofs.Checkpoint.start_watermark_sync_ignored RC cp hcur hge ⟨_, hv⟩

/--
A watermark advance that is not ignored stages the watermark and starts a sync. Assumed: the entries
with the new watermark fit one blob page. On Ok the new entries are in flight or were already
durable. Every crash state of every world it can leave shows old entries or the new entries, or a
verifying torn image of the commit (`tornAt`).
-/
theorem checkpoint_start_watermark_sync_started_small
    (cp : Checkpoint Storage) {wm : U64}
    (hlt : ∀ cur, wmOf (absOf cp.metadata).staged = some cur → RInt.toInt cur < RInt.toInt wm)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (raiseS RC cp wm).metadata._0) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (Proofs.Checkpoint.startedPostSafe RC cp w (raised (absOf cp.metadata).staged wm)
        (tornAt (raiseS RC cp wm).metadata w)) w :=
  Proofs.Checkpoint.start_watermark_sync_safe RC cp hlt hlive hroom hfit

/--
`start_watermark_sync`, ignored or not. Assumed: the entries with the new watermark fit one blob
page. Every crash state of every world it can leave shows old entries or the entries with the
requested watermark, or a verifying torn image of the advance (`tornAt`).
-/
theorem checkpoint_start_watermark_sync_crash_small
    (cp : Checkpoint Storage) (wm : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hfit : Small (raiseS RC cp wm).metadata._0) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      { ok := fun _ w' => OldOrNewOr (Proofs.Checkpoint.durableOf RC cp) w w'
          (raised (absOf cp.metadata).staged wm) (tornAt (raiseS RC cp wm).metadata w)
        crash := fun w' => OldOrNewOr (Proofs.Checkpoint.durableOf RC cp) w w'
          (raised (absOf cp.metadata).staged wm) (tornAt (raiseS RC cp wm).metadata w) } w :=
  Proofs.Checkpoint.start_watermark_sync_crash RC cp wm hlive hroom hfit

/--
`Checkpoint::wait_for_sync` writes nothing: every crash state of every world it can leave
shows old entries. After Ok a started advance is durable. Assumed: only a live handle.
-/
theorem checkpoint_wait_for_sync_spec
    (cp : Checkpoint Storage) {w : World}
    (hlive : Live cp.metadata w) :
    wp (Checkpoint.wait_for_sync.closure_0 cp) (Proofs.Checkpoint.waitedPost RC cp w) w :=
  Proofs.Checkpoint.wait_for_sync_spec RC cp hlive

/--
`Checkpoint::open` opens the store of the partition `{p}-metadata` for the prefix `p`.
Premise: the world admits the open (`Openable`: idle, well formed, every copy shorter than
2^64 bytes and below version u64::MAX). Ok: the checkpoint stages the durable entries. Err:
under the reset proviso `ResetHarmless` no durable entry changes. Panic: never. Crash: as
Err. Divergence: never.
-/
theorem checkpoint_open_spec
    (context : Storage) (partition_prefix : String) (w : World)
    (ho : Openable (partition_prefix ++ "-metadata") w) :
    wp (Checkpoint.«open».closure_0 context partition_prefix)
      (Proofs.Checkpoint.openedPost RC ⟨partition_prefix ++ "-metadata", ()⟩ w) w :=
  Proofs.Checkpoint.open_spec RC context partition_prefix w ho

/--
`Checkpoint::destroy` removes the store. No crash state of any world it can leave shows
entries other than old ones or none. Assumed: only a live handle, no CRC proviso.
-/
theorem checkpoint_destroy_spec
    (cp : Checkpoint Storage) {w : World}
    (hlive : Live cp.metadata w) :
    wp (Checkpoint.destroy.closure_0 cp) (Proofs.Checkpoint.destroyedPost RC cp w) w :=
  Proofs.Checkpoint.destroy_spec RC cp hlive

/-! ## Commits of a checkpoint that uses its three keys -/

/--
`Checkpoint::sync` on a live handle with room for a commit whose staged entries use only the keys 1,
2 and 3. After Ok every crash state shows the staged entries. After an error or a crash, every crash
state shows old entries or the staged entries, or a verifying torn image of the commit (`tornAt`).
-/
theorem checkpoint_sync_spec
    (cp : Checkpoint Storage) {w : World} (hlive : Live cp.metadata w)
    (hroom : 0 < (absOf cp.metadata).headroom) (hkeys : CpKeys (absOf cp.metadata).staged) :
    wp (Checkpoint.sync.closure_0 cp)
      (Proofs.Checkpoint.commitPostSafe RC cp w (absOf cp.metadata).staged
        (tornAt cp.metadata w)) w :=
  checkpoint_sync_spec_small cp hlive hroom (small_of_staged (Staged.refl RC cp) hlive hkeys)

/--
`Checkpoint::persist` on a live checkpoint that uses only the keys 1, 2 and 3 commits the boundary
and the watermark with everything staged before. After Ok every crash state shows `persisted` of the
entries staged before. After an error or a crash, every crash state shows old entries or those, or a
verifying torn image of the commit (`tornAt`).
-/
theorem checkpoint_persist_spec
    (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (Proofs.Checkpoint.commitPostSafe RC cp w (persisted (absOf cp.metadata).staged ipb b wm)
        (tornAt (persistS RC cp ipb b wm).metadata w)) w :=
  checkpoint_persist_spec_small cp ipb b wm hlive hroom
    (small_of_staged (staged_persistS RC cp ipb b wm) hlive (hkeys.persisted ipb b wm))

/--
`Checkpoint::stage_clear` commits the lowered watermark and the clear target in one sync: no
crash state shows the target without the lowered watermark.

Premises: a live handle, room for one more version, staged entries with the keys 1, 2 and 3
only (so the commit fits one blob page: the proofs cover at most 240 entries).

* Ok `cp'`: `cp'` is live, stages both changes, has nothing in flight, and every crash state
  shows both.
* Err: every crash state shows old entries, or both changes, or holds a torn image of this
  commit whose CRC-32C verifies (`tornAt`).
* panic: none.
* crash: as Err.
* divergence: none.
-/
theorem checkpoint_stage_clear_spec
    (cp : Checkpoint Storage) (target : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (Proofs.Checkpoint.commitPostSafe RC cp w (clearStaged (absOf cp.metadata).staged target)
        (tornAt (clearS RC cp target).metadata w)) w :=
  checkpoint_stage_clear_spec_small cp target hlive hroom
    (small_of_staged (staged_clearS RC cp target) hlive (hkeys.clearStaged target))

/--
`Checkpoint::finish_clear` on a live checkpoint that uses only the keys 1, 2 and 3 commits the
removal of the clear target with `target` as boundary and watermark. After Ok every crash state
shows that. After an error or a crash, every crash state shows old entries or that, or a verifying
torn image of the commit (`tornAt`).
-/
theorem checkpoint_finish_clear_spec
    (cp : Checkpoint Storage) (ipb target : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (Proofs.Checkpoint.commitPostSafe RC cp w
        (clearFinished (absOf cp.metadata).staged ipb target)
        (tornAt (finishS RC cp ipb target).metadata w)) w :=
  checkpoint_finish_clear_spec_small cp ipb target hlive hroom
    (small_of_staged (staged_finishS RC cp ipb target) hlive (hkeys.clearFinished ipb target))

/--
A watermark advance that is not ignored, on a live checkpoint that uses only the keys 1, 2 and 3,
stages the watermark and starts a sync. On Ok the new entries are in flight or were already durable.
Every crash state of every world it can leave shows old entries or the new entries, or a verifying
torn image of the commit (`tornAt`).
-/
theorem checkpoint_start_watermark_sync_started
    (cp : Checkpoint Storage) {wm : U64}
    (hlt : ∀ cur, wmOf (absOf cp.metadata).staged = some cur → RInt.toInt cur < RInt.toInt wm)
    {w : World} (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (Proofs.Checkpoint.startedPostSafe RC cp w (raised (absOf cp.metadata).staged wm)
        (tornAt (raiseS RC cp wm).metadata w)) w :=
  checkpoint_start_watermark_sync_started_small cp hlt hlive hroom
    (small_of_staged (staged_raiseS RC cp wm) hlive (hkeys.raised wm))

/--
`start_watermark_sync`, ignored or not, on a live checkpoint that uses only the keys 1, 2 and 3.
Every crash state of every world it can leave shows old entries or the entries with the requested
watermark, or a verifying torn image of the advance (`tornAt`).
-/
theorem checkpoint_start_watermark_sync_crash
    (cp : Checkpoint Storage) (wm : U64) {w : World}
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      { ok := fun _ w' => OldOrNewOr (Proofs.Checkpoint.durableOf RC cp) w w'
          (raised (absOf cp.metadata).staged wm) (tornAt (raiseS RC cp wm).metadata w)
        crash := fun w' => OldOrNewOr (Proofs.Checkpoint.durableOf RC cp) w w'
          (raised (absOf cp.metadata).staged wm) (tornAt (raiseS RC cp wm).metadata w) } w :=
  checkpoint_start_watermark_sync_crash_small cp wm hlive hroom
    (small_of_staged (staged_raiseS RC cp wm) hlive (hkeys.raised wm))

end Commonware.Proofs.Metadata.Real
