import Commonware.Proofs.MetadataRealCheckpointCrash
import Commonware.Proofs.MetadataRealSafeAlways
import Commonware.Proofs.MetadataRealStoreClosed

/-!
# The commits of the checkpoint in every visited world

A commit of the checkpoint stages entries on its `Metadata` handle and calls
`Metadata::sync`, then maps the result (`sync_closure_erase`, `persist_erase`,
`stage_clear_erase`, `finish_clear_erase`: the methods up to their scope marks, which no run
runs). The map is pure, so every world the commit passes
through is a world of `Metadata::sync` (MetadataRealSafeAlways.lean, MetadataRealSyncAlways.lean).

```text
 theorem                         every crash state of every visited world
 cp_sync_always                  old entries, the new entries, or tornAt of the commit
 checkpoint_persist_crashSafe_v  P of the durable entries, or tornAt of the commit
 checkpoint_stage_clear_spec_v   old entries, both changes, or tornAt of the commit
 storeClosed_commit_always       StoreD n of the journal's reboot predicate, or the torn image
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.FixedJournal.R3Reboot
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Checkpoint (persistS clearS finishS persisted clearStaged
  clearFinished safePost CpEntries CpKeys Staged staged_persistS staged_clearS staged_finishS
  commitPostSafe)

/-- The contract instance of the extracted store. -/
local notation "RC" => realContract

variable {w : World}

/--
A commit of the checkpoint in every visited world: every crash state shows the entries some
crash state of `w` showed, or the new entries, or holds a torn image of this commit whose
CRC-32C verifies (`tornAt`).

Premises: `cp'` stages `new` on the live handle of `cp`, room for one more version, the
committed handle fits one blob page (at most 240 entries, a limit of the proofs), a tame start
world.
-/
theorem cp_sync_always
    {cp cp' : Checkpoint Storage} {new : CpEntries}
    (hs : Staged RC cp cp' new) (hlive : Live cp.metadata w)
    (hroom : 0 < (absOf cp.metadata).headroom) (hfit : Small cp'.metadata._0) (ht : Tame w) :
    (Checkpoint.sync.closure_0 cp').Always
      (SafeAt (OldNewAt (Proofs.Checkpoint.durableOf RC cp) w new (tornAt cp'.metadata w))) w := by
  have habs := hs.1 (realContract.valid_of_live _ _ hlive)
  have hl' : Live cp'.metadata w := hs.2.1 w hlive
  have hhome : (absOf cp'.metadata).home = (absOf cp.metadata).home := congrArg (·.home) habs
  have hstaged : (absOf cp'.metadata).staged = new := congrArg (·.staged) habs
  have hroom' : 0 < (absOf cp'.metadata).headroom := by
    have : (absOf cp'.metadata).headroom = (absOf cp.metadata).headroom :=
      congrArg (·.headroom) habs
    omega
  have h := sync_live_always cp'.metadata w hl' hroom' hfit ht (J := safeI cp'.metadata w)
    (fun d hd => .inl ⟨d, hd, rfl⟩) fun _ _ h1 hi hsh hk => torn_safeI h1 hi hsh hk
  have hmap : ∀ d, safeI cp'.metadata w d →
      OldNewAt (Proofs.Checkpoint.durableOf RC cp) w new (tornAt cp'.metadata w) d := by
    intro d hd
    simp only [safeI, hhome, hstaged] at hd
    exact hd
  rw [M.always_congr_erase (Proofs.Checkpoint.sync_closure_erase RC _)]
  refine M.always_bind.mpr ⟨h.mono fun _ hv => hv.mono hmap, fun r w1 hr => ?_⟩
  exact M.always_pure.mpr ((h.result_ok hr).mono hmap)

/-- `Checkpoint::persist` in every visited world: old entries, the persisted ones, or `tornAt`.
Premises of `checkpoint_persist_crashSafe` and a tame start world. -/
theorem checkpoint_persist_always
    (cp : Checkpoint Storage) (ipb b wm : U64)
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) (ht : Tame w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always
      (SafeAt (OldNewAt (Proofs.Checkpoint.durableOf RC cp) w
        (persisted (absOf cp.metadata).staged ipb b wm)
        (tornAt (persistS RC cp ipb b wm).metadata w))) w := by
  rw [M.always_congr_erase (Proofs.Checkpoint.persist_erase RC cp ipb b wm (realContract.valid_of_live _ _ hlive))]
  exact cp_sync_always (staged_persistS RC cp ipb b wm) hlive hroom
    (small_of_staged (staged_persistS RC cp ipb b wm) hlive (hkeys.persisted ipb b wm)) ht

/-- `Checkpoint::stage_clear` in every visited world: old entries, both changes, or
`tornAt`. Premises of `checkpoint_stage_clear_spec` and a tame start world. -/
theorem checkpoint_stage_clear_always
    (cp : Checkpoint Storage) (target : U64)
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) (ht : Tame w) :
    (Checkpoint.stage_clear.closure_0 cp target).Always
      (SafeAt (OldNewAt (Proofs.Checkpoint.durableOf RC cp) w
        (clearStaged (absOf cp.metadata).staged target)
        (tornAt (clearS RC cp target).metadata w))) w := by
  rw [M.always_congr_erase (Proofs.Checkpoint.stage_clear_erase RC cp target (realContract.valid_of_live _ _ hlive))]
  exact cp_sync_always (staged_clearS RC cp target) hlive hroom
    (small_of_staged (staged_clearS RC cp target) hlive (hkeys.clearStaged target)) ht

/--
`checkpoint_persist_crashSafe` in every visited world. `persist` keeps every invariant `P` of
the durable entries that held before and that the persisted entries satisfy, in every crash
state of every world it passes through, except a crash state that holds a torn image of this
commit whose CRC-32C verifies and that is chosen at reopen.

Premises: a live handle, room for one more version, staged entries with the keys 1, 2 and 3
only (so the commit fits one blob page: the proofs cover at most 240 entries), `P` in every
crash state before, `P` of the persisted entries, a tame start world.

* Ok: every crash state satisfies `P`.
* Err: every crash state satisfies `P` or `tornAt` of the commit.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  satisfies `P` or `tornAt` of the commit.
* divergence: none.
-/
theorem checkpoint_persist_crashSafe_v
    (cp : Checkpoint Storage) (ipb b wm : U64)
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) (ht : Tame w)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (Proofs.Checkpoint.durableOf RC cp d)) w)
    (hnew : P (persisted (absOf cp.metadata).staged ipb b wm)) :
    wpv (SafeAt fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (persistS RC cp ipb b wm).metadata w d)
      (Checkpoint.persist.closure_0 cp ipb b wm)
      (safePost fun d => P (Proofs.Checkpoint.durableOf RC cp d) ∨
        tornAt (persistS RC cp ipb b wm).metadata w d) w := by
  refine ⟨checkpoint_persist_crashSafe cp ipb b wm hlive hroom hkeys hold hnew,
    (checkpoint_persist_always cp ipb b wm hlive hroom hkeys ht).mono fun _ hv =>
      hv.mono fun d hd => ?_⟩
  rcases hd with ⟨d0, hd0, he⟩ | he | hb
  · exact .inl (by rw [he]; exact hold d0 hd0)
  · exact .inl (by rw [he]; exact hnew)
  · exact .inr hb

/--
`checkpoint_stage_clear_spec` in every visited world. `stage_clear` commits the lowered
watermark and the clear target in one sync: in no crash state of any world it passes through
is the target durable without the lowered watermark.

Premises: a live handle, room for one more version, staged entries with the keys 1, 2 and 3
only (so the commit fits one blob page: the proofs cover at most 240 entries), a tame start
world.

* Ok `cp'`: as `checkpoint_stage_clear_spec`.
* Err: every crash state shows old entries, or both changes, or `tornAt` of the commit.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  shows old entries, or both changes, or `tornAt` of the commit.
* divergence: none.
-/
theorem checkpoint_stage_clear_spec_v
    (cp : Checkpoint Storage) (target : U64)
    (hlive : Live cp.metadata w) (hroom : 0 < (absOf cp.metadata).headroom)
    (hkeys : CpKeys (absOf cp.metadata).staged) (ht : Tame w) :
    wpv (SafeAt (OldNewAt (Proofs.Checkpoint.durableOf RC cp) w
        (clearStaged (absOf cp.metadata).staged target)
        (tornAt (clearS RC cp target).metadata w)))
      (Checkpoint.stage_clear.closure_0 cp target)
      (commitPostSafe RC cp w (clearStaged (absOf cp.metadata).staged target)
        (tornAt (clearS RC cp target).metadata w)) w :=
  ⟨checkpoint_stage_clear_spec cp target hlive hroom hkeys,
    checkpoint_stage_clear_always cp target hlive hroom hkeys ht⟩

variable {n : Nat} {home : Config Unit}

/--
`storeClosed_commit` in every visited world. A commit of the checkpoint keeps the store part of
the journal's reboot predicate (`StoreD n`) in every crash state of every world it passes
through, up to a torn image of this commit whose CRC-32C verifies and that is chosen at reopen
(`(storeContract n).Torn`).

Premises: those of `storeClosed_commit` (staged `cp'` with keys 1, 2, 3, room for `n + 1` commits,
at most 240 entries, a limit of the proofs, `StoreD n` in every crash state before), with a tame
start world in place of a well formed disk.

* Ok, Err: as `storeClosed_commit`.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  meets `StoreD n` or holds the torn image.
* divergence: none.
-/
theorem storeClosed_commit_always
    {cp cp' : Checkpoint Storage} {new : CpEntries}
    (hs : Staged (storeContract n) cp cp' new) (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits cp'.metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (StoreD n home.partition) w) (hkeys : CpKeys new) :
    wpv (SafeAt fun d => StoreD n home.partition d ∨ (storeContract n).Torn cp'.metadata w d)
      (Checkpoint.sync.closure_0 cp')
      (storeClosedPost n home.partition ((storeContract n).Torn cp'.metadata w)) w := by
  refine wpv_of_wp (storeClosed_commit hs hlive hroom hfit hhome ht.disk hst hkeys) ?_
  have habs := hs.1 ((storeContract n).valid_of_live _ _ hlive)
  have hl' := hs.2.1 w hlive
  have hpart : cp'.metadata._0.partition = home.partition := by
    have h1 : ((storeContract n).abs cp'.metadata).home = home := by rw [habs]; exact hhome
    exact congrArg (fun c : Config Unit => c.partition) h1
  have hstaged : (absOf cp'.metadata).staged = new := congrArg (·.staged) habs
  have hroom' : n < (absOf cp'.metadata).headroom := by
    have h1 : ((storeContract n).abs cp'.metadata).headroom =
        ((storeContract n).abs cp.metadata).headroom := by rw [habs]
    exact h1 ▸ hroom
  have hJ0 : CrashSafe (fun d => storeRI n w cp'.metadata d ∧ safeI cp'.metadata w d) w :=
    fun d hd => ⟨.inl (by rw [hpart]; exact storeR_of_storeD (hst d hd)), .inl ⟨d, hd, rfl⟩⟩
  have h := sync_live_always cp'.metadata w hl'.1 (by omega) hfit ht hJ0
    (fun s1 w1 h1 hi hsh hk v hv hc d hd =>
      ⟨by
        have hw := hk d
        rcases h1 with rfl | rfl <;>
          exact (torn_storeRI hi hroom' hfit v hv hc d hd).imp id hw.mp,
        torn_safeI h1 hi hsh hk v hv hc d hd⟩)
  have hmap : ∀ d, (storeRI n w cp'.metadata d ∧ safeI cp'.metadata w d) →
      StoreD n home.partition d ∨ (storeContract n).Torn cp'.metadata w d := by
    rintro d ⟨hR | hb, ho⟩
    · rw [hpart] at hR
      rcases ho with ⟨d0, hd0, he⟩ | he | hb
      · refine .inl (hR.storeD ?_)
        have he' : durableOf cp'.metadata._0.partition d =
            durableOf cp'.metadata._0.partition d0 := he
        rw [hpart] at he'
        rw [he']
        exact (hst d0 hd0).keys
      · refine .inl (hR.storeD ?_)
        have he' : durableOf cp'.metadata._0.partition d = (absOf cp'.metadata).staged := he
        rw [hpart, hstaged] at he'
        rw [he']
        exact hkeys
      · exact .inr hb
    · exact .inr ((tornAt_iff _ _ _).mpr hb)
  rw [M.always_congr_erase (Proofs.Checkpoint.sync_closure_erase (storeContract n) _)]
  refine M.always_bind.mpr ⟨h.mono fun _ hv => hv.mono hmap, fun r w1 hr => ?_⟩
  exact M.always_pure.mpr ((h.result_ok hr).mono hmap)

/--
A commit of the checkpoint keeps "every crash state reopens": wherever it stops, a reopen of
the store returns a handle (`Opens`), up to a torn image of this commit whose CRC-32C
verifies (`(storeContract n).Torn`), named by the world `w` of the call: a commit that starts
after the await of a started sync has the copies of `w` (`Live.wp_completion`).

Premises: the checkpoint `cp'` was staged from the live handle `cp`, which has room for one
commit, `cp'` fits one blob page (at most 240 entries, a limit of the proofs), and every crash
state of `w` reopens.

* Ok: every crash state reopens.
* Err: every crash state reopens or holds the torn image.
* panic: none.
* crash: as Err.
* divergence: none.
-/
theorem opens_commit
    {cp cp' : Checkpoint Storage} {new : CpEntries}
    (hs : Staged (storeContract n) cp cp' new) (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits cp'.metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hst : CrashSafe (Opens home.partition) w) :
    wp (Checkpoint.sync.closure_0 cp')
      (closedPost (Opens home.partition) ((storeContract n).Torn cp'.metadata w)) w := by
  have habs := hs.1 ((storeContract n).valid_of_live _ _ hlive)
  have hl' := hs.2.1 w hlive
  have hpart : cp'.metadata._0.partition = home.partition := by
    have h1 : ((storeContract n).abs cp'.metadata).home = home := by rw [habs]; exact hhome
    exact congrArg (fun c : Config Unit => c.partition) h1
  have hroom' : 0 < (absOf cp'.metadata).headroom := by
    have h1 : ((storeContract n).abs cp'.metadata).headroom =
        ((storeContract n).abs cp.metadata).headroom := by rw [habs]
    exact h1 ▸ hroom
  have hr := sync_opens cp'.metadata w hl'.1 hroom' hfit (by rw [hpart]; exact hst)
  rw [hpart] at hr
  rw [Proofs.Checkpoint.sync_closure_eq (storeContract n), wp_bind]
  refine wp_mono hr ?_ id ?_ id
  · intro r v h
    cases r <;> simp only [Post.bind_ok, wp_pure]
    · exact h.1
    · exact fun d hd => (h.1 d hd).imp id (tornAt_iff _ _ _).mpr
  · exact fun v h d hd => (h d hd).imp id (tornAt_iff _ _ _).mpr

/--
`opens_commit` in every visited world: every crash state of every world the commit passes
through reopens or holds a torn image of this commit whose CRC-32C verifies.

Premises: those of `opens_commit`, with a tame start world.

* Ok, Err: as `opens_commit`.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  reopens or holds the torn image.
* divergence: none.
-/
theorem opens_commit_v
    {cp cp' : Checkpoint Storage} {new : CpEntries}
    (hs : Staged (storeContract n) cp cp' new) (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits cp'.metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (Opens home.partition) w) :
    wpv (SafeAt fun d => Opens home.partition d ∨ (storeContract n).Torn cp'.metadata w d)
      (Checkpoint.sync.closure_0 cp')
      (closedPost (Opens home.partition) ((storeContract n).Torn cp'.metadata w)) w := by
  refine wpv_of_wp (opens_commit hs hlive hroom hfit hhome hst) ?_
  have habs := hs.1 ((storeContract n).valid_of_live _ _ hlive)
  have hl' := hs.2.1 w hlive
  have hpart : cp'.metadata._0.partition = home.partition := by
    have h1 : ((storeContract n).abs cp'.metadata).home = home := by rw [habs]; exact hhome
    exact congrArg (fun c : Config Unit => c.partition) h1
  have hroom' : 0 < (absOf cp'.metadata).headroom := by
    have h1 : ((storeContract n).abs cp'.metadata).headroom =
        ((storeContract n).abs cp.metadata).headroom := by rw [habs]
    exact h1 ▸ hroom
  have h := (sync_opens_v cp'.metadata w hl'.1 hroom' hfit ht
    (by rw [hpart]; exact hst)).always
  have hmap : ∀ d, opensRI w cp'.metadata d →
      Opens home.partition d ∨ (storeContract n).Torn cp'.metadata w d := by
    rintro d (h | h)
    · rw [hpart] at h
      exact .inl h
    · exact .inr ((tornAt_iff _ _ _).mpr h)
  rw [M.always_congr_erase (Proofs.Checkpoint.sync_closure_erase (storeContract n) _)]
  refine M.always_bind.mpr ⟨h.mono fun _ hv => hv.mono hmap, fun r w1 hr => ?_⟩
  exact M.always_pure.mpr ((h.result_ok hr).mono hmap)

/-- `opens_commit` at the generated `Checkpoint::persist`. -/
theorem opens_persist
    (cp : Checkpoint Storage) (ipb b wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hst : CrashSafe (Opens home.partition) w) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (closedPost (Opens home.partition)
        ((storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w)) w := by
  rw [Proofs.Checkpoint.persist_eq (storeContract n) cp ipb b wm
    ((storeContract n).valid_of_live _ _ hlive)]
  exact opens_commit (staged_persistS (storeContract n) cp ipb b wm) hlive hroom hfit hhome hst

/-- `opens_commit_v` at the generated `Checkpoint::persist`. -/
theorem opens_persist_v
    (cp : Checkpoint Storage) (ipb b wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (Opens home.partition) w) :
    wpv (SafeAt fun d => Opens home.partition d ∨
        (storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w d)
      (Checkpoint.persist.closure_0 cp ipb b wm)
      (closedPost (Opens home.partition)
        ((storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w)) w := by
  rw [wpv_congr_erase (Proofs.Checkpoint.persist_erase (storeContract n) cp ipb b wm
    ((storeContract n).valid_of_live _ _ hlive))]
  exact opens_commit_v (staged_persistS (storeContract n) cp ipb b wm) hlive hroom hfit hhome
    ht hst

/-- `opens_commit` at the generated `Checkpoint::stage_clear`. -/
theorem opens_stage_clear
    (cp : Checkpoint Storage) (t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (clearS (storeContract n) cp t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hst : CrashSafe (Opens home.partition) w) :
    wp (Checkpoint.stage_clear.closure_0 cp t)
      (closedPost (Opens home.partition)
        ((storeContract n).Torn (clearS (storeContract n) cp t).metadata w)) w := by
  rw [Proofs.Checkpoint.stage_clear_eq (storeContract n) cp t
    ((storeContract n).valid_of_live _ _ hlive)]
  exact opens_commit (staged_clearS (storeContract n) cp t) hlive hroom hfit hhome hst

/-- `opens_commit` at the generated `Checkpoint::finish_clear`. -/
theorem opens_finish_clear
    (cp : Checkpoint Storage) (ipb t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hst : CrashSafe (Opens home.partition) w) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb t)
      (closedPost (Opens home.partition)
        ((storeContract n).Torn (finishS (storeContract n) cp ipb t).metadata w)) w := by
  rw [Proofs.Checkpoint.finish_clear_eq (storeContract n) cp ipb t
    ((storeContract n).valid_of_live _ _ hlive)]
  exact opens_commit (staged_finishS (storeContract n) cp ipb t) hlive hroom hfit hhome hst

/-- `storeClosed_stage_clear` in every visited world. Premises of `storeClosed_stage_clear`
with a tame start world. -/
theorem storeClosed_stage_clear_always
    (cp : Checkpoint Storage) (t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (clearS (storeContract n) cp t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged) :
    (Checkpoint.stage_clear.closure_0 cp t).Always (SafeAt fun d => StoreD n home.partition d ∨
      (storeContract n).Torn (clearS (storeContract n) cp t).metadata w d) w := by
  rw [M.always_congr_erase (Proofs.Checkpoint.stage_clear_erase (storeContract n) cp t
    ((storeContract n).valid_of_live _ _ hlive))]
  exact (storeClosed_commit_always (staged_clearS (storeContract n) cp t) hlive hroom hfit hhome
    ht hst (hk.clearStaged t)).always

/-- `storeClosed_persist` in every visited world. Premises of `storeClosed_persist` with a
tame start world. -/
theorem storeClosed_persist_always
    (cp : Checkpoint Storage) (ipb b wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always (SafeAt fun d => StoreD n home.partition d ∨
      (storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w d) w := by
  rw [M.always_congr_erase (Proofs.Checkpoint.persist_erase (storeContract n) cp ipb b wm
    ((storeContract n).valid_of_live _ _ hlive))]
  exact (storeClosed_commit_always (staged_persistS (storeContract n) cp ipb b wm) hlive hroom
    hfit hhome ht hst (hk.persisted ipb b wm)).always

/-- `storeClosed_finish_clear` in every visited world. Premises of
`storeClosed_finish_clear` with a tame start world. -/
theorem storeClosed_finish_clear_always
    (cp : Checkpoint Storage) (ipb t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged) :
    (Checkpoint.finish_clear.closure_0 cp ipb t).Always (SafeAt fun d =>
      StoreD n home.partition d ∨
        (storeContract n).Torn (finishS (storeContract n) cp ipb t).metadata w d) w := by
  rw [M.always_congr_erase (Proofs.Checkpoint.finish_clear_erase (storeContract n) cp ipb t
    ((storeContract n).valid_of_live _ _ hlive))]
  exact (storeClosed_commit_always (staged_finishS (storeContract n) cp ipb t) hlive hroom hfit
    hhome ht hst (hk.clearFinished ipb t)).always

end Commonware.Proofs.Metadata.Real
