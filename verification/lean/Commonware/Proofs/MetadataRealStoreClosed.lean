import Commonware.Proofs.FixedJournalR3RebootCommit
import Commonware.Proofs.MetadataRealStoreR

/-!
# The store part of the reboot predicate after a commit of the checkpoint

`StoreClosed` (FixedJournalR3RebootCommit.lean) asks that the store part `StoreD n part` of the
journal's reboot predicate holds in every crash state after a call of the checkpoint store,
up to the exception of the call. For a commit, `storeClosed_commit` proves it at the generated
`Checkpoint::sync`, and `storeClosed_stage_clear`, `storeClosed_persist` and
`storeClosed_finish_clear` at the three generated methods that end in it.

```text
 StoreD n part d     from
 wf, fits, room      StoreR n part d: sync_storeR (MetadataRealStoreR.lean)
 keys                the entries a crash state shows are old (keys of a crash state before)
                     or the new ones (keys of the staged entries), or the collision
```

The room for `n` commits after the commit asks for `n < headroom` of the handle before it. For a
live idle handle that follows from room for `n + 1` commits in every crash state before the
commit (`LiveIdle.lt_headroom`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Checkpoint Commonware.Proofs.FixedJournal.R3Reboot
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

theorem storeR_of_storeD {n : Nat} {part : String} {d : Disk} (h : StoreD n part d) :
    StoreR n part d :=
  ⟨h.wf, h.fits, h.room, h.opens⟩

theorem StoreR.storeD {n : Nat} {part : String} {d : Disk} (h : StoreR n part d)
    (hk : CpKeys (durableOf part d)) : StoreD n part d :=
  ⟨h.wf, h.fits, h.room, hk, h.opens⟩

variable {n : Nat} {home : Config Unit} {w : World}

/--
A commit of the checkpoint store keeps the store part of the reboot predicate: wherever it
stops, a reopen of the store returns a handle with room for `n` commits, up to a colliding
torn image of this commit that is chosen at reopen.

Premises: the checkpoint `cp'` was staged from the live handle `cp` with the entries `new`,
which use only the keys 1, 2 and 3. The handle has room for `n + 1` commits (`n < headroom`)
and fits one blob page (at most 240 entries, a limit of the proofs). The disk of `w` is well
formed and every crash state of `w` meets `StoreD n`.

* Ok: every crash state meets `StoreD n`.
* Err: every crash state meets `StoreD n` or shows a colliding torn image of this commit
  (`(storeContract n).Torn`).
* panic: none.
* crash: as Err.
* divergence: none.
-/
theorem storeClosed_commit
    {cp cp' : Checkpoint Storage} {new : CpEntries}
    (hs : Staged (storeContract n) cp cp' new) (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits cp'.metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hwf : w.disk.WellFormed)
    (hst : CrashSafe (StoreD n home.partition) w) (hkeys : CpKeys new) :
    StoreClosed n home.partition ((storeContract n).Torn cp'.metadata w)
      (Checkpoint.sync.closure_0 cp') w := by
  have habs := hs.1 ((storeContract n).valid_of_live _ _ hlive)
  have hl' := hs.2.1 w hlive
  have hpart : cp'.metadata._0.partition = home.partition := by
    have h1 : ((storeContract n).abs cp'.metadata).home = home := by rw [habs]; exact hhome
    exact congrArg (fun c : Config Unit => c.partition) h1
  have hroom' : n < (absOf cp'.metadata).headroom := by
    have h1 : ((storeContract n).abs cp'.metadata).headroom =
        ((storeContract n).abs cp.metadata).headroom := by rw [habs]
    exact h1 ▸ hroom
  have hst' : CrashSafe (StoreR n cp'.metadata._0.partition) w := fun d hd => by
    rw [hpart]; exact storeR_of_storeD (hst d hd)
  have hr := sync_storeR cp'.metadata w hl'.1 hroom' hfit hwf hst'
  have hr' : wp (Checkpoint.sync.closure_0 cp')
      (closedPost (StoreR n home.partition) (CollisionOn w cp'.metadata._0)) w := by
    rw [sync_closure_eq (storeContract n), wp_bind]
    rw [hpart] at hr
    refine wp_mono hr ?_ id ?_ id
    · intro r v h
      cases r <;> simp only [Post.bind_ok, wp_pure] <;> exact h
    · intro v h
      exact h
  have hc := commit_of_staged_safe (storeContract n) hs hlive (by omega) hfit
  have hkeys' : ∀ {v : World}, OldOrNewOr (Checkpoint.durableOf (storeContract n) cp) w v new
      ((storeContract n).Torn cp'.metadata w) →
      CrashSafe (fun d => StoreR n home.partition d ∨ CollisionOn w cp'.metadata._0 d) v →
      CrashSafe (fun d => StoreD n home.partition d ∨
        (storeContract n).Torn cp'.metadata w d) v := by
    intro v ho hr d hd
    rcases hr d hd with hR | hb
    · rcases ho d hd with ⟨d0, hd0, he⟩ | he | hb
      · refine .inl (hR.storeD ?_)
        rw [← durableOf_cp hhome, he, durableOf_cp hhome]
        exact (hst d0 hd0).keys
      · refine .inl (hR.storeD ?_)
        rw [← durableOf_cp hhome, he]
        exact hkeys
      · exact .inr hb
    · exact .inr ((tornAt_iff _ _ _).mpr hb)
  refine wp_mono (Journal.wp_and hc hr') ?_ (fun h => h.2) ?_ (fun h => h.2)
  · intro r v ⟨hcp, hR⟩
    cases r with
    | Ok m =>
      obtain ⟨-, -, -, -, -, hnw⟩ := hcp
      intro d hd
      refine (hR d hd).storeD ?_
      rw [← durableOf_cp hhome, hnw d hd]
      exact hkeys
    | Err x => exact hkeys' hcp hR
  · intro v ⟨hcp, hR⟩
    exact hkeys' hcp hR

/-- `Checkpoint::stage_clear` keeps the store part of the reboot predicate. Premises and outcomes
are those of `storeClosed_commit`, with the keys of the staged entries in place of those of the
new ones. -/
theorem storeClosed_stage_clear
    (cp : Checkpoint Storage) (t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (clearS (storeContract n) cp t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hwf : w.disk.WellFormed)
    (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged) :
    StoreClosed n home.partition
      ((storeContract n).Torn (clearS (storeContract n) cp t).metadata w)
      (Checkpoint.stage_clear.closure_0 cp t) w := by
  rw [StoreClosed, stage_clear_eq (storeContract n) cp t
    ((storeContract n).valid_of_live _ _ hlive)]
  exact storeClosed_commit (staged_clearS (storeContract n) cp t) hlive hroom hfit hhome hwf hst
    (hk.clearStaged t)

/-- `Checkpoint::persist` keeps the store part of the reboot predicate. Premises and outcomes are
those of `storeClosed_stage_clear`. -/
theorem storeClosed_persist
    (cp : Checkpoint Storage) (ipb b wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hwf : w.disk.WellFormed)
    (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged) :
    StoreClosed n home.partition
      ((storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w)
      (Checkpoint.persist.closure_0 cp ipb b wm) w := by
  rw [StoreClosed, persist_eq (storeContract n) cp ipb b wm
    ((storeContract n).valid_of_live _ _ hlive)]
  exact storeClosed_commit (staged_persistS (storeContract n) cp ipb b wm) hlive hroom hfit hhome
    hwf hst (hk.persisted ipb b wm)

/-- `Checkpoint::finish_clear` keeps the store part of the reboot predicate. Premises and
outcomes are those of `storeClosed_stage_clear`. -/
theorem storeClosed_finish_clear
    (cp : Checkpoint Storage) (ipb t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hwf : w.disk.WellFormed)
    (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged) :
    StoreClosed n home.partition
      ((storeContract n).Torn (finishS (storeContract n) cp ipb t).metadata w)
      (Checkpoint.finish_clear.closure_0 cp ipb t) w := by
  rw [StoreClosed, finish_clear_eq (storeContract n) cp ipb t
    ((storeContract n).valid_of_live _ _ hlive)]
  exact storeClosed_commit (staged_finishS (storeContract n) cp ipb t) hlive hroom hfit hhome
    hwf hst (hk.clearFinished ipb t)

end Commonware.Proofs.Metadata.Real
