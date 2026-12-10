import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealLive
import Commonware.Runtime.VisitedWp

/-!
# `start_sync` on a handle without a started sync

```text
 Metadata::start_sync      storage.rs:716-727    converts the error, drops the store on Err
   Inner::start_sync       storage.rs:364-368
     wait_for_pending      storage.rs:345-356    nothing is pending: Ok at once
     write_next_version    storage.rs:371-582    WriteRule with pipelined = true
       skip                nothing is sent: Handle::ready, nothing recorded (392-394)
       whole               write without SYNC, then issue a sync and do not await it
       shrink              write, resize, then issue a sync and do not await it
     record_pending        storage.rs:585-593    the handle keeps the completion
```

The world `start_sync` returns in after a commit has one request pending, the sync:

```text
 target blob   | durable | SYNC writes | write 0 new | resize (when shrinking) |
                                        <-------- the mark covers all -------->
 crash state   any crash content of the commit log: old, new, or torn
```

So Ok promises only what an error or a crash promises: each crash state shows old entries, or
the staged entries, or the collision on the target blob (`startPostU`). No theorem here has a
premise about the checksum.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)
open Commonware.Std.Collections (lookup)

variable {s : Store} {w v : World}

/--
What `start_sync` can leave, with no proviso. Ok after a commit: the staged entries are in
flight and every crash state shows old entries, or the staged entries, or the collision on
the target blob of this commit. Ok with nothing to write: nothing is in flight and every
crash state shows the staged entries. Error or crash: old, staged, or the collision. After an
error nothing is in flight.
-/
def startPostU (s : Store) (w : World) :
    Post (core.result.Result (Store × SyncHandle) MError) where
  ok r w' :=
    match r with
    | .Ok x =>
      Live x.1 w' ∧ x.1._0.map = s._0.map ∧ x.1._0.partition = s._0.partition ∧
        (absOf s).headroom ≤ (absOf x.1).headroom + 1 ∧
        ((inflightOf x.1 w' = some (stagedOf s._0) ∧
            OldOrNewOr (durableOf s._0.partition) w w' (stagedOf s._0) (CollisionOn w s._0)) ∨
          (inflightOf x.1 w' = none ∧
            CrashSafe (fun d => durableOf s._0.partition d = stagedOf s._0) w'))
    | .Err _ =>
      OldOrNewOr (durableOf s._0.partition) w w' (stagedOf s._0) (CollisionOn w s._0) ∧
        w'.pending = []
  crash w' := OldOrNewOr (durableOf s._0.partition) w w' (stagedOf s._0) (CollisionOn w s._0)

/--
Which handle `start_sync` returns with the store. With nothing to write it is
`Handle::ready` and the store keeps no completion (storage.rs:392-394). After a commit it is
the handle of the ticket of the sync, whose completion the store keeps (storage.rs:585-593).
-/
def StartedHandle (x : Store × SyncHandle) : Prop :=
  (x.1._0.state.pending = none ∧ x.2 = readyHandle) ∨
    ∃ t, x.1._0.state.pending = some (completionOf t) ∧ x.2 = syncHandle t

/-- `startPostU` with the returned handle named. -/
def startPostHandle (s : Store) (w : World) :
    Post (core.result.Result (Store × SyncHandle) MError) where
  ok r w' := (startPostU s w).ok r w' ∧ ∀ x, r = .Ok x → StartedHandle x
  crash := (startPostU s w).crash

/-- What is left of `start_sync` after the commit returned: hand the store and the handle
back, or convert the error and drop the store, which closes its two blob handles and releases
their buffers. -/
def afterStart (x : RRes SyncHandle × InnerS) :
    M (core.result.Result (Store × SyncHandle) MError) :=
  match x.1 with
  | .Ok h => pure (.Ok (⟨x.2⟩, h))
  | .Err e => do
    core.mem.drop_glue (⟨x.2⟩ : Store)
    pure (.Err (.Runtime e))

private theorem start_branch_ok {T E : Type} (x : T) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Ok x) =
      pure (.Continue x) := rfl

private theorem start_branch_err {T E : Type} (e : E) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Err e) =
      pure (.Break (.Err e)) := rfl

private theorem start_residual {T : Type} (e : commonware_runtime.Error) :
    core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T MError)
      (R := core.result.Result Empty commonware_runtime.Error) (.Err e) =
      pure (.Err (.Runtime e)) := by
  show (do pure (core.result.Result.Err
    (← commonware_storage.metadata.Error.From_commonware_runtime_Error.«from» e))) = _
  simp only [commonware_storage.metadata.Error.From_commonware_runtime_Error.«from», pure_bind]

/-- With nothing pending, `start_sync` is the pipelined commit followed by `afterStart`. -/
theorem start_reduce (s : Store) (hq : s._0.state.pending = none)
    (w : World) (Q : Post (core.result.Result (Store × SyncHandle) MError))
    (h : ∀ {lent : List (InnerS → M Unit)},
      wp (Inner.write_next_version.closure_0 s._0 true lent) (Q.bind afterStart) w) :
    wp (Metadata.start_sync.closure_0 s) Q w := by
  unfold Metadata.start_sync.closure_0 Inner.start_sync Inner.start_sync.closure_0
    Inner.wait_for_pending Inner.write_next_version
  simp only [wp_simps, bind_assoc, pure_bind, wait_for_pending_none hq, start_branch_ok]
  refine wp_mono h ?_ id (fun _ => id) id
  rintro ⟨r, s'⟩ w' hr
  cases r with
  | Ok hd =>
    simp only [Post.bind_ok, afterStart, wp_pure] at hr
    simp only [wp_simps, pure_bind, start_branch_ok]
    exact hr
  | Err e =>
    simp only [Post.bind_ok, afterStart] at hr
    simp only [wp_simps, pure_bind, start_branch_err, start_residual]
    rw [wp_bind] at hr
    exact hr

/-- `start_reduce` with every visited world. -/
theorem start_reduce_v (s : Store) (hq : s._0.state.pending = none)
    (w : World) (V : World → Prop) (Q : Post (core.result.Result (Store × SyncHandle) MError))
    (h : ∀ {lent : List (InnerS → M Unit)},
      wpv V (Inner.write_next_version.closure_0 s._0 true lent) (Q.bindV V afterStart) w) :
    wpv V (Metadata.start_sync.closure_0 s) Q w := by
  unfold Metadata.start_sync.closure_0 Inner.start_sync Inner.start_sync.closure_0
    Inner.wait_for_pending Inner.write_next_version
  simp only [M.onDrops_pure_bind, M.onDrops_bind, wpv_onDrops, wpv_withDrops_bind, Future.await,
    bind_assoc, pure_bind, wait_for_pending_none hq, start_branch_ok]
  rw [wpv_bind]
  refine wpv_mono h ?_ id (fun _ => id) id (fun _ => id)
  rintro ⟨r, s'⟩ w' hr
  cases r with
  | Ok hd =>
    simp only [Post.bindV_ok, afterStart] at hr ⊢
    simp only [pure_bind, start_branch_ok]
    exact hr
  | Err e =>
    simp only [Post.bindV_ok, afterStart] at hr ⊢
    simp only [pure_bind, start_branch_err, start_residual]
    exact hr

/-! ## The issue of the sync -/

/-- The world after the issue of `r` in an idle world: `r` is the one pending request. -/
def issued (v : World) (r : Request) : World :=
  { v with
    pending := [⟨v.next, r, v.disk.mark r⟩]
    next := v.next + 1
    trace := v.trace ++ [.issued v.next r] }

theorem issued_fresh (hf : v.Fresh) (r : Request) : (issued v r).Fresh := by
  refine ⟨fun x hx => Nat.lt_succ_of_lt (hf.done x hx), ?_⟩
  intro p hp
  simp only [issued, List.mem_singleton] at hp
  subst hp
  exact Nat.lt_succ_self _

/-- `Blob::start_sync` awaited in an idle world: the sync is issued and not awaited. The
handle is the one of its ticket. No answer is consumed and the process cannot die here. -/
theorem wp_startSyncFut_idle (hi : v.pending = []) (b : Blob) (Q : Post SyncHandle) :
    wp (startSyncFut b) Q v = Q.ok (syncHandle v.next) (issued v (.sync b.id)) := by
  rw [startSyncFut_eq, wp_bind]
  show wp (M.lift (.op (.issue (.sync b.id)) .ret)) _ v = _
  rw [wp_op, World.exec_issue_idle hi (.sync b.id)]
  simp only [Post.bind_ok, wp_pure]
  rfl

/-- The commit log applied to the old bytes gives the new bytes. -/
theorem applyLog_commitLog (old new : Bytes) : applyLog old (commitLog old new) = new := by
  unfold commitLog
  split
  · exact applyResize_applyWrite old new
  · exact applyWrite_whole (by omega)

/-- The whole commit log is within the commit log. -/
theorem allowed_commitLog (s : InnerS) : Allowed w s (commitLog (oldBytes w s) (newBytes s)) :=
  crashWithin_refl _ _

/--
After the commit log was logged on the target blob and the sync was issued, the committed
handle that keeps the completion is live and busy, in every world that differs from the world
of the issue only in cells and the oracle position.
-/
theorem Commit.busy (hl : LiveIdle s w)
    (hc : Commit s w v (commitLog (oldBytes w s._0) (newBytes s._0))) {s' : InnerS}
    {v' : World} {fp : List Nat} (hst : Buf.Stays fp (issued v (.sync (tid s._0))) v')
    (hcm : Committed v' s._0 s' (copiesOf w s._0 (cur s._0)) (some (syncHandle v.next))) :
    LiveBusy ⟨s'⟩ v' := by
  obtain ⟨hdisk, hpend, hdone, hnext, -⟩ := hst
  obtain ⟨f, hf⟩ := hl.copies (tgt s._0) (by unfold tgt; omega)
  obtain ⟨fc, hfc⟩ := hl.copies (cur s._0) hl.valid.cursor
  have hne := hl.cur_ne_tgt
  have hfile : v.disk.files[tid s._0]? =
      some { f with log := f.log ++ commitLog (oldBytes w s._0) (newBytes s._0) } := by
    rw [hc.disk]
    exact Disk.logMuts_file hf.file _
  have htgt : tgt s' = cur s._0 := by
    have := hl.valid.cursor
    unfold tgt
    rw [hcm.cursor]
    unfold tgt
    omega
  have hfr : v'.Fresh := by
    have h := issued_fresh hc.fresh (.sync (tid s._0))
    exact ⟨by rw [hdone, hnext]; exact h.done, by rw [hpend, hnext]; exact h.pending⟩
  refine ⟨v.next, { f with log := f.log ++ commitLog (oldBytes w s._0) (newBytes s._0) },
    ⟨hcm.valid, hfr, by rw [hcm.pending]; rfl, ?_, ?_, hcm.shows⟩, ?_, ?_⟩
  · show StartedCopy v'.disk s'.partition (cur s') (copy s' (cur s'))
      (copiesOf v' s' (cur s')) _
    rw [hdisk, hcm.partition, hcm.cursor]
    refine ⟨by rw [hcm.blob]; exact hfile, hf.name, hf.link, hf.tentative, hf.held, ?_, ?_, ?_⟩
    · intro j g hj hg
      rw [hcm.blob] at hj
      rw [show (issued v (.sync (tid s._0))).disk = v.disk from rfl, hc.disk,
        Disk.logMuts_other _ (Ne.symm hj)] at hg
      exact hf.alone j g hj hg
    · rw [hcm.data, visible_logged, hf.bytes]
      exact applyLog_commitLog _ _
    · refine ⟨f.log, hf.pinned, ?_⟩
      show f.log ++ _ = f.log ++ commitLog f.visible _
      rw [hcm.data, hf.bytes]
  · show ∃ g, HoldsCopy v'.disk s'.partition (tgt s') (copy s' (tgt s'))
      (copiesOf v' s' (tgt s')) g
    rw [hdisk, hcm.partition, htgt, hcm.kept_bytes, hcm.kept,
      show (issued v (.sync (tid s._0))).disk = v.disk from rfl, hc.disk]
    exact ⟨fc, HoldsCopy.of_named (hfc.named.other_logMuts hne.symm _) hfc.held hfc.bytes
      hfc.pinned hfc.last⟩
  · rw [hpend]
    show [(⟨v.next, .sync (tid s._0), v.disk.mark (.sync (tid s._0))⟩ : Pending)] = _
    rw [hcm.cursor, hcm.blob]
    simp [Disk.mark, hfile]
  · unfold World.reply?
    rw [hdone]
    exact hc.fresh.reply?_none (Nat.le_refl _)

/-! ## The ends of a pipelined commit against the post of `start_sync` -/

/-- The crash clause of `start_sync` at a world with torn states only. -/
theorem start_cut (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0)) :
    (startPostHandle s w).crash v := (h.shows hl).oldOrNewOr hl

/-- The Err clause of `start_sync` when the commit failed in an idle world with torn states
only. The drop of the store closes blob handles, which changes no crash state, and releases the
buffers of the copies, which changes cells only. Each close completes before the next, so
nothing is in flight when the error returns. Premises: the store `s'` the commit left has two
copies whose buffers are valid in `v`. -/
theorem start_fail (hl : LiveIdle s w) {l : List Mutation} (hc : Commit s w v l)
    (ha : Allowed w s._0 l) (e : commonware_runtime.Error) (s' : InnerS)
    (h2 : s'.state.blobs.size = 2) (hb : Buf.Bufs v (bufsOf s' ++ [])) :
    wp (afterStart (.Err e, s')) (startPostHandle s w) v := by
  simp only [afterStart]
  rw [wp_bind]
  refine wp_drop_store_idle ⟨s'⟩ h2 hc.idle hc.fresh hb _ fun v' hv' => ?_
  have h : CrashOf s w v' (Allowed w s._0) := fun d hd =>
    (hc.crashOf.mono fun l' hl' => hl' ▸ ha) d ((hv' d).mp hd)
  refine ⟨fun hi _ _ _ _ => ?_, start_cut hl h⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨⟨start_cut hl h, hi⟩, fun x hx => nomatch hx⟩

/-- What the requests of the pipelined commit must establish for `start_sync`. -/
noncomputable abbrev startOpsPost (s : Store) (w : World) : Post (RRes (Option SyncHandle)) :=
  commitPost [] w s._0 ((startPostHandle s w).bind afterStart)

theorem start_ops_err (hl : LiveIdle s w) {l : List Mutation} (hc : Commit s w v l)
    (ha : Allowed w s._0 l) (e : commonware_runtime.Error) : (startOpsPost s w).ok (.Err e) v :=
  fun s' _ ⟨_, hst⟩ hsb hb _ _ _ _ =>
    start_fail hl (hc.stays hst) ha e s' (hsb.two hl.valid.two) hb

/--
The Ok clause of `start_sync` after a commit: the handle is busy, the staged entries are in
flight, and every crash state shows old entries, or the staged ones, or the collision on the
target blob. The returned handle is the one of the ticket of the sync.
-/
theorem start_ops_ok (hl : LiveIdle s w)
    (hc : Commit s w v (commitLog (oldBytes w s._0) (newBytes s._0))) :
    (startOpsPost s w).ok (.Ok (some (syncHandle v.next))) (issued v (.sync (tid s._0))) := by
  rintro s' v' ⟨_, hst⟩ hcm - - - - -
  have hcs : ∀ d, crashStates v' d ↔ crashStates (issued v (.sync (tid s._0))) d := fun d => by
    unfold crashStates inflight
    rw [hst.1, hst.2.1]
  simp only [Post.bind_ok, afterStart, wp_pure]
  refine ⟨⟨.inr (.inl (hc.busy hl hst hcm)), hcm.map, hcm.partition, ?_,
    .inl ⟨?_, ?_⟩⟩, fun x hx => ?_⟩
  · simp only [absOf, hcm.next]
    omega
  · simp only [inflightOf, hcm.pending, Option.map_some, Option.isSome_some, ite_true, entriesOf,
      hcm.cursor, hcm.data, hl.valid.copyOf_new]
    rfl
  · have h : CrashOf s w v' (Allowed w s._0) := fun d hd =>
      ⟨_, allowed_commitLog _, by
        rw [← hc.disk]
        exact (crashStates_sync_pending (w := issued v (.sync (tid s._0))) rfl d).mp
          ((hcs d).mp hd)⟩
    exact (h.shows hl).oldOrNewOr hl
  · cases hx
    exact .inr ⟨v.next, by rw [hcm.pending]; rfl, rfl⟩

/-- The end of a pipelined commit: the sync is issued and not awaited. -/
theorem start_syncOps (hl : LiveIdle s w)
    (hc : Commit s w v (commitLog (oldBytes w s._0) (newBytes s._0))) :
    wp (syncOps (copy s._0 (tgt s._0)).blob true) (startOpsPost s w) v := by
  simp only [syncOps, ite_true]
  rw [wp_bind, wp_startSyncFut_idle hc.idle]
  simp only [Post.bind_ok, wp_pure]
  exact start_ops_ok hl hc

end Commonware.Proofs.Metadata.Real
