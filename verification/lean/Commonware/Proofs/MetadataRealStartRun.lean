import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealStart

/-!
# `start_sync` on a live handle

```text
 start_sync s    =  r <- await the completion, if the handle keeps one
                    Ok   : start_sync (s without its completion)   an idle handle
                    Err e: drop s, return Err (Runtime e)          two closes, nothing written

 on an idle handle, by the plan of the commit
   skip      Ok (s, Handle::ready)        nothing in flight, the staged entries are durable
   whole     write new                    then issue the sync: Ok (s', handle of its ticket)
   shrink    write new, resize            then issue the sync: Ok (s', handle of its ticket)
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)

variable {s : Store} {w v : World}

/-! ## The plans with `pipelined = true` -/

/-- `Plan.whole` of `start_sync`: one write of the new copy without the SYNC option, then
the issue of the sync, from a world `v` where the commit of `w` has logged nothing yet. -/
theorem start_whole_ops (hl : LiveIdle s w)
    (hsz : (oldBytes w s._0).size ≤ (newBytes s._0).size) (hc0 : Commit s w v []) :
    wp (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) true) (startOpsPost s w) v := by
  have hlog : commitLog (oldBytes w s._0) (newBytes s._0) = [.write 0 (newBytes s._0) false] := by
    unfold commitLog
    rw [ite_eq_right (by omega)]
  unfold wholeOps
  rw [wp_bind]
  simp only [Bool.not_true]
  refine hc0.write hl (newBytes s._0) (newBytes_ne _) false _ ?_ ?_ ?_
  · intro v' h
    refine start_cut hl (h.mono fun l hl' => ?_)
    rcases hl' with rfl | rfl
    · exact allowed_nil _
    · exact allowed_write _
  · intro e v' l hc hl'
    simp only [Post.bind_ok, wp_pure]
    refine start_ops_err hl hc ?_ e
    rcases hl' with rfl | ⟨m, t, rfl⟩
    · exact allowed_nil _
    · exact allowed_failed _ m t
  · intro v' hc
    simp only [Post.bind_ok]
    rw [List.nil_append, ← hlog] at hc
    exact start_syncOps hl hc


/-- `Plan.shrink` of `start_sync`: write the new copy, cut the blob at its length, then
the issue of the sync, from a world `v` where the commit of `w` has logged nothing yet. -/
theorem start_shrink_ops (hl : LiveIdle s w)
    (hlt : (newBytes s._0).size < (oldBytes w s._0).size) (hc0 : Commit s w v []) :
    wp (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) true) (startOpsPost s w) v := by
  have hlen : (newBytes s._0).size.toUInt64.toNat = (newBytes s._0).size := by
    have := hl.valid.old_size_lt
    simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat']
    omega
  have hlog : commitLog (oldBytes w s._0) (newBytes s._0) =
      [.write 0 (newBytes s._0) false, .resize (newBytes s._0).size] := by
    unfold commitLog
    rw [ite_eq_left hlt]
  unfold shrinkOps
  rw [wp_bind]
  refine hc0.write hl (newBytes s._0) (newBytes_ne _) false _ ?_ ?_ ?_
  · intro v' h
    refine start_cut hl (h.mono fun l hl' => ?_)
    rcases hl' with rfl | rfl
    · exact allowed_nil _
    · exact allowed_write _
  · intro e v' l hc hl'
    simp only [Post.bind_ok, wp_pure]
    refine start_ops_err hl hc ?_ e
    rcases hl' with rfl | ⟨m, t, rfl⟩
    · exact allowed_nil _
    · exact allowed_failed _ m t
  · intro v1 hc1
    simp only [Post.bind_ok]
    rw [wp_bind]
    refine hc1.resize hl _ _ ?_ ?_ ?_
    · intro v' h
      refine start_cut hl (h.mono fun l hl' => ?_)
      rcases hl' with rfl | ⟨r, rfl, h1, h2⟩
      · exact allowed_write _
      · rw [hlen] at h1 h2
        exact allowed_resize _ hlt h1 h2
    · intro e v' l hc hl'
      simp only [Post.bind_ok, wp_pure]
      refine start_ops_err hl hc ?_ e
      rcases hl' with rfl | ⟨r, rfl, h1, h2⟩
      · exact allowed_write _
      · rw [hlen] at h1 h2
        exact allowed_resize _ hlt h1 h2
    · intro v2 hc2
      rw [hlen] at hc2
      simp only [Post.bind_ok, ite_true]
      have hc2' : Commit s w v2 (commitLog (oldBytes w s._0) (newBytes s._0)) := by
        rw [hlog]
        exact hc2
      exact start_syncOps hl hc2'


/-! ## The generated code with a completion -/

/-- `Inner::start_sync` on a state with a completion, up to scope marks: await it, then go on
without it, or return the error with the state unchanged (storage.rs:365-366). Only the marks
differ: the call on the quiet state opens the scopes of a first poll again, where the code goes
on in the scopes it is in. None of these scopes owns a value whose drop runs code: the await
runs `lent`, the drops of the caller that lent the state. -/
theorem inner_start_sync_some {s : InnerS} {c : Completion} (h : s.state.pending = some c)
    {lent : List (InnerS → M Unit)} :
    (Inner.start_sync.closure_0 s lent).erase = (do
      let r ← c.fut
      match r with
      | .Ok _ => Inner.start_sync.closure_0 (quietI s) lent
      | .Err e => pure (.Err e, s)).erase := by
  conv => lhs; unfold Inner.start_sync.closure_0
  simp only [M.onDrops_pure_bind, M.onDrops_bind, M.erase_onDrops, Inner.wait_for_pending,
    pure_bind, Future.await, wait_for_pending_some h, bind_assoc, M.erase_bind, M.erase_pure,
    M.erase_withDrops]
  congr 1
  funext r
  cases r with
  | Ok u =>
    conv => rhs; unfold Inner.start_sync.closure_0
    simp only [M.onDrops_pure_bind, M.onDrops_bind, M.erase_onDrops, Inner.wait_for_pending,
      pure_bind, Future.await, wait_for_pending_none (quietI_pending s), M.erase_bind,
      M.erase_pure]
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]

/-- The body of `start_sync` on a handle with a completion, as `start_sync_some` states it. -/
abbrev startSyncSome (s : Store) (c : Completion) :
    M (core.result.Result (Store × SyncHandle) MError) := do
  let r ← c.fut
  match r with
  | .Ok _ => Metadata.start_sync.closure_0 (quietS s)
  | .Err e => do
    core.mem.drop_glue s
    pure (.Err (.Runtime e))

/-- `start_sync` on a handle with a completion, up to scope marks: await it, then
`start_sync` on the handle without it, or drop the store and return the error
(storage.rs:365, 724). The marks differ as in `inner_start_sync_some`, and a drop of the
future drops the store `s`. -/
theorem start_sync_some_erase {c : Completion} (h : s._0.state.pending = some c) :
    (Metadata.start_sync.closure_0 s).erase = (startSyncSome s c).erase := by
  conv => lhs; unfold Metadata.start_sync.closure_0
  simp only [M.onDrops_pure_bind, M.erase_onDrops, M.erase_bind, M.erase_withDrops,
    Inner.start_sync, pure_bind, Future.await, M.erase_pure]
  rw [inner_start_sync_some h]
  simp only [M.erase_bind, M.erase_pure, bind_assoc]
  congr 1
  funext r
  cases r with
  | Ok u =>
    conv => rhs; unfold Metadata.start_sync.closure_0
    simp only [M.onDrops_pure_bind, M.erase_onDrops, M.erase_bind, M.erase_withDrops,
      Inner.start_sync, pure_bind, Future.await, quietS_inner, M.erase_pure]
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, commonware_storage.metadata.Error.From_commonware_runtime_Error.from]

/-- `start_sync_some_erase` under `wp`: the outcome of a run does not see the marks. -/
theorem start_sync_some {c : Completion} (h : s._0.state.pending = some c)
    {Q : Post (core.result.Result (Store × SyncHandle) MError)} :
    wp (Metadata.start_sync.closure_0 s) Q w = wp (startSyncSome s c) Q w := by
  rw [← wp_erase, start_sync_some_erase h, wp_erase]

/-- `start_sync_some_erase` for the worlds a run passes through. -/
theorem always_start_sync_some {c : Completion} (h : s._0.state.pending = some c)
    {V : World → Prop} :
    (Metadata.start_sync.closure_0 s).Always V w ↔ (startSyncSome s c).Always V w := by
  rw [← M.always_erase, start_sync_some_erase h, M.always_erase]

/-! ## `start_sync` -/

/--
`start_sync` on a live handle without a started sync, with room for one more version, on a
store that fits one blob page. In every world, wherever the call stops:

- Ok after a commit: the returned store is live and busy, the staged entries are in flight,
  and the handle is the one of the ticket of the sync.
- Ok with nothing to write: the store is returned as it is with `Handle::ready`, and every
  crash state shows the staged entries.
- Ok after a commit, error or crash: every crash state shows the entries some crash state
  showed before the call, or the staged entries, or the collision on the target blob. After an
  error nothing is in flight.
-/
theorem start_idle (hw : WriteRule) (s : Store) (w : World)
    (hl : LiveIdle s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0) :
    wp (Metadata.start_sync.closure_0 s) (startPostHandle s w) w := by
  refine start_reduce s hl.quiet w _ ?_
  refine hw s._0 true w _ hl hs ?_ ?_
  · simp only [absOf] at hroom
    omega
  · cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bind_ok, afterStart, wp_pure]
      refine ⟨⟨.inl hl, rfl, rfl, Nat.le_succ _, .inr ⟨hl.inflight, fun d hd => ?_⟩⟩,
        fun x hx => ?_⟩
      · show durableOf s._0.partition d = stagedOf s._0
        rw [hl.durable hd, hl.valid.plan_skip hp]
        rfl
      · cases hx
        exact .inl ⟨hl.quiet, rfl⟩
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      exact ⟨fun w1 hst => start_cut hl ((Commit.of_stays hl hst).crashOf.mono fun l h =>
        h ▸ allowed_nil _), fun w1 ha => start_whole_ops hl hsz (Commit.of_aside hl ha)⟩
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      exact ⟨fun w1 hst => start_cut hl ((Commit.of_stays hl hst).crashOf.mono fun l h =>
        h ▸ allowed_nil _), fun w1 ha => start_shrink_ops hl hlt (Commit.of_aside hl ha)⟩

/--
`start_sync` on a live handle. A started sync is awaited first, and a failed one is returned
as the error after the store was dropped, with nothing written. Otherwise as
`start_idle`, against the world before the await.
-/
theorem start_real_handle (hw : WriteRule) (s : Store) (w : World)
    (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0) :
    wp (Metadata.start_sync.closure_0 s) (startPostHandle s w) w := by
  cases hp : s._0.state.pending with
  | none => exact start_idle hw s w (hl.idle_of_none hp) hroom hs
  | some c =>
    rw [start_sync_some hp]
    refine hl.wp_completion hp _ _ (fun w' hi hsh hk _ => ?_) (fun e w' hx hsh _ => ?_)
      (fun w' hsh => ((hsh.old _).oldOrNew _).orBad _)
    · have hwt := fun d => (hk d).mp
      refine wp_mono (start_idle hw (quietS s) w' hi hroom hs) ?_ id ?_ id
      · intro r v hr
        cases r with
        | Ok x =>
          obtain ⟨⟨h1, h2, h3, h4, h5⟩, h6⟩ := hr
          exact ⟨⟨h1, h2, h3, h4,
            h5.imp (fun h => ⟨h.1, oldOrNewOr_of_shrinks hsh (h.2.mono hwt)⟩) id⟩, h6⟩
        | Err e' =>
          exact ⟨⟨oldOrNewOr_of_shrinks hsh (hr.1.1.mono hwt), hr.1.2⟩, fun x hx => nomatch hx⟩
      · intro v hr
        exact oldOrNewOr_of_shrinks hsh (hr.mono hwt)
    · show wp (core.mem.drop_glue s >>= fun _ =>
        pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e)))
        (startPostHandle s w) w'
      rw [wp_bind]
      refine wp_drop_shrinks_idle hsh hx _ fun v' hv' => ?_
      refine ⟨fun hi => ?_, ((hv'.old _).oldOrNew _).orBad _⟩
      simp only [Post.bind_ok, wp_pure]
      exact ⟨⟨((hv'.old _).oldOrNew _).orBad _, hi⟩, fun x hx => nomatch hx⟩

/--
`start_sync` on a live handle with room for one more version, on a store that fits one blob
page. In every world, wherever the call stops:

- Ok: the returned store is live and stages the same entries. Either the staged entries are
  in flight and every crash state shows old entries, or the staged ones, or the collision on
  the target blob of this commit. Or nothing is in flight and every crash state shows the
  staged entries.
- Error or crash: every crash state shows old entries, or the staged ones, or the collision.
  After an error nothing is in flight.

No premise about the checksum. It is `start_real_handle` without the name of the returned
handle.
-/
theorem start_real (hw : WriteRule) (s : Store) (w : World)
    (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0) :
    wp (Metadata.start_sync.closure_0 s) (startPostU s w) w :=
  wp_mono (start_real_handle hw s w hl hroom hs) (fun _ _ h => h.1) id (fun _ h => h) id

end Commonware.Proofs.Metadata.Real
