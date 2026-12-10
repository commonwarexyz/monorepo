import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealSyncPost
import Commonware.Runtime.VisitedWp

/-!
# `Metadata::sync` on a handle without a started sync

```text
 Metadata::sync            storage.rs:711-714    converts the error, drops the store on Err
   Inner::sync             storage.rs:358-362
     wait_for_pending      storage.rs:345-355    nothing is pending: Ok at once
     write_next_version    storage.rs:371-582    WriteRule: the requests of planOf
       skip                nothing is sent, the copy at the cursor already holds the map
       whole               write with SYNC
       shrink              write, resize, sync
```

`sync_idle` is the contract of `sync` in every world: after Ok the returned handle is live and
every crash state shows the staged entries. After an error or a crash every crash state shows
the entries from before the call, or the staged ones, or the collision on the target blob
(`syncPostU`). There is no premise about the checksum.

The proof uses the rule of `write_next_version` only at a handle without a started sync:
`sync_idle_quiet` takes that restricted rule, `WriteRuleQuiet`.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)

variable {s : Store} {w : World} {Q : Post (core.result.Result Store MError)}

/-- What the requests of the commit must establish for `sync` with the post `Q`. -/
noncomputable abbrev opsPostOf (s : Store) (w : World)
    (Q : Post (core.result.Result Store MError)) : Post (RRes (Option SyncHandle)) :=
  commitPost [] w s._0 (Q.bind afterCommit)

/-- What the requests of the commit must establish for `sync`. -/
noncomputable abbrev opsPost (s : Store) (w : World) : Post (RRes (Option SyncHandle)) :=
  opsPostOf s w (syncPostU s w)

/-- The commit failed in an idle world with torn states only. -/
theorem ops_err (hQ : SyncEnds s w Q) (h2 : s._0.state.blobs.size = 2) {v : World}
    {l : List Mutation} (hc : Commit s w v l) (ha : Allowed w s._0 l)
    (e : commonware_runtime.Error) : (opsPostOf s w Q).ok (.Err e) v :=
  fun s' _ ⟨_, hst⟩ hsb hb _ _ _ _ => fail_post_of hQ (hc.stays hst) ha e s' (hsb.two h2) hb

/-- The commit landed without a started sync. -/
theorem ops_ok (hl : LiveIdle s w) (hQ : SyncEnds s w Q) {v : World}
    (hd : Landed s w v (newBytes s._0)) : (opsPostOf s w Q).ok (.Ok none) v := by
  rintro s' v' ⟨_, hst⟩ hc - - - - -
  simp only [Post.bind_ok, afterCommit, handleOf, wp_pure]
  exact hQ.ok s' v' hc ((hd.stays hst).live hl hc)

/-- A commit starts with nothing logged in every world that buffer code leaves after the world
of a live idle handle. -/
theorem Commit.of_stays {fp : List Nat} (hl : LiveIdle s w) (ha : Buf.Stays fp w v) :
    Commit s w v [] :=
  ⟨by rw [ha.2.1]; exact hl.idle,
    ⟨by rw [ha.2.2.1, ha.2.2.2.1]; exact hl.fresh.done,
      by rw [ha.2.1, ha.2.2.2.1]; exact hl.fresh.pending⟩,
    by rw [ha.1]; exact (Disk.logMuts_nil _ _).symm⟩

theorem Commit.of_aside {src hs : List Buf.Handle} (hl : LiveIdle s w) (ha : Aside src hs w v) :
    Commit s w v [] :=
  Commit.of_stays hl ha.stays

/-- A crash in a world that buffer code leaves after the world of a live idle handle is one
`sync` accepts: nothing of the commit is logged yet. -/
theorem SyncEnds.crash_stays (hQ : SyncEnds s w Q) {fp : List Nat} (hl : LiveIdle s w)
    (ha : Buf.Stays fp w v) : Q.crash v :=
  hQ.crash v ((Commit.of_stays hl ha).crashOf.mono fun _ hl' => hl' ▸ allowed_nil _)

/-- `Plan.whole` of `sync`: one write of the new copy with the SYNC option, from a world `v`
where the commit of `w` has logged nothing yet. -/
theorem whole_ops_of {v : World} (hl : LiveIdle s w) (hQ : SyncEnds s w Q)
    (hsz : (oldBytes w s._0).size ≤ (newBytes s._0).size) (hc0 : Commit s w v []) :
    wp (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false) (opsPostOf s w Q) v := by
  unfold wholeOps
  rw [wp_bind]
  simp only [Bool.not_false]
  refine hc0.write hl (newBytes s._0) (newBytes_ne _) true _ ?_ ?_ ?_
  · intro v' h
    refine hQ.crash v' (h.mono fun l hl' => ?_)
    rcases hl' with rfl | rfl
    · exact allowed_nil _
    · exact allowed_write _
  · intro e v' l hc hl'
    simp only [Post.bind_ok, wp_pure]
    refine ops_err hQ hl.valid.two hc ?_ e
    rcases hl' with rfl | ⟨m, t, rfl⟩
    · exact allowed_nil _
    · exact allowed_failed _ m t
  · intro v' hc
    simp only [Post.bind_ok, syncOps, Bool.false_eq_true, ite_false, wp_pure]
    have hb : applyLog (oldBytes w s._0) ([] ++ [.write 0 (newBytes s._0) true]) =
        newBytes s._0 := applyWrite_whole hsz
    have hd := hc.landed hl (by
      intro m hm
      cases List.mem_singleton.mp hm
      rfl) ⟨[], by rw [hb]⟩
    rw [hb] at hd
    exact ops_ok hl hQ hd

/-- `Plan.shrink` of `sync`: write the new copy, cut the blob at its length, sync, from a world
`v` where the commit of `w` has logged nothing yet. -/
theorem shrink_ops_of {v : World} (hl : LiveIdle s w) (hQ : SyncEnds s w Q)
    (hlt : (newBytes s._0).size < (oldBytes w s._0).size) (hc0 : Commit s w v []) :
    wp (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false) (opsPostOf s w Q) v := by
  have hlen : (newBytes s._0).size.toUInt64.toNat = (newBytes s._0).size := by
    have := hl.valid.old_size_lt
    simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat']
    omega
  unfold shrinkOps
  rw [wp_bind]
  refine hc0.write hl (newBytes s._0) (newBytes_ne _) false _ ?_ ?_ ?_
  · intro v' h
    refine hQ.crash v' (h.mono fun l hl' => ?_)
    rcases hl' with rfl | rfl
    · exact allowed_nil _
    · exact allowed_write _
  · intro e v' l hc hl'
    simp only [Post.bind_ok, wp_pure]
    refine ops_err hQ hl.valid.two hc ?_ e
    rcases hl' with rfl | ⟨m, t, rfl⟩
    · exact allowed_nil _
    · exact allowed_failed _ m t
  · intro v1 hc1
    simp only [Post.bind_ok]
    rw [wp_bind]
    refine hc1.resize hl _ _ ?_ ?_ ?_
    · intro v' h
      refine hQ.crash v' (h.mono fun l hl' => ?_)
      rcases hl' with rfl | ⟨r, rfl, h1, h2⟩
      · exact allowed_write _
      · rw [hlen] at h1 h2
        exact allowed_resize _ hlt h1 h2
    · intro e v' l hc hl'
      simp only [Post.bind_ok, wp_pure]
      refine ops_err hQ hl.valid.two hc ?_ e
      rcases hl' with rfl | ⟨r, rfl, h1, h2⟩
      · exact allowed_write _
      · rw [hlen] at h1 h2
        exact allowed_resize _ hlt h1 h2
    · intro v2 hc2
      rw [hlen] at hc2
      simp only [Post.bind_ok, Bool.false_eq_true, ite_false]
      rw [wp_bind]
      refine hc2.sync hl _ ?_ ?_ ?_
      · intro v' h
        exact hQ.crash v' (h.mono fun l hl' => hl' ▸ allowed_shrunk _ hlt)
      · intro e v' hc
        simp only [Post.bind_ok, wp_pure]
        exact ops_err hQ hl.valid.two hc (allowed_shrunk _ hlt) e
      · intro v' hd
        simp only [Post.bind_ok, wp_pure]
        have hb : applyLog (oldBytes w s._0) ([] ++ [.write 0 (newBytes s._0) false] ++
            [.resize (newBytes s._0).size]) = newBytes s._0 := applyResize_applyWrite _ _
        rw [hb] at hd
        exact ops_ok hl hQ hd


/-- `whole_ops_of` at `syncPostU`. -/
theorem whole_ops (hl : LiveIdle s w) (hsz : (oldBytes w s._0).size ≤ (newBytes s._0).size) :
    wp (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false) (opsPost s w) w :=
  whole_ops_of hl (syncEnds_u hl) hsz (Commit.start hl)

/-- `shrink_ops_of` at `syncPostU`. -/
theorem shrink_ops (hl : LiveIdle s w) (hlt : (newBytes s._0).size < (oldBytes w s._0).size) :
    wp (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false) (opsPost s w) w :=
  shrink_ops_of hl (syncEnds_u hl) hlt (Commit.start hl)

/-! ## The handle of a commit that starts no sync -/

/-- The requests of a commit return no handle of a started sync. -/
abbrev NoSync : Post (RRes (Option SyncHandle)) where
  ok r _ := ∀ h, r ≠ .Ok (some h)
  panic := True
  crash _ := True
  div := True

/-- The requests of `Plan.whole` without pipelining return no handle. -/
theorem wholeOps_noSync (b : Blob) (bytes : Bytes) (w : World) :
    wpd (wholeOps b bytes false) NoSync w := by
  unfold wholeOps
  rw [wpd_bind]
  refine wpd_true (fun r _ => ?_) trivial (fun _ => trivial) trivial
  cases r <;> simp [syncOps, wpd_pure]

/-- The requests of `Plan.shrink` without pipelining return no handle. -/
theorem shrinkOps_noSync (b : Blob) (bytes : Bytes) (w : World) :
    wpd (shrinkOps b bytes false) NoSync w := by
  unfold shrinkOps
  rw [wpd_bind]
  refine wpd_true (fun r _ => ?_) trivial (fun _ => trivial) trivial
  cases r with
  | Err e => simp [wpd_pure]
  | Ok _ =>
    simp only [Bool.false_eq_true, ite_false]
    rw [wpd_bind]
    refine wpd_true (fun r _ => ?_) trivial (fun _ => trivial) trivial
    cases r with
    | Err e => simp [wpd_pure]
    | Ok _ =>
      simp only
      rw [wpd_bind]
      refine wpd_true (fun r _ => ?_) trivial (fun _ => trivial) trivial
      cases r <;> simp [wpd_pure]

/-- Two posts of `write_next_version` that agree where a commit that starts no sync can end,
at the ready handle and at an error, agree on its requests. -/
theorem wp_commitPost_noSync {m : M (RRes (Option SyncHandle))} {fr : List Buf.Handle}
    {w0 w1 : World} {s : InnerS} {P P' : Post (RRes SyncHandle × InnerS)}
    (hm : wpd m NoSync w1) (h : wp m (commitPost fr w0 s P) w1)
    (hok : ∀ s' v, P.ok (.Ok readyHandle, s') v → P'.ok (.Ok readyHandle, s') v)
    (herr : ∀ e s' v, P.ok (.Err e, s') v → P'.ok (.Err e, s') v)
    (hp : P.panic → P'.panic) (hc : ∀ v, P.crash v → P'.crash v) (hd : P.div → P'.div) :
    wp m (commitPost fr w0 s P') w1 := by
  refine wp_mono (wp_and_wpd h hm) ?_ (fun h => hp h.1) (fun v h => hc v h.1) (fun h => hd h.1)
  rintro r v ⟨h1, h2⟩
  cases r with
  | Ok sy =>
    cases sy with
    | none =>
      intro s' v' a b c d e f g
      exact hok _ _ (h1 s' v' a b c d e f g)
    | some x => exact absurd rfl (h2 x)
  | Err e =>
    intro s' v' a b c d e f g
    exact herr _ _ _ (h1 s' v' a b c d e f g)

/-- The requests of a commit that starts no sync meet a post that follows the commit with
`after'` where they meet the one with `after`, when the two agree at the ready handle and at
every error. `afterSync` and `afterCommit` agree there (`afterSync_ready`, `afterSync_err`). -/
theorem wp_commitPost_bind {β : Type} {m : M (RRes (Option SyncHandle))} {fr : List Buf.Handle}
    {w0 w1 : World} {s : InnerS} {Q : Post β} {after after' : RRes SyncHandle × InnerS → M β}
    (hm : wpd m NoSync w1) (h : wp m (commitPost fr w0 s (Q.bind after)) w1)
    (hr : ∀ s', after' (.Ok readyHandle, s') = after (.Ok readyHandle, s'))
    (he : ∀ e s', after' (.Err e, s') = after (.Err e, s')) :
    wp m (commitPost fr w0 s (Q.bind after')) w1 :=
  wp_commitPost_noSync hm h (fun s' v h => by rw [Post.bind_ok, hr]; exact h)
    (fun e s' v h => by rw [Post.bind_ok, he]; exact h) id (fun _ => id) id

/-- `wp_commitPost_bind` with every visited world. -/
theorem wp_commitPost_bindV {β : Type} {m : M (RRes (Option SyncHandle))}
    {fr : List Buf.Handle} {w0 w1 : World} {s : InnerS} {Q : Post β} {V : World → Prop}
    {after after' : RRes SyncHandle × InnerS → M β}
    (hm : wpd m NoSync w1) (h : wp m (commitPost fr w0 s (Q.bindV V after)) w1)
    (hr : ∀ s', after' (.Ok readyHandle, s') = after (.Ok readyHandle, s'))
    (he : ∀ e s', after' (.Err e, s') = after (.Err e, s')) :
    wp m (commitPost fr w0 s (Q.bindV V after')) w1 :=
  wp_commitPost_noSync hm h (fun s' v h => by rw [Post.bindV_ok, hr]; exact h)
    (fun e s' v h => by rw [Post.bindV_ok, he]; exact h) id (fun _ => id) id

/-- `wp_commitPost_bindV` for a fact of every visited world of the requests. -/
theorem wpv_commitPost_bindV {β : Type} {m : M (RRes (Option SyncHandle))}
    {fr : List Buf.Handle} {w0 w1 : World} {s : InnerS} {Q : Post β} {V : World → Prop}
    {after after' : RRes SyncHandle × InnerS → M β}
    (hm : wpd m NoSync w1) (h : wpv V m (commitPost fr w0 s (Q.bindV V after)) w1)
    (hr : ∀ s', after' (.Ok readyHandle, s') = after (.Ok readyHandle, s'))
    (he : ∀ e s', after' (.Err e, s') = after (.Err e, s')) :
    wpv V m (commitPost fr w0 s (Q.bindV V after')) w1 :=
  ⟨wp_commitPost_bindV hm h.1 hr he, h.2⟩

/-! ## The wrappers -/

/-- Calling `Metadata::sync` runs nothing: it returns the future of its body. -/
theorem sync_call (s : Store) :
    commonware_storage.metadata.storage.Metadata.sync s = pure (Metadata.sync.closure_0 s) := rfl

/-- With nothing pending `wait_for_pending` returns Ok at once (storage.rs:349-351). A drop of
its future runs nothing. -/
theorem wait_idle (s : InnerS) (h : s.state.pending = none) {lent : List (InnerS → M Unit)} :
    Inner.wait_for_pending.closure_0 s lent = M.onDrops [] (pure (.Ok (), s)) := by
  unfold Inner.wait_for_pending.closure_0
  simp only [M.onDrops_pure_bind, h]

private theorem branch_ok {T E : Type} (x : T) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Ok x) =
      pure (.Continue x) := rfl

private theorem branch_err {T E : Type} (e : E) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Err e) =
      pure (.Break (.Err e)) := rfl

/-- `?` inside `Inner::sync` keeps the runtime error. -/
private theorem residual_same {T E : Type} (e : E) :
    core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T E)
      (R := core.result.Result Empty E) (.Err e) = pure (.Err e) := by
  show (do pure (core.result.Result.Err (← pure e))) = _
  simp only [pure_bind]

/-- `?` inside `Metadata::sync` wraps the runtime error: `Error::Runtime`. -/
private theorem residual_runtime {T : Type} (e : commonware_runtime.Error) :
    core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T MError)
      (R := core.result.Result Empty commonware_runtime.Error) (.Err e) =
      pure (.Err (.Runtime e)) := by
  show (do pure (core.result.Result.Err
    (← commonware_storage.metadata.Error.From_commonware_runtime_Error.«from» e))) = _
  simp only [commonware_storage.metadata.Error.From_commonware_runtime_Error.«from», pure_bind]

/-- With nothing pending, `sync` is the commit followed by `afterSync`: the drop of the
handle the commit returned, then `afterCommit`. -/
theorem sync_reduce (s : Store) (hq : s._0.state.pending = none)
    (w : World) (Q : Post (core.result.Result Store MError))
    (h : ∀ {lent : List (InnerS → M Unit)},
      wp (Inner.write_next_version.closure_0 s._0 false lent) (Q.bind afterSync) w) :
    wp (Metadata.sync.closure_0 s) Q w := by
  unfold Metadata.sync.closure_0 Inner.sync Inner.sync.closure_0 Inner.wait_for_pending
    Inner.write_next_version
  simp only [wp_simps, bind_assoc, pure_bind, wait_idle _ hq, branch_ok]
  refine wp_mono h ?_ id (fun _ => id) id
  rintro ⟨r, s'⟩ w' hr
  cases r with
  | Ok hd =>
    simp only [Post.bind_ok, afterSync, afterCommit, wp_bind] at hr
    simp only [wp_simps, pure_bind, branch_ok]
    refine wp_mono hr (fun u v h => ?_) id (fun _ => id) id
    simp only [Post.bind_ok, wp_simps, pure_bind, branch_ok] at h ⊢
    exact h
  | Err e =>
    simp only [Post.bind_ok, afterSync, afterCommit] at hr
    simp only [wp_simps, pure_bind, branch_err, residual_same, residual_runtime]
    rw [wp_bind] at hr
    exact hr

/-- `sync_reduce` with every visited world: `V` holds in every world `sync` passes through
when it holds in every world of the commit and of what follows it. -/
theorem sync_reduce_v (s : Store) (hq : s._0.state.pending = none)
    (w : World) (V : World → Prop) (Q : Post (core.result.Result Store MError))
    (h : ∀ {lent : List (InnerS → M Unit)},
      wpv V (Inner.write_next_version.closure_0 s._0 false lent) (Q.bindV V afterSync) w) :
    wpv V (Metadata.sync.closure_0 s) Q w := by
  unfold Metadata.sync.closure_0 Inner.sync Inner.sync.closure_0 Inner.wait_for_pending
    Inner.write_next_version
  simp only [M.onDrops_pure_bind, M.onDrops_bind, wpv_onDrops, wpv_withDrops_bind, Future.await,
    bind_assoc, pure_bind, wait_idle _ hq, branch_ok]
  rw [wpv_bind]
  refine wpv_mono h ?_ id (fun _ => id) id (fun _ => id)
  rintro ⟨r, s'⟩ w' hr
  cases r with
  | Ok hd =>
    simp only [Post.bindV_ok, afterSync, afterCommit] at hr ⊢
    simp only [pure_bind, branch_ok, bind_assoc]
    rw [wpv_bind] at hr ⊢
    refine wpv_mono hr (fun u v h => ?_) id (fun _ => id) id (fun _ => id)
    simp only [Post.bindV_ok, pure_bind, branch_ok] at h ⊢
    exact h
  | Err e =>
    simp only [Post.bindV_ok, afterSync, afterCommit, pure_bind] at hr ⊢
    simp only [pure_bind, branch_err, residual_same, residual_runtime]
    exact hr

/--
The rule of `write_next_version` at handles without a started sync: `WriteRule` with the
premise that nothing is pending. `sync` on an idle handle needs no more.
-/
def WriteRuleQuiet : Prop :=
  ∀ (s : InnerS) (pipelined : Bool) (w : World) (Q : Post (RRes SyncHandle × InnerS)),
    LiveIdle ⟨s⟩ w → Small s → s.state.next_version.toNat + 1 < 2 ^ 64 →
    (match planOf s with
      | .skip => Q.ok (.Ok readyHandle, s) w
      | .whole bytes => (∀ w1, Buf.Stays (Buf.foot w (bufsOf s)) w w1 → Q.crash w1) ∧
        ∀ w1, Aside (bufsOf s) [.mut (copy s (cur s)).data] w w1 →
          wp (wholeOps (copy s (tgt s)).blob bytes pipelined) (commitPost [] w s Q) w1
      | .shrink bytes => (∀ w1, Buf.Stays (Buf.foot w (bufsOf s)) w w1 → Q.crash w1) ∧
        ∀ w1, Aside (bufsOf s) [.mut (copy s (cur s)).data] w w1 →
          wp (shrinkOps (copy s (tgt s)).blob bytes pipelined) (commitPost [] w s Q) w1) →
    ∀ {lent : List (InnerS → M Unit)}, wp (Inner.write_next_version.closure_0 s pipelined lent) Q w

theorem WriteRule.quiet (hw : WriteRule) : WriteRuleQuiet :=
  fun s pipelined w Q hl hs hr h => hw s pipelined w Q hl hs hr h

/-- `sync` on a live handle without a started sync meets every post that accepts the ends of
the commit (`SyncEnds`). The premises are those of `sync_idle_quiet`. -/
theorem sync_idle_of (hw : WriteRuleQuiet) (s : Store) (w : World)
    (hl : LiveIdle s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0)
    (hQ : SyncEnds s w Q) : wp (Metadata.sync.closure_0 s) Q w := by
  refine sync_reduce s hl.quiet w _ ?_
  refine hw s._0 false w _ hl hs ?_ ?_
  · simp only [absOf] at hroom
    omega
  · cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bind_ok, afterSync_ready, afterCommit, wp_pure]
      exact hQ.skip hp
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      exact ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha => wp_commitPost_bind
        (wholeOps_noSync _ _ _) (whole_ops_of hl hQ hsz (Commit.of_aside hl ha))
        afterSync_ready afterSync_err⟩
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      exact ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha => wp_commitPost_bind
        (shrinkOps_noSync _ _ _) (shrink_ops_of hl hQ hlt (Commit.of_aside hl ha))
        afterSync_ready afterSync_err⟩

/--
`sync` on a live handle without a started sync, with room for one more version, on a store
that fits one blob page. In every world, wherever the call stops:

- Ok: the returned handle is live and idle, stages the same entries, and every crash state
  shows them.
- Error or crash: every crash state shows the entries some crash state showed before the
  call, or the staged entries, or the collision on the target blob of this commit.
-/
theorem sync_idle_quiet (hw : WriteRuleQuiet) (s : Store) (w : World)
    (hl : LiveIdle s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0) :
    wp (Metadata.sync.closure_0 s) (syncPostU s w) w :=
  sync_idle_of hw s w hl hroom hs (syncEnds_u hl)

/-- `sync_idle_quiet` from the rule of `write_next_version` for every handle. -/
theorem sync_idle (hw : WriteRule) (s : Store) (w : World)
    (hl : LiveIdle s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0) :
    wp (Metadata.sync.closure_0 s) (syncPostU s w) w :=
  sync_idle_quiet hw.quiet s w hl hroom hs

end Commonware.Proofs.Metadata.Real
