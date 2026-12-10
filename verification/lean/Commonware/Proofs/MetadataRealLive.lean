import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealWait
import Commonware.Proofs.MetadataRealSync
import Commonware.Proofs.MetadataRealPure2
import Commonware.Proofs.MetadataRealCopies

/-!
# `sync`, `put` and `remove` on a live handle

A handle that keeps the completion of a started sync awaits it before it does anything else
(storage.rs:358-361).

```text
 sync s          =  r <- await the completion
                    Ok   : sync (s without its completion)       an idle handle: sync_idle
                    Err e: drop s, return Err (Runtime e)        two closes, nothing written
```

The await adds no crash state (`Shrinks`), so what `sync_idle` says about the world after
the await holds against the world before it.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)

variable {s : Store} {w : World}

/-! ## The generated code with a completion -/

/-- `Inner::sync` on a state with a completion, up to scope marks: await it, then go on
without it, or return the error with the state unchanged (storage.rs:358-359). Only the marks
differ: the call on the quiet state opens the scopes of a first poll again, where the code goes
on in the scopes it is in. None of these scopes owns a value whose drop runs code: the await
runs `lent`, the drops of the caller that lent the state. -/
theorem inner_sync_some {s : InnerS} {c : Completion} (h : s.state.pending = some c)
    {lent : List (InnerS → M Unit)} :
    (Inner.sync.closure_0 s lent).erase = (do
      let r ← c.fut
      match r with
      | .Ok _ => Inner.sync.closure_0 (quietI s) lent
      | .Err e => pure (.Err e, s)).erase := by
  conv => lhs; unfold Inner.sync.closure_0
  simp only [M.onDrops_pure_bind, M.onDrops_bind, M.erase_onDrops, Inner.wait_for_pending,
    pure_bind, Future.await, wait_for_pending_some h, bind_assoc, M.erase_bind, M.erase_pure,
    M.erase_withDrops]
  congr 1
  funext r
  cases r with
  | Ok u =>
    conv => rhs; unfold Inner.sync.closure_0
    simp only [M.onDrops_pure_bind, M.onDrops_bind, M.erase_onDrops, Inner.wait_for_pending,
      pure_bind, Future.await, wait_for_pending_none (quietI_pending s), M.erase_bind, M.erase_pure]
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]

/-- The body of `sync` on a handle with a completion, as `sync_some` states it. -/
abbrev syncSome (s : Store) (c : Completion) : M (core.result.Result Store MError) := do
  let r ← c.fut
  match r with
  | .Ok _ => Metadata.sync.closure_0 (quietS s)
  | .Err e => do
    core.mem.drop_glue s
    pure (.Err (.Runtime e))

/-- `sync` on a handle with a completion, up to scope marks: await it, then `sync` on the
handle without it, or drop the store and return the error (storage.rs:358-359, 711-712). The
marks differ as in `inner_sync_some`, and a drop of the future drops the store `s`. -/
theorem sync_some_erase {c : Completion} (h : s._0.state.pending = some c) :
    (Metadata.sync.closure_0 s).erase = (syncSome s c).erase := by
  conv => lhs; unfold Metadata.sync.closure_0
  simp only [M.onDrops_pure_bind, M.erase_onDrops, M.erase_bind, M.erase_withDrops, Inner.sync,
    pure_bind, Future.await, M.erase_pure]
  rw [inner_sync_some h]
  simp only [M.erase_bind, M.erase_pure, bind_assoc]
  congr 1
  funext r
  cases r with
  | Ok u =>
    conv => rhs; unfold Metadata.sync.closure_0
    simp only [M.onDrops_pure_bind, M.erase_onDrops, M.erase_bind, M.erase_withDrops, Inner.sync,
      pure_bind, Future.await, quietS_inner, M.erase_pure]
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, commonware_storage.metadata.Error.From_commonware_runtime_Error.from]

/-- `sync_some_erase` under `wp`: the outcome of a run does not see the marks. -/
theorem sync_some {c : Completion} (h : s._0.state.pending = some c)
    {Q : Post (core.result.Result Store MError)} :
    wp (Metadata.sync.closure_0 s) Q w = wp (syncSome s c) Q w := by
  rw [← wp_erase, sync_some_erase h, wp_erase]

/-- `sync_some_erase` for the worlds a run passes through. -/
theorem always_sync_some {c : Completion} (h : s._0.state.pending = some c)
    {V : World → Prop} :
    (Metadata.sync.closure_0 s).Always V w ↔ (syncSome s c).Always V w := by
  rw [← M.always_erase, sync_some_erase h, M.always_erase]

/-! ## After the await -/

/-- What held against the world after the await holds against the world before it. -/
theorem oldOrNew_of_shrinks {X : Type} {view : Disk → X} {w w1 w' : World} {new : X}
    (hsh : Shrinks w w1) (h : OldOrNew view w1 w' new) : OldOrNew view w w' new :=
  fun d' hd' => (h d' hd').imp (fun ⟨d, hd, he⟩ => ⟨d, hsh d hd, he⟩) id

/-- The same with the exception: it is read from the crash state after the call, so the
world before plays no part in it. -/
theorem oldOrNewOr_of_shrinks {X : Type} {view : Disk → X} {w w1 w' : World} {new : X}
    {bad : Disk → Prop} (hsh : Shrinks w w1) (h : OldOrNewOr view w1 w' new bad) :
    OldOrNewOr view w w' new bad :=
  fun d' hd' => (h d' hd').imp (fun ⟨d, hd, he⟩ => ⟨d, hsh d hd, he⟩) id

/-- A world where the handle holds a failed sync is idle and fresh. -/
theorem LiveFailed.idle (h : LiveFailed s w) : w.pending = [] ∧ w.Fresh := by
  obtain ⟨t, f, e, hx⟩ := h
  exact ⟨hx.idle, hx.started.fresh⟩

/-- A handle that holds a failed sync has two copies whose buffers are valid. -/
theorem LiveFailed.bufs (h : LiveFailed s w) :
    s._0.state.blobs.size = 2 ∧ Buf.Bufs w (bufsOf s._0 ++ []) := by
  obtain ⟨t, f, e, hx⟩ := h
  exact ⟨hx.started.valid.two, hx.started.shows.bufs⟩

/--
The drop of the store after a failed sync was observed: the closes of its blob handles add
no crash state, and the release of its buffers changes cells only, wherever they stop.
-/
theorem wp_drop_shrinks {w v : World} (hsh : Shrinks w v) (hx : LiveFailed s v) (Q : Post Unit)
    (h : ∀ v', Shrinks w v' → Q.ok () v' ∧ Q.crash v') : wp (core.mem.drop_glue s) Q v :=
  wp_drop_store s hx.bufs.1 hx.idle.1 hx.idle.2 hx.bufs.2 Q fun v' hv' =>
    h v' fun d hd => hsh d ((hv' d).mp hd)

/-- `wp_drop_shrinks`, and after the last close nothing is in flight. -/
theorem wp_drop_shrinks_idle {w v : World} (hsh : Shrinks w v) (hx : LiveFailed s v)
    (Q : Post Unit) (h : ∀ v', Shrinks w v' → (v'.pending = [] → Q.ok () v') ∧ Q.crash v') :
    wp (core.mem.drop_glue s) Q v :=
  wp_drop_store_idle s hx.bufs.1 hx.idle.1 hx.idle.2 hx.bufs.2 Q fun v' hv' =>
    ⟨fun hi _ _ _ _ => (h v' fun d hd => hsh d ((hv' d).mp hd)).1 hi,
      (h v' fun d hd => hsh d ((hv' d).mp hd)).2⟩

/-! ## `sync` -/

/-- What `sync` on a live handle can leave: the clauses of `syncPostU`. After Ok the
returned handle is idle, so nothing is in flight. -/
abbrev syncPostLive (s : Store) (w : World) : Post (core.result.Result Store MError) :=
  syncPostU s w

/-- The next commit of a handle does not depend on the completion it keeps. -/
theorem collisionOn_quietS (s : Store) : CollisionOn w (quietS s)._0 = CollisionOn w s._0 := rfl

theorem LiveIdle.live (h : LiveIdle s w) : Live s w := .inl h

/-- An idle handle has nothing in flight. -/
theorem LiveIdle.inflight (h : LiveIdle s w) : inflightOf s w = none := by
  simp [inflightOf, h.quiet]

/--
`sync` on a live handle with room for one more version, on a store that fits one blob page.
A started sync is awaited first. In every world, wherever the call stops:

- Ok: the returned handle is live and idle, stages the same entries, and every crash state
  shows them.
- Error or crash: every crash state shows the entries some crash state showed before the
  call, or the staged entries, or the collision on the target blob of this commit. A failed
  started sync is returned as the error after the store was dropped, with nothing written.

No premise about the checksum.
-/
theorem sync_real (hw : WriteRule) (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) :
    wp (Metadata.sync.closure_0 s) (syncPostLive s w) w := by
  cases hp : s._0.state.pending with
  | none => exact sync_idle hw s w (hl.idle_of_none hp) hroom hs
  | some c =>
    rw [sync_some hp]
    refine hl.wp_completion hp _ _ (fun w' hi hsh hk _ => ?_) (fun e w' hx hsh _ => ?_)
      (fun w' hsh => ((hsh.old _).oldOrNew _).orBad _)
    · have hwt := fun d => (hk d).mp
      refine wp_mono (sync_idle hw (quietS s) w' hi hroom hs) ?_ id ?_ id
      · intro r v hr
        cases r with
        | Ok s' => exact hr
        | Err e' => exact oldOrNewOr_of_shrinks hsh (hr.mono hwt)
      · intro v hr
        exact oldOrNewOr_of_shrinks hsh (hr.mono hwt)
    · show wp (core.mem.drop_glue s >>= fun _ =>
        pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e)))
        (syncPostLive s w) w'
      rw [wp_bind]
      refine wp_drop_shrinks hsh hx _ fun v' hv' => ?_
      exact ⟨by simp only [Post.bind_ok, wp_pure]; exact ((hv'.old _).oldOrNew _).orBad _,
        ((hv'.old _).oldOrNew _).orBad _⟩

/--
`sync_real`, and after an error nothing is in flight: the idle path completes the closes of
the failed commit, the busy path completes the awaited sync and then drops the store.

Premises and outcomes: those of `sync_real`. Err adds `w'.pending = []`.
-/
theorem sync_real_idle (hw : WriteRule) (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) :
    wp (Metadata.sync.closure_0 s) (errIdle (syncPostLive s w)) w := by
  cases hp : s._0.state.pending with
  | none =>
    have hi := hl.idle_of_none hp
    exact sync_idle_of hw.quiet s w hi hroom hs (syncEnds_u hi).errIdle
  | some c =>
    rw [sync_some hp]
    refine hl.wp_completion hp _ _ (fun w' hi hsh hk _ => ?_) (fun e w' hx hsh _ => ?_)
      (fun w' hsh => ((hsh.old _).oldOrNew _).orBad _)
    · have hwt := fun d => (hk d).mp
      refine wp_mono (sync_idle_of hw.quiet (quietS s) w' hi hroom hs (syncEnds_u hi).errIdle)
        ?_ id ?_ id
      · intro r v hr
        cases r with
        | Ok s' => exact hr
        | Err e' => exact ⟨oldOrNewOr_of_shrinks hsh (hr.1.mono hwt), hr.2⟩
      · intro v hr
        exact oldOrNewOr_of_shrinks hsh (hr.mono hwt)
    · show wp (core.mem.drop_glue s >>= fun _ =>
        pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e)))
        (errIdle (syncPostLive s w)) w'
      rw [wp_bind]
      refine wp_drop_shrinks_idle hsh hx _ fun v' hv' => ?_
      exact ⟨fun hi => by
          simp only [Post.bind_ok, wp_pure]
          exact ⟨((hv'.old _).oldOrNew _).orBad _, fun _ _ => hi⟩,
        ((hv'.old _).oldOrNew _).orBad _⟩

/-! ## `put` and `remove` -/

/-- `StartedCopy` reads only the blob and the bytes of the copy. -/
theorem StartedCopy.congr {d : Disk} {part : String} {i : Nat} {wr wr' : Wrap} {b : Bytes}
    {f : File} (hb : wr'.blob = wr.blob) (h : StartedCopy d part i wr b f) :
    StartedCopy d part i wr' b f := by
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩ := h
  exact ⟨hb ▸ h1, h2, h3, h4, h5, hb ▸ h6, h7, h8⟩

/-- `put` keeps the part of a started sync: the copies and their blobs do not change. -/
theorem Started.putS {t : Nat} {f : File} (h : Started s w t f) (k : U64) (v : V64) :
    Started (Real.putS s k v) w t f := by
  obtain ⟨g, hg⟩ := h.other
  have hd := putS_copy_data s k v
  have hc : copiesOf w (Real.putS s k v)._0 = copiesOf w s._0 := copiesOf_congr hd
  refine ⟨by show ValidAt _ _; rw [hc]; exact valid_putS s k v h.valid, h.fresh,
    by simpa using h.stored, ?_, ⟨g, ?_⟩, by rw [hc]; exact h.shows.congr hd⟩
  · rw [hc]; simpa using h.mine.congr (putS_copy_blob s k v _)
  · rw [hc]; simpa using hg.congr (putS_copy_blob s k v _)

/-- `remove` keeps the part of a started sync. -/
theorem Started.removeS {t : Nat} {f : File} (h : Started s w t f) (k : U64) :
    Started (Real.removeS s k) w t f := by
  obtain ⟨g, hg⟩ := h.other
  have hd : ∀ i, (copy (Real.removeS s k)._0 i).data = (copy s._0 i).data := fun i => by simp
  have hc : copiesOf w (Real.removeS s k)._0 = copiesOf w s._0 := copiesOf_congr hd
  refine ⟨by show ValidAt _ _; rw [hc]; exact valid_removeS s k h.valid, h.fresh,
    by simpa using h.stored, ?_, ⟨g, ?_⟩, by rw [hc]; exact h.shows.congr hd⟩
  · rw [hc]; simpa using h.mine
  · rw [hc]; simpa using hg

/-- `put` keeps a handle live in its world, in each of the three states. -/
theorem live_putS (s : Store) (k : U64) (v : V64) (w : World) (hl : Live s w) :
    Live (putS s k v) w := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact .inl (liveIdle_putS s k v w hi)
  · exact .inr (.inl ⟨t, f, hb.started.putS k v, by simpa using hb.inflight, hb.unanswered⟩)
  · exact .inr (.inr ⟨t, f, e, hx.started.putS k v, hx.idle, hx.reply, hx.typed⟩)

/-- `remove` keeps a handle live in its world, in each of the three states. -/
theorem live_removeS (s : Store) (k : U64) (w : World) (hl : Live s w) :
    Live (removeS s k) w := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact .inl (liveIdle_removeS s k w hi)
  · exact .inr (.inl ⟨t, f, hb.started.removeS k, by simpa using hb.inflight, hb.unanswered⟩)
  · exact .inr (.inr ⟨t, f, e, hx.started.removeS k, hx.idle, hx.reply, hx.typed⟩)

/-- A live handle is well formed with some bytes of its copies: those its buffers show. -/
theorem valid_of_live (s : Store) (w : World) (hl : Live s w) : ∃ cb, ValidAt s._0 cb :=
  ⟨_, hl.valid⟩

end Commonware.Proofs.Metadata.Real
