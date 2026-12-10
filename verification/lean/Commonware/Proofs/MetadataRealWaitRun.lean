import Commonware.Proofs.MetadataRealWait

/-!
# `wait_for_pending` and `wait_for_sync` on a live handle

```text
 wait_for_sync s  =  r <- wait_for_pending s        (storage.rs:728-732, 345-356)
                     Ok   : (Ok, s without its completion)     the handle is idle
                     Err e: (Err (Runtime e), s)               the handle keeps the failed sync
```

Nothing is written, so every crash state of the world after is a crash state of the world
before, and no CRC proviso is needed.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)
open Commonware.Std.Collections (lookup)

variable {s : Store} {w : World}

/-! ## `wait_for_pending` on a live handle -/

/--
The rule of `wait_for_pending` for a live handle. It returns Ok with the completion cleared
in a world where the handle is idle, or an error with the handle unchanged in a world where
it holds a failed sync, or the process dies. No outcome adds a crash state. It holds for every
`lent`, the drops of the caller that lent the state: a run never runs them.
-/
theorem wp_wait_for_pending {lent : List (InnerS → M Unit)} (hl : Live s w)
    (Q : Post (RRes Unit × InnerS))
    (hok : ∀ w', LiveIdle (quietS s) w' → Shrinks w w' →
      Buf.Keeps (Buf.foot w (bufsOf s._0)) w w' → Q.ok (.Ok (), quietI s._0) w')
    (herr : ∀ e w', LiveFailed s w' → Shrinks w w' →
      Buf.Keeps (Buf.foot w (bufsOf s._0)) w w' → Q.ok (.Err e, s._0) w')
    (hcrash : ∀ w', Shrinks w w' → Q.crash w') :
    wp (Inner.wait_for_pending.closure_0 s._0 lent) Q w := by
  cases hp : s._0.state.pending with
  | none =>
    rw [wait_for_pending_none hp, wp_onDrops, wp_pure]
    have h := hok w (by rw [quietS_of_none hp]; exact hl.idle_of_none hp) (Shrinks.refl w)
      (Buf.keeps_of_cells rfl)
    rwa [quietI_of_none hp] at h
  | some c =>
    rw [wait_for_pending_some hp, wp_onDrops, wp_withDrops_bind]
    refine hl.wp_completion hp _ Q (fun w' hi hsh _ hc => ?_) (fun e w' hx hsh hc => ?_) hcrash
    · simp only [wp_pure]
      exact hok w' hi hsh hc
    · simp only [wp_pure]
      exact herr e w' hx hsh hc

/-- The entries of a started sync that the handle has not observed, if it keeps one. -/
theorem inflightOf_some (s : Store) {e : Entries U64 V64} (h : inflightOf s w = some e) :
    e = fun k => lookup k (entriesOf w s._0 (cur s._0)) := by
  simp only [inflightOf] at h
  split at h
  · exact (Option.some.inj h).symm
  · cases h

/-- A step that keeps the cells the buffers of the copies read keeps the entries the buffer of
the copy at the cursor shows. -/
theorem Live.entries_kept (hl : Live s w) {w' : World}
    (hk : Buf.Keeps (Buf.foot w (bufsOf s._0)) w w') :
    entriesOf w' s._0 (cur s._0) = entriesOf w s._0 (cur s._0) := by
  unfold entriesOf
  rw [(hl.valid.frame hl.shows (by rwa [List.append_nil])).2.2 _ hl.valid.cursor]

/-! ## `wait_for_sync` -/

/--
What `wait_for_sync` can leave. It writes nothing, so every crash state shows old entries.
Ok: nothing is in flight and every crash state shows the entries that were in flight. Error:
the handle keeps the failed sync.
-/
def waitPostReal (s : Store) (w : World) : Post (core.result.Result Unit MError × Store) where
  ok r w' :=
    Live r.2 w' ∧ r.2._0.map = s._0.map ∧ r.2._0.partition = s._0.partition ∧
      (absOf r.2).headroom = (absOf s).headroom ∧ Old (durableOf s._0.partition) w w' ∧
      match r.1 with
      | .Ok _ =>
        inflightOf r.2 w' = none ∧
          ∀ e, inflightOf s w = some e →
            CrashSafe (fun d => durableOf s._0.partition d = e) w'
      | .Err _ => inflightOf r.2 w' = inflightOf s w
  crash w' := Old (durableOf s._0.partition) w w'

/-- The generated `wait_for_sync` is `wait_for_pending` with the error converted. A drop of
its future before the first poll runs nothing. -/
theorem wait_for_sync_eq (s : Store) :
    Metadata.wait_for_sync.closure_0 s = M.onDrops [] (do
      let r ← Inner.wait_for_pending.closure_0 s._0
      match r.1 with
      | .Ok _ => pure (.Ok (), ⟨r.2⟩)
      | .Err e => pure (.Err (.Runtime e), ⟨r.2⟩)) := by
  unfold Metadata.wait_for_sync.closure_0 Inner.wait_for_pending
  simp only [M.onDrops_pure_bind, pure_bind, Future.await, List.map_nil]
  congr 2
  funext r
  obtain ⟨r1, r2⟩ := r
  cases r1 with
  | Ok u => simp [core.ops.try_trait.Try.branch]
  | Err e => simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, commonware_storage.metadata.Error.From_commonware_runtime_Error.from]

/--
`wait_for_sync` on a live handle. It leaves a live handle with the same staged entries and
adds no crash state. After Ok nothing is in flight and every crash state shows the entries
that were in flight. After an error the handle is unchanged.
-/
theorem wait_real (s : Store) (w : World) (hl : Live s w) :
    wp (Metadata.wait_for_sync.closure_0 s) (waitPostReal s w) w := by
  rw [wait_for_sync_eq, wp_onDrops, wp_bind]
  apply wp_wait_for_pending hl
  · intro w' hi hsh hc
    simp only [Post.bind_ok, wp_pure]
    refine ⟨.inl hi, rfl, rfl, rfl, hsh.old _, rfl, ?_⟩
    intro e he d hd
    rw [inflightOf_some s he]
    refine (hi.durable hd).trans ?_
    show (fun k => lookup k (entriesOf w' s._0 (cur s._0))) = _
    rw [hl.entries_kept hc]
  · intro e w' hx hsh hc
    simp only [Post.bind_ok, wp_pure]
    exact ⟨.inr (.inr hx), rfl, rfl, rfl, hsh.old _,
      by simp only [inflightOf, hl.entries_kept hc]⟩
  · intro w' hsh
    exact hsh.old _

/-- `wait_for_sync` adds no crash state, wherever it stops. -/
theorem wait_shrinks (s : Store) (w : World) (hl : Live s w) :
    wp (Metadata.wait_for_sync.closure_0 s)
      { ok := fun _ w' => Shrinks w w', crash := fun w' => Shrinks w w' } w := by
  rw [wait_for_sync_eq, wp_onDrops, wp_bind]
  apply wp_wait_for_pending hl
  · intro w' _ hsh _
    simp only [Post.bind_ok, wp_pure]
    exact hsh
  · intro e w' _ hsh _
    simp only [Post.bind_ok, wp_pure]
    exact hsh
  · intro w' hsh
    exact hsh

/-! ## Facts about every live handle -/

/-- A handle that keeps a completion has the entries of the copy at the cursor in flight. -/
theorem Started.inflight {t : Nat} {f : File} (h : Started s w t f) :
    inflightOf s w = some fun k => lookup k (entriesOf w s._0 (cur s._0)) := by
  simp [inflightOf, h.stored]

/-- A live world has a crash state. -/
theorem Live.crashState (hl : Live s w) : ∃ d, crashStates w d := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact hi.crashState
  · obtain ⟨d, hd⟩ := crashed_exists w.disk
    exact ⟨d, (crashStates_sync_pending hb.inflight d).mpr hd⟩
  · obtain ⟨d, hd⟩ := crashed_exists w.disk
    exact ⟨d, (crashStates_idle hx.idle d).mpr hd⟩

end Commonware.Proofs.Metadata.Real
