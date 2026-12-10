import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealLive
import Commonware.Proofs.MetadataRealDestroy

/-!
# `destroy` on a live handle

```text
 destroy s       =  r <- await the completion               (storage.rs:599)
                    Ok   : destroy (s without its completion)    an idle handle: destroy_idle
                    Err e: drop the context, the map and the state, return Err (Runtime e)
                           the drop of the state closes the two blobs: nothing is removed
```

A started sync that failed is reported before either copy is removed (storage.rs:597-599).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)

variable {s : Store} {w : World}

/-- `Inner::destroy` on a state with a completion, up to scope marks: await it, then go on
without it, or drop the parts of the state and return the error (storage.rs:599). Only the
marks differ: the call on the quiet state opens the scope of a first poll again, where the code
goes on in the scopes it is in. -/
theorem inner_destroy_some {s : InnerS} {c : Completion} (h : s.state.pending = some c) :
    (Inner.destroy.closure_0 s).erase = (do
      let r ← c.fut
      match r with
      | .Ok _ => Inner.destroy.closure_0 (quietI s)
      | .Err e => do
        core.mem.drop_glue s.context
        core.mem.drop_glue s.map
        core.mem.drop_glue s.state
        pure (.Err (.Runtime e))).erase := by
  conv => lhs; unfold Inner.destroy.closure_0
  simp only [M.onDrops_pure_bind, M.onDrops_bind, M.erase_onDrops, M.erase_withDrops,
    Inner.wait_for_pending, pure_bind, Future.await, wait_for_pending_some h, bind_assoc,
    M.erase_bind, M.erase_pure]
  congr 1
  funext r
  cases r with
  | Ok u =>
    conv => rhs; unfold Inner.destroy.closure_0
    simp only [M.onDrops_pure_bind, M.onDrops_bind, M.erase_onDrops, M.erase_withDrops,
      Inner.wait_for_pending, pure_bind, Future.await,
      wait_for_pending_none (quietI_pending s), bind_assoc, M.erase_bind, M.erase_pure]
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, commonware_storage.metadata.Error.From_commonware_runtime_Error.from,
      core.mem.drop_glue_if]
    rfl

/-- The body of `destroy` on a handle with a completion, as `destroy_some` states it. -/
abbrev destroySome (s : Store) (c : Completion) : M (core.result.Result Unit MError) := do
  let r ← c.fut
  match r with
  | .Ok _ => Metadata.destroy.closure_0 (quietS s)
  | .Err e => do
    core.mem.drop_glue s._0.context
    core.mem.drop_glue s._0.map
    core.mem.drop_glue s._0.state
    pure (.Err (.Runtime e))

/-- `destroy` on a handle with a completion, up to scope marks: await it, then `destroy` on
the handle without it, or drop the parts of the store and return the error (storage.rs:599).
The marks differ as in `inner_destroy_some`, and a drop of the future drops the store. -/
theorem destroy_some_erase {c : Completion} (h : s._0.state.pending = some c) :
    (Metadata.destroy.closure_0 s).erase = (destroySome s c).erase := by
  unfold Metadata.destroy.closure_0
  simp only [M.onDrops_pure_bind, M.erase_onDrops, M.erase_bind, M.erase_pure, Inner.destroy,
    pure_bind, Future.await]
  rw [inner_destroy_some h]
  simp only [M.erase_bind, M.erase_pure, quietS_inner, bind_pure, M.erase_onDrop]
  congr 1
  funext r
  cases r with
  | Ok u =>
    conv => rhs; unfold Metadata.destroy.closure_0
    simp only [M.onDrops_pure_bind, M.erase_onDrops, M.erase_bind, M.erase_pure, Inner.destroy,
      pure_bind, Future.await, quietS_inner, bind_pure]
  | Err e => simp only [M.erase_bind, M.erase_pure, bind_pure]

/-- `destroy_some_erase` under `wp`: the outcome of a run does not see the marks. -/
theorem destroy_some {c : Completion} (h : s._0.state.pending = some c)
    {Q : Post (core.result.Result Unit MError)} :
    wp (Metadata.destroy.closure_0 s) Q w = wp (destroySome s c) Q w := by
  rw [← wp_erase, destroy_some_erase h, wp_erase]

/--
`destroy` on a live handle. A started sync is awaited first. In every world, wherever the
call stops:

- Ok: every crash state shows the empty store.
- Error or crash: every crash state shows the entries some crash state showed before the
  call, or the empty store. A failed started sync is returned as the error with both copies
  in place.
-/
theorem destroy_real (s : Store) (w : World)
    (hl : Live s w) : wp (Metadata.destroy.closure_0 s) (destroyPostReal s w) w := by
  cases hp : s._0.state.pending with
  | none => exact destroy_idle s w (hl.idle_of_none hp)
  | some c =>
    rw [destroy_some hp]
    refine hl.wp_completion hp _ _ (fun w' hi hsh _ _ => ?_) (fun e w' hx hsh _ => ?_)
      (fun w' hsh => (hsh.old _).oldOrNew _)
    · refine wp_mono (destroy_idle (quietS s) w' hi) ?_ id ?_ id
      · intro r v hr
        cases r with
        | Ok u => exact hr
        | Err e' => exact oldOrNew_of_shrinks hsh hr
      · intro v hr
        exact oldOrNew_of_shrinks hsh hr
    · show wp (core.mem.drop_glue s._0.context >>= fun _ => core.mem.drop_glue s._0.map >>=
        fun _ => core.mem.drop_glue s._0.state >>= fun _ =>
          pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e)))
        (destroyPostReal s w) w'
      rw [drop_glue_context, pure_bind, drop_glue_map, pure_bind, drop_glue_state_wraps, wp_bind]
      obtain ⟨h2, hb⟩ := hx.bufs
      rw [← dataOf_blobs h2] at hb
      refine wp_dropWraps_idle _ hx.idle.1 hx.idle.2 hb _ fun v' hv' => ?_
      have hs' : Shrinks w v' := fun d hd => hsh d ((hv' d).mp hd)
      exact ⟨fun _ _ _ _ _ => by simp only [Post.bind_ok, wp_pure]; exact (hs'.old _).oldOrNew _,
        (hs'.old _).oldOrNew _⟩

end Commonware.Proofs.Metadata.Real
