import Commonware.Glue.Instances
import Commonware.Runtime.SyncHandleLaws
import Commonware.Std.HandleLaws

/-!
# The extracted sync handle is a ticket

Extracted code calls `Blob::start_sync`, awaits the future it returns, keeps the `Handle` and
awaits the handle later, often after other work. This file carries that to the model, in every
world, with any requests pending in between.

```text
 extracted                                       model
 fut <- Blob.start_sync b                        t <- issue (sync b.id)
 h <- await fut                                  h = syncHandle t, the handle of ticket t
 ... any other work ...                          ... the same work ...
 r <- Handle.await h                             r0 <- awaitUnit t,  r = resOf id r0
```

Both steps are equations of computations (`blob_start_sync_await`, `handle_await_sync`) with
no hypothesis on the world. `Handle` is the model of `Std/Handle.lean`, so awaiting a handle
runs the future it holds (`Handle.await_eq`). The `wp` rules below add the invariant of
`Runtime/SyncHandleLaws.lean`, which holds in every world a run can reach.

A sync handle is the handle of one ticket (`syncHandle_eq_ofTicket`), so the ticket laws of
`Std/HandleLaws.lean` hold for it: awaiting or polling it issues nothing, and every copy
returns the one stored reply (`sync_await_then_await_agree`, `sync_poll_then_await_agree`).
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- The extracted handle type. -/
abbrev Handle (T : Type) := commonware_runtime.utils.handle.Handle T

/-- The handle of the sync with ticket `t`, as extracted code holds it. -/
def syncHandle (t : Nat) : Handle Unit := ⟨syncHandleFut (awaitUnit t)⟩

/-- A sync handle is the handle of its ticket, with the reply converted for extracted code. -/
theorem syncHandle_eq_ofTicket (t : Nat) :
    syncHandle t = commonware_runtime.utils.handle.Handle.ofTicket (resOf id) t := rfl

/-- A sync handle is made of ticket reads only. -/
theorem syncHandle_ticketOnly (t : Nat) : (syncHandle t).TicketOnly :=
  commonware_runtime.utils.handle.Handle.ofTicket_ticketOnly (resOf id) t

/-- The future of `Blob::start_sync`: issue the sync, return the handle of its ticket. -/
theorem startSyncFut_eq (b : Blob) :
    startSyncFut b = (do
      let t ← M.issue (.sync b.id)
      pure (syncHandle t)) := by
  simp only [startSyncFut, Blob.start_sync, Blob.startSyncTicket, bind_assoc, pure_bind,
    syncHandle]

/--
The extracted call of `Blob::start_sync` and the await of its future, in every world: one
issue of a sync, and the handle of its ticket.
-/
theorem blob_start_sync_await (b : Blob) :
    (do
      let fut ← commonware_runtime.Blob.start_sync b
      Future.await fut) = (do
      let t ← M.issue (.sync b.id)
      pure (syncHandle t)) := by
  rw [blob_start_sync, pure_bind]
  exact startSyncFut_eq b

/--
The extracted await of a sync handle, in every world: the await of its ticket, with the result
converted to the error type of extracted code.
-/
theorem handle_await_sync (t : Nat) :
    commonware_runtime.utils.handle.Handle.await (syncHandle t) = (do
      let r ← awaitUnit t
      pure (resOf id r)) := rfl

/--
A single poll of the handle of a started sync can be pending after the sync completed. In every
world a scheduling draw that is not 0 returns `none` and the same handle, whatever the ticket
holds: the task budget of the tokio oneshot receiver that every storage backend hands out. So
"a completed sync is seen at the next poll" is not a law of the model.
-/
theorem syncHandle_poll_can_pend (t : Nat) (w : World) (hd : w.draw.1 ≠ 0) :
    wp (commonware_runtime.utils.handle.Handle.poll_once (syncHandle t))
      { ok := fun x w' => x = (none, syncHandle t) ∧ w' = w.draw.2 } w := by
  exact commonware_runtime.utils.handle.Handle.wp_poll_once_pends _ hd

/-- The converted result is Ok exactly when the reply of the ticket is Ok. -/
theorem resOf_id_eq_ok {r : Res Unit} : resOf id r = .Ok () ↔ r = .Ok () := by
  cases r with
  | Ok u => simp
  | Err e => simp

/-! ## Copies of a sync handle -/

/--
Two awaits of a sync handle, by any two copies, with any computation in between: if both
return, they return the same result. Where the run has a meaning.
-/
theorem sync_await_then_await_agree {α : Type} (t : Nat) (m : M α) (w : World) :
    wpd (do
        let a ← commonware_runtime.utils.handle.Handle.await (syncHandle t)
        let x ← m
        let b ← commonware_runtime.utils.handle.Handle.await (syncHandle t)
        pure (a, x, b))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w :=
  commonware_runtime.utils.handle.Handle.await_then_await_agree (resOf id) t m w

/--
A poll of a sync handle by one copy and a later await by another: if the poll was ready, the
await returns the result the poll returned. Where the run has a meaning.
-/
theorem sync_poll_then_await_agree {α : Type} (t : Nat) (m : M α) (w : World) :
    wpd (do
        let p ← commonware_runtime.utils.handle.Handle.poll_once (syncHandle t)
        let x ← m
        let b ← commonware_runtime.utils.handle.Handle.await (syncHandle t)
        pure (p.1, x, b))
      { ok := fun y _ => ∀ r, y.1 = some r → y.2.2 = r, panic := True,
        crash := fun _ => True, div := True } w :=
  commonware_runtime.utils.handle.Handle.poll_then_await_agree (resOf id) t m w

end Commonware.Glue

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World} {t bid m : Nat} {v0 : Bytes}

/-! ## Rules for every world a run can reach -/

/--
The extracted `Blob::start_sync` through a live handle. It returns the handle of a ticket
whose invariant holds from here on, whatever else is pending.
-/
theorem wp_blob_start_sync (b : Blob) (ht : w.TicketsOk) (hs : w.disk.unfinishedEmpty)
    (hf : (w.disk.handle? b.id).isSome) :
    wp (do
        let fut ← commonware_runtime.Blob.start_sync b
        Future.await fut)
      { ok := fun h w' => ∃ t f, h = syncHandle t ∧ w'.disk.handle? b.id = some f ∧
          SyncTicket t b.id f.count f.visible w' } w := by
  rw [blob_start_sync_await, wp_bind]
  show wp (M.lift (.op (.issue (.sync b.id)) .ret)) _ w
  rw [wp_op]
  cases hx : w.exec (.issue (.sync b.id)) with
  | next t w1 =>
    obtain ⟨f, hf1, hticket⟩ := SyncTicket.of_issue ht hs hf hx
    simp only [Post.bind_ok, wp_pure]
    exact ⟨t, f, rfl, hf1, hticket⟩
  | crash w1 => exact absurd hx (exec_issue_ne_crash w w1 _)
  | hang => simp [World.exec] at hx

/--
The extracted await of a sync handle in terms of the wait step of its ticket. It returns the
converted reply, or the process dies at it. It never panics and never hangs.
-/
theorem wp_handle_await_sync (h : SyncTicket t bid m v0 w) (Q : Post (RRes Unit)) :
    wp (commonware_runtime.utils.handle.Handle.await (syncHandle t)) Q w =
      ((∀ r w', w.exec (.wait t) = .next (.unit r) w' → Q.ok (resOf id r) w') ∧
        ∀ w', w.exec (.wait t) = .crash w' → Q.crash w') := by
  rw [handle_await_sync, wp_bind, wp_awaitUnit_sync h]
  simp only [Post.bind_ok, wp_pure, Post.bind_crash]

/--
The extracted await of a sync handle keeps the invariant. When it returns Ok, the reply of the
ticket is Ok, so `SyncTicket.durable` says what is durable in the world it returns in.
-/
theorem wp_handle_await_sync_spec (h : SyncTicket t bid m v0 w) :
    wp (commonware_runtime.utils.handle.Handle.await (syncHandle t))
      { ok := fun r w' => SyncTicket t bid m v0 w' ∧
          (r = .Ok () → w'.reply? t = some (.unit (.Ok ()))),
        crash := fun w' => SyncTicket t bid m v0 w' } w := by
  rw [wp_handle_await_sync h]
  refine ⟨fun r w' hx => ⟨(h.exec_wait hx).1, fun hr => ?_⟩, fun w' hx => ?_⟩
  · rw [(h.exec_wait hx).2.1, resOf_id_eq_ok.mp hr]
  · exact (syncTicket_stable t bid m v0).crash (.wait t) trivial w w' h hx

end Commonware.Glue
