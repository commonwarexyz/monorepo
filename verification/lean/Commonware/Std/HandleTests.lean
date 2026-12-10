import Commonware.Std.HandleLaws
import Commonware.Std.HandleDrop
import Commonware.Runtime.Blob

/-!
# Tests of the contracts of `Handle` and `futures::Shared`

Each test states one behaviour of the Rust code that the models must keep.

```text
 ready_poll_can_pend          a single poll of `Handle::ready(r)` can be pending although r is
                              there: the receiver checks the task budget first
 ready_poll_again_can_pend    the same at the poll after a pending one, with no yield between
 ready_await_returns          the await of a ready handle returns r, or the process dies at
                              the budget yield: never panics, never hangs
 ready_dropped_drops_result   a ready handle dropped unread drops its result once
 ready_awaited_drops_once     an awaited result drops once, where the caller drops it
 ready_polled_then_dropped    a ready poll moves the result out: the handle left drops nothing
 ready_polled_twice_panics    a poll of the handle a ready poll left panics, as tokio's emptied
 ready_poll_rule_twice_panics receiver does ("called after complete"), by now_or_never, by the
 ready_polled_then_awaited_   poll of the poll rule and by an await
   panics
 ready_pending_poll_dropped   a handle dropped after a pending poll drops its result, at the
 ready_yield_dropped          budget draw of the handle and at the yield inside the receiver
 shared_poll_can_pend         `now_or_never` of a shared future can be None although its
                              future is ready
 shared_copies_agree          two clones of a shared sync handle, awaited with anything between,
                              return the same result
 dropped_sync_handle_goes_on  the sync of a dropped handle stays issued and pending
```
-/

namespace Commonware.Std.HandleTests

open Commonware Commonware.Runtime commonware_runtime.utils.handle

variable {T : Type}

/-- A single poll of a ready handle is pending on a budget draw that is not 0. -/
theorem ready_poll_can_pend [core.marker.Destruct T]
    (r : core.result.Result T commonware_runtime.Error) {w : World} (hd : w.draw.1 ≠ 0) :
    wp (Handle.poll_once (⟨Handle.readyFut r⟩ : Handle T))
      { ok := fun x w' => x = (none, ⟨Handle.readyFut r⟩) ∧ w' = w.draw.2 } w :=
  Handle.wp_poll_once_pends _ hd

/--
A pending poll leaves the handle as it was, so the next poll, with no yield between, checks
the budget again and can be pending again.
-/
theorem ready_poll_again_can_pend [core.marker.Destruct T]
    (r : core.result.Result T commonware_runtime.Error)
    {w : World} (hd : w.draw.1 ≠ 0) (hd' : w.draw.2.draw.1 ≠ 0) :
    wp (do
        let p ← Handle.poll_once (⟨Handle.readyFut r⟩ : Handle T)
        Handle.poll_once p.2)
      { ok := fun x _ => x.1 = none } w := by
  rw [wp_bind, Handle.wp_poll_once]
  refine ⟨fun _ => ?_, fun h0 => absurd h0 hd⟩
  simp only [Post.bind_ok]
  rw [Handle.wp_poll_once]
  exact ⟨fun _ => rfl, fun h0 => absurd h0 hd'⟩

/-- The await of a ready handle returns its result, or the process dies at the yield of the
budget check. It never panics or diverges. -/
theorem ready_await_returns [core.marker.Destruct T]
    (r : core.result.Result T commonware_runtime.Error) (w : World) :
    wp (Handle.await (⟨Handle.readyFut r⟩ : Handle T))
      { ok := fun x _ => x = r, crash := fun _ => True } w :=
  Handle.wp_await_ready_of (fun _ => rfl) (fun _ => trivial)

/-- A payload whose drop logs its id. -/
private structure Logged where
  id : Nat

private instance : core.marker.Destruct Logged := ⟨fun x => M.emit (.note "d" [x.id])⟩

/-- The trace of a run from the world whose oracle answers `tape` first, then 0, or `none`
when the run does not return. -/
private def traceOf {α : Type} (tape : List Nat) (m : M α) : Option (List Event) :=
  match m.run 40 (World.init tape) with
  | .ok _ w => some w.trace
  | _ => none

/-- `drop(Handle::ready(Ok(x)))`: the result drops at the drop of the handle. -/
theorem ready_dropped_drops_result :
    traceOf [] (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      Handle.drop h) = some [.note "d" [7]] := by rfl

/-- `let x = Handle::ready(Ok(x)).await`, then `drop(x)`: one drop, the caller's. -/
theorem ready_awaited_drops_once :
    traceOf [] (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let r ← Handle.await h
      core.mem.drop_glue r) = some [.note "d" [7]] := by rfl

/-- `(&mut h).now_or_never()` that returns the result, then `drop(h)` and `drop(x)`: the
handle left drops nothing, the result drops once. -/
theorem ready_polled_then_dropped :
    traceOf [] (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let (r, h') ← Handle.poll_once h
      Handle.drop h'
      match r with
      | some x => core.mem.drop_glue x
      | none => pure ()) = some [.note "d" [7]] := by rfl

/-- Whether a run from the world whose oracle answers 0 panics. -/
private def panicsAtZero {α : Type} (m : M α) : Bool :=
  match m.run 40 (World.init []) with
  | .panic => true
  | _ => false

/-- `(&mut h).now_or_never()` twice on a ready handle: the first returns the result, the second
panics. -/
theorem ready_polled_twice_panics :
    panicsAtZero (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let (_, h') ← Handle.poll_once h
      Handle.poll_once h') = true := by rfl

/-- Whether a run from the world whose oracle answers 0 is a poll that hands back a panic. -/
private def handsBackAtZero {α β : Type} (m : M (PollOut α × β)) : Bool :=
  match m.run 40 (World.init []) with
  | .ok (.Panicked, _) _ => true
  | _ => false

/-- The poll of the poll rule twice on a ready handle: `Ready`, then a panic, which the poll
hands back to the owner of the handle, and which code written with Rust's `Poll` raises. -/
theorem ready_poll_rule_twice_panics :
    handsBackAtZero (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let (_, h') ← Handle.poll h
      Handle.poll h') = true ∧
    panicsAtZero (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let (_, h') ← Handle.poll h
      Commonware.PollFn.toRust Handle.poll h') = true := ⟨by rfl, by rfl⟩

/-- An await of the handle that a ready `now_or_never` left panics. -/
theorem ready_polled_then_awaited_panics :
    panicsAtZero (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let (_, h') ← Handle.poll_once h
      Handle.await h') = true := by rfl

/-- A pending `now_or_never` at the budget draw of the handle, then `drop(h)`: the result
drops at the drop. -/
theorem ready_pending_poll_dropped :
    traceOf [1] (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let (r, h') ← Handle.poll_once h
      Handle.drop h'
      pure r.isSome) = some [.note "d" [7]] := by rfl

/-- A poll pending at the yield inside the receiver, then `drop(h)`: the result drops at the
drop. -/
theorem ready_yield_dropped :
    traceOf [0, 1] (do
      let h ← Handle.ready (T := Logged) (.Ok ⟨7⟩)
      let (r, h') ← Handle.poll_once h
      Handle.drop h'
      pure r.isSome) = some [.note "d" [7]] := by rfl

/-- `now_or_never` of a shared future whose future is ready can be None. -/
theorem shared_poll_can_pend {R : Type} (r : R) {w : World} (hd : w.draw.1 ≠ 0) :
    wp (futures_util.future.future.FutureExt.now_or_never'mut
        (⟨pure r⟩ : futures_util.future.future.shared.Shared (Future R)))
      { ok := fun x _ => x.1 = none } w := by
  show wp (sharedPollOnce ⟨pure r⟩) _ w
  rw [sharedPollOnce, coopPoll, bind_assoc, wp_bind, wp_draw]
  simp only [hd, ↓reduceIte, pure_bind, Post.bind_ok, wp_pure]

/--
Two clones of the shared future of a sync handle (`handle.boxed().shared()`), awaited with
any computation between: if both return, they return the same result. A run in which `m`
reaches undefined behaviour is not covered.
-/
theorem shared_copies_agree {α : Type} (g : Res Unit → core.result.Result T commonware_runtime.Error)
    (t : Nat) (m : M α) (w : World) :
    let c : futures_util.future.future.shared.Shared (Future _) :=
      ⟨Handle.await (Handle.ofTicket g t)⟩
    wpd (do
        let a ← futures_util.future.future.shared.Shared.await c
        let x ← m
        let b ← futures_util.future.future.shared.Shared.await c
        pure (a, x, b))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w :=
  Handle.await_then_await_agree g t m w

/--
Dropping the handle of a started sync cancels nothing: the sync request stays issued and
pending in the world, and completes later like any request.
-/
theorem dropped_sync_handle_goes_on (b : Blob) (w : World) :
    wp (do
        let _ ← Blob.start_sync b
        pure ())
      { ok := fun _ w' => ∃ p ∈ w'.pending, p.req = .sync b.id } w := by
  simp only [Blob.start_sync, Blob.startSyncTicket, bind_assoc, pure_bind]
  rw [wp_bind]
  show wp (M.lift (.op (.issue (.sync b.id)) .ret)) _ w
  rw [wp_op]
  simp only [World.exec, Post.bind_ok, wp_pure]
  exact ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl⟩

end Commonware.Std.HandleTests
