import Commonware.Std.Handle
import Commonware.Core.TicketLaws

/-!
# Laws of the `Handle` model

What proofs about extracted code may use of `commonware_runtime::Handle`. Every law is a
theorem about the definitions of `Std/Handle.lean`.

```text
 fut_mk, mk_fut                a handle carries its future, and nothing else
 await_eq, boxed_eq             awaiting a handle runs the future it holds, and boxing it
                               gives the future that awaits it
 wp_poll_once, wp_poll_once_pends
                               a single poll checks the task budget first: a draw that is not
                               0 is pending with the same handle, whatever the result
 ready_eq, wp_await_ready,     a ready handle is built without effect. Its await takes the
 wp_await_ready_of             budget check, which can yield once, and returns the result in a
                               world that differs only in the oracle position
 ticketOnly_ready              a ready handle whose result drops without effect reads nothing
 TicketOnly, wpd_await_ticketOnly, wpd_poll_once_ticketOnly
                               a handle made of ticket reads issues nothing and changes no
                               stored reply, when awaited and when polled
 ofTicket, await_then_await_agree, poll_then_await_agree
                               the handle of one ticket: every await and every ready poll, by
                               any copy and at any later time, returns the one stored reply
 spent, wp_poll_spent, wp_pollFut_spent, wp_await_spent, poll_then_await_rest_pending
                               a poll that returned the output leaves the spent handle: its
                               next poll or await panics, as Rust's does
```

The ticket laws and the laws with any computation in between are `wpd` facts: they hold where
the code has a meaning, and a `wp` fact of the same code rules undefined behaviour out.

Copies agree for the handle of one ticket, not for every ticket future: a future that polls or
races tickets returns what it finds at the time it runs. Inside a join or a select use
`keeps_await_ofTicket_of_reply` with `M.Keeps.join` and `M.Keeps.select`.
-/

namespace commonware_runtime.utils.handle.Handle

open Commonware Commonware.Runtime

variable {T α : Type}

/--
`now_or_never` of a future behind a tokio receiver: a budget draw that is not 0 is pending
with the future as it was, a draw of 0 polls it.
-/
theorem _root_.Commonware.Std.wp_coopPoll {R : Type} (f : Future R)
    (Q : Post (Option R × Future R)) (w : World) :
    wp (Std.coopPoll f) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, f) w.draw.2) ∧
        (w.draw.1 = 0 → wp (Future.poll f) Q w.draw.2)) := by
  rw [Std.coopPoll, wp_bind, wp_draw]
  by_cases hd : w.draw.1 = 0 <;> simp [hd, Post.bind_ok, wp_pure]


/-! ## A handle carries its future -/

/-- The handle built from a future gives that future back. -/
theorem fut_mk (f : Future (core.result.Result T commonware_runtime.Error)) :
    (Handle.mk f).fut = f := rfl

/-- A handle is the handle of its future: it carries nothing else. -/
theorem mk_fut (h : Handle T) : Handle.mk h.fut = h := rfl

/-! ## What each operation is -/

/-- `Handle::from_future` has no effect. It returns the handle that holds the future. -/
@[simp, wp_simps] theorem from_future_eq
    (f : Future (core.result.Result T commonware_runtime.Error)) :
    from_future f = pure ⟨f⟩ := rfl

/-- `Handle::ready` has no effect. It returns the handle of the receiver that holds the
result. -/
@[simp, wp_simps] theorem ready_eq [core.marker.Destruct T]
    (r : core.result.Result T commonware_runtime.Error) :
    ready r = pure ⟨readyFut r⟩ := rfl

/-- Awaiting a handle runs the future it holds. -/
theorem await_eq (h : Handle T) : await h = Future.await h.fut := rfl

/-- Awaiting the handle of a future runs that future. -/
@[simp, wp_simps] theorem await_mk (f : Future (core.result.Result T commonware_runtime.Error)) :
    await ⟨f⟩ = f := rfl

/-- One poll of the completion. A ready poll leaves the spent handle, a pending one the handle
of the rest of the future. -/
theorem pollFut_eq (h : Handle T) :
    pollFut h = (do
      let x ← Future.poll h.fut
      match x.1 with
      | some r => pure (some r, spent)
      | none => pure (none, ⟨x.2⟩)) := rfl

/-- One poll of a handle as the poll rule writes it: one poll of its completion. A ready poll
leaves the spent handle, a pending one the handle of the rest of the future. -/
theorem poll_eq (h : Handle T) :
    poll h = (do
      let x ← Future.branchPoll h.fut
      match x.1 with
      | .Ready r => pure (.Ready r, spent)
      | .Pending => pure (.Pending, ⟨x.2⟩)
      | .Panicked => pure (.Panicked, spent)) := rfl

/-- One poll of a handle: the budget draw, then one poll of its completion. -/
theorem poll_once_eq (h : Handle T) :
    poll_once h = (do
      let d ← M.draw
      if d = 0 then pollFut h else pure (none, h)) := rfl

/--
A single poll of any handle. A budget draw that is not 0 is pending with the same handle,
whatever the completion holds. A draw of 0 polls the completion.
-/
theorem wp_poll_once (h : Handle T)
    (Q : Post (Option (core.result.Result T commonware_runtime.Error) × Handle T)) (w : World) :
    wp (poll_once h) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, h) w.draw.2) ∧ (w.draw.1 = 0 → wp (pollFut h) Q w.draw.2)) := by
  rw [poll_once_eq, wp_bind, wp_draw]
  by_cases hd : w.draw.1 = 0 <;> simp [hd, Post.bind_ok, wp_pure]

/-- A single poll may be pending although the result is there: a budget draw that is not 0. -/
theorem wp_poll_once_pends (h : Handle T) {w : World} (hd : w.draw.1 ≠ 0) :
    wp (poll_once h) { ok := fun x w' => x = (none, h) ∧ w' = w.draw.2 } w := by
  rw [wp_poll_once]
  exact ⟨fun _ => ⟨rfl, rfl⟩, fun h0 => absurd h0 hd⟩

/-! ## A spent handle

A poll that returned the output leaves the spent handle. Rust's next poll of it polls an
emptied oneshot receiver and panics. Every poll and await of it panics in the model, and its
drop runs nothing (`Std/HandleDrop.lean`, `drop_spent`).
-/

/-- A poll of the spent handle, as the poll rule writes it, panics: it hands the panic back
with the spent handle, whose drop runs nothing. -/
@[simp, wp_simps] theorem wp_poll_spent
    (Q : Post (PollOut (core.result.Result T commonware_runtime.Error) × Handle T))
    (w : World) : wp (poll (spent : Handle T)) Q w = Q.ok (.Panicked, spent) w := by
  have h : M.catchPanic (M.pollOnce (M.unreachable : Future (core.result.Result T
      commonware_runtime.Error))) = pure none := M.ext fun _ => rfl
  simp only [poll_eq, spent, Future.branchPoll, Commonware.Future.taken, h, pure_bind, wp_pure]

/-- A poll of the completion of the spent handle panics. -/
@[simp, wp_simps] theorem wp_pollFut_spent
    (Q : Post (Option (core.result.Result T commonware_runtime.Error) × Handle T)) (w : World) :
    wp (pollFut (spent : Handle T)) Q w = Q.panic := by
  simp only [pollFut_eq, spent, wp_bind]
  exact wp_poll_unreachable _

/-- An await of the spent handle panics. -/
@[simp, wp_simps] theorem wp_await_spent (Q : Post (core.result.Result T commonware_runtime.Error))
    (w : World) : wp (await (spent : Handle T)) Q w = Q.panic := by
  simp only [await_eq, spent, Commonware.Future.taken, Future.await, wp_unreachable]

/-- `FutureExt::boxed` of a handle has no effect. It returns the future that awaits it. -/
@[simp, wp_simps] theorem boxed_eq (h : Handle T) :
    futures_util.future.future.FutureExt.boxed h = pure (await h) := rfl

/-! ## Ready handles -/

/-- `Handle::ready` followed by an await is the await of the receiver that holds the result. -/
theorem ready_await [core.marker.Destruct T] (r : core.result.Result T commonware_runtime.Error) :
    (do
      let h ← ready r
      await h) = readyFut r := rfl

/-- `Handle::from_future` followed by an await is the future. -/
theorem from_future_await (f : Future (core.result.Result T commonware_runtime.Error)) :
    (do
      let h ← from_future f
      await h) = f := by
  rw [from_future_eq, pure_bind, await_mk]

/-- The budget check of a receiver: a draw of 0 goes on, any other draw yields once, where
the process can die. -/
theorem wp_coopYield (Q : Post Unit) (w : World) :
    wp coopYield Q w =
      if w.draw.1 = 0 then Q.ok () w.draw.2
      else if w.draw.2.draw.1 = 1 then Q.crash w.draw.2.draw.2 else Q.ok () w.draw.2.draw.2 := by
  rw [coopYield, wp_bind, wp_draw]
  by_cases hd : w.draw.1 = 0 <;> simp [hd, Post.bind_ok, wp_pure, wp_yield]

/--
Awaiting a ready handle: the budget check, then the result. A draw of 0 returns it at once.
Any other draw yields once, where the process can die. Nothing else changes.
-/
theorem wp_await_ready [core.marker.Destruct T] (r : core.result.Result T commonware_runtime.Error)
    (Q : Post (core.result.Result T commonware_runtime.Error)) (w : World) :
    wp (await ⟨readyFut r⟩) Q w =
      if w.draw.1 = 0 then Q.ok r w.draw.2
      else if w.draw.2.draw.1 = 1 then Q.crash w.draw.2.draw.2 else Q.ok r w.draw.2.draw.2 := by
  rw [await_mk, readyFut, wp_onDrop, wp_bind, wp_withDrop, wp_coopYield]
  by_cases hd : w.draw.1 = 0 <;> simp [hd, Post.bind_ok, wp_pure]

/--
Awaiting a ready handle returns its result, or the process dies at the yield of the budget
check. Every world it can leave differs from the start in the oracle position only.
-/
theorem wp_await_ready_of [core.marker.Destruct T]
    {r : core.result.Result T commonware_runtime.Error}
    {Q : Post (core.result.Result T commonware_runtime.Error)} {w : World}
    (hok : ∀ n, Q.ok r (w.skip n)) (hcrash : ∀ n, Q.crash (w.skip n)) :
    wp (await ⟨readyFut r⟩) Q w := by
  rw [wp_await_ready]
  split
  · exact hok 1
  · split
    · exact hcrash 2
    · exact hok 2

/-- An invariant that a scheduling draw keeps holds after any number of oracle answers. -/
theorem _root_.World.Stable.skip {A : Eff → Prop} {S : World → Prop} (h : World.Stable A S)
    (hd : A .draw) {w : World} (hw : S w) : ∀ n, S (w.skip n)
  | 0 => hw
  | n + 1 => h.draw hd (World.Stable.skip h hd hw n)

/--
Awaiting a ready handle keeps every invariant that a scheduling draw keeps. The result is
returned, or the process dies at the yield of the budget check, in a world where the invariant
holds and only the oracle position moved.
-/
theorem wp_await_ready_stable [core.marker.Destruct T]
    {r : core.result.Result T commonware_runtime.Error}
    {Q : Post (core.result.Result T commonware_runtime.Error)} {w : World}
    {A : Eff → Prop} {S : World → Prop} (hS : World.Stable A S) (hd : A .draw) (hw : S w)
    (hok : ∀ n, S (w.skip n) → Q.ok r (w.skip n))
    (hcrash : ∀ n, S (w.skip n) → Q.crash (w.skip n)) :
    wp (await ⟨readyFut r⟩) Q w :=
  wp_await_ready_of (fun n => hok n (hS.skip hd hw n)) (fun n => hcrash n (hS.skip hd hw n))

/-! ## Handles made of ticket reads -/

/--
The completion of the handle is made of ticket reads only: waits and polls of tickets of
requests that were issued before, scheduling draws and pure code. The extractor admits no
other future as the argument of `Handle::from_future`.
-/
def TicketOnly (h : Handle T) : Prop := h.fut.TicketOnly

/-- The handle of a future is a ticket handle exactly when the future is a ticket future. -/
theorem ticketOnly_mk {f : Future (core.result.Result T commonware_runtime.Error)} :
    (Handle.mk f).TicketOnly ↔ f.TicketOnly := Iff.rfl

/-- A ready handle whose result drops without effect is a ticket handle: its completion takes
the budget check and reads nothing. -/
theorem ticketOnly_ready [core.marker.Destruct T] [Commonware.Std.QuietDrop T]
    (r : core.result.Result T commonware_runtime.Error) :
    (Handle.mk (readyFut r)).TicketOnly := by
  have hd : (core.mem.drop_glue r).TicketOnly := by
    rw [Commonware.Std.QuietDrop.drop_eq]; exact M.ticketOnly_pure ()
  have hy : coopYield.TicketOnly :=
    M.ticketOnly_draw.bind fun _ =>
      M.ticketOnly_ite _ (M.ticketOnly_pure ()) (M.within_yield trivial)
  exact M.within_onDrop hd ((M.within_withDrop hd hy).bind fun _ => M.ticketOnly_pure _)

/-- The await of a ticket handle is a ticket future. -/
theorem TicketOnly.await {h : Handle T} (hh : h.TicketOnly) : (await h).TicketOnly := hh

/-- One poll of the completion of a ticket handle is a ticket future. -/
theorem TicketOnly.pollFut {h : Handle T} (hh : h.TicketOnly) : (pollFut h).TicketOnly :=
  (M.TicketOnly.poll hh).bind fun x => by
    obtain ⟨r, rest⟩ := x
    cases r <;> exact M.ticketOnly_pure _

/-- One poll of a ticket handle is a ticket future. -/
theorem TicketOnly.poll_once {h : Handle T} (hh : h.TicketOnly) : (poll_once h).TicketOnly :=
  M.ticketOnly_draw.bind fun _ => M.ticketOnly_ite _ hh.pollFut (M.ticketOnly_pure _)

/--
Awaiting a ticket handle issues nothing. In every world it can leave, at its return and at a
crash, the next ticket and the issued tickets are those of the start, and every reply that
was stored is still stored (`World.Settles`). Where the await has a meaning.
-/
theorem wpd_await_ticketOnly {h : Handle T} (hh : h.TicketOnly) (w : World) :
    wpd (await h) { ok := fun _ w' => w.Settles w', panic := True,
                    crash := fun w' => w.Settles w', div := True } w :=
  wpd_ticketOnly hh w

/-- The future that a poll of a ticket future returns is a ticket future. -/
theorem wpd_poll_rest_ticketOnly {f : Future α} (hf : f.TicketOnly) (w : World) :
    wpd (Future.poll f) { ok := fun x _ => x.2.TicketOnly, panic := True,
                          crash := fun _ => True, div := True } w :=
  wpd_poll_after (fun _ _ => M.ticketOnly_unreachable) (fun path _ => hf.after path) trivial
    (fun _ => trivial) trivial

/--
A poll of the completion of a ticket handle issues nothing, and the handle it returns is a
ticket handle again. Where the poll has a meaning.
-/
theorem wpd_pollFut_ticketOnly {h : Handle T} (hh : h.TicketOnly) (w : World) :
    wpd (pollFut h) { ok := fun x w' => x.2.TicketOnly ∧ w.Settles w', panic := True,
                      crash := fun w' => w.Settles w', div := True } w := by
  rw [pollFut_eq, wpd_bind]
  have h₁ := wpd_poll_rest_ticketOnly hh w
  have h₂ := wpd_ticketOnly (M.TicketOnly.poll hh) w
  intro hne
  have h₁ := h₁ hne
  have h₂ := h₂ hne
  revert h₁ h₂
  cases (Future.poll h.fut).result w with
  | ok x w' =>
    obtain ⟨r, rest⟩ := x
    cases r with
    | some a => exact fun _ h₂ => (wpd_pure _).mpr ⟨M.ticketOnly_unreachable, h₂⟩
    | none => exact fun h₁ h₂ => (wpd_pure _).mpr ⟨h₁, h₂⟩
  | crash w' => exact fun _ h₂ => h₂
  | _ => exact fun h₁ _ => h₁

/--
A poll of a ticket handle issues nothing, like its await, and the handle it returns is a
ticket handle again. Where the poll has a meaning.
-/
theorem wpd_poll_once_ticketOnly {h : Handle T} (hh : h.TicketOnly) (w : World) :
    wpd (poll_once h) { ok := fun x w' => x.2.TicketOnly ∧ w.Settles w', panic := True,
                        crash := fun w' => w.Settles w', div := True } w := by
  have h₁ : wpd (poll_once h)
      { ok := fun x _ => x.2.TicketOnly, panic := True, crash := fun _ => True,
        div := True } w := by
    rw [poll_once_eq, wpd_bind]
    apply wpd_of_wp
    rw [wp_draw]
    show wpd (if w.draw.1 = 0 then pollFut h else pure (none, h)) _ w.draw.2
    split
    · exact wpd_mono (wpd_pollFut_ticketOnly hh w.draw.2) (fun _ _ hx => hx.1) id
        (fun _ _ => trivial) id
    · exact (wpd_pure _).mpr hh
  exact wpd_mono (wpd_and h₁ (wpd_ticketOnly hh.poll_once w)) (fun _ _ hx => hx)
    (fun _ => trivial) (fun _ hx => hx.2) (fun _ => trivial)

/-! ## The handle of one ticket -/

/--
The handle of the ticket `t` of a request with a unit reply, the reply converted by `g`.
A started sync returns one. `Blob::start_sync`: "Awaiting that handle waits for the same
durability guarantee as `Blob::sync`."
-/
def ofTicket (g : Res Unit → core.result.Result T commonware_runtime.Error) (t : Nat) :
    Handle T :=
  ⟨do
    let r ← awaitUnit t
    pure (g r)⟩

variable {w : World} {t : Nat} (g : Res Unit → core.result.Result T commonware_runtime.Error)

theorem ofTicket_ticketOnly (t : Nat) : (ofTicket g t).TicketOnly :=
  (M.ticketOnly_awaitUnit t).bind fun _ => M.ticketOnly_pure _

/-- Awaiting the handle of a ticket awaits the ticket and converts the reply. -/
theorem await_ofTicket (t : Nat) :
    await (ofTicket g t) = (do
      let r ← awaitUnit t
      pure (g r)) := rfl

/--
An await of the handle of a completed ticket, by any owner of a copy: it returns the stored
reply, or the process dies at it. It never panics and never hangs.
-/
theorem wp_await_ofTicket_of_reply {r : Res Unit} (h : w.reply? t = some (.unit r))
    (hr : r ≠ .Err .invalidHandle) (Q : Post (core.result.Result T commonware_runtime.Error)) :
    wp (await (ofTicket g t)) Q w = match w.exec (.wait t) with
      | .next _ w' => Q.ok (g r) w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  rw [await_ofTicket, wp_bind, wp_awaitUnit_of_reply h hr]
  cases w.exec (.wait t) <;> simp

/--
One poll of the completion of the handle of a ticket, past the handle's budget draw. The
ticket's wait in a poll draws once more: not 0 is pending with the same handle whatever the
ticket holds. After a 0 the oracle completes pending requests as at every poll. Then:

```text
 no reply of t          (none, the same handle)            the handle is still pending
 reply unit r           (some (g r), the spent handle)     r is the one stored reply of t
 reply invalidHandle    panic
 reply of another kind  panic
```
-/
theorem wp_pollFut_ofTicket (t : Nat)
    (Q : Post (Option (core.result.Result T commonware_runtime.Error) × Handle T)) :
    wp (pollFut (ofTicket g t)) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, ofTicket g t) w.draw.2) ∧
        (w.draw.1 = 0 →
          (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t = none →
            Q.ok (none, ofTicket g t) (w.draw.2.background
              (fun _ => true) w.draw.2.pending.length)) ∧
        (∀ r, w.draw.1 = 0 →
          (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t = some (.unit r) →
          r ≠ .Err .invalidHandle →
            Q.ok (some (g r), spent) (w.draw.2.background
              (fun _ => true) w.draw.2.pending.length)) ∧
        (∀ reply, w.draw.1 = 0 →
          (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t = some reply →
          (∀ r, reply = .unit r → r = .Err .invalidHandle) → Q.panic)) := by
  rw [pollFut_eq, wp_bind]
  show wp (Future.poll (awaitUnit t >>= fun r => pure (g r))) _ w = _
  rw [wp_poll_awaitUnit_bind]
  simp only [wp_poll_pure, Post.bind_ok, wp_pure]
  rfl

/--
One poll of the handle of a ticket: the handle's budget draw, then the poll of its completion
(`wp_pollFut_ofTicket`). Every draw that is not 0 is pending with the same handle.
-/
theorem wp_poll_once_ofTicket (t : Nat)
    (Q : Post (Option (core.result.Result T commonware_runtime.Error) × Handle T)) :
    wp (poll_once (ofTicket g t)) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, ofTicket g t) w.draw.2) ∧
        (w.draw.1 = 0 → wp (pollFut (ofTicket g t)) Q w.draw.2)) :=
  wp_poll_once _ Q w

/-! ## Copies of the handle of one ticket agree -/

/--
Two awaits of the handle of one ticket, by any two copies, with any computation in between.
If both return, they return the same result. `m` may run other tasks, issue requests and
complete them in any order. A run in which `m` reaches undefined behaviour is not covered.
-/
theorem await_then_await_agree (t : Nat) (m : M α) (w : World) :
    wpd (do
        let a ← await (ofTicket g t)
        let x ← m
        let b ← await (ofTicket g t)
        pure (a, x, b))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w := by
  simp only [await_ofTicket, bind_assoc, pure_bind]
  rw [wpd_bind]
  refine wpd_mono (wpd_of_wp (wp_awaitUnit_stores t w)) ?_ id (fun _ h => h) id
  rintro a w1 ⟨hrep, hne⟩
  dsimp only
  rw [wpd_bind]
  refine wpd_mono (wpd_within (World.reply_stable t (.unit a)) (M.within_true m) hrep) ?_ id
    (fun _ _ => trivial) id
  intro x w2 hrep2
  apply wpd_of_wp
  simp only [wp_bind]
  rw [wp_awaitUnit_of_reply hrep2 hne]
  cases w2.exec (.wait t) <;> simp

/--
A poll of the handle by one copy and a later await by another, with any computation in
between. If the poll was ready, the await returns the result the poll returned. A run in which
`m` reaches undefined behaviour is not covered.
-/
theorem poll_then_await_agree (t : Nat) (m : M α) (w : World) :
    wpd (do
        let p ← poll_once (ofTicket g t)
        let x ← m
        let b ← await (ofTicket g t)
        pure (p.1, x, b))
      { ok := fun y _ => ∀ r, y.1 = some r → y.2.2 = r, panic := True,
        crash := fun _ => True, div := True } w := by
  rw [wpd_bind]
  apply wpd_of_wp
  rw [wp_poll_once_ofTicket]
  refine ⟨fun _ => ?p0, fun _ => ?_⟩
  case p0 =>
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun x w2 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun b w3 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_pure]
    exact fun _ h => nomatch h
  rw [wp_pollFut_ofTicket]
  refine ⟨fun _ => ?p1, fun _ _ => ?p2, fun r _ hrep hne => ?ready, fun _ _ _ _ => trivial⟩
  case ready =>
    dsimp only
    rw [wpd_bind]
    refine wpd_mono (wpd_within (World.reply_stable t (.unit r)) (M.within_true m) hrep) ?_ id
      (fun _ _ => trivial) id
    intro x w2 hrep2
    apply wpd_of_wp
    simp only [wp_bind]
    rw [wp_await_ofTicket_of_reply g hrep2 hne]
    cases w2.exec (.wait t) <;> simp
  all_goals
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun x w2 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun b w3 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_pure]
    exact fun _ h => nomatch h

/--
A poll of the handle and a later await of the handle the poll returned, as code that polls
`&mut handle` and awaits it afterwards. A ready poll leaves the spent handle, whose await
panics as Rust's does, so a run that returns had a pending poll. A run in which `m` reaches
undefined behaviour is not covered.
-/
theorem poll_then_await_rest_pending (t : Nat) (m : M α) (w : World) :
    wpd (do
        let p ← poll_once (ofTicket g t)
        let x ← m
        let b ← await p.2
        pure (p.1, x, b))
      { ok := fun y _ => y.1 = none, panic := True, crash := fun _ => True, div := True } w := by
  rw [wpd_bind]
  apply wpd_of_wp
  rw [wp_poll_once_ofTicket]
  refine ⟨fun _ => ?p0, fun _ => ?_⟩
  case p0 =>
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun x w2 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun b w3 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_pure]
  rw [wp_pollFut_ofTicket]
  refine ⟨fun _ => ?p1, fun _ _ => ?p2, fun r _ _ _ => ?ready, fun _ _ _ _ => trivial⟩
  case ready =>
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun x w2 => ?_) trivial (fun _ => trivial) trivial
    apply wpd_of_wp
    simp
  all_goals
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun x w2 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun b w3 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_pure]

/--
A copy of the handle inside any interleaving. Under an invariant `S` that all effects keep
and that says the ticket has the stored unit reply `r`, an await of the handle keeps `S`,
returns the converted reply and does not panic. Use it with `M.Keeps.join` and
`M.Keeps.select`.
-/
theorem keeps_await_ofTicket_of_reply {S : World → Prop}
    (hS : World.Stable (fun _ => True) S) (t : Nat) (r : Res Unit)
    (hr : r ≠ .Err .invalidHandle) (hreply : ∀ w, S w → w.reply? t = some (.unit r)) :
    (await (ofTicket g t)).Keeps S (fun x => x = g r) False :=
  (keeps_awaitUnit_of_reply hS t r hr hreply).bind fun _ ha => M.keeps_pure _ (by rw [ha])

end commonware_runtime.utils.handle.Handle
