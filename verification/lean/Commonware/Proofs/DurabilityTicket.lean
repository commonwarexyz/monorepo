import Commonware.Proofs.Durability
import Commonware.Core.ExecLaws

/-!
# The barrier over a completion that waits on one request

`Durability.lean` states every fact relative to one poll of an arbitrary completion. This file
instantiates the completion with the shape a started blob sync has in the runtime model: a
future that waits for the request of one ticket and reads its reply.

```text
 ticketFuture t f   =   reply <- wait t, return (f reply)

 poll at world w    one scheduling draw: not 0 is not ready, the future is unchanged
                    after a 0 the oracle may complete pending requests: w1 = pollWorld w
                      t has no reply in w1    not ready, the future is unchanged
                      t has reply r in w1     ready with f r
```

So the hypotheses of `Durability.lean` are satisfiable, and for such a completion no method
of the barrier panics, crashes or diverges: `observe_ticket`. A sync that completed before
the call is not always seen by it (`observe_ticket_done_can_wait`): the receiver that every
backend hands out may answer pending on tokio's task budget.
-/

namespace Commonware.Proofs.Durability

open Commonware
open commonware_storage.journal.durability

/-- A completion that waits for the request of ticket `t` and reads its reply through `f`. -/
def ticketFuture (t : Nat) (f : Runtime.Reply → SyncResult) : Future SyncResult := do
  let reply ← M.wait t
  pure (f reply)

/-- The world a poll reads: the oracle may complete pending requests first. -/
def polledWorld (w : World) : World := w.background (fun _ => true) w.pending.length

/-- A reply that was already stored is still there when a poll reads the world. -/
theorem polledWorld_reply (w : World) (t : Nat) (r : Runtime.Reply)
    (h : w.reply? t = some r) : (polledWorld w).reply? t = some r :=
  World.reply?_background _ _ w t r h

/-- The reply a single poll of ticket `t` reads: none when the scheduling draw is not 0. -/
def pollReply (w : World) (t : Nat) : Option Runtime.Reply :=
  if w.draw.1 = 0 then (polledWorld w.draw.2).reply? t else none

/-- The world after a single poll of a ticket. -/
def pollWorld (w : World) : World := if w.draw.1 = 0 then polledWorld w.draw.2 else w.draw.2

/--
The reply `now_or_never` of the completion reads: none when the receiver's budget draw is
not 0, else the reply of the single poll after it.
-/
def observeReply (w : World) (t : Nat) : Option Runtime.Reply :=
  if w.draw.1 = 0 then pollReply w.draw.2 t else none

/-- The world after `now_or_never` of the completion. -/
def observeWorld (w : World) : World := if w.draw.1 = 0 then pollWorld w.draw.2 else w.draw.2

/-- Nothing recorded: the rest of a ticket future is the ticket future. -/
theorem after_nil_ticket (t : Nat) (f : Runtime.Reply → SyncResult) :
    (ticketFuture t f).after [] = ticketFuture t f :=
  M.ext fun _ => rfl

/-- The tree of one poll of a ticket future. It does not depend on the fuel. -/
theorem pollOnce_ticket (t : Nat) (f : Runtime.Reply → SyncResult) :
    M.pollOnce (ticketFuture t f) = M.lift (.op .draw fun d =>
      if d = 0 then
        .op (.poll t) fun r =>
          match r with
          | some reply =>
            .ret (some (f reply), M.unreachable)
          | none => .ret (none, ticketFuture t f)
      else .ret (none, ticketFuture t f)) := by
  apply M.ext
  intro n
  show (Prog.pollGo (Prog.op (.wait t) fun r => .ret (f r)) []).bind _ = _
  simp only [Prog.pollGo, Prog.bind_op, M.tree_lift, List.nil_append]
  congr 1
  funext d
  split
  · simp only [Prog.bind_op]
    congr 1
    funext r
    cases r with
    | none => simp only [Prog.bind_ret, M.pollRest_none, after_nil_ticket]
    | some reply => simp only [Prog.bind_ret, M.pollRest_some]
  · simp only [Prog.bind_ret, M.pollRest_none, after_nil_ticket]

/--
One poll of a ticket future returns at once. It is ready exactly when its scheduling draw is 0
and the request has a reply in the polled world, and then with `f` of that reply. It never
panics, crashes or diverges.
-/
theorem poll_ticket_result (t : Nat) (f : Runtime.Reply → SyncResult) (w : World) :
    (Future.poll (ticketFuture t f)).result w =
      match pollReply w t with
      | some reply =>
        .ok (some (f reply), M.unreachable) (pollWorld w)
      | none => .ok (none, ticketFuture t f) (pollWorld w) := by
  show (M.pollOnce (ticketFuture t f)).result w = _
  have hdraw : World.exec .draw w = .next w.draw.1 w.draw.2 := rfl
  rw [pollOnce_ticket, M.result_lift, Prog.run_op, hdraw]
  simp only [pollReply, pollWorld]
  by_cases hd : w.draw.1 = 0
  · have hexec : World.exec (.poll t) w.draw.2 =
        .next ((polledWorld w.draw.2).reply? t) (polledWorld w.draw.2) := rfl
    simp only [hd, ↓reduceIte, Prog.run_op, hexec]
    cases (polledWorld w.draw.2).reply? t <;> rfl
  · simp only [hd, ↓reduceIte]
    rfl

/--
`now_or_never` of a ticket completion: the budget draw, then one poll. A draw that is not 0
is not ready and leaves the future as it was.
-/
theorem coopPoll_ticket_result (t : Nat) (f : Runtime.Reply → SyncResult) (w : World) :
    (Std.coopPoll (ticketFuture t f)).result w =
      if w.draw.1 = 0 then (Future.poll (ticketFuture t f)).result w.draw.2
      else .ok (none, ticketFuture t f) w.draw.2 := by
  have hdraw : World.exec .draw w = .next w.draw.1 w.draw.2 := rfl
  have h0 : (M.draw).result w = .ok w.draw.1 w.draw.2 := by
    show (M.lift (.op .draw .ret)).result w = _
    rw [M.result_lift, Prog.run_op, hdraw]
    rfl
  rw [Std.coopPoll, M.result_bind, h0]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
  · simp only [hd, ↓reduceIte, M.result_pure]

/-- The barrier after it observed a ticket completion whose request has the given reply. -/
def afterTicket (s : Barrier) (b : U64) (f : Runtime.Reply → SyncResult) :
    Option Runtime.Reply → Barrier
  | none => s
  | some reply =>
    match f reply with
    | .Ok _ => ⟨maxU64 s.boundary b, none⟩
    | .Err _ => ⟨s.boundary, none⟩

/--
`observe` over a ticket completion always returns. The barrier changes exactly when the
request has completed: an Ok reply raises the boundary to at least the recorded one, an error
reply only clears the pending entry. While the request is pending nothing changes.
-/
theorem observe_ticket {s : Barrier} {b : U64} {t : Nat}
    {f : Runtime.Reply → SyncResult} (hp : s.pending = some (b, ⟨ticketFuture t f⟩))
    (w : World) :
    (Barrier.observe s).result w =
      .ok ((), afterTicket s b f (observeReply w t)) (observeWorld w) := by
  rw [observe_result, hp]
  simp only [coopPoll_ticket_result]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte, observeReply, observeWorld, poll_ticket_result]
    cases pollReply w.draw.2 t with
    | none =>
      obtain ⟨bd, pending⟩ := s
      simp only at hp
      subst hp
      rfl
    | some reply =>
      simp only [mapOk, afterPoll, afterTicket]
      cases f reply <;> rfl
  · simp only [hd, ↓reduceIte, observeReply, observeWorld]
    obtain ⟨bd, pending⟩ := s
    simp only at hp
    subst hp
    rfl

/-- `boundary` over a ticket completion always returns the boundary it leaves. -/
theorem boundary_ticket {s : Barrier} {b : U64} {t : Nat}
    {f : Runtime.Reply → SyncResult} (hp : s.pending = some (b, ⟨ticketFuture t f⟩))
    (w : World) :
    (Barrier.boundary' s).result w =
      .ok ((afterTicket s b f (observeReply w t)).boundary,
        afterTicket s b f (observeReply w t)) (observeWorld w) := by
  rw [boundary_result, observe_ticket hp]
  rfl

/-- `record` over a ticket completion always returns, with the new entry pending. -/
theorem record_ticket {s : Barrier} {b b' : U64}
    {t : Nat} {f : Runtime.Reply → SyncResult} (c' : Completion)
    (hp : s.pending = some (b, ⟨ticketFuture t f⟩)) (w : World) :
    (Barrier.record s b' c').result w =
      .ok ((), { afterTicket s b f (observeReply w t) with pending := some (b', c') })
        (observeWorld w) := by
  rw [record_result, observe_ticket hp]
  rfl

/--
A sync whose request completed with Ok before the call raises the boundary at this call when
the receiver's budget draw and the poll's scheduling draw are 0. With any other draw nothing changes
(`observe_ticket_done_can_wait`).
-/
theorem observe_ticket_done {s : Barrier} {b : U64}
    {t : Nat} {f : Runtime.Reply → SyncResult} {reply : Runtime.Reply} {ok : Unit}
    (hp : s.pending = some (b, ⟨ticketFuture t f⟩)) {w : World} (hd : w.draw.1 = 0)
    (hd' : w.draw.2.draw.1 = 0) (hreply : w.reply? t = some reply) (hok : f reply = .Ok ok) :
    (Barrier.observe s).result w = .ok ((), ⟨maxU64 s.boundary b, none⟩) (observeWorld w) := by
  have hr : observeReply w t = some reply := by
    simp only [observeReply, pollReply, hd, hd', ↓reduceIte]
    exact polledWorld_reply w.draw.2.draw.2 t reply hreply
  rw [observe_ticket hp, hr]
  simp only [afterTicket, hok]

/--
A single poll may miss a completed sync. In every world, whatever its request did, a
scheduling draw that is not 0 leaves the barrier as it was, its pending entry included: the
boundary is not raised although the sync is durable.
-/
theorem observe_ticket_done_can_wait {s : Barrier} {b : U64}
    {t : Nat} {f : Runtime.Reply → SyncResult} (hp : s.pending = some (b, ⟨ticketFuture t f⟩))
    {w : World} (hd : w.draw.1 ≠ 0) :
    (Barrier.observe s).result w = .ok ((), s) w.draw.2 := by
  have hr : observeReply w t = none := by simp only [observeReply, hd, ↓reduceIte]
  have hw : observeWorld w = w.draw.2 := by simp only [observeWorld, hd, ↓reduceIte]
  rw [observe_ticket hp, hr, hw]
  rfl

/-- A sync whose request completed with an error never raises the boundary. -/
theorem observe_ticket_failed {s : Barrier} {b : U64}
    {t : Nat} {f : Runtime.Reply → SyncResult} {reply : Runtime.Reply}
    {e : commonware_runtime.Error} (hp : s.pending = some (b, ⟨ticketFuture t f⟩)) {w : World}
    (hd : w.draw.1 = 0) (hd' : w.draw.2.draw.1 = 0) (hreply : w.reply? t = some reply)
    (herr : f reply = .Err e) :
    (Barrier.observe s).result w = .ok ((), ⟨s.boundary, none⟩) (observeWorld w) := by
  have hr : observeReply w t = some reply := by
    simp only [observeReply, pollReply, hd, hd', ↓reduceIte]
    exact polledWorld_reply w.draw.2.draw.2 t reply hreply
  rw [observe_ticket hp, hr]
  simp only [afterTicket, herr]

/-- A poll that reads no reply of the sync changes nothing. -/
theorem observe_ticket_pending {s : Barrier} {b : U64}
    {t : Nat} {f : Runtime.Reply → SyncResult} (hp : s.pending = some (b, ⟨ticketFuture t f⟩))
    {w : World} (hnone : observeReply w t = none) :
    (Barrier.observe s).result w = .ok ((), s) (observeWorld w) := by
  rw [observe_ticket hp, hnone]
  rfl

end Commonware.Proofs.Durability
