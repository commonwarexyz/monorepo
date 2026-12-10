import Commonware.Glue.Perform
import Commonware.Core.TicketLaws

/-!
# The wait on the one pending ticket

A started sync issues one request and returns without awaiting it. Until its ticket is
awaited, that request is the only one pending.

```text
 pending = [t]  --wait t, answer d-->
     d = 1      crash at w.skip 1             the request is still in flight
     d = 0      reply and disk of Disk.complete with no injected failure
     d = c + 2  reply and disk of Disk.complete with injected failure c
                the world is afterWait w t, nothing is pending

 pending = [], reply of t stored  --wait t, answer d-->
     d = 1      crash at w.skip 1
     otherwise  the stored reply at w.skip 1
```

`wp_wait_single_bind` and `wp_wait_stored_bind` are these pictures as equations. They are the
rules of a component that holds one started request, as `wp_issue_wait_bind` of
`Glue/Perform.lean` is the rule of a component that awaits each request at once.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- The completion of the one pending request when its ticket is awaited. -/
def soleCompletion (w : World) (r : Request) (m : Nat) : Reply × Disk × Nat :=
  w.disk.complete r m (World.fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)

/-- The world after the wait on the one pending ticket. -/
def afterWait (w : World) (t : Nat) (r : Request) (m : Nat) : World :=
  { w with
    disk := (soleCompletion w r m).2.1
    pending := []
    done := w.done ++ [(t, (soleCompletion w r m).1)]
    pos := w.pos + 1 + (soleCompletion w r m).2.2
    trace := w.trace ++ [.done t r (soleCompletion w r m).1.isOk] }

@[simp] theorem afterWait_disk (w : World) (t : Nat) (r : Request) (m : Nat) :
    (afterWait w t r m).disk = (soleCompletion w r m).2.1 := rfl
@[simp] theorem afterWait_pending (w : World) (t : Nat) (r : Request) (m : Nat) :
    (afterWait w t r m).pending = [] := rfl
@[simp] theorem skip_disk (w : World) (n : Nat) : (w.skip n).disk = w.disk := rfl
@[simp] theorem skip_pending (w : World) (n : Nat) : (w.skip n).pending = w.pending := rfl
@[simp] theorem skip_reply (w : World) (n t : Nat) : (w.skip n).reply? t = w.reply? t := rfl

theorem Fresh.skip {w : World} (h : w.Fresh) (n : Nat) : (w.skip n).Fresh :=
  ⟨h.done, h.pending⟩

/-- The wait on the one pending ticket: one answer decides crash or completion. -/
theorem exec_wait_single {w : World} {t m : Nat} {r : Request} (hp : w.pending = [⟨t, r, m⟩])
    (hn : w.reply? t = none) :
    w.exec (.wait t) =
      if w.tape w.pos = 1 then .crash (w.skip 1)
      else .next (soleCompletion w r m).1 (afterWait w t r m) := by
  have hb : w.background (fun p => p.ticket != t) w.pending.length = w :=
    World.background_of_all_false _ (by simp [hp])
  simp only [World.exec, hb]
  have hd1 : w.draw.1 = w.tape w.pos := rfl
  have hp2 : w.draw.2.pending = [⟨t, r, m⟩] := hp
  have hn2 : w.draw.2.reply? t = none := hn
  by_cases hd : w.tape w.pos = 1
  · simp only [hd1, hd, ite_true]
    rfl
  · simp only [hd1, hd, ite_false]
    rw [World.completeTicket_single _ hp2]
    split
    · rename_i reply hreply
      rw [World.reply?_of_done (w := w.draw.2) rfl hn2] at hreply
      cases hreply
      simp [afterWait, soleCompletion, World.fateOf, World.draw, Nat.add_assoc]
    · rename_i hnone
      rw [World.reply?_of_done (w := w.draw.2) rfl hn2] at hnone
      cases hnone

/--
The await of the one pending ticket. One answer decides whether the process dies with the
request still in flight or the request completes with nothing else in flight, and `f`
continues on its reply.
-/
theorem wp_wait_single_bind {α : Type} {w : World} {t m : Nat} {r : Request}
    (hp : w.pending = [⟨t, r, m⟩]) (hn : w.reply? t = none) (f : Reply → M α) (Q : Post α) :
    wp (do let reply ← M.wait t; f reply) Q w =
      if w.tape w.pos = 1 then Q.crash (w.skip 1)
      else wp (f (soleCompletion w r m).1) Q (afterWait w t r m) := by
  rw [wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w = _
  rw [wp_op, exec_wait_single hp hn]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true]; rfl
  · simp only [hd, ite_false]; rfl

/-- The wait on a ticket whose reply is stored, with nothing pending: one answer is
consumed, and the process dies at it or the stored reply is returned. -/
theorem exec_wait_stored {w : World} {t : Nat} {x : Reply} (hp : w.pending = [])
    (hr : w.reply? t = some x) :
    w.exec (.wait t) = if w.tape w.pos = 1 then .crash (w.skip 1) else .next x (w.skip 1) := by
  have hb : w.background (fun p => p.ticket != t) w.pending.length = w :=
    World.background_of_all_false _ (by simp [hp])
  rw [World.exec_wait_done hr (by simp [hp]), hb]
  rfl

/-- The await of a ticket whose reply is stored, with nothing pending. -/
theorem wp_wait_stored_bind {α : Type} {w : World} {t : Nat} {x : Reply} (hp : w.pending = [])
    (hr : w.reply? t = some x) (f : Reply → M α) (Q : Post α) :
    wp (do let reply ← M.wait t; f reply) Q w =
      if w.tape w.pos = 1 then Q.crash (w.skip 1) else wp (f x) Q (w.skip 1) := by
  rw [wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w = _
  rw [wp_op, exec_wait_stored hp hr]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true]; rfl
  · simp only [hd, ite_false]; rfl

/-- The world after the wait is fresh. -/
theorem Fresh.afterWait {w : World} (hf : w.Fresh) {t m : Nat} {r : Request}
    (hp : w.pending = [⟨t, r, m⟩]) : (afterWait w t r m).Fresh := by
  refine ⟨?_, fun p hp' => by simp at hp'⟩
  intro x hx
  simp only [Glue.afterWait, List.mem_append, List.mem_singleton] at hx
  rcases hx with hx | rfl
  · exact hf.done x hx
  · exact hf.pending ⟨t, r, m⟩ (by simp [hp])

/-- The reply of the awaited ticket is stored in the world after the wait. -/
theorem afterWait_reply {w : World} {t m : Nat} {r : Request} (hn : w.reply? t = none) :
    (afterWait w t r m).reply? t = some (soleCompletion w r m).1 :=
  World.reply?_of_done (w := w) rfl hn

end Commonware.Glue
