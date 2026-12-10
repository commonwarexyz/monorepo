import Commonware.Glue.Fresh
import Commonware.Runtime.WorldCrashLaws

/-!
# One storage request on an idle world

A world is idle when no request is pending. Code that awaits every request right after it
issued it only ever issues in idle worlds, and leaves an idle world again.

```text
 idle w  --issue r-->  pending = [r]  --wait, answer d-->
     d = 1      Outcome.crash (w.cutAt r)        r is in flight at the cut
     d = 0      reply and disk of Disk.complete r with no injected failure
     d = c + 2  reply and disk of Disk.complete r with injected failure c
                the world is w.after r, idle again
```

`wp_issue_wait` is that picture as an equation. The completion consumes the answers after
`d`, and nothing is in flight next to it, so the laws of `Runtime/BlobLaws.lean` and
`Runtime/StorageLaws.lean` apply with `inflight = []`.
-/

namespace World

open Commonware Commonware.Runtime

/-- The fate that answer `d` of a wait gives the awaited request. -/
def fateOf (d : Nat) : Option Nat := if d = 0 then none else some (d - 2)

/-- The world when the process dies at the wait of `r`: issued, in flight, one answer used. -/
def cutAt (w : World) (r : Request) : World :=
  { w with
    pending := w.pending ++ [⟨w.next, r, w.disk.mark r⟩]
    next := w.next + 1
    pos := w.pos + 1
    trace := w.trace ++ [.issued w.next r] }

/-- The completion of `r` when it is issued and awaited in `w` with nothing else in flight. -/
def completion (w : World) (r : Request) : Reply × Disk × Nat :=
  w.disk.complete r (w.disk.mark r) (fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)

/-- The world after `r` was issued and awaited in `w`. -/
def after (w : World) (r : Request) : World :=
  { w with
    disk := (w.completion r).2.1
    done := w.done ++ [(w.next, (w.completion r).1)]
    next := w.next + 1
    pos := w.pos + 1 + (w.completion r).2.2
    trace := w.trace ++ [.issued w.next r, .done w.next r (w.completion r).1.isOk] }

/--
The world after the drop of the last handle of blob `id` in an idle world. The close completes
at its issue (`Request.instant`): the lease is released, no oracle answer is used and nothing is
pending.
-/
def closed (w : World) (id : Nat) : World :=
  { w with
    disk := (w.disk.completeClose id).2.1
    done := w.done ++ [(w.next, .unit (.Ok ()))]
    next := w.next + 1
    trace := w.trace ++ [.issued w.next (.close id), .done w.next (.close id) true] }

@[simp] theorem closed_disk (w : World) (id : Nat) :
    (w.closed id).disk = (w.disk.completeClose id).2.1 := rfl
@[simp] theorem closed_pending (w : World) (id : Nat) : (w.closed id).pending = w.pending := rfl
@[simp] theorem closed_tape (w : World) (id : Nat) : (w.closed id).tape = w.tape := rfl
@[simp] theorem closed_pos (w : World) (id : Nat) : (w.closed id).pos = w.pos := rfl
@[simp] theorem closed_next (w : World) (id : Nat) : (w.closed id).next = w.next + 1 := rfl
@[simp] theorem closed_cells (w : World) (id : Nat) : (w.closed id).cells = w.cells := rfl

@[simp] theorem after_disk (w : World) (r : Request) : (w.after r).disk = (w.completion r).2.1 :=
  rfl
@[simp] theorem after_pending (w : World) (r : Request) : (w.after r).pending = w.pending := rfl
@[simp] theorem after_tape (w : World) (r : Request) : (w.after r).tape = w.tape := rfl
@[simp] theorem after_next (w : World) (r : Request) : (w.after r).next = w.next + 1 := rfl
@[simp] theorem cutAt_disk (w : World) (r : Request) : (w.cutAt r).disk = w.disk := rfl
@[simp] theorem cutAt_pending (w : World) (r : Request) :
    (w.cutAt r).pending = w.pending ++ [⟨w.next, r, w.disk.mark r⟩] := rfl

/-- No pending request is eligible when the filter rejects all of them. -/
theorem eligible_eq_nil {w : World} {allow : Pending → Bool}
    (h : ∀ p ∈ w.pending, allow p = false) : w.eligible allow = [] := by
  unfold eligible
  rw [List.filter_eq_nil_iff]
  intro i hi
  have hlt : i < w.pending.length := List.mem_range.mp hi
  simp [List.getElem?_eq_getElem hlt, h _ (List.getElem_mem hlt)]

/-- A background pass with nothing eligible changes nothing and consumes no answer. -/
theorem background_of_eligible_nil {w : World} {allow : Pending → Bool} (budget : Nat)
    (h : w.eligible allow = []) : w.background allow budget = w := by
  cases budget with
  | zero => rfl
  | succ n => unfold background; simp [h]

/-- An issue of a request that is not instant, in an idle world, consumes no answer. -/
theorem exec_issue_idle {w : World} (hi : w.pending = []) (r : Request)
    (hr : r.instant = false := by rfl) :
    w.exec (.issue r) = .next w.next
      { w with
        pending := [⟨w.next, r, w.disk.mark r⟩]
        next := w.next + 1
        trace := w.trace ++ [.issued w.next r] } := by
  have hb : w.background (fun _ => true) w.pending.length = w :=
    background_of_eligible_nil _ (eligible_eq_nil (by simp [hi]))
  simp only [exec, hb, hr, Bool.false_eq_true, ite_false]
  simp only [hi, List.nil_append]

/-- The issue of a close in an idle world: it completes at once and uses no answer. -/
theorem exec_close_idle {w : World} (hi : w.pending = []) (id : Nat) :
    w.exec (.issue (.close id)) = .next w.next (w.closed id) := by
  have hb : w.background (fun _ => true) w.pending.length = w :=
    background_of_eligible_nil _ (eligible_eq_nil (by simp [hi]))
  rw [Runtime.exec_issue_close, Runtime.beforeIssue, hb]
  rfl

/-- A background pass that rejects every pending request changes nothing. -/
theorem background_of_all_false {w : World} {allow : Pending → Bool} (budget : Nat)
    (h : ∀ p ∈ w.pending, allow p = false) : w.background allow budget = w :=
  background_of_eligible_nil budget (eligible_eq_nil h)

/-- Completing the only pending request: no other request is drained or in flight. -/
theorem completeTicket_single {v : World} {t m : Nat} {r : Request} (fate : Option Nat)
    (hp : v.pending = [⟨t, r, m⟩]) :
    v.completeTicket t fate =
      { v with
        disk := (v.disk.complete r m fate [] fun j => v.tape (v.pos + j)).2.1
        pending := []
        done := v.done ++ [(t, (v.disk.complete r m fate [] fun j => v.tape (v.pos + j)).1)]
        pos := v.pos + (v.disk.complete r m fate [] fun j => v.tape (v.pos + j)).2.2
        trace := v.trace ++
          [.done t r (v.disk.complete r m fate [] fun j => v.tape (v.pos + j)).1.isOk] } := by
  have hb : v.background (fun q => q.ticket != t && v.disk.drains r q.req) v.pending.length = v :=
    background_of_all_false _ (by simp [hp])
  have hd : v.drain (fun q => q.ticket != t && v.disk.drains r q.req) = v := by
    simp [drain, hp]
  simp only [completeTicket, hp, List.find?_cons, beq_self_eq_true]
  rw [← hp, hb, hd]
  simp [completeNow, completeAt, hp, peek]

/-- A ticket without a reply reads the reply that is appended for it. -/
theorem reply?_of_done {w w' : World} {t : Nat} {x : Reply} (hd : w'.done = w.done ++ [(t, x)])
    (hn : w.reply? t = none) : w'.reply? t = some x := by
  unfold reply? at hn ⊢
  rw [Option.map_eq_none_iff] at hn
  simp [hd, List.find?_append, hn]

/-- An issue followed by its wait in an idle world: one answer decides crash or completion. -/
theorem exec_issue_then_wait {w : World} (hi : w.pending = []) (hf : w.Fresh) (r : Request)
    (hr : r.instant = false := by rfl) :
    ∃ v, w.exec (.issue r) = .next w.next v ∧
      v.exec (.wait w.next) =
        if w.tape w.pos = 1 then .crash (w.cutAt r)
        else .next (w.completion r).1 (w.after r) := by
  refine ⟨_, exec_issue_idle hi r hr, ?_⟩
  generalize hv : ({ w with
    pending := [⟨w.next, r, w.disk.mark r⟩]
    next := w.next + 1
    trace := w.trace ++ [.issued w.next r] } : World) = v
  have hp : v.pending = [⟨w.next, r, w.disk.mark r⟩] := by rw [← hv]
  have hn : v.reply? w.next = none := by rw [← hv]; exact hf.reply?_none (Nat.le_refl _)
  have hb : v.background (fun p => p.ticket != w.next) v.pending.length = v :=
    background_of_all_false _ (by simp [hp])
  simp only [exec, hb]
  have hd1 : v.draw.1 = w.tape w.pos := by rw [← hv]; rfl
  have hp2 : v.draw.2.pending = [⟨w.next, r, w.disk.mark r⟩] := hp
  by_cases hd : w.tape w.pos = 1
  · simp only [hd1, hd, ite_true]
    rw [← hv]
    simp [cutAt, draw, hi]
  · simp only [hd1, hd, ite_false]
    rw [completeTicket_single _ hp2]
    split
    · rename_i reply hreply
      rw [reply?_of_done (w := v) rfl hn] at hreply
      cases hreply
      rw [← hv]
      simp [after, completion, fateOf, draw, Nat.add_assoc, hi]
    · rename_i hnone
      rw [reply?_of_done (w := v) rfl hn] at hnone
      cases hnone

/-- The world after a completed request is fresh again. -/
theorem Fresh.after {w : World} (hf : w.Fresh) (r : Request) : (w.after r).Fresh := by
  refine ⟨?_, fun p hp => Nat.lt_succ_of_lt (hf.pending p hp)⟩
  intro x hx
  simp only [World.after, List.mem_append, List.mem_singleton] at hx
  rcases hx with hx | rfl
  · exact Nat.lt_succ_of_lt (hf.done x hx)
  · exact Nat.lt_succ_self _

/-- The world after the drop of a handle is fresh again. -/
theorem Fresh.closed {w : World} (hf : w.Fresh) (id : Nat) : (w.closed id).Fresh := by
  refine ⟨?_, fun p hp => Nat.lt_succ_of_lt (hf.pending p hp)⟩
  intro x hx
  simp only [World.closed, List.mem_append, List.mem_singleton] at hx
  rcases hx with hx | rfl
  · exact Nat.lt_succ_of_lt (hf.done x hx)
  · exact Nat.lt_succ_self _

/-- After a drop the disk is the one after an awaited close: only the lease changed. -/
theorem closed_disk_eq_after (w : World) (id : Nat) :
    (w.closed id).disk = (w.after (.close id)).disk := by
  simp only [closed_disk, after_disk, completion, Disk.complete]

/-- The crash states after a drop are those after an awaited close. -/
theorem crashStates_closed (w : World) (id : Nat) (d : Disk) :
    crashStates (w.closed id) d ↔ crashStates (w.after (.close id)) d :=
  crashStates_congr (closed_disk_eq_after w id) rfl d

/-- A reply that is stored stays stored when a handle is dropped. -/
theorem reply?_closed {w : World} {t : Nat} {x : Reply} (h : w.reply? t = some x) (id : Nat) :
    (w.closed id).reply? t = some x := by
  unfold World.reply? at h ⊢
  obtain ⟨y, hy, rfl⟩ := Option.map_eq_some_iff.mp h
  simp [World.closed, List.find?_append, hy]

/-- The world at a crash cut is fresh. -/
theorem Fresh.cutAt {w : World} (hf : w.Fresh) (r : Request) : (w.cutAt r).Fresh := by
  refine ⟨fun x hx => Nat.lt_succ_of_lt (hf.done x hx), ?_⟩
  intro p hp
  simp only [World.cutAt, List.mem_append, List.mem_singleton] at hp
  rcases hp with hp | rfl
  · exact Nat.lt_succ_of_lt (hf.pending p hp)
  · exact Nat.lt_succ_self _

end World

namespace Commonware.Glue

open Commonware Commonware.Runtime

/--
A request that is issued and awaited at once in an idle world. One answer decides whether the
process dies at the wait or the request completes, and `f` continues on its reply.
-/
theorem wp_issue_wait_bind {α : Type} {w : World} (hi : w.pending = []) (hf : w.Fresh)
    (r : Request) (f : Reply → M α) (Q : Post α) (hr : r.instant = false := by rfl) :
    wp (do let t ← M.issue r; let reply ← M.wait t; f reply) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt r)
      else wp (f (w.completion r).1) Q (w.after r) := by
  obtain ⟨v, h1, h2⟩ := World.exec_issue_then_wait hi hf r hr
  rw [wp_bind]
  show wp (M.lift (.op (.issue r) .ret)) _ w = _
  rw [wp_op, h1]
  show wp (M.wait w.next >>= f) Q v = _
  rw [wp_bind]
  show wp (M.lift (.op (.wait w.next) .ret)) _ v = _
  rw [wp_op, h2]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true]; rfl
  · simp only [hd, ite_false]; rfl

/-- `wp_issue_wait_bind` for a computation that returns the reply. -/
theorem wp_issue_wait {w : World} (hi : w.pending = []) (hf : w.Fresh) (r : Request)
    (Q : Post Reply) (hr : r.instant = false := by rfl) :
    wp (do let t ← M.issue r; M.wait t) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt r) else Q.ok (w.completion r).1 (w.after r) := by
  have h := wp_issue_wait_bind hi hf r pure Q hr
  simp only [bind_pure, wp_pure] at h
  exact h

end Commonware.Glue
