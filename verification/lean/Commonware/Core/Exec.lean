import Commonware.Core.Prog
import Commonware.Runtime.Complete

/-!
# One effect on a world

```text
 issue r    background, then r is pending under a new ticket               no answer of its own
            A close completes at once instead (Request.instant): no answer, no crash point
 wait t     background of the other tickets, then one answer:
              0      t completes (if still pending) without injected failure
              1      the process dies here: Exec.crash, t and the rest stay pending
              c + 2  t completes with injected failure c
 poll t     background of all tickets, then the reply of t if it has completed
 cell op    CellOp.step on the cells. No background pass, no answer, no crash point.
            A lock that is not available never returns (Exec.hang).
 yield      a scheduling point: the task woke itself and waits to be polled again. One answer:
            1 the process dies here (Exec.crash), anything else returns. No background pass.
 sleep      the task waits for a wake that something else must give. One answer: 1 the process
            dies here, 2 nothing ever wakes it (Exec.hang), anything else returns. No background
            pass.
 panicking  false: code that runs as a step of the world runs while no panic unwinds. The
            unwind of a cleanup stack answers it itself (Prog.runAll, Cleanup.answer).
 weak p op  World.weakStep on the weak memory and the views. No background pass, no answer, no
            crash point.
 tls k p    the value stored at static k (World.local?), then p stored there as an event of the
            trace (World.putLocal). No background pass, no answer, no crash point.

 background while a ticket is eligible, one answer: 0 stops, k + 1 completes the eligible
            ticket number k (mod their count) with a fate from one more answer: 0 without
            failure, c + 1 with injected failure c. At most one round per pending ticket.
```

Background answers are only consumed while an eligible ticket is pending. Code that awaits
every request right after issuing it never has one, so it consumes one answer per operation
plus the answers of the completion itself.

A pending request completes when its ticket is awaited, at the latest. Before that it may
complete at any `issue`, `wait` or `poll` of any task, in any order with other pending
requests. A request whose task was dropped stays pending and can complete the same way.

A cell operation is not a storage step. It reads and writes process memory only: the disk, the
pending requests, the stored replies, the oracle position and the trace stay as they are, and
the process cannot die at it (`Core/CellLaws.lean`). A `lock` of a cell that is not free and an
`rlock` of a cell that is held never return. Under an interleaving that is a schedule in which
a task takes a step it cannot take, so the run diverges. Every real execution takes each lock
while it is available, so a statement that accepts divergence covers every real execution.
-/

namespace Commonware

/-- The result of one effect. -/
inductive Exec (ρ : Type) where
  /-- The effect returned `r`. -/
  | next (r : ρ) (w : World)
  /-- The process died at this effect. `w` is the world at the cut. -/
  | crash (w : World)
  /-- The effect never returns. -/
  | hang

end Commonware

namespace World

open Commonware Commonware.Runtime

/-- Complete the pending entry at index `i`. Its reply is kept in `done`. -/
def completeAt (w : World) (i : Nat) (fate : Option Nat) : World :=
  match w.pending[i]? with
  | none => w
  | some p =>
    let others := (w.pending.eraseIdx i).map (·.req)
    let (reply, disk, used) := w.disk.complete p.req p.mark fate others (fun j => w.peek j)
    { w with
      disk := disk
      pending := w.pending.eraseIdx i
      done := w.done ++ [(p.ticket, reply)]
      pos := w.pos + used
      trace := w.trace ++ [.done p.ticket p.req reply.isOk] }

/-- The indexes of the pending entries that `allow` selects. -/
def eligible (w : World) (allow : Pending → Bool) : List Nat :=
  (List.range w.pending.length).filter fun i => (w.pending[i]?.map allow).getD false

/-- Oracle-chosen completions of eligible pending requests, at most `budget` of them. -/
def background (allow : Pending → Bool) : Nat → World → World
  | 0, w => w
  | budget + 1, w =>
    let idxs := w.eligible allow
    if idxs.isEmpty then w
    else
      let (k, w₁) := w.draw
      if k = 0 then w₁
      else
        let (f, w₂) := w₁.draw
        let fate := if f = 0 then none else some (f - 1)
        background allow budget (w₂.completeAt (idxs.getD ((k - 1) % idxs.length) 0) fate)

/-- Complete the pending request of ticket `t`, if it is still pending. -/
def completeNow (w : World) (t : Nat) (fate : Option Nat) : World :=
  match w.pending.findIdx? (·.ticket == t) with
  | some i => w.completeAt i fate
  | none => w

/-- Complete every pending request that `sel` selects, oldest first, without failure. -/
def drain (sel : Pending → Bool) (w : World) : World :=
  (w.pending.filter sel).foldl (fun w q => w.completeNow q.ticket none) w

/--
Complete the request of ticket `t`. The pending requests it must wait for (`Disk.drains`)
complete first: some in an order the oracle picks, the rest oldest first.
-/
def completeTicket (w : World) (t : Nat) (fate : Option Nat) : World :=
  match w.pending.find? (·.ticket == t) with
  | none => w
  | some p =>
    let sel : Pending → Bool := fun q => q.ticket != t && w.disk.drains p.req q.req
    ((w.background sel w.pending.length).drain sel).completeNow t fate

/-- `w` after the background pass of an issue, with `r` pending under the next ticket. -/
abbrev issuedAt (w : World) (r : Request) : World :=
  { w.background (fun _ => true) w.pending.length with
    pending := (w.background (fun _ => true) w.pending.length).pending ++
      [⟨(w.background (fun _ => true) w.pending.length).next, r,
        (w.background (fun _ => true) w.pending.length).disk.mark r⟩]
    next := (w.background (fun _ => true) w.pending.length).next + 1
    trace := (w.background (fun _ => true) w.pending.length).trace ++
      [.issued (w.background (fun _ => true) w.pending.length).next r] }

/-- The semantics of one effect. -/
def exec : (e : Eff) → World → Exec e.Resp
  | .draw, w => .next w.draw.1 w.draw.2
  | .emit ev, w => .next () (w.emit ev)
  | .issue r, w =>
    let w := w.background (fun _ => true) w.pending.length
    let t := w.next
    let w' : World := { w with
      pending := w.pending ++ [⟨t, r, w.disk.mark r⟩]
      next := t + 1
      trace := w.trace ++ [.issued t r] }
    .next t (if r.instant then w'.completeAt w.pending.length none else w')
  | .wait t, w =>
    let w := w.background (fun p => p.ticket != t) w.pending.length
    let (d, w) := w.draw
    if d = 1 then .crash w
    else
      let w := w.completeTicket t (if d = 0 then none else some (d - 2))
      match w.reply? t with
      | some reply => .next reply w
      | none => .hang
  | .poll t, w =>
    let w := w.background (fun _ => true) w.pending.length
    .next (w.reply? t) w
  | .cell op, w =>
    match op.step w.cells with
    | some (r, cells) => .next r { w with cells := cells }
    | none => .hang
  | .yield, w => if w.draw.1 = 1 then .crash w.draw.2 else .next () w.draw.2
  | .weak p op, w => .next (w.weakStep p op).1 (w.weakStep p op).2
  | .task .sleep, w =>
    if w.draw.1 = 1 then .crash w.draw.2
    else if w.draw.1 = 2 then .hang
    else .next () w.draw.2
  | .task .panicking, w => .next false w
  | .tls key put, w => .next (w.local? key) (w.putLocal key put)

/-- A yield that returns leaves the world after one oracle answer. -/
theorem exec_yield_next {w w' : World} {x : Unit} (h : w.exec .yield = .next x w') :
    w' = w.draw.2 := by
  simp only [exec] at h
  split at h
  · exact absurd h (by simp)
  · simp only [Exec.next.injEq] at h; exact h.2.symm

/-- A weak effect returns with the weak memory and the views changed, and nothing else. -/
theorem exec_weak_next {w w' : World} {p : List Bool} {op : WeakOp} {x : op.Resp}
    (h : w.exec (.weak p op) = .next x w') : ∃ m vs, w' = { w with weak := m, views := vs } := by
  simp only [exec, Exec.next.injEq] at h
  rw [← h.2]
  exact w.weakStep_eq p op

/-- The process never dies at a weak effect. -/
theorem exec_weak_ne_crash (w w' : World) (p : List Bool) (op : WeakOp) :
    w.exec (.weak p op) ≠ .crash w' := by
  simp [exec]

/-- A yield at which the process dies: the cut is the world after one oracle answer. -/
theorem exec_yield_crash {w w' : World} (h : w.exec .yield = .crash w') : w' = w.draw.2 := by
  simp only [exec] at h
  split at h
  · simp only [Exec.crash.injEq] at h; exact h.symm
  · exact absurd h (by simp)

/-- A task operation that returns leaves the world after one oracle answer (sleep) or as it
was (panicking). -/
theorem exec_task_next {w w' : World} {op : TaskOp} {x : op.Resp}
    (h : w.exec (.task op) = .next x w') : w' = w.draw.2 ∨ w' = w := by
  cases op with
  | sleep =>
    simp only [exec] at h
    split at h
    · exact absurd h (by simp)
    · split at h
      · exact absurd h (by simp)
      · simp only [Exec.next.injEq] at h; exact .inl h.2.symm
  | panicking =>
    simp only [exec, Exec.next.injEq] at h
    exact .inr h.2.symm

/-- A task operation at which the process dies: a sleep, cut after one oracle answer. -/
theorem exec_task_crash {w w' : World} {op : TaskOp} (h : w.exec (.task op) = .crash w') :
    w' = w.draw.2 := by
  cases op with
  | sleep =>
    simp only [exec] at h
    split at h
    · simp only [Exec.crash.injEq] at h; exact h.symm
    · split at h
      · exact absurd h (by simp)
      · exact absurd h (by simp)
  | panicking => simp [exec] at h

/-- A sleep that returns leaves the world after one oracle answer. -/
theorem exec_sleep_next {w w' : World} {x : Unit} (h : w.exec (.task .sleep) = .next x w') :
    w' = w.draw.2 := by
  simp only [exec] at h
  split at h
  · exact absurd h (by simp)
  · split at h
    · exact absurd h (by simp)
    · simp only [Exec.next.injEq] at h; exact h.2.symm

/-- Code outside a cleanup runs while no panic unwinds. -/
@[simp] theorem exec_panicking (w : World) : w.exec (.task .panicking) = .next false w := rfl

/-- A thread-local access answers the stored value and stores `put`. -/
@[simp] theorem exec_tls (w : World) (key : String) (put : Option Val) :
    w.exec (.tls key put) = .next (w.local? key) (w.putLocal key put) := rfl

/-- A thread-local access returns with the trace changed, and nothing else. -/
theorem exec_tls_next {w w' : World} {key : String} {put : Option Val} {x : Option Val}
    (h : w.exec (.tls key put) = .next x w') : ∃ tr, w' = { w with trace := tr } := by
  simp only [exec, Exec.next.injEq] at h
  rw [← h.2]
  cases put with
  | none => exact ⟨w.trace, rfl⟩
  | some v => exact ⟨w.trace ++ [.tls key v], rfl⟩

/-- The process never dies at a thread-local access. -/
theorem exec_tls_ne_crash (w w' : World) (key : String) (put : Option Val) :
    w.exec (.tls key put) ≠ .crash w' := by
  simp [exec]

end World
