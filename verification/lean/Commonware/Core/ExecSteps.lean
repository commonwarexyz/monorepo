import Commonware.Core.PendingLaws
import Commonware.Core.Wp

/-!
# Stepping the interpreter under known oracle answers

`World.exec` consumes oracle answers. This file says what one effect does when the next answers
are known, for the shapes a scenario proof needs: nothing else pending, or one other request
pending.

```text
 pending   effect    answers        what happens
 []        issue r   -              r is pending under ticket next
 [q]       issue r   0              q stays pending, r is pending behind it
 [q]       issue r   1, 0           q completes without failure first, then r is pending
 [q]       poll t    0              q stays pending, the poll reads the stored replies
 [p]       wait t    0              p (ticket t) completes without failure
 [q, p]    wait t    0, 0           q stays pending, p (ticket t) completes without failure
 any       cell c    -              nothing of the description changes
```

`World.At w d pend dn nxt tp ps` says that `w` has disk `d`, pending requests `pend`, stored
replies `dn`, next ticket `nxt`, oracle `tp` and oracle position `ps`. Each step lemma takes
such a description and returns the world after the effect with its description, so that a
scenario is a chain of them. The trace is not described.
-/

namespace World

open Commonware Commonware.Runtime

/-! ## Background passes -/

theorem eligible_of_pending_nil {w : World} (allow : Pending → Bool) (h : w.pending = []) :
    w.eligible allow = [] := by
  simp [eligible, h]

theorem eligible_singleton {w : World} (allow : Pending → Bool) {q : Pending}
    (h : w.pending = [q]) : w.eligible allow = if allow q then [0] else [] := by
  cases ha : allow q <;> simp [eligible, h, List.range_succ, ha]

theorem eligible_pair {w : World} (allow : Pending → Bool) {q p : Pending}
    (h : w.pending = [q, p]) :
    w.eligible allow = (if allow q then [0] else []) ++ (if allow p then [1] else []) := by
  cases ha : allow q <;> cases hb : allow p <;>
    simp [eligible, h, List.range_succ, List.filter, ha, hb]

/-- With nothing eligible a background pass does nothing and consumes no answer. -/
theorem background_idle {w : World} {allow : Pending → Bool} (budget : Nat)
    (h : w.eligible allow = []) : w.background allow budget = w := by
  cases budget with
  | zero => rfl
  | succ n => simp [background, h]

/-- With something eligible and the answer 0 a background pass only consumes that answer. -/
theorem background_zero {w : World} {allow : Pending → Bool} (budget : Nat)
    (hne : w.eligible allow ≠ []) (h0 : w.tape w.pos = 0) :
    w.background allow (budget + 1) = w.skip 1 := by
  simp [background, hne, draw, h0, skip]

/--
With the answers `k + 1` and 0 a background pass first completes the eligible request number
`k` without failure. It consumes the two answers and what the completion consumes.
-/
theorem background_complete {w : World} {allow : Pending → Bool} (budget k : Nat)
    (hne : w.eligible allow ≠ []) (h0 : w.tape w.pos = k + 1)
    (h1 : w.tape (w.pos + 1) = 0) :
    w.background allow (budget + 1) =
      ((w.skip 2).completeAt ((w.eligible allow).getD (k % (w.eligible allow).length) 0)
        none).background allow budget := by
  simp [background, hne, draw, h0, h1, skip]

end World

namespace World

open Commonware Commonware.Runtime

/-! ## Completions -/

/-- Completing a known pending entry: the outcome of `Disk.complete` for its request. -/
theorem completeAt_eq {w : World} {i : Nat} {fate : Option Nat} {p : Pending} {reply : Reply}
    {d' : Disk} {used : Nat} (hp : w.pending[i]? = some p)
    (hc : w.disk.complete p.req p.mark fate ((w.pending.eraseIdx i).map (·.req))
      (fun j => w.peek j) = (reply, d', used)) :
    w.completeAt i fate =
      { w with
        disk := d'
        pending := w.pending.eraseIdx i
        done := w.done ++ [(p.ticket, reply)]
        pos := w.pos + used
        trace := w.trace ++ [.done p.ticket p.req reply.isOk] } := by
  simp [completeAt, hp, hc]

/--
The completion of a ticket whose request waits for no other pending request is the completion
of its own pending entry.
-/
theorem completeTicket_of_no_drain {w : World} {t i : Nat} {p : Pending} (fate : Option Nat)
    (hfind : w.pending.find? (·.ticket == t) = some p)
    (hsel : ∀ q ∈ w.pending, (q.ticket != t && w.disk.drains p.req q.req) = false)
    (hidx : w.pending.findIdx? (·.ticket == t) = some i) :
    w.completeTicket t fate = w.completeAt i fate := by
  have he : w.eligible (fun q => q.ticket != t && w.disk.drains p.req q.req) = [] := by
    unfold eligible
    apply List.filter_eq_nil_iff.mpr
    intro j _
    cases hj : w.pending[j]? with
    | none => simp
    | some q => simp [hsel q (List.mem_of_getElem? hj)]
  have hf : w.pending.filter (fun q => q.ticket != t && w.disk.drains p.req q.req) = [] :=
    List.filter_eq_nil_iff.mpr fun q hq => by simp [hsel q hq]
  simp only [completeTicket, hfind, background_idle _ he, drain, hf, List.foldl_nil,
    completeNow, hidx]

/-! ## One effect, from what its background pass does -/

theorem exec_issue_of_background {w wb : World} (r : Request)
    (hb : w.background (fun _ => true) w.pending.length = wb)
    (hr : r.instant = false := by rfl) :
    w.exec (.issue r) = .next wb.next
      { wb with
        pending := wb.pending ++ [⟨wb.next, r, wb.disk.mark r⟩]
        next := wb.next + 1
        trace := wb.trace ++ [.issued wb.next r] } := by
  subst hb
  simp only [exec, hr, Bool.false_eq_true, ite_false]

theorem exec_poll_of_background {w wb : World} (t : Nat)
    (hb : w.background (fun _ => true) w.pending.length = wb) :
    w.exec (.poll t) = .next (wb.reply? t) wb := by
  subst hb
  rfl

/-- A wait whose answer after the background pass is 0: the ticket completes without failure. -/
theorem exec_wait_of_background {w wb wc : World} {t : Nat} {reply : Reply}
    (hb : w.background (fun p => p.ticket != t) w.pending.length = wb)
    (h0 : wb.tape wb.pos = 0) (hc : (wb.skip 1).completeTicket t none = wc)
    (hr : wc.reply? t = some reply) : w.exec (.wait t) = .next reply wc := by
  subst hb hc
  simp only [skip] at hr
  simp only [exec, draw, h0, Nat.zero_ne_one, ↓reduceIte, hr]
  rfl

end World

namespace World

open Commonware Commonware.Runtime

/-! ## Described worlds -/

/--
The world has this disk, these pending requests and stored replies, this next ticket, this
oracle and this oracle position. The trace is not described.
-/
structure At (w : World) (d : Disk) (pend : List Pending) (dn : List (Nat × Reply))
    (nxt : Nat) (tp : Nat → Nat) (ps : Nat) : Prop where
  disk : w.disk = d
  pending : w.pending = pend
  done : w.done = dn
  next : w.next = nxt
  tape : w.tape = tp
  pos : w.pos = ps

variable {w : World} {d : Disk} {pend : List Pending} {dn : List (Nat × Reply)} {nxt ps : Nat}
  {tp : Nat → Nat}

/-- Every world is described by its own fields. -/
theorem At.refl (w : World) : w.At w.disk w.pending w.done w.next w.tape w.pos :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- The stored reply of a ticket, read off the description. -/
theorem At.reply? (h : w.At d pend dn nxt tp ps) (t : Nat) :
    w.reply? t = (dn.find? fun x => x.1 == t).map (·.2) := by
  rw [World.reply?, h.done]

/-- A scheduling draw consumes one answer and changes nothing else. -/
theorem At.draw (h : w.At d pend dn nxt tp ps) :
    w.draw.1 = tp ps ∧ w.draw.2.At d pend dn nxt tp (ps + 1) := by
  obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩ := h
  exact ⟨rfl, ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩⟩

/--
A cell operation changes nothing of the description: it consumes no answer and completes no
request, whatever is pending.
-/
theorem At.cell (h : w.At d pend dn nxt tp ps) {c : CellOp} {r : c.Resp} {w' : World}
    (hx : w.exec (.cell c) = .next r w') : w'.At d pend dn nxt tp ps := by
  obtain ⟨hd, hp, hdn, hn, ht, hps, -⟩ := exec_cell_frame hx
  exact ⟨hd.trans h.disk, hp.trans h.pending, hdn.trans h.done, hn.trans h.next,
    ht.trans h.tape, hps.trans h.pos⟩

/-- An issue with nothing pending consumes no answer. -/
theorem At.issue_idle (h : w.At d [] dn nxt tp ps) (r : Request)
    (hr : r.instant = false := by rfl) :
    ∃ w', w.exec (.issue r) = .next nxt w' ∧
      w'.At d [⟨nxt, r, d.mark r⟩] dn (nxt + 1) tp ps := by
  obtain ⟨rfl, hp, rfl, rfl, rfl, rfl⟩ := h
  have hb := background_idle (allow := fun _ => true) w.pending.length
    (eligible_of_pending_nil _ hp)
  exact ⟨_, exec_issue_of_background (wb := w) r hb hr,
    ⟨rfl, by simp [hp], rfl, rfl, rfl, rfl⟩⟩

/-- An issue behind one pending request, answer 0: that request stays pending. -/
theorem At.issue_behind {q : Pending} (h : w.At d [q] dn nxt tp ps) (r : Request)
    (h0 : tp ps = 0) (hr : r.instant = false := by rfl) :
    ∃ w', w.exec (.issue r) = .next nxt w' ∧
      w'.At d [q, ⟨nxt, r, d.mark r⟩] dn (nxt + 1) tp (ps + 1) := by
  obtain ⟨rfl, hp, rfl, rfl, rfl, rfl⟩ := h
  have hb : w.background (fun _ => true) w.pending.length = w.skip 1 := by
    rw [hp]
    exact background_zero 0 (by simp [eligible_singleton _ hp]) h0
  exact ⟨_, exec_issue_of_background (wb := w.skip 1) r hb hr,
    ⟨rfl, by simp [skip, hp], rfl, rfl, rfl, rfl⟩⟩

/-- A poll behind one pending request, answer 0: that request stays pending. -/
theorem At.poll_behind {q : Pending} (h : w.At d [q] dn nxt tp ps) (t : Nat) (h0 : tp ps = 0) :
    ∃ w', w.exec (.poll t) = .next ((dn.find? fun x => x.1 == t).map (·.2)) w' ∧
      w'.At d [q] dn nxt tp (ps + 1) := by
  have hr := h.reply? t
  obtain ⟨rfl, hp, rfl, rfl, rfl, rfl⟩ := h
  have hb : w.background (fun _ => true) w.pending.length = w.skip 1 := by
    rw [hp]
    exact background_zero 0 (by simp [eligible_singleton _ hp]) h0
  refine ⟨w.skip 1, ?_, ⟨rfl, hp, rfl, rfl, rfl, rfl⟩⟩
  rw [exec_poll_of_background t hb, ← hr]
  rfl

end World

namespace World

open Commonware Commonware.Runtime

variable {w : World} {d d' : Disk} {dn : List (Nat × Reply)} {nxt ps used : Nat}
  {tp : Nat → Nat} {reply : Reply}

/--
An issue behind one pending request, answers 1 and 0: that request completes first, without
failure. `hc` is its completion on the disk, with the oracle answers after the two.
-/
theorem At.issue_completing {q : Pending} (h : w.At d [q] dn nxt tp ps) (r : Request)
    (h0 : tp ps = 1) (h1 : tp (ps + 1) = 0)
    (hc : ∀ choice : Nat → Nat, (∀ j, choice j = tp (ps + 2 + j)) →
      d.complete q.req q.mark none [] choice = (reply, d', used))
    (hr : r.instant = false := by rfl) :
    ∃ w', w.exec (.issue r) = .next nxt w' ∧
      w'.At d' [⟨nxt, r, d'.mark r⟩] (dn ++ [(q.ticket, reply)]) (nxt + 1) tp
        (ps + 2 + used) := by
  obtain ⟨rfl, hp, rfl, rfl, rfl, rfl⟩ := h
  have hel : w.eligible (fun _ => true) = [0] := by simp [eligible_singleton _ hp]
  have hq : (w.skip 2).pending[0]? = some q := by simp [skip, hp]
  have hcomp := completeAt_eq (w := w.skip 2) (fate := none) hq
    (by simpa [skip, hp] using hc (fun j => (w.skip 2).peek j) (fun j => rfl))
  have hb : w.background (fun _ => true) w.pending.length =
      { w.skip 2 with
        disk := d'
        pending := (w.skip 2).pending.eraseIdx 0
        done := (w.skip 2).done ++ [(q.ticket, reply)]
        pos := (w.skip 2).pos + used
        trace := (w.skip 2).trace ++ [.done q.ticket q.req reply.isOk] } := by
    rw [hp]
    rw [show ([q] : List Pending).length = 0 + 1 from rfl,
      background_complete 0 0 (by simp [hel]) h0 h1, hel]
    exact hcomp
  have hx := exec_issue_of_background r hb hr
  refine ⟨_, hx, ⟨rfl, ?_, rfl, rfl, rfl, rfl⟩⟩
  simp [skip, hp]

/--
A wait on the only pending request, answer 0: it completes without failure. `hfresh` says
that the ticket has no stored reply yet. `hc` is the completion on the disk.
-/
theorem At.wait_alone {p : Pending} (h : w.At d [p] dn nxt tp ps) (h0 : tp ps = 0)
    (hfresh : (dn.find? fun x => x.1 == p.ticket) = none)
    (hc : ∀ choice : Nat → Nat, (∀ j, choice j = tp (ps + 1 + j)) →
      d.complete p.req p.mark none [] choice = (reply, d', used)) :
    ∃ w', w.exec (.wait p.ticket) = .next reply w' ∧
      w'.At d' [] (dn ++ [(p.ticket, reply)]) nxt tp (ps + 1 + used) := by
  obtain ⟨rfl, hp, rfl, rfl, rfl, rfl⟩ := h
  have hb : w.background (fun x => x.ticket != p.ticket) w.pending.length = w :=
    background_idle _ (by simp [eligible_singleton _ hp])
  have hq : (w.skip 1).pending[0]? = some p := by simp [skip, hp]
  have hcomp := completeAt_eq (w := w.skip 1) (fate := none) hq
    (by simpa [skip, hp] using hc (fun j => (w.skip 1).peek j) (fun j => rfl))
  have hct : (w.skip 1).completeTicket p.ticket none = _ :=
    (completeTicket_of_no_drain (w := w.skip 1) (p := p) (i := 0) none (by simp [skip, hp])
      (by simp [skip, hp]) (by simp [skip, hp])).trans hcomp
  have hx := exec_wait_of_background (reply := reply) hb h0 hct
    (by simp [World.reply?, skip, List.find?_append, hfresh])
  refine ⟨_, hx, ⟨rfl, ?_, rfl, rfl, rfl, rfl⟩⟩
  simp [skip, hp]

/--
A wait behind one other pending request, answers 0 and 0: the other request stays pending
and the awaited one completes without failure. The read it may be sees the other request in
flight: `hc` is the completion with `[q.req]` in flight.
-/
theorem At.wait_behind {q p : Pending} (h : w.At d [q, p] dn nxt tp ps)
    (hne : q.ticket ≠ p.ticket) (h0 : tp ps = 0) (h1 : tp (ps + 1) = 0)
    (hdr : d.drains p.req q.req = false)
    (hfresh : (dn.find? fun x => x.1 == p.ticket) = none)
    (hc : ∀ choice : Nat → Nat, (∀ j, choice j = tp (ps + 2 + j)) →
      d.complete p.req p.mark none [q.req] choice = (reply, d', used)) :
    ∃ w', w.exec (.wait p.ticket) = .next reply w' ∧
      w'.At d' [q] (dn ++ [(p.ticket, reply)]) nxt tp (ps + 2 + used) := by
  obtain ⟨rfl, hp, rfl, rfl, rfl, rfl⟩ := h
  have hb : w.background (fun x => x.ticket != p.ticket) w.pending.length = w.skip 1 := by
    rw [hp]
    exact background_zero 1 (by simp [eligible_pair _ hp, hne]) h0
  have hq : ((w.skip 1).skip 1).pending[1]? = some p := by simp [skip, hp]
  have hpeek : ∀ j, ((w.skip 1).skip 1).peek j = w.tape (w.pos + 2 + j) := fun j => by
    simp [skip, peek, Nat.add_assoc]
  have hcomp := completeAt_eq (w := (w.skip 1).skip 1) (fate := none) hq
    (by simpa [skip, hp] using hc _ hpeek)
  have hct : ((w.skip 1).skip 1).completeTicket p.ticket none = _ :=
    (completeTicket_of_no_drain (w := (w.skip 1).skip 1) (p := p) (i := 1) none
      (by simp [skip, hp, hne]) (by simp [skip, hp, hdr])
      (by simp [skip, hp, hne, List.findIdx?_cons])).trans hcomp
  have hx := exec_wait_of_background (reply := reply) hb h1 hct
    (by simp [World.reply?, skip, List.find?_append, hfresh])
  refine ⟨_, hx, ⟨rfl, ?_, rfl, rfl, rfl, ?_⟩⟩
  · simp [skip, hp]
  · simp [skip, Nat.add_assoc]

end World

namespace Commonware

variable {w w' : World}

/-! ## `wp` of one effect whose step is known -/

theorem wp_issue_of_exec {r : Runtime.Request} {t : Nat} (h : w.exec (.issue r) = .next t w')
    (Q : Post Nat) : wp (M.issue r) Q w = Q.ok t w' := by
  show wp (M.lift (.op (.issue r) .ret)) Q w = _
  rw [wp_op, h]

theorem wp_wait_of_exec {t : Nat} {reply : Runtime.Reply}
    (h : w.exec (.wait t) = .next reply w') (Q : Post Runtime.Reply) :
    wp (M.wait t) Q w = Q.ok reply w' := by
  show wp (M.lift (.op (.wait t) .ret)) Q w = _
  rw [wp_op, h]

theorem wp_poll_of_exec {t : Nat} {reply : Option Runtime.Reply}
    (h : w.exec (.poll t) = .next reply w') (Q : Post (Option Runtime.Reply)) :
    wp (M.poll t) Q w = Q.ok reply w' := by
  show wp (M.lift (.op (.poll t) .ret)) Q w = _
  rw [wp_op, h]

theorem wp_cell_of_exec {c : CellOp} {r : c.Resp} (h : w.exec (.cell c) = .next r w')
    (Q : Post c.Resp) : wp (M.cell c) Q w = Q.ok r w' := by
  show wp (M.lift (.op (.cell c) .ret)) Q w = _
  rw [wp_op, h]

/-- A computation that satisfies a postcondition without panic, crash or divergence returns. -/
theorem exists_result_of_wp {α : Type} {m : M α} {ok : α → World → Prop}
    (h : wp m { ok := ok } w) : ∃ a w', m.result w = .ok a w' ∧ ok a w' := by
  unfold wp at h
  cases hr : m.result w with
  | ok a w' => rw [hr] at h; exact ⟨a, w', rfl, h⟩
  | panic => rw [hr] at h; exact absurd h id
  | ub => rw [hr] at h; exact absurd h id
  | crash w' => rw [hr] at h; exact absurd h id
  | div => rw [hr] at h; exact absurd h id

end Commonware
