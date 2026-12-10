import Commonware.Runtime.ClosureLaws
import Commonware.Runtime.Storage

/-!
# Crash closure laws of a world

The closure law of `ClosureLaws` lifted to the interpreter. A step of a tame world that issues
nothing only removes crash states. An issue only adds crash states.

```text
 step of a tame world w        crash states after the step      law
 completeAt i fate             within crashStates w             crashStates_completeAt
 background, completeTicket    within crashStates w             crashStates_background
 every effect but an issue     within crashStates w             crashStates_exec_next
 wait that dies                within crashStates w             crashStates_exec_crash
 issue r                       crashStates w1 and more          crashStates_issue_mono
 issue of a read, sync,        exactly crashStates w1           crashStates_issue_leavesNothing
   scan or close

 w1 = w after the background completions of the issue step, crashStates w1 within crashStates w
```

`Tame` is the invariant under which the disk law covers every completion the oracle can pick.
Every step that issues nothing keeps it. An issue keeps it exactly when the request is
`Issuable`. So a crash invariant has to be shown once per issue: `Prog.run_crashSafe` and
`Prog.visits_crashSafe` in `WorldRunLaws` carry it through every other step of a run.
-/

namespace Commonware.Runtime

open Commonware

/-! ## Tame worlds -/

/-- An indexed element in front of the list without it is the list in another order. -/
theorem perm_cons_eraseIdx {α : Type} {l : List α} {i : Nat} {a : α} (h : l[i]? = some a) :
    l.Perm (a :: l.eraseIdx i) := by
  induction l generalizing i with
  | nil => simp at h
  | cons b rest ih =>
    cases i with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at h
      subst h
      exact List.Perm.refl _
    | succ j =>
      simp only [List.getElem?_cons_succ] at h
      exact ((ih h).cons b).trans (List.Perm.swap a b _)

/--
The worlds in which the closure law covers every completion. The disk is well formed. Every
pending write or resize names a handle of this run.
-/
structure Tame (w : World) : Prop where
  disk : w.disk.WellFormed
  handles : ∀ p ∈ w.pending, ∀ id, p.req.logs? = some id → (w.disk.handle? id).isSome

/-- `Tame` depends on the disk and the pending requests only. -/
theorem Tame.congr {w w' : World} (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (h : Tame w) : Tame w' := by
  cases w
  cases w'
  cases hd
  cases hp
  exact ⟨h.disk, h.handles⟩

/-- The crash states depend on the disk and the pending requests only. -/
theorem crashStates_congr {w w' : World} (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (d : Disk) : crashStates w' d ↔ crashStates w d := by
  unfold crashStates inflight
  rw [hd, hp]

/-- A well-formed disk with nothing pending is a tame world. -/
theorem Tame.of_pending_nil {w : World} (hd : w.disk.WellFormed) (hp : w.pending = []) :
    Tame w := by
  refine ⟨hd, ?_⟩
  rw [hp]
  intro p hp'
  cases hp'

/-- The world of a new run on a well-formed disk is tame. -/
theorem Tame.reboot {d : Disk} (hd : d.WellFormed) (tape : Nat → Nat) : Tame (reboot d tape) :=
  Tame.of_pending_nil hd.reboot rfl

/-- The initial world is tame. -/
theorem Tame.init (choices : List Nat) : Tame (World.init choices) :=
  Tame.of_pending_nil Disk.WellFormed.empty rfl

/--
In a tame world the completion of a request stays within what the request could do in flight
next to the pending requests other than the one at index `i`, for every fate and every
oracle answer.
-/
theorem Tame.staysWithin {w : World} (h : Tame w) (i : Nat) (req : Request)
    (fate : Option Nat) (choice : Nat → Nat) :
    w.disk.StaysWithin req fate choice ((w.pending.eraseIdx i).map (·.req)) := by
  have hrest : ∀ r ∈ (w.pending.eraseIdx i).map (·.req), ∃ q ∈ w.pending, q.req = r := by
    intro r hr
    obtain ⟨q, hq, rfl⟩ := List.mem_map.mp hr
    exact ⟨q, List.mem_of_mem_eraseIdx hq, rfl⟩
  cases req with
  | «open» part nm vlo vhi =>
    cases fate with
    | none =>
      refine Disk.staysWithin_open _ _ _ _ _ _ _ fun r hr id hl => ?_
      obtain ⟨q, hq, rfl⟩ := hrest r hr
      exact h.handles q hq id hl
    | some c => exact Disk.staysWithin_of_closes rfl _ _ _
  | _ => exact Disk.staysWithin_of_closes (by cases fate <;> rfl) _ _ _

/-- Completing any pending request with any fate keeps a world tame. -/
theorem Tame.completeAt {w : World} (h : Tame w) (i : Nat) (fate : Option Nat) :
    Tame (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    have hsub : ∀ q ∈ (w.completeAt i fate).pending, q ∈ w.pending := by
      intro q hq
      rw [hpend] at hq
      exact List.mem_of_mem_eraseIdx hq
    refine ⟨?_, ?_⟩
    · rw [hd]
      exact h.disk.complete _ _ _ _ _
    · intro q hq id hl
      rw [hd]
      exact Disk.complete_handle_isSome (h.handles q (hsub q hq) id hl) _ _ _ _ _

/--
The closure law of a world. Every crash state after the completion of a pending request of a
tame world, with any fate, is a crash state before it.
-/
theorem crashStates_completeAt {w : World} (h : Tame w) (i : Nat) (fate : Option Nat) {d : Disk}
    (hc : crashStates (w.completeAt i fate) d) : crashStates w d := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw] at hc
    exact hc
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    unfold crashStates inflight at hc ⊢
    rw [hd, hpend] at hc
    have hsw : w.disk.StaysWithin p.req fate (fun j => w.peek j)
        (((w.pending.eraseIdx i).map fun q => (q.req, q.mark)).map (·.1)) := by
      rw [List.map_map]
      exact h.staysWithin i p.req fate _
    have hperm : (w.pending.map fun q => (q.req, q.mark)).Perm
        ((p.req, p.mark) :: (w.pending.eraseIdx i).map fun q => (q.req, q.mark)) :=
      (perm_cons_eraseIdx hp).map _
    exact (crashStates_perm hperm _ _).mpr
      (Disk.complete_crashStates_subset h.disk p.req p.mark fate _ _ _ hsw hc)

/-- Completing a pending request of a tame world keeps a crash invariant. -/
theorem CrashSafe.completeAt {I : Disk → Prop} {w : World} (hs : CrashSafe I w) (h : Tame w)
    (i : Nat) (fate : Option Nat) : CrashSafe I (w.completeAt i fate) :=
  fun d hc => hs d (crashStates_completeAt h i fate hc)

/-! ## Steps that issue nothing

A property of the disk and the pending requests that every completion keeps is kept by every
step that issues nothing.
-/

/-- Oracle-chosen background completions keep a property that every completion keeps. -/
theorem background_preserves (P : World → Prop)
    (hcongr : ∀ w w' : World, w'.disk = w.disk → w'.pending = w.pending → P w → P w')
    (hstep : ∀ w i fate, P w → P (w.completeAt i fate)) (allow : Pending → Bool) (budget : Nat)
    (w : World) (h : P w) : P (w.background allow budget) := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold World.background
    simp only
    split
    · exact h
    · split
      · exact hcongr w _ rfl rfl h
      · exact ih _ (hstep _ _ _ (hcongr w _ rfl rfl h))

/-- Completing a ticket keeps a property that every completion keeps. -/
theorem completeNow_preserves (P : World → Prop)
    (hstep : ∀ w i fate, P w → P (w.completeAt i fate)) (w : World) (t : Nat)
    (fate : Option Nat) (h : P w) : P (w.completeNow t fate) := by
  unfold World.completeNow
  split
  · exact hstep _ _ _ h
  · exact h

/-- Draining the selected requests keeps a property that every completion keeps. -/
theorem drain_preserves (P : World → Prop) (hstep : ∀ w i fate, P w → P (w.completeAt i fate))
    (sel : Pending → Bool) (w : World) (h : P w) : P (w.drain sel) :=
  World.foldl_preserves P _ (fun w q hw => completeNow_preserves P hstep w q.ticket none hw) _ w h

/-- Completing a ticket after the requests it waits for keeps such a property. -/
theorem completeTicket_preserves (P : World → Prop)
    (hcongr : ∀ w w' : World, w'.disk = w.disk → w'.pending = w.pending → P w → P w')
    (hstep : ∀ w i fate, P w → P (w.completeAt i fate)) (w : World) (t : Nat)
    (fate : Option Nat) (h : P w) : P (w.completeTicket t fate) := by
  unfold World.completeTicket
  split
  · exact h
  · exact completeNow_preserves P hstep _ _ _
      (drain_preserves P hstep _ _ (background_preserves P hcongr hstep _ _ w h))

/-- A draw, emit, wait, poll, cell operation or yield that returns keeps such a property. -/
theorem exec_preserves_next (P : World → Prop)
    (hcongr : ∀ w w' : World, w'.disk = w.disk → w'.pending = w.pending → P w → P w')
    (hstep : ∀ w i fate, P w → P (w.completeAt i fate)) {e : Eff} (he : ∀ r, e ≠ .issue r)
    {w w' : World} {x : e.Resp} (hx : w.exec e = .next x w') (h : P w) : P w' := by
  cases e with
  | draw =>
    simp only [World.exec, Exec.next.injEq] at hx
    rw [← hx.2]
    exact hcongr w _ rfl rfl h
  | emit ev =>
    simp only [World.exec, Exec.next.injEq] at hx
    rw [← hx.2]
    exact hcongr w _ rfl rfl h
  | issue r => exact absurd rfl (he r)
  | wait t =>
    simp only [World.exec] at hx
    split at hx
    · exact absurd hx (by simp)
    · split at hx
      · simp only [Exec.next.injEq] at hx
        rw [← hx.2]
        exact completeTicket_preserves P hcongr hstep _ _ _
          (hcongr (w.background (fun p => p.ticket != t) w.pending.length) _ rfl rfl
            (background_preserves P hcongr hstep _ _ w h))
      · exact absurd hx (by simp)
  | poll t =>
    simp only [World.exec, Exec.next.injEq] at hx
    rw [← hx.2]
    exact background_preserves P hcongr hstep _ _ w h
  | cell c =>
    obtain ⟨cs, -, rfl⟩ := World.exec_cell_next hx
    exact hcongr w _ rfl rfl h
  | yield =>
    rw [World.exec_yield_next hx]
    exact hcongr w _ rfl rfl h
  | task op =>
    rcases World.exec_task_next hx with h' | h' <;> rw [h'] <;> exact hcongr w _ rfl rfl h
  | weak q op =>
    obtain ⟨_, _, rfl⟩ := World.exec_weak_next hx
    exact hcongr w _ rfl rfl h
  | tls key put =>
    obtain ⟨_, rfl⟩ := World.exec_tls_next hx
    exact hcongr w _ rfl rfl h

/-- A wait or yield at which the process dies keeps such a property in the world at the cut. -/
theorem exec_preserves_crash (P : World → Prop)
    (hcongr : ∀ w w' : World, w'.disk = w.disk → w'.pending = w.pending → P w → P w')
    (hstep : ∀ w i fate, P w → P (w.completeAt i fate)) {e : Eff} (he : ∀ r, e ≠ .issue r)
    {w w' : World} (hx : w.exec e = .crash w') (h : P w) : P w' := by
  cases e with
  | draw => simp [World.exec] at hx
  | emit ev => simp [World.exec] at hx
  | issue r => exact absurd rfl (he r)
  | wait t =>
    simp only [World.exec] at hx
    split at hx
    · simp only [Exec.crash.injEq] at hx
      rw [← hx]
      exact hcongr (w.background (fun p => p.ticket != t) w.pending.length) _ rfl rfl
        (background_preserves P hcongr hstep _ _ w h)
    · split at hx <;> simp at hx
  | poll t => simp [World.exec] at hx
  | cell c => exact absurd hx (World.exec_cell_ne_crash c w w')
  | yield =>
    rw [World.exec_yield_crash hx]
    exact hcongr w _ rfl rfl h
  | task op =>
    rw [World.exec_task_crash hx]
    exact hcongr w _ rfl rfl h
  | weak q op => exact absurd hx (World.exec_weak_ne_crash w w' q op)
  | tls key put => exact absurd hx (World.exec_tls_ne_crash w w' key put)

/-- `w` is tame and each of its crash states is a crash state of `w0`. -/
private def Within (w0 w : World) : Prop := Tame w ∧ ∀ d, crashStates w d → crashStates w0 d

private theorem within_refl {w : World} (h : Tame w) : Within w w := ⟨h, fun _ hc => hc⟩

private theorem within_congr (w0 w w' : World) (hd : w'.disk = w.disk)
    (hp : w'.pending = w.pending) (h : Within w0 w) : Within w0 w' :=
  ⟨h.1.congr hd hp, fun d hc => h.2 d ((crashStates_congr hd hp d).mp hc)⟩

private theorem within_step (w0 w : World) (i : Nat) (fate : Option Nat) (h : Within w0 w) :
    Within w0 (w.completeAt i fate) :=
  ⟨h.1.completeAt i fate, fun d hc => h.2 d (crashStates_completeAt h.1 i fate hc)⟩

/-- Background completions keep a world tame. -/
theorem Tame.background {w : World} (h : Tame w) (allow : Pending → Bool) (budget : Nat) :
    Tame (w.background allow budget) :=
  (background_preserves (Within w) (within_congr w) (within_step w) allow budget w
    (within_refl h)).1

/-- Completing a ticket after the requests it waits for keeps a world tame. -/
theorem Tame.completeTicket {w : World} (h : Tame w) (t : Nat) (fate : Option Nat) :
    Tame (w.completeTicket t fate) :=
  (completeTicket_preserves (Within w) (within_congr w) (within_step w) w t fate
    (within_refl h)).1

/-- A draw, emit, wait, poll, cell operation or yield that returns keeps a world tame. -/
theorem Tame.exec_next {w w' : World} {e : Eff} (h : Tame w) (he : ∀ r, e ≠ .issue r)
    {x : e.Resp} (hx : w.exec e = .next x w') : Tame w' :=
  (exec_preserves_next (Within w) (within_congr w) (within_step w) he hx (within_refl h)).1

/-- The world at the cut of a wait at which the process dies is tame. -/
theorem Tame.exec_crash {w w' : World} {e : Eff} (h : Tame w) (he : ∀ r, e ≠ .issue r)
    (hx : w.exec e = .crash w') : Tame w' :=
  (exec_preserves_crash (Within w) (within_congr w) (within_step w) he hx (within_refl h)).1

/-- Background completions of a tame world only remove crash states. -/
theorem crashStates_background {w : World} (h : Tame w) (allow : Pending → Bool) (budget : Nat)
    {d : Disk} (hc : crashStates (w.background allow budget) d) : crashStates w d :=
  (background_preserves (Within w) (within_congr w) (within_step w) allow budget w
    (within_refl h)).2 d hc

/-- Completing a ticket of a tame world only removes crash states. -/
theorem crashStates_completeTicket {w : World} (h : Tame w) (t : Nat) (fate : Option Nat)
    {d : Disk} (hc : crashStates (w.completeTicket t fate) d) : crashStates w d :=
  (completeTicket_preserves (Within w) (within_congr w) (within_step w) w t fate
    (within_refl h)).2 d hc

/-- A draw, emit, wait, poll, cell operation or yield of a tame world only removes crash states. -/
theorem crashStates_exec_next {w w' : World} {e : Eff} (h : Tame w) (he : ∀ r, e ≠ .issue r)
    {x : e.Resp} (hx : w.exec e = .next x w') {d : Disk} (hc : crashStates w' d) :
    crashStates w d :=
  (exec_preserves_next (Within w) (within_congr w) (within_step w) he hx (within_refl h)).2 d hc

/-- Every crash state at the cut of a wait that dies is a crash state before the wait. -/
theorem crashStates_exec_crash {w w' : World} {e : Eff} (h : Tame w) (he : ∀ r, e ≠ .issue r)
    (hx : w.exec e = .crash w') {d : Disk} (hc : crashStates w' d) : crashStates w d :=
  (exec_preserves_crash (Within w) (within_congr w) (within_step w) he hx (within_refl h)).2 d hc

/--
A cell operation leaves the crash states exactly as they are. Cells are process memory: a
crash state is a disk, and it depends on the disk and the pending requests only.
-/
theorem crashStates_exec_cell {w w' : World} {c : CellOp} {r : c.Resp}
    (hx : w.exec (.cell c) = .next r w') (d : Disk) : crashStates w' d ↔ crashStates w d := by
  obtain ⟨cs, -, rfl⟩ := World.exec_cell_next hx
  exact Iff.rfl

/-- A cell operation keeps a crash invariant. No premise on the world is needed. -/
theorem CrashSafe.exec_cell {I : Disk → Prop} {w w' : World} {c : CellOp} {r : c.Resp}
    (hs : CrashSafe I w) (hx : w.exec (.cell c) = .next r w') : CrashSafe I w' :=
  fun d hc => hs d ((crashStates_exec_cell hx d).mp hc)

/-- A cell operation keeps a world tame. -/
theorem Tame.exec_cell {w w' : World} {c : CellOp} {r : c.Resp} (h : Tame w)
    (hx : w.exec (.cell c) = .next r w') : Tame w' :=
  h.exec_next (fun _ he => by cases he) hx

/-- A new run starts without cells: the handles of the previous run name nothing. -/
theorem reboot_cells (d : Disk) (tape : Nat → Nat) : (reboot d tape).cells = [] := rfl

/-- Background completions of a tame world keep a crash invariant. -/
theorem CrashSafe.background {I : Disk → Prop} {w : World} (hs : CrashSafe I w) (h : Tame w)
    (allow : Pending → Bool) (budget : Nat) : CrashSafe I (w.background allow budget) :=
  fun d hc => hs d (crashStates_background h allow budget hc)

/-- Completing a ticket of a tame world keeps a crash invariant. -/
theorem CrashSafe.completeTicket {I : Disk → Prop} {w : World} (hs : CrashSafe I w) (h : Tame w)
    (t : Nat) (fate : Option Nat) : CrashSafe I (w.completeTicket t fate) :=
  fun d hc => hs d (crashStates_completeTicket h t fate hc)

/-- A draw, emit, wait, poll, cell operation or yield of a tame world keeps a crash invariant. -/
theorem CrashSafe.exec_next {I : Disk → Prop} {w w' : World} {e : Eff} (hs : CrashSafe I w)
    (h : Tame w) (he : ∀ r, e ≠ .issue r) {x : e.Resp} (hx : w.exec e = .next x w') :
    CrashSafe I w' :=
  fun d hc => hs d (crashStates_exec_next h he hx hc)

/-- A crash invariant of a tame world holds at the cut of a wait at which the process dies. -/
theorem CrashSafe.exec_crash {I : Disk → Prop} {w w' : World} {e : Eff} (hs : CrashSafe I w)
    (h : Tame w) (he : ∀ r, e ≠ .issue r) (hx : w.exec e = .crash w') : CrashSafe I w' :=
  fun d hc => hs d (crashStates_exec_crash h he hx hc)

/-! ## An issue

```text
 w --background completions--> w1 --append (t, r, mark) to pending--> w'

 crashStates w'  =  crash states of w1.disk with r in flight next to the pending requests of w1
 crashStates w1 within crashStates w' : the request may have done nothing yet
 crashStates w1 within crashStates w  : the background part issues nothing
```

The laws below hold for every `w1` and `w'` with the disk of `w1` and one more pending request.
`exec_issue` gives both facts for the world an issue returns.
-/

/-- The world an issue appends its request to: `w` after the background completions. -/
abbrev beforeIssue (w : World) : World := w.background (fun _ => true) w.pending.length

/--
An issue returns the next ticket. Its request is pending after the background completions, or
completed there at once when it is instant (a close).
-/
theorem exec_issue_eq (w : World) (r : Request) :
    w.exec (.issue r) = .next (beforeIssue w).next
      (if r.instant then (w.issuedAt r).completeAt (beforeIssue w).pending.length none
        else w.issuedAt r) := rfl

/-- An issue of a request that is not instant returns the next ticket. Its request is pending
after the background completions. -/
theorem exec_issue (w : World) (r : Request) (hr : r.instant = false := by rfl) :
    ∃ t w', w.exec (.issue r) = .next t w' ∧
      w'.disk = (w.background (fun _ => true) w.pending.length).disk ∧
      w'.pending = (w.background (fun _ => true) w.pending.length).pending ++
        [⟨t, r, (w.background (fun _ => true) w.pending.length).disk.mark r⟩] :=
  ⟨_, w.issuedAt r, by rw [exec_issue_eq, hr]; rfl, rfl, rfl⟩

/-- The ticket, the disk and the pending requests of the world an issue of a request that is
not instant returned. -/
theorem exec_issue_inv {w w' : World} {r : Request} {t : Nat}
    (hx : w.exec (.issue r) = .next t w') (hr : r.instant = false := by rfl) :
    t = (beforeIssue w).next ∧ w'.disk = (beforeIssue w).disk ∧
      w'.pending = (beforeIssue w).pending ++ [⟨t, r, (beforeIssue w).disk.mark r⟩] := by
  rw [exec_issue_eq, hr] at hx
  simp only [Bool.false_eq_true, ite_false, Exec.next.injEq] at hx
  obtain ⟨rfl, rfl⟩ := hx
  exact ⟨rfl, rfl, rfl⟩

/--
A predicate that holds of the world an issue appends its request to, and that every completion
keeps, holds of the world the issue returns.
-/
theorem exec_issue_preserves {P : World → Prop} {w w' : World} {r : Request} {t : Nat}
    (hx : w.exec (.issue r) = .next t w') (happ : P (w.issuedAt r))
    (hstep : ∀ v i fate, P v → P (v.completeAt i fate)) : P w' := by
  rw [exec_issue_eq, Exec.next.injEq] at hx
  obtain ⟨-, rfl⟩ := hx
  split
  · exact hstep _ _ _ happ
  · exact happ

/-- The issue of a close: the background pass, then the close completes at once. -/
theorem exec_issue_close (w : World) (id : Nat) :
    w.exec (.issue (.close id)) = .next (beforeIssue w).next
      { beforeIssue w with
        disk := ((beforeIssue w).disk.completeClose id).2.1
        done := (beforeIssue w).done ++ [((beforeIssue w).next, .unit (.Ok ()))]
        next := (beforeIssue w).next + 1
        trace := (beforeIssue w).trace ++ [.issued (beforeIssue w).next (.close id),
          .done (beforeIssue w).next (.close id) true] } := by
  rw [exec_issue_eq]
  simp only [Request.instant, ite_true, Exec.next.injEq, true_and]
  unfold World.completeAt
  simp only [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero,
    List.eraseIdx_append_of_length_le (Nat.le_refl _), List.eraseIdx_cons_zero, List.append_nil,
    Disk.complete, Disk.completeClose_reply, Disk.completeClose_used, Nat.add_zero,
    List.append_assoc, List.cons_append, List.nil_append, Reply.isOk]

/-- The world an issue of an instant request returned: the request completed at once. -/
theorem exec_issue_instant_inv {w w' : World} {r : Request} {t : Nat}
    (hx : w.exec (.issue r) = .next t w') (hr : r.instant = true) :
    t = (beforeIssue w).next ∧
      w' = (w.issuedAt r).completeAt (beforeIssue w).pending.length none := by
  rw [exec_issue_eq, hr] at hx
  simp only [ite_true, Exec.next.injEq] at hx
  exact ⟨hx.1.symm, hx.2.symm⟩

/-- An issue never dies and never hangs. -/
theorem exec_issue_ne_crash (w w' : World) (r : Request) : w.exec (.issue r) ≠ .crash w' := by
  simp [World.exec]

/-- With nothing pending an issue changes the disk in nothing and its request alone is pending. -/
theorem exec_issue_of_pending_nil {w : World} (hp : w.pending = []) (r : Request)
    (hr : r.instant = false := by rfl) :
    ∃ w', w.exec (.issue r) = .next w.next w' ∧ w'.disk = w.disk ∧
      w'.pending = [⟨w.next, r, w.disk.mark r⟩] := by
  have hb : w.background (fun _ => true) w.pending.length = w := by rw [hp]; rfl
  obtain ⟨t, w', hx, hd, hpend⟩ := exec_issue w r hr
  have ht := (exec_issue_inv hx hr).1
  rw [hb] at hd hpend
  simp only [beforeIssue, hb] at ht
  subst ht
  exact ⟨w', hx, hd, by rw [hpend, hp]; rfl⟩

/-- The crash states after an issue: the request is in flight next to the pending ones. -/
theorem crashStates_issue_iff {w1 w' : World} {t m : Nat} {r : Request} (hd : w'.disk = w1.disk)
    (hp : w'.pending = w1.pending ++ [⟨t, r, m⟩]) (d : Disk) :
    crashStates w' d ↔ w1.disk.crashStates ((r, m) :: inflight w1) d := by
  unfold crashStates inflight
  rw [hd, hp, List.map_append]
  exact crashStates_perm (List.perm_append_singleton _ _) _ _

/-- An issue only adds crash states: the request may have done nothing when the process dies. -/
theorem crashStates_issue_mono {w1 w' : World} {t m : Nat} {r : Request} (h : Tame w1)
    (hd : w'.disk = w1.disk) (hp : w'.pending = w1.pending ++ [⟨t, r, m⟩]) {d : Disk}
    (hc : crashStates w1 d) : crashStates w' d :=
  (crashStates_issue_iff hd hp d).mpr (Disk.crashStates_cons h.disk r m hc)

/-- The background completions of an issue step only remove crash states. -/
theorem crashStates_issue_background {w : World} (h : Tame w) {d : Disk}
    (hc : crashStates (beforeIssue w) d) : crashStates w d :=
  crashStates_background h _ _ hc

/-- An issued read, sync, scan or close adds no crash state. -/
theorem crashStates_issue_leavesNothing {w1 w' : World} {t m : Nat} {r : Request}
    (hr : r.leavesNothing = true) (hd : w'.disk = w1.disk)
    (hp : w'.pending = w1.pending ++ [⟨t, r, m⟩]) (d : Disk) :
    crashStates w' d ↔ crashStates w1 d :=
  (crashStates_issue_iff hd hp d).trans (crashStates_skip hr m _ _ _)

/-- The crash states of the world an issue returned. -/
theorem crashStates_exec_issue_iff {w w' : World} {r : Request} {t : Nat}
    (hx : w.exec (.issue r) = .next t w') (d : Disk) (hr : r.instant = false := by rfl) :
    crashStates w' d ↔ (beforeIssue w).disk.crashStates
      ((r, (beforeIssue w).disk.mark r) :: inflight (beforeIssue w)) d :=
  crashStates_issue_iff (exec_issue_inv hx hr).2.1 (exec_issue_inv hx hr).2.2 d

/-- The issue step of a tame world keeps every crash state its background part left. -/
theorem crashStates_exec_issue_mono {w w' : World} {r : Request} {t : Nat} (h : Tame w)
    (hx : w.exec (.issue r) = .next t w') {d : Disk} (hc : crashStates (beforeIssue w) d)
    (hr : r.instant = false := by rfl) : crashStates w' d :=
  crashStates_issue_mono (h.background _ _) (exec_issue_inv hx hr).2.1
    (exec_issue_inv hx hr).2.2 hc

/-- With nothing pending the crash states after an issue are those of the one request. -/
theorem crashStates_issue_of_pending_nil {w w' : World} {r : Request} {t : Nat}
    (hp : w.pending = []) (hx : w.exec (.issue r) = .next t w') (d : Disk)
    (hr : r.instant = false := by rfl) :
    crashStates w' d ↔ w.disk.crashStates [(r, w.disk.mark r)] d := by
  obtain ⟨w2, hx2, hd, hpend⟩ := exec_issue_of_pending_nil hp r hr
  rw [hx] at hx2
  simp only [Exec.next.injEq] at hx2
  obtain ⟨_, rfl⟩ := hx2
  unfold crashStates inflight
  rw [hd, hpend]
  rfl

/-! ## Issues that keep a world tame -/

/-- The requests whose issue keeps `w1` tame: a write or resize names a handle of this run. -/
structure Issuable (w1 : World) (r : Request) : Prop where
  handle : ∀ id, r.logs? = some id → (w1.disk.handle? id).isSome

/-- A tame world with an issuable request appended to its pending requests is tame. -/
theorem Tame.issue {w1 w' : World} {t m : Nat} {r : Request} (h : Tame w1) (hi : Issuable w1 r)
    (hd : w'.disk = w1.disk) (hp : w'.pending = w1.pending ++ [⟨t, r, m⟩]) : Tame w' := by
  refine ⟨hd ▸ h.disk, fun p hpm id hl => ?_⟩
  rw [hd]
  rw [hp, List.mem_append, List.mem_singleton] at hpm
  rcases hpm with hp1 | rfl
  · exact h.handles p hp1 id hl
  · exact hi.handle id hl

/--
`Issuable` is the weakest condition: the world with the request appended is tame exactly when
the world before is tame and the request is issuable.
-/
theorem tame_issue_iff {w1 w' : World} {t m : Nat} {r : Request} (hd : w'.disk = w1.disk)
    (hp : w'.pending = w1.pending ++ [⟨t, r, m⟩]) : Tame w' ↔ Tame w1 ∧ Issuable w1 r := by
  refine ⟨fun h => ?_, fun h => h.1.issue h.2 hd hp⟩
  have hold : ∀ q ∈ w1.pending, q ∈ w'.pending := fun q hq => by
    rw [hp]
    exact List.mem_append_left _ hq
  have hnew : (⟨t, r, m⟩ : Pending) ∈ w'.pending := by
    rw [hp]
    exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
  refine ⟨⟨hd ▸ h.disk, fun p hpm id hl => ?_⟩, ⟨fun id hl => ?_⟩⟩
  · exact hd ▸ h.handles p (hold p hpm) id hl
  · exact hd ▸ h.handles _ hnew id hl

/-- An issue of an issuable request keeps a world tame. -/
theorem Tame.exec_issue {w w' : World} {r : Request} {t : Nat} (h : Tame w)
    (hi : Issuable (beforeIssue w) r) (hx : w.exec (.issue r) = .next t w') : Tame w' := by
  cases hr : r.instant
  · exact (h.background _ _).issue hi (exec_issue_inv hx hr).2.1 (exec_issue_inv hx hr).2.2
  · obtain ⟨-, rfl⟩ := exec_issue_instant_inv hx hr
    exact ((h.background _ _).issue (w' := w.issuedAt r) hi rfl rfl).completeAt _ _

/-- A read, a sync, a scan and a close are always issuable. -/
theorem issuable_of_leavesNothing (w1 : World) {r : Request} (hr : r.leavesNothing = true) :
    Issuable w1 r := by
  cases r <;> refine ⟨?_⟩ <;> intros <;> simp_all [Request.logs?, Request.leavesNothing]

/-- A write is issuable when its handle is one of this run. -/
theorem issuable_write {w1 : World} {id : Nat} (hh : (w1.disk.handle? id).isSome) (offset : Nat)
    (bytes : Bytes) (sync : Bool) : Issuable w1 (.write id offset bytes sync) := by
  refine ⟨fun id' hl => ?_⟩
  simp only [Request.logs?, Option.some.injEq] at hl
  exact hl ▸ hh

/-- An open is always issuable. -/
theorem issuable_open (w1 : World) (part : String) (nm : Bytes) (vlo vhi : Nat) :
    Issuable w1 (.open part nm vlo vhi) :=
  ⟨fun id hl => by simp [Request.logs?] at hl⟩

/-- A resize is issuable when its handle is one of this run, for every target. -/
theorem issuable_resize {w1 : World} {id : Nat} (hh : (w1.disk.handle? id).isSome)
    (len : Nat) : Issuable w1 (.resize id len) := by
  refine ⟨fun id' hl => ?_⟩
  simp only [Request.logs?, Option.some.injEq] at hl
  exact hl ▸ hh

/-- A remove is always issuable. -/
theorem issuable_remove (w1 : World) (part : String) (nm : Option Bytes) :
    Issuable w1 (.remove part nm) :=
  ⟨fun id hl => by simp [Request.logs?] at hl⟩

/-- An issued read, sync, scan or close keeps a crash invariant. -/
theorem CrashSafe.issue_leavesNothing {I : Disk → Prop} {w1 w' : World} {t m : Nat}
    {r : Request} (hs : CrashSafe I w1) (hr : r.leavesNothing = true) (hd : w'.disk = w1.disk)
    (hp : w'.pending = w1.pending ++ [⟨t, r, m⟩]) : CrashSafe I w' :=
  fun d hc => hs d ((crashStates_issue_leavesNothing hr hd hp d).mp hc)

/-- The issue step of a read, sync, scan or close keeps a world tame and a crash invariant. -/
theorem CrashSafe.exec_issue_leavesNothing {I : Disk → Prop} {w w' : World} {r : Request}
    {t : Nat} (hs : CrashSafe I w) (h : Tame w) (hr : r.leavesNothing = true)
    (hx : w.exec (.issue r) = .next t w') : Tame w' ∧ CrashSafe I w' := by
  refine ⟨h.exec_issue (issuable_of_leavesNothing _ hr) hx, ?_⟩
  cases hi : r.instant
  · exact (hs.background h _ _).issue_leavesNothing hr (exec_issue_inv hx hi).2.1
      (exec_issue_inv hx hi).2.2
  · obtain ⟨-, rfl⟩ := exec_issue_instant_inv hx hi
    exact ((hs.background h _ _).issue_leavesNothing (w' := w.issuedAt r) hr rfl rfl).completeAt
      ((h.background _ _).issue (w' := w.issuedAt r) (issuable_of_leavesNothing _ hr) rfl rfl) _ _

/-- A crash invariant that holds after an issue held in the world the request was appended to. -/
theorem CrashSafe.of_issue {I : Disk → Prop} {w1 w' : World} {t m : Nat} {r : Request}
    (hs : CrashSafe I w') (h : Tame w1) (hd : w'.disk = w1.disk)
    (hp : w'.pending = w1.pending ++ [⟨t, r, m⟩]) : CrashSafe I w1 :=
  fun d hc => hs d (crashStates_issue_mono h hd hp hc)

end Commonware.Runtime
