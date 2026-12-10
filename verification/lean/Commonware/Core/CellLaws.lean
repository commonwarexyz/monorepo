import Commonware.Core.Run

/-!
# A cell operation is not a storage step

```text
 w.exec (.cell c)  =  next r { w with cells := cs }     when  c.step w.cells = some (r, cs)
                   =  hang                              when  c.step w.cells = none
```

- `World.exec_cell_next`: an operation that returns changed nothing but the cells.
- `World.exec_cell_frame`: the disk, the pending requests, the stored replies, the next ticket,
  the oracle, its position and the trace are the same. So a cell operation consumes no oracle
  answer, runs no background pass and completes no request.
- `World.exec_cell_ne_crash`: the process cannot die at a cell operation.
- `World.exec_cell_hang`: an operation never returns exactly when it is a `lock` of a cell that
  is not free or an `rlock` of a cell that is held.
- `CellOp.step_*`: the step of each operation on a known cell.
- `World.exec_cells`, `World.exec_crash_cells`: the converse frame. An effect that is not a
  cell operation leaves every cell as it is: when it returns and at a crash.
-/

namespace Commonware

namespace CellOp

variable {cs : List CellSlot} {id : Nat}

@[simp] theorem step_new (v : Val) (cs : List CellSlot) :
    (CellOp.new v).step cs = some (cs.length, cs ++ [⟨v, .free⟩]) := rfl

@[simp] theorem step_get (id : Nat) (cs : List CellSlot) :
    (CellOp.get id).step cs = some (cs[id]?.map (·.value), cs) := rfl

/-- A read-modify-write of a cell: the old value comes back, the new one is stored. -/
theorem step_upd {s : CellSlot} {u : CellUpd} {v : Val} (h : cs[id]? = some s)
    (hu : u.apply s.value = some v) :
    (CellOp.upd id u).step cs = some (some s.value, cs.set id { s with value := v }) := by
  simp [step, h, hu]

/-- A `lock` of a free cell takes it and answers its value. -/
theorem step_lock_free {v : Val} (h : cs[id]? = some ⟨v, .free⟩) :
    (CellOp.lock id).step cs = some (some v, cs.set id ⟨v, .held⟩) := by
  simp [step, h, CellSlot.acquire]

/-- A `lock` of a cell that is not free cannot run. -/
theorem step_lock_busy {s : CellSlot} (h : cs[id]? = some s) (hl : s.lock ≠ .free) :
    (CellOp.lock id).step cs = none := by
  obtain ⟨v, l⟩ := s
  cases l <;> simp_all [step, CellSlot.acquire]

theorem step_tryLock_free {v : Val} (h : cs[id]? = some ⟨v, .free⟩) :
    (CellOp.tryLock id).step cs = some (some (some v), cs.set id ⟨v, .held⟩) := by
  simp [step, h, CellSlot.acquire]

/-- A `tryLock` of a cell that is not free answers busy and changes nothing. -/
theorem step_tryLock_busy {s : CellSlot} (h : cs[id]? = some s) (hl : s.lock ≠ .free) :
    (CellOp.tryLock id).step cs = some (some none, cs) := by
  obtain ⟨v, l⟩ := s
  cases l <;> simp_all [step, CellSlot.acquire]

/-- An `unlock` of a held cell frees it and stores the value. -/
theorem step_unlock_held {v v' : Val} (h : cs[id]? = some ⟨v, .held⟩) :
    (CellOp.unlock id v').step cs = some (true, cs.set id ⟨v', .free⟩) := by
  simp [step, h]

/-- An `rlock` of a cell that is not held adds one shared holder. -/
theorem step_rlock_free {v : Val} (h : cs[id]? = some ⟨v, .free⟩) :
    (CellOp.rlock id).step cs = some (some v, cs.set id ⟨v, .shared 0⟩) := by
  simp [step, h, CellSlot.share]

theorem step_rlock_shared {v : Val} {n : Nat} (h : cs[id]? = some ⟨v, .shared n⟩) :
    (CellOp.rlock id).step cs = some (some v, cs.set id ⟨v, .shared (n + 1)⟩) := by
  simp [step, h, CellSlot.share]

/-- An `rlock` of a held cell cannot run. -/
theorem step_rlock_held {v : Val} (h : cs[id]? = some ⟨v, .held⟩) :
    (CellOp.rlock id).step cs = none := by
  simp [step, h, CellSlot.share]

/-- A `tryRlock` of a held cell answers busy and changes nothing. -/
theorem step_tryRlock_held {v : Val} (h : cs[id]? = some ⟨v, .held⟩) :
    (CellOp.tryRlock id).step cs = some (some none, cs) := by
  simp [step, h, CellSlot.share]

theorem step_runlock_last {v : Val} (h : cs[id]? = some ⟨v, .shared 0⟩) :
    (CellOp.runlock id).step cs = some (true, cs.set id ⟨v, .free⟩) := by
  simp [step, h, CellSlot.unshare]

theorem step_runlock_more {v : Val} {n : Nat} (h : cs[id]? = some ⟨v, .shared (n + 1)⟩) :
    (CellOp.runlock id).step cs = some (true, cs.set id ⟨v, .shared n⟩) := by
  simp [step, h, CellSlot.unshare]

/-- A `downgrade` of a held cell leaves one shared holder and stores the value. -/
theorem step_downgrade_held {v v' : Val} (h : cs[id]? = some ⟨v, .held⟩) :
    (CellOp.downgrade id v').step cs = some (true, cs.set id ⟨v', .shared 0⟩) := by
  simp [step, h]

/-- An operation cannot run exactly when it is a `lock` or an `rlock` that has to wait. -/
theorem step_eq_none {c : CellOp} (h : c.step cs = none) :
    (∃ id s, c = .lock id ∧ cs[id]? = some s ∧ s.lock ≠ .free) ∨
      ∃ id v, c = .rlock id ∧ cs[id]? = some ⟨v, .held⟩ := by
  cases c with
  | lock id =>
    cases hs : cs[id]? with
    | none => simp [step, hs] at h
    | some s =>
      refine .inl ⟨id, s, rfl, hs, fun hf => ?_⟩
      obtain ⟨v, l⟩ := s
      simp only at hf
      subst hf
      simp [step, hs, CellSlot.acquire] at h
  | rlock id =>
    cases hs : cs[id]? with
    | none => simp [step, hs] at h
    | some s =>
      obtain ⟨v, l⟩ := s
      cases l with
      | held => exact .inr ⟨id, v, rfl, hs⟩
      | free => simp [step, hs, CellSlot.share] at h
      | shared n => simp [step, hs, CellSlot.share] at h
  | new v => simp [step] at h
  | get id => simp [step] at h
  | upd id u => simp only [step] at h; (repeat' split at h) <;> simp at h
  | tryLock id => simp only [step] at h; (repeat' split at h) <;> simp at h
  | unlock id v => simp only [step] at h; (repeat' split at h) <;> simp at h
  | tryRlock id => simp only [step] at h; (repeat' split at h) <;> simp at h
  | runlock id => simp only [step] at h; (repeat' split at h) <;> simp at h
  | downgrade id v => simp only [step] at h; (repeat' split at h) <;> simp at h

end CellOp

end Commonware

namespace World

open Commonware

variable {w w' : World} {c : CellOp}

/-- The world with cell `id` replaced. Nothing else changes. -/
def setCell (w : World) (id : Nat) (s : CellSlot) : World := { w with cells := w.cells.set id s }

/-- The world with one more cell. Its handle is the old number of cells. -/
def addCell (w : World) (s : CellSlot) : World := { w with cells := w.cells ++ [s] }

/-- One cell operation: `CellOp.step` on the cells, nothing else. -/
theorem exec_cell (c : CellOp) (w : World) :
    w.exec (.cell c) = match c.step w.cells with
      | some (r, cells) => .next r { w with cells := cells }
      | none => .hang := rfl

/-- A cell operation that can run returns its answer and replaces the cells. -/
theorem exec_cell_of_step {r : c.Resp} {cs : List CellSlot} (h : c.step w.cells = some (r, cs)) :
    w.exec (.cell c) = .next r { w with cells := cs } := by
  rw [exec_cell, h]

/-- A cell operation that cannot run never returns. -/
theorem exec_cell_of_step_none (h : c.step w.cells = none) : w.exec (.cell c) = .hang := by
  rw [exec_cell, h]

/-- A cell operation that returned changed nothing but the cells. -/
theorem exec_cell_next {r : c.Resp} (h : w.exec (.cell c) = .next r w') :
    ∃ cs, c.step w.cells = some (r, cs) ∧ w' = { w with cells := cs } := by
  rw [exec_cell] at h
  cases hs : c.step w.cells with
  | none => rw [hs] at h; exact absurd h (by simp)
  | some x =>
    obtain ⟨r', cs⟩ := x
    rw [hs] at h
    simp only [Exec.next.injEq] at h
    exact ⟨cs, by rw [h.1], h.2.symm⟩

/--
A cell operation is not a storage step: the disk, the pending requests, the stored replies,
the next ticket, the oracle, its position and the trace are the same after it.
-/
theorem exec_cell_frame {r : c.Resp} (h : w.exec (.cell c) = .next r w') :
    w'.disk = w.disk ∧ w'.pending = w.pending ∧ w'.done = w.done ∧ w'.next = w.next ∧
      w'.tape = w.tape ∧ w'.pos = w.pos ∧ w'.trace = w.trace := by
  obtain ⟨cs, -, rfl⟩ := exec_cell_next h
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- The process cannot die at a cell operation. -/
theorem exec_cell_ne_crash (c : CellOp) (w w' : World) : w.exec (.cell c) ≠ .crash w' := by
  rw [exec_cell]
  cases c.step w.cells with
  | none => exact fun h => nomatch h
  | some x => exact fun h => nomatch h

/-- A cell operation never returns only as a `lock` or an `rlock` that has to wait. -/
theorem exec_cell_hang (h : w.exec (.cell c) = .hang) :
    (∃ id s, c = .lock id ∧ w.cells[id]? = some s ∧ s.lock ≠ .free) ∨
      ∃ id v, c = .rlock id ∧ w.cells[id]? = some ⟨v, .held⟩ := by
  rw [exec_cell] at h
  cases hs : c.step w.cells with
  | none => exact CellOp.step_eq_none hs
  | some x => rw [hs] at h; exact absurd h (by simp)

/--
A `tryLock` answers what the `lock` answers when that one can run, and busy otherwise. So the
operation that a poll asks with takes the same step as the awaited one.
-/
theorem exec_tryLock (id : Nat) (w : World) :
    w.exec (.cell (.tryLock id)) = match w.exec (.cell (.lock id)) with
      | .next (some v) w' => .next (some (some v)) w'
      | .next none w' => .next none w'
      | .crash w' => .crash w'
      | .hang => .next (some none) w := by
  simp only [exec_cell, CellOp.step]
  cases w.cells[id]? with
  | none => rfl
  | some s =>
    dsimp only
    cases s.acquire <;> rfl

/-- A `tryRlock` answers what the `rlock` answers when that one can run, and busy otherwise. -/
theorem exec_tryRlock (id : Nat) (w : World) :
    w.exec (.cell (.tryRlock id)) = match w.exec (.cell (.rlock id)) with
      | .next (some v) w' => .next (some (some v)) w'
      | .next none w' => .next none w'
      | .crash w' => .crash w'
      | .hang => .next (some none) w := by
  simp only [exec_cell, CellOp.step]
  cases w.cells[id]? with
  | none => rfl
  | some s =>
    dsimp only
    cases s.share <;> rfl

/-! ## Steps of a lock on a known cell -/

section known

variable {id : Nat} {v : Val}

/-- A `lock` of a free cell returns its value and holds the cell. -/
theorem exec_lock_of_free (h : w.cells[id]? = some ⟨v, .free⟩) :
    w.exec (.cell (.lock id)) = .next (some v) (w.setCell id ⟨v, .held⟩) :=
  exec_cell_of_step (CellOp.step_lock_free h)

/-- A `lock` of a cell that is not free never returns. -/
theorem exec_lock_of_busy {s : CellSlot} (h : w.cells[id]? = some s) (hl : s.lock ≠ .free) :
    w.exec (.cell (.lock id)) = .hang :=
  exec_cell_of_step_none (CellOp.step_lock_busy h hl)

/-- An `rlock` of a held cell never returns. -/
theorem exec_rlock_of_held (h : w.cells[id]? = some ⟨v, .held⟩) :
    w.exec (.cell (.rlock id)) = .hang :=
  exec_cell_of_step_none (CellOp.step_rlock_held h)

/-- An `unlock` of a held cell frees it with the new value. -/
theorem exec_unlock_of_held (h : w.cells[id]? = some ⟨v, .held⟩) (v' : Val) :
    w.exec (.cell (.unlock id v')) = .next true (w.setCell id ⟨v', .free⟩) :=
  exec_cell_of_step (CellOp.step_unlock_held h)

/-- A read-modify-write of a cell returns the old value and stores the new one. -/
theorem exec_upd {s : CellSlot} {u : CellUpd} (h : w.cells[id]? = some s)
    (hu : u.apply s.value = some v) :
    w.exec (.cell (.upd id u)) = .next (some s.value) (w.setCell id { s with value := v }) :=
  exec_cell_of_step (CellOp.step_upd h hu)

end known

/-! ## Storage steps do not touch the cells -/

theorem completeAt_cells (w : World) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).cells = w.cells := by
  unfold completeAt
  split <;> rfl

theorem background_cells (allow : Pending → Bool) (budget : Nat) (w : World) :
    (w.background allow budget).cells = w.cells := by
  induction budget generalizing w with
  | zero => rfl
  | succ n ih =>
    unfold background
    simp only
    split
    · rfl
    · split
      · rfl
      · rw [ih, completeAt_cells]
        rfl

theorem completeNow_cells (w : World) (t : Nat) (fate : Option Nat) :
    (w.completeNow t fate).cells = w.cells := by
  unfold completeNow
  split
  · exact completeAt_cells _ _ _
  · rfl

theorem drain_cells (sel : Pending → Bool) (w : World) : (w.drain sel).cells = w.cells := by
  unfold drain
  generalize w.pending.filter sel = l
  induction l generalizing w with
  | nil => rfl
  | cons q rest ih => rw [List.foldl_cons, ih, completeNow_cells]

theorem completeTicket_cells (w : World) (t : Nat) (fate : Option Nat) :
    (w.completeTicket t fate).cells = w.cells := by
  unfold completeTicket
  split
  · rfl
  · rw [completeNow_cells, drain_cells, background_cells]

/-- An effect that is not a cell operation leaves the cells as they are. -/
theorem exec_cells {e : Eff} (he : ∀ c, e ≠ .cell c) {r : e.Resp}
    (h : w.exec e = .next r w') : w'.cells = w.cells := by
  cases e with
  | draw => simp only [exec, Exec.next.injEq] at h; rw [← h.2]; rfl
  | emit ev => simp only [exec, Exec.next.injEq] at h; rw [← h.2]; rfl
  | issue q =>
    simp only [exec, Exec.next.injEq] at h
    rw [← h.2]
    split
    · rw [completeAt_cells]
      exact background_cells _ _ w
    · exact background_cells _ _ w
  | wait t =>
    simp only [exec] at h
    split at h
    · exact absurd h (by simp)
    · split at h
      · simp only [Exec.next.injEq] at h
        rw [← h.2, completeTicket_cells]
        exact background_cells _ _ w
      · exact absurd h (by simp)
  | poll t =>
    simp only [exec, Exec.next.injEq] at h
    rw [← h.2]
    exact background_cells _ _ w
  | cell c => exact absurd rfl (he c)
  | yield =>
    simp only [exec] at h
    split at h
    · exact absurd h (by simp)
    · simp only [Exec.next.injEq] at h; rw [← h.2]; rfl
  | task op => rcases exec_task_next h with rfl | rfl <;> rfl
  | weak p op =>
    simp only [exec, Exec.next.injEq] at h
    obtain ⟨_, _, hw⟩ := w.weakStep_eq p op
    rw [← h.2, hw]
  | tls key put => obtain ⟨_, rfl⟩ := exec_tls_next h; rfl

/-- The cells at a crash are the cells before the effect at which the process died. -/
theorem exec_crash_cells {e : Eff} (h : w.exec e = .crash w') : w'.cells = w.cells := by
  cases e with
  | wait t =>
    simp only [exec] at h
    split at h
    · simp only [Exec.crash.injEq] at h
      rw [← h]
      exact background_cells _ _ w
    · split at h <;> exact absurd h (by simp)
  | cell c => exact absurd h (exec_cell_ne_crash c w w')
  | yield =>
    simp only [exec] at h
    split at h
    · simp only [Exec.crash.injEq] at h; rw [← h]; rfl
    · exact absurd h (by simp)
  | task op => rw [exec_task_crash h]; rfl
  | _ => simp [exec] at h

/-- No cell operation changes the stored reply of a ticket. -/
theorem exec_cell_reply? {r : c.Resp} (h : w.exec (.cell c) = .next r w') (t : Nat) :
    w'.reply? t = w.reply? t := by
  obtain ⟨cs, -, rfl⟩ := exec_cell_next h
  rfl

end World
