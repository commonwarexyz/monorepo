import Commonware.Core.PollLaws
import Commonware.Core.SyncLaws

/-!
# Polling a future that takes a lock

An awaited `lock` waits. A polled one can be pending: `Future.poll` consumes one scheduling
draw at the lock, and asks with the operation that never blocks.

```text
 poll (m.lock >>= k)    draw not 0      (none, m.lock >>= k)      pending, the same future
                        draw 0, free    poll (k guard), the lock is held
                        draw 0, taken   (none, m.lock >>= k)      pending, the same future
```

- `wp_poll_lock_bind`, `wp_poll_rlock_bind`: the rule at the effect, exact.
- `wp_poll_cell_bind`: any other cell operation runs as it is.
- `Mutex.wp_poll_lock_of_free`, `Mutex.wp_poll_lock_of_busy`, `RwLock.wp_poll_read_of_held`,
  `RwLock.wp_poll_write_of_busy`: the typed forms on a known cell.
-/

namespace Commonware

variable {β : Type} {w : World}

/--
A poll at a `lock`. A draw that is not 0 leaves the future pending. After a 0 the lock is
taken when it is free and the poll goes on, and the future is pending when it is not.
-/
theorem wp_poll_lock_bind (id : Nat) (g : Option Val → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.lift (.op (.cell (.lock id)) .ret) >>= g)) Q w =
      if w.draw.1 = 0 then
        match w.draw.2.exec (.cell (.tryLock id)) with
        | .next (some (some v)) w' => wp (Future.poll (g (some v))) Q w'
        | .next (some none) w' => Q.ok (none, M.lift (.op (.cell (.lock id)) .ret) >>= g) w'
        | .next none w' => wp (Future.poll (g none)) Q w'
        | .crash w' => Q.crash w'
        | .hang => Q.div
      else Q.ok (none, M.lift (.op (.cell (.lock id)) .ret) >>= g) w.draw.2 := by
  rw [wp_poll_lift_bind, Prog.pollTree]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases w.draw.2.exec (.cell (.tryLock id)) with
    | next r w' =>
      rcases r with _ | _ | v
      · simp only [Prog.pollTree_ret, M.graft_ret, M.mapRest_id, M.pollOnce_bind_id]
      · rfl
      · simp only [Prog.pollTree_ret, M.graft_ret, M.mapRest_id, M.pollOnce_bind_id]
    | crash w' => rfl
    | hang => rfl
  · simp only [hd, ↓reduceIte]

/-- A poll at an `rlock`: as at a `lock`, with the shared operation that never blocks. -/
theorem wp_poll_rlock_bind (id : Nat) (g : Option Val → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.lift (.op (.cell (.rlock id)) .ret) >>= g)) Q w =
      if w.draw.1 = 0 then
        match w.draw.2.exec (.cell (.tryRlock id)) with
        | .next (some (some v)) w' => wp (Future.poll (g (some v))) Q w'
        | .next (some none) w' => Q.ok (none, M.lift (.op (.cell (.rlock id)) .ret) >>= g) w'
        | .next none w' => wp (Future.poll (g none)) Q w'
        | .crash w' => Q.crash w'
        | .hang => Q.div
      else Q.ok (none, M.lift (.op (.cell (.rlock id)) .ret) >>= g) w.draw.2 := by
  rw [wp_poll_lift_bind, Prog.pollTree]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases w.draw.2.exec (.cell (.tryRlock id)) with
    | next r w' =>
      rcases r with _ | _ | v
      · simp only [Prog.pollTree_ret, M.graft_ret, M.mapRest_id, M.pollOnce_bind_id]
      · rfl
      · simp only [Prog.pollTree_ret, M.graft_ret, M.mapRest_id, M.pollOnce_bind_id]
    | crash w' => rfl
    | hang => rfl
  · simp only [hd, ↓reduceIte]

/-- A poll runs a cell operation that is no `lock` and no `rlock` as an await does. -/
theorem wp_poll_cell_bind (c : CellOp) (g : c.Resp → Future β) (Q : Post (Option β × Future β))
    (hl : ∀ id, c ≠ .lock id) (hr : ∀ id, c ≠ .rlock id) :
    wp (Future.poll (M.cell c >>= g)) Q w = match c.step w.cells with
      | some (r, cs) => wp (Future.poll (g r)) Q { w with cells := cs }
      | none => Q.div := by
  show wp (Future.poll (M.lift (.op (.cell c) .ret) >>= g)) Q w = _
  rw [wp_poll_op_bind _ _ _ (fun _ h => by cases h)
    (fun id => ⟨fun h => hl id (Eff.cell.inj h), fun h => hr id (Eff.cell.inj h)⟩)
    (fun h => by cases h),
    World.exec_cell]
  cases c.step w.cells <;> rfl

namespace Sync

variable {T : Type} [Cell T]

/-- Code after a `lock`, by the effect and the decoding of its answer. -/
theorem Mutex.lock_bind_eq (m : Mutex T) (k : MutexGuard T → M β) :
    m.lock >>= k = M.lift (.op (.cell (.lock m.id)) .ret) >>= fun r =>
      decode r >>= fun x => k ⟨m, x⟩ := by
  simp only [Mutex.lock, lockCell, bind_assoc, pure_bind]
  rfl

theorem RwLock.read_bind_eq (l : RwLock T) (k : ReadGuard T → M β) :
    l.read >>= k = M.lift (.op (.cell (.rlock l.id)) .ret) >>= fun r =>
      decode r >>= fun x => k ⟨l, x⟩ := by
  simp only [RwLock.read, rlockCell, bind_assoc, pure_bind]
  rfl

theorem RwLock.write_bind_eq (l : RwLock T) (k : WriteGuard T → M β) :
    l.write >>= k = M.lift (.op (.cell (.lock l.id)) .ret) >>= fun r =>
      decode r >>= fun x => k ⟨l, x⟩ := by
  simp only [RwLock.write, lockCell, bind_assoc, pure_bind]
  rfl

/--
A polled `lock` of a free mutex. A draw that is not 0 leaves the same future pending. After
a 0 the lock is taken and the poll goes on with the guard.
-/
theorem Mutex.wp_poll_lock_of_free {m : Mutex T} {x : T} (h : w.Holds m.id x .free)
    (k : MutexGuard T → Future β) (Q : Post (Option β × Future β)) :
    wp (Future.poll (m.lock >>= k)) Q w =
      if w.draw.1 = 0 then
        wp (Future.poll (k ⟨m, x⟩)) Q (w.draw.2.setCell m.id ⟨Cell.enc x, .held⟩)
      else Q.ok (none, m.lock >>= k) w.draw.2 := by
  have h1 : w.draw.2.cells[m.id]? = some ⟨Cell.enc x, .free⟩ := h
  rw [Mutex.lock_bind_eq, wp_poll_lock_bind,
    World.exec_cell_of_step (CellOp.step_tryLock_free h1)]
  simp only [decode, Cell.dec_enc, pure_bind]
  rfl

/-- A polled `lock` of a mutex that is not free is pending. The same future is left. -/
theorem Mutex.wp_poll_lock_of_busy {m : Mutex T} {s : CellSlot} (h : w.cells[m.id]? = some s)
    (hl : s.lock ≠ .free) (k : MutexGuard T → Future β) (Q : Post (Option β × Future β)) :
    wp (Future.poll (m.lock >>= k)) Q w = Q.ok (none, m.lock >>= k) w.draw.2 := by
  have h1 : w.draw.2.cells[m.id]? = some s := h
  rw [Mutex.lock_bind_eq, wp_poll_lock_bind,
    World.exec_cell_of_step (CellOp.step_tryLock_busy h1 hl)]
  simp

/-- A polled `read` of a lock that a writer holds is pending. The same future is left. -/
theorem RwLock.wp_poll_read_of_held {l : RwLock T} {v : Val}
    (h : w.cells[l.id]? = some ⟨v, .held⟩) (k : ReadGuard T → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (l.read >>= k)) Q w = Q.ok (none, l.read >>= k) w.draw.2 := by
  have h1 : w.draw.2.cells[l.id]? = some ⟨v, .held⟩ := h
  rw [RwLock.read_bind_eq, wp_poll_rlock_bind,
    World.exec_cell_of_step (CellOp.step_tryRlock_held h1)]
  simp

/-- A polled `write` of a lock that anybody holds is pending. The same future is left. -/
theorem RwLock.wp_poll_write_of_busy {l : RwLock T} {s : CellSlot}
    (h : w.cells[l.id]? = some s) (hl : s.lock ≠ .free) (k : WriteGuard T → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (l.write >>= k)) Q w = Q.ok (none, l.write >>= k) w.draw.2 := by
  have h1 : w.draw.2.cells[l.id]? = some s := h
  rw [RwLock.write_bind_eq, wp_poll_lock_bind,
    World.exec_cell_of_step (CellOp.step_tryLock_busy h1 hl)]
  simp

end Sync

end Commonware
