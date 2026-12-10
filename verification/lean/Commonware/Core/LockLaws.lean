import Commonware.Core.Until
import Commonware.Core.SyncLaws

/-!
# Mutual exclusion

While a cell is held exclusively, no other task gets a hold of it, on any schedule.

```text
 w.Held id v            cell id is held and its value is v
 Eff.Takes id           lock id, rlock id                    cannot run while the cell is held
 Eff.Frees id           unlock id, downgrade id, upd id      end the hold or write the value

 World.held_stable      every effect that is not in Frees id keeps Held id v
 World.exec_takes_of_held   every effect in Takes id hangs from a world with Held id v

 m.Until (not Frees id) (Takes id) P,   w.Held id v
 ---------------------------------------------------------------------------   wpd_held
 wpd m { ok := P a and Held id v, crash := Held id v, panic := True, div := True } w
```

`m` is any composition of tasks, joined, selected or in sequence. The premise asks that no
task releases or writes the cell before its own first `lock` or `rlock` of it. Code that uses
the cell through guards is of that kind: a guard exists only after a lock, and
`Mutex.until_lock`, `RwLock.until_read`, `RwLock.until_write` say that an operation that
starts with the lock satisfies the premise whatever follows it. The conclusion: the cell
stays held with the same value wherever `m` stops, and `m` returns only on a path that took
no hold. So no other task is inside a critical section of the cell while it is held. Both
hold where `m` has a meaning: a `wp` fact of `m` rules undefined behaviour out.

`wpd_join_lock_of_held` is the direct form: joined with a task that keeps the hold, a task
that locks never returns.
-/

namespace Commonware

/-- The cell that an operation names. `new` names none. -/
def CellOp.id? : CellOp → Option Nat
  | .new _ => none
  | .get id | .upd id _ | .lock id | .tryLock id | .unlock id _ | .rlock id | .tryRlock id
  | .runlock id | .downgrade id _ => some id

/-- An operation changes no cell but the one it names. -/
theorem CellOp.step_other {c : CellOp} {cs cs' : List CellSlot} {r : c.Resp}
    (h : c.step cs = some (r, cs')) {j : Nat} {s : CellSlot} (hj : cs[j]? = some s)
    (hne : c.id? ≠ some j) : cs'[j]? = some s := by
  have hset : ∀ (i : Nat) (s' : CellSlot), c.id? = some i → (cs.set i s')[j]? = some s := by
    intro i s' hi
    have hij : i ≠ j := fun hij => hne (by rw [hi, hij])
    rw [List.getElem?_set_ne hij]
    exact hj
  cases c with
  | new v =>
    simp only [step, Option.some.injEq, Prod.mk.injEq] at h
    have hlt : j < cs.length := by
      rcases Nat.lt_or_ge j cs.length with hlt | hge
      · exact hlt
      · rw [List.getElem?_eq_none hge] at hj; cases hj
    rw [← h.2, List.getElem?_append_left hlt]
    exact hj
  | get id => simp only [step, Option.some.injEq, Prod.mk.injEq] at h; rw [← h.2]; exact hj
  | upd id u =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)
  | lock id =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq, reduceCtorEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)
  | tryLock id =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)
  | unlock id v =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)
  | rlock id =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq, reduceCtorEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)
  | tryRlock id =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)
  | runlock id =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)
  | downgrade id v =>
    simp only [step] at h
    (repeat' split at h) <;> simp only [Option.some.injEq, Prod.mk.injEq] at h <;>
      first | (rw [← h.2]; exact hj) | (rw [← h.2]; exact hset id _ rfl)

/-- The effects that take a hold of cell `id`. -/
def Eff.Takes (id : Nat) : Eff → Prop
  | .cell (.lock i) | .cell (.rlock i) => i = id
  | _ => False

/-- The effects that end an exclusive hold of cell `id` or write its value. -/
def Eff.Frees (id : Nat) : Eff → Prop
  | .cell (.unlock i _) | .cell (.downgrade i _) | .cell (.upd i _) => i = id
  | _ => False

/-- A step that neither ends the hold nor writes the value leaves a held cell as it is. -/
theorem CellOp.step_held {c : CellOp} {cs cs' : List CellSlot} {r : c.Resp} {id : Nat}
    {v : Val} (hh : cs[id]? = some ⟨v, .held⟩) (hf : ¬ (Eff.cell c).Frees id)
    (h : c.step cs = some (r, cs')) : cs'[id]? = some ⟨v, .held⟩ := by
  by_cases hid : c.id? = some id
  · cases c with
    | new v' => cases hid
    | get i => simp only [step, Option.some.injEq, Prod.mk.injEq] at h; rw [← h.2]; exact hh
    | upd i u => exact absurd (Option.some.inj hid) hf
    | unlock i v' => exact absurd (Option.some.inj hid) hf
    | downgrade i v' => exact absurd (Option.some.inj hid) hf
    | lock i =>
      cases Option.some.inj hid
      rw [step_lock_busy hh (by simp)] at h
      cases h
    | rlock i =>
      cases Option.some.inj hid
      rw [step_rlock_held hh] at h
      cases h
    | tryLock i =>
      cases Option.some.inj hid
      rw [step_tryLock_busy hh (by simp)] at h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.2]
      exact hh
    | tryRlock i =>
      cases Option.some.inj hid
      rw [step_tryRlock_held hh] at h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.2]
      exact hh
    | runlock i =>
      cases Option.some.inj hid
      simp only [step, hh, CellSlot.unshare, Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.2]
      exact hh
  · exact step_other h hh hid

end Commonware

namespace World

open Commonware

variable {w : World} {id : Nat} {v : Val}

/-- Cell `id` is held exclusively and its value is `v`. -/
def Held (w : World) (id : Nat) (v : Val) : Prop := w.cells[id]? = some ⟨v, .held⟩

theorem Held.of_cells {w' : World} (hc : w'.cells = w.cells) (h : w.Held id v) :
    w'.Held id v := by
  unfold Held
  rw [hc]
  exact h

/--
Every effect that neither releases the cell nor writes it keeps the cell held with its
value: when it returns and when the process dies at it.
-/
theorem held_stable (id : Nat) (v : Val) :
    Stable (fun e => ¬ e.Frees id) (fun w => w.Held id v) where
  next := by
    intro e he w r w' hw hx
    cases e with
    | cell c =>
      obtain ⟨cs, hs, rfl⟩ := exec_cell_next hx
      exact CellOp.step_held hw he hs
    | draw => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | emit ev => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | issue q => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | wait t => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | poll t => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | yield => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | task op => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | weak p op => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
    | tls key put => exact hw.of_cells (exec_cells (fun _ h => by cases h) hx)
  crash := fun e _ w w' hw hx => hw.of_cells (exec_crash_cells hx)

/-- No `lock` and no `rlock` of a held cell returns. -/
theorem exec_takes_of_held {e : Eff} (he : e.Takes id) (h : w.Held id v) : w.exec e = .hang := by
  cases e with
  | cell c =>
    cases c with
    | lock i => cases he; exact exec_lock_of_busy h (by simp)
    | rlock i => cases he; exact exec_rlock_of_held h
    | _ => exact he.elim
  | _ => exact he.elim

end World

namespace Commonware

variable {α β : Type} {P : α → Prop} {m : M α} {w : World} {id : Nat} {v : Val}

/--
Mutual exclusion, for every schedule. `m` is any composition of tasks none of which releases
or writes the cell before its own first `lock` or `rlock` of it. Run from a world in which
the cell is held, `m` leaves it held with the same value wherever it stops, and it returns
only on a path that took no hold of the cell.
-/
theorem wpd_held (hm : m.Until (fun e => ¬ e.Frees id) (Eff.Takes id) P) (hw : w.Held id v) :
    wpd m { ok := fun a w' => P a ∧ w'.Held id v, panic := True,
            crash := fun w' => w'.Held id v, div := True } w :=
  wpd_until (World.held_stable id v) (fun _ he _ hw => World.exec_takes_of_held he hw) hm hw

/--
While a task keeps the hold of a cell, a joined task that needs a hold of it never returns.
`cs` is the code of the holder up to its release, `q` a task that cannot return without a
hold. Their join does not return on any schedule, and the cell stays held at every crash,
where the join has a meaning.
-/
theorem wpd_join_lock_of_held {cs : M α} {q : M β} (hcs : cs.Within fun e => ¬ e.Frees id)
    (hq : q.Until (fun e => ¬ e.Frees id) (Eff.Takes id) fun _ => False) (hw : w.Held id v) :
    wpd (M.join cs q)
      { ok := fun _ _ => False, panic := True, crash := fun w' => w'.Held id v,
        div := True } w := by
  have h := wpd_held (M.Until.join (fun h => h) hcs.until hq) hw
  exact wpd_mono h (fun _ _ h => h.1.2) (fun h => h) (fun _ h => h) (fun h => h)

namespace Sync

variable {T : Type} [Cell T] {A : Eff → Prop}

/-- Code that starts by taking the lock of a cell asks nothing of what follows the lock. -/
theorem until_lockCell (id : Nat) (k : T → M α) :
    (lockCell id >>= k).Until A (Eff.Takes id) P := fun _ => .stop _ _ rfl

theorem until_rlockCell (id : Nat) (k : T → M α) :
    (rlockCell id >>= k).Until A (Eff.Takes id) P := fun _ => .stop _ _ rfl

/-- A critical section of a mutex: whatever follows the `lock`, it cannot run while held. -/
theorem Mutex.until_lock (m : Mutex T) (k : MutexGuard T → M α) :
    (m.lock >>= k).Until A (Eff.Takes m.id) P := fun _ => .stop _ _ rfl

theorem Mutex.until_update {ρ : Type} {P : ρ → Prop} (m : Mutex T) (f : T → T × ρ) :
    (m.update f).Until A (Eff.Takes m.id) P := fun _ => .stop _ _ rfl

theorem RwLock.until_read (l : RwLock T) (k : ReadGuard T → M α) :
    (l.read >>= k).Until A (Eff.Takes l.id) P := fun _ => .stop _ _ rfl

theorem RwLock.until_write (l : RwLock T) (k : WriteGuard T → M α) :
    (l.write >>= k).Until A (Eff.Takes l.id) P := fun _ => .stop _ _ rfl

/--
While a mutex is held, a joined task that starts with `lock` never returns, whatever it
would do with the guard. `cs` is the code of the holder up to the drop of its guard. Where
the join has a meaning.
-/
theorem Mutex.wpd_join_lock_of_held {cs : M α} (m : Mutex T) (k : MutexGuard T → M β)
    (hcs : cs.Within fun e => ¬ e.Frees m.id) (hw : w.Held m.id v) :
    wpd (M.join cs (m.lock >>= k))
      { ok := fun _ _ => False, panic := True, crash := fun w' => w'.Held m.id v,
        div := True } w :=
  Commonware.wpd_join_lock_of_held hcs (m.until_lock k) hw

/-- While a writer holds the lock, a joined reader never returns, where the join has a meaning. -/
theorem RwLock.wpd_join_read_of_held {cs : M α} (l : RwLock T) (k : ReadGuard T → M β)
    (hcs : cs.Within fun e => ¬ e.Frees l.id) (hw : w.Held l.id v) :
    wpd (M.join cs (l.read >>= k))
      { ok := fun _ _ => False, panic := True, crash := fun w' => w'.Held l.id v,
        div := True } w :=
  Commonware.wpd_join_lock_of_held hcs (l.until_read k) hw

/-- While a writer holds the lock, a joined writer never returns, where the join has a meaning. -/
theorem RwLock.wpd_join_write_of_held {cs : M α} (l : RwLock T) (k : WriteGuard T → M β)
    (hcs : cs.Within fun e => ¬ e.Frees l.id) (hw : w.Held l.id v) :
    wpd (M.join cs (l.write >>= k))
      { ok := fun _ _ => False, panic := True, crash := fun w' => w'.Held l.id v,
        div := True } w :=
  Commonware.wpd_join_lock_of_held hcs (l.until_write k) hw

end Sync

end Commonware
