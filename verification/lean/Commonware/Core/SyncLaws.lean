import Commonware.Core.CellRules

/-!
# Proof rules for locks and atomics

One exact rule per operation of `Core/Sync.lean`. A rule named `wp_<op>` reduces the operation
to the cell operation it performs and is in `wp_simps`, so `wp_step` goes on with the rules of
`Core/CellRules.lean`. A rule named `wp_<op>_of_<state>` is for a cell whose slot is known:

```text
 cell m.id holds x and is free   wp m.lock Q w   = Q.ok guard w'    guard = (m, x), w' = held
 cell m.id is not free           wp m.lock Q w   = Q.div
 cell g.mutex.id is held         wp g.drop Q w   = Q.ok () w'       w' = free with g.value
```

The rules of atomics are in `Core/AtomicLaws.lean`.

`Mutex.wp_lock_drop`: a critical section that only computes, `lock` then `drop` of the guard
with a new value, leaves the lock free with that value and changes nothing else.
-/

namespace World

open Commonware

variable {w : World} {id : Nat} {s : CellSlot}

/-- Replacing a cell twice is replacing it once. -/
@[simp] theorem setCell_setCell (w : World) (id : Nat) (s s' : CellSlot) :
    (w.setCell id s).setCell id s' = w.setCell id s' := by
  simp [setCell]

/-- Replacing a cell by its own slot changes nothing. -/
theorem setCell_self (h : w.cells[id]? = some s) : w.setCell id s = w := by
  have hc : w.cells.set id s = w.cells := by
    apply List.ext_getElem?
    intro i
    by_cases hi : i = id
    · subst hi
      have hlt : i < w.cells.length := by
        rcases Nat.lt_or_ge i w.cells.length with hlt | hge
        · exact hlt
        · rw [List.getElem?_eq_none hge] at h; cases h
      rw [List.getElem?_eq_getElem hlt] at h
      simp [hlt, (Option.some.inj h).symm]
    · simp [List.getElem?_set_ne (Ne.symm hi)]
  simp only [setCell, hc]

end World

namespace Commonware.Sync

variable {T : Type} [Cell T] {w : World}

/-- A sequence that ends by wrapping the result: the postcondition of the wrapped value. -/
theorem wp_bind_pure {α β : Type} (m : M α) (g : α → β) (Q : Post β) :
    wp (m >>= fun a => pure (g a)) Q w = wp m (Q.withOk fun a w' => Q.ok (g a) w') w := by
  rw [bind_pure_comp, wp_map]

/-! ## Mutex -/

namespace Mutex

variable {m : Mutex T} {x : T}

@[wp_simps] theorem wp_new (x : T) (Q : Post (Mutex T)) :
    wp (Mutex.new x) Q w = Q.ok ⟨w.cells.length⟩ (w.addCell ⟨Cell.enc x, .free⟩) := by
  rw [Mutex.new, wp_bind_pure, wp_newCell]
  rfl

@[wp_simps] theorem wp_lock (m : Mutex T) (Q : Post (MutexGuard T)) :
    wp m.lock Q w = wp (lockCell m.id) (Q.withOk fun x w' => Q.ok ⟨m, x⟩ w') w := by
  rw [Mutex.lock, wp_bind_pure]

@[wp_simps] theorem wp_try_lock (m : Mutex T) (Q : Post (Option (MutexGuard T))) :
    wp m.try_lock Q w =
      wp (tryLockCell m.id) (Q.withOk fun r w' => Q.ok (r.map fun x => ⟨m, x⟩) w') w := by
  rw [Mutex.try_lock, wp_bind_pure]

@[wp_simps] theorem wp_unlock (m : Mutex T) (x : T) (Q : Post Unit) :
    wp (m.unlock x) Q w = wp (unlockCell m.id x) Q w := rfl

@[wp_simps] theorem wp_into_inner (m : Mutex T) (Q : Post T) :
    wp m.into_inner Q w = wp (readCell m.id) Q w := rfl

/-- A lock of a free mutex returns the guard with its value and holds the lock. -/
theorem wp_lock_of_free (h : w.Holds m.id x .free) (Q : Post (MutexGuard T)) :
    wp m.lock Q w = Q.ok ⟨m, x⟩ (w.setCell m.id ⟨Cell.enc x, .held⟩) := by
  rw [wp_lock, wp_lockCell_of_free h]
  rfl

/-- A lock of a mutex that is not free never returns. -/
theorem wp_lock_of_busy {s : CellSlot} (h : w.cells[m.id]? = some s) (hl : s.lock ≠ .free)
    (Q : Post (MutexGuard T)) : wp m.lock Q w = Q.div := by
  rw [wp_lock, wp_lockCell_of_busy h hl]
  rfl

theorem wp_try_lock_of_free (h : w.Holds m.id x .free) (Q : Post (Option (MutexGuard T))) :
    wp m.try_lock Q w = Q.ok (some ⟨m, x⟩) (w.setCell m.id ⟨Cell.enc x, .held⟩) := by
  rw [wp_try_lock, wp_tryLockCell_of_free h]
  rfl

/-- A try on a mutex that is not free answers `none` and changes nothing. -/
theorem wp_try_lock_of_busy {s : CellSlot} (h : w.cells[m.id]? = some s) (hl : s.lock ≠ .free)
    (Q : Post (Option (MutexGuard T))) : wp m.try_lock Q w = Q.ok none w := by
  rw [wp_try_lock, wp_tryLockCell_of_busy h hl]
  rfl

/-- An unlock of a held mutex frees it with the new value. -/
theorem wp_unlock_of_held {v : Val} (h : w.cells[m.id]? = some ⟨v, .held⟩) (y : T)
    (Q : Post Unit) : wp (m.unlock y) Q w = Q.ok () (w.setCell m.id ⟨Cell.enc y, .free⟩) :=
  wp_unlockCell_of_held h y Q

theorem wp_into_inner_of_holds {l : LockState} (h : w.Holds m.id x l) (Q : Post T) :
    wp m.into_inner Q w = Q.ok x w :=
  wp_readCell_of_holds h Q

/-- `get_mut` reads the value. Its write-back stores the new one and keeps the lock state. -/
theorem wp_get_mut_of_holds {l : LockState} (h : w.Holds m.id x l)
    (Q : Post (T × (T → M (Mutex T)))) :
    wp m.get_mut Q w = Q.ok (x, fun y => swapCell m.id y >>= fun _ => pure m) w := by
  rw [Mutex.get_mut, wp_bind_pure, wp_readCell_of_holds h]
  rfl

end Mutex

namespace MutexGuard

variable {g : MutexGuard T}

@[wp_simps] theorem wp_drop (g : MutexGuard T) (Q : Post Unit) :
    wp g.drop Q w = wp (unlockCell g.mutex.id g.value) Q w := rfl

/-- Dropping the guard of a held mutex stores the value of the guard and frees the lock. -/
theorem wp_drop_of_held {v : Val} (h : w.cells[g.mutex.id]? = some ⟨v, .held⟩) (Q : Post Unit) :
    wp g.drop Q w = Q.ok () (w.setCell g.mutex.id ⟨Cell.enc g.value, .free⟩) :=
  wp_unlockCell_of_held h g.value Q

end MutexGuard

/--
Lock, then drop the guard with a new value: the lock is free again and holds the new value.
Nothing else in the world changed.
-/
theorem Mutex.wp_lock_drop {m : Mutex T} {x : T} (h : w.Holds m.id x .free) (f : T → T)
    (Q : Post Unit) :
    wp (m.lock >>= fun g => (g.set (f g.value)).drop) Q w =
      Q.ok () (w.setCell m.id ⟨Cell.enc (f x), .free⟩) := by
  rw [wp_bind, Mutex.wp_lock_of_free h]
  show wp (MutexGuard.drop ⟨m, f x⟩) Q _ = _
  rw [MutexGuard.wp_drop_of_held (v := Cell.enc x) (World.setCell_get h _)]
  simp

/-- Lock, then drop the guard as it is: the world is the same as before. -/
theorem Mutex.wp_lock_drop_same {m : Mutex T} {x : T} (h : w.Holds m.id x .free)
    (Q : Post Unit) : wp (m.lock >>= fun g => g.drop) Q w = Q.ok () w := by
  have := Mutex.wp_lock_drop h (fun y => y) Q
  rw [World.setCell_self h] at this
  exact this

/-! ## RwLock -/

namespace RwLock

variable {l : RwLock T} {x : T}

@[wp_simps] theorem wp_new (x : T) (Q : Post (RwLock T)) :
    wp (RwLock.new x) Q w = Q.ok ⟨w.cells.length⟩ (w.addCell ⟨Cell.enc x, .free⟩) := by
  rw [RwLock.new, wp_bind_pure, wp_newCell]
  rfl

@[wp_simps] theorem wp_read (l : RwLock T) (Q : Post (ReadGuard T)) :
    wp l.read Q w = wp (rlockCell l.id) (Q.withOk fun x w' => Q.ok ⟨l, x⟩ w') w := by
  rw [RwLock.read, wp_bind_pure]

@[wp_simps] theorem wp_write (l : RwLock T) (Q : Post (WriteGuard T)) :
    wp l.write Q w = wp (lockCell l.id) (Q.withOk fun x w' => Q.ok ⟨l, x⟩ w') w := by
  rw [RwLock.write, wp_bind_pure]

/-- A try of a shared hold: a draw that is not 0 fails, a 0 asks the cell. -/
@[wp_simps] theorem wp_try_read (l : RwLock T) (Q : Post (Option (ReadGuard T))) :
    wp l.try_read Q w =
      if w.draw.1 = 0 then
        wp (tryRlockCell l.id) (Q.withOk fun r w' => Q.ok (r.map fun x => ⟨l, x⟩) w') w.draw.2
      else Q.ok none w.draw.2 := by
  rw [RwLock.try_read, wp_bind, wp_draw]
  by_cases h : w.draw.1 = 0
  · simp only [Post.bind_ok, h, ↓reduceIte, wp_bind_pure]
  · simp only [Post.bind_ok, h, ↓reduceIte, wp_pure]

/-- A try of the exclusive hold: a draw that is not 0 fails, a 0 asks the cell. -/
@[wp_simps] theorem wp_try_write (l : RwLock T) (Q : Post (Option (WriteGuard T))) :
    wp l.try_write Q w =
      if w.draw.1 = 0 then
        wp (tryLockCell l.id) (Q.withOk fun r w' => Q.ok (r.map fun x => ⟨l, x⟩) w') w.draw.2
      else Q.ok none w.draw.2 := by
  rw [RwLock.try_write, wp_bind, wp_draw]
  by_cases h : w.draw.1 = 0
  · simp only [Post.bind_ok, h, ↓reduceIte, wp_bind_pure]
  · simp only [Post.bind_ok, h, ↓reduceIte, wp_pure]

omit [Cell T] in
@[wp_simps] theorem wp_unlock_read (l : RwLock T) (Q : Post Unit) :
    wp l.unlock_read Q w = wp (runlockCell l.id) Q w := rfl

@[wp_simps] theorem wp_unlock_write (l : RwLock T) (x : T) (Q : Post Unit) :
    wp (l.unlock_write x) Q w = wp (unlockCell l.id x) Q w := rfl

@[wp_simps] theorem wp_into_inner (l : RwLock T) (Q : Post T) :
    wp l.into_inner Q w = wp (readCell l.id) Q w := rfl

/-- A read of a free lock: the first shared holder. -/
theorem wp_read_of_free (h : w.Holds l.id x .free) (Q : Post (ReadGuard T)) :
    wp l.read Q w = Q.ok ⟨l, x⟩ (w.setCell l.id ⟨Cell.enc x, .shared 0⟩) := by
  rw [wp_read, wp_rlockCell_of_free h]
  rfl

/-- A read of a lock that readers hold: one more shared holder. -/
theorem wp_read_of_shared {n : Nat} (h : w.Holds l.id x (.shared n)) (Q : Post (ReadGuard T)) :
    wp l.read Q w = Q.ok ⟨l, x⟩ (w.setCell l.id ⟨Cell.enc x, .shared (n + 1)⟩) := by
  rw [wp_read, wp_rlockCell_of_shared h]
  rfl

/-- A read of a lock that a writer holds never returns. -/
theorem wp_read_of_held {v : Val} (h : w.cells[l.id]? = some ⟨v, .held⟩)
    (Q : Post (ReadGuard T)) : wp l.read Q w = Q.div := by
  rw [wp_read, wp_rlockCell_of_held h]
  rfl

/-- A write of a free lock returns the guard with its value and holds the lock. -/
theorem wp_write_of_free (h : w.Holds l.id x .free) (Q : Post (WriteGuard T)) :
    wp l.write Q w = Q.ok ⟨l, x⟩ (w.setCell l.id ⟨Cell.enc x, .held⟩) := by
  rw [wp_write, wp_lockCell_of_free h]
  rfl

/-- A write of a lock that anybody holds never returns. -/
theorem wp_write_of_busy {s : CellSlot} (h : w.cells[l.id]? = some s) (hl : s.lock ≠ .free)
    (Q : Post (WriteGuard T)) : wp l.write Q w = Q.div := by
  rw [wp_write, wp_lockCell_of_busy h hl]
  rfl

end RwLock

namespace ReadGuard

variable {g : ReadGuard T}

omit [Cell T] in
@[wp_simps] theorem wp_drop (g : ReadGuard T) (Q : Post Unit) :
    wp g.drop Q w = wp (runlockCell g.lock.id) Q w := rfl

omit [Cell T] in
/-- Dropping the last read guard frees the lock. The value stays. -/
theorem wp_drop_of_last {v : Val} (h : w.cells[g.lock.id]? = some ⟨v, .shared 0⟩)
    (Q : Post Unit) : wp g.drop Q w = Q.ok () (w.setCell g.lock.id ⟨v, .free⟩) :=
  wp_runlockCell_of_last h Q

omit [Cell T] in
/-- Dropping one of several read guards leaves the others. The value stays. -/
theorem wp_drop_of_more {v : Val} {n : Nat} (h : w.cells[g.lock.id]? = some ⟨v, .shared (n + 1)⟩)
    (Q : Post Unit) : wp g.drop Q w = Q.ok () (w.setCell g.lock.id ⟨v, .shared n⟩) :=
  wp_runlockCell_of_more h Q

end ReadGuard

namespace WriteGuard

variable {g : WriteGuard T}

@[wp_simps] theorem wp_drop (g : WriteGuard T) (Q : Post Unit) :
    wp g.drop Q w = wp (unlockCell g.lock.id g.value) Q w := rfl

@[wp_simps] theorem wp_downgrade (g : WriteGuard T) (Q : Post (ReadGuard T)) :
    wp g.downgrade Q w =
      wp (downgradeCell g.lock.id g.value) (Q.withOk fun _ w' => Q.ok ⟨g.lock, g.value⟩ w') w := by
  rw [WriteGuard.downgrade, wp_bind_pure]

/-- Dropping the write guard stores the value of the guard and frees the lock. -/
theorem wp_drop_of_held {v : Val} (h : w.cells[g.lock.id]? = some ⟨v, .held⟩) (Q : Post Unit) :
    wp g.drop Q w = Q.ok () (w.setCell g.lock.id ⟨Cell.enc g.value, .free⟩) :=
  wp_unlockCell_of_held h g.value Q

/-- A downgrade stores the value and leaves the caller as the one shared holder. -/
theorem wp_downgrade_of_held {v : Val} (h : w.cells[g.lock.id]? = some ⟨v, .held⟩)
    (Q : Post (ReadGuard T)) :
    wp g.downgrade Q w =
      Q.ok ⟨g.lock, g.value⟩ (w.setCell g.lock.id ⟨Cell.enc g.value, .shared 0⟩) := by
  rw [wp_downgrade, wp_downgradeCell_of_held h]
  rfl

end WriteGuard

/-! ## Async locks -/

/-- A try of an async mutex: a draw that is not 0 fails, a 0 is the try of the blocking one. -/
@[wp_simps] theorem AsyncMutex.wp_try_lock (m : AsyncMutex T)
    (Q : Post (Option (AsyncMutexGuard T))) :
    wp (AsyncMutex.try_lock m) Q w =
      if w.draw.1 = 0 then wp (Mutex.try_lock m) Q w.draw.2 else Q.ok none w.draw.2 := by
  rw [AsyncMutex.try_lock, wp_bind, wp_draw]
  by_cases h : w.draw.1 = 0
  · simp only [Post.bind_ok, h, ↓reduceIte]
  · simp only [Post.bind_ok, h, ↓reduceIte, wp_pure]

end Commonware.Sync
