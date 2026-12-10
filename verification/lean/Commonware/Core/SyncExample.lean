import Commonware.Core.SerialLaws
import Commonware.Core.Ops

/-!
# Worked example: two joined tasks increment a counter behind a mutex

```text
 m       Mutex::new(0u64)
 task    *m.lock() += 1        lock, checked addition on the guard, drop of the guard
 result  m.into_inner()        after join!(task, task)
```

The join interleaves the two tasks one effect at a time under the oracle.

- `outcome` runs the program on an oracle. The `#guard` lines evaluate the four schedules.
- `wp_twoIncrements`: the meaning of the program for every world, as one equality. When the
  first two draws have the same parity one task runs its whole section before the other one
  locks, and the result is 2. When they differ the second draw schedules a task at the lock
  that the other one holds, and the run never returns.
- `twoIncrements_two`: on every schedule the program returns 2 or never returns. It does not
  panic. No schedule loses an increment.
- `twoIncrements_returns`: on every oracle that picks a task and stays with it, it returns 2.
-/

namespace Commonware.SyncExample

open Sync

/-- One task: lock the counter, add one with the checked addition, drop the guard. -/
def increment (m : Mutex U64) : M Unit := do
  let g ← m.lock
  let n ← U64.add g.value 1
  (g.set n).drop

/-- A new counter at 0, two joined increments, then the value. -/
def twoIncrements : M U64 := do
  let m ← Mutex.new (0 : U64)
  let _ ← M.join (increment m) (increment m)
  m.into_inner

/-- The value that `twoIncrements` returns under the given oracle answers, if it returns. -/
def outcome (choices : List Nat) : Option U64 :=
  match twoIncrements.run 4 (World.init choices) with
  | .ok n _ => some n
  | _ => none

#guard outcome [0, 0] = some 2
#guard outcome [1, 1] = some 2
#guard outcome [0, 1] = none
#guard outcome [1, 0] = none
#guard outcome [6, 4, 9] = some 2

/-- The task is a critical section whose body is the checked addition. -/
theorem increment_eq (m : Mutex U64) :
    increment m = m.withLock fun v => U64.add v 1 >>= fun n => pure (n, ()) := by
  simp only [increment, Mutex.withLock, bind_assoc, pure_bind, bind_pure_unit]

/-- The checked addition of 1 returns the successor when it does not overflow. -/
theorem add_one (v : U64) (h : RInt.toInt v + 1 ≤ RInt.maxVal U64) :
    (U64.add v 1 >>= fun n => pure (n, ())) =
      (pure (RInt.ofInt (RInt.toInt v + 1), ()) : M (U64 × Unit)) := by
  have hr : RInt.InRange U64 (RInt.toInt v + RInt.toInt (1 : U64)) :=
    ⟨Int.le_trans (RInt.lo_le_toInt v) (by show RInt.toInt v ≤ RInt.toInt v + 1; omega), h⟩
  show RInt.check (RInt.toInt v + RInt.toInt (1 : U64)) >>= _ = _
  simp only [RInt.check, hr, ↓reduceIte, pure_bind]
  rfl

/-- The successor function of the counter, as the pure body of the section. -/
def succ (v : U64) : U64 × Unit := (RInt.ofInt (RInt.toInt v + 1), ())

theorem toInt_succ (v : U64) (h : RInt.toInt v + 1 ≤ RInt.maxVal U64) :
    RInt.toInt (succ v).1 = RInt.toInt v + 1 :=
  RInt.toInt_ofInt_of_inRange
    ⟨Int.le_trans (RInt.lo_le_toInt v) (by show RInt.toInt v ≤ RInt.toInt v + 1; omega), h⟩

/--
Two joined increments of a counter that holds `x`, for every oracle. With two draws of the
same parity the counter ends at `x + 2`. With two draws of different parity the join never
returns: the second task was scheduled at the lock that the first one holds.
-/
theorem wp_join_increment {m : Mutex U64} {x : U64} {w : World} (h : w.Holds m.id x .free)
    (hx : RInt.toInt x + 2 ≤ RInt.maxVal U64) (Q : Post (Unit × Unit)) :
    wp (M.join (increment m) (increment m)) Q w =
      if w.draw.1 % 2 = w.draw.2.draw.1 % 2 then
        Q.ok ((), ()) (w.draw.2.draw.2.setCell m.id ⟨Cell.enc (succ (succ x).1).1, .free⟩)
      else Q.div := by
  have h1 : RInt.toInt x + 1 ≤ RInt.maxVal U64 := by omega
  have h2 : RInt.toInt (succ x).1 + 1 ≤ RInt.maxVal U64 := by rw [toInt_succ x h1]; omega
  have hb : ∀ y, y = x ∨ y = (succ x).1 →
      (U64.add y 1 >>= fun n => pure (n, ())) = (pure (succ y) : M (U64 × Unit)) := by
    rintro y (rfl | rfl)
    · exact add_one _ h1
    · exact add_one _ h2
  rw [increment_eq, Mutex.wp_join_withLock h succ succ hb hb]
  split <;> split <;> split <;> first | rfl | (exfalso; omega)

/-- Replacing the cell that was just added is adding the new slot. -/
theorem setCell_addCell (w : World) (s s' : CellSlot) :
    (w.addCell s).setCell w.cells.length s' = w.addCell s' := by
  simp [World.setCell, World.addCell]

/--
The meaning of `twoIncrements` in every world. With two draws of the same parity it returns
2 and leaves one new free cell that holds 2. With two draws of different parity it never
returns.
-/
theorem wp_twoIncrements (Q : Post U64) (w : World) :
    wp twoIncrements Q w =
      if w.draw.1 % 2 = w.draw.2.draw.1 % 2 then
        Q.ok 2 (w.draw.2.draw.2.addCell ⟨Cell.enc (2 : U64), .free⟩)
      else Q.div := by
  have h0 : (w.addCell ⟨Cell.enc (0 : U64), .free⟩).Holds w.cells.length (0 : U64) .free :=
    World.holds_addCell w 0 .free
  have h2 : (w.draw.2.draw.2.addCell ⟨Cell.enc (2 : U64), .free⟩).Holds w.cells.length
      (2 : U64) .free := World.holds_addCell w.draw.2.draw.2 2 .free
  rw [twoIncrements, wp_bind, Mutex.wp_new, Post.bind_ok, wp_bind,
    wp_join_increment (m := ⟨w.cells.length⟩) h0 (by decide)]
  have hw : (w.addCell ⟨Cell.enc (0 : U64), .free⟩).draw.2.draw.2.setCell w.cells.length
      ⟨Cell.enc (succ (succ 0).1).1, .free⟩ =
      w.draw.2.draw.2.addCell ⟨Cell.enc (2 : U64), .free⟩ :=
    setCell_addCell w.draw.2.draw.2 _ _
  by_cases hd : w.draw.1 % 2 = w.draw.2.draw.1 % 2
  · have hd' : (w.addCell ⟨Cell.enc (0 : U64), .free⟩).draw.1 % 2 =
        (w.addCell ⟨Cell.enc (0 : U64), .free⟩).draw.2.draw.1 % 2 := hd
    simp only [hd, hd', ↓reduceIte, Post.bind_ok, hw]
    exact Mutex.wp_into_inner_of_holds (m := ⟨w.cells.length⟩) h2 Q
  · have hd' : ¬ (w.addCell ⟨Cell.enc (0 : U64), .free⟩).draw.1 % 2 =
        (w.addCell ⟨Cell.enc (0 : U64), .free⟩).draw.2.draw.1 % 2 := hd
    simp only [hd, hd', ↓reduceIte]
    rfl

/--
Every schedule gives 2. Whatever the oracle answers, `twoIncrements` returns 2 or never
returns. It does not panic and the process does not die in it. No interleaving of the two
tasks loses an increment.
-/
theorem twoIncrements_two (w : World) :
    wp twoIncrements { ok := fun n _ => n = 2, div := True } w := by
  rw [wp_twoIncrements]
  split
  · rfl
  · trivial

/--
The schedules that return. When the oracle picks a task and stays with it until its section
is over, `twoIncrements` returns 2. A quiet oracle is one of them.
-/
theorem twoIncrements_returns (w : World) (h : w.draw.1 % 2 = w.draw.2.draw.1 % 2) :
    wp twoIncrements { ok := fun n _ => n = 2 } w := by
  rw [wp_twoIncrements]
  split
  · rfl
  · exact absurd h ‹_›

end Commonware.SyncExample
