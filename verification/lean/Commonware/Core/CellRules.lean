import Commonware.Core.Sync
import Commonware.Core.CellLaws
import Commonware.Core.Tactics

/-!
# Proof rules for the cell operations

Every rule is an equality: it says exactly what the operation does on the cell it names.

```text
 wp_cell                         one cell effect: CellOp.step on the cells
 wp_newCell .. wp_downgradeCell  the typed cell operations, by the slot of the cell (wp_simps)
 wp_lockCell_of_free, ..         the same for a cell whose slot is known
```

The rules of locks and atomics are in `Core/SyncLaws.lean`.

`w.Holds id x l` says that cell `id` holds the encoding of `x` with lock state `l`.
`w.setCell id s` and `w.addCell s` are the worlds after an operation. They differ from `w` in
the cells only (`World.setCell_disk` and its neighbours).
-/

namespace World

open Commonware

variable {T : Type} {w : World} {id j : Nat} {s : CellSlot}

@[simp] theorem setCell_cells (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).cells = w.cells.set id s := rfl
@[simp] theorem setCell_disk (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).disk = w.disk := rfl
@[simp] theorem setCell_pending (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).pending = w.pending := rfl
@[simp] theorem setCell_done (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).done = w.done := rfl
@[simp] theorem setCell_next (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).next = w.next := rfl
@[simp] theorem setCell_tape (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).tape = w.tape := rfl
@[simp] theorem setCell_pos (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).pos = w.pos := rfl
@[simp] theorem setCell_trace (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).trace = w.trace := rfl

@[simp] theorem addCell_cells (w : World) (s : CellSlot) :
    (w.addCell s).cells = w.cells ++ [s] := rfl
@[simp] theorem addCell_disk (w : World) (s : CellSlot) : (w.addCell s).disk = w.disk := rfl
@[simp] theorem addCell_pending (w : World) (s : CellSlot) :
    (w.addCell s).pending = w.pending := rfl
@[simp] theorem addCell_done (w : World) (s : CellSlot) : (w.addCell s).done = w.done := rfl
@[simp] theorem addCell_next (w : World) (s : CellSlot) : (w.addCell s).next = w.next := rfl
@[simp] theorem addCell_tape (w : World) (s : CellSlot) : (w.addCell s).tape = w.tape := rfl
@[simp] theorem addCell_pos (w : World) (s : CellSlot) : (w.addCell s).pos = w.pos := rfl
@[simp] theorem addCell_trace (w : World) (s : CellSlot) : (w.addCell s).trace = w.trace := rfl

/-- The cell that was replaced holds the new slot. -/
theorem setCell_get (h : w.cells[id]? = some s) (s' : CellSlot) :
    (w.setCell id s').cells[id]? = some s' := by
  have hlt : id < w.cells.length := by
    rcases Nat.lt_or_ge id w.cells.length with hlt | hge
    · exact hlt
    · rw [List.getElem?_eq_none hge] at h; cases h
  simp [hlt]

/-- Every other cell is as it was. -/
theorem setCell_get_ne (hne : j ≠ id) (w : World) (s' : CellSlot) :
    (w.setCell id s').cells[j]? = w.cells[j]? := by
  simp [List.getElem?_set_ne (Ne.symm hne)]

/-- The new cell is the last one. -/
theorem addCell_get_new (w : World) (s : CellSlot) :
    (w.addCell s).cells[w.cells.length]? = some s := by
  simp

/-- A cell that existed is as it was. -/
theorem addCell_get_old (h : w.cells[j]? = some s) (s' : CellSlot) :
    (w.addCell s').cells[j]? = some s := by
  have hlt : j < w.cells.length := by
    rcases Nat.lt_or_ge j w.cells.length with hlt | hge
    · exact hlt
    · rw [List.getElem?_eq_none hge] at h; cases h
  simp [List.getElem?_append_left hlt, h]

theorem Holds.setCell [Cell T] {x : T} {l : LockState} (h : w.Holds id x l) (y : T)
    (l' : LockState) : (w.setCell id ⟨Cell.enc y, l'⟩).Holds id y l' :=
  setCell_get h _

theorem Holds.setCell_ne [Cell T] {x : T} {l : LockState} (h : w.Holds j x l) (hne : j ≠ id)
    (s' : CellSlot) : (w.setCell id s').Holds j x l := by
  unfold Holds
  rw [setCell_get_ne hne]
  exact h

theorem holds_addCell [Cell T] (w : World) (x : T) (l : LockState) :
    (w.addCell ⟨Cell.enc x, l⟩).Holds w.cells.length x l :=
  addCell_get_new w _

theorem Holds.addCell [Cell T] {x : T} {l : LockState} (h : w.Holds j x l) (s' : CellSlot) :
    (w.addCell s').Holds j x l :=
  addCell_get_old h s'

/-- The value and the lock state of a cell are determined by the world. -/
theorem Holds.unique [Cell T] {x y : T} {l l' : LockState} (h : w.Holds id x l)
    (h' : w.Holds id y l') : x = y ∧ l = l' := by
  unfold Holds at h h'
  rw [h] at h'
  simp only [Option.some.injEq, CellSlot.mk.injEq] at h'
  exact ⟨Cell.enc_inj h'.1, h'.2⟩

end World

namespace Commonware

open Sync

variable {T : Type} {w : World}

/-! ## One cell effect -/

/-- One cell effect: `CellOp.step` on the cells. It diverges when the step cannot run. -/
theorem wp_cell (c : CellOp) (Q : Post c.Resp) :
    wp (M.cell c) Q w = match c.step w.cells with
      | some (r, cs) => Q.ok r { w with cells := cs }
      | none => Q.div := by
  show wp (M.lift (.op (.cell c) .ret)) Q w = _
  rw [wp_op, World.exec_cell]
  cases c.step w.cells <;> rfl

@[simp] theorem CellSlot.acquire_free (v : Val) :
    (CellSlot.mk v .free).acquire = some ⟨v, .held⟩ := rfl
@[simp] theorem CellSlot.acquire_held (v : Val) : (CellSlot.mk v .held).acquire = none := rfl
@[simp] theorem CellSlot.acquire_shared (v : Val) (n : Nat) :
    (CellSlot.mk v (.shared n)).acquire = none := rfl
@[simp] theorem CellSlot.share_free (v : Val) :
    (CellSlot.mk v .free).share = some ⟨v, .shared 0⟩ := rfl
@[simp] theorem CellSlot.share_shared (v : Val) (n : Nat) :
    (CellSlot.mk v (.shared n)).share = some ⟨v, .shared (n + 1)⟩ := rfl
@[simp] theorem CellSlot.share_held (v : Val) : (CellSlot.mk v .held).share = none := rfl
@[simp] theorem CellSlot.unshare_zero (v : Val) :
    (CellSlot.mk v (.shared 0)).unshare = some ⟨v, .free⟩ := rfl
@[simp] theorem CellSlot.unshare_succ (v : Val) (n : Nat) :
    (CellSlot.mk v (.shared (n + 1))).unshare = some ⟨v, .shared n⟩ := rfl
@[simp] theorem CellSlot.unshare_free (v : Val) : (CellSlot.mk v .free).unshare = none := rfl
@[simp] theorem CellSlot.unshare_held (v : Val) : (CellSlot.mk v .held).unshare = none := rfl

/-- Decoding an answer: the typed value, or a panic on a fault or a foreign value. -/
@[wp_simps] theorem wp_decode [Cell T] (r : Option Val) (Q : Post T) :
    wp (decode r) Q w = match r.bind Cell.dec with
      | some x => Q.ok x w
      | none => Q.panic := by
  cases r with
  | none => simp [decode]
  | some v => cases h : (Cell.dec v : Option T) <;> simp [decode, h]

/-! ## The typed cell operations -/

/-- A new cell: its handle is the old number of cells. -/
@[wp_simps] theorem wp_newCell [Cell T] (x : T) (Q : Post Nat) :
    wp (newCell x) Q w = Q.ok w.cells.length (w.addCell ⟨Cell.enc x, .free⟩) := by
  rw [newCell, wp_cell]
  rfl

/-- Reading a cell changes nothing. -/
@[wp_simps] theorem wp_readCell [Cell T] (id : Nat) (Q : Post T) :
    wp (readCell id) Q w = match w.cells[id]?.bind fun s => Cell.dec s.value with
      | some x => Q.ok x w
      | none => Q.panic := by
  rw [readCell, wp_bind, wp_cell]
  simp only [CellOp.step, Post.bind_ok, wp_decode]
  cases w.cells[id]? <;> rfl

/-- Replacing the value of a cell keeps its lock state and answers the old value. -/
@[wp_simps] theorem wp_swapCell [Cell T] (id : Nat) (x : T) (Q : Post T) :
    wp (swapCell id x) Q w = match w.cells[id]? with
      | none => Q.panic
      | some s =>
        match Cell.dec s.value with
        | some old => Q.ok old (w.setCell id { s with value := Cell.enc x })
        | none => Q.panic := by
  rw [swapCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp [wp_decode]
  | some s => simp only [CellUpd.apply, Post.bind_ok, wp_decode, Option.bind_some]; rfl

/--
A lock of a free cell holds it and answers its value. While the cell is not free the lock
never returns.
-/
@[wp_simps] theorem wp_lockCell [Cell T] (id : Nat) (Q : Post T) :
    wp (lockCell id) Q w = match w.cells[id]? with
      | none => Q.panic
      | some s =>
        match s.acquire with
        | none => Q.div
        | some s' =>
          match Cell.dec s.value with
          | some x => Q.ok x (w.setCell id s')
          | none => Q.panic := by
  rw [lockCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp [wp_decode]
  | some s =>
    dsimp only
    cases s.acquire with
    | none => rfl
    | some s' => simp only [Post.bind_ok, wp_decode, Option.bind_some]; rfl

/-- A try of the exclusive lock: as the lock when the cell is free, `none` when it is not. -/
@[wp_simps] theorem wp_tryLockCell [Cell T] (id : Nat) (Q : Post (Option T)) :
    wp (tryLockCell id) Q w = match w.cells[id]? with
      | none => Q.panic
      | some s =>
        match s.acquire with
        | none => Q.ok none w
        | some s' =>
          match Cell.dec s.value with
          | some x => Q.ok (some x) (w.setCell id s')
          | none => Q.panic := by
  rw [tryLockCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp
  | some s =>
    dsimp only
    cases s.acquire with
    | none => simp
    | some s' =>
      simp only [Post.bind_ok, wp_bind, wp_decode, Option.bind_some]
      cases (Cell.dec s.value : Option T) <;> simp <;> rfl

/-- An unlock of a held cell frees it and stores the value. Any other unlock is a panic. -/
@[wp_simps] theorem wp_unlockCell [Cell T] (id : Nat) (x : T) (Q : Post Unit) :
    wp (unlockCell id x) Q w = match w.cells[id]? with
      | some ⟨_, .held⟩ => Q.ok () (w.setCell id ⟨Cell.enc x, .free⟩)
      | _ => Q.panic := by
  rw [unlockCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp [wp_massert]
  | some s =>
    obtain ⟨v, l⟩ := s
    cases l <;> simp [wp_massert] <;> rfl

/--
A shared hold of a cell that no writer holds: one more holder, the value is answered. While a
writer holds the cell it never returns.
-/
@[wp_simps] theorem wp_rlockCell [Cell T] (id : Nat) (Q : Post T) :
    wp (rlockCell id) Q w = match w.cells[id]? with
      | none => Q.panic
      | some s =>
        match s.share with
        | none => Q.div
        | some s' =>
          match Cell.dec s.value with
          | some x => Q.ok x (w.setCell id s')
          | none => Q.panic := by
  rw [rlockCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp [wp_decode]
  | some s =>
    dsimp only
    cases s.share with
    | none => rfl
    | some s' => simp only [Post.bind_ok, wp_decode, Option.bind_some]; rfl

/-- A try of a shared hold: as the shared lock when no writer holds the cell, else `none`. -/
@[wp_simps] theorem wp_tryRlockCell [Cell T] (id : Nat) (Q : Post (Option T)) :
    wp (tryRlockCell id) Q w = match w.cells[id]? with
      | none => Q.panic
      | some s =>
        match s.share with
        | none => Q.ok none w
        | some s' =>
          match Cell.dec s.value with
          | some x => Q.ok (some x) (w.setCell id s')
          | none => Q.panic := by
  rw [tryRlockCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp
  | some s =>
    dsimp only
    cases s.share with
    | none => simp
    | some s' =>
      simp only [Post.bind_ok, wp_bind, wp_decode, Option.bind_some]
      cases (Cell.dec s.value : Option T) <;> simp <;> rfl

/-- Releasing a shared hold. Without a shared holder it is a panic. -/
@[wp_simps] theorem wp_runlockCell (id : Nat) (Q : Post Unit) :
    wp (runlockCell id) Q w = match w.cells[id]?.bind CellSlot.unshare with
      | some s' => Q.ok () (w.setCell id s')
      | none => Q.panic := by
  rw [runlockCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp [wp_massert]
  | some s =>
    dsimp only [Option.bind_some]
    cases s.unshare <;> simp [wp_massert] <;> rfl

/-- A downgrade of a held cell leaves one shared holder and stores the value. -/
@[wp_simps] theorem wp_downgradeCell [Cell T] (id : Nat) (x : T) (Q : Post Unit) :
    wp (downgradeCell id x) Q w = match w.cells[id]? with
      | some ⟨_, .held⟩ => Q.ok () (w.setCell id ⟨Cell.enc x, .shared 0⟩)
      | _ => Q.panic := by
  rw [downgradeCell, wp_bind, wp_cell]
  simp only [CellOp.step]
  cases w.cells[id]? with
  | none => simp [wp_massert]
  | some s =>
    obtain ⟨v, l⟩ := s
    cases l <;> simp [wp_massert] <;> rfl

/-! ## Known cells -/

section holds

variable [Cell T] {id : Nat} {x : T} {l : LockState}

theorem wp_readCell_of_holds (h : w.Holds id x l) (Q : Post T) :
    wp (readCell id) Q w = Q.ok x w := by
  rw [wp_readCell, h]
  simp

theorem wp_swapCell_of_holds (h : w.Holds id x l) (y : T) (Q : Post T) :
    wp (swapCell id y) Q w = Q.ok x (w.setCell id ⟨Cell.enc y, l⟩) := by
  rw [wp_swapCell, h]
  simp

/-- A lock of a free cell returns its value and holds the cell. -/
theorem wp_lockCell_of_free (h : w.Holds id x .free) (Q : Post T) :
    wp (lockCell id) Q w = Q.ok x (w.setCell id ⟨Cell.enc x, .held⟩) := by
  rw [wp_lockCell, h]
  simp

/-- A lock of a cell that is not free never returns. -/
theorem wp_lockCell_of_busy {s : CellSlot} (h : w.cells[id]? = some s) (hl : s.lock ≠ .free)
    (Q : Post T) : wp (lockCell (T := T) id) Q w = Q.div := by
  rw [wp_lockCell, h]
  obtain ⟨v, lk⟩ := s
  cases lk <;> simp_all

theorem wp_tryLockCell_of_free (h : w.Holds id x .free) (Q : Post (Option T)) :
    wp (tryLockCell id) Q w = Q.ok (some x) (w.setCell id ⟨Cell.enc x, .held⟩) := by
  rw [wp_tryLockCell, h]
  simp

/-- A try on a cell that is not free answers `none` and changes nothing. -/
theorem wp_tryLockCell_of_busy {s : CellSlot} (h : w.cells[id]? = some s) (hl : s.lock ≠ .free)
    (Q : Post (Option T)) : wp (tryLockCell (T := T) id) Q w = Q.ok none w := by
  rw [wp_tryLockCell, h]
  obtain ⟨v, lk⟩ := s
  cases lk <;> simp_all

/-- An unlock of a held cell frees it with the new value. -/
theorem wp_unlockCell_of_held {v : Val} (h : w.cells[id]? = some ⟨v, .held⟩) (y : T)
    (Q : Post Unit) : wp (unlockCell id y) Q w = Q.ok () (w.setCell id ⟨Cell.enc y, .free⟩) := by
  rw [wp_unlockCell, h]

theorem wp_rlockCell_of_free (h : w.Holds id x .free) (Q : Post T) :
    wp (rlockCell id) Q w = Q.ok x (w.setCell id ⟨Cell.enc x, .shared 0⟩) := by
  rw [wp_rlockCell, h]
  simp

theorem wp_rlockCell_of_shared {n : Nat} (h : w.Holds id x (.shared n)) (Q : Post T) :
    wp (rlockCell id) Q w = Q.ok x (w.setCell id ⟨Cell.enc x, .shared (n + 1)⟩) := by
  rw [wp_rlockCell, h]
  simp

/-- A shared lock of a held cell never returns. -/
theorem wp_rlockCell_of_held {v : Val} (h : w.cells[id]? = some ⟨v, .held⟩) (Q : Post T) :
    wp (rlockCell (T := T) id) Q w = Q.div := by
  rw [wp_rlockCell, h]
  simp

theorem wp_runlockCell_of_last {v : Val} (h : w.cells[id]? = some ⟨v, .shared 0⟩)
    (Q : Post Unit) : wp (runlockCell id) Q w = Q.ok () (w.setCell id ⟨v, .free⟩) := by
  rw [wp_runlockCell, h]
  simp

theorem wp_runlockCell_of_more {v : Val} {n : Nat} (h : w.cells[id]? = some ⟨v, .shared (n + 1)⟩)
    (Q : Post Unit) : wp (runlockCell id) Q w = Q.ok () (w.setCell id ⟨v, .shared n⟩) := by
  rw [wp_runlockCell, h]
  simp

theorem wp_downgradeCell_of_held {v : Val} (h : w.cells[id]? = some ⟨v, .held⟩) (y : T)
    (Q : Post Unit) :
    wp (downgradeCell id y) Q w = Q.ok () (w.setCell id ⟨Cell.enc y, .shared 0⟩) := by
  rw [wp_downgradeCell, h]

end holds

end Commonware
