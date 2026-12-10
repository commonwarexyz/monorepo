import Commonware.Core.LockLaws
import Commonware.Core.AtomicLaws

/-!
# Joined critical sections and joined atomics, for every schedule

```text
 M.join (m.update f) (m.update g)      cell m.id holds x and is free

 draws   schedule                                  outcome
 0, 0    left locks, left unlocks, right runs      ((f x).2, (g x1).2),  cell = (g x1).1
 0, 1    left locks, right is picked at its lock   never returns (the lock is held)
 1, 0    right locks, left is picked at its lock   never returns
 1, 1    right locks, right unlocks, left runs     ((f x2).2, (g x).2),  cell = (f x2).1

 x1 = (f x).1    x2 = (g x).1      draws are taken modulo 2
```

`Mutex.wp_join_update` is this table as one equality. Every schedule that returns is one of
the two serial orders: no update is lost, and neither section sees a value that the other
one has half written. `Mutex.wp_join_withLock` is the same for sections whose bodies are
code in `M` that only computes on the values it can find (checked arithmetic, asserts that
hold). `Mutex.wp_join_withLock_serial` states the two serial orders for every schedule at
once.

`Atomic.wp_join_fetch_add`: two joined `fetch_add` add both, on every schedule, and each
returns the value of one of the two serial orders. An atomic is one effect, so no schedule
is excluded and the join always returns.
-/

namespace World

open Commonware

/-- A scheduling draw does not see the cells. -/
@[simp] theorem draw_setCell (w : World) (id : Nat) (s : CellSlot) :
    (w.setCell id s).draw = (w.draw.1, w.draw.2.setCell id s) := rfl

theorem draw_cells (w : World) : w.draw.2.cells = w.cells := rfl

end World

namespace Commonware.Sync

variable {T α β ρ : Type} [Cell T] {w : World}

/-- Decoding the encoding of a value gives the value. -/
@[simp] theorem decode_enc (x : T) : decode (some (Cell.enc x)) = (pure x : M T) := by
  simp [decode]

@[simp] theorem massert_true : massert true = pure () := rfl

/-- A critical section by its effects: the `lock`, the body, the `unlock` with the new value. -/
theorem Mutex.withLock_eq (m : Mutex T) (body : T → M (T × ρ)) :
    m.withLock body = M.lift (.op (.cell (.lock m.id)) .ret) >>= fun r => decode r >>= fun x =>
      body x >>= fun p =>
        M.lift (.op (.cell (.unlock m.id (Cell.enc p.1))) .ret) >>= fun ok =>
          massert ok >>= fun _ => pure p.2 := by
  simp only [Mutex.withLock, Mutex.lock, lockCell, MutexGuard.drop, MutexGuard.set,
    Mutex.unlock, unlockCell, bind_assoc, pure_bind]
  rfl

/-- Decoding makes no weak access. -/
@[simp] theorem decode_noWeak (r : Option Val) : (decode r : M T).noWeak = decode r := by
  rcases r with _ | v
  · exact M.noWeak_panic
  · simp only [decode]
    split <;> simp

/-- A critical section as a task under `M.both`: only the weak accesses of its body change. -/
theorem Mutex.withLock_noWeak (m : Mutex T) (body : T → M (T × ρ)) :
    (m.withLock body).noWeak = m.withLock fun x => (body x).noWeak := by
  rw [Mutex.withLock_eq, Mutex.withLock_eq]
  simp only [M.noWeak_bind, M.noWeak_lift_op (e := .cell _) fun h => h,
    decode_noWeak, massert, M.noWeak_ite, M.noWeak_pure, M.noWeak_panic]

/--
A critical section run alone on a free lock, when its body only computes on the value it
finds: the lock is free again with the new value.
-/
theorem Mutex.wp_withLock_of_free {m : Mutex T} {x : T} (h : w.Holds m.id x .free)
    {body : T → M (T × ρ)} {p : T × ρ} (hb : body x = pure p) (Q : Post ρ) :
    wp (m.withLock body) Q w = Q.ok p.2 (w.setCell m.id ⟨Cell.enc p.1, .free⟩) := by
  rw [Mutex.withLock, wp_bind, Mutex.wp_lock_of_free h]
  simp only [Post.bind_ok, wp_bind, hb, wp_pure]
  rw [MutexGuard.wp_drop_of_held (v := Cell.enc x) (World.setCell_get h _)]
  simp [MutexGuard.set]

/-- A critical section that only computes, run alone on a free lock. -/
theorem Mutex.wp_update_of_free {m : Mutex T} {x : T} (h : w.Holds m.id x .free)
    (f : T → T × ρ) (Q : Post ρ) :
    wp (m.update f) Q w = Q.ok (f x).2 (w.setCell m.id ⟨Cell.enc (f x).1, .free⟩) :=
  Mutex.wp_withLock_of_free h rfl Q

/--
Two joined critical sections on a free lock, for every oracle. The first draw picks the
section that locks first. The second draw must pick the same one for its unlock. A draw for
the other one schedules a task at a lock it cannot take, and the join never returns.

The bodies only compute on the values they can find: `b1` is `f` on `x` and on what `b2`
leaves, `b2` is `g` on `x` and on what `b1` leaves.
-/
theorem Mutex.wp_join_withLock {m : Mutex T} {x : T} (h : w.Holds m.id x .free)
    {b1 : T → M (T × α)} {b2 : T → M (T × β)} (f : T → T × α) (g : T → T × β)
    (hf : ∀ y, y = x ∨ y = (g x).1 → b1 y = pure (f y))
    (hg : ∀ y, y = x ∨ y = (f x).1 → b2 y = pure (g y)) (Q : Post (α × β)) :
    wp (M.join (m.withLock b1) (m.withLock b2)) Q w =
      if w.draw.1 % 2 = 0 then
        (if w.draw.2.draw.1 % 2 = 0 then
          Q.ok ((f x).2, (g (f x).1).2)
            (w.draw.2.draw.2.setCell m.id ⟨Cell.enc (g (f x).1).1, .free⟩)
        else Q.div)
      else
        (if w.draw.2.draw.1 % 2 = 0 then Q.div
        else Q.ok ((f (g x).1).2, (g x).2)
          (w.draw.2.draw.2.setCell m.id ⟨Cell.enc (f (g x).1).1, .free⟩)) := by
  have h1 : w.draw.2.cells[m.id]? = some ⟨Cell.enc x, .free⟩ := h
  have h1b : w.draw.2.draw.2.cells[m.id]? = some ⟨Cell.enc x, .free⟩ := h
  have h2 : (w.draw.2.draw.2.setCell m.id ⟨Cell.enc x, .held⟩).cells[m.id]? =
      some ⟨Cell.enc x, .held⟩ := World.setCell_get h1b _
  rw [wp_join, Mutex.withLock_eq m b1, Mutex.withLock_eq m b2,
    wp_both_op_op (e := .cell _) (he := fun h => h) (e' := .cell _) (he' := fun h => h)]
  by_cases hd1 : w.draw.1 % 2 = 0
  · simp only [hd1, ↓reduceIte]
    rw [World.exec_lock_of_free h1]
    simp only [decode_enc, pure_bind, hf x (.inl rfl)]
    rw [wp_both_op_op (e := .cell _) (he := fun h => h) (e' := .cell _)
      (he' := fun h => h)]
    simp only [World.draw_setCell]
    by_cases hd2 : w.draw.2.draw.1 % 2 = 0
    · simp only [hd2, ↓reduceIte]
      rw [World.exec_unlock_of_held h2]
      simp only [massert_true, pure_bind, World.setCell_setCell]
      rw [wp_both_pure_left]
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [← Mutex.withLock_eq m b2, Mutex.withLock_noWeak,
        Mutex.wp_withLock_of_free (x := (f x).1) (p := g (f x).1) (World.setCell_get h1b _)
          (by simp only [hg _ (.inr rfl), M.noWeak_pure])]
      simp only [World.setCell_setCell]
      rfl
    · simp only [hd2, ↓reduceIte]
      rw [World.exec_lock_of_busy h2 (by simp)]
      rfl
  · simp only [hd1, ↓reduceIte]
    rw [World.exec_lock_of_free h1]
    simp only [decode_enc, pure_bind, hg x (.inl rfl)]
    rw [wp_both_op_op (e := .cell _) (he := fun h => h) (e' := .cell _)
      (he' := fun h => h)]
    simp only [World.draw_setCell]
    by_cases hd2 : w.draw.2.draw.1 % 2 = 0
    · simp only [hd2, ↓reduceIte]
      rw [World.exec_lock_of_busy h2 (by simp)]
      rfl
    · simp only [hd2, ↓reduceIte]
      rw [World.exec_unlock_of_held h2]
      simp only [massert_true, pure_bind, World.setCell_setCell]
      rw [wp_both_op_pure (e := .cell _) (he := fun h => h)]
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [World.exec_lock_of_free (World.setCell_get h1b _)]
      simp only [decode_enc, pure_bind, World.setCell_setCell, hf _ (.inr rfl)]
      rw [wp_both_op_pure (e := .cell _) (he := fun h => h)]
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [World.exec_unlock_of_held (World.setCell_get h1b _)]
      simp only [massert_true, pure_bind, World.setCell_setCell]
      rw [wp_both_pure_left]
      simp only [Bool.false_eq_true, ↓reduceIte, M.noWeak_pure, wp_pure]
      rfl

/-- Two joined critical sections that only compute, for every oracle. -/
theorem Mutex.wp_join_update {m : Mutex T} {x : T} (h : w.Holds m.id x .free)
    (f : T → T × α) (g : T → T × β) (Q : Post (α × β)) :
    wp (M.join (m.update f) (m.update g)) Q w =
      if w.draw.1 % 2 = 0 then
        (if w.draw.2.draw.1 % 2 = 0 then
          Q.ok ((f x).2, (g (f x).1).2)
            (w.draw.2.draw.2.setCell m.id ⟨Cell.enc (g (f x).1).1, .free⟩)
        else Q.div)
      else
        (if w.draw.2.draw.1 % 2 = 0 then Q.div
        else Q.ok ((f (g x).1).2, (g x).2)
          (w.draw.2.draw.2.setCell m.id ⟨Cell.enc (f (g x).1).1, .free⟩)) :=
  Mutex.wp_join_withLock h f g (fun _ _ => rfl) (fun _ _ => rfl) Q

/--
Two joined critical sections are serial on every schedule. A join that returns ran the two
sections in one of the two orders: each section saw the value the other one left, the lock
is free again and holds the value of that order. The join does not panic and the process
does not die in it.
-/
theorem Mutex.wp_join_withLock_serial {m : Mutex T} {x : T} (h : w.Holds m.id x .free)
    {b1 : T → M (T × α)} {b2 : T → M (T × β)} (f : T → T × α) (g : T → T × β)
    (hf : ∀ y, y = x ∨ y = (g x).1 → b1 y = pure (f y))
    (hg : ∀ y, y = x ∨ y = (f x).1 → b2 y = pure (g y)) :
    wp (M.join (m.withLock b1) (m.withLock b2))
      { ok := fun r w' =>
          (r = ((f x).2, (g (f x).1).2) ∧ w'.Holds m.id (g (f x).1).1 .free) ∨
            (r = ((f (g x).1).2, (g x).2) ∧ w'.Holds m.id (f (g x).1).1 .free),
        div := True } w := by
  have h1 : w.draw.2.draw.2.Holds m.id x .free := h
  rw [Mutex.wp_join_withLock h f g hf hg]
  split <;> split
  · exact .inl ⟨rfl, h1.setCell _ _⟩
  · trivial
  · trivial
  · exact .inr ⟨rfl, h1.setCell _ _⟩

/-! ## Joined atomics -/

/-- `fetch_add` is one effect, then the decoding of its answer. -/
theorem Atomic.fetch_add_eq [RInt T] (a : Atomic T) (d : T) :
    a.fetch_add d = M.lift (.op (.cell (.upd a.id
      (.add (RInt.toInt d) (RInt.signed T) (RInt.bits T)))) .ret) >>= decode := rfl

/--
Two joined `fetch_add`, for every oracle. One draw picks the one that runs first. Each one
is a single step, so no schedule is excluded: the join always returns.
-/
theorem Atomic.wp_join_fetch_add [RInt T] [IntCell T] {a : Atomic T} {x : T} {l : LockState}
    (h : w.Holds a.id x l) (d e : T) (Q : Post (T × T)) :
    wp (M.join (a.fetch_add d) (a.fetch_add e)) Q w =
      if w.draw.1 % 2 = 0 then
        Q.ok (x, Atomic.wrapAdd x d)
          (w.draw.2.setCell a.id ⟨Cell.enc (Atomic.wrapAdd (Atomic.wrapAdd x d) e), l⟩)
      else
        Q.ok (Atomic.wrapAdd x e, x)
          (w.draw.2.setCell a.id ⟨Cell.enc (Atomic.wrapAdd (Atomic.wrapAdd x e) d), l⟩) := by
  have h1 : w.draw.2.Holds a.id x l := h
  rw [wp_join, Atomic.fetch_add_eq, Atomic.fetch_add_eq,
    wp_both_op_op (e := .cell _) (he := fun h => h) (e' := .cell _) (he' := fun h => h)]
  by_cases hd1 : w.draw.1 % 2 = 0
  · simp only [hd1, ↓reduceIte]
    rw [Atomic.exec_add_of_holds h1]
    simp only [decode_enc]
    rw [wp_both_pure_left]
    simp only [Bool.false_eq_true, ↓reduceIte, M.noWeak_bind,
      M.noWeak_lift_op (e := .cell _) fun h => h, decode_noWeak]
    rw [wp_op_bind, Atomic.exec_add_of_holds (World.Holds.setCell h1 _ _)]
    simp only [decode_enc, wp_pure, World.setCell_setCell]
    rfl
  · simp only [hd1, ↓reduceIte]
    rw [Atomic.exec_add_of_holds h1]
    simp only [decode_enc]
    rw [wp_both_op_pure (e := .cell _) (he := fun h => h)]
    simp only [Bool.false_eq_true, ↓reduceIte]
    rw [Atomic.exec_add_of_holds (World.Holds.setCell h1 _ _)]
    simp only [decode_enc]
    rw [wp_both_pure_left]
    simp only [Bool.false_eq_true, ↓reduceIte, M.noWeak_pure, wp_pure, World.setCell_setCell]
    rfl

/--
Two joined `fetch_add` add both, on every schedule. The cell ends with the wrapped sum of the
old value and both summands, and one of the two returns the old value while the other one
returns the old value plus the summand that ran first. The join returns on every schedule.
-/
theorem Atomic.wp_join_fetch_add_sum [RInt T] [IntCell T] {a : Atomic T} {x : T}
    {l : LockState} (h : w.Holds a.id x l) (d e : T) :
    wp (M.join (a.fetch_add d) (a.fetch_add e))
      { ok := fun r w' =>
          w'.Holds a.id
            (RInt.ofInt (RInt.toInt x + RInt.toInt d + RInt.toInt e) : T) l ∧
          (r = (x, Atomic.wrapAdd x d) ∨ r = (Atomic.wrapAdd x e, x)) } w := by
  have h1 : w.draw.2.Holds a.id x l := h
  rw [Atomic.wp_join_fetch_add h]
  split
  · refine ⟨?_, .inl rfl⟩
    rw [← Atomic.wrapAdd_wrapAdd]
    exact h1.setCell _ _
  · refine ⟨?_, .inr rfl⟩
    rw [← Atomic.wrapAdd_wrapAdd, Atomic.wrapAdd_right_comm]
    exact h1.setCell _ _

end Commonware.Sync
