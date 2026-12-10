import Commonware.Core.SyncLaws

/-!
# Proof rules for atomics

Every atomic operation is one cell effect. Its rule says what that one step does:

```text
 the cell holds x     load              returns x, nothing changes
                      store y           the cell holds y
                      swap y            returns x, the cell holds y
                      compare_exchange  x = cur:     returns Ok x, the cell holds new
                        cur new         x is not cur: returns Err x, nothing changes
                      fetch_add d       returns x, the cell holds wrapAdd x d
```

`wrapAdd x d` is the sum reduced into the type, as Rust `wrapping_add`. It does not depend
on the order of the summands (`Atomic.wrapAdd_right_comm`), and it is the plain sum when
that is in range (`Atomic.toInt_wrapAdd`).
-/

namespace Commonware.Sync.Atomic

variable {T : Type} [Cell T] {w : World} {a : Atomic T} {x : T} {l : LockState}

@[wp_simps] theorem wp_new (x : T) (Q : Post (Atomic T)) :
    wp (Atomic.new x) Q w = Q.ok ⟨w.cells.length⟩ (w.addCell ⟨Cell.enc x, .free⟩) := by
  rw [Atomic.new, wp_bind_pure, wp_newCell]
  rfl

@[wp_simps] theorem wp_load (a : Atomic T) (Q : Post T) :
    wp a.load Q w = wp (readCell a.id) Q w := rfl

@[wp_simps] theorem wp_store (a : Atomic T) (y : T) (Q : Post Unit) :
    wp (a.store y) Q w = wp (swapCell a.id y) (Q.withOk fun _ w' => Q.ok () w') w := by
  rw [Atomic.store, wp_bind_pure]

@[wp_simps] theorem wp_swap (a : Atomic T) (y : T) (Q : Post T) :
    wp (a.swap y) Q w = wp (swapCell a.id y) Q w := rfl

@[wp_simps] theorem wp_into_inner (a : Atomic T) (Q : Post T) :
    wp a.into_inner Q w = wp (readCell a.id) Q w := rfl

theorem wp_load_of_holds (h : w.Holds a.id x l) (Q : Post T) : wp a.load Q w = Q.ok x w :=
  wp_readCell_of_holds h Q

theorem wp_store_of_holds (h : w.Holds a.id x l) (y : T) (Q : Post Unit) :
    wp (a.store y) Q w = Q.ok () (w.setCell a.id ⟨Cell.enc y, l⟩) := by
  rw [wp_store, wp_swapCell_of_holds h]
  rfl

theorem wp_swap_of_holds (h : w.Holds a.id x l) (y : T) (Q : Post T) :
    wp (a.swap y) Q w = Q.ok x (w.setCell a.id ⟨Cell.enc y, l⟩) :=
  wp_swapCell_of_holds h y Q

/--
`compare_exchange` on a known cell. When the value is `cur` it stores `new` and returns
`Ok`. When it is not, it returns `Err` and the world is the same.
-/
theorem wp_compare_exchange_of_holds (h : w.Holds a.id x l) (cur new : T)
    (Q : Post (core.result.Result T T)) :
    wp (a.compare_exchange cur new) Q w =
      ((x = cur → Q.ok (.Ok x) (w.setCell a.id ⟨Cell.enc new, l⟩)) ∧
        (x ≠ cur → Q.ok (.Err x) w)) := by
  rw [Atomic.compare_exchange, wp_bind, wp_cell]
  have hs : (CellOp.upd a.id (.cas (Cell.enc cur) (Cell.enc new))).step w.cells =
      some (some (Cell.enc x), w.cells.set a.id
        ⟨if Cell.enc x = Cell.enc cur then Cell.enc new else Cell.enc x, l⟩) :=
    CellOp.step_upd h rfl
  rw [hs]
  by_cases hx : x = cur
  · subst hx
    simp only [Post.bind_ok, wp_bind, wp_decode, Option.bind_some, Cell.dec_enc, ↓reduceIte,
      wp_pure, ne_eq, not_true_eq_false, false_implies, and_true, true_implies]
    rfl
  · have hne : Cell.enc x ≠ Cell.enc cur := fun he => hx (Cell.enc_inj he)
    have hw : ({ w with cells := w.cells.set a.id ⟨Cell.enc x, l⟩ } : World) = w :=
      World.setCell_self h
    simp only [Post.bind_ok, wp_bind, wp_decode, Option.bind_some, Cell.dec_enc, hne, hx,
      ↓reduceIte, wp_pure, ne_eq, not_false_eq_true, false_implies, true_and, true_implies, hw]

/-- `compare_exchange_weak`: a draw that is not 0 fails with the value read. -/
theorem wp_compare_exchange_weak_of_holds (h : w.Holds a.id x l) (cur new : T)
    (Q : Post (core.result.Result T T)) :
    wp (a.compare_exchange_weak cur new) Q w =
      if w.draw.1 = 0 then
        ((x = cur → Q.ok (.Ok x) (w.draw.2.setCell a.id ⟨Cell.enc new, l⟩)) ∧
          (x ≠ cur → Q.ok (.Err x) w.draw.2))
      else Q.ok (.Err x) w.draw.2 := by
  have h' : w.draw.2.Holds a.id x l := h
  rw [Atomic.compare_exchange_weak, wp_bind, wp_draw]
  by_cases hd : w.draw.1 = 0
  · simp only [Post.bind_ok, hd, ↓reduceIte, wp_compare_exchange_of_holds h']
  · simp only [Post.bind_ok, hd, ↓reduceIte, wp_bind_pure, wp_load_of_holds h']
    rfl

/-! ## Orderings -/

/-- A `load` with an ordering that Rust rejects panics. With any other it is the `load`. -/
@[wp_simps] theorem wp_load_ord (a : Atomic T) (order : AtomicOrdering) (Q : Post T) :
    wp (a.load_ord order) Q w =
      ((order.validLoad = true → wp a.load Q w) ∧ (order.validLoad = false → Q.panic)) := by
  rw [Atomic.load_ord, wp_bind, wp_massert]
  rfl

/-- A `store` with an ordering that Rust rejects panics. With any other it is the `store`. -/
@[wp_simps] theorem wp_store_ord (a : Atomic T) (y : T) (order : AtomicOrdering)
    (Q : Post Unit) :
    wp (a.store_ord y order) Q w =
      ((order.validStore = true → wp (a.store y) Q w) ∧
        (order.validStore = false → Q.panic)) := by
  rw [Atomic.store_ord, wp_bind, wp_massert]
  rfl

/-- A `compare_exchange` with a failure ordering that Rust rejects panics. -/
@[wp_simps] theorem wp_compare_exchange_ord (a : Atomic T) (cur new : T)
    (success failure : AtomicOrdering) (Q : Post (core.result.Result T T)) :
    wp (a.compare_exchange_ord cur new success failure) Q w =
      ((failure.validLoad = true → wp (a.compare_exchange cur new) Q w) ∧
        (failure.validLoad = false → Q.panic)) := by
  rw [Atomic.compare_exchange_ord, wp_bind, wp_massert]
  rfl

@[wp_simps] theorem wp_compare_exchange_weak_ord (a : Atomic T) (cur new : T)
    (success failure : AtomicOrdering) (Q : Post (core.result.Result T T)) :
    wp (a.compare_exchange_weak_ord cur new success failure) Q w =
      ((failure.validLoad = true → wp (a.compare_exchange_weak cur new) Q w) ∧
        (failure.validLoad = false → Q.panic)) := by
  rw [Atomic.compare_exchange_weak_ord, wp_bind, wp_massert]
  rfl

/-! ## Arithmetic -/

section arith

variable [RInt T] [IntCell T]

/-- The step of an integer update on a known cell: the old value, and the wrapped sum stored. -/
theorem exec_add_of_holds (h : w.Holds a.id x l) (d : Int) :
    w.exec (.cell (.upd a.id (.add d (RInt.signed T) (RInt.bits T)))) =
      .next (some (Cell.enc x))
        (w.setCell a.id ⟨Cell.enc (RInt.ofInt (RInt.toInt x + d) : T), l⟩) := by
  have hv : (Cell.enc x : Val) = .int (RInt.toInt x) := IntCell.enc_eq x
  have hu : (CellUpd.add d (RInt.signed T) (RInt.bits T)).apply (Cell.enc x) =
      some (Cell.enc (RInt.ofInt (RInt.toInt x + d) : T)) := by
    rw [hv, IntCell.enc_eq, RInt.toInt_ofInt]
    rfl
  exact World.exec_upd h hu

/-- An integer update of a known cell: the old value comes back, the wrapped sum is stored. -/
theorem wp_add_cell_of_holds (h : w.Holds a.id x l) (d : Int) (Q : Post T) :
    wp (M.cell (.upd a.id (.add d (RInt.signed T) (RInt.bits T))) >>= decode) Q w =
      Q.ok x (w.setCell a.id ⟨Cell.enc (RInt.ofInt (RInt.toInt x + d) : T), l⟩) := by
  show wp (M.lift (.op (.cell (.upd a.id (.add d (RInt.signed T) (RInt.bits T)))) .ret) >>=
    decode) Q w = _
  rw [wp_bind, wp_op, exec_add_of_holds h]
  simp [wp_decode]

/--
`fetch_add` on a known cell: it returns the old value and stores the sum, wrapped into the
type. One step: no other task runs between the read and the write.
-/
theorem wp_fetch_add_of_holds (h : w.Holds a.id x l) (d : T) (Q : Post T) :
    wp (a.fetch_add d) Q w = Q.ok x (w.setCell a.id ⟨Cell.enc (wrapAdd x d), l⟩) :=
  wp_add_cell_of_holds h _ Q

/-- `fetch_sub` on a known cell: it returns the old value and stores the wrapped difference. -/
theorem wp_fetch_sub_of_holds (h : w.Holds a.id x l) (d : T) (Q : Post T) :
    wp (a.fetch_sub d) Q w = Q.ok x (w.setCell a.id ⟨Cell.enc (wrapSub x d), l⟩) :=
  wp_add_cell_of_holds h _ Q

omit [Cell T] [IntCell T] in
/-- Reducing a summand into the type first does not change the reduced sum. -/
theorem ofInt_wrap_add (i j : Int) :
    (RInt.ofInt (RInt.wrap (RInt.signed T) (RInt.bits T) i + j) : T) = RInt.ofInt (i + j) := by
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt, RInt.toInt_ofInt]
  unfold RInt.wrap
  cases RInt.signed T
  · simp only [Bool.false_eq_true, ↓reduceIte, Int.emod_add_emod]
  · simp only [↓reduceIte, Int.bmod_add_bmod]

omit [Cell T] [IntCell T] in
/-- Two wrapped additions are one wrapped addition of the plain sum. -/
theorem wrapAdd_wrapAdd (x d e : T) :
    wrapAdd (wrapAdd x d) e = RInt.ofInt (RInt.toInt x + RInt.toInt d + RInt.toInt e) := by
  unfold wrapAdd
  rw [RInt.toInt_ofInt, ofInt_wrap_add]

omit [Cell T] [IntCell T] in
/-- The order of two wrapped additions does not matter. -/
theorem wrapAdd_right_comm (x d e : T) : wrapAdd (wrapAdd x d) e = wrapAdd (wrapAdd x e) d := by
  rw [wrapAdd_wrapAdd, wrapAdd_wrapAdd, Int.add_right_comm]

omit [Cell T] [IntCell T] in
/-- Without overflow the wrapped sum is the sum. -/
theorem toInt_wrapAdd (x d : T) (h : RInt.InRange T (RInt.toInt x + RInt.toInt d)) :
    RInt.toInt (wrapAdd x d) = RInt.toInt x + RInt.toInt d :=
  RInt.toInt_ofInt_of_inRange h

end arith

/-! ## Booleans -/

/-- `fetch_or` on a known cell: it returns the old value and stores the disjunction. -/
theorem wp_fetch_or_of_holds {a : Atomic Bool} {x : Bool} (h : w.Holds a.id x l) (b : Bool)
    (Q : Post Bool) :
    wp (a.fetch_or b) Q w = Q.ok x (w.setCell a.id ⟨Cell.enc (x || b), l⟩) := by
  cases b
  · simp only [Atomic.fetch_or, Bool.false_eq_true, ↓reduceIte]
    rw [wp_load_of_holds h, Bool.or_false, World.setCell_self h]
  · simp only [Atomic.fetch_or, ↓reduceIte]
    rw [wp_swap_of_holds h, Bool.or_true]

/-- `fetch_and` on a known cell: it returns the old value and stores the conjunction. -/
theorem wp_fetch_and_of_holds {a : Atomic Bool} {x : Bool} (h : w.Holds a.id x l) (b : Bool)
    (Q : Post Bool) :
    wp (a.fetch_and b) Q w = Q.ok x (w.setCell a.id ⟨Cell.enc (x && b), l⟩) := by
  cases b
  · simp only [Atomic.fetch_and, Bool.false_eq_true, ↓reduceIte]
    rw [wp_swap_of_holds h, Bool.and_false]
  · simp only [Atomic.fetch_and, ↓reduceIte]
    rw [wp_load_of_holds h, Bool.and_true, World.setCell_self h]

/-- `get_mut` reads the value. Its write-back stores the new one. -/
theorem wp_get_mut_of_holds (h : w.Holds a.id x l) (Q : Post (T × (T → M (Atomic T)))) :
    wp a.get_mut Q w = Q.ok (x, fun y => swapCell a.id y >>= fun _ => pure a) w := by
  rw [Atomic.get_mut, wp_bind_pure, wp_readCell_of_holds h]
  rfl

end Commonware.Sync.Atomic
