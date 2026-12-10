import Commonware.LawProof.IO

/-!
# A poll of a sequence keeps the marks of its first part

`readOut_poll_bind` (`Std/BufferLawsIO.lean`) says that a poll of `readOut bytes c >>= g` runs
`readOut`, then polls `g`. The general rule behind it, a poll of `m >>= g` for `m` within
effects that never stop a poll (no `wait`, `lock`, `rlock`, `yield` or `sleep`), is false as
stated: the rest of the poll keeps the scope marks that `m` passed (`Prog.follow`, `M.graft`),
and the rest of a poll of `g` alone has none of them.

```text
 m = push, pop, return ()       poll (m >>= g)  rest = push, pop, here, g's rest
 g = yield, return ()           poll (g ())     rest = here, g's rest
```

The rule holds for an `m` whose trees have no marks, which the extractor emits for generated
code. `poll_bind_needs_noMarks` is the counterexample.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw

/-- An effect that never stops a poll. -/
def NonBlocking (e : Eff) : Prop :=
  (∀ t, e ≠ .wait t) ∧ (∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) ∧ e ≠ .yield ∧
    e ≠ .task .sleep

/-- A future that pushes an empty cleanup, pops it and returns. -/
def markedUnit : M Unit := M.lift (.mark (.push .done) (.mark .pop (.ret ())))

/-- A future that yields once, then returns. -/
def yieldUnit : Unit → Future Unit := fun _ => M.yield >>= fun _ => pure ()

/-- The rest that a poll of `yieldUnit ()` leaves. -/
def yieldRest : Future Unit := M.mark .here >>= fun _ => pure ()

/-- A postcondition that names the rest of a poll exactly. -/
def restIs (f : Future Unit) : Post (Option Unit × Future Unit) where
  ok x _ := x.2 = f

/-- The rule "a poll of `m >>= g` runs `m` and goes on as a poll of `g`", for `m` within effects
that never stop a poll, is false: the rest keeps the marks `m` passed. -/
theorem poll_bind_needs_noMarks : ¬ ∀ (m : M Unit) (g : Unit → Future Unit)
    (Q : Post (Option Unit × Future Unit)) (w : World), m.Within NonBlocking →
    wp m
      { ok := fun a w' => wp (Future.poll (g a)) Q w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w →
    wp (Future.poll (m >>= g)) Q w := by
  intro h
  have hw : markedUnit.Within NonBlocking := fun _ =>
    .mark _ _ Cleanup.Within.done (.mark _ _ trivial (.ret ()))
  have hpre : wp markedUnit
      { ok := fun a w' => wp (Future.poll (yieldUnit a)) (restIs yieldRest) w',
        panic := (restIs yieldRest).panic, crash := (restIs yieldRest).crash,
        div := (restIs yieldRest).div } World.init := by
    unfold markedUnit
    rw [wp_lift]
    show wp (Future.poll (M.yield >>= fun _ => pure ())) (restIs yieldRest) World.init
    rw [wp_poll_yield_bind]
    rfl
  have hc := h markedUnit yieldUnit (restIs yieldRest) World.init hw hpre
  unfold markedUnit at hc
  rw [wp_poll_lift_bind] at hc
  simp only [Prog.pollTree, Prog.markRest] at hc
  rw [wp_bind] at hc
  unfold yieldUnit at hc
  rw [wp_poll_yield_bind] at hc
  simp only [Post.bind, wp_pure, restIs] at hc
  have h0 := congrArg (fun f : Future Unit => f.tree 0) hc
  simp [yieldRest, M.graft, Prog.graft, M.mark] at h0


/-- A future that needs one unit of fuel to return. -/
def lateUnit : M Unit :=
  ⟨fun n => if n = 0 then .div else .ret (), fun n => by
    by_cases h0 : n = 0
    · subst h0; exact .div _
    · simp only [h0, ↓reduceIte, Nat.add_one_ne_zero]; exact .ret ()⟩

/-- The same rule is false for a future without marks whose unfolding grows with the fuel: the
rest of the poll is the rest of the whole sequence, which at low fuel has not reached `g`. -/
theorem poll_bind_needs_fixed_fuel : ¬ ∀ (m : M Unit) (g : Unit → Future Unit)
    (Q : Post (Option Unit × Future Unit)) (w : World), (∀ n, (m.tree n).NoMarks) →
    m.Within NonBlocking →
    wp m
      { ok := fun a w' => wp (Future.poll (g a)) Q w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w →
    wp (Future.poll (m >>= g)) Q w := by
  intro h
  have hn : ∀ n, (lateUnit.tree n).NoMarks := fun n => by
    by_cases h0 : n = 0
    · subst h0; exact .div
    · show (if n = 0 then Prog.div else Prog.ret ()).NoMarks
      rw [if_neg h0]; exact .ret ()
  have hw : lateUnit.Within NonBlocking := fun n => by
    by_cases h0 : n = 0
    · subst h0; exact .div
    · show (if n = 0 then Prog.div else Prog.ret ()).Within _
      rw [if_neg h0]; exact .ret ()
  have hrun : lateUnit.run 1 World.init = .ok () World.init := rfl
  have hpre : wp lateUnit
      { ok := fun a w' => wp (Future.poll (yieldUnit a)) (restIs yieldRest) w',
        panic := (restIs yieldRest).panic, crash := (restIs yieldRest).crash,
        div := (restIs yieldRest).div } World.init := by
    unfold wp
    rw [M.result_eq_run lateUnit World.init 1 (by rw [hrun]; intro hc; cases hc), hrun]
    show wp (Future.poll (M.yield >>= fun _ => pure ())) (restIs yieldRest) World.init
    rw [wp_poll_yield_bind]
    rfl
  have hc := h lateUnit yieldUnit (restIs yieldRest) World.init hn hw hpre
  have hpt : ((lateUnit >>= yieldUnit).tree 1).pollTree World.init =
      .ok (none, .mark .here (.ret ())) World.init := rfl
  rw [wp_poll_of_tree _ _ _ 1 (by rw [hpt]; intro hd; cases hd), hpt] at hc
  have h0 := congrArg (fun f : Future Unit => f.tree 0) hc
  generalize ((lateUnit >>= yieldUnit).tree 1).pollPath World.init = path at h0
  cases path with
  | nil => simp [M.after, Prog.follow, lateUnit, yieldRest, M.mark, Prog.dropHeres] at h0
  | cons a rest => simp [M.after, Prog.follow, lateUnit, yieldRest, M.mark] at h0

end Commonware.LawProof
