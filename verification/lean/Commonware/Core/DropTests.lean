import Commonware.Core.BothLaws
import Commonware.Core.ConcLaws

/-!
# Drops of futures: what the interleaving runs

Rust runs the destructors of the live locals of a future that is dropped. `M.cancel` runs them
from the scope marks of the tree (Core/Prog.lean). The task-level `Prog.both` drops the side it
stops the same way, and it owes the drops of both sides while it runs (`Prog.dropTwo`), so a
drop of the interleaving drops both sides where they stand. The judgments that check effects
check the cleanups that marks push too (`Within`, `Until`, `NoIssue`, `Keeps`).

```text
 M.select (pure a) (M.withDrop c M.yield)        runs c, then returns inl a      select_runs_drop
 M.select (pure ()) owesM                       issues the request owesM owes   select_drop_issues
 M.select (pure ()) (M.join owesM (pure ()))    the unpolled join drops owesM   nested_drop_issues
 M.cancel (M.withDrop c M.yield)                runs c                          cancel_withDrop_runs
 Keeps of a tree that pushes a request          rejected                        keeps_checks_cleanup
 Keeps of a tree that pushes a panic, Pp False  rejected                        keeps_checks_panic
```

A drop of a tree without marks runs nothing (`Prog.cancel_of_noMarks`). The extractor emits
no marks, so for generated code the cleanups are empty. A hand-written future with a drop
(`Future.ofPoll`) has marks, and the interleaving runs its drop.
-/

namespace Commonware

variable {α β : Type}

/-- A drop of a tree without marks runs nothing, or it is not unfolded yet. -/
theorem Prog.cancel_of_noMarks {p : Prog α} (h : p.NoMarks) :
    p.cancel [] = .ret () ∨ p.cancel [] = .div := by
  induction h with
  | unwind p _ _ ih => simpa only [Prog.cancel] using ih
  | _ => simp [Prog.cancel, Prog.runAll]

/-- A cleanup that issues a storage request. -/
def owesIssue : Cleanup := .op (.issue (.remove "p" none)) fun _ => .done

/-- A future that owes `owesIssue` and returns at once. -/
def owesProg : Prog Unit := .mark (.push owesIssue) (.ret ())

/-- `owesProg` as a computation. -/
def owesM : M Unit := M.lift owesProg

/-- The task-level select drops the side it stops where it stands: its cleanup runs. -/
theorem select_runs_drop (a : α) (ev : Event) (n : Nat) :
    (M.select (pure a) (M.withDrop (M.emit ev) M.yield)).erase.tree n =
      .op (.emit ev) fun _ => .ret (.inl a) := rfl

/-- A select that stops at once issues the request its dropped side owes. -/
theorem select_drop_issues (n : Nat) :
    (M.select (pure ()) owesM).erase.tree n =
      .op (.issue (.remove "p" none)) fun _ => .ret (.inl ()) := rfl

/-- The same as a footprint: the select is not free of storage requests. -/
theorem select_drop_not_within :
    ¬ (M.select (pure ()) owesM).Within (fun e => ∀ r, e ≠ .issue r) := by
  intro h
  have h0 := h 0
  cases h0 with
  | mark _ _ hm _ =>
    have hc : Cleanup.Within (fun e => ∀ r, e ≠ .issue r)
        (.op (.issue (.remove "p" none)) fun _ => .done) := hm
    cases hc with
    | op _ _ he _ => exact he _ rfl

/-- A select drops an unpolled join, which drops its unpolled sides: the owed request runs. -/
theorem nested_drop_issues (n : Nat) :
    (M.select (pure ()) (M.join owesM (pure ()))).erase.tree n =
      .op (.issue (.remove "p" none)) fun _ => .ret (.inl ()) := rfl

/-- A drop of the same future where it stands runs the cleanup. -/
theorem cancel_withDrop_runs (ev : Event) (n : Nat) :
    (M.cancel (M.withDrop (M.emit ev) M.yield)).tree n = .op (.emit ev) fun _ => .ret () := rfl

/-- `Keeps` checks what a mark pushes: a pushed request that leaves `S` is rejected. -/
theorem keeps_checks_cleanup :
    ¬ owesProg.Keeps (fun w => w.pending = []) (fun _ => True) False := by
  intro h
  cases h with
  | mark _ _ hm _ =>
    have hc : owesIssue.Keeps (fun w => w.pending = []) False := hm
    cases hc with
    | op _ _ hS _ _ =>
      have hx : World.init.exec (.issue (.remove "p" none)) = .next _ _ := rfl
      exact absurd (hS _ _ _ rfl hx) (by simp)

/-- `Keeps` with no panic allowed rejects a pushed cleanup that panics. -/
theorem keeps_checks_panic :
    ¬ (Prog.mark (.push .panic) (.ret ()) : Prog Unit).Keeps (fun _ => True) (fun _ => True)
      False := by
  intro h
  cases h with
  | mark _ _ hm _ =>
    have hc : Cleanup.Keeps (fun _ => True) False .panic := hm
    cases hc with
    | panic h => exact h

end Commonware
