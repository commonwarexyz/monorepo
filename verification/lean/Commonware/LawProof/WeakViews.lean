import Commonware.LawProof.AlwaysCalc

/-!
# Buffer code keeps the weak memory and the thread views

`World.weak` and `World.views` (the weak memory and each thread's view of it) change only by a
weak effect (`Eff.weak`, `Core/Exec.lean`). Buffer code performs cell operations and draws only
(`BufEff`), so every world its run passes through has the weak memory and the views of its start
(`always_sameWeak`). This is the clause that `Stays` leaves out:

```text
 effect            weak, views
 cell op, draw     the same
 weak              written (never an effect of buffer code)
```
-/

namespace Commonware.LawProof

open Commonware

/-- `w` has the weak memory and the thread views of `w0`. -/
def SameWeak (w0 w : World) : Prop := w.weak = w0.weak ∧ w.views = w0.views

/-- Every buffer effect keeps the weak memory and the views. It never crashes. -/
theorem stable_sameWeak (w0 : World) : World.Stable BufEff (SameWeak w0) := by
  constructor
  · intro e he w r w' hw hx
    cases e with
    | cell op =>
      obtain ⟨cs, -, rfl⟩ := World.exec_cell_next hx
      exact hw
    | draw =>
      simp only [World.exec, Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      exact hw
    | _ => exact he.elim
  · intro e he w w' _ hx
    cases e with
    | cell op => exact absurd hx (World.exec_cell_ne_crash op w w')
    | draw => exact nomatch hx
    | _ => exact he.elim

/-- Code with buffer effects only passes only through worlds with the weak memory and the views
of its start. -/
theorem always_sameWeak {α : Type} {m : M α} {w : World} (hm : m.Within BufEff) :
    m.Always (SameWeak w) w :=
  hm.always (stable_sameWeak w) ⟨rfl, rfl⟩

end Commonware.LawProof
