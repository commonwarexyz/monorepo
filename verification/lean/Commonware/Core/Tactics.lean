import Commonware.Core.WpLoop
import Commonware.Core.IntDiv

/-!
# Tactics for extracted code

```text
 wp_step      push wp through the head construct (bind, pure, massert, checked op, if)
 wp_split     one goal per arm of the match at the head of a wp goal
 wp_run       repeat wp_step, introduce hypotheses, split conjunctions and matches
 rint_bounds  add  lo <= toInt x <= hi  for every toInt term in the goal and hypotheses
 rint_omega   normalize integer facts, add bounds, call omega
```

A typical proof unfolds the extracted definition, runs `wp_run`, and closes the remaining
arithmetic goals with `rint_omega`. Loops need `wp_rustLoop` or `wp_rustLoop_variant` with an
explicit invariant.
-/

namespace Commonware

/-- Push `wp` through the head construct of the computation. Fails when nothing applies. -/
macro "wp_step" : tactic =>
  `(tactic| simp only [wp_simps, bind_assoc, pure_bind, bind_pure_comp])

open Lean Meta Elab Tactic in
/-- Split the `match` at the head of a `wp` goal into one goal per arm. -/
elab "wp_split" : tactic => withMainContext do
  let target ← whnfR (← getMainTarget)
  unless target.isAppOf ``Commonware.wp do
    throwError "wp_split: the goal is not a wp"
  evalTactic (← `(tactic| split))

/-- Step through straight-line code and case splits until no rule applies. -/
macro "wp_run" : tactic =>
  `(tactic| repeat' (first | wp_step | intro _ | apply And.intro | wp_split))

/-- Normalize integer facts in the goal and in every hypothesis. -/
macro "rint_norm" : tactic =>
  `(tactic| try simp only [rint_simps, Nat.reduceMod, Int.reduceBmod, Int.reduceNeg,
      Int.cast_ofNat_Int, Int.neg_neg, Nat.reducePow, Int.reducePow, Int.reduceSub,
      Int.reduceAdd, Int.reduceMul, Int.reduceToNat, ne_eq, decide_eq_true_eq,
      decide_eq_false_iff_not, Bool.not_eq_true, Bool.not_eq_false] at *)

open Lean Meta Elab Tactic in
/-- The `RInt.toInt` terms of an expression that do not depend on a bound variable. -/
private partial def collectToInt (e : Expr) (acc : Array Expr) : Array Expr :=
  let acc :=
    if e.isAppOfArity ``RInt.toInt 3 && !e.hasLooseBVars && !acc.contains e then acc.push e
    else acc
  match e with
  | .app f a => collectToInt a (collectToInt f acc)
  | .lam _ t b _ => collectToInt b (collectToInt t acc)
  | .forallE _ t b _ => collectToInt b (collectToInt t acc)
  | .letE _ t v b _ => collectToInt b (collectToInt v (collectToInt t acc))
  | .mdata _ b => collectToInt b acc
  | .proj _ _ b => collectToInt b acc
  | _ => acc

open Lean Meta Elab Tactic in
/--
Add the range fact `RInt.InRange T (RInt.toInt x)` for every term `RInt.toInt x` that occurs in
the goal or in a hypothesis.
-/
elab "rint_bounds" : tactic => withMainContext do
  let goal ← getMainGoal
  let mut atoms := collectToInt (← instantiateMVars (← goal.getType)) #[]
  for decl in ← getLCtx do
    if decl.isImplementationDetail then continue
    atoms := collectToInt (← instantiateMVars decl.type) atoms
  let mut g := goal
  for atom in atoms do
    let args := atom.getAppArgs
    let proof ← mkAppOptM ``RInt.inRange_toInt #[args[0]!, args[1]!, args[2]!]
    let type ← inferType proof
    let (_, g') ← (← g.assert `hrange type proof).intro1P
    g := g'
  replaceMainGoal [g]

/-- Close a linear goal over Rust integers. -/
macro "rint_omega" : tactic => `(tactic| (rint_norm; rint_bounds; rint_norm; omega))

end Commonware
