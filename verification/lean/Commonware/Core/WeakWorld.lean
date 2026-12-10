import Commonware.Core.World

/-!
# Weak effects on a world

The meaning of the effect `Eff.weak p op` (Core/Prog.lean): the rules of Core/Weak.lean, run
on the weak memory and the views of the world, for the task at path `p`.

```text
 op            answer                     what it does
 fork          ()                         the children p ++ [false] and p ++ [true] start with
                                          the cur of p, nothing else
 join l r      ()                         p gains the cur of the left child if l, of the right
                                          child if r
 access a k    none: undefined behaviour  Weak.Op.step with the view of p and the choice k
               some r: r is the value     (none for a store, a fence, a non-atomic write)
               read, or the new index
               for a creation
```

A task is named by its path: the sides it took at each interleaving above it. Generated code
emits the path `[]`. An interleaving prepends the side to the paths of each of its two trees.
A weak effect takes no oracle answer of its own: an operation that emits an access draws the
choice `k` first. It has no background pass and no crash point, and it reads and writes only
the weak memory and the views.
-/

namespace Commonware

/--
One atomic access, fence or creation, on values of the cell store. An RMW applies a cell
update. Where the update faults the location keeps its value and the operation that emits the
access reports the fault, as for cells.
-/
inductive WeakAccess where
  | load (x : Nat) (o : Weak.Ord)
  | store (x : Nat) (v : Val) (o : Weak.Ord)
  | rmw (x : Nat) (u : CellUpd) (o : Weak.Ord)
  | cas (x : Nat) (expected new : Val) (success failure : Weak.Ord)
  | fence (o : Weak.Ord)
  /-- A new location holding `v`, in SeqCst mode when `sc`. Answers its index. -/
  | create (v : Val) (sc : Bool)
  /-- `get_mut` or `into_inner`: a non-atomic read. -/
  | naRead (x : Nat)
  /-- A write through `&mut`: a non-atomic write. -/
  | naWrite (x : Nat) (v : Val)
  deriving DecidableEq, Repr

/-- A weak effect: view bookkeeping of an interleaving, or an access with its choice. -/
inductive WeakOp where
  | fork
  | join (l r : Bool)
  | access (a : WeakAccess) (k : Nat)
  deriving DecidableEq, Repr

/-- The answer of each weak effect. -/
abbrev WeakOp.Resp : WeakOp → Type
  | .fork => Unit
  | .join _ _ => Unit
  | .access _ _ => Option (Option Val)

namespace WeakAccess

/-- The operation of Core/Weak.lean. A creation takes the next location of `m`. -/
def toOp (m : Weak.Mem Val) : WeakAccess → Weak.Op Val
  | .load x o => .load x o
  | .store x v o => .store x v o
  | .rmw x u o => .rmw x (fun v => (u.apply v).getD v) o
  | .cas x a b s f => .cas x a b s f
  | .fence o => .fence o
  | .create v sc => .create m.locs.length v sc
  | .naRead x => .naRead x
  | .naWrite x v => .naWrite x v

/-- The memory the operation runs on: a creation first adds a free location at the end. -/
def prep (m : Weak.Mem Val) : WeakAccess → Weak.Mem Val
  | .create _ _ => { m with locs := m.locs ++ [none] }
  | _ => m

/-- The access by the task at path `p` with choice `k`: its answer, the memory, the views. -/
def run (a : WeakAccess) (p : List Bool) (k : Nat) (m : Weak.Mem Val) (vs : Weak.Views) :
    Option (Option Val) × Weak.Mem Val × Weak.Views :=
  match (a.toOp m).step (a.prep m) (vs.get p) k with
  | .ub => (none, m, vs)
  | .ok r t m' =>
    let r := match a with
      | .create _ _ => some (Val.int m.locs.length)
      | _ => r
    (some r, m', vs.set p t)

end WeakAccess

end Commonware

namespace World

open Commonware

/-- A weak effect of the task at path `p`: its answer and the world after it. -/
def weakStep (w : World) (p : List Bool) : (op : WeakOp) → op.Resp × World
  | .fork => ((), { w with views := w.views.fork p })
  | .join l r => ((), { w with views := w.views.join p l r })
  | .access a k =>
    let x := a.run p k w.weak w.views
    (x.1, { w with weak := x.2.1, views := x.2.2 })

/-- A weak effect changes the weak memory and the views, nothing else. -/
theorem weakStep_eq (w : World) (p : List Bool) (op : WeakOp) :
    ∃ m vs, (w.weakStep p op).2 = { w with weak := m, views := vs } := by
  cases op with
  | fork => exact ⟨w.weak, _, rfl⟩
  | join l r => exact ⟨w.weak, _, rfl⟩
  | access a k => exact ⟨_, _, rfl⟩

/-- Fork and join change the views, nothing else. -/
theorem weakStep_fork (w : World) (p : List Bool) :
    (w.weakStep p .fork).2 = { w with views := w.views.fork p } := rfl

theorem weakStep_join (w : World) (p : List Bool) (l r : Bool) :
    (w.weakStep p (.join l r)).2 = { w with views := w.views.join p l r } := rfl

end World
