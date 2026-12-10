import Commonware.Core.WeakFree
import Commonware.Core.Conc

/-!
# Two tasks with views

```text
 M.par sa sb m m'    fork at []  ->  Prog.both of (m at [false]) and (m' at [true])
                     ->  join at []: the current task gains the cur of each side that returned
 M.parJoin m m'      M.par without early stop: both results
```

`M.par` is the interleaving of tasks that make weak accesses. `M.both` runs its tasks at the path
of the current task, with one view, so a weak access in a side is undefined behaviour there
(`M.noWeak`).

A side starts with a copy of the cur of the current task, nothing else (Weak.Views.fork_child),
so it never sees what the current task does after the fork unless they synchronize. A side that
stopped early is not joined. Its entry stays until the next fork at the same path overwrites
it. Futures polled by one task (`Future.join`, `Future.select`) share the path of that task: no
fork. Paths are relative: an enclosing interleaving prepends its side to every path of the tree
(`Prog.retag`).

Conservativity: sides with no weak effect run under `M.par` as under `M.both`. Dropping the
fork and join nodes of `M.par` gives `M.both` itself (`M.par_unweak`), so the outcomes agree
up to the views (`M.run_par`, `M.wp_par_iff`). Sides without weak access run under `M.both`
as their own trees (`M.both_of_weakFree`). A side that `M.par` stops is dropped where it stands
and runs its cleanups at its own path (`Prog.both`, Core/WeakForkTests.lean). A law that
bounds the effects of an interleaving needs the fork and join nodes in its footprint
(`M.Within.par`).
Core/WeakForkTests.lean shows why the views fork, and what fails without the fork or the join.
-/

namespace Commonware.Prog

variable {α : Type}

theorem _root_.Commonware.Cleanup.retag_le (b : Bool) {c c' : Cleanup} (h : c.le c') :
    (c.retag b).le (c'.retag b) := by
  induction h with
  | div _ => exact .div _
  | done => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => cases e <;> exact .op _ _ _ ih

theorem _root_.Commonware.Mark.retag_le (b : Bool) {m m' : Mark} (h : m.le m') :
    (m.retag b).le (m'.retag b) := by
  cases h with
  | push hc => exact .push (Cleanup.retag_le b hc)
  | pop => exact .pop
  | here => exact .here
  | unwind => exact .unwind

theorem retag_le (b : Bool) {p p' : Prog α} (h : le p p') : le (p.retag b) (p'.retag b) := by
  induction h with
  | div _ => exact .div _
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | mark _ _ hm _ ih => exact .mark _ _ (Mark.retag_le b hm) ih
  | op e k k' _ ih => cases e <;> exact .op _ _ _ ih

/-- A cleanup with no weak effect is its own retag. -/
theorem _root_.Commonware.Cleanup.retag_of_within (b : Bool) {c : Cleanup}
    (h : c.Within fun e => ¬ e.IsWeak) : c.retag b = c := by
  induction h with
  | done => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k he _ ih =>
    cases e with
    | weak q o => exact absurd trivial he
    | _ => simp only [Cleanup.retag, ih]

/-- A tree with no weak effect, in its nodes and in the cleanups of its marks, is its own
retag. -/
theorem retag_of_within (b : Bool) {p : Prog α} (h : p.Within fun e => ¬ e.IsWeak) :
    p.retag b = p := by
  induction h with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k he _ ih =>
    cases e with
    | weak q o => exact absurd trivial he
    | _ => simp only [retag, ih]
  | mark m p hm _ ih =>
    cases m with
    | push c => simp only [retag, Mark.retag, Cleanup.retag_of_within b hm, ih]
    | pop => simp only [retag, Mark.retag, ih]
    | here => simp only [retag, Mark.retag, ih]
    | unwind => simp only [retag, Mark.retag, ih]

/-- A footprint that allows a weak effect one level down keeps a retagged cleanup. -/
theorem _root_.Commonware.Cleanup.Within.retag {A : Eff → Prop} (b : Bool)
    (hA : ∀ q o, A (.weak q o) → A (.weak (b :: q) o)) {c : Cleanup} (h : c.Within A) :
    (c.retag b).Within A := by
  induction h with
  | done => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih =>
    cases e with
    | weak q o => exact .op _ _ (hA q o he) ih
    | _ => exact .op _ _ he ih

/-- A footprint that allows a weak effect one level down keeps a retagged tree. -/
theorem Within.retag {A : Eff → Prop} (b : Bool)
    (hA : ∀ q o, A (.weak q o) → A (.weak (b :: q) o)) {p : Prog α} (h : p.Within A) :
    (p.retag b).Within A := by
  induction h with
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih =>
    cases e with
    | weak q o => exact .op _ _ (hA q o he) ih
    | _ => exact .op _ _ he ih
  | mark m p hm _ ih =>
    cases m with
    | push c => exact .mark _ _ (Cleanup.Within.retag b hA hm) ih
    | pop => exact .mark _ _ trivial ih
    | here => exact .mark _ _ trivial ih
    | unwind => exact .mark _ _ trivial ih

/-- Dropping fork and join nodes commutes with sequencing. -/
theorem unweak_bind {β : Type} (p : Prog α) (f : α → Prog β) :
    (p.bind f).unweak = p.unweak.bind fun x => (f x).unweak := by
  induction p with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    cases e with
    | weak q o =>
      cases o with
      | fork => simp only [bind_op, unweak, ih]
      | join l r => simp only [bind_op, unweak, ih]
      | access a n => simp only [bind_op, unweak, ih]
    | _ => simp only [bind_op, unweak, ih]
  | mark m p ih => simp only [bind_mark, unweak, ih]

end Commonware.Prog

namespace M

open Commonware

variable {α β : Type}

/-- Two tasks interleaved with their own views: see the module docs. -/
def par (sa : α → Bool) (sb : β → Bool) (m : M α) (m' : M β) : M (Option α × Option β) :=
  ⟨fun n => .op (.weak [] .fork) fun _ =>
      (Prog.both sa sb ((m.tree n).retag false) ((m'.tree n).retag true)).bind fun x =>
        .op (.weak [] (.join x.1.isSome x.2.isSome)) fun _ => .ret x,
    fun n => .op _ _ _ fun _ => Prog.bind_le
      (Prog.both_le sa sb (Prog.retag_le false (m.mono n)) (Prog.retag_le true (m'.mono n)))
      fun _ => Prog.le_refl _⟩

/-- Two tasks with their own views until both have returned. -/
def parJoin (m : M α) (m' : M β) : M (α × β) := do
  match ← par (fun _ => false) (fun _ => false) m m' with
  | (some a, some b) => pure (a, b)
  | _ => M.unreachable

/-- A weak access is a weak effect. -/
theorem _root_.Commonware.Eff.isWeak_of_isAccess {e : Eff} (h : e.IsAccess) : e.IsWeak := by
  cases e <;> first | exact trivial | exact h.elim

/-- No weak effect at all: no weak access. -/
theorem weakFree_of_within {m : M α} (hm : m.Within fun e => ¬ e.IsWeak) : m.WeakFree :=
  fun n => (hm n).mono fun _ he ha => he (Eff.isWeak_of_isAccess ha)

/-- Sides with no weak effect: `M.par` without its fork and join nodes is `M.both`. -/
theorem par_unweak (sa : α → Bool) (sb : β → Bool) {m : M α} {m' : M β}
    (hm : m.Within fun e => ¬ e.IsWeak) (hm' : m'.Within fun e => ¬ e.IsWeak) :
    (par sa sb m m').unweak = both sa sb m m' := by
  apply M.ext
  intro n
  change Prog.unweak (.op (.weak [] .fork) fun _ =>
      (Prog.both sa sb ((m.tree n).retag false) ((m'.tree n).retag true)).bind fun x =>
        .op (.weak [] (.join x.1.isSome x.2.isSome)) fun _ => .ret x) =
    Prog.both sa sb (m.tree n).noWeak (m'.tree n).noWeak
  rw [Prog.noWeak_of_weakFree (weakFree_of_within hm n),
    Prog.noWeak_of_weakFree (weakFree_of_within hm' n)]
  simp only [Prog.unweak]
  rw [Prog.unweak_bind, Prog.retag_of_within false (hm n), Prog.retag_of_within true (hm' n),
    Prog.unweak_of_within ((hm n).both sa sb (fun h => h) (hm' n))]
  simp only [Prog.unweak]
  exact Prog.bind_ret_right _

/-- No weak access in the sides: none in `M.par`, which adds only a fork and a join. -/
theorem par_weakFree (sa : α → Bool) (sb : β → Bool) {m : M α} {m' : M β} (hm : m.WeakFree)
    (hm' : m'.WeakFree) : (par sa sb m m').WeakFree := by
  have hA : ∀ (b : Bool) (q : List Bool) (o : WeakOp), ¬ (Eff.weak q o).IsAccess →
      ¬ (Eff.weak (b :: q) o).IsAccess := fun _ _ o h => by cases o <;> exact h
  intro n
  exact .op _ _ (fun h => h) fun _ => Prog.Within.bind
    ((Prog.Within.retag false (hA false) (hm n)).both sa sb (fun h => h)
      (Prog.Within.retag true (hA true) (hm' n)))
    fun _ => .op _ _ (fun h => h) fun _ => .ret _

/--
Conservativity of runs. Premise: neither side has a weak effect. A run of `M.par` has the
outcome of the run of `M.both` with the same fuel from the same world: ok with the same value,
panic, ub, crash or divergence, in worlds that differ at most in the views.
-/
theorem run_par (sa : α → Bool) (sb : β → Bool) {m : M α} {m' : M β}
    (hm : m.Within fun e => ¬ e.IsWeak) (hm' : m'.Within fun e => ¬ e.IsWeak) (n : Nat)
    (w : World) : ((par sa sb m m').run n w).unview = ((both sa sb m m').run n w).unview := by
  rw [M.run_unweak (par_weakFree sa sb (weakFree_of_within hm) (weakFree_of_within hm')) n w,
    par_unweak sa sb hm hm']

/--
Conservativity of wp. Premises: neither side has a weak effect, and the post does not look at
the views. Then `M.par` meets it from exactly the worlds from which `M.both` does.
-/
theorem wp_par_iff (sa : α → Bool) (sb : β → Bool) {m : M α} {m' : M β}
    (hm : m.Within fun e => ¬ e.IsWeak) (hm' : m'.Within fun e => ¬ e.IsWeak)
    {Q : Post (Option α × Option β)} (hQ : Q.Blind) (w : World) :
    wp (par sa sb m m') Q w ↔ wp (both sa sb m m') Q w := by
  rw [wp_unweak (par_weakFree sa sb (weakFree_of_within hm) (weakFree_of_within hm')) hQ w,
    par_unweak sa sb hm hm']

/--
The effects of `M.par`: those of its sides one level down, the scheduling draws, the fork and
the join. Premises: the footprint has the draws, the fork and the joins at `[]`, and with a
weak effect it has the same effect one level down. Without the fork in the footprint the law
fails (Core/WeakForkTests.lean, `parJoin_not_within_draw`).
-/
theorem Within.par {A : Eff → Prop} (sa : α → Bool) (sb : β → Bool) (hd : A .draw)
    (hf : A (.weak [] .fork)) (hj : ∀ l r, A (.weak [] (.join l r)))
    (hA : ∀ b q o, A (.weak q o) → A (.weak (b :: q) o)) {m : M α} {m' : M β}
    (hm : m.Within A) (hm' : m'.Within A) : (par sa sb m m').Within A := fun n =>
  .op _ _ hf fun _ => Prog.Within.bind
    ((Prog.Within.retag false (hA false) (hm n)).both sa sb hd
      (Prog.Within.retag true (hA true) (hm' n)))
    fun _ => .op _ _ (hj _ _) fun _ => .ret _

end M
