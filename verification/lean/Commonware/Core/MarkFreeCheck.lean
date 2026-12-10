import Commonware.Core.DropTests
import Commonware.Core.Until
import Commonware.Runtime.NoIssue

/-!
# The footprint judgments on trees without marks

A drop of a future runs the cleanups its marks push (`M.cancel`). So each footprint judgment
(`Prog.Within`, `Prog.Until`, `Prog.NoIssue`) also asks its condition of those cleanups.
This file states the forms that look at the effects of the tree only, and proves that each
judgment agrees with its effect-only form on every tree without marks. Generated code has
marks: the extractor wraps an `.await` in `M.withDrop` and an async body in `M.onDrop`
with the drops Rust runs when the future is dropped there. On such code the clause on
cleanups asks more, and a proof about it uses the judgments themselves, not these forms.

```text
 p.NoMarks  ==>  p.Within A     <->  p.WithinEffects A         within_iff_of_noMarks
 p.NoMarks  ==>  p.Until A B P  <->  p.UntilEffects A B P      until_iff_of_noMarks
 p.NoMarks  ==>  p.NoIssue      <->  p.NoIssueEffects          noIssue_iff_of_noMarks
```

A mark that pushes a storage request separates the two forms (`within_sees_cleanup`,
`noIssue_sees_cleanup`).

The equivalences say only that the judgments ask nothing of cleanups that the tree does not
push. Which cleanups a generated tree pushes is the extractor's drop rule (DESIGN.md, drops),
which the standing check of `check.sh` compares with rustc's own drop elaboration.
-/

namespace Commonware.Prog

variable {α : Type} {A B : Eff → Prop} {P : α → Prop}

/-- Every effect of the tree satisfies `A`. The cleanups of its marks are not looked at. -/
inductive WithinEffects (A : Eff → Prop) : Prog α → Prop where
  | ret (a : α) : WithinEffects A (.ret a)
  | panic : WithinEffects A .panic
  | ub : WithinEffects A .ub
  | abort : WithinEffects A .abort
  | div : WithinEffects A .div
  | op (e : Eff) (k : e.Resp → Prog α) (he : A e) (hk : ∀ r, WithinEffects A (k r)) :
    WithinEffects A (.op e k)
  | mark (m : Mark) (p : Prog α) (hp : WithinEffects A p) : WithinEffects A (.mark m p)

/-- `Prog.Until` on the effects of the tree only. -/
inductive UntilEffects (A B : Eff → Prop) (P : α → Prop) : Prog α → Prop where
  | ret (a : α) (h : P a) : UntilEffects A B P (.ret a)
  | panic : UntilEffects A B P .panic
  | ub : UntilEffects A B P .ub
  | abort : UntilEffects A B P .abort
  | div : UntilEffects A B P .div
  | stop (e : Eff) (k : e.Resp → Prog α) (he : B e) : UntilEffects A B P (.op e k)
  | op (e : Eff) (k : e.Resp → Prog α) (he : A e) (hk : ∀ r, UntilEffects A B P (k r)) :
    UntilEffects A B P (.op e k)
  | mark (m : Mark) (p : Prog α) (hp : UntilEffects A B P p) : UntilEffects A B P (.mark m p)

/-- No issue effect in the tree. The cleanups of its marks are not looked at. -/
def NoIssueEffects : Prog α → Prop
  | .op e k => (∀ r, e ≠ .issue r) ∧ ∀ x, NoIssueEffects (k x)
  | .mark _ p => NoIssueEffects p
  | _ => True

theorem within_iff_of_noMarks {p : Prog α} (h : p.NoMarks) : p.Within A ↔ p.WithinEffects A := by
  induction h with
  | ret a => exact ⟨fun _ => .ret a, fun _ => .ret a⟩
  | panic => exact ⟨fun _ => .panic, fun _ => .panic⟩
  | ub => exact ⟨fun _ => .ub, fun _ => .ub⟩
  | abort => exact ⟨fun _ => .abort, fun _ => .abort⟩
  | div => exact ⟨fun _ => .div, fun _ => .div⟩
  | op e k _ ih =>
    constructor
    · intro hp
      cases hp with
      | op _ _ he hk => exact .op e k he fun r => (ih r).mp (hk r)
    · intro hp
      cases hp with
      | op _ _ he hk => exact .op e k he fun r => (ih r).mpr (hk r)
  | unwind p _ _ ih =>
    constructor
    · intro hp
      cases hp with
      | mark _ _ _ hp' => exact .mark _ _ (ih.mp hp')
    · intro hp
      cases hp with
      | mark _ _ hp' => exact .mark _ _ trivial (ih.mpr hp')

theorem until_iff_of_noMarks {p : Prog α} (h : p.NoMarks) :
    p.Until A B P ↔ p.UntilEffects A B P := by
  induction h with
  | ret a =>
    constructor
    · intro hp; cases hp with | ret _ h => exact .ret a h
    · intro hp; cases hp with | ret _ h => exact .ret a h
  | panic => exact ⟨fun _ => .panic, fun _ => .panic⟩
  | ub => exact ⟨fun _ => .ub, fun _ => .ub⟩
  | abort => exact ⟨fun _ => .abort, fun _ => .abort⟩
  | div => exact ⟨fun _ => .div, fun _ => .div⟩
  | op e k _ ih =>
    constructor
    · intro hp
      cases hp with
      | stop _ _ he => exact .stop e k he
      | op _ _ he hk => exact .op e k he fun r => (ih r).mp (hk r)
    · intro hp
      cases hp with
      | stop _ _ he => exact .stop e k he
      | op _ _ he hk => exact .op e k he fun r => (ih r).mpr (hk r)
  | unwind p _ _ ih =>
    constructor
    · intro hp
      cases hp with
      | mark _ _ _ hp' => exact .mark _ _ (ih.mp hp')
    · intro hp
      cases hp with
      | mark _ _ hp' => exact .mark _ _ trivial (ih.mpr hp')

theorem noIssue_iff_of_noMarks {p : Prog α} (h : p.NoMarks) : p.NoIssue ↔ p.NoIssueEffects := by
  induction h with
  | op e k _ ih =>
    show ((∀ r, e ≠ .issue r) ∧ ∀ x, (k x).NoIssue) ↔
      ((∀ r, e ≠ .issue r) ∧ ∀ x, (k x).NoIssueEffects)
    exact and_congr_right fun _ => forall_congr' ih
  | unwind p _ _ ih =>
    show (True ∧ p.NoIssue) ↔ p.NoIssueEffects
    exact ⟨fun h => ih.mp h.2, fun h => ⟨trivial, ih.mpr h⟩⟩
  | _ => exact ⟨fun _ => trivial, fun _ => trivial⟩

/-- A tree whose only mark owes a storage request. -/
def owesIssue (r : Runtime.Request) : Prog Unit :=
  .mark (.push (.op (.issue r) fun _ => .done)) (.ret ())

/-- Its effects issue nothing, and a drop of it issues `r`: `Within` sees the cleanup. -/
theorem within_sees_cleanup (r : Runtime.Request) :
    (owesIssue r).WithinEffects (fun e => ∀ r', e ≠ .issue r') ∧
      ¬ (owesIssue r).Within (fun e => ∀ r', e ≠ .issue r') := by
  refine ⟨.mark _ _ (.ret ()), fun h => ?_⟩
  cases h with
  | mark _ _ hm _ => cases hm with | op _ _ he _ => exact he r rfl

/-- The same tree: `NoIssue` sees the cleanup, its effect-only form does not. -/
theorem noIssue_sees_cleanup (r : Runtime.Request) :
    (owesIssue r).NoIssueEffects ∧ ¬ (owesIssue r).NoIssue := by
  refine ⟨trivial, fun h => ?_⟩
  change ((∀ r', Eff.issue r ≠ Eff.issue r') ∧ _) ∧ _ at h
  exact h.1.1 r rfl

end Commonware.Prog

namespace M

open Commonware

variable {α : Type} {A : Eff → Prop}

/-- A computation without marks: within `A` exactly when its effects are. -/
theorem within_iff_of_noMarks {m : M α} (h : ∀ n, (m.tree n).NoMarks) :
    m.Within A ↔ ∀ n, (m.tree n).WithinEffects A :=
  forall_congr' fun n => Prog.within_iff_of_noMarks (h n)

/-- A computation without marks: it issues nothing exactly when its effects issue nothing. -/
theorem noIssue_iff_of_noMarks {m : M α} (h : ∀ n, (m.tree n).NoMarks) :
    m.NoIssue ↔ ∀ n, (m.tree n).NoIssueEffects :=
  forall_congr' fun n => Prog.noIssue_iff_of_noMarks (h n)

end M
