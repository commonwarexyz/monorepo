import Commonware.Runtime.CrashRun
import Commonware.Core.Footprint

/-!
# Computations that issue nothing

```text
 p.NoIssue     no issue effect anywhere in the tree p, nor in a cleanup its marks push
 m.NoIssue     no issue effect in any unfolding of m

 m.NoIssue  and  SafeAt I w   ==>   m.Always (SafeAt I) w        (M.NoIssue.always)
```

Arithmetic, codecs, cell operations, waits and polls issue nothing. Such a computation keeps
a crash invariant in every world it passes through, whatever it returns and whether it
returns at all. The closure lemmas follow the shape of the code: `pure`, bind, `if`, a loop.

`NoIssue` and `Always` say nothing about undefined behaviour: `M.ub` has both
(`M.noIssue_ub`, `M.always_ub`). A `wp` fact of the same computation rules UB out.
-/

namespace Commonware

namespace Prog

variable {α β : Type}

/-- No issue effect anywhere in the cleanup. -/
def _root_.Commonware.Cleanup.NoIssue : Cleanup → Prop
  | .op e k => (∀ r, e ≠ .issue r) ∧ ∀ x, Cleanup.NoIssue (k x)
  | _ => True

/-- The cleanup a `push` adds issues nothing. -/
def _root_.Commonware.Mark.NoIssue : Mark → Prop
  | .push c => c.NoIssue
  | _ => True

/--
No issue effect anywhere in the tree, nor in a cleanup its marks push: a drop of the future
runs those (`M.cancel`).
-/
def NoIssue : Prog α → Prop
  | .op e k => (∀ r, e ≠ .issue r) ∧ ∀ x, NoIssue (k x)
  | .mark m p => m.NoIssue ∧ NoIssue p
  | _ => True

/-- A cleanup within a footprint that has no issue issues nothing. -/
theorem _root_.Commonware.Cleanup.Within.noIssue {A : Eff → Prop}
    (hA : ∀ e, A e → ∀ r, e ≠ .issue r) {c : Cleanup} (hc : c.Within A) : c.NoIssue := by
  induction hc with
  | op e k he _ ih =>
    rw [Cleanup.NoIssue]
    exact ⟨hA e he, ih⟩
  | _ => trivial

/-- A mark within a footprint that has no issue pushes a cleanup that issues nothing. -/
theorem _root_.Commonware.Mark.Within.noIssue {A : Eff → Prop}
    (hA : ∀ e, A e → ∀ r, e ≠ .issue r) {m : Mark} (hm : m.Within A) : m.NoIssue := by
  cases m with
  | push c => exact Cleanup.Within.noIssue hA hm
  | pop => trivial
  | here => trivial
  | unwind => trivial

theorem noIssue_op {e : Eff} {k : e.Resp → Prog α} :
    (Prog.op e k).NoIssue ↔ (∀ r, e ≠ .issue r) ∧ ∀ x, (k x).NoIssue := by
  rw [NoIssue]

theorem NoIssue.bind {p : Prog α} {f : α → Prog β} (hp : p.NoIssue) (hf : ∀ a, (f a).NoIssue) :
    (p.bind f).NoIssue := by
  induction p with
  | ret a => exact hf a
  | panic => trivial
  | ub => trivial
  | abort => trivial
  | div => trivial
  | op e k ih =>
    rw [bind_op, noIssue_op]
    exact ⟨(noIssue_op.mp hp).1, fun x => ih x ((noIssue_op.mp hp).2 x)⟩
  | mark m p ih => exact ⟨hp.1, ih hp.2⟩

/-- A tree that issues nothing keeps `SafeAt` in every world it passes through. -/
theorem NoIssue.visits {I : Runtime.Disk → Prop} {p : Prog α} (hp : p.NoIssue) {w w' : World}
    (hs : Runtime.SafeAt I w) (hv : p.Visits w w') : Runtime.SafeAt I w' := by
  induction hv with
  | here p w => exact hs
  | @next e k w w₁ w₂ x hx _ ih =>
    exact ih ((noIssue_op.mp hp).2 x) (hs.exec_next (noIssue_op.mp hp).1 hx)
  | @crash e k w w₁ hx => exact hs.exec_crash (noIssue_op.mp hp).1 hx
  | mark _ ih => exact ih hp.2 hs

end Prog

end Commonware

namespace M

open Commonware Commonware.Runtime

variable {α β : Type}

/-- No issue effect in any unfolding of the computation. -/
def NoIssue (m : M α) : Prop := ∀ n, (m.tree n).NoIssue

/-- A computation that issues nothing owes a safe start only. -/
theorem NoIssue.always {m : M α} (h : m.NoIssue) {I : Disk → Prop} {w : World}
    (hs : SafeAt I w) : m.Always (SafeAt I) w :=
  fun _ ⟨n, hv⟩ => (h n).visits hs hv

/-- Transfer for a computation that issues nothing: its `wp` fact and a safe start. -/
theorem NoIssue.wpv {m : M α} (h : m.NoIssue) {I : Disk → Prop} {w : World} {Q : Post α}
    (hs : SafeAt I w) (hw : wp m Q w) : wpv (SafeAt I) m Q w := ⟨hw, h.always hs⟩

theorem noIssue_lift {p : Prog α} (h : p.NoIssue) : (lift p).NoIssue := fun _ => h

/-- Undefined behaviour issues nothing: `NoIssue` does not exclude it. -/
theorem noIssue_ub : (M.ub : M α).NoIssue := fun _ => trivial

/-- Undefined behaviour passes through its start only: `Always` does not exclude it. -/
theorem always_ub {P : World → Prop} {w : World} (hP : P w) : (M.ub : M α).Always P w :=
  fun _ ⟨_, hv⟩ => by cases hv; exact hP

@[simp] theorem noIssue_pure (a : α) : (pure a : M α).NoIssue := fun _ => trivial
@[simp] theorem noIssue_panic : (M.panic : M α).NoIssue := fun _ => trivial
@[simp] theorem noIssue_unreachable : (M.unreachable : M α).NoIssue := fun _ => trivial
@[simp] theorem noIssue_div : (M.div : M α).NoIssue := fun _ => trivial

theorem noIssue_op {e : Eff} (he : ∀ r, e ≠ .issue r) : (lift (.op e .ret) : M e.Resp).NoIssue :=
  fun _ => Prog.noIssue_op.mpr ⟨he, fun _ => trivial⟩

@[simp] theorem noIssue_wait (t : Nat) : (M.wait t).NoIssue := noIssue_op fun _ h => nomatch h
@[simp] theorem noIssue_poll (t : Nat) : (M.poll t).NoIssue := noIssue_op fun _ h => nomatch h
@[simp] theorem noIssue_draw : M.draw.NoIssue := noIssue_op fun _ h => nomatch h
@[simp] theorem noIssue_emit (ev : Event) : (M.emit ev).NoIssue := noIssue_op fun _ h => nomatch h
@[simp] theorem noIssue_cell (op : CellOp) : (M.cell op).NoIssue := noIssue_op fun _ h => nomatch h

theorem NoIssue.bind {m : M α} {f : α → M β} (hm : m.NoIssue) (hf : ∀ a, (f a).NoIssue) :
    (m >>= f).NoIssue := fun n => (hm n).bind fun a => hf a n

theorem NoIssue.map {m : M α} (hm : m.NoIssue) (g : α → β) : (g <$> m).NoIssue := by
  rw [← bind_pure_comp]
  exact hm.bind fun _ => noIssue_pure _

theorem noIssue_ite {c : Prop} [Decidable c] {t e : M α} (ht : c → t.NoIssue)
    (he : ¬c → e.NoIssue) : (if c then t else e).NoIssue := by
  by_cases h : c
  · simpa [h] using ht h
  · simpa [h] using he h

theorem noIssue_dite {c : Prop} [Decidable c] {t : c → M α} {e : ¬c → M α}
    (ht : ∀ h, (t h).NoIssue) (he : ∀ h, (e h).NoIssue) : (dite c t e).NoIssue := by
  by_cases h : c
  · simpa [h] using ht h
  · simpa [h] using he h

theorem noIssue_massert (b : Bool) : (massert b).NoIssue := by
  cases b
  · exact noIssue_panic
  · exact noIssue_pure ()

/-- A loop whose body issues nothing issues nothing. -/
theorem noIssue_rustLoop {S R : Type} {body : S → M (S ⊕ R)} (hb : ∀ s, (body s).NoIssue)
    (init : S) : (rustLoop body init).NoIssue := by
  have key : ∀ n k s, (rustLoop.go body n k s).NoIssue := by
    intro n k
    induction k with
    | zero => intro s; trivial
    | succ k ih =>
      intro s
      rw [rustLoop.go]
      refine (hb s n).bind fun x => ?_
      cases x with
      | inl s' => exact ih s'
      | inr r => trivial
  exact fun n => key n n init

end M
