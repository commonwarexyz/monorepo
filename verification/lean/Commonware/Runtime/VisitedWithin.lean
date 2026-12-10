import Commonware.Runtime.NoIssue
import Commonware.Runtime.BusyFrameLaws

/-!
# Footprints and every visited world

`Core/Footprint.lean` shows that a computation within a footprint `A` keeps every predicate
that is `World.Stable A` at its outcome. The same holds in every world the run passes through.

```text
 m.Within A,  World.Stable A S,  S w
 --------------------------------------   M.Within.always
 m.Always S w

 instance                               what holds in every visited world
 always_framed                          Framed P X d0: the objects behind a fence are untouched
 always_busy_crashSafe                  Busy P X and CrashSafe I for an invariant local to P
 M.Within.noIssue                       a footprint without issues gives m.NoIssue
```

So the frame rule is prefix closed: code that works outside a fence keeps the owner's crash
invariant at every step, also when it never returns.
-/

namespace Commonware

namespace Prog

variable {α : Type} {A : Eff → Prop} {S : World → Prop}

/-- A tree within a footprint keeps a stable predicate in every world it passes through. -/
theorem Within.visits (hS : World.Stable A S) {p : Prog α} (hp : p.Within A) {w w' : World}
    (hw : S w) (hv : p.Visits w w') : S w' := by
  induction hv with
  | here p w => exact hw
  | @next e k w w₁ w₂ x hx _ ih =>
    cases hp with
    | op _ _ he hk => exact ih (hk x) (hS.next e he w x w₁ hw hx)
  | @crash e k w w₁ hx =>
    cases hp with
    | op _ _ he hk => exact hS.crash e he w w₁ hw hx
  | mark _ ih =>
    cases hp with
    | mark _ _ _ hq => exact ih hq hw

/-- A tree within a footprint that has no issue issues nothing. -/
theorem Within.noIssue (hA : ∀ e, A e → ∀ r, e ≠ .issue r) {p : Prog α} (hp : p.Within A) :
    p.NoIssue := by
  induction hp with
  | ret a => trivial
  | panic => trivial
  | ub => trivial
  | abort => trivial
  | div => trivial
  | op e k he _ ih => exact noIssue_op.mpr ⟨hA e he, ih⟩
  | mark m p hm _ ih => exact ⟨Mark.Within.noIssue hA hm, ih⟩

end Prog

end Commonware

namespace M

open Commonware Commonware.Runtime

variable {α : Type} {A : Eff → Prop} {S : World → Prop} {w : World}

/-- A computation within a footprint keeps a stable predicate in every world it passes through. -/
theorem Within.always (hS : World.Stable A S) {m : M α} (hm : m.Within A) (hw : S w) :
    m.Always S w :=
  fun _ ⟨n, hv⟩ => (hm n).visits hS hw hv

/-- A footprint without issues gives `NoIssue`. -/
theorem Within.noIssue (hA : ∀ e, A e → ∀ r, e ≠ .issue r) {m : M α} (hm : m.Within A) :
    m.NoIssue :=
  fun n => (hm n).noIssue hA

/-- Code outside a fence keeps the frame in every world it passes through. -/
theorem always_framed {P : String} {X : Nat → Prop} {d0 : Disk} {m : M α}
    (hm : m.Within (Outside P X)) (hw : Framed P X d0 w) : m.Always (Framed P X d0) w :=
  hm.always (framed_stable P X d0) hw

/--
Code outside a fence keeps a crash invariant that is local to the fenced partition in every
world it passes through, while the owner has blob requests in flight.
-/
theorem always_busy_crashSafe {P : String} {X : Nat → Prop} {I : Disk → Prop} {m : M α}
    (hm : m.Within (Outside P X)) (hI : Disk.LocalTo P I) (hw : Busy P X w)
    (hs : CrashSafe I w) : m.Always (fun w' => Busy P X w' ∧ CrashSafe I w') w :=
  hm.always (busy_stable P X hI) ⟨hw, hs⟩

end M
