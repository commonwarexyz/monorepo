import Commonware.Core.BundleCheck
import Commonware.Extracted.commonware_utils.Funs

/-!
# The bundle walk looks through modules of any name

The walks of the bundle guard look through every definition and structure of a module that is
not guarded code and that Lean numbers after guarded code (`BundleGuard.looksThrough`), not
only through those of proof code, and every declaration a person wrote in such a module is a
use site (`BundleCheck.isSite`). This module is such a module outside proof code. It wraps a
generated function with a body in three ways, and each must reach the walk:

```text
 ViaWrapper     a bundle field names a definition that calls the function
 ViaOpaque      a bundle field names an opaque constant whose value is the function
 ViaStructure   a bundle field names a structure whose field states a fact of the function
 behindWrapper  a hypothesis names a definition that applies a bundle to the function. The
                theorem is a use site of the bundle, and the check judges the bundle there
 nestedPremise  the same premise nested in the conclusion, right of a conjunction: also a use
 claims         a conclusion that claims the bundle, at a function without a body: no use
```

The structures are not marked, so the bundle check of the registry does not judge them. The
command at the end walks them as the check would, with `LawsAt` marked, and fails unless the
walk finds the function each time.
-/

namespace Commonware.BundleGuard.WalkTest

open Lean Elab Command

/-- A generated function with a body. -/
abbrev op := commonware_utils.sequence.vec_u64.VecU64.EncodeSize.encode_size

/-- Calls `op`. -/
def wrapOp (v : commonware_utils.sequence.vec_u64.VecU64) : M Usize := op v

/-- Stands for `op` without a body a statement could unfold. -/
opaque hiddenOp : commonware_utils.sequence.vec_u64.VecU64 → M Usize := op

/-- States a fact of `op`. -/
structure Hidden (v : commonware_utils.sequence.vec_u64.VecU64) : Prop where
  h : op v = pure 0

/-- A bundle about an operation, applied to one below. -/
structure LawsAt (f : commonware_utils.sequence.vec_u64.VecU64 → M Usize) : Prop where
  h : ∀ v, f v = pure 0

/-- `LawsAt` at `op`, behind a definition. -/
def wrapLaws : Prop := LawsAt op

/-- Names `op` through `wrapOp`. -/
structure ViaWrapper : Prop where
  h : ∀ v, wrapOp v = pure 0

/-- Names `op` through `hiddenOp`. -/
structure ViaOpaque : Prop where
  h : ∀ v, hiddenOp v = pure 0

/-- Names `op` through `Hidden`. -/
structure ViaStructure : Prop where
  h : ∀ v, Hidden v

/-- Takes `LawsAt op` through `wrapLaws`. -/
theorem behindWrapper (_h : wrapLaws) : True := trivial

/-- Takes `LawsAt op` as a premise nested in its conclusion. -/
theorem nestedPremise : True ∧ (wrapLaws → True) := ⟨trivial, fun _ => trivial⟩

/-- Claims `LawsAt` at a function without a body: no premise. -/
theorem claims : True ∧ LawsAt (fun _ => pure 0) := ⟨trivial, ⟨fun _ => rfl⟩⟩

run_cmd do
  let env ← getEnv
  let ns := `Commonware.BundleGuard.WalkTest
  let target := `commonware_utils.sequence.vec_u64.VecU64.EncodeSize.encode_size
  let marked := (bundleExt.getState env).insert (ns ++ `LawsAt)
  let follow : NameSet := (followExt.getState env).foldl (fun s f => s.insert f.1) {}
  for b in [`ViaWrapper, `ViaOpaque, `ViaStructure] do
    let (hits, _) := walkBundle env marked follow (.const (ns ++ b) [])
    unless hits.any fun (_, h) => h.const == target && h.kind == .bodied do
      throwError "the walk of {ns ++ b} does not find {target}"
  let some ci := env.find? (ns ++ `behindWrapper) | throwError "no behindWrapper"
  let .forallE _ hyp _ _ := ci.type | throwError "behindWrapper has no hypothesis"
  let (_, st) := (scan env (guardedStart env) marked hyp).run {}
  let found := st.found.toArray.filter fun e => e.getAppFn.constName? == some (ns ++ `LawsAt)
  unless found.any fun e => e.getAppArgs.any (·.getAppFn.constName? == some (ns ++ `op)) do
    throwError "the scan of behindWrapper does not find LawsAt applied to op"
  let (hits, _) := walkBundle env marked follow found[0]!
  unless hits.any fun (_, h) => h.const == target && h.kind == .bodied do
    throwError "the walk of LawsAt at op does not find {target}"
  let col := collect env marked follow
  unless (col.uses.getD (ns ++ `LawsAt) {}).contains (ns ++ `behindWrapper) do
    throwError "the bundle check does not take behindWrapper, outside proof code, as a use site"
  for site in [`behindWrapper, `nestedPremise] do
    unless col.findings.toArray.any fun fi =>
        fi.site == ns ++ site && fi.hit.const == target && fi.hit.kind == .bodied do
      throwError "the bundle check does not find {target} at the use site {ns ++ site}"
  if (col.uses.getD (ns ++ `LawsAt) {}).contains (ns ++ `claims) then
    throwError "the bundle check takes a conclusion that claims LawsAt for a use"

/-! ## Premises behind types that name themselves

The scan of a hypothesis reads the constructors of an inductive type that reaches a marked
bundle (`BundleCheck.scan`). A recursive field names the type again, after other fields, at
parameters that are variables of the statement. Each program below takes `LawsAt op` behind
such a type, and the check must finish and find it there.

```text
 recStep       a recursive type: the bundle in one constructor, the type again in another
 mutualA       two mutual types, the bundle in the second
 nestedBox     the type again inside a structure the walks look through (a nested type)
 underBinder   the recursive type at the variable of a binder inside the hypothesis
 indexedMany   a family with two indices and three constructors, the bundle in the last,
               behind a definition
```
-/

/-- Reaches `LawsAt op` from its first constructor and names itself in the second. -/
inductive RecLaws (m : Nat) : Prop where
  | base : wrapLaws → RecLaws m
  | step (k : Nat) : RecLaws m → RecLaws m

/-- Takes `LawsAt op` behind `RecLaws`. -/
theorem recStep (m : Nat) (_h : RecLaws m) : True := trivial

mutual
/-- Reaches `LawsAt op` through `MutB`. -/
inductive MutA (m : Nat) : Prop where
  | a0 : MutA m
  | a1 (k : Nat) : MutB m → MutA m
/-- Reaches `LawsAt op` and names `MutA`. -/
inductive MutB (m : Nat) : Prop where
  | b0 : wrapLaws → MutB m
  | b1 (k : Nat) : MutA m → MutB m
end

/-- Takes `LawsAt op` behind `MutA` and `MutB`. -/
theorem mutualA (m : Nat) (_h : MutA m) : True := trivial

/-- A structure the walks look through, around any proposition. -/
structure Box (p : Prop) : Prop where
  inner : p

/-- Names itself inside `Box`. -/
inductive NestLaws (m : Nat) : Prop where
  | leaf : wrapLaws → NestLaws m
  | node (k : Nat) : Box (NestLaws m) → NestLaws m

/-- Takes `LawsAt op` behind `NestLaws`. -/
theorem nestedBox (m : Nat) (_h : NestLaws m) : True := trivial

/-- Takes `LawsAt op` behind `RecLaws`, at the variable of a binder inside the hypothesis. -/
theorem underBinder (_h : ∀ m : Nat, RecLaws (m + 1)) : True := trivial

/-- Three constructors over two indices: the bundle in the last. -/
inductive Many (m : Nat) : Nat → Bool → Prop where
  | z : Many m 0 true
  | o {n : Nat} {b : Bool} : Many m n b → Many m (n + 1) (!b)
  | t {n : Nat} {b : Bool} (k : Nat) : Many m n b → wrapLaws → Many m (n + 2) b

/-- `Many` behind a definition. -/
def ManyAt (m n : Nat) : Prop := Many m n false

/-- Takes `LawsAt op` behind `ManyAt`. -/
theorem indexedMany (m : Nat) (_h : ManyAt m 5) : True := trivial

run_cmd do
  let env ← getEnv
  let ns := `Commonware.BundleGuard.WalkTest
  let target := `commonware_utils.sequence.vec_u64.VecU64.EncodeSize.encode_size
  let marked := (bundleExt.getState env).insert (ns ++ `LawsAt)
  let follow : NameSet := (followExt.getState env).foldl (fun s f => s.insert f.1) {}
  let col := collect env marked follow
  for site in [`recStep, `mutualA, `nestedBox, `underBinder, `indexedMany] do
    unless (col.uses.getD (ns ++ `LawsAt) {}).contains (ns ++ site) do
      throwError "the bundle check does not take {ns ++ site} as a use site of LawsAt"
    unless col.findings.toArray.any fun fi =>
        fi.site == ns ++ site && fi.hit.const == target && fi.hit.kind == .bodied do
      throwError "the bundle check does not find {target} at the use site {ns ++ site}"

end Commonware.BundleGuard.WalkTest
