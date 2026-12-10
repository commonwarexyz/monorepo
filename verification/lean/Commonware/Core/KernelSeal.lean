import Commonware.Core.BundleGuard

/-!
# A kernel check with chosen constants sealed

The kernel checks declarations again in a copy of the environment where the sealed constants
are axioms of their own type, so nothing can unfold them. A declaration that the kernel then
rejects computes through the body of a sealed constant without naming it.
Proofs/ReadSites.lean runs it with the read of the storage model sealed.

```text
 sealed       the constants the caller names, each an axiom of its type
 left out     the theorems Lean derives from a sealed constant (ownerChain), which can
              state its body: equation lemmas, principles of cases and of functional
              induction, auxiliary proofs
 checked      a theorem, a definition or an opaque constant by its value (an unsafe or
              partial one as unsafe), an inductive type, a constructor or an axiom by its
              type
 breaks       the kernel rejects the declaration under the seal, or exceeds the
              heartbeat limit sealHeartbeats on it
```

## Limits

- The check acts in the kernel. Elaboration is not run again, so a proof is judged by the
  term it has, not by the term it would get if the sealed constants were irreducible.
- A recursor is not checked again: the kernel derives it from the constructors.
- Breaking does not flow: a declaration that uses a breaking theorem checks.
-/

namespace Commonware.KernelSeal

open Lean Elab Command Commonware.BundleGuard

/-- A theorem Lean derived from a sealed constant (`BundleGuard.ownerChain`): an equation lemma, a
principle of functional induction or of cases, an auxiliary proof. Such a lemma can state the
body of the sealed constant, so the sealed kernel leaves it out. -/
def derivedOfSealed (env : Environment) (sealed : NameSet) (c : Name) (ci : ConstantInfo) :
    Bool :=
  ci matches .thmInfo _ && !env.isProjectionFn c &&
    ((ownerChain env c).drop 1).any sealed.contains

/-- The two private functions of Lean.Environment that build a kernel environment without
checking: insertion of a constant, and marking the quotient constants as initialized. The seal
reads them by name, only to build the sealed copy the check reads. -/
structure KernelOps where
  add : Kernel.Environment → ConstantInfo → Kernel.Environment
  quotInit : Kernel.Environment → Kernel.Environment

/-- The private name of a function of Lean.Environment. -/
def leanPrivate (n : Name) : Name := (Name.num `_private.Lean.Environment 0) ++ n

unsafe def kernelOpsUnsafe (env : Environment) : Except String KernelOps := do
  let add ← env.evalConst (Kernel.Environment → ConstantInfo → Kernel.Environment) {}
    (leanPrivate `Lean.Kernel.Environment.add) (checkMeta := false)
  let quotInit ← env.evalConst (Kernel.Environment → Kernel.Environment) {}
    (leanPrivate `Lean.Kernel.Environment.markQuotInit) (checkMeta := false)
  return { add, quotInit }

/-- The kernel operations of the seal. An error when the toolchain no longer has them. -/
@[implemented_by kernelOpsUnsafe]
opaque kernelOps (env : Environment) : Except String KernelOps

/-- The constant as an axiom of the same type. -/
def asAxiom (ci : ConstantInfo) : ConstantInfo :=
  .axiomInfo { name := ci.name, levelParams := ci.levelParams, type := ci.type,
               isUnsafe := false }

/-- Every constant of env in a fresh kernel environment, each sealed one as an axiom, without
the declarations derived from a sealed one. -/
def sealedKernel (ops : KernelOps) (empty : Kernel.Environment) (env : Environment)
    (sealed : NameSet) : Kernel.Environment :=
  let put (ke : Kernel.Environment) (c : Name) (ci : ConstantInfo) :=
    if derivedOfSealed env sealed c ci then ke
    else ops.add ke (if sealed.contains c then asAxiom ci else ci)
  let ke := env.constants.map₁.fold put (ops.quotInit empty)
  env.constants.map₂.foldl put ke

/-- The kernel heartbeat limit of one check, above every maxHeartbeats of proof code. -/
def sealHeartbeats : Nat := 4000000 * 1000

/-- The recursion limit of one check, the largest maxRecDepth of proof code. -/
def sealRecDepth : Nat := 100000

/-- The threads of the check. -/
def sealTasks : Nat := 8

/-- Why the kernel rejects the declaration under the seal, or none when it checks. A declaration
with a value is checked by it: a theorem, a definition, an opaque constant. An unsafe or a
partial definition is checked as an unsafe one, since the kernel admits a partial definition
only unchecked. One without a value (an inductive type, a constructor, an axiom) is checked by
its type, as an axiom of that type. A recursor is not checked: the kernel derives it from the
constructors. -/
def kernelVerdict (ke : Kernel.Environment) (ci : ConstantInfo) : Option String :=
  let nm := `_commonware_seal_check
  let lps := ci.levelParams
  let decl? : Option Declaration := match ci, ci.value? (allowOpaque := true) with
    | .thmInfo _, some v =>
      some (.thmDecl { name := nm, levelParams := lps, type := ci.type, value := v })
    | .defnInfo d, some v =>
      some (.defnDecl { name := nm, levelParams := lps, type := ci.type, value := v,
                        hints := .opaque,
                        safety := if d.safety == .safe then .safe else .unsafe })
    | .opaqueInfo o, some v =>
      some (.opaqueDecl { name := nm, levelParams := lps, type := ci.type, value := v,
                          isUnsafe := o.isUnsafe })
    | .inductInfo _, _ | .ctorInfo _, _ | .axiomInfo _, _ =>
      some (.axiomDecl { name := nm, levelParams := lps, type := ci.type,
                         isUnsafe := ci.isUnsafe })
    | _, _ => none
  match decl? with
  | none => none
  | some decl =>
    match Kernel.Environment.addDeclCore ke sealHeartbeats.toUSize sealRecDepth.toUSize decl
        none with
    | .ok _ => none
    | .error .deterministicTimeout => some "exceeds the heartbeat limit"
    | .error .deepRecursion => some "exceeds the recursion limit"
    | .error (.other msg) => some ("rejected: " ++ (msg.take 100).toString)
    | .error _ => some "rejected"

/-- The kernel verdict with the heartbeat counter of the thread at zero, then restored, so
the limit does not depend on what ran before on that thread. -/
def verdictIO (ke : Kernel.Environment) (ci : ConstantInfo) : IO (Option String) := do
  let n ← IO.getNumHeartbeats
  IO.setNumHeartbeats 0
  let r ← IO.lazyPure fun _ => kernelVerdict ke ci
  IO.setNumHeartbeats n
  return r

/-- The declarations that break, with why, checked on sealTasks threads. -/
def verdicts (ke : Kernel.Environment) (cs : Array (Name × ConstantInfo)) :
    IO (Array (Name × String)) := do
  let k := sealTasks
  let mut tasks := #[]
  for i in [0:k] do
    let part := ((List.range cs.size).filter (· % k == i)).map (cs[·]!)
    tasks := tasks.push (← IO.asTask (prio := .dedicated) do
      let mut out := #[]
      for (c, ci) in part do
        if let some why ← verdictIO ke ci then out := out.push (c, why)
      return out)
  let mut out := #[]
  for t in tasks do
    match ← IO.wait t with
    | .ok r => out := out ++ r
    | .error e => throw e
  return out.qsort (fun a b => a.1.lt b.1)

end Commonware.KernelSeal
