import Lean

/-!
# What a declaration refers to, and which modules can name it

Every check that judges declarations reads them through this module: the sorry guard
(Core/SorryGuard.lean), the read cones (Proofs/ReadSites.lean), the bundle guard and the premise
report (Core/BundleGuard.lean, Core/BundleCheck.lean, Core/PremiseCheck.lean) and the cones of
the reports (TrustReport.closure). A kind of declaration or a module that one of them reads,
each of them reads.

```text
 refsAll        what a declaration refers to for the kernel: the constants of its type and of
                its value, for each kind that has one (definition, theorem, opaque constant),
                with the structure each kernel projection reads, the constructors and the
                mutual types of an inductive type, the type of a constructor, and the types a
                recursor eliminates with the constructors and constants of its rules
 refsStatement  the same without the value of a theorem or of an opaque constant: what a
                statement can unfold
 indexOf        the number Lean gives the module of a declaration. Lean numbers each module
                after the modules it imports and the module being built after all of them
 declsFrom      every declaration, of every kind, of every module numbered at or after a given
                one, the module being built included
 importsAny     the modules that import a module a predicate accepts, directly or through
                others
```

A declaration of a module numbered before a module m can name nothing that m declares. So the
declarations that can name what m declares are among declsFrom of the number of m: a check
that reads those reads every declaration that can reach m, whatever its kind and whatever the
name of its module.

This module imports nothing of the library. The sorry guard imports it, so the linter of the
guard does not run on it: Core/SorryGuardCheck.lean judges its declarations by the same rules.
-/

namespace Commonware.DeclWalk

open Lean

/-- The modules of generated code. The extractor writes them under this prefix, and check.sh
fails unless the tree there is what a fresh extraction writes. -/
def generatedRoot : Name := `Commonware.Extracted

/-- The module holds generated code. -/
def isGeneratedModule (m : Name) : Bool := generatedRoot.isPrefixOf m

/-- The module that declares a constant. The module being built for one of its own. -/
def moduleOf (env : Environment) (c : Name) : Name :=
  match env.getModuleIdxFor? c with
  | some i => env.header.moduleNames[i.toNat]!
  | none => env.mainModule

/-- The number Lean gives the module of a declaration. The module being built counts as the
last one. -/
def indexOf (env : Environment) (c : Name) : Nat :=
  ((env.getModuleIdxFor? c).map (·.toNat)).getD env.header.moduleNames.size

/-- The number of a module. The module being built counts as the last one. None for a name that
is no module of the environment. -/
def moduleIndex? (env : Environment) (m : Name) : Option Nat :=
  if m == env.mainModule then some env.header.moduleNames.size
  else (env.getModuleIdx? m).map (·.toNat)

/-- The constants of a term, with the structure that each kernel projection reads: Lean lists
it among the constants of the term (the test at the end of this file). -/
def exprRefs (e : Expr) : Array Name := e.getUsedConstants

/-- What a declaration refers to besides its type and its value: the constructors and mutual
types of an inductive type, the type of a constructor, the types of a recursor with the
constructors and constants of its rules. -/
def structural (ci : ConstantInfo) : Array Name :=
  match ci with
  | .inductInfo v => v.ctors.toArray ++ v.all.toArray
  | .ctorInfo v => #[v.induct]
  | .recInfo v => v.all.toArray ++
      v.rules.foldl (fun acc r => (acc.push r.ctor) ++ exprRefs r.rhs) #[]
  | _ => #[]

/-- What a declaration refers to for the kernel, of every kind (the module doc). -/
def refsAll (ci : ConstantInfo) : Array Name :=
  exprRefs ci.type ++ ((ci.value? (allowOpaque := true)).map exprRefs).getD #[] ++ structural ci

/-- What a statement can unfold: refsAll without the value of a theorem or of an opaque
constant. -/
def refsStatement (ci : ConstantInfo) : Array Name :=
  exprRefs ci.type ++ (match ci with
    | .defnInfo v => exprRefs v.value
    | _ => #[]) ++ structural ci

/-- The declarations of the module numbered i, the module being built when i is the number of
modules. -/
def declsOf (env : Environment) (i : Nat) : Array Name :=
  if h : i < env.header.moduleData.size then env.header.moduleData[i].constNames
  else if i == env.header.moduleNames.size then env.constants.map₂.toList.toArray.map (·.1)
  else #[]

/-- Every declaration, of every kind, of every module numbered at or after start, the module
being built included. -/
def declsFrom (env : Environment) (start : Nat) : Array Name := Id.run do
  let mut out := #[]
  for i in [start:env.header.moduleNames.size + 1] do
    out := out ++ declsOf env i
  return out

/-- The modules that import a module p accepts, directly or through others, by number, and
whether the module being built does. -/
def importsAny (env : Environment) (p : Name → Bool) : Array Bool × Bool := Id.run do
  let names := env.header.moduleNames
  let idx : Std.HashMap Name Nat := names.size.fold (init := {}) fun i _ m => m.insert names[i] i
  let mut out : Array Bool := Array.replicate names.size false
  for h : i in [0:names.size] do
    let some md := env.header.moduleData[i]? | continue
    out := out.set! i (md.imports.any fun im =>
      p im.module || ((idx.get? im.module).map (out[·]!)).getD false)
  let main := env.imports.any fun im =>
    p im.module || ((idx.get? im.module).map (out[·]!)).getD false
  return (out, main)

/-- The module of a declaration imports a module that p accepts, with imp from importsAny. -/
def declImports (env : Environment) (imp : Array Bool × Bool) (c : Name) : Bool :=
  match env.getModuleIdxFor? c with
  | some i => imp.1[i.toNat]!
  | none => imp.2

-- A kernel projection counts its structure.
#guard
  let r := exprRefs (.app (.const `f []) (.proj `S 0 (.proj `T 1 (.const `x []))))
  r.size == 4 && [`f, `x, `S, `T].all r.contains

end Commonware.DeclWalk
