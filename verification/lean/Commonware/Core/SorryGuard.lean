import Commonware.Core.DeclWalk
import Commonware.Core.FieldTable
import Commonware.Core.PositionalCheck

/-!
# The build fails on a sorry, an axiom or an opaque proof

A linter that runs after every command of every module that imports this one, which is every
module of the library: each module without another import of the library imports this module
(Core/Attr.lean, Core/BundleGuard.lean, Core/BuiltinImpls.lean, Core/Result.lean,
Core/Val.lean, Core/Weak.lean and Runtime/Disk.lean). Through it every module also runs the
linters of Core/PositionalCheck.lean and Core/FieldTable.lean. After each command it reads the
declarations of the current module that it has not read yet, of every kind, and logs an error
for each that

```text
 sorry        mentions sorryAx in its type or value: what Lean records for a sorry,
              written or elaborated
 axiom        is an axiom, or relies on an axiom other than propext, Classical.choice and
              Quot.sound: one it names, or one an imported declaration it names relies on
              (Lean.collectAxioms). A native_decide proof adds such an axiom
 opaque       is an opaque constant whose type is a proposition: a proof that the checks
 proof        which read theorems and definitions would not read
```

An error fails the build. No option turns it off. A declaration of the module that another
one names is judged on its own, so the axioms of every declaration of the library are its
own and those of Lean's library, and only the three above pass.

```text
 command        theorem t : P := sorry
 Lean records   t : P := sorryAx P true
 linter         t mentions sorryAx: error, the module does not build
```

An opaque constant of a type that is no proposition may still carry a proof in its value,
such as `opaque x : {u : Unit // P} := ⟨(), h⟩`. The kernel checks that value. The checks
that judge proofs read it as they read the body of a definition (`#check_read_cones` of
Proofs/ReadSites.lean, the seal of Core/KernelSeal.lean, the bundle walk of
Core/BundleGuard.lean, which unfolds an opaque constant of a module it looks through).

What a declaration names is `DeclWalk.refsAll`: its type and its value, of every kind, with
the constructors, types and rules of an inductive type, a constructor and a recursor.

Core/SorryGuardCheck.lean checks each refusal on declarations it adds and removes again, also
through the linter with every linter option off. It checks that every module of the library
reaches this one through its imports, and it judges the declarations of the modules the
linter cannot run on, this one and the modules of the library it imports, by the same rules.
tests/SorryGuardNegative.lean, a file outside the library, is a module with a `sorry` that the
linter rejects: `lake env lean tests/SorryGuardNegative.lean` fails.
-/

namespace Commonware.SorryGuard

open Lean Elab Command

/-- The axioms every declaration may use: those of Lean's foundations. -/
def standardAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- The constants a declaration names, of every kind (`DeclWalk.refsAll`). -/
def namedOf (ci : ConstantInfo) : Array Name := DeclWalk.refsAll ci

/-- Whether the type or the value of a declaration mentions `sorryAx`. -/
def usesSorry (ci : ConstantInfo) : Bool := (namedOf ci).contains ``sorryAx

/-- The axioms other than `standardAxioms` and `sorryAx` that a declaration is or relies on:
itself when it is an axiom, the axioms it names, and those of the imported declarations it
names. A declaration of the current module that it names is judged on its own. -/
def extraAxioms (env : Environment) (c : Name) (ci : ConstantInfo) : CoreM (Array Name) := do
  let mut out := if ci matches .axiomInfo _ then #[c] else #[]
  for u in namedOf ci do
    let axs ← match env.find? u with
      | some (.axiomInfo _) => pure #[u]
      | some _ => if (env.getModuleIdxFor? u).isSome then collectAxioms u else pure #[]
      | none => pure #[]
    for a in axs do
      unless standardAxioms.contains a || a == ``sorryAx || out.contains a do out := out.push a
  return out

/-- An opaque constant whose type is a proposition. -/
def isOpaqueProof (ci : ConstantInfo) : MetaM Bool := do
  unless ci matches .opaqueInfo _ do return false
  try Meta.isProp ci.type catch _ => return true

/-- What the guard refuses in the declarations `cs`: those that use `sorry`, those with other
axioms (each with them), and the opaque proofs. -/
def judge (cs : Array (Name × ConstantInfo)) :
    TermElabM (Array Name × Array (Name × Array Name) × Array Name) := do
  let env ← getEnv
  let mut sorries := #[]
  let mut axioms := #[]
  let mut opaques := #[]
  for (c, ci) in cs do
    if usesSorry ci then sorries := sorries.push c
    let extra ← extraAxioms env c ci
    unless extra.isEmpty do axioms := axioms.push (c, extra)
    if ← isOpaqueProof ci then opaques := opaques.push c
  return (sorries, axioms, opaques)

/-- What the guard refuses in the declarations of the current module that are not in `seen`
(`judge`), and `seen` with them. -/
def refusals (seen : NameSet) :
    TermElabM (NameSet × Array Name × Array (Name × Array Name) × Array Name) := do
  let fresh := (← getEnv).constants.map₂.toList.toArray.filter (!seen.contains ·.1)
  let (sorries, axioms, opaques) ← judge fresh
  return (fresh.foldl (·.insert ·.1) seen, sorries, axioms, opaques)

/-- The declarations of the current module the linter has read. -/
initialize seenRef : IO.Ref NameSet ← IO.mkRef {}

/-- The linter: an error for each new declaration of the module that the guard refuses. -/
def linter : Linter where
  name := `Commonware.SorryGuard.linter
  run _ := do
    let (seen, sorries, axioms, opaques) ← liftTermElabM (refusals (← seenRef.get))
    seenRef.set seen
    unless sorries.isEmpty do
      logError m!"these declarations use sorry, and the library does not build with one: \
        {sorries}"
    unless axioms.isEmpty do
      let shown := axioms.toList.map fun (c, axs) => m!"{c} ({axs.toList})"
      logError m!"these declarations are or rely on an axiom other than propext, \
        Classical.choice and Quot.sound, and the library does not build with one (a \
        native_decide proof adds one): {shown}"
    unless opaques.isEmpty do
      logError m!"these opaque constants hold a proof, which the checks that read theorems and \
        definitions would not read. State each as a theorem: {opaques}"

initialize addLinter linter

end Commonware.SorryGuard
