import Commonware.Core.DeclWalk

/-!
# The field table keeps renames and reorders of struct fields out of the proofs

`verification/fields.toml` lists generated structures, each with every field and its
proof-side name, in the order of the Lean structure (extractor/src/fields.rs). The extractor
writes a listed structure with those names in that order and tags it `fields_table`. A Rust
refactor that renames or reorders the fields of a listed structure then changes lines of the
table, and neither the generated Lean nor a proof:

```text
 Rust                       verification/fields.toml     generated Lean
 struct Inner {             [crate::path::Inner]         structure Inner where
     range: Bounds,   <---  bounds = "range"      --->     bounds : Bounds
     blobs: Blobs,          blobs = "blobs"                blobs : Blobs
 }                                                       attribute [fields_table] Inner
```

The Lean structure takes the order of the section, so a reorder of the Rust fields changes
nothing, and a constructor written by position (`⟨b, s⟩`, `rcases`) keeps its meaning.

The linter below keeps the table covering what the proofs name. After every command of every
module but those of generated code, it refuses a member of a generated structure that the
table does not list:

```text
 member     a field (s.f, S.f, s.1, { s with f := v }, { f := v }, simp [S.f]), the
            constructor (an anonymous constructor, S.mk, a pattern, cases .. with | mk), a
            recursor or casesOn, noConfusion, mk.inj and mk.injEq
 read       what the info trees of the command record: the constant each term elaborated to,
            the fields that structure instance notation names, and the term that a tactic
            which destructures or builds by position (rcases, obtain, rintro, cases and
            induction without alternatives, constructor, injection) assigned to its goal
 tag        only the module that declares a structure can tag it, so a structure carries
            fields_table only where the extractor wrote it so
```

A tuple structure is listed like any other, its fields under the names `_0`, `_1`, ...
Core/FieldTableTest.lean checks each refusal.
-/

namespace Commonware.FieldTable

open Lean Elab Command

/-- The generated structures that verification/fields.toml lists. A tag attribute can only be
set by the module that declares the structure, so only generated code carries it. -/
initialize fieldsTableAttr : TagAttribute ←
  registerTagAttribute `fields_table
    "a generated structure whose field names and order verification/fields.toml gives"

/-- The structure that constant `c` is a member of: a field, the constructor, a recursor, a
casesOn or noConfusion, or a lemma Lean derives from the constructor (`mk.inj`, `mk.injEq`). -/
def memberOf (env : Environment) (c : Name) : Option Name :=
  let induct (ctor : Name) : Option Name :=
    match env.find? ctor with
    | some (.ctorInfo ci) => some ci.induct
    | _ => none
  match env.getProjectionFnInfo? c with
  | some info => induct info.ctorName
  | none =>
    match env.find? c with
    | some (.ctorInfo ci) => some ci.induct
    | some (.recInfo _) => some c.getPrefix
    | _ =>
      if isAuxRecursor env c || isNoConfusion env c then some c.getPrefix
      else induct c.getPrefix

/-- A struct of an extracted crate that the table does not list: a generated structure with a
field, named in the namespace of the crate whose module declares it. A class stands for a Rust
trait, whose members are methods. A structure of another crate's name is a stub of a
dependency type (`core.marker.PhantomData`), which no section can name. -/
def unlisted (env : Environment) (s : Name) : Bool :=
  let m := DeclWalk.moduleOf env s
  isStructure env s && !isClass env s && DeclWalk.isGeneratedModule m &&
    m.components[2]? == some s.getRoot && !(getStructureFields env s).isEmpty &&
    !fieldsTableAttr.hasTag env s

/-- The constants of the term that a tactic assigned to goal `g` in `mctx`: through the
assignments and the delayed assignments of the metavariables it reaches, up to the goals it
leaves open. A delayed assignment waits for its goals, so instantiating the term would not show
what is behind it. -/
def assignedConsts (mctx : MetavarContext) (g : MVarId) : Array Name := Id.run do
  let mut todo := #[g]
  let mut seen : Std.HashSet MVarId := {}
  let mut out : Array Name := #[]
  while !todo.isEmpty do
    let m := todo.back!
    todo := todo.pop
    if seen.contains m then continue
    seen := seen.insert m
    let some e := (mctx.getExprAssignmentCore? m) <|>
        ((mctx.getDelayedMVarAssignmentCore? m).map fun d => .mvar d.mvarIdPending) | continue
    out := e.foldConsts out fun c acc => acc.push c
    todo := todo ++ (e.collectMVars {}).result
  return out

/-- Tactics that destructure or build a value by the position of its fields. -/
def positionalTactics : List SyntaxNodeKind :=
  [``Lean.Parser.Tactic.rcases, ``Lean.Parser.Tactic.obtain, ``Lean.Parser.Tactic.rintro,
    ``Lean.Parser.Tactic.cases, ``Lean.Parser.Tactic.induction,
    ``Lean.Parser.Tactic.constructor, ``Lean.Parser.Tactic.injection,
    ``Lean.Parser.Tactic.injections]

/-- The unlisted generated structures that one node of an info tree names, with the syntax to
report them at. A tactic of `positionalTactics` with alternatives (cases .. with | mk ..)
names its constructor, which the term of the alternative records, and its assignment holds
the proofs of the alternatives, so it is not read. -/
def named (env : Environment) : Info → Array (Syntax × Name)
  | .ofTermInfo ti =>
    let s := match ti.expr.getAppFn with
      | .const c _ => memberOf env c
      | .proj s _ _ => some s
      | _ => none
    match s with
    | some s => if unlisted env s then #[(ti.stx, s)] else #[]
    | none => #[]
  | .ofFieldInfo fi =>
    match memberOf env fi.projName with
    | some s => if unlisted env s then #[(fi.stx, s)] else #[]
    | none => #[]
  | .ofTacticInfo ti =>
    let alts := (ti.stx.find? (·.isOfKind ``Lean.Parser.Tactic.inductionAlts)).isSome
    if !positionalTactics.contains ti.stx.getKind || alts then #[] else
    ti.goalsBefore.foldl (init := #[]) fun acc g =>
      (assignedConsts ti.mctxAfter g).foldl (init := acc) fun acc c =>
        match memberOf env c with
        | some s => if unlisted env s && !acc.any (·.2 == s) then acc.push (ti.stx, s) else acc
        | none => acc
  | _ => #[]

/-- The linter: an error for each unlisted generated structure that a command names, at the
first member that names it. It runs after every command of every module of the library but
those of generated code. A file outside the library (a test that joins generated text with
its checks) is not a proof the build counts, so it is not read. -/
def linter : Linter where
  name := `Commonware.FieldTable.linter
  run _ := do
    let main ← getMainModule
    if !(`Commonware).isPrefixOf main || DeclWalk.isGeneratedModule main then return
    let env ← getEnv
    let mut seen : NameSet := {}
    for t in ← getInfoTrees do
      for (stx, s) in t.foldInfo (init := #[]) fun _ i acc => acc ++ named env i do
        if seen.contains s then continue
        seen := seen.insert s
        logErrorAt stx m!"{s} is a generated structure that verification/fields.toml does not \
          list: naming its fields, its constructor or a recursor ties the proof to the Rust \
          names and order of the fields. Add its section to the table"

initialize addLinter linter

end Commonware.FieldTable
