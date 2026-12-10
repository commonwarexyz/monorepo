import Commonware.Core.DeclWalk

/-!
# Positional applications of generated functions

A term that applies a generated function with `@` passes every argument by position, the
implicit and instance arguments included. The parameters of a generated function follow the Rust
item: a new bound, a new instance argument or another order changes them. A positional
application then binds its arguments to other parameters, or picks an instance by hand where
Lean's search would find the one the extractor intends. A proof states the instance with `letI`
or names the argument instead (`(inst := x)`).

The elaborated term keeps no trace of `@`: `@f a inst` and `f a` elaborate to the same
application when `inst` is the instance Lean finds. So the check reads the syntax of each
command, and the names the elaborator resolved in it, with a linter:

```text
 refused     @f, also @f.{u}, where f is a definition, an opaque constant or an axiom of a
             module of generated code whose type has a binder that is not explicit
 resolved    by the elaborator: the constant its info tree records for the identifier, so
             open, namespaces and a name of one part resolve as Lean resolves them
 read        the syntax of the command and every syntax that a macro expansion in it
             produced, as the info tree records it: a term, a tactic block, a notation
 where       every command of every module that imports Core/SorryGuard.lean, which is every
             module of the library (Core/SorryGuardCheck.lean), except the modules of
             generated code
```

An identifier that the elaborator records nothing for, such as one inside the quotation of a
macro, is not judged there: its expansion is, where the macro is used.
Core/PositionalCheckTest.lean checks each refusal.
-/

namespace Commonware.PositionalCheck

open Lean Elab Command

/-- The type has a binder that is not explicit: an implicit, strict implicit or instance
argument, which `@` passes by position. -/
def hasHiddenBinder : Expr → Bool
  | .forallE _ _ b bi => !bi.isExplicit || hasHiddenBinder b
  | .mdata _ b => hasHiddenBinder b
  | _ => false

/-- A function of generated code that `@` changes: a definition, an opaque constant or an
axiom of a module of generated code whose type has a binder that is not explicit. -/
def isGeneratedFn (env : Environment) (c : Name) : Bool :=
  DeclWalk.isGeneratedModule (DeclWalk.moduleOf env c) &&
    match env.find? c with
    | some ci => (ci matches .defnInfo _ | .opaqueInfo _ | .axiomInfo _) && hasHiddenBinder ci.type
    | none => false

/-- The identifiers after `@` in a syntax tree, after those of `acc`. -/
partial def explicitIdents (stx : Syntax) (acc : Array Syntax := #[]) : Array Syntax :=
  let acc := if stx.isOfKind ``Lean.Parser.Term.explicit then
      let t := stx[1]
      let id := if t.isOfKind ``Lean.Parser.Term.explicitUniv then t[0] else t
      if id.isIdent then acc.push id else acc
    else acc
  stx.getArgs.foldl (fun acc s => explicitIdents s acc) acc

/-- What the info trees of a command record: the constant each identifier was resolved to, by
the range and the name of the identifier without macro scopes, and the syntax that each macro
expansion produced. -/
def recorded (trees : PersistentArray InfoTree) :
    Std.HashMap (Nat × Nat × Name) Name × Array Syntax :=
  trees.foldl (init := ({}, #[])) fun acc t =>
    t.foldInfo (init := acc) fun _ i (m, outs) =>
      match i with
      | .ofTermInfo ti =>
        match ti.stx.getPos?, ti.stx.getTailPos?, ti.expr.getAppFn with
        | some p, some q, .const c _ =>
          if ti.stx.isIdent then
            (m.insert (p.byteIdx, q.byteIdx, ti.stx.getId.eraseMacroScopes) c, outs)
          else (m, outs)
        | _, _, _ => (m, outs)
      | .ofMacroExpansionInfo mi => (m, outs.push mi.output)
      | _ => (m, outs)

/-- The positional applications of generated functions in a command: each identifier after
`@` with the constant it names. -/
def offenders (env : Environment) (stx : Syntax) (trees : PersistentArray InfoTree) :
    Array (Syntax × Name) := Id.run do
  let (names, outs) := recorded trees
  let ids := outs.foldl (fun acc o => explicitIdents o acc) (explicitIdents stx)
  let mut out := #[]
  for id in ids do
    let some p := id.getPos? | continue
    let some q := id.getTailPos? | continue
    let some c := names[(p.byteIdx, q.byteIdx, id.getId.eraseMacroScopes)]? | continue
    if isGeneratedFn env c && !out.any fun (s, d) => d == c && s.getPos? == some p then
      out := out.push (id, c)
  return out

/-- The linter: an error at each positional application of a generated function. It runs after
every command of every module but those of generated code. -/
def linter : Linter where
  name := `Commonware.PositionalCheck.linter
  run stx := do
    if DeclWalk.isGeneratedModule (← getMainModule) then return
    for (id, c) in offenders (← getEnv) stx (← getInfoTrees) do
      logErrorAt id m!"positional application of the generated function {c}: @ passes its \
        implicit and instance arguments by position. State the instance with letI or name the \
        argument, as in (inst := x)"

initialize addLinter linter

end Commonware.PositionalCheck
