import Commonware.Core.SorryGuard

/-!
# Checks of the sorry guard

Four checks that run when this module builds:

- The function of the linter refuses each kind it must: a declaration that mentions `sorryAx`,
  an axiom, a theorem that relies on it, a theorem proved by `native_decide` and an opaque
  constant of a proposition. It passes an opaque constant whose type carries a proof without
  being a proposition. The check adds these and removes them again in the same command, so the
  module itself stays free of them.
- The linter itself refuses a `sorry` with every linter option off: the check elaborates such
  a command as the frontend does, linters included, and removes it again.
- Every module of the library reaches Core/SorryGuard.lean through its imports, as Lean parses
  their headers, so the linters run on it. The modules the linters cannot run on are
  Core/SorryGuard.lean and the modules of the library it imports, the guard's own (`own`
  below). Every other module imports a module of the library outside `own`, or the guard
  itself, so by the order of imports each reaches the guard. A new module that does not fails
  this check.
- The declarations of `own` pass the refusals of the linter: they are judged here.
-/

namespace Commonware.SorryGuard.Check

open Lean Elab Command

run_cmd do
  let p := `Commonware.SorryGuard.Check.probe
  let nat := mkConst ``Nat
  let prop := mkApp3 (mkConst ``Eq [Level.one]) nat (toExpr (1 : Nat)) (toExpr (1 : Nat))
  let proof := mkApp2 (mkConst ``Eq.refl [Level.one]) nat (toExpr (1 : Nat))
  let carrier := mkApp2 (mkConst ``Subtype [Level.one]) (mkConst ``Unit)
    (.lam `u (mkConst ``Unit) prop .default)
  let carried := mkApp4 (mkConst ``Subtype.mk [Level.one]) (mkConst ``Unit)
    (.lam `u (mkConst ``Unit) prop .default) (mkConst ``Unit.unit) proof
  let (_, sorries, axioms, opaques) ← withoutModifyingEnv do
    liftCoreM do
      addDecl (.defnDecl ⟨⟨p ++ `withSorry, [], nat⟩,
        mkApp2 (mkConst ``sorryAx [Level.one]) nat (toExpr true), .opaque, .safe, []⟩)
      addDecl (.axiomDecl ⟨⟨p ++ `assumed, [], prop⟩, false⟩)
      addDecl (.thmDecl ⟨⟨p ++ `usesAssumed, [], prop⟩, mkConst (p ++ `assumed),
        [p ++ `usesAssumed]⟩)
      addDecl (.opaqueDecl ⟨⟨p ++ `opaqueProof, [], prop⟩, proof, false,
        [p ++ `opaqueProof]⟩)
      addDecl (.opaqueDecl ⟨⟨p ++ `carrier, [], carrier⟩, carried, false, [p ++ `carrier]⟩)
    -- Declared in the namespace of this file, so its full name is `p ++ native`.
    elabCommand (← `(theorem $(mkIdent `probe.native) : (10 : Nat) + 10 = 20 := by native_decide))
    liftTermElabM (refusals {})
  let axiomUsers := axioms.map (·.1)
  unless sorries.contains (p ++ `withSorry) do
    throwError "the sorry guard does not see a declaration that uses sorryAx"
  for n in [`assumed, `usesAssumed, `native] do
    unless axiomUsers.contains (p ++ n) do
      throwError "the sorry guard does not see that {p ++ n} is or relies on an axiom"
  unless opaques.contains (p ++ `opaqueProof) do
    throwError "the sorry guard does not see an opaque constant of a proposition"
  if axiomUsers.contains (p ++ `carrier) || opaques.contains (p ++ `carrier) then
    throwError "the sorry guard refuses an opaque constant whose type is no proposition"

/-- The messages of one command elaborated as the frontend does, linters included, collected
as `#guard_msgs` collects them. The command leaves no declaration, message or task. -/
def topLevelMessages (stx : Syntax) : CommandElabM MessageLog := do
  let saved ← get
  let msgs ← withoutModifyingEnv do
    withReader ({ · with snap? := none }) do
      elabCommandTopLevel stx
    let s ← get
    return s.messages ++
      s.snapshotTasks.foldl (· ++ ·.get.getAll.foldl (· ++ ·.diagnostics.msgLog) .empty) .empty
  modify fun s => { s with messages := saved.messages, snapshotTasks := saved.snapshotTasks }
  return msgs

run_cmd do
  let stx ← `(command| set_option linter.all false in
    theorem $(mkIdent `probe.linterOff) : (1 : Nat) = 2 := sorry)
  let texts ← (← topLevelMessages stx).toList.mapM (·.toString)
  unless texts.any (·.contains "these declarations use sorry") do
    throwError "the linter of the sorry guard passes a sorry with linter.all false: {texts}"

/-- The modules the linters cannot run on: Core/SorryGuard.lean and the modules of the library it
imports. This module imports nothing else of the library. -/
def own (env : Environment) : Array Name :=
  env.header.moduleNames.filter fun m => (`Commonware).isPrefixOf m

run_cmd do
  let env ← getEnv
  let own := own env
  unless own.contains `Commonware.Core.SorryGuard do
    throwError "this module does not import Commonware.Core.SorryGuard"
  let files ← System.FilePath.walkDir "Commonware"
  let mut orphans := #[]
  let mut count := 0
  for f in files do
    unless f.extension == some "lean" do continue
    count := count + 1
    let m := (f.withExtension "").components.foldl (fun n s => Name.str n s) .anonymous
    if own.contains m then continue
    let input ← IO.FS.readFile f
    let ctx := Parser.mkInputContext input f.toString
    let (header, _, _) ← Parser.parseHeader ctx
    let imports := headerToImports header
    let reaches := imports.any fun i => (`Commonware).isPrefixOf i.module &&
      (i.module == `Commonware.Core.SorryGuard || !own.contains i.module)
    unless reaches do orphans := orphans.push f.toString
  unless orphans.isEmpty do
    throwError "modules that import nothing of the library but the guard's own modules {own}, so \
      the sorry guard does not run on them: {orphans}. Import Commonware.Core.SorryGuard there"
  -- The declarations of the guard's own modules, judged as the linter judges.
  let mut decls := #[]
  for m in own do
    let some i := env.getModuleIdx? m | continue
    for c in env.header.moduleData[i.toNat]!.constNames do
      if let some ci := env.find? c then decls := decls.push (c, ci)
  let (sorries, axioms, opaques) ← liftTermElabM (judge decls)
  unless sorries.isEmpty && axioms.isEmpty && opaques.isEmpty do
    throwError "the guard's own modules hold declarations the guard refuses: sorry {sorries}, \
      axioms {axioms.map (·.1)}, opaque proofs {opaques}"
  logInfo m!"modules: {count}, each reaches the sorry guard. Judged here: {decls.size} \
    declarations of {own}"

end Commonware.SorryGuard.Check
