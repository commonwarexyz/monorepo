import Commonware.Proofs.Interface.MetadataSpec
import Commonware.Proofs.Interface.PagedSpec
import Commonware.Proofs.Interface.JournalSpec
import Commonware.Proofs.Interface.BufClauses
import Commonware.Differential.Clauses
import Commonware.Proofs.Interface.MetadataReal
import Commonware.Proofs.Interface.PagedWitness
import Commonware.Proofs.JournalRealClauses

/-!
# The rows of `Clauses.lean` name exactly the clauses of the interface specifications

A clause is a field of a specification structure whose statement calls an operation: it mentions
an operation parameter of the structure (`ops`, and the read operations of `Journal.Reads`)
other than as an argument of a field of the structure or of its parents. Whatever its name, such
a field needs a row. So does a field named `*_spec`, or `*_ok` or `*_healthy` for a clause of a
healthy run, whatever it mentions (`reboot_spec`: the disk a crash leaves). Any other field
relates other fields only, or states that a premise can be met from them, and is not a clause:

```text
 field                                        mentions                        clause
 sync_ok : ... wp (call (ops.sync s)) ...     ops.sync                        yes
 recover_shows : ... (Spec.recoverRun ops     ops, through a function of it   yes
   b size cap cr buf o).Always ...
 unfailed_rep : Unfailed a s w -> Rep a s w   the fields Unfailed and Rep     no
```

`Journal.Reads` extends `Journal.Spec`: its rows are the clauses it adds. Every clause has a
row, and every row marked as stated names a clause. A clause added to a specification without a
row, or a row left behind by a removed clause, fails the build here. A row of an interface
statement that is not a field (`statements`) names a declaration that exists, and every other
stated row names a specification of `specs`. The tests at the end hold the rule to structures of
the class it closes: clauses under any name, through a function of the operations, in a parent,
and inside the arguments of a field, and a field that is not a clause.
-/

namespace Commonware.Differential.ClausesCheck

open Lean Elab Command Meta

/-- The specifications, by the name their rows use, and whether the fields of the structures
they extend count as theirs. -/
def specs : List (String × Name × Bool) := [
  ("Metadata.Spec", ``Commonware.Proofs.Interface.Metadata.Spec, true),
  ("Metadata.Pinned", ``Commonware.Proofs.Interface.Metadata.Pinned, false),
  ("Paged.Spec", ``Commonware.Proofs.Interface.Paged.Spec, true),
  ("Journal.Spec", ``Commonware.Proofs.Interface.Journal.Spec, true),
  ("Journal.Reads", ``Commonware.Proofs.Interface.Journal.Reads, false),
  ("Buf.Spec", ``Commonware.Proofs.Interface.Buf.Spec, true)]

/-- The interface statements that are not fields of a specification and have rows, by the name
their rows use: the namespace of the declaration each row names. -/
def statements : List (String × Name) := [
  ("Metadata.Real", `Commonware.Proofs.Interface.Metadata.Real),
  ("Paged.Real", `Commonware.Proofs.Interface.Paged.Real),
  ("Journal.RepI", `Commonware.Proofs.Interface.Journal.Real.RepI)]

/-- A structure and the structures it extends, directly or not. -/
partial def lineage (env : Environment) (s : Name) : List Name :=
  s :: (getStructureParentInfo env s).toList.flatMap fun p => lineage env p.structName

/-- Whether `e` mentions one of the operation parameters `ops` other than as an argument of a
field of the structures `own` before the structure it projects: `self.Rep a s w` is
`Spec.Rep ops self a s w`, whose `ops` is the structure's. -/
partial def callsOps (env : Environment) (own : List Name) (ops : Array Expr) (e : Expr) : Bool :=
  match e with
  | .fvar _ => ops.contains e
  | .app .. =>
    let f := e.getAppFn
    let args := e.getAppArgs
    let skip := match f.constName?.bind env.getProjectionFnInfo? with
      | some info => if own.contains info.ctorName.getPrefix then info.numParams + 1 else 0
      | none => 0
    callsOps env own ops f || (args.extract skip args.size).any (callsOps env own ops)
  | .lam _ t b _ | .forallE _ t b _ => callsOps env own ops t || callsOps env own ops b
  | .letE _ t v b _ => callsOps env own ops t || callsOps env own ops v || callsOps env own ops b
  | .mdata _ b => callsOps env own ops b
  | .proj s _ b => !own.contains s && callsOps env own ops b
  | _ => false

/-- Whether a field's name marks it a clause. -/
def named (f : String) : Bool :=
  f.endsWith "_spec" || f.endsWith "_ok" || f.endsWith "_healthy"

/-- The clauses of the structure `decl`, with the fields of the structures it extends when
`inherited`: its fields whose statement calls an operation (`callsOps`) or whose name marks
them a clause. -/
def clausesOf (decl : Name) (inherited : Bool) : MetaM (List String) := do
  let env ← getEnv
  let own := lineage env decl
  let fields := if inherited then
    getStructureFieldsFlattened env decl (includeSubobjectFields := false)
  else (getStructureFields env decl).filter fun f => (isSubobjectField? env decl f).isNone
  let mut out := []
  for f in fields do
    let some s := findField? env decl f | continue
    let some proj := getProjFnForField? env s f | continue
    let some info := env.getProjectionFnInfo? proj | continue
    let calls ← forallBoundedTelescope (← getConstInfo proj).type (some (info.numParams + 1))
      fun xs body => do
        -- The operation parameters: those whose type is a structure that is not a class. Type
        -- parameters and instances are not operations.
        let ops ← (xs.extract 0 info.numParams).filterM fun x => do
          match (← whnfR (← inferType x)).getAppFn.constName? with
          | some n => return isStructure env n && !isClass env n
          | none => return false
        return callsOps env own ops body
    if calls || named f.toString then out := out ++ [f.toString]
  return out

/-- What is wrong with the rows `table` of the specifications `specs`: a clause with no row, a
stated row that names no clause, a statement row that names no declaration. -/
def problems (specs : List (String × Name × Bool)) (statements : List (String × Name))
    (table : List Clauses.Row) : MetaM (List String) := do
  let env ← getEnv
  let mut out := []
  for (spec, decl, inherited) in specs do
    let clauses ← clausesOf decl inherited
    if clauses.isEmpty then
      out := out ++ [s!"{spec}: no clause found in {decl}"]
    let rows := table.filter (fun r => r.spec = spec && r.stated) |>.map (·.clause)
    for f in clauses do
      unless rows.contains f do
        out := out ++ [s!"{spec}.{f} has no row in Differential/Clauses.lean"]
    for r in rows do
      unless clauses.contains r do
        out := out ++ [s!"the row {spec}.{r} of Differential/Clauses.lean names no clause"]
  for r in table.filter (·.stated) do
    match statements.lookup r.spec with
    | some ns =>
      unless env.contains (ns ++ r.clause.toName) do
        out := out ++ [s!"the row {r.spec}.{r.clause} of Differential/Clauses.lean names no " ++
          "declaration"]
    | none =>
      unless specs.any (·.1 = r.spec) do
        out := out ++ [s!"the row {r.spec}.{r.clause} of Differential/Clauses.lean names no " ++
          "specification"]
  return out

/-- Fail unless the rows of each specification are its clauses. -/
elab "#check_clause_rows" : command => do
  let ps ← liftTermElabM (problems specs statements Clauses.table)
  unless ps.isEmpty do
    throwError "{"\n".intercalate ps}"

#check_clause_rows

/-! ## The rule on structures of the class it closes -/

namespace Tests

/-- Operations of a test specification. -/
structure Ops where
  get : Nat → M Nat
  put : Nat → M Unit

/-- A run of `get` then `put`: a function of the operations. -/
def getPut (ops : Ops) (n : Nat) : M Unit := do ops.put (← ops.get n)

/-- A specification whose fields cover the class: a clause under a name with no suffix
(`roundtrip`), a clause through a function of the operations (`script_always`), a clause whose
operation sits inside the arguments of a field (`rep_of_get`), a clause by its name that calls
nothing (`disk_spec`), and fields that relate other fields only (`rep_tape`, `exists_rep`). -/
structure Spec (ops : Ops) where
  Rep : M Nat → Prop
  roundtrip : ∀ n, ops.get n = pure n
  script_always : ∀ n, getPut ops n = getPut ops n
  rep_of_get : ∀ n, Rep (ops.get n)
  disk_spec : ∀ m, Rep m → Rep m
  rep_tape : ∀ m, Rep m → Rep m
  exists_rep : ∃ m, Rep m

/-- A specification that adds nothing to its parent: the clauses of the parent are its own. -/
structure Child (ops : Ops) extends Spec ops where
  child_spec : ∀ n, Rep (pure n) → ops.put n = pure ()

private def row (spec clause : String) : Clauses.Row :=
  { spec, clause, outcomes := ["ok"], steps := [] }

/-- info: ["T.Spec.roundtrip has no row in Differential/Clauses.lean",
 "T.Spec.script_always has no row in Differential/Clauses.lean",
 "T.Spec.rep_of_get has no row in Differential/Clauses.lean",
 "T.Spec.disk_spec has no row in Differential/Clauses.lean"] -/
#guard_msgs (whitespace := lax) in
#eval problems [("T.Spec", ``Spec, true)] [] []

/-- info: ["T.Child.roundtrip has no row in Differential/Clauses.lean",
 "the row T.Child.rep_tape of Differential/Clauses.lean names no clause"] -/
#guard_msgs (whitespace := lax) in
#eval problems [("T.Child", ``Child, true)] []
  ([row "T.Child" "script_always", row "T.Child" "rep_of_get", row "T.Child" "disk_spec",
    row "T.Child" "child_spec", row "T.Child" "rep_tape"])

/-- info: [] -/
#guard_msgs (whitespace := lax) in
#eval problems [("T.Child", ``Child, false)] [] [row "T.Child" "child_spec"]

end Tests

end Commonware.Differential.ClausesCheck
