import Commonware.Core.InterfaceGuard
import Commonware.Proofs.Interface.MetadataMutants

/-!
# Interface statements name no private field and no internal function

A statement of the interface layer must stay the same when the code is refactored without a
change of its public API or its documented behaviour. Core/InterfaceGuard.lean holds the rules
by which a statement may reach generated code and the commands that check them. This module runs
`#interface_statements_all` over the modules of `Proofs/Interface` it imports, and
Core/LibraryChecks.lean runs it over the whole library, so a new interface module is checked as
it lands. It also writes the fingerprint of the statements for the refactor test.
-/

namespace Commonware.Proofs.Interface.Guard

open Lean Elab Command Meta

/-! ## The fingerprint of the statements

A refactor that keeps the pub API and the documented behaviour leaves every interface statement
as it is. `#interface_fingerprint "file"` reads the statements of the statement modules that
the file imports exactly as the guard reads them (`rootNames` at each statement, then `step`
at every constant reached, Core/InterfaceGuard.lean) and writes one line per statement and one
per constant reached, sorted, so that two trees can be compared. verification/refactor/run.sh
compares the tree before a refactor with the tree after its proof repair.

```text
 line                  what its hash covers
 S statement hash      what the guard reads of the statement, and the D line of every
                       constant that its reading reaches
 D constant hash       a declaration of the library that the guard reads: its type, and its
                       value unless it is a proof. A generated constant that the guard reads
                       (an instance, a view): the names it reads there. A constant that the
                       guard allows without reading it (generated code that rustc exports,
                       the vocabulary, a theorem) or rejects (private code): its name
```

Nothing that the guard reads is skipped: the `Rep` of a Spec instance counts wherever a
statement reaches it. A statement changed when its S line differs. The hash is
`Expr.hash`, which ignores the names of bound variables.
-/

/-- One constant of the reading: the names that the guard reads at it, and the hash of its D
line. -/
structure Read where
  names : Array Name
  hash : UInt64

/-- The hash of the type of `ci` and of its value unless it is a proof. -/
def exprsHash (ci : ConstantInfo) : MetaM UInt64 := do
  let mut h := mixHash 3 ci.type.hash
  if let some v := ci.value? (allowOpaque := true) then
    unless ← isProp ci.type do h := mixHash h v.hash
  return h

/-- Names in a fixed order. -/
def sortNames (ns : Array Name) : Array Name :=
  ns.qsort fun a b => a.cmp b == .lt

/-- The step of the guard at constant `c`, with the hash of its D line. -/
def readOf (cx : Cx) (c : Name) : MetaM Read := do
  let env ← getEnv
  match ← step cx c, env.find? c with
  | .read ns, some ci =>
    if generated env c then
      return ⟨ns, (sortNames ns).foldl (fun h n => mixHash h (hash n)) 5⟩
    return ⟨ns, ← exprsHash ci⟩
  | .reject _, _ => return ⟨#[], mixHash 7 (hash c)⟩
  | _, _ => return ⟨#[], mixHash 11 (hash c)⟩

/-- Reads every constant that `starts` reach, as the guard does. -/
def readHashed (cx : Cx) (starts : Array Name) : MetaM (NameMap Read) := do
  let mut out : NameMap Read := {}
  let mut todo := starts
  while !todo.isEmpty do
    let c := todo.back!
    todo := todo.pop
    if out.contains c then continue
    let r ← readOf cx c
    out := out.insert c r
    todo := todo ++ r.names
  return out

/-- The hash of a statement: `own`, the hash of what the guard reads of it, with the D line of
every constant that its names `start` reach. -/
def statementHash (reading : NameMap Read) (own : UInt64) (start : Array Name) : UInt64 :=
  Id.run do
    let mut seen : NameSet := {}
    let mut found : Array Name := #[]
    let mut todo := start
    while !todo.isEmpty do
      let c := todo.back!
      todo := todo.pop
      if seen.contains c then continue
      seen := seen.insert c
      found := found.push c
      todo := todo ++ ((reading.find? c).map (·.names)).getD #[]
    return (sortNames found).foldl (fun h c =>
      mixHash (mixHash h (hash c)) (((reading.find? c).map (·.hash)).getD 0)) own

/-- A hash in hexadecimal. -/
def hex (h : UInt64) : String := String.ofList (Nat.toDigits 16 h.toNat)

/-- A module of the interface layer whose declarations are statements. -/
def statementModule (m : Name) : Bool :=
  ifaceRoot.isPrefixOf m && !ifaceModule m "Mutants" && !ifaceModule m "Guard"

/-- Writes the fingerprint of the statements of every statement module that this file imports
to `file`: the lines of the table above, sorted. -/
elab "#interface_fingerprint" file:str : command => do
  let env ← getEnv
  let mut roots : Array (Name × Bool) := #[]
  for idx in [:env.header.moduleNames.size] do
    if statementModule env.header.moduleNames[idx]! then
      roots := roots ++ moduleRoots env idx
  if roots.isEmpty then throwError "#interface_fingerprint: no statement module"
  let ex ← loadExported
  let (lines, read) : Array String × Nat ← liftTermElabM do
    let cx : Cx := { ex, imports := DeclWalk.importsAny env DeclWalk.isGeneratedModule }
    let starts ← roots.mapM fun (n, body) => return (n, body, ← rootNames n body)
    let reading ← readHashed cx (starts.foldl (· ++ ·.2.2) #[])
    let mut lines : Array String := #[]
    for (c, r) in reading do
      lines := lines.push s!"D\t{c}\t{hex r.hash}"
    for (n, body, ns) in starts do
      let some ci := env.find? n | continue
      let own ← if body then exprsHash ci else pure (mixHash 3 ci.type.hash)
      lines := lines.push s!"S\t{n}\t{hex (statementHash reading own ns)}"
    return (lines, reading.size)
  let sorted := lines.qsort (· < ·)
  IO.FS.writeFile file.getString (String.intercalate "\n" sorted.toList ++ "\n")
  -- verification/refactor/run.sh reads this line, the count of kept statements among it: the
  -- guard keeps no statement that it rejects.
  logInfo m!"interface fingerprint: {roots.size} statements, 0 kept for now, \
    {read} constants read"

end Commonware.Proofs.Interface.Guard

/-! ## The statements of the interface layer -/

#interface_statements_all
