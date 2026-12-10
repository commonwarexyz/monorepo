import Commonware.Core.RestsOn

/-!
# Entries of the status page

`verification/STATUS.md` says, for each component that the headlines cover, every listed
theorem, what it says in one line, how its conclusion treats each outcome, and what it rests on.
`#headlines` (Core/TrustPage.lean) records here one entry for each listed theorem
(`statusExt`), with the parts that the cone of its statement decides (`coneParts`).
Core/StatusRender.lean has the rules of the page, and Core/LibraryChecks.lean runs
`#status_page`, which writes it.
-/

namespace Commonware.TrustReport

open Lean Commonware.BundleGuard

/-- What the page says of one listed theorem. -/
structure StatusEntry where
  name : Name
  target : String
  /-- Its section of HEADLINES.md: headline, assumes, finding or not a headline. -/
  kind : String
  says : String
  posts : Array String
  rests : RestsOn
  /-- The generated functions of the statement cone. -/
  gen : Nat
  /-- The generated functions the conclusion is about. -/
  about : Array Name
  /-- Of those that COVERAGE.md lists: how many a case ran, and how many it lists. -/
  aboutRan : Nat × Nat
  /-- The declarations of the hand models of dependencies in the statement cone, by module. -/
  deps : Array (Name × Array Name)
  /-- The models that say less or other than what they model and that the cone reaches: the
  module of the constant reached and the label. -/
  shaped : Array (Name × String)
  /-- The runtime boundary in the statement cone: a part and its declarations. -/
  boundary : Array (String × Nat)
  /-- The sites of the statement cone with an ordering weaker than SeqCst, each with whether it
  runs on the weak memory. -/
  weak : Array (Name × Bool)
  /-- The binders of the premises about code. -/
  premises : Array String
  /-- Each generated function of `about` that is the async body of a function, with that
  function (`asyncParent?`). -/
  bodyOf : Array (Name × Name) := #[]
  /-- The fields of the Rust values that the statement projects (`statementFields`). -/
  fields : Array Name := #[]
  /-- The theorem that exhibits a case where every premise holds, when the entry names one. -/
  witness : Option Name := none
  /-- The statement binds nothing and states that something exists: no premise to witness. -/
  noPremise : Bool := false
  /-- The generated functions of the statement cone that the targets key `unwind_edges` does
  not select (`unwindSelected`): a panic that passes through one of them skips the drops Rust
  runs in its frame. -/
  noUnwind : Array Name := #[]
  deriving Inhabited

/-- What a page says of the unwinding of the statement cone: how many of its `total` generated
functions the targets key `unwind_edges` does not select, by crate. -/
def unwindLine (noUnwind : Array Name) (total : Nat) : String :=
  if total == 0 then "unwind: the statement cone holds no generated function"
  else if noUnwind.isEmpty then
    s!"unwind: the targets key unwind_edges selects each of the {total} generated functions " ++
      "of the statement cone: a panic runs the drops Rust runs in each of their frames"
  else
    let crates := noUnwind.foldl (fun (acc : Array (String × Nat)) c =>
      let k := (c.components.headD .anonymous).toString
      match acc.findIdx? (·.1 == k) with
      | some i => acc.modify i fun (s, n) => (s, n + 1)
      | none => acc.push (k, 1)) #[]
    let parts := (crates.qsort (·.1 < ·.1)).map fun (k, n) => s!"{k} {n}"
    s!"unwind: the targets key unwind_edges does not select {noUnwind.size} of the {total} " ++
      "generated functions of the statement cone: a panic that passes through one of them " ++
      s!"skips the drops Rust runs in its frame. By crate: {", ".intercalate parts.toList}"

/-- The entries of the status page, in the order of the headline list. -/
initialize statusExt : SimplePersistentEnvExtension StatusEntry (Array StatusEntry) ←
  registerSimplePersistentEnvExtension {
    addEntryFn := Array.push
    addImportedFn := fun ass => ass.foldl (· ++ ·) #[]
  }

/-- The witness line of a listed theorem: the theorem it names, or whether it needs one. -/
def witnessText (witness : Option Name) (noPremise : Bool) : String :=
  match witness with
  | some w => toString w
  | none =>
    if noPremise then "none needed, the statement binds nothing and states that something exists"
    else "none"

/-- The function whose async body `c` is: `c` is a closure `p.closure_k` of a generated function
`p` that returns a future and whose value names `c`. Awaiting the call of `p` runs `c`. -/
def asyncParent? (env : Environment) (c : Name) : Option Name := do
  let .str p s := c | none
  guard (s.startsWith "closure_")
  let some (.defnInfo v) := env.find? p | none
  guard (layerOf (moduleOf env p) == .generated)
  let ret := v.type.getForallBody
  guard (ret.getAppNumArgs ≥ 1)
  guard ((ret.appArg!.getAppFn.constName?.map (·.toString.endsWith "Future")).getD false)
  guard (v.value.getUsedConstants.contains c)
  return p

/-- The fields of generated structures, the Rust values, that a statement projects: through the
projection function of the field or a primitive projection. -/
def statementFields (env : Environment) (type : Expr) : Array Name := Id.run do
  let gen (s : Name) : Bool := layerOf (moduleOf env s) == .generated
  let mut out : Array Name := #[]
  for c in type.getUsedConstants do
    if let some info := env.getProjectionFnInfo? c then
      if let some (.ctorInfo cv) := env.find? info.ctorName then
        if gen cv.induct && !out.contains c then out := out.push c
  for (st, i) in ((projsIn type).run ({}, {})).2.2.toArray do
    if gen st then
      if let some f := (getStructureFields env st)[i]? then
        if !out.contains (st ++ f) then out := out.push (st ++ f)
  return out.qsort (·.toString < ·.toString)

/-- The part of the runtime boundary that a declaration of trust group `g` belongs to, by its
name and module. -/
def boundaryOf (g : Char) (u : Name) (m : Name) : Option String :=
  if (`commonware_runtime.utils.handle).isPrefixOf u ||
      m.toString.startsWith "Commonware.Std.Handle" then some "Handle"
  else if (`commonware_utils.futures.shared).isPrefixOf u ||
      (`futures_util.future.future.shared).isPrefixOf u then some "Shared"
  else if (`commonware_runtime.utils.abort).isPrefixOf u then some "Abortable"
  else if m == `Commonware.Std.BufferIO then some "Blob and Storage: the buffers of storage I/O"
  else if g == 'e' then some "Blob and Storage: the storage and crash model"
  else if g == 'f' then some "Blob and Storage: the glue instances"
  else if g == 'p' then some "other runtime plumbing"
  else none

/-- The order of the parts of the runtime boundary on the page. -/
def boundaryParts : List String := ["Handle", "Shared", "Abortable",
  "Blob and Storage: the storage and crash model", "Blob and Storage: the buffers of storage I/O",
  "Blob and Storage: the glue instances", "other runtime plumbing"]

/-- The parts of an entry that the statement cone decides: the hand models of dependencies by
module, the models that say less than what they model, the runtime boundary and the sites with
a weak ordering. `group` is the trust group of a declaration. A hand model is written directly:
a constant of a dependency that generated code declares without a body is uninterpreted code,
which the entry of HEADLINES.md names. -/
def coneParts (env : Environment) (group : Name → ConstantInfo → Option Char) (stmt : NameSet)
    (weak : Std.HashMap Name (Array (Name × Name))) (defects : Array (String × Array Name)) :
    Array (Name × Array Name) × Array (Name × String) × Array (String × Nat) ×
      Array (Name × Bool) := Id.run do
  let mut deps : Std.HashMap Name (Array Name) := {}
  let mut parts : Std.HashMap String Nat := {}
  for c in stmt do
    -- The holder of uninterpreted values is no model: the entry of HEADLINES.md names its values.
    if c == pickName then continue
    let some ci := env.find? c | continue
    let some g := group c ci | continue
    let m := moduleOf env c
    match boundaryOf g (privateToUserName c) m with
    | some p => parts := parts.insert p (parts.getD p 0 + 1)
    | none =>
      if (g == 'b' || g == 'c') && layerOf m == .direct then
        deps := deps.insert m ((deps.getD m #[]).push c)
  let mut shaped : Array (Name × String) := #[]
  for (label, cs) in defects do
    if let some c := cs.find? stmt.contains then shaped := shaped.push (moduleOf env c, label)
  let mut sites : Array (Name × Bool) := #[]
  for (site, acc) in weak.toArray do
    if stmt.contains site then sites := sites.push (site, onWeakMemory acc)
  let depsOut := (deps.toArray.map fun (m, cs) => (m, cs.qsort (·.toString < ·.toString))).qsort
    (·.1.toString < ·.1.toString)
  let partsOut := boundaryParts.toArray.filterMap fun p => (parts.get? p).map (p, ·)
  return (depsOut, shaped, partsOut, sites.qsort (·.1.toString < ·.1.toString))

end Commonware.TrustReport
