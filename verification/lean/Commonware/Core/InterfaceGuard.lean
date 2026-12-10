import Commonware.Core.ExtractedGuard

/-!
# Interface statements reach no private code

A statement of the interface layer must stay the same when the code is refactored without a
change of its public API or its documented behaviour. So nothing it means may depend on code
that a caller of the crate cannot reach. The guard reads a statement as a closed world: it
follows every constant that the statement names, and every constant that each definition it
reads names in turn, and admits a constant by one of three rules only.

```text
 constant reached                             verdict
 (a) generated code that rustc exports        allowed, not read further: its body is the
                                              implementation of a public item
 (b) vocabulary: a declaration of Lean, of    allowed, not read further, when its module
     Core (the meaning of Rust), of Std (the  imports no generated module, directly or
     models of the dependencies) or of        through others, so that nothing it reaches is
     Runtime (the runtime model)              generated code
     an instance in the glue of a trait of    allowed, not read further: it puts the model
     the runtime boundary (Blob, Storage,     storage behind the trait, and reads the
     Clock, Supervisor)                       runtime's own buffers as its backends do
 (c) any other declaration of the library     read: its type, its value unless it is a proof,
                                              the constructors of an inductive type, the type
                                              of a constructor, the rules of a recursor.
                                              Allowed when all it names is
 a theorem                                    allowed, not read: a proof does not change what
                                              a statement means
 any other generated constant                 rejected
```

No kind of definition is exempt from (c): an operations record, an instance of a structure of
a Spec module, a coercion and an instance of a class are read like any other definition.
Notations and coercions are expanded when a statement elaborates, so the guard reads what they
stand for. An `Expr.proj` names a structure, not a constant: the guard reads it as the
projection of its field. So the class the guard closes is every statement whose meaning
depends on a generated declaration that rustc does not export, whatever the path from the
statement to it.

`Extracted/<crate>/visibility.txt` records rustc's effective visibility of the generated
functions (`fn`), the fields of structures (`field`), the types (`type`) and the classes
of traits (`trait`), each `exported` or `internal`. A generated constant that it does not
list is decided from the lines it has, by the rules of rustc:

```text
 generated constant                           allowed when
 an item of a trait (a field of a class)      the trait is exported
 an instance (an impl, the drop glue of a     every generated type and trait that its type
 type, the plumbing of the models such as a   names is allowed: rustc makes an impl as public
 Cell)                                        as its trait and the types of its header. Its
                                              value is not read
 a part of an instance (a method that a       as the instance when its class stands for a
 deriving handler wrote)                      Rust trait or is Lean's Ord, DecidableEq or
                                              OfNat (Core/ExtractedGuard.lean), else read
 a constructor, recursor, casesOn,            the representation is public: the type is
 noConfusion or size (_sizeOf_n) of a type,   exported and, for a structure, every field
 a field read by Expr.proj
 an item of another crate (core.cmp.Eq, ..)   always: code names only the pub items of
                                              another crate
 anything else                                never
```

An instance of a class that stands for no Rust trait (Lean's `SizeOf` or `Repr`, the models'
`Cell` or `OwnerDrops`) is plumbing where a generated function takes it as an argument. Anywhere
else, where a statement takes its method or hands it to a definition of the library, it views
the representation, and the guard reads what its value names. A structure whose fields rustc all
exports counts as one a caller can build: no crate here marks a type `#[non_exhaustive]`.

Without any visibility.txt every generated constant is rejected.

What each module of `Proofs/Interface` states:

```text
 module            statements read
 ...Spec           every declaration: its type, its value when it is a definition that is
                   not a proof, its constructors when it is an inductive type
 ...Mutants        nothing: mutated implementations and the tests that they break a clause look
                   inside the handle by design. No headline may name them
 any other         the type of every declaration but compiler auxiliaries (proof_n, match_n,
                   eq_n)
```

`#interface_statements` checks the statements of the given declarations or modules,
`#interface_statements_all` every module of `Proofs/Interface` that the file running it imports,
and `#interface_statements_refused` that each given declaration is refused. A statement the guard
rejects fails the build.
-/

namespace Commonware.Proofs.Interface.Guard

open Lean Elab Command Meta

/-! ## The visibility of generated code -/

/-- The visibility of generated code that rustc decides and the extractor records. -/
structure Exported where
  /-- The functions, fields, types and traits that rustc exports. -/
  exported : NameSet := {}
  /-- Those it does not export, with the kind of their line. -/
  internal : NameMap String := {}
  /-- The generated crates: the first component of the name of each of their items. -/
  crates : NameSet := {}
  /-- Whether a file has a type line. An extractor that writes none decides no type. -/
  typed : Bool := false

/-- Reads every `Extracted/<crate>/visibility.txt`: none while the extractor writes none. A line
of another form is an error. -/
def loadExported : IO (Option Exported) := do
  let dir : System.FilePath := "Commonware/Extracted"
  let mut ex : Exported := {}
  let mut found := false
  for crate in (← dir.readDir) do
    let path := crate.path / "visibility.txt"
    unless ← path.pathExists do continue
    found := true
    ex := { ex with crates := ex.crates.insert (Name.mkSimple crate.fileName) }
    for l in (← IO.FS.readFile path).splitOn "\n" do
      if l.startsWith "#" || l.trimAscii.toString.isEmpty then continue
      match l.splitOn "\t" with
      | [k, n, v] =>
        unless ["fn", "field", "type", "trait"].contains k do
          throw (IO.userError s!"interface guard: {path}: a line of no known kind: {l}")
        if k == "type" then ex := { ex with typed := true }
        if v == "exported" then ex := { ex with exported := ex.exported.insert n.toName }
        else if v == "internal" then ex := { ex with internal := ex.internal.insert n.toName k }
        else throw (IO.userError s!"interface guard: {path}: a line of no known visibility: {l}")
      | _ => throw (IO.userError s!"interface guard: {path}: a line of no known form: {l}")
  return if found then some ex else none

/-! ## The modules -/

/-- The module that declares constant `c`. None for a declaration of the file being built. -/
def moduleOf (env : Environment) (c : Name) : Option Name :=
  (env.getModuleIdxFor? c).map fun idx => env.header.moduleNames[idx.toNat]!

/-- Whether constant `c` is declared in the generated tree. -/
def generated (env : Environment) (c : Name) : Bool :=
  (moduleOf env c).any DeclWalk.isGeneratedModule

/-- The modules of the interface layer. -/
def ifaceRoot : Name := `Commonware.Proofs.Interface

/-- A module of the interface layer whose last name part ends with `suffix`. -/
def ifaceModule (m : Name) (suffix : String) : Bool :=
  ifaceRoot.isPrefixOf m && match m with
    | .str _ s => s.endsWith suffix
    | _ => false

/-- The modules of the vocabulary, rule (b): Core, Std and Runtime. Lean's own modules count
too. -/
def vocabularyRoots : List Name :=
  [`Commonware.Core, `Commonware.Std, `Commonware.Runtime]

/-- What a reading knows: the visibility of generated code, and the modules that import a
generated module, directly or through others (`DeclWalk.importsAny`). -/
structure Cx where
  ex : Option Exported
  imports : Array Bool × Bool

/-- The traits of the runtime boundary: their meaning is the runtime model (check.sh names the
same four). -/
def boundaryTraits : List Name :=
  [`commonware_runtime.Blob, `commonware_runtime.Storage, `commonware_runtime.Clock,
    `commonware_runtime.Supervisor]

/-- Rule (b): a declaration of Lean or of a vocabulary module that imports no generated module,
or an instance that the glue declares of a trait of the runtime boundary: it puts the model
storage behind the trait and reads the runtime's own buffers and options as its backends do. A
declaration of the file that runs the check has no module: it is read. -/
def vocabulary (cx : Cx) (c : Name) (ci : ConstantInfo) : MetaM Bool := do
  let env ← getEnv
  let some m := moduleOf env c | return false
  if (`Commonware.Glue).isPrefixOf m && isInstanceCore env c then
    let cls ← forallTelescopeReducing ci.type fun _ b => return b.getAppFn.constName?
    if cls.any boundaryTraits.contains then return true
  return !DeclWalk.declImports env cx.imports c &&
    (!(`Commonware).isPrefixOf m || vocabularyRoots.any (·.isPrefixOf m))

/-! ## The verdict on one constant -/

/-- What the guard does at a constant it reaches. -/
inductive Step where
  /-- Allowed, not read further. -/
  | leaf
  /-- Rejected, with why. -/
  | reject (why : String)
  /-- Read: allowed when every constant it names is. -/
  | read (names : Array Name)

/-- Whether `c` is an instance that generated code declares. -/
def generatedInstance (env : Environment) (c : Name) : Bool :=
  isInstanceCore env c && (moduleOf env c).any DeclWalk.isGeneratedModule

/-- The generated instance that `c` is a part of: its nearest prefix that is one. -/
def instanceOf (env : Environment) (c : Name) : Option Name := Id.run do
  let mut p := c.getPrefix
  for _ in [:8] do
    if p.isAnonymous then return none
    if generatedInstance env p then return some p
    p := p.getPrefix
  return none

/-- The class of an instance: the head of the conclusion of its type. -/
def classOf (type : Expr) : MetaM (Option Name) :=
  forallTelescopeReducing type fun _ b => return b.getAppFn.constName?

/-- Whether `x` is a generated instance of a class that stands for no Rust trait (Lean's
`SizeOf` or `Repr`, the models' `Cell` or `OwnerDrops`): a view of the representation, or
plumbing that generated code takes. -/
def viewInstance (env : Environment) (x : Expr) : MetaM Bool := do
  let some i := x.getAppFn.constName? | return false
  unless generatedInstance env i do return false
  let some ci := env.find? i | return false
  return !(← classOf ci.type).any Commonware.Extracted.Guard.guardedClass

/-- `e` with each instance that a generated function takes as an argument replaced by `marker`:
there it is plumbing that the generated code uses as Rust does. -/
partial def passOver (env : Environment) (marker e : Expr) : MetaM Expr :=
  Meta.transform e (pre := fun x => do
    let some f := x.getAppFn.constName? | return .continue
    unless x.isApp && (moduleOf env f).any DeclWalk.isGeneratedModule do return .continue
    let args ← x.getAppArgs.mapM fun a => do
      if ← viewInstance env a then return marker
      passOver env marker a
    return .done (mkAppN x.getAppFn args))

/-- The constants that `e` names. An `Expr.proj` counts as the projection of its field, or,
for a type without projections, as its constructor. A generated instance of a class that stands
for no Rust trait counts as its type where a generated function takes it as an argument, and
everywhere else as what its value names: a statement that takes a method of it, or hands it to
a definition of the library, reads the representation it views. -/
partial def refsOf (e : Expr) (seen : NameSet := {}) : MetaM (Array Name) := do
  let env ← getEnv
  let out ← IO.mkRef e.getUsedConstants
  e.forEachWhere Expr.isProj fun x => do
    let .proj s i _ := x | return
    let proj := (getStructureInfo? env s).bind fun info =>
      info.fieldNames[i]?.bind (getProjFnForField? env s)
    let ctor := match env.find? s with
      | some (.inductInfo v) => v.ctors[0]?
      | _ => none
    out.modify (·.push ((proj <|> ctor).getD s))
  -- The views that remain once the arguments of generated functions are passed over.
  let rest ← passOver env (mkConst `Commonware.Proofs.Interface.Guard.passed) e
  for i in rest.getUsedConstants do
    if seen.contains i || !(← viewInstance env (mkConst i)) then continue
    let some v := (env.find? i).bind (·.value?) | continue
    out.modify (· ++ v.getUsedConstants)
    out.modify (· ++ (← refsOf v (seen.insert i)))
  out.get

/-- Rule (c): the constants that a declaration names in its type, in its value unless it is a
proof, and in its structure (`DeclWalk.structural`: the constructors of an inductive type, the
type of a constructor, the types and rules of a recursor). -/
def readStep (ci : ConstantInfo) : MetaM Step := do
  let mut names ← refsOf ci.type
  if let some v := ci.value? (allowOpaque := true) then
    unless ← isProp ci.type do names := names ++ (← refsOf v)
  return .read (names ++ DeclWalk.structural ci)

/-- Whether generated constant `c` is an item of another crate: the first component of its
name is a crate that no visibility.txt describes. -/
def external (ex : Exported) (c : Name) : Bool :=
  match c.getRoot with
  | r@(.str _ s) => s.front.isLower && !ex.crates.contains r
  | _ => false

/-- The verdict on reading the representation of generated type `t` (a constructor, a recursor,
a field read by `Expr.proj`): allowed when rustc exports the type and, for a structure that is
not a class, every field. -/
def reprStep (env : Environment) (ex : Exported) (t : Name) : Step :=
  if external ex t then .leaf
  else if !ex.exported.contains t then
    .reject s!"the representation of {t}, a type rustc does not export"
  else if isClass env t then .leaf
  else match getStructureInfo? env t with
    | some info =>
      let hidden := info.fieldNames.filter fun f =>
        !(getProjFnForField? env t f).any ex.exported.contains
      if hidden.isEmpty then .leaf
      else .reject s!"the representation of {t}, whose fields {hidden.toList} rustc does not export"
    | none => .leaf

/-- Rule (a), and the rules derived from it, at generated constant `c`. -/
def generatedStep (ex : Exported) (c : Name) (ci : ConstantInfo) : MetaM Step := do
  let env ← getEnv
  if ex.exported.contains c then return .leaf
  if let some kind := ex.internal.find? c then
    return .reject s!"{kind} that rustc does not export"
  -- An instance stands for an impl, or for the plumbing of one (a drop glue, a cell of the
  -- models): it is as public as its trait and the types of its header.
  if isInstanceCore env c then return .read (← refsOf ci.type)
  -- A part of an instance (a method that a deriving handler wrote, its matcher): of a class
  -- that stands for a Rust trait it counts as the instance, of another it views the
  -- representation.
  if let some p := instanceOf env c then
    let pci ← getConstInfo p
    if (← classOf pci.type).any Commonware.Extracted.Guard.guardedClass then
      return .read (← refsOf pci.type)
    return ← readStep ci
  -- The size Lean derives for a type reads its representation.
  if let .str t s := c then
    if s.startsWith "_sizeOf_" then return reprStep env ex t
  if let some info := env.getProjectionFnInfo? c then
    if info.fromClass then
      let t := info.ctorName.getPrefix
      if external ex t || ex.exported.contains t then return .leaf
      let why := if ex.internal.contains t then "rustc does not export"
        else "visibility.txt does not list"
      return .reject s!"item of the trait {t}, which {why}"
    return if external ex c then .leaf else .reject "field that visibility.txt does not list"
  if let .ctorInfo v := ci then return reprStep env ex v.induct
  if isAuxRecursor env c || isRecCore env c || isNoConfusion env c then
    return reprStep env ex c.getPrefix
  if external ex c then return .leaf
  let isType ← forallTelescopeReducing ci.type fun _ b => return (← whnf b).isSort
  if isType then
    -- A generated abbreviation of a type is read for what it stands for.
    if (ci.value? (allowOpaque := false)).isSome then return ← readStep ci
    return .reject (if ex.typed then "type that visibility.txt does not list"
      else "type, and visibility.txt lists no types")
  return .reject "function that visibility.txt does not list"

/-- The step of the guard at constant `c`. -/
def step (cx : Cx) (c : Name) : MetaM Step := do
  let env ← getEnv
  let some ci := env.find? c | return .reject "no declaration of that name"
  -- A proof does not change what a statement means.
  if ci matches .thmInfo _ then return .leaf
  if generated env c then
    match cx.ex with
    | some ex => generatedStep ex c ci
    | none => return .reject "generated code, and no visibility.txt records its visibility"
  else if ← vocabulary cx c ci then return .leaf
  else readStep ci

/-! ## The reading of a set of statements -/

/-- What a set of statements reaches: the constants that each read constant names, and why each
rejected constant is rejected. -/
structure Reading where
  names : NameMap (Array Name) := {}
  rejected : NameMap String := {}

/-- Reads every constant that `starts` reach. -/
def readAll (cx : Cx) (starts : Array Name) : MetaM Reading := do
  let mut r : Reading := {}
  let mut todo := starts
  while !todo.isEmpty do
    let c := todo.back!
    todo := todo.pop
    if r.names.contains c || r.rejected.contains c then continue
    match ← step cx c with
    | .leaf => r := { r with names := r.names.insert c #[] }
    | .reject why => r := { r with rejected := r.rejected.insert c why }
    | .read ns =>
      r := { r with names := r.names.insert c ns }
      todo := todo ++ ns
  return r

/-- The constants of a reading from which a rejected one is reachable, the rejected included. -/
def tainted (r : Reading) : NameSet := Id.run do
  let mut back : NameMap (Array Name) := {}
  for (c, ns) in r.names do
    for d in ns do
      back := back.insert d (((back.find? d).getD #[]).push c)
  let mut out : NameSet := {}
  let mut todo : Array Name := #[]
  for (c, _) in r.rejected do
    todo := todo.push c
  while !todo.isEmpty do
    let c := todo.back!
    todo := todo.pop
    if out.contains c then continue
    out := out.insert c
    todo := todo ++ (back.find? c).getD #[]
  return out

/-- The rejected constants that the names `start` reach, each with a shortest path of read
constants to it. -/
def rejectedFrom (r : Reading) (bad : NameSet) (start : Array Name) :
    Array (Name × List Name) := Id.run do
  let mut parent : NameMap Name := {}
  let mut seen : NameSet := {}
  let mut queue : Array Name := #[]
  for s in start do
    if bad.contains s && !seen.contains s then
      seen := seen.insert s
      queue := queue.push s
  let mut out := #[]
  let mut i := 0
  while i < queue.size do
    let c := queue[i]!
    i := i + 1
    if r.rejected.contains c then
      let mut path : List Name := []
      let mut p := parent.find? c
      for _ in [:queue.size] do
        let some q := p | break
        path := q :: path
        p := parent.find? q
      out := out.push (c, path)
      continue
    for d in (r.names.find? c).getD #[] do
      if bad.contains d && !seen.contains d then
        seen := seen.insert d
        parent := parent.insert d c
        queue := queue.push d
  return out

/-- What statement `n` names: its type, and with `body` its value unless it is a proof and its
constructors when it is an inductive type. -/
def rootNames (n : Name) (body : Bool) : MetaM (Array Name) := do
  let some ci := (← getEnv).find? n | return #[]
  if !body then return ← refsOf ci.type
  let .read ns ← readStep ci | return #[]
  return ns

/-- The verdict of the guard on each of the statements `roots` (with their bodies when the flag is
set): one line for each private constant it reaches, none when it reaches none. -/
def verdicts (roots : Array (Name × Bool)) : CommandElabM (Array (Name × Array String)) := do
  let ex ← loadExported
  liftTermElabM do
    let env ← getEnv
    let cx : Cx := { ex, imports := DeclWalk.importsAny env DeclWalk.isGeneratedModule }
    let starts ← roots.mapM fun (n, body) => return (n, ← rootNames n body)
    let r ← readAll cx (starts.foldl (· ++ ·.2) #[])
    let bad := tainted r
    return starts.map fun (n, ns) => (n, (rejectedFrom r bad ns).map fun (c, path) =>
      let via := if path.isEmpty then "" else
        " through " ++ " > ".intercalate (path.map toString)
      s!"{n} names {c} ({(r.rejected.find? c).getD ""}){via}")

/-- The statements among `names` that the guard accepts, each read by its type. -/
def acceptedOf (names : Array Name) : CommandElabM NameSet := do
  let vs ← verdicts (names.map (·, false))
  return vs.foldl (fun s (n, ls) => if ls.isEmpty then s.insert n else s) {}

/-! ## The commands -/

/-- Checks the statements `roots`: a statement that the guard rejects fails, with every private
constant it reaches and the path to it. -/
def check (roots : Array (Name × Bool)) : CommandElabM Unit := do
  let vs ← verdicts roots
  let errors := vs.foldl (· ++ ·.2) #[]
  if errors.isEmpty then
    logInfo m!"interface statements: {roots.size} declarations, no private name"
  else
    let lines := String.intercalate "\n" errors.toList
    throwError m!"interface statements name private code:\n{lines}"

/-- The statements of module `m` of the interface layer, by the table above. -/
def moduleRoots (env : Environment) (idx : Nat) : Array (Name × Bool) :=
  let m := env.header.moduleNames[idx]!
  let names := env.header.moduleData[idx]!.constNames
  if ifaceModule m "Mutants" then #[]
  else if ifaceModule m "Spec" then names.map (·, true)
  else (names.filter fun n => !n.isInternalDetail).map (·, false)

/-- Checks every declaration of the named modules by the table above, and the statement of every
named declaration. A name that is neither a module nor a declaration is an error. -/
elab "#interface_statements" ns:(ppSpace ident)* : command => do
  let env ← getEnv
  let mut roots : Array (Name × Bool) := #[]
  for stx in ns do
    let n := stx.getId
    if let some idx := env.getModuleIdx? n then
      roots := roots ++ moduleRoots env idx.toNat
    else if env.contains n then
      roots := roots.push (n, false)
    else
      throwError "#interface_statements: {n} is neither a module nor a declaration"
  check roots

/-- A test of the guard: each named declaration must be refused. -/
elab "#interface_statements_refused" ns:(ppSpace ident)* : command => do
  for stx in ns do
    let n := stx.getId
    unless (← getEnv).contains n do throwError "#interface_statements_refused: no declaration {n}"
    let vs ← verdicts #[(n, false)]
    let lines := vs.foldl (· ++ ·.2) #[]
    if lines.isEmpty then throwError "the guard accepts {n}, a statement over private code"
    logInfo m!"refused: {n}, {lines.size} private names"

/-- Checks every module of the interface layer that this file imports, by the table above. -/
elab "#interface_statements_all" : command => do
  let env ← getEnv
  let mut roots : Array (Name × Bool) := #[]
  let mut mods := 0
  for idx in [:env.header.moduleNames.size] do
    if ifaceRoot.isPrefixOf env.header.moduleNames[idx]! then
      mods := mods + 1
      roots := roots ++ moduleRoots env idx
  if mods == 0 then throwError "#interface_statements_all: no module of the interface layer"
  check roots

end Commonware.Proofs.Interface.Guard
