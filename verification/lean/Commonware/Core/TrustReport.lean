import Commonware.Core.BundleCheck

/-!
# Trust report

`#trust_report T` prints what the theorem or definition `T` rests on. The statement of `T`
is its type and the proof is its value. A constant is in the cone of a term when the term
refers to it, directly or through other constants.

```text
 STATEMENT    what the claim means
   generated definitions   functions and instances of Commonware.Extracted that the statement
                           mentions: directly, through definitions of proof code or through
                           generated instances
   hypothesis bundles      marked bundles in the hypotheses, each with what the guard of
                           Core/BundleGuard.lean finds at this use and with its instances
   bundles in the result   marked bundles after the hypotheses: what the theorem proves, or
                           a premise that is nested there
   proof code              definitions of Commonware.Proofs that the statement unfolds
   cone                    every constant the statement depends on, by layer
 PROOF ONLY   in the cone of the proof and not in the cone of the statement
 PENDING      items of the pending list of the guard in the cone whose bundle the statement
              does not take
 WEAK         generated functions in the cone that access an atomic with an ordering other
              than SeqCst, listed only when there is one
 AXIOMS       Lean.collectAxioms
```

The cone of a statement opens every definition and every type. It reads only the type of a
theorem, of an axiom and of an opaque constant: a statement cannot see more of them. The
cone of the proof also opens the proofs of theorems and the values of opaque constants: an
opaque proof or a value that carries a proof is part of what the proof rests on. What only
the proof uses cannot change what the statement says. The kernel checks it. It is listed to
show the route of the proof.

```text
 layer                                     printed
 no body: axiom or opaque constant         name and module. An uninterpreted value of a
                                           generated instance is named by its tag
 written directly: Commonware.Std,         definitions and types, by module, with names
   Runtime, Glue and Core.Sync
 rest of Commonware.Core                   the number of definitions and types of each module
 generated: Commonware.Extracted           the numbers of functions, instances and types
```

## Rust paths

The extractor writes no table from Lean names to Rust paths. The path of a generated
function is derived from its Lean name by the rule of DESIGN.md section 4.2, read backwards:
a dot is `::`, `closure_N` is `{closure#N}` and the prime of a method that shares its name
with a field is dropped. An impl block gives the name of its self type, and a trait impl then
the name of the trait: `Checksum::Write::write` is `<Checksum as Write>::write`. A generated
instance is printed with its head, in the form of `instances.txt` of the extractor.

## Instances of bundles

`bundle_instance B real T "note"` records that the theorem or definition `T` builds the
marked bundle `B`. The kind is `real` when `T` builds `B` at the operations that the
theorems take it at, and `standin` when it builds `B` at other operations. A stand-in only
shows that the bundle is consistent. The kind is the word of the registry. The command
checks that `T` exists, and for a real instance that the result of `T` has an application
of `B`. A report computes the rest for each use of a bundle:

```text
 it takes               the bundles in the hypotheses of T
 real at other code     the application of B in T does not mention every constant with a
                        body that this use mentions. T is no real instance for this use
 without a real         a bundle that T takes has no real instance whose own bundles have
   instance             real instances in turn. T then only moves the assumption
```

## Refuted forms of laws

`bundle_refuted B t .. "note"` records that the theorems `t ..` show earlier forms of the
marked bundle `B` false. The headline page prints them with every theorem that takes `B`
(Core/RestsOn.lean).

## Flags

```text
 hand-written only      the statement mentions no generated definition
 stand-in only          a hypothesis bundle has instances, none of them real for this use
 conditional only       a hypothesis bundle has real instances for this use, and each of
                        them takes a bundle without a real instance
 no instance            a hypothesis bundle has no instance
 pending, taken         the statement takes a bundle at code with a body: an item of the
                        pending list of the guard
 pending, in the cone   the cone has an item of the pending list of the guard, and the
                        statement does not take that bundle at that code
 bundle in the result   a bundle occurs after the hypotheses: what the theorem proves, or a
                        premise that is nested there. The report does not tell the two apart
 unlisted               a hypothesis bundle mentions code with a body that no list of the
                        guard covers
 axiom                  an axiom other than propext, Classical.choice and Quot.sound
```

## Headlines

`#trust_headlines "file"` takes a list of entries, each a target, an owner and a name. It
prints the flags of all entries and then one report for each. An unknown name is an error.
The file holds the same text. The command warns when the file differs.

## Limits

The walk is the syntactic walk of the guard. A premise that is written out in a statement
without a marked bundle is not seen as an assumption. The comparison with the file runs
when the module is built: a later edit of the file is not seen until then.
-/

namespace Commonware.TrustReport

open Lean Elab Command
open Commonware.BundleGuard

/-! ## Instances of bundles -/

/-- Where an instance of a bundle is built. -/
inductive InstKind where
  /-- At the operations that the theorems take the bundle at. -/
  | real
  /-- At other operations. It shows that the bundle is consistent and nothing more. -/
  | standIn
  deriving BEq, Inhabited

/-- A known instance of a bundle. -/
structure Instance where
  bundle : Name
  kind : InstKind
  /-- The theorem or definition that builds the instance. -/
  builder : Name
  note : String
  deriving Inhabited

/-- The known instances. -/
initialize instanceExt : SimplePersistentEnvExtension Instance (Array Instance) ←
  registerSimplePersistentEnvExtension {
    addEntryFn := Array.push
    addImportedFn := fun ass => ass.foldl (· ++ ·) #[]
  }

/-- What the guard finds for each bundle of a term. -/
abbrev Uses := Std.HashMap Name (Std.HashSet Hit)

/-- Every application of a marked bundle in a term, also behind definitions of proof code
and inside other bundles. The walk of the guard finds them: it unfolds definitions of proof
code and reduces a projection of a record to its field, so a bundle in another field of
that record does not count. The mentions are grouped by bundle. -/
def bundleUses (env : Environment) (marked follow : NameSet) (e : Expr) : Uses := Id.run do
  let ctx : WalkCtx := { env, marked, follow, self := .anonymous }
  let mut work := ((visit e ctx).run {}).2.nested.toArray.map canon
  let mut queued : Std.HashSet Expr := work.foldl (·.insert ·) {}
  let mut out : Uses := {}
  let mut i := 0
  while h : i < work.size do
    let app := work[i]
    i := i + 1
    let .const b _ := app.getAppFn | continue
    let (hits, nested) := walkBundle env marked follow app
    out := out.insert b (hits.foldl (·.insert ·.2) (out.getD b {}))
    for n in nested.map canon do
      unless queued.contains n do
        queued := queued.insert n
        work := work.push n
  return out

/-- The marked bundles and the wrappers that the guard looks through. -/
def guardSets (env : Environment) : NameSet × NameSet :=
  (bundleExt.getState env, (followExt.getState env).foldl (fun s f => s.insert f.1) {})

/-- The hypotheses of a statement and its result. -/
def splitStatement (type : Expr) : Array Expr × Expr := Id.run do
  let mut hyps := #[]
  let mut t := type
  repeat
    match t with
    | .forallE _ d b _ => hyps := hyps.push d; t := b
    | _ => break
  return (hyps, t)

/-- The bundles in the premises of a statement (its hypotheses and the premises nested in its
result, `premisesOfStatement`) and the bundles in its result. -/
def statementUses (env : Environment) (marked follow : NameSet) (type : Expr) : Uses × Uses :=
  let result := (splitStatement type).2
  let hyps := premisesOfStatement env (guardedStart env) type
  let merge (a b : Uses) : Uses :=
    b.fold (fun a n hs => a.insert n (hs.fold (·.insert ·) (a.getD n {}))) a
  (hyps.foldl (fun acc d => merge acc (bundleUses env marked follow d)) {},
    bundleUses env marked follow result)

/--
`bundle_instance B real T "note"` records that the theorem or definition `T` builds the
marked bundle `B`. The kind is `real` at the operations that theorems take `B` at and
`standin` at other operations. An entry that names an unknown constant or a bundle that is
not marked is a warning and is dropped. So is a real entry whose result has no application
of `B`. A stand-in may be an existence statement that does not name `B`.
-/
elab "bundle_instance " b:ident kind:ident t:ident note:str : command => do
  let kind ← match kind.getId with
    | `real => pure InstKind.real
    | `standin => pure InstKind.standIn
    | _ => throwErrorAt kind "the kind of an instance is real or standin"
  let some bundle ← known b | return
  let some builder ← known t | return
  let env ← getEnv
  let (marked, follow) := guardSets env
  unless marked.contains bundle do
    logWarningAt b m!"trust report: {bundle} is no marked bundle. Remove this entry."
    return
  let some ci := env.find? builder | return
  unless kind == .standIn || (statementUses env marked follow ci.type).2.contains bundle do
    logWarningAt t m!"trust report: the result of {builder} has no application of {bundle}. \
      A real instance has to name the bundle. Remove this entry or state the theorem with it."
    return
  modifyEnv (instanceExt.addEntry · { bundle, kind, builder, note := note.getString })

/-! ## Refuted forms of laws -/

/-- An assumed law whose earlier forms theorems show false. -/
structure Refuted where
  bundle : Name
  /-- The theorems that show the earlier forms false. -/
  shownBy : Array Name
  note : String
  deriving Inhabited

/-- The refuted forms of laws. -/
initialize refutedExt : SimplePersistentEnvExtension Refuted (Array Refuted) ←
  registerSimplePersistentEnvExtension {
    addEntryFn := Array.push
    addImportedFn := fun ass => ass.foldl (· ++ ·) #[]
  }

/--
`bundle_refuted B t .. "note"` records that earlier forms of the marked bundle `B` were false,
as the theorems `t ..` show. The headline page prints them with every theorem that takes `B`.
An unknown name, a bundle that is not marked or a name that is no theorem is an error.
-/
elab "bundle_refuted " b:ident ts:ident+ note:str : command => do
  let some bundle ← known b | return
  unless (guardSets (← getEnv)).1.contains bundle do
    throwErrorAt b "trust report: {bundle} is no marked bundle"
  let mut shownBy := #[]
  for t in ts do
    let some n ← known t | continue
    unless (← getEnv).find? n matches some (.thmInfo _) do
      throwErrorAt t "trust report: {n} is no theorem"
    shownBy := shownBy.push n
  modifyEnv (refutedExt.addEntry · { bundle, shownBy, note := note.getString })

/-! ## Cones -/

/-- The constants a declaration refers to, of every kind (`DeclWalk.refsAll`). The proof of a
theorem and the value of an opaque constant count only when `proofs` is set: a statement
cannot unfold either (`DeclWalk.refsStatement`). -/
def refs (ci : ConstantInfo) (proofs : Bool) : Array Name :=
  if proofs then DeclWalk.refsAll ci else DeclWalk.refsStatement ci

/-- Every constant reachable from the roots. Only a constant that `opens` accepts is read. -/
def closure (env : Environment) (proofs : Bool) (opens : Name → Bool) (roots : Array Name) :
    NameSet := Id.run do
  let mut seen : NameSet := {}
  let mut stack := roots
  repeat
    let some c := stack.back? | break
    stack := stack.pop
    if seen.contains c then continue
    seen := seen.insert c
    unless opens c do continue
    let some ci := env.find? c | continue
    for d in refs ci proofs do
      unless seen.contains d do stack := stack.push d
  return seen

/-- The layers of the tree. -/
inductive Layer where
  /-- Modules under `Commonware.Extracted`. -/
  | generated
  /-- Written directly: modules under `Commonware.Std`, `Commonware.Runtime` and
  `Commonware.Glue`, and the module `Commonware.Core.Sync`. -/
  | direct
  /-- The rest of `Commonware.Core`. -/
  | core
  /-- Modules under `Commonware.Proofs`, and the buffer laws with their vocabulary under
  `Commonware.LawProof`. -/
  | proofs
  /-- Lean itself and any other module. -/
  | other
  deriving BEq

/-- The layer of a module. -/
def layerOf (m : Name) : Layer :=
  if (`Commonware.Extracted).isPrefixOf m then .generated
  else if under [`Commonware.Std, `Commonware.Runtime, `Commonware.Glue] m
      || m == `Commonware.Core.Sync then .direct
  else if (`Commonware.Core).isPrefixOf m then .core
  else if under [`Commonware.Proofs, `Commonware.LawProof] m then .proofs
  else .other

/-- How a declaration counts in a report. -/
inductive Role where
  /-- An axiom or an opaque constant. -/
  | bodiless
  /-- A definition that is no instance. -/
  | function
  /-- An instance of a trait. -/
  | inst
  /-- An inductive type, a structure or a class. -/
  | type
  /-- A theorem. -/
  | theorem
  /-- A declaration Lean derives (`derived`): a constructor, a recursor, a projection, a matcher. -/
  | aux
  deriving BEq

/-- The head of the result type is a trait: a class that guarded code declares. -/
def isTraitInstance (env : Environment) (type : Expr) : Bool :=
  match type.getForallBody.getAppFn with
  | .const n _ => isClass env n && under guardedRoots (moduleOf env n)
  | _ => false

/-- The role of a declaration. An instance of a class of Lean counts as a function when it
is written directly. In generated code Lean derives it, so it is auxiliary there. -/
def roleOf (env : Environment) (c : Name) (ci : ConstantInfo) : Role :=
  match ci with
  | .axiomInfo _ | .opaqueInfo _ => .bodiless
  | .thmInfo _ => .theorem
  | .inductInfo _ => if derived env c then .aux else .type
  | .defnInfo v =>
    if derived env c then .aux
    else if !isInstanceConst env v.type then .function
    else if isTraitInstance env v.type then .inst
    else if layerOf (moduleOf env c) == .generated then .aux
    else .function
  | _ => .aux

/-- The members of a cone with the given layer and one of the given roles, sorted. -/
def members (env : Environment) (cone : NameSet) (layer : Layer) (roles : List Role) :
    Array Name :=
  (cone.toArray.filter fun c =>
    layerOf (moduleOf env c) == layer &&
      match env.find? c with
      | some ci => roles.contains (roleOf env c ci)
      | none => false).qsort (·.toString < ·.toString)

/-- Collect the tags of the uninterpreted values in a term. -/
partial def pickTags (e : Expr) : StateM (Std.HashSet Expr × Std.HashSet String) Unit := do
  if (← get).1.contains e then return
  modify fun s => (s.1.insert e, s.2)
  match e with
  | .app f a =>
    if let .lit (.strVal tag) := a then
      if f.getAppFn.isConstOf pickName then modify fun s => (s.1, s.2.insert tag)
    pickTags f
    pickTags a
  | .lam _ d b _ | .forallE _ d b _ => pickTags d; pickTags b
  | .letE _ t v b _ => pickTags t; pickTags v; pickTags b
  | .mdata _ b | .proj _ _ b => pickTags b
  | _ => pure ()

/-- The tags of the uninterpreted values that the members of a cone mention. -/
def coneTags (env : Environment) (cone : NameSet) (proofs : Bool) : Array String := Id.run do
  let mut st : Std.HashSet Expr × Std.HashSet String := ({}, {})
  for c in cone do
    let some ci := env.find? c | continue
    unless (refs ci proofs).contains pickName do continue
    let value := match ci with
      | .defnInfo v => some v.value
      | .thmInfo v => if proofs then some v.value else none
      | _ => none
    for e in [some ci.type, value].filterMap id do
      st := ((pickTags e).run st).2
  return st.2.toArray.qsort (· < ·)

/-! ## Text -/

/-- Lines of at most 100 characters that hold the names, separated by commas. -/
def wrap (indent : Nat) (names : Array String) : Array String := Id.run do
  let pad := "".pushn ' ' indent
  let mut lines := #[]
  let mut cur := pad
  for n in names do
    if cur.length == indent then cur := cur ++ n
    else if cur.length + n.length + 3 ≤ 100 then cur := cur ++ ", " ++ n
    else
      lines := lines.push (cur ++ ",")
      cur := pad ++ n
  if cur.length > indent then lines := lines.push cur
  return lines

/-- A title with names: one line when it fits, else the names on lines of their own. -/
def titled (indent : Nat) (title : String) (names : Array String) : Array String :=
  let pad := "".pushn ' ' indent
  let one := pad ++ title ++ " " ++ ", ".intercalate names.toList
  if one.length ≤ 100 then #[one] else #[pad ++ title] ++ wrap (indent + 2) names

/-- The longest namespace that holds every one of the names. -/
def commonNamespace (names : Array Name) : Name :=
  let common (a b : List Name) : List Name :=
    ((a.zip b).takeWhile fun (x, y) => x == y).map (·.1)
  match (names.map (·.getPrefix.components)).toList with
  | [] => .anonymous
  | p :: ps => (ps.foldl common p).foldl (· ++ ·) .anonymous

/-- Names grouped by the module that declares them. A group of several names is printed
inside the namespace that its names share. -/
def byModule (env : Environment) (indent : Nat) (names : Array Name) : Array String := Id.run do
  let mut groups : Std.HashMap Name (Array Name) := {}
  for c in names do
    let m := moduleOf env c
    groups := groups.insert m ((groups.getD m #[]).push (privateToUserName c))
  let mut out := #[]
  for (m, cs) in groups.toArray.qsort (·.1.toString < ·.1.toString) do
    let ns := if cs.size < 2 then .anonymous else commonNamespace cs
    let title := if ns.isAnonymous then s!"{m} ({cs.size}):" else s!"{m} ({cs.size}), in {ns}:"
    out := out ++ titled indent title (cs.map fun c => toString (c.replacePrefix ns .anonymous))
  return out

/-- The number of names in each module, as names for `wrap`. -/
def countByModule (env : Environment) (names : Array Name) : Array String :=
  let groups : Std.HashMap Name Nat :=
    names.foldl (fun g c => g.insert (moduleOf env c) (g.getD (moduleOf env c) 0 + 1)) {}
  (groups.toArray.map fun (m, n) => s!"{m} {n}").qsort (· < ·)

/-- The Rust path of a generated function, derived from its Lean name by the rule of
DESIGN.md section 4.2 read backwards. -/
def rustPath (c : Name) : String :=
  let part (n : Name) : String :=
    let s := match n with
      | .str _ s => s
      | .num _ k => toString k
      | .anonymous => ""
    let s := if s.endsWith "'" then String.ofList s.toList.dropLast else s
    let digits := s.toList.drop "closure_".length
    if s.startsWith "closure_" && !digits.isEmpty && digits.all Char.isDigit then
      "{closure#" ++ String.ofList digits ++ "}"
    else s
  "::".intercalate (c.components.map part)

/-- The head of an instance in the form of `instances.txt` of the extractor: the class and
its arguments, with `_` for a parameter. -/
partial def headText (type : Expr) : String :=
  let rec arg (e : Expr) : String :=
    match e.consumeMData with
    | .const n _ => toString n
    | e@(.app ..) =>
      "(" ++ " ".intercalate (arg e.getAppFn :: e.getAppArgs.toList.map arg) ++ ")"
    | _ => "_"
  let body := type.getForallBody
  " ".intercalate (arg body.getAppFn :: body.getAppArgs.toList.map arg)

/-- The lines for one cone: what has no body, what is written directly, the rest of
`Commonware.Core` and the generated code. -/
def coneLines (env : Environment) (cone : NameSet) (proofs : Bool) : Array String := Id.run do
  let bodiless := (cone.toArray.filter fun c =>
    match env.find? c with
    | some ci => roleOf env c ci == .bodiless
    | none => false).qsort (·.toString < ·.toString)
  let tags := coneTags env cone proofs
  let direct := members env cone .direct [.function, .inst, .type]
  let core := members env cone .core [.function, .inst, .type]
  let gen (role : Role) := (members env cone .generated [role]).size
  let mut out := #[s!"  no body: {bodiless.size} axioms and opaque constants"]
  out := out ++ byModule env 4 bodiless
  unless tags.isEmpty do
    out := out.push s!"  uninterpreted values of generated instances, by tag: {tags.size}"
    out := out ++ wrap 4 (tags.map fun t => s!"\"{t}\"")
  out := out.push s!"  written directly: {direct.size} definitions and types"
  out := out ++ byModule env 4 direct
  out := out.push s!"  rest of Commonware.Core: {core.size} definitions and types"
  out := out ++ wrap 4 (countByModule env core)
  out := out.push
    s!"  generated: functions {gen .function}, instances {gen .inst}, types {gen .type}"
  return out

/-! ## Atomic orderings weaker than SeqCst -/

/-- The orderings other than SeqCst, as the environment declares them: the constructors of
`core::sync::atomic::Ordering`, which a crate without the weak switch passes to an access on a
cell, and of `Commonware.Weak.Ord`, which a crate with it passes to the weak memory. -/
def weakOrderings (env : Environment) : List Name :=
  let ctors (t sc : Name) : List Name := match env.find? t with
    | some (.inductInfo v) => v.ctors.filter (· != sc)
    | _ => []
  ctors `core.sync.atomic.Ordering `core.sync.atomic.Ordering.SeqCst ++
    ctors `Commonware.Weak.Ord `Commonware.Weak.Ord.sc

/-- The term is one of the weak orderings. -/
def isWeakOrdering (weak : List Name) (e : Expr) : Bool :=
  e.isConst && weak.contains e.constName!

/-- The accesses of a term with a weak ordering, in the order of the term: the operation that
receives the ordering and the ordering. A local bound to an ordering is substituted first, so
an ordering that generated code names in a `let` still meets its operation. An ordering that
reaches no application is listed with the anonymous name. -/
partial def weakAccesses (weak : List Name) (e : Expr) : Array (Name × Name) :=
  match e with
  | .letE _ t v b _ =>
    if isWeakOrdering weak v then weakAccesses weak (b.instantiate1 v)
    else weakAccesses weak t ++ weakAccesses weak v ++ weakAccesses weak b
  | .app .. =>
    let fn := e.getAppFn
    if fn.isLambda then weakAccesses weak e.headBeta else
    let args := e.getAppArgs
    let op := if fn.isConst then fn.constName! else .anonymous
    let here := args.filterMap fun a =>
      if isWeakOrdering weak a then some (op, a.constName!) else none
    args.foldl (init := weakAccesses weak fn ++ here) fun acc a =>
      if isWeakOrdering weak a then acc else acc ++ weakAccesses weak a
  | .const n _ => if weak.contains n then #[(.anonymous, n)] else #[]
  | .lam _ d b _ | .forallE _ d b _ => weakAccesses weak d ++ weakAccesses weak b
  | .mdata _ b | .proj _ _ b => weakAccesses weak b
  | _ => #[]

/-- Every generated function whose body passes a weak ordering, with its accesses. -/
def weakSites (env : Environment) : Std.HashMap Name (Array (Name × Name)) := Id.run do
  let weak := weakOrderings env
  let mut out : Std.HashMap Name (Array (Name × Name)) := {}
  if weak.isEmpty then return out
  for h : i in [0:env.header.moduleNames.size] do
    unless layerOf env.header.moduleNames[i] == .generated do continue
    let some data := env.header.moduleData[i]? | continue
    for c in data.constNames do
      let some ci := env.find? c | continue
      let .defnInfo v := ci | continue
      unless roleOf env c ci == .function do continue
      unless (v.value.find? (isWeakOrdering weak)).isSome do continue
      out := out.insert c (weakAccesses weak v.value)
  return out

/-- The site runs its accesses on the weak memory: it calls the operations of
Core/WeakSync.lean, not those of a cell. -/
def onWeakMemory (accesses : Array (Name × Name)) : Bool :=
  accesses.any (·.1.getPrefix == `Commonware.Sync.Weak)

/-- A theorem of the weak semantics: a theorem of a module `Commonware.Core.Weak*`. -/
def isWeakRule (env : Environment) (c : Name) : Bool :=
  (moduleOf env c).toString.startsWith "Commonware.Core.Weak" &&
    match env.find? c with
    | some (.thmInfo _) => true
    | _ => false

/-- The theorems that cover each site on the weak memory, by what Lean records: the statement
names the function of the site and the proof uses a theorem of the weak semantics. -/
def weakCover (env : Environment) (weak : Std.HashMap Name (Array (Name × Name))) :
    Std.HashMap Name (Array Name) := Id.run do
  let sites := weak.fold (init := ({} : NameSet)) fun s c acc =>
    if onWeakMemory acc then s.insert c else s
  if sites.isEmpty then return ({} : Std.HashMap Name (Array Name))
  env.constants.fold (init := ({} : Std.HashMap Name (Array Name))) fun out n ci =>
    match ci with
    | .thmInfo v =>
      let named := v.type.getUsedConstants.filter sites.contains
      if named.isEmpty || !(v.value.getUsedConstants.any (isWeakRule env)) then out
      else named.foldl (fun o s => o.insert s ((o.getD s #[]).push n)) out
    | _ => out

/-- The accesses of one site as printed: operation and ordering, without the namespace. -/
def weakText (accesses : Array (Name × Name)) : String :=
  let short (n : Name) :=
    ((n.replacePrefix `core.sync.atomic .anonymous).replacePrefix `Commonware.Sync
      .anonymous).toString
  ", ".intercalate (accesses.map fun (op, o) =>
    s!"{if op.isAnonymous then "no operation" else short op} {o.componentsRev.head!}").toList

/-! ## Bundles of a statement -/

/-- What every report of one command reads. -/
structure Ctx where
  env : Environment
  marked : NameSet
  follow : NameSet
  allowed : Array Allowed
  pending : Array Pending
  instances : Array Instance
  /-- The pending items of the guard over the whole tree: a bundle and a mention. -/
  items : Array (Name × Hit) := #[]
  /-- Constants occurring in hypotheses of proof theorems, from the guard walk. -/
  inHyps : NameSet := {}
  /-- The generated functions that access an atomic with a weak ordering (`weakSites`). -/
  weak : Std.HashMap Name (Array (Name × Name)) := {}
  /-- The theorems that cover each of them on the weak memory (`weakCover`). -/
  cover : Std.HashMap Name (Array Name) := {}

/-- How the lists of the guard judge a mention with a body. -/
inductive Verdict where
  | exception
  | pending
  | unlisted
  deriving BEq

/-- The verdict of the lists of the guard, in the order of the guard. -/
def Ctx.verdict (ctx : Ctx) (bundle : Name) (h : Hit) : Verdict :=
  if ctx.allowed.any fun a =>
      (a.bundle.isAnonymous || a.bundle == bundle) && a.const == h.const then .exception
  else if ctx.pending.any fun p => p.bundle == bundle && p.const == h.const then .pending
  else .unlisted

/-- The context of a command. It runs the walk of the guard over the whole tree once. -/
def mkCtx (env : Environment) : Ctx :=
  let (marked, follow) := guardSets env
  let ctx : Ctx := {
    env, marked, follow, allowed := allowedExt.getState env,
    pending := pendingExt.getState env, instances := instanceExt.getState env }
  let col := collect env marked follow
  let items : Std.HashSet (Name × Hit) :=
    col.findings.fold (init := {}) fun s f =>
      if f.hit.kind == .bodied && ctx.verdict f.bundle f.hit == .pending then
        s.insert (f.bundle, f.hit)
      else s
  let weak := weakSites env
  { ctx with items := items.toArray, inHyps := col.inHyps, weak, cover := weakCover env weak }

/-- The theorems that cover a site, sorted. None for a site whose accesses run as SeqCst steps
on cells, or on the weak memory with no proof that uses the weak semantics there. -/
def Ctx.coveredBy (ctx : Ctx) (site : Name) : Array Name :=
  ((ctx.cover.getD site #[]).qsort (·.toString < ·.toString))

/-- The bundles that a theorem or definition takes in its hypotheses, sorted. -/
def Ctx.takes (ctx : Ctx) (c : Name) : Array Name :=
  match ctx.env.find? c with
  | some ci => (statementUses ctx.env ctx.marked ctx.follow ci.type).1.toArray.map (·.1)
      |>.qsort (·.toString < ·.toString)
  | none => #[]

/-- The bundle has a real instance, and each bundle that this instance takes has one in
turn. The chain may not come back to a bundle it started from. -/
partial def Ctx.grounded (ctx : Ctx) (bundle : Name) (above : List Name := []) : Bool :=
  !above.contains bundle && ctx.instances.any fun i =>
    i.bundle == bundle && i.kind == .real &&
      (ctx.takes i.builder).all (ctx.grounded · (bundle :: above))

/-- A flag of one report. -/
structure Flag where
  kind : String
  /-- The bundle that the flag is about, if any. -/
  subject : String := ""
  names : Array String := #[]

/-- A mention as printed, with a mark for a trait method. -/
def hitText (h : Hit) : String :=
  h.text ++ match h.kind with
    | .method => " [method]"
    | .uninterpreted => " [uninterpreted]"
    | _ => ""

/-- The mentions of one bundle, sorted. -/
def sortedHits (hits : Std.HashSet Hit) : Array Hit :=
  hits.toArray.qsort (hitText · < hitText ·)

/-- The lines and the flags for one hypothesis bundle of a statement. -/
def bundleBlock (ctx : Ctx) (bundle : Name) (hits : Std.HashSet Hit) :
    Array String × Array Flag := Id.run do
  let sorted := sortedHits hits
  let judged (v : Verdict) :=
    sorted.filter fun h => h.kind == .bodied && ctx.verdict bundle h == v
  let free := sorted.filter (·.kind != .bodied)
  let pend := judged .pending
  let unlisted := judged .unlisted
  let block (title : String) (hs : Array Hit) : Array String :=
    if hs.isEmpty then #[] else titled 4 title (hs.map hitText)
  let mut lines := #[s!"  {bundle}"] ++ block "assumes, no body:" free ++
    block "assumes, body, pending:" pend ++ block "assumes, body, unlisted:" unlisted ++
    block "premise about a value:" (judged .exception)
  if sorted.isEmpty then lines := lines.push "    mentions no guarded code at this use"
  let mut flags : Array Flag := #[]
  unless pend.isEmpty do
    flags := flags.push ⟨"pending, taken", toString bundle, pend.map hitText⟩
  unless unlisted.isEmpty do
    flags := flags.push ⟨"unlisted", toString bundle, unlisted.map hitText⟩
  -- The instances. A real one has to mention the code with a body of this use, and the
  -- bundles that it takes have to have real instances in turn.
  let needs := pend ++ unlisted
  let insts := ctx.instances.filter (·.bundle == bundle)
  let mut real := false
  let mut conditional := false
  for i in insts do
    let some ci := ctx.env.find? i.builder | continue
    let has := (statementUses ctx.env ctx.marked ctx.follow ci.type).2.getD bundle {}
    let missing := if i.kind == .real then
        needs.filter fun h => !has.any fun g => g.const == h.const && g.inst == h.inst
      else #[]
    let takes := ctx.takes i.builder
    let unmet := if i.kind == .real then takes.filter (!ctx.grounded · [bundle]) else #[]
    let kind := match i.kind with
      | .standIn => "stand-in"
      | .real => if missing.isEmpty then "real" else "real at other code"
    if i.kind == .real && missing.isEmpty then
      if unmet.isEmpty then real := true else conditional := true
    lines := lines.push s!"    instance, {kind}: {i.builder}"
    unless i.note.isEmpty do lines := lines.push s!"      {i.note}"
    unless takes.isEmpty do lines := lines ++ titled 6 "it takes:" (takes.map toString)
    unless unmet.isEmpty do
      lines := lines ++ titled 6 "of these without a real instance:" (unmet.map toString)
    unless missing.isEmpty do
      lines := lines ++ titled 6 "it does not mention:" (missing.map hitText)
  if insts.isEmpty then
    lines := lines.push "    no instance"
    flags := flags.push { kind := "no instance", subject := toString bundle }
  else if !real && conditional then
    flags := flags.push { kind := "conditional only", subject := toString bundle }
  else unless real do
    flags := flags.push { kind := "stand-in only", subject := toString bundle }
  return (lines, flags)

/-! ## The report -/

/-- The report of one theorem or definition: its lines and its flags. -/
def report (ctx : Ctx) (name : Name) : CommandElabM (Array String × Array Flag) := do
  let env := ctx.env
  let ci ← getConstInfo name
  let (kind, value) ← match ci with
    | .thmInfo v => pure ("theorem", v.value)
    | .defnInfo v => pure ("definition", v.value)
    | _ => throwError "trust report: {name} is no theorem and no definition"

  -- The cones. The surface stops at code that is no proof code and no generated instance.
  let roots := ci.type.getUsedConstants
  let opensSurface (c : Name) := under proofRoots (moduleOf env c) ||
    (layerOf (moduleOf env c) == .generated &&
      (env.find? c).map (roleOf env c) == some Role.inst)
  let surface := closure env false opensSurface roots
  let stmt := closure env false (fun _ => true) roots
  let full := closure env true (fun _ => true) (roots ++ value.getUsedConstants)
  let proofOnly : NameSet :=
    full.foldl (fun s c => if stmt.contains c || c == name then s else s.insert c) {}
  let mut flags : Array Flag := #[]
  let mut lines := #[s!"{kind}, {← location name}", "", "STATEMENT"]

  -- The generated definitions that the statement mentions.
  let fns := members env surface .generated [.function]
  let insts := members env surface .generated [.inst]
  lines := lines.push
    s!"generated definitions in the statement: functions {fns.size}, instances {insts.size}"
  for f in fns do
    lines := lines ++ #[s!"  {f}", s!"    Rust: {rustPath f}"]
  for i in insts do
    let head := ((env.find? i).map (headText ·.type)).getD ""
    lines := lines ++ #[s!"  {i}", s!"    instance {head}"]
  if fns.isEmpty && insts.isEmpty then flags := flags.push { kind := "hand-written only" }

  -- The bundles in the hypotheses and in the result.
  let (hyp, result) := statementUses env ctx.marked ctx.follow ci.type
  let sortedUses (u : Uses) := u.toArray.qsort (·.1.toString < ·.1.toString)
  lines := lines.push s!"hypothesis bundles: {hyp.size}"
  for (b, hits) in sortedUses hyp do
    let (ls, fs) := bundleBlock ctx b hits
    lines := lines ++ ls
    flags := flags ++ fs
  unless result.isEmpty do
    lines := lines.push s!"bundles in the result: {result.size}"
    flags := flags.push
      { kind := "bundle in the result", names := (sortedUses result).map (toString ·.1) }
    for (b, hits) in sortedUses result do
      lines := lines.push s!"  {b}"
      unless hits.isEmpty do
        lines := lines ++ titled 4 "mentions:" ((sortedHits hits).map hitText)

  -- The proof code that the statement unfolds, and the two cones.
  let spec := members env stmt .proofs [.function, .inst, .type]
  lines := lines.push s!"proof code that the statement unfolds: {spec.size} definitions and types"
  lines := lines ++ byModule env 2 spec
  lines := lines.push "cone of the statement:" ++ coneLines env stmt false
  lines := lines ++ #["", "PROOF ONLY"] ++ coneLines env proofOnly true

  -- Pending items of the guard in the cone whose bundle the statement does not take.
  let loose := ctx.items.filter fun (b, h) =>
    full.contains h.const && h.inst.all full.contains && !(hyp.getD b {}).contains h
  let names := sortDedup (loose.map (hitText ·.2))
  lines := lines ++ #["", s!"PENDING IN THE CONE, BUNDLE NOT TAKEN: {names.size}"] ++ wrap 2 names
  unless names.isEmpty do
    flags := flags.push
      { kind := "pending, in the cone", subject := s!"items: {names.size}, see the report" }

  -- Generated code in the cone that accesses an atomic with a weak ordering. A site on the
  -- weak memory that a theorem covers raises no flag.
  let weakIn := (full.toArray.filter ctx.weak.contains).qsort (·.toString < ·.toString)
  unless weakIn.isEmpty do
    lines := lines ++ #["", s!"WEAK ATOMIC ORDERINGS IN THE CONE: {weakIn.size}"] ++
      weakIn.map fun c =>
        let shownBy := ctx.coveredBy c
        let how := if !onWeakMemory (ctx.weak.getD c #[]) then "one SeqCst step on a cell"
          else if shownBy.isEmpty then "on the weak memory, covered by no theorem"
          else s!"on the weak memory, covered by {", ".intercalate (shownBy.map toString).toList}"
        s!"  {rustPath c}: {weakText (ctx.weak.getD c #[])}; {how}"
    let open_ := weakIn.filter (ctx.coveredBy · |>.isEmpty)
    unless open_.isEmpty do
      flags := flags.push ⟨"weak atomic ordering", "", open_.map rustPath⟩

  -- The axioms.
  let axioms ← collectAxioms name
  lines := lines ++ #["", "AXIOMS: " ++ ", ".intercalate (axioms.map toString).toList]
  let extra := axioms.filter (!Commonware.SorryGuard.standardAxioms.contains ·)
  unless extra.isEmpty do flags := flags.push ⟨"axiom", "", extra.map toString⟩
  return (lines, flags)

/-- A flag as printed under the name of its theorem. -/
def Flag.lines (f : Flag) : Array String :=
  if f.names.isEmpty then (if f.subject.isEmpty then #[] else #[s!"    {f.subject}"])
  else if f.subject.isEmpty then wrap 4 f.names
  else titled 4 s!"{f.subject}:" f.names

/-- The kinds of flags in the order of the report, each with what it means. -/
def flagKinds : List (String × Array String) := [
  ("hand-written only", #[
    "The statement mentions no generated definition. It is a statement about Lean that is",
    "written directly."]),
  ("stand-in only", #[
    "A hypothesis bundle has instances, none of them real for this use. They show that the",
    "bundle is consistent, not that the code meets it."]),
  ("conditional only", #[
    "A hypothesis bundle has real instances for this use. Each of them takes a bundle that has",
    "no real instance in turn."]),
  ("no instance", #["A hypothesis bundle has no known instance."]),
  ("pending, taken", #[
    "The statement takes a bundle at code that has a body. The fact is an assumption about",
    "that code until it is a theorem."]),
  ("pending, in the cone", #[
    "The cone has code with a body about which a bundle assumes facts. The statement does not",
    "take that bundle at that code, so this is no assumption of the statement."]),
  ("bundle in the result", #[
    "A bundle occurs after the hypotheses: as what the theorem proves, or as a premise that is",
    "nested in its result. The report does not tell the two apart. Read the statement."]),
  ("unlisted", #[
    "A hypothesis bundle mentions code with a body that no list of the guard covers."]),
  ("weak atomic ordering", #[
    "The cone has generated code that accesses an atomic with an ordering other than SeqCst,",
    "and no theorem covers it: the model runs the access as one SeqCst step on a cell, or on",
    "the weak memory where no proof that names the site uses the weak semantics. TRUST.md",
    "lists each such site with what is assumed of it."]),
  ("axiom", #["An axiom other than propext, Classical.choice and Quot.sound."])]

/-- The key of a report. -/
def key : Array String := #[
  "STATEMENT is what the claim means: the type of the theorem. PROOF ONLY is what the proof",
  "uses and the statement does not. The kernel checks the proof, so that part cannot change",
  "what the statement says.",
  "A cone lists what has no body by name, what is written directly (Commonware.Std, Runtime,",
  "Glue and Core.Sync) by module with names, and the rest of Commonware.Core and the generated",
  "code by number. A list after the words in N gives names inside the namespace N.",
  "A Rust path is derived from the Lean name by the rule of DESIGN.md section 4.2.",
  "An instance of a bundle is real or a stand-in by the word of the registry of the bundles.",
  "[method] is a trait method at an instance that is a variable. [uninterpreted] is a trait",
  "method whose field at that instance is an opaque constant.",
  "The rules are in Commonware/Core/TrustReport.lean and Commonware/Core/BundleGuard.lean."]

/-! ## Commands -/

/-- The constant that a report is asked for. A name that does not exist is an error. -/
def headlineName (id : Syntax) : CommandElabM Name := do
  unless (← getEnv).contains id.getId do
    throwErrorAt id "trust report: no constant {id.getId}. It was removed or renamed."
  return id.getId

/-- `#trust_report T` prints what the theorem or definition `T` rests on, by the rules of
`Commonware/Core/TrustReport.lean`, and its flags. -/
elab "#trust_report " id:ident : command => do
  let name ← headlineName id
  let (lines, flags) ← report (mkCtx (← getEnv)) name
  let flagLines := flags.foldl (fun acc f => acc ++ #[s!"  {f.kind}"] ++ f.lines) #[]
  let all := #[s!"# Trust report of {name}", ""] ++ key ++ #[""] ++ lines ++
    #["", s!"FLAGS: {flags.size}"] ++ flagLines
  logInfo ("\n".intercalate all.toList)

/-- One entry of `#trust_headlines`: the target, the owner and the theorem. -/
syntax headlineEntry := str str ident

/--
`#trust_headlines "file" "target" "owner" T ..` prints the flags of every listed theorem and
then the report of each. A name that does not exist is an error. The file, relative to the
package directory, holds the same text. The command warns when the file differs.
-/
elab "#trust_headlines " path:str entries:headlineEntry+ : command => do
  let env ← getEnv
  let ctx := mkCtx env
  let mut index := #[]
  let mut lastTitle := ""
  let mut reports := #[]
  let mut flags : Array (Name × Flag) := #[]
  for entry in entries do
    let `(headlineEntry| $target:str $owner:str $id:ident) := entry | throwUnsupportedSyntax
    let name ← headlineName id
    let (lines, fs) ← withRef id (report ctx name)
    let title := s!"  {target.getString}, {owner.getString}"
    unless lastTitle == title do index := index.push title
    lastTitle := title
    index := index.push s!"    {name}"
    reports := reports ++ #["", s!"## {name}", "",
      s!"Target: {target.getString}. Owner: {owner.getString}.", "", "```text"] ++ lines ++
      #["```"]
    flags := flags ++ fs.map (name, ·)

  -- The flags, by kind and then by theorem in the order of the list.
  let mut flagLines := #[]
  for (kind, meaning) in flagKinds do
    let mine := flags.filter (·.2.kind == kind)
    let names := mine.foldl (fun acc f => if acc.contains f.1 then acc else acc.push f.1) #[]
    flagLines := flagLines ++ #["", s!"## {kind}: {names.size} of {entries.size}", ""] ++ meaning
    unless names.isEmpty do
      flagLines := flagLines ++ #["", "```text"]
      for n in names do
        flagLines := flagLines.push s!"  {n}"
        for f in mine.filter (·.1 == n) do
          flagLines := flagLines ++ f.2.lines
      flagLines := flagLines.push "```"

  -- The text. Its first line says how the file is written.
  let file := env.mainModule.toString.replace "." "/" ++ ".lean"
  let regenerate := s!"lake build {env.mainModule} | sed -n -e 's/^info: [^ ]* //' " ++
    s!"-e '/^Generated by #trust_headlines/,/^# End of the report/p' > {path.getString}"
  let all := #[s!"Generated by #trust_headlines in {file}. Do not edit. To regenerate, run " ++
      s!"in the package directory: {regenerate}",
    "", "# Headline theorems: what each one rests on", ""] ++ key ++
    #["", "# Flags"] ++ flagLines ++ #["", "# Headlines", "", "```text"] ++ index ++
    #["```", "", "# Reports"] ++ reports ++ #["", "# End of the report"]
  let text := "\n".intercalate all.toList
  logInfo text
  let onDisk ← try some <$> IO.FS.readFile path.getString catch _ => pure none
  unless onDisk == some (text ++ "\n") do
    logWarning m!"trust report: {path.getString} differs from the report of this command. \
      The file is stale, was edited or is missing. To regenerate it, run in the package \
      directory:\n  {regenerate}\nThe comparison runs when this module is built."

end Commonware.TrustReport
