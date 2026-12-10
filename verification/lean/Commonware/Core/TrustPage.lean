import Commonware.Core.RestsOn
import Commonware.Core.DepCode
import Commonware.Core.PremiseCheck
import Commonware.Core.StatusPage

/-!
# Headline page and trust base

`#headlines` writes three reports of the listed theorems and a part of the README. The
build fails when a file on disk differs from what the command computes.

```text
 ../HEADLINES.md        one page: for each headline the statement as printed, how its post
                        treats each outcome, its premises, what it rests on
                        (Core/RestsOn.lean) and its flags. A headline is a statement over the
                        public functions (Proofs/Interface) or about the storage model
                        (headlineRoots)
 ../LEMMAS.md           the same for every other listed theorem: an internal lemma, with the
                        interface statements whose proofs use it
 ../HEADLINES-CONES.md  the full report of #trust_report for each listed theorem
 ../TRUST.md            every declaration written directly that a headline cone reaches, by
                        group, a table of what each headline rests on, the world premises of
                        each headline, the pending items of the guard and the adequacy list
 ../README.md           the lines between its two markers (readmeMarkers): what the
                        headlines show and rest on, counted
 statusExt              an entry for each listed theorem, from which #status_page
                        (Core/StatusRender.lean) writes ../STATUS.md
```

To write the files, run `verification/lean/reports.sh`. It sets
`COMMONWARE_WRITE_REPORTS`, under which the commands write their files instead of
comparing them.

## Outcomes

The post is read from the conclusion. `wp m Q w`, `wpv V m Q w` and `M.Always m V w` are
found through conjunctions, quantifiers and definitions of proof code. Each field of `Q` is
judged after reduction:

```text
 never                 the field reduces to False: the outcome cannot happen
 any                   the field reduces to True: the outcome may happen and nothing is said
 world unchanged only  the field says only w' = w after dropping vacuous clauses
 stated                anything else
```

A post whose divergence field is not False is partial: a run that does not terminate meets
it. For a result of type `Result T E` the Ok and Err cases are judged apart.

## Groups of the trust base

Declarations are grouped by the module that owns them and the crate they model:

```text
 a   meaning of Rust          Commonware.Core
 b   models of core, alloc,   Commonware.Std std modules and core/alloc/std items or instances
     std
 c   models of other crates   Commonware.Std third-party modules (Bytes, CrcFast, RuntimeItems,
                              Hex, Futures, AsyncDeps) and third-party items or instances
 d   Commonware's own code    commonware_ items without generated bodies
 d2  runtime plumbing         Commonware.Std.Handle, HandleLaws and plumbingRoots items
 e   storage and crash model  Commonware.Runtime
 f   Glue instances           Commonware.Glue: generated traits mapped to the model
```
-/

namespace Commonware.TrustReport

open Lean Meta Elab Command Commonware.BundleGuard

/-! ## Outcomes -/

/-- Classification of one post-condition proposition. -/
inductive PropOutcome where
  | never
  | any
  | worldEq
  | stated
  deriving BEq

/-- Text rendered for one `PropOutcome`. -/
def PropOutcome.text : PropOutcome → String
  | .never => "never"
  | .any => "any"
  | .worldEq => "world unchanged only"
  | .stated => "stated"

/-- True when `lhs` and `rhs` are headed by distinct constructors of the same inductive type. -/
def isCtorContra (lhs rhs : Expr) : MetaM Bool := do
  let lhs ← whnfR lhs
  let rhs ← whnfR rhs
  let (.const c1 _, .const c2 _) := (lhs.getAppFn, rhs.getAppFn) | return false
  if c1 == c2 then return false
  let env ← getEnv
  match env.find? c1, env.find? c2 with
  | some (.ctorInfo i1), some (.ctorInfo i2) => return i1.induct == i2.induct
  | _, _ => return false

/-- True when `lhs = rhs` asserts that the result world `w'` equals the starting world `w`. -/
def isWorldEq (w? w'? : Option Expr) (lhs rhs : Expr) : MetaM Bool := do
  let (some w, some w') := (w?, w'?) | return false
  let lhs ← whnfR lhs
  let rhs ← whnfR rhs
  if lhs == w' then
    if rhs == w then return true
    withTransparency .reducible (withNewMCtxDepth (isDefEq rhs w))
  else if rhs == w' then
    if lhs == w then return true
    withTransparency .reducible (withNewMCtxDepth (isDefEq lhs w))
  else return false

/-- Combine two conjunct outcomes. -/
def combineAnd : PropOutcome → PropOutcome → PropOutcome
  | .never, _ | _, .never => .never
  | .any, x | x, .any => x
  | .worldEq, .worldEq => .worldEq
  | _, _ => .stated

/-- Combine two disjunct outcomes. -/
def combineOr : PropOutcome → PropOutcome → PropOutcome
  | .any, _ | _, .any => .any
  | .never, x | x, .never => x
  | .worldEq, .worldEq => .worldEq
  | _, _ => .stated

/-- Classify a proposition after reduction, recognizing vacuous clauses and `w' = w`. -/
partial def classifyProp (w? w'? : Option Expr) (p : Expr) (fuel : Nat := 6)
    (top : Bool := true) : MetaM PropOutcome := do
  if fuel == 0 then return .stated
  let p ← whnfR (← instantiateMVars p)
  if p.isConstOf ``False then return .never
  if p.isConstOf ``True then return .any
  let p ←
    if !top || p.isAppOfArity ``And 2 || p.isAppOfArity ``Or 2 || p.isAppOfArity ``Exists 2 ||
        p.isAppOfArity ``Eq 3 || p.isForall then
      pure p
    else
      whnf p
  if p.isConstOf ``False then return .never
  if p.isConstOf ``True then return .any
  if p.isAppOfArity ``Eq 3 then
    let lhs := p.getArg! 1
    let rhs := p.getArg! 2
    if ← isCtorContra lhs rhs then return .never
    if ← isWorldEq w? w'? lhs rhs then return .worldEq
    return .stated
  if p.isAppOfArity ``And 2 then
    let a ← classifyProp w? w'? (p.getArg! 0) (fuel - 1) false
    if a == .never then return .never
    let b ← classifyProp w? w'? (p.getArg! 1) (fuel - 1) false
    return combineAnd a b
  if p.isAppOfArity ``Or 2 then
    let a ← classifyProp w? w'? (p.getArg! 0) (fuel - 1) false
    if a == .any then return .any
    let b ← classifyProp w? w'? (p.getArg! 1) (fuel - 1) false
    return combineOr a b
  if p.isAppOfArity ``Exists 2 then
    let pred ← whnfR (p.getArg! 1)
    if let .lam n t b bi := pred then
      let r ← withLocalDecl n bi t fun x => classifyProp w? w'? (b.instantiate1 x) (fuel - 1) false
      return if r == .never then .never else .stated
    return .stated
  if let .forallE n d b bi := p then
    if ← isProp d then
      let dom ← classifyProp none none d (fuel - 1) false
      if dom == .never then return .any
      let body ← withLocalDecl n bi d fun x =>
        classifyProp w? w'? (b.instantiate1 x) (fuel - 1) false
      if body == .any then return .any
      if dom == .any then return body
      return .stated
    else
      let body ← withLocalDecl n bi d fun x =>
        classifyProp w? w'? (b.instantiate1 x) (fuel - 1) false
      return if body == .any then .any else .stated
  return .stated

/-- How a post treats one proposition. -/
def judgeProp (p : Expr) (w? w'? : Option Expr := none) : MetaM String :=
  return (← classifyProp w? w'? p).text

/-- How a post treats a field that takes arguments: applied to fresh variables. -/
def judgeField (f : Expr) (w? : Option Expr := none) : MetaM String := do
  forallTelescope (← inferType f) fun xs _ => do
    let mut w'? : Option Expr := none
    for x in xs do
      if (← whnfR (← inferType x)).isConstOf `World then
        w'? := some x
    judgeProp (mkAppN f xs).headBeta w? w'?

/-- The Ok and Err cases of the field `ok` of a post over `Result T E`, else one case. -/
def judgeOk (alpha ok : Expr) (w? : Option Expr := none) : MetaM (Array (String × String)) := do
  let alpha ← whnfR alpha
  if alpha.getAppFn.isConstOf `core.result.Result && alpha.getAppNumArgs == 2 then
    let t := alpha.getArg! 0
    let e := alpha.getArg! 1
    let us := alpha.getAppFn.constLevels!
    let okC := mkAppN (mkConst `core.result.Result.Ok us) #[t, e]
    let errC := mkAppN (mkConst `core.result.Result.Err us) #[t, e]
    let one (name : String) (ctor : Expr) (ty : Expr) : MetaM (String × String) :=
      withLocalDeclD `x ty fun x => do
        let f := mkApp ok (mkApp ctor x)
        return (name, ← judgeField f w?)
    return #[← one "Ok" okC t, ← one "Err" errC e]
  return #[("return", ← judgeField ok w?)]

/-- What a conclusion says about the outcomes of a computation: one line for each judgment
found. -/
partial def readPosts (e : Expr) (fuel : Nat := 12) : MetaM (Array String) := do
  let e := (← instantiateMVars e).consumeMData
  if fuel == 0 then return #[]
  if e.isForall then
    return ← forallTelescope e fun _ b => readPosts b (fuel - 1)
  let f := e.getAppFn
  let args := e.getAppArgs
  let post (Q : Expr) (alpha : Expr) (w? : Option Expr) : MetaM (Array String) := do
    let Q ← whnf Q
    unless Q.getAppFn.isConstOf `Commonware.Post.mk && Q.getAppNumArgs == 5 do
      return #["post not read"]
    let oks ← judgeOk alpha (Q.getArg! 1) w?
    let panic ← judgeProp (Q.getArg! 2)
    let crash ← judgeField (Q.getArg! 3) w?
    let div ← judgeProp (Q.getArg! 4)
    let okText := ", ".intercalate (oks.map fun (n, j) => s!"{n} {j}").toList
    let kind := if div == "never" then "total" else "partial"
    return #[s!"{okText}, panic {panic}, crash {crash}, divergence {div} ({kind})"]
  match f with
  | .const `Commonware.wp _ =>
    if args.size == 4 then
      return (← post args[2]! args[0]! (some args[3]!)).map ("terminal: " ++ ·)
  | .const `Commonware.wpv _ =>
    if args.size == 5 then
      return #["every visited world: stated"] ++
        (← post args[3]! args[0]! (some args[4]!)).map ("terminal: " ++ ·)
  | .const `M.Always _ =>
    if args.size == 4 then return #["every visited world: stated", "terminal: not stated"]
  | .const ``And _ =>
    if args.size == 2 then
      return (← readPosts args[0]! (fuel - 1)) ++ (← readPosts args[1]! (fuel - 1))
  | .const ``Exists _ =>
    if args.size == 2 then
      let p ← whnfR args[1]!
      if let .lam n t b _ := p then
        return ← withLocalDeclD n t fun x => readPosts (b.instantiate1 x) (fuel - 1)
  | .const c _ =>
    if under proofRoots (moduleOf (← getEnv) c) then
      if let some e' ← unfoldDefinition? e then return ← readPosts e' (fuel - 1)
  | _ => pure ()
  return #[]

/-! ## Premises -/

/-- The hypotheses of a statement that mention a variable of type `World`. -/
def worldPremises (type : Expr) : MetaM (Array String) :=
  forallTelescope type fun xs _ => do
    let mut worlds : Array Expr := #[]
    let mut out := #[]
    for x in xs do
      let t ← inferType x
      if t.isConstOf `World then worlds := worlds.push x
      else if (← isProp t) && worlds.any (fun w => t.containsFVar w.fvarId!) then
        let n := (← x.fvarId!.getDecl).userName
        out := out.push s!"{n.eraseMacroScopes} : {← ppExpr t}"
    return out

/-- The namespaces a statement is printed in: those of the model and every namespace that
holds the declaration. -/
def printOpens (c : Name) : List Name :=
  let rec prefixes : Name → List Name
    | .anonymous => []
    | n@(.str p _) => n :: prefixes p
    | n@(.num p _) => n :: prefixes p
  [`Commonware, `Commonware.Runtime, `Commonware.Proofs] ++ prefixes c.getPrefix

/-- The hypotheses of a statement that mention a constant without a body (an axiom, an
opaque constant or an uninterpreted trait method) of the direct or generated layers,
opening marked bundles, proof-code definitions and proof-code structures. -/
def handPremises (env : Environment) (marked follow : NameSet) (type : Expr) :
    Array (Name × Array String) := Id.run do
  let mut out := #[]
  let mut t := type
  repeat
    match t with
    | .forallE n d b _ =>
      let ctx : WalkCtx := { env, marked, follow, self := .anonymous }
      let (_, s) := (visit d ctx).run {}
      let mut hits : Array String := #[]
      for h in s.hits.toArray do
        if h.kind == .bodiless || h.kind == .uninterpreted then
          hits := hits.push h.text
      let mut work := s.nested.toArray.map BundleGuard.canon
      let mut queued : Std.HashSet Expr := work.foldl (·.insert ·) {}
      let mut i := 0
      while h : i < work.size do
        let app := work[i]
        i := i + 1
        let (bhits, nested) := walkBundle env marked follow app
        for (_, bh) in bhits do
          if bh.kind == .bodiless || bh.kind == .uninterpreted then
            hits := hits.push bh.text
        for nxt in nested.map BundleGuard.canon do
          unless queued.contains nxt do
            queued := queued.insert nxt
            work := work.push nxt
      let roots := d.getUsedConstants
      for c in roots do
        if c == pickName then continue
        if [Layer.direct, .generated].contains (layerOf (moduleOf env c)) then
          if let some ci := env.find? c then
            if roleOf env c ci == .bodiless && !resultIsSort ci.type then
              hits := hits.push (toString c)
      if roots.contains pickName then
        for tag in ((pickTags d).run ({}, {})).2.2.toArray do
          hits := hits.push (toString (Name.str pickName tag))
      let cs := sortDedup hits
      unless cs.isEmpty do out := out.push (n, cs)
      t := b
    | _ => break
  return out

/-- The statement as printed in the namespaces of `printOpens`, at most 100 characters a
line. -/
def ppStatement (c : Name) : CommandElabM String := liftTermElabM do
  let opens := (printOpens c).map (OpenDecl.simple · [])
  withTheReader Core.Context (fun ctx => { ctx with openDecls := opens ++ ctx.openDecls }) do
    let f ← PrettyPrinter.ppSignature c
    return f.fmt.pretty 100

/-- The first line of the documentation of a declaration. -/
def docLine (c : Name) : CommandElabM String := do
  match ← findDocString? (← getEnv) c with
  | some d =>
    let paras : List String := (d.trimAscii.toString).splitOn "\n\n"
    let first : String := paras.headD ""
    return " ".intercalate (first.splitOn "\n" |>.map (·.trimAscii.toString))
  | none => return "(no documentation)"

/-- The one line of the pages that states the scope the owner's rule sets, with the entries
marked scope: examples of a state out of that scope, not findings. -/
def scopeLines (examples : Array Name) : Array String :=
  wrapWords 0 ("Out of scope by the owner's rule: a torn image that passes its checksum" ++
    (if examples.isEmpty then "." else
      s!" (examples, not findings: {", ".intercalate (examples.map toString).toList}).") ++
    " The statements name it once, as a scope assumption.")

/-! ## The command -/

/-- One entry: the target and the theorem, for a vacuous one the theorem that shows it, and the
witness of its premises: a theorem that exhibits, at the generated code, a case where every
premise of the entry holds, so that the entry is not vacuous. The status page prints the
witness of each headline, none needed when its statement binds nothing and states that
something exists, or none. A finding is a counterexample or a limit: it is listed apart, not as
a guarantee. Any other entry whose statement takes an assumed law (`RestsOn.laws`) is listed
apart by the command, never as a headline, until the law is a theorem. An entry of a module
outside `headlineRoots` is an internal lemma, listed on its own page. An entry marked scope is
an example of a state that the owner's rule puts out of scope (a torn image that passes its
checksum): the pages name it on the one line that states that scope, never as a finding or a
defect. No word of the entry can change either. -/
syntax headlineItem := str ident (" vacuous_by " ident)? (" witness " ident)? (&" finding")?
  (&" scope")?

/-- One item of the adequacy list: its status and its text. -/
syntax adequacyItem := " adequacy " str str

/-- The groups of the trust base, with their titles. -/
def groupTitles : List (Char × String) := [
  ('a', "(a) Meaning of Rust: Commonware.Core"),
  ('b', "(b) Models of core, alloc and std"),
  ('c', "(c) Models of third-party crates"),
  ('d', "(d) Models or declarations of Commonware's own code"),
  ('p', "(d2) Runtime plumbing modelled with the runtime boundary this phase"),
  ('e', "(e) Storage and crash model: Commonware.Runtime"),
  ('f', "(f) Glue instances: generated traits mapped to the model")]

/--
The runtime plumbing of Commonware that this phase models with the runtime boundary, like the
traits `Blob` and `Storage` (DESIGN.md section 6): the hand-written polls of `Handle`,
`Abortable` and `Shared` of `commonware_utils`. The phase that proves the runtime backends proves
them.
-/
def plumbingRoots : List Name :=
  [`commonware_runtime.utils.handle, `commonware_runtime.utils.abort,
    `commonware_utils.futures.shared]

/-- Modules under `Commonware.Std` that model Commonware's own code (group (d)). -/
def ownCodeModules : List Name := []

/-- Modules under `Commonware.Std` that model runtime plumbing (group (d2)). -/
def plumbingModules : List Name := [`Commonware.Std.Handle, `Commonware.Std.HandleLaws]

/-- The roots of the modules whose listed theorems are headlines: the statements over the
public functions of the crates and their documented behaviour, which the statement guard checks
(Proofs/Interface/StatementGuard.lean), and the storage and crash model they are stated in.
Every other listed theorem is an internal lemma, whatever its entry says. -/
def headlineRoots : List Name := [`Commonware.Proofs.Interface, `Commonware.Runtime]

/-- The fields of the structure value `e`, an application of a structure constructor, each
with its value. The fields that hold a parent structure are read through. A value of another
shape has no fields here. -/
partial def clauseArgs (env : Environment) (e : Expr) : Array (Name × Expr) := Id.run do
  let some (.ctorInfo ci) := e.getAppFn.constName?.bind env.find? | return #[]
  let some si := getStructureInfo? env ci.induct | return #[]
  let args := e.getAppArgs.extract ci.numParams e.getAppNumArgs
  let mut out := #[]
  for f in si.fieldNames, a in args do
    if (isSubobjectField? env ci.induct f).isSome then out := out ++ clauseArgs env a
    else out := out.push (ci.induct ++ f, a)
  return out

/-- The name of a clause of an interface structure and the public function it is about: the
first name its documentation quotes (`Recovery::open`), when it quotes one. -/
def clauseLabel (field : Name) : CommandElabM String := do
  let short := match field with
    | .str _ s => s
    | _ => toString field
  let some doc ← findDocString? (← getEnv) field | return short
  match doc.splitOn "`" with
  | _ :: q :: _ => return if q.isEmpty then short else s!"{short} ({q})"
  | _ => return short

/-- Modules under `Commonware.Std` that model third-party crates (group (c)). -/
def thirdPartyModules : List Name := [
  `Commonware.Std.AsyncDeps,
  `Commonware.Std.Bytes,
  `Commonware.Std.BytesMutRaw,
  `Commonware.Std.BytesRaw,
  `Commonware.Std.CrcFast,
  `Commonware.Std.Futures,
  `Commonware.Std.Hex,
  `Commonware.Std.RuntimeItems]

/-- Crate group implied by a declaration name itself when its root names a Rust crate. -/
def nameCrateGroup (env : Environment) (c : Name) : Option Char :=
  let u := privateToUserName c
  let root := u.getRoot.toString
  if plumbingRoots.any (·.isPrefixOf u) then some 'p'
  else if root.startsWith "commonware_" then some 'd'
  else if ["core", "alloc", "std"].contains root then some 'b'
  else if root != "Commonware" && !root.startsWith "inst" &&
      (layerOf (moduleOf env c) == .generated || (`Commonware.Std).isPrefixOf (moduleOf env c)) then
    some 'c'
  else none

/-- Crate group of a Lean instance from the constants in its head type. -/
def instHeadGroup (env : Environment) (ci : ConstantInfo) : Option Char :=
  let gs := ci.type.getForallBody.getUsedConstants.filterMap (nameCrateGroup env)
  if gs.contains 'p' then some 'p'
  else if gs.contains 'd' then some 'd'
  else if gs.contains 'c' then some 'c'
  else if gs.contains 'b' then some 'b'
  else none

/-- The group of a declaration of the trust base, by owning module and modelled crate. -/
def groupOf (env : Environment) (c : Name) (ci : ConstantInfo) : Option Char :=
  let m := moduleOf env c
  let role := roleOf env c ci
  if !([Role.function, .inst, .type, .bodiless].contains role) then none
  else match layerOf m with
    | .generated =>
      if role == .bodiless then some ((nameCrateGroup env c).getD 'c') else none
    | .direct | .core =>
      if ownCodeModules.contains m then some 'd'
      else if plumbingModules.contains m then some 'p'
      else if (`Commonware.Runtime).isPrefixOf m then some 'e'
      else if (`Commonware.Glue).isPrefixOf m then some 'f'
      else if (`Commonware.Std).isPrefixOf m then
        if thirdPartyModules.contains m then
          some ((nameCrateGroup env c).getD 'c')
        else
          let byName := nameCrateGroup env c
          let byHead := if isInstanceConst env ci.type then instHeadGroup env ci else none
          some ((byName.orElse fun _ => byHead).getD 'b')
      else some 'a'
    | _ => none

/-- The status words of the adequacy list. -/
def statuses : List String := ["assumed", "argued", "tested", "proved"]

/--
The rules of the extractor a reviewer must trust, for a tree without
verification/extractor/TRUSTED-RULES.md. When that file exists the page includes it instead.
-/
def extractorRulesStatic : Array String := #[
  "Each rule with what a reviewer must trust. The rest of each rule is checked: the extractor",
  "stops with a source location on input it does not support.", "",
  "```text",
  " peepholes    peephole.rs. checked_results: an overflow pair is read only through its",
  "              check. slice_lengths: the metadata of a fake raw pointer is the slice length.",
  "              enum_switches: a discriminant is read right before its switch. wrapper_calls:",
  "              clone, deref, as_ref and borrow of Arc, Rc, Box, Pin and & give the content.",
  "              array_conversions: try_from_slice with the array length. owned_claims:",
  "              OwnedBytes::claim is decided by rustc type equality of two concrete 'static",
  "              types (TypeId). explicit_drops: mem::drop is the drop. closure_arguments: a",
  "              tuple is spliced only with no write between. ticket_sources and",
  "              PURE_IN_TICKETS: each entry reads one stored reply, or computes its result",
  "              from its arguments only.",
  " drops        drops.rs. STD_QUIET: the destructor of each listed std type releases memory",
  "              and drops its type arguments, and does nothing else. The quiet_drop and",
  "              no_drop entries of targets.toml, each with its reason. drop_models: lock_api",
  "              guards follow the models of Std/Sync.",
  " capacity     exact.rs, raw.rs: one oracle draw per capacity read, one read per run of a",
  "              body.",
  " callables    the FnMut roots are checked, other callables are assumed stateless (DESIGN",
  "              4.4).",
  " raw memory   the rows of raw memory and Arc: raw_rows.rs, arcs.rs (DESIGN 4.7).",
  " unwinding    DESIGN 4.5 and the section Unwinding of this page.",
  " recursion    DESIGN 4.1 and the section Recursion of this page.",
  "```"]

/--
The extractor rules section: the generated TRUSTED-RULES.md when it exists, with its title
dropped and its headings one level down, else `extractorRulesStatic`.
-/
def extractorRules : IO (Array String) := do
  let path : System.FilePath := "../extractor/TRUSTED-RULES.md"
  unless ← path.pathExists do return extractorRulesStatic
  let lines := ((← IO.FS.readFile path).splitOn "\n").toArray
  let body := if lines.size > 0 && lines[0]!.startsWith "# " then lines.extract 1 lines.size
    else lines
  let body := body.map fun l => if l.startsWith "#" then "#" ++ l else l
  return #["From verification/extractor/TRUSTED-RULES.md."] ++
    (body.toList.reverse.dropWhile (·.isEmpty)).reverse.toArray

/--
What each generated function with a weak atomic ordering relies on where no theorem covers it:
why its results are results Rust can give there, the theorem of the weak semantics that covers
its pattern, whether the property survives load buffering, and the loom test that runs the
site. The build fails when a site of the generated code has no
entry or an entry names no site.
-/
def weakSiteNotes : List (Name × Array String × String) := [
  (`commonware_runtime.utils.buffer.paged.cache.CacheRef.next_id', #[
    "A counter that only fetch_add changes. Each fetch_add reads the last value in",
    "modification order, so every call returns a distinct id. The id publishes no other",
    "memory.",
    "Weak semantics: Commonware.Weak.Robust.rmw_ok, rmw_ub_iff and stable (Core/WeakRobust.lean)",
    "prove that an RMW of a location that only RMWs have written reads its last message, by",
    "any task with any ordering but SeqCst (undefined in the weak mode), and that only a store",
    "or a non-atomic write ends that.",
    "Load buffering (an argument, not a theorem): every C++ RMW reads the write right before",
    "its own in modification order ([atomics.order] p11) in every execution, load buffering",
    "or not. Distinct ids need only that, so the property survives load buffering.",
    "Premise World.WeakCounter: CacheRef::new is generated and makes this counter with",
    "Atomic::new(0) on the weak memory: the counter of the CacheRef it returns is a weak",
    "counter that holds 0 (PagedNewCache.wp_cacheRef_new). A theorem that runs next_id' with a",
    "known result takes w.WeakCounter of its starting world as a premise, like any premise",
    "about the starting world. Where each headline below carries it is read from its",
    "statement as Lean records it.",
    "RmwOnly, the premise of rmw_ok, holds as far as generated code goes, and the rest was",
    "read, not checked: in runtime/src/utils/buffer/paged/cache.rs next_id is a private",
    "field of CacheRef. CacheRef::new writes it (AtomicU64::new(0), generated),",
    "CacheRef::next_id is its only other access (fetch_add Relaxed, generated), and the",
    "derived Clone of CacheRef clones its Arc. No code outside cache.rs can name the field.",
    "from_next_id (Proofs/PagedWriterOpen.lean) states the generated next_id' after",
    "Buffer::from, the last two calls of open, not next_id' alone."], "none"),
  (`commonware_runtime.iobuf.owner.Owner.clone_shared, #[
    "Runs as one SeqCst step on a cell: targets.toml lists runtime/src/iobuf under atomic_cells,",
    "because the counting layer (Core/RawConcRep.lean) reads the counts and the owner word of the",
    "buffer types as plain cells. A SeqCst run is an execution C++20 allows for every ordering,",
    "so each result here is one Rust can give. The model shows no other execution: neither one",
    "where the weaker ordering lets a load read an older value, nor whether the ordering orders",
    "the plain accesses of other handles before a release (a data race is undefined behaviour",
    "in Rust, and the model would not see it).",
    "Adds a reference to a shared record (fetch_add Relaxed): the caller's live reference keeps",
    "the record alive, and a clone publishes no write of the payload.",
    "Weak semantics: Commonware.Weak.Robust.rmw_ok and stable (Core/WeakRobust.lean) cover the",
    "pattern of a count that RMWs change: an RMW reads its last message. They are not applied",
    "here, since these atomics do not run on the weak memory.",
    "Load buffering (an argument, not a theorem): an RMW reads the write right before its own",
    "in modification order in every C++ execution ([atomics.order] p11), load buffering or",
    "not, so the count it reads is the one of an interleaving."],
    "loom_tests::clone_races_concurrent_drop (runtime/src/iobuf/owner.rs)"),
  (`commonware_runtime.iobuf.owner.Owner.drop_unless_unique, #[
    "Runs as one SeqCst step on a cell: targets.toml lists runtime/src/iobuf under atomic_cells,",
    "because the counting layer (Core/RawConcRep.lean) reads the counts and the owner word of the",
    "buffer types as plain cells. A SeqCst run is an execution C++20 allows for every ordering,",
    "so each result here is one Rust can give. The model shows no other execution: neither one",
    "where the weaker ordering lets a load read an older value, nor whether the ordering orders",
    "the plain accesses of other handles before a release (a data race is undefined behaviour",
    "in Rust, and the model would not see it).",
    "Drops a shared view: an Acquire load that finds the count at 1 keeps the final reference,",
    "else a Release fetch_sub drops one. The Release and Acquire pairs order the payload reads",
    "of the other handles before the release of the record, which the model does not check.",
    "Weak semantics: rmw_ok covers the fetch_sub (an RMW reads the last message). No theorem",
    "of Core/Weak*.lean covers the Acquire load of a count that other tasks decrement.",
    "Load buffering (an argument, not a theorem): an RMW reads the write right before its own",
    "in modification order in every C++ execution ([atomics.order] p11), load buffering or",
    "not, so the count it reads is the one of an interleaving.",
    "The load: not argued, the model runs no weak execution of it."],
    "loom_tests::payload_writes_happen_before_fast_path_release (runtime/src/iobuf/owner.rs)"),
  (`commonware_runtime.iobuf.owner.Owner.drop_shared_race_final, #[
    "Runs as one SeqCst step on a cell: targets.toml lists runtime/src/iobuf under atomic_cells,",
    "because the counting layer (Core/RawConcRep.lean) reads the counts and the owner word of the",
    "buffer types as plain cells. A SeqCst run is an execution C++20 allows for every ordering,",
    "so each result here is one Rust can give. The model shows no other execution: neither one",
    "where the weaker ordering lets a load read an older value, nor whether the ordering orders",
    "the plain accesses of other handles before a release (a data race is undefined behaviour",
    "in Rust, and the model would not see it).",
    "An Acquire fence after the decrement that found the count at 1: it orders the payload",
    "accesses of every other handle, published by their Release decrements, before the",
    "release of the record. The model runs the fence as a step with no effect on cells.",
    "Weak semantics: no theorem of Core/Weak*.lean covers this fence and release.",
    "Load buffering: not argued. The model runs no weak execution of this load."],
    "loom_tests::payload_writes_happen_before_race_final_release (runtime/src/iobuf/owner.rs)"),
  (`commonware_runtime.iobuf.owner.Owner.release_record, #[
    "Runs as one SeqCst step on a cell: targets.toml lists runtime/src/iobuf under atomic_cells,",
    "because the counting layer (Core/RawConcRep.lean) reads the counts and the owner word of the",
    "buffer types as plain cells. A SeqCst run is an execution C++20 allows for every ordering,",
    "so each result here is one Rust can give. The model shows no other execution: neither one",
    "where the weaker ordering lets a load read an older value, nor whether the ordering orders",
    "the plain accesses of other handles before a release (a data race is undefined behaviour",
    "in Rust, and the model would not see it).",
    "A Relaxed load of the count in the assertion that no handle but the caller's holds the",
    "record (count at most 1), before the record and its storage are freed.",
    "Weak semantics: no theorem of Core/Weak*.lean covers it.",
    "Load buffering: not argued. The model runs no weak execution of this load."],
    "loom_tests::shared_clone_drop_releases_exactly_once (runtime/src/iobuf/owner.rs)"),
  (`commonware_runtime.iobuf.owner.Owner.is_unique, #[
    "Runs as one SeqCst step on a cell: targets.toml lists runtime/src/iobuf under atomic_cells,",
    "because the counting layer (Core/RawConcRep.lean) reads the counts and the owner word of the",
    "buffer types as plain cells. A SeqCst run is an execution C++20 allows for every ordering,",
    "so each result here is one Rust can give. The model shows no other execution: neither one",
    "where the weaker ordering lets a load read an older value, nor whether the ordering orders",
    "the plain accesses of other handles before a release (a data race is undefined behaviour",
    "in Rust, and the model would not see it).",
    "An Acquire load that finds the count at 1: the caller's handle is the only one. It pairs",
    "with the Release decrements of the handles that dropped, so their payload reads come",
    "before a mutation that follows a true result.",
    "Weak semantics: no theorem of Core/Weak*.lean covers an Acquire load of a count that",
    "other tasks decrement.",
    "Load buffering: not argued. The model runs no weak execution of this load."],
    "loom_tests::is_unique_races_final_drop (runtime/src/iobuf/owner.rs)"),
  (`commonware_runtime.iobuf.owner.OwnerCell.load, #[
    "Runs as one SeqCst step on a cell: targets.toml lists runtime/src/iobuf under atomic_cells,",
    "because the counting layer (Core/RawConcRep.lean) reads the counts and the owner word of the",
    "buffer types as plain cells. A SeqCst run is an execution C++20 allows for every ordering,",
    "so each result here is one Rust can give. The model shows no other execution: neither one",
    "where the weaker ordering lets a load read an older value, nor whether the ordering orders",
    "the plain accesses of other handles before a release (a data race is undefined behaviour",
    "in Rust, and the model would not see it).",
    "An Acquire load of the owner word of an IoBuf through a shared borrow. It pairs with the",
    "Release compare-exchange of OwnerCell::promote, so a record it loads is initialized.",
    "Weak semantics: no theorem of Core/Weak*.lean covers the publication of a record.",
    "Load buffering: not argued. The model runs no weak execution of this load."],
    "loom_tests::promotion_publishes_record_to_observer (runtime/src/iobuf/owner.rs)"),
  (`commonware_runtime.iobuf.owner.OwnerCell.promote, #[
    "Runs as one SeqCst step on a cell: targets.toml lists runtime/src/iobuf under atomic_cells,",
    "because the counting layer (Core/RawConcRep.lean) reads the counts and the owner word of the",
    "buffer types as plain cells. A SeqCst run is an execution C++20 allows for every ordering,",
    "so each result here is one Rust can give. The model shows no other execution: neither one",
    "where the weaker ordering lets a load read an older value, nor whether the ordering orders",
    "the plain accesses of other handles before a release (a data race is undefined behaviour",
    "in Rust, and the model would not see it).",
    "Replaces the descriptor word by a new record (compare_exchange, Release on success,",
    "Acquire on failure): two clones through shared borrows race, one record wins, the loser",
    "frees its candidate and takes a reference to the winner.",
    "Weak semantics: rmw_ok covers the compare-exchange (an RMW reads the last message). No",
    "theorem covers the publication of the record to the Acquire loads of OwnerCell::load.",
    "Load buffering (an argument, not a theorem): an RMW reads the write right before its own",
    "in modification order in every C++ execution ([atomics.order] p11), load buffering or",
    "not, so the count it reads is the one of an interleaving."],
    "loom_tests::losing_promotion_retains_winner (runtime/src/iobuf/owner.rs)"),
  (`commonware_utils.cache.SlotState.record_hit, #[
    "A flag set by readers under a shared borrow of the cache. The stores that may race with",
    "it write REFERENCED (the other stores of the byte run under the exclusive borrow), so the",
    "load reads the value at the borrow or REFERENCED, and the final byte is that of an",
    "interleaving.",
    "Weak semantics: Commonware.Weak.Robust.load_const, store_const and last_const prove that",
    "while every store writes one constant, a load by a task that saw the last write before",
    "the borrow reads that write or the constant, and the last value is one of them.",
    "Load buffering (an argument, not a theorem): the values a load may read are those of the",
    "writes it can read from, and every write of the borrow writes REFERENCED whatever its",
    "task read, so a read-from cycle adds no value. The property survives load buffering."],
    "none"),
  (`commonware_utils.cache.SlotState.earned_promotion, #[
    "Reads the bits of the Small tail in Cache::plan, under the exclusive borrow of the cache",
    "(insert). In Rust that borrow orders every earlier access of the byte before this load, so",
    "it reads the last value. In the model a lock carries no view, so the load may also read an",
    "older message: a REFERENCED of a reader's record_hit, or an earlier store. The model has",
    "Rust's outcome and more (a promotion decided on an older bit). The bits steer replacement",
    "only and publish no key or value (cache.rs, SlotState).",
    "Weak semantics (read, not a theorem): Core/Weak.lean load reads a message with no later",
    "message in the view of its task, so the last message is always one of its choices.",
    "Load buffering (an argument, not a theorem): the values a load may read are those of the",
    "writes of the byte: 0, REFERENCED, and the CORRELATED or 0 of its creation, whatever the",
    "reads of their tasks saw, so a read-from cycle adds no value the outcome set lacks."],
    "none"),
  (`commonware_utils.cache.SlotState.take_reference, #[
    "The CLOCK hand of MainRing::select tests and clears REFERENCED, under the exclusive borrow",
    "of the cache (insert). In Rust that borrow orders every earlier access of the byte before",
    "the load, so it reads the last value and the store 0 is the last write. In the model a lock",
    "carries no view: the load may read an older message, and a reader's later store of",
    "REFERENCED may sit after the 0 in modification order. The model has Rust's outcome and",
    "more (a victim chosen on an older bit). The bits steer replacement only.",
    "Weak semantics (read, not a theorem): the last message is always a choice of the load, and",
    "a store may go last in modification order (Core/Weak.lean store: after every message in",
    "the view of its task).",
    "Load buffering (an argument, not a theorem): as for earned_promotion."],
    "none"),
  (`commonware_utils.cache.SlotState.reset, #[
    "Clears the bits of a resident that moves between the queues (Cache::insert, SmallQueue",
    "push), under the exclusive borrow of the cache. In Rust the store is the last write of the",
    "byte until the next shared borrow. In the model a lock carries no view, so a reader's",
    "earlier store of REFERENCED may sit after the 0 in modification order: the model has",
    "Rust's outcome and more.",
    "Weak semantics (read, not a theorem): a store may go last in modification order",
    "(Core/Weak.lean store).",
    "Load buffering (an argument, not a theorem): a store reads nothing, so no read-from cycle",
    "passes through it."],
    "none")]

/-- The premise about the starting world that a weak site needs and no theorem establishes. -/
def weakSitePremise : List (Name × Name) :=
  [(`commonware_runtime.utils.buffer.paged.cache.CacheRef.next_id', `World.WeakCounter)]

/--
Where the statement of headline `h`, whose cone contains `site`, carries `premise`: as a
constant of its type, inside a constant of its type, or not at all. Read from the type as Lean
records it, through definitions and structures, not through proofs.
-/
def premiseWhere (env : Environment) (premise site h : Name) : String := Id.run do
  let some ci := env.find? h | return "not found"
  let ty := (ci.type.getUsedConstants).qsort (·.toString < ·.toString)
  if ty.contains premise then return "premise in its statement"
  let reach := fun c => closure env false (fun _ => true) #[c]
  for c in ty do
    if (reach c).contains premise then return s!"premise inside {c} of its statement"
  for c in ty do
    if (reach c).contains site then
      return s!"no premise: its statement reaches the site through {c}"
  return "no premise: only its proof reaches the site"

/-- The first and the last line of the part of README.md that `#headlines` writes. -/
def readmeMarkers : String × String :=
  ("<!-- Written by verification/lean/reports.sh up to the end marker. Do not edit. -->",
    "<!-- End of the written part. -->")

/-- Compare the lines between the two markers of a file with the lines given, or write them
there when `COMMONWARE_WRITE_REPORTS` is set. A file without both markers is an error. -/
def syncPart (path : String) (lines : Array String) : CommandElabM Unit := do
  let (first, last) := readmeMarkers
  let onDisk ← try IO.FS.readFile path catch _ => throwError "report: {path} is missing"
  let all := (onDisk.splitOn "\n").toArray
  let some i := all.findIdx? (· == first)
    | throwError "report: {path} has no line {first}"
  let some k := (all.extract (i + 1) all.size).findIdx? (· == last)
    | throwError "report: {path} has no line {last} after {first}"
  let j := i + 1 + k
  if all.extract (i + 1) j == lines then return
  if (← IO.getEnv "COMMONWARE_WRITE_REPORTS").isSome then
    let text := all.extract 0 (i + 1) ++ lines ++ all.extract j all.size
    IO.FS.writeFile path ("\n".intercalate text.toList)
    return
  logError m!"report: the part of {path} between its markers differs from what this command \
    computes. It is stale or was edited. Run verification/lean/reports.sh to write it."

/-- Why the root of an executable of the differential suite is not read. -/
def executableRoot : String :=
  "the root of an executable of the differential suite (lakefile.toml). It declares main, as " ++
    "the root of each other executable does, so no module can import two of them. The " ++
    "harness it runs is imported"

/-- The modules of the library on disk that Core/LibraryChecks.lean does not import, each with
why no check of the whole library may read it. -/
def unreadModules : List (Name × String) := [
  (`Commonware.Core.ReadRootTest, "a test of #check_read_cones: its theorem takes the reply of " ++
    "a read by rfl, which the check must refuse, and the test runs the check on it itself"),
  (`Commonware.Differential.HandleCollMain, executableRoot),
  (`Commonware.Differential.IoBufMain, "the runner of the buffer programs alone, for the " ++
    "mutation check of differential/mutants.py (harness iob). It declares main, as the root of " ++
    "each executable does, and imports no proof, so a mutant of the generated buffer code " ++
    "builds there. The programs it runs (Differential/IoBufCases.lean) are imported"),
  (`Commonware.Differential.JoinCollMain, executableRoot),
  (`Commonware.Differential.Main, executableRoot),
  (`Commonware.Differential.PureMain, executableRoot),
  (`Commonware.Differential.StdCollMain, executableRoot)]

/-- The modules of the library on disk, read relative to the package directory. -/
def modulesOnDisk : IO (Array Name) := do
  let mut out := #[]
  for p in ← System.FilePath.walkDir "Commonware" do
    if p.extension == some "lean" then
      out := out.push ((p.withExtension "").components.foldl (fun n s => Name.str n s) .anonymous)
  return out.qsort (·.toString < ·.toString)

/-- `#check_modules` is the census of the modules: an error for a module of the library on disk
that the file does not import and `unreadModules` does not list, and for an entry that names no
such module. Core/LibraryChecks.lean runs it. -/
elab "#check_modules" : command => do
  let env ← getEnv
  let imported : NameSet :=
    (env.header.moduleNames.foldl (·.insert ·) ({} : NameSet)).insert env.mainModule
  let unread := (← modulesOnDisk).filter (!imported.contains ·)
  for m in unread do
    unless unreadModules.any (·.1 == m) do
      logError m!"module census: {m} is a module of the library that {env.mainModule} does not \
        import, so the checks of the whole library do not read it. Import it in \
        Proofs/BundleRegistry.lean (a module of proofs) or in Core/LibraryChecks.lean, or list \
        it with why in unreadModules of Core/TrustPage.lean"
  for (m, _) in unreadModules do
    unless unread.contains m do
      logError m!"module census: unreadModules lists {m}, which is no module on disk that \
        {env.mainModule} leaves out. Remove the entry"

/-- The section of TRUST.md on the modules that the checks of the whole library do not read. -/
def censusLines : CommandElabM (Array String) := do
  let disk ← modulesOnDisk
  let mut lines := #["",
    s!"## Modules the checks of the whole library do not read: {unreadModules.length}", "",
    s!"The library has {disk.size} modules. Each builds, and the sorry guard and the positional",
    "check run on each as it builds. The checks of the whole library (the read cones, the uses",
    "of the bundles and the destructors of the hand models) run at the end of",
    "Core/LibraryChecks.lean, which imports every module",
    "but these (unreadModules of Core/TrustPage.lean, checked by #check_modules there):", "",
    "```text"]
  for (m, why) in unreadModules do
    lines := lines ++ wrapWords 2 s!"{m}: {why}"
  return lines.push "```"

/-- The items of a section of a page: the lines that start with "- " after the line `title` and
before the next title. -/
def sectionItems (page : Array String) (title : String) : Nat := Id.run do
  let some i := page.findIdx? (· == title) | return 0
  let mut n := 0
  for l in page.extract (i + 1) page.size do
    if l.startsWith "## " then break
    if l.startsWith "- " then n := n + 1
  return n

/-- The generated functions that name one of the constants, sorted. A closure counts as the
function that defines it. -/
def generatedUsers (env : Environment) (cs : Array Name) : Array String := Id.run do
  let mut out : Array String := #[]
  for (n, ci) in env.constants.toList do
    unless Commonware.DeclWalk.isGeneratedModule (Commonware.DeclWalk.moduleOf env n) do continue
    unless ci matches .defnInfo _ do continue
    if n.isInternal then continue
    unless (Commonware.DeclWalk.refsAll ci).any cs.contains do continue
    let parts := n.components.takeWhile (fun c => !c.toString.startsWith "closure_")
    let s := ".".intercalate (parts.map (·.toString))
    unless out.contains s do out := out.push s
  return out.qsort (· < ·)

/-- The lines of an item of the section on models shaped by their callers that name the
generated code reaching the part a model leaves out: the generated users of the model's
constants, each of which must exist. -/
def usersLines (env : Environment) (label : String) (cs : Array Name) :
    CommandElabM (Array String) := do
  for c in cs do
    unless env.contains c do throwError "TRUST.md: the model constant {c} does not exist"
  let users := generatedUsers env cs
  let list := if users.isEmpty then "none" else ", ".intercalate users.toList
  return wrapWords 2 s!"{label}: {list}."

/-- The uses of dependencies that the extractor refuses: the part each model leaves out, the
rule that refuses every call that reaches it, and its tests in extractor/tests/run.sh. -/
def refusedUses : List (String × List String) := [
  ("thread_local! and RefCell (Std/ThreadLocal.lean): the const form of thread_local! only. A " ++
    "static with a lazy initializer is refused at its declaration, and so is a key whose value " ++
    "cannot live in a cell (tls.rs, key). A LocalKey made by any other call of LocalKey::new " ++
    "is an unsafe call without a model (lower.rs). Every method of LocalKey, RefCell, Ref and " ++
    "RefMut other than with, new, borrow, borrow_mut, Deref and DerefMut is refused by name " ++
    "(tls.rs, check_call; TRUSTED-RULES.md lists those of std). A guard that ends without its " ++
    "drop is refused: one handed to a std function without a model, as mem::forget, " ++
    "ManuallyDrop::new and MaybeUninit::new (drop_models, drops.rs guards_end_in_a_drop). Two " ++
    "statics of one path, in two blocks of one function, are refused as two items of one name.",
    ["neg_tl_lazy", "neg_tl_method", "neg_tl_try_with", "neg_tl_cell_value", "neg_tl_forget",
      "neg_tl_new", "neg_tl_manually_drop", "neg_tl_maybe_uninit", "neg_tl_box_leak",
      "neg_tl_blocks"]),
  ("Formatter over a writer (Std/Formatter.lean, Formatter.ofWriter): the formatter keeps " ++
    "its writer in a cell of the world. A writer whose value cannot live in one (a closure, a " ++
    "future, a type without a Cell instance, a type parameter) is refused at " ++
    "fmt::Write::write_fmt (cells.rs, CELL_ARGS).",
    ["neg_write_fmt_cell", "pos_write_fmt_local"]),
  ("Format templates (Std/Format.lean, Std/Formatter.lean): default options only. A " ++
    "placeholder with flags, width, precision or an argument index is refused at " ++
    "fmt::Arguments::new (exact.rs, template).", ["neg_format_options"]),
  ("lock_api Mutex and RwLock (Std/Sync.lean): the value lives in a cell, and the raw lock " ++
    "is parking_lot's. A value that cannot live in a cell, at any method of the lock with " ++
    "Default and From, and a lock over another raw lock are refused (cells.rs, check_call).",
    ["neg_lock_cell", "neg_lock_default_cell", "neg_rwlock_cell", "neg_lock_raw",
      "neg_cell_no_instance"]),
  ("Drop of a lock whose value runs code at its drop (Std/Sync.lean): refused " ++
    "(discards.rs).", ["neg_drop_lock"]),
  ("tokio oneshot channel (Std/AsyncDeps.lean): the state lives in a cell. A value type " ++
    "that cannot live in one is refused at channel (cells.rs, CELL_ARGS).",
    ["neg_oneshot_cell"]),
  ("BTreeMap and BTreeSet (Std/Collections.lean, Std/Sets.lean) compare keys with Lean's " ++
    "Ord, HashMap (Std/Sets.lean) finds them with Lean's DecidableEq and never hashes, and a " ++
    "generated definition takes those instances as binders. A key type whose Ord, Eq or Hash " ++
    "is neither std's nor derived over plain data, and a hasher other than std's or ahash's " ++
    "RandomState, are refused at every such call (exact.rs, evidence).",
    ["neg_map_key_ord", "neg_map_key_derived", "neg_set_key_ord", "neg_hash_key_eq",
      "neg_hash_hasher", "neg_generic_key"]),
  ("A RangeInclusive (Std/Iter.lean) is walked with next by every model, where core runs " ++
    "RangeInclusive::try_fold for any, all, find, position and adapters through &mut. A walk " ++
    "other than next where the range can be read afterwards is refused (exact.rs, range_walk).",
    ["neg_range_any", "neg_range_mut_map", "neg_range_generic", "pos_range_next"]),
  ("BufMut::chunk_mut at a &mut [u8], and chunk_mut and advance_mut at a Vec or a BytesMut " ++
    "(Std/Bytes.lean): a value has no region of memory to lend. Refused with every memory " ++
    "switch (raw_bytes.rs, value_region).",
    ["neg_chunk_mut_value", "neg_bufmut_slice", "mem_neg_chunk_mut_slice",
      "mem_neg_chunk_mut_vec"]),
  ("BytesMut over raw memory (Std/BytesMutRaw.lean): with_capacity, extend_from_slice and " ++
    "freeze only. Any other method is refused (raw_bytes.rs).", ["mem_neg_bytes_mut"]),
  ("Weak::upgrade of an Arc that does not count (Std/Weak.lean): its answer is the sharing " ++
    "the model of that Arc does not have. Refused (arcs.rs).",
    ["arc_neg_upgrade_content", "neg_upgrade_no_switch"]),
  ("VecDeque::push_back (Std/Deque.lean) has no capacity overflow panic, which only a " ++
    "zero-sized element reaches. A zero-sized element type and a type parameter are refused " ++
    "(exact.rs, run).", ["neg_deque_push_zst", "neg_deque_push_param"]),
  ("Vec::with_capacity, Vec::reserve and VecDeque::with_capacity (Std/WriteBack.lean, " ++
    "Std/Deque.lean) size the allocation by the Lean type. An element type whose Lean type " ++
    "stands for Rust types of other sizes is refused (exact.rs, one_size).",
    ["neg_capacity_box", "neg_deque_capacity_box", "neg_reserve_box"]),
  ("<[T]>::sort_unstable (Std/CoreNum.lean) sorts stably. An element type whose equal " ++
    "elements can differ is refused (exact.rs, run).", ["neg_sort_unstable"]),
  ("Std functions whose result holds values that they make by code of their caller (Clone, " ++
    "Default, Iterator::next, a closure): Rust drops the values made so far when that code " ++
    "panics. Their models take the destructor of that type and drop them there " ++
    "(Std/WriteBack.lean to_vec, Std/CoreArray.lean from_fn'lend, Std/VecClone.lean). A call " ++
    "of such a function whose model takes no destructor of the type, where its drop runs code, " ++
    "is refused unless BUILT_UNDROPPED says why no made value is held at a panic (discards.rs, " ++
    "built_drops). Iterator::collect, which drains the iterator before it builds, is listed " ++
    "there as a model that says less (Iterator::collect into a Vec).",
    ["neg_built_to_vec", "neg_built_from_fn", "neg_built_drops_generic",
      "pos_built_drops_binder", "pos_built_drops_quiet"]),
  ("VecDeque::pop_front_if (Std/Deque.lean) leaves a closure it does not call to its caller. " ++
    "A closure that captures a value whose drop runs code is refused (discards.rs, " ++
    "check_closures).", ["neg_drop_closure"]),
  ("Std types over an allocator (Box, Vec, VecDeque, BTreeMap, BTreeSet, HashMap, Arc, Rc, " ++
    "Weak and their iterators, Std/*.lean): the models allocate and free as the global " ++
    "allocator does, running no code. A type over any other allocator, an item of the " ++
    "extracted crate with a parameter that its bounds or their supertraits make an " ++
    "allocator, and a crate that sets a #[global_allocator] are refused (types.rs " ++
    "Cx::custom_allocator, emit_fn.rs binder_list, extract.rs run).",
    ["neg_alloc_box", "neg_alloc_vec", "neg_alloc_arc", "neg_alloc_generic",
      "neg_alloc_supertrait", "neg_alloc_global"]),
  ("Iterator::flat_map (Std/Flatten.lean) keeps the value the closure returns as the inner " ++
    "iterator and runs core's generic FlattenCompat::next. An inner type whose IntoIterator " ++
    "gives another type (a Vec, an Option, an array), a OneShot inner type (Once, " ++
    "option::IntoIter, and Map, Filter or Copied over one), for which core specializes next, " ++
    "and an inner type that names a type its caller chooses outside a closure are refused, at " ++
    "the call and at an impl of core for FlatMap (exact.rs, flat_map_inner).",
    ["neg_std_flat_map_vec", "neg_std_flat_map_once", "neg_std_flat_map_param",
      "pos_std_flat_map", "pos_std_flat_map_map"]),
  ("Code of another crate without a model (Core/DepCode.lean): a declaration in its place " ++
    "would be uninterpreted, so a proof could not unfold it and a run of the model would " ++
    "panic there. A call of a function, constant or helper of another crate that no hand " ++
    "model defines, and a use of an impl of another crate whose instance would leave a method " ++
    "uninterpreted, are refused at the first use (stubgen.rs no_model, overlap.rs resolve). " ++
    "The survey of extract.sh, whose output is never built, declares them instead.",
    ["neg_dep_unwrap_or", "neg_dep_option_xor", "neg_dep_slice_inclusive",
      "neg_dep_bound_inclusive", "neg_dep_vec_from_slice", "neg_dep_option_lt",
      "neg_std_skip_hint", "neg_put_chain"])]

/-- The section of TRUST.md on the uses of dependencies that the extractor refuses. Each test
it names must be a case of extractor/tests/run.sh. -/
def refusedLines : CommandElabM (Array String) := do
  let path := "../extractor/tests/run.sh"
  let tests ← try IO.FS.readFile path catch _ => throwError "TRUST.md: {path} is missing"
  let mut lines := #["", s!"## Uses of dependencies the extractor refuses: {refusedUses.length}",
    "",
    "Each model below leaves out a part of what the dependency does. The extractor refuses",
    "every call that reaches that part, by a rule on the types of the call, with an error at",
    "its source location. The tests named are cases of verification/extractor/tests/run.sh",
    "that show the refusal (neg_) or what the rule accepts (pos_)."]
  for (text, names) in refusedUses do
    for n in names do
      unless (tests.splitOn s!"\"{n}|").length > 1 do
        throwError "TRUST.md: the test {n} is no case of {path}"
    let wrapped := wrapWords 2 s!"{text} Tests: {", ".intercalate names}."
    lines := lines ++ wrapped.mapIdx fun i l => if i == 0 then "- " ++ (l.drop 2).toString else l
  return lines

/-- A model that says less or other than what it models for some caller. A statement whose
cone holds one of `consts` rests on it, and its entry of HEADLINES.md names it by `label`. The
change that fixes the model deletes its item, and the change that finds a defect adds one. -/
structure ModelDefect where
  /-- A short name, for the entries of HEADLINES.md. -/
  label : String
  /-- What the model leaves out or does otherwise, and of which callers it is still true. -/
  text : String
  /-- The constants of the model that carry the part it leaves out. -/
  consts : Array Name
  /-- The title of the list of generated functions that name one of `usersOf`. -/
  users : String := "Generated code that names it"
  /-- The constants whose generated users the item lists: `consts` unless given. A model that
  generated code reaches through an instance or a class method gives that instance or method. -/
  usersOf : Array Name := #[]

/-- The models that say less or other than what they model for some caller: the one list that
TRUST.md, the entries of HEADLINES.md and the count of README.md are computed from. -/
def modelDefects : List ModelDefect := [
  { label := "Iterator::sum"
    text := "Iterator::sum (Std/IterMore.lean): the model sums the items by next in a loop, as " ++
      "the trait's fold does. An iterator whose own fold moves its parts apart drops them in " ++
      "another order while a panic unwinds: Map::fold (core/src/iter/adapters/map.rs) drops " ++
      "its closure before its inner iterator, the model the iterator first. True of every " ++
      "iterator whose closure or inner iterator runs no code when it drops."
    consts := #[`core.iter.traits.iterator.Iterator.sum] },
  { label := "RandomState::hash_one"
    text := "RandomState::hash_one (Std/Sets.lean): the model's RandomState holds no keys, so two " ++
      "states give a value the same uninterpreted hash, where Rust's random keys differ. True " ++
      "of every statement that relates no hashes of two states."
    consts := #[`ahash.random_state.RandomState.hash_one] },
  { label := "Fuse in FlatMap"
    text := "The fuse of FlatMap (Std/Flatten.lean): whether its mapped iterator is a " ++
      "FusedIterator, which Rust's type decides (core/src/iter/adapters/fuse.rs 424-432), is " ++
      "left open (Iter.Fused): a statement holds for both answers. A run of the model takes " ++
      "the answer of an iterator that is none: it drops the mapped iterator when that ends, " ++
      "where a fused one keeps it to the drop of the FlatMap and asks it again on a later next. " ++
      "True of every statement, and of a run whose mapped iterator drops nothing or that drops " ++
      "the FlatMap at its first None."
    consts := #[`Commonware.Std.Iter.Fused] },
  { label := "Arguments::from_str"
    text := "Arguments::from_str (Std/Formatter.lean): the template holds a literal piece of at " ++
      "most 65535 bytes, so a static string longer than that is written with one write_str per " ++
      "65535 bytes, where fmt::write writes it with one (core/src/fmt/mod.rs 1630-1633). True " ++
      "of every string of at most 65535 bytes."
    consts := #[`core.fmt.Arguments.from_str] },
  { label := "Iterator::collect into a Vec"
    text := "Collecting into a Vec (Std/Iter.lean, Iterator::collect and FromIterator for " ++
      "Vec): the model drains the iterator with next, then builds the Vec. Rust " ++
      "(alloc/src/vec/spec_from_iter_nested.rs) asks size_hint after the first item and again " ++
      "each time its buffer is full, panics with capacity overflow when the hinted capacity " ++
      "passes isize::MAX bytes, and drops the iterator at the end. When next panics, Rust " ++
      "drops the collection made so far and the iterator, and the model drops neither " ++
      "(discards.rs BUILT_UNDROPPED). True of iterators whose size_hint and drop run no code, " ++
      "whose hint is at most what they yield and whose next does not panic after it yielded " ++
      "an item whose drop runs code, as for the std iterators over collections and ranges."
    consts := #[`alloc.vec.instFromIteratorVec, `core.iter.traits.iterator.Iterator.collect,
      `core.iter.traits.iterator.Iterator.collect'lend] },
  { label := "VecDeque::extend"
    text := "VecDeque::extend (Std/Deque.lean): the model appends the items. Rust " ++
      "(alloc/src/collections/vec_deque/spec_extend.rs) asks size_hint and reserves before " ++
      "the first item and each time the buffer is full, and panics with capacity overflow " ++
      "when the length plus the hint passes usize::MAX (a zero-sized element) or the buffer " ++
      "passes isize::MAX bytes. True of iterators whose size_hint runs no code and is at most " ++
      "what they yield."
    consts := #[`instExtendVecDeque] },
  { label := "HashMap::with_capacity"
    text := "HashMap::with_capacity (Std/Sets.lean): no \"Hash table capacity overflow\" panic, " ++
      "which Rust raises when the table for the capacity passes isize::MAX bytes " ++
      "(hashbrown-0.17.1 raw.rs, capacity_to_buckets and calculate_layout_for)."
    consts := #[`std.collections.hash.map.HashMap_RandomState_Global.with_capacity]
    users := "Generated callers" },
  { label := "drop of a HashMap"
    text := "Drop of a HashMap (Std/Sets.lean, instDestructHashMap): the entries drop in the " ++
      "order they were inserted. Rust drops them in table order (hashbrown-0.17.1 raw.rs, " ++
      "drop_elements), which the random seed of the map decides. Entries whose drop runs code " ++
      "see another order."
    consts := #[`instDestructHashMap]
    users := "Generated code that drops a HashMap" },
  { label := "drop of a Bytes"
    text := "Drop of a Bytes (Std/Bytes.lean, instDestructBytes; quiet_drop of bytes in " ++
      "verification/targets.toml): runs nothing. Rust drops the owner of a Bytes that " ++
      "Bytes::from_owner made at the drop of its last clone, which runs the Drop of the owner " ++
      "(bytes-1.12.1 bytes.rs). The model has no from_owner, so a Bytes it makes holds no " ++
      "owner, but a Bytes that generated code receives from other code can hold one."
    consts := #[`instDestructBytes]
    users := "Generated code that drops a Bytes" },
  { label := "Blob::write_at keeps its buffers"
    text := "Blob::write_at (Glue/Instances.lean, writeAtFut): the IoBufs that the argument " ++
      "converts into is never dropped, so its buffers stay held in the model after the write, " ++
      "where the backend drops them when the write completes. That a buffer given to write_at " ++
      "is still held after the write is true of the model only."
    consts := #[`Commonware.Glue.writeAtFut]
    users := "Generated callers of Blob::write_at, which the glue instance runs as writeAtFut"
    usersOf := #[`commonware_runtime.Blob.write_at] },
  { label := "Drop of the Handle of a started read"
    text := "The drop of a Handle (Std/HandleDrop.lean, instDestructHandle) drops its future " ++
      "where it stands. The future of a started read or sync runs nothing there: the " ++
      "buffers of a read reply are made by the poll that reads it, so a read whose handle is " ++
      "dropped leaves its reply in the world, where Rust frees those buffers at the drop of " ++
      "the handle (TRUST.md, Ownership of handles). That they stay held is true of the model " ++
      "only."
    consts := #[`instDestructHandle] },
  { label := "retain on a panicking predicate"
    text := "BTreeMap::retain and Vec::retain (Std/Sets.lean, Std/Collections.lean): when the " ++
      "predicate panics, Rust leaves the collection as retain left it: the entries it rejected " ++
      "before are removed, the entry it was called on and the later ones stay, and a BTreeMap " ++
      "keeps the changes the calls made to its values (alloc/src/collections/btree/map.rs, " ++
      "ExtractIf; alloc/src/vec/mod.rs, BackshiftOnDrop). The model gives back no collection " ++
      "at that panic, so it says nothing of the collection the caller holds then. True of " ++
      "every predicate that does not panic."
    consts := #[`alloc.collections.btree.map.BTreeMap.retain,
      `alloc.collections.btree.map.BTreeMap.retain'lend, `alloc.vec.Vec.retain] }]

/-- The defects of the translation that are known and not fixed: of the extractor, of the
meaning of Rust (Core) or of a rule that should refuse a program. Each says what differs from
Rust and where. The change that fixes one deletes its item. -/
def translationDefects : List String := [
  "A panic inside std's panic hook, which runs the Debug of the value a failed unwrap formats " ++
    "(Std/Formatter.lean, inHook), aborts the process at once in Rust, before any cleanup " ++
    "(std/src/panicking.rs, MustAbort::PanicInHook). The model marks the first entry of each " ++
    "unwind (Mark.unwind, Cleanup.unwindStep) and the hook aborts there (Std.Fmt.hookTree). " ++
    "Two cleanups carry no mark: the later parts of a value with parts that is one entry of a " ++
    "drop (a cleanup keeps no mark, Prog.toCleanup), after one of its parts panics; and an " ++
    "entry that loops forever without an effect, which stays div. Inside the hook such parts " ++
    "drop, or the run never ends, where Rust aborts.",
  "A future with a hand-written poll drops its state at its Ready poll (Core/OfPoll.lean, " ++
    "Future.ofPoll), which can be earlier than Rust drops the future. So Weak::upgrade of a " ++
    "counted Arc that only that state holds, run between the two drops, answers None in the " ++
    "model where Rust answers Some (README.md, Reference counting)."]

/-- The type arguments of `Commonware.Cell.dec` in a term, each once: the owner types that an
`OwnerDrops` instance decodes. -/
partial def decodedTypes (e : Expr) (acc : Array Expr := #[]) : Array Expr :=
  match e with
  | .app .. =>
    let acc := if e.getAppFn.isConstOf `Commonware.Cell.dec && e.getAppNumArgs ≥ 1
      && !acc.contains (e.getArg! 0) then acc.push (e.getArg! 0) else acc
    e.getAppArgs.foldl (fun a x => decodedTypes x a) acc
  | .lam _ t b _ | .forallE _ t b _ => decodedTypes b (decodedTypes t acc)
  | .letE _ t v b _ => decodedTypes b (decodedTypes v (decodedTypes t acc))
  | .mdata _ b | .proj _ _ b => decodedTypes b acc
  | _ => acc

/-- The `OwnerDrops` instances of the generated files, each with the owner types its value
decodes. -/
def ownerTables (env : Environment) : Array (Name × Array String) :=
  let found := env.constants.fold (init := #[]) fun acc c ci =>
    if ci.type.isConstOf `Commonware.RawBytes.OwnerDrops
        && (`Commonware.Extracted).isPrefixOf (moduleOf env c) && Meta.isInstanceCore env c then
      -- The instance is the table of the crate over callerOwners: the owner types are those
      -- that the table's definition decodes.
      let body := fun (v : Expr) => match v.getAppFn.constName? with
        | some n => ((env.find? n).bind (·.value?)).getD v
        | none => v
      match ci.value? with
      | some v => acc.push (c, (decodedTypes (body v) (decodedTypes v)).map fun t =>
          match t.constName? with
          | some n => rustPath n
          | none => toString t)
      | none => acc
    else acc
  found.qsort (·.1.toString < ·.1.toString)

/-- The section of TRUST.md on the owners of a `Bytes` made by `from_owner`, read from the
`OwnerDrops` instances of the generated files. -/
def ownerLines (env : Environment) : Array String := Id.run do
  let tables := ownerTables env
  let mut lines := #["", s!"## Owners of a Bytes made by from_owner: {tables.size}", "",
    "Bytes::from_owner(x) makes a Bytes that runs the destructor of x when its last reference",
    "drops. Generated code reaches that destructor through an OwnerDrops instance: the crate",
    "that calls from_owner writes one (extractor/src/assemble.rs, owner_drops), which finds the",
    "owner by the type tag of the Bytes. Each instance below decodes the owner types listed,",
    "read from its table, and runs their generated destructors. At every other tag, and for a",
    "Bytes that an owner's destructor drops, it runs Std/BytesRaw.lean callerOwners: the",
    "uninterpreted Std.unknown_drop of the tag and the owner. Such a Bytes is one that a caller",
    "or a crate which is not generated made by from_owner over a type of its own and gave to",
    "From<Bytes> for IoBuf: Rust runs that owner's Drop, which the model does not know.",
    "ASSUMPTION: a footprint fact (Within, NoIssue, Until) whose run may drop a buffer takes the",
    "premise OwnerDropsRun callerOwners (LawProof/WithinCalc.lean): the Drop of each owner type",
    "that a table does not decode performs only cell operations that are no lock and no rlock,",
    "or draws. Those are a caller's types: the runtime's own owner type, BytesOwner, holds no",
    "Bytes in Rust (Owner::into_bytes, its only maker, wraps a descriptor or a native record),",
    "so its destructor drops none. The runtime's table meets the premise whenever callerOwners",
    "does (LawProof/WithinGen.lean ownerDropsOver_run). The premise holds at that table over",
    "owner types whose Drop runs no code (ownerDropsOver_quiet_run) and fails over one whose",
    "Drop takes a lock (LawProof/OwnerDropsTests.lean not_run_over_locking).", ""]
  for (c, tys) in tables do
    lines := lines ++ wrapWords 2 s!"{c}: {", ".intercalate tys.toList}"
  return lines

/-- The premise on the destructors of owners at the runtime's own table, read from the built
proofs: the instance that reduces it to `callerOwners`, a table over which it holds and one over
which it fails. The page fails when one of them is missing. -/
def ownerWitnessLines : CommandElabM (Array String) := do
  let items : List (Name × String) := [
    (`Commonware.LawProof.ownerDropsOver_run,
      "the runtime's table meets the premise whenever the table it is built over does"),
    (`Commonware.LawProof.ownerDropsOver_quiet_run,
      "the premise holds at that table over owner types whose Drop runs no code"),
    (`Commonware.LawProof.OwnerDropsTests.not_run_over_locking,
      "the premise fails at that table over an owner type whose Drop takes a lock")]
  let mut lines := #["", "The premise at the runtime's own table, as the proofs state it:", "",
    "```text"]
  for (c, why) in items do
    unless (← getEnv).contains c do
      throwError "{c}: the owner section names it, and it does not exist"
    lines := lines ++ #[s!"{why}:"] ++ ((← ppStatement c).splitOn "\n").toArray.map ("  " ++ ·)
  return lines.push "```"

/-- The assumed law on the destructors of the owners that no generated table decodes. -/
def ownerLaw : Name := `Commonware.LawProof.OwnerDropsRun

/--
The interface statements whose premise `OwnerDropsRun callerOwners` is an artifact of their
proof: no run their statement describes drops a buffer that a caller made, and the premise comes
from a footprint lemma of the proof (`M.Within`, `M.NoIssue` or `M.Until` of buffer code, for
every buffer in every world). Each is to lose it. The headline page marks each and fails when
an entry no longer takes the premise, so the list only shrinks.
-/
def ownerArtifactsLeft : List Name := [
  `Commonware.Proofs.Interface.Journal.Real.live_script_real,
  `Commonware.Proofs.Interface.Journal.Real.realAppends,
  `Commonware.Proofs.Interface.Journal.Real.realFresh,
  `Commonware.Proofs.Interface.Journal.Real.append_script_real,
  `Commonware.Proofs.Interface.Journal.Real.script_healthy_real]

/--
The interface statements whose premise `OwnerDropsRun callerOwners` is needed: a run their
statement describes drops a buffer that a caller can make (a public function takes a `Bytes`,
`IoBuf` or `IoBufs`, or a type parameter whose value holds one). Each entry: the statement, one
sentence in plain words on what it asks of the caller, and the theorem that shows a table of
owners at which the premise holds. Such a statement is a headline with that sentence.
-/
def ownerPremiseReal : List (Name × String × Name) := []

/-- The position of the premise `OwnerDropsRun callerOwners` among the binders of a statement,
none when the statement does not take it. -/
def ownerPremiseAt? : Expr → Nat → Option Nat
  | .forallE _ d b bi, i =>
    if bi.isInstImplicit && d.isAppOfArity `Commonware.LawProof.OwnerDropsRun 1
        && (d.getArg! 0).isConstOf `Commonware.RawBytes.callerOwners then some i
    else ownerPremiseAt? b (i + 1)
  | _, _ => none

/-- The statement without its binder at position `i`, none when a later part of the statement
names that binder. -/
def withoutBinder? : Expr → Nat → Option Expr
  | .forallE _ _ b _, 0 => if b.hasLooseBVar 0 then none else some (b.lowerLooseBVars 1 1)
  | .forallE n d b bi, i + 1 => (withoutBinder? b i).map (.forallE n d · bi)
  | _, _ => none

/-- The laws under the premise on the destructors of owners: each theorem of `LawProof` and of
`Std/BufferLaws*` whose statement takes `OwnerDropsRun callerOwners`, without the premise and
with it, then the listed theorems among `heads` whose statements take it. A statement that
names the premise anywhere but at its binder fails the page. -/
def ownerPremiseLines (heads : Array Name) : CommandElabM (Array String) := do
  let env ← getEnv
  let lawModule (m : Name) : Bool :=
    (`Commonware.LawProof).isPrefixOf m || "Commonware.Std.BufferLaws".isPrefixOf m.toString
  let laws := (env.constants.fold (init := #[]) fun acc c ci =>
    if ci.isTheorem && !c.isInternal && lawModule (moduleOf env c)
        && (ownerPremiseAt? ci.type 0).isSome then acc.push c else acc).qsort
    (·.toString < ·.toString)
  let mut lines := #["", s!"### Laws under the premise: {laws.size}", "",
    "Each law of LawProof and Std/BufferLaws below takes the premise OwnerDropsRun callerOwners.",
    "The first form is its statement without the premise, the second the statement it has: the",
    "premise is the one binder they differ by. The statements of the lemmas and headlines whose",
    "proofs reach these laws take it too (HEADLINES.md prints each).", "", "```text"]
  for c in laws do
    let ci ← getConstInfo c
    let some i := ownerPremiseAt? ci.type 0 | continue
    let some bare := withoutBinder? ci.type i
      | throwError "{c}: its statement names OwnerDropsRun callerOwners beyond its binder"
    let pp (e : Expr) : CommandElabM (List String) := liftTermElabM do
      let opens := (printOpens c).map (OpenDecl.simple · [])
      withTheReader Core.Context (fun ctx => { ctx with openDecls := opens ++ ctx.openDecls }) do
        return ((← Meta.ppExpr e).pretty 90).splitOn "\n"
    let form (head : String) (ls : List String) : Array String :=
      (ls.mapIdx fun k l => (if k == 0 then head else "".pushn ' ' head.length) ++ l).toArray
    lines := lines ++ #[toString c] ++ form "  without: " (← pp bare)
      ++ form "  with:    " (← pp ci.type)
  lines := lines.push "```"
  let mut taking : Array Name := #[]
  let mut passing : Array Name := #[]
  for c in heads do
    let some ci := env.find? c | continue
    let some i := ownerPremiseAt? ci.type 0 | continue
    if taking.contains c || passing.contains c then continue
    if (withoutBinder? ci.type i).isSome then taking := taking.push c
    else passing := passing.push c
  lines := lines ++ #["",
    s!"Listed theorems whose statements take the premise: {taking.size + passing.size}.",
    "HEADLINES.md prints each statement with it. Each of the first list differs from its",
    "statement without the premise by that one binder: no later part of the statement names it",
    "(checked here).", ""]
  lines := lines ++ taking.map (s!"- {·}")
  lines := lines ++ #["",
    s!"Listed theorems that pass the premise on: {passing.size}. A later part of the",
    "statement names it: the instance argument of a definition that takes it too, such as the",
    "contract the statement is about, so the statement has no form without it.", ""]
  return lines ++ passing.map (s!"- {·}")

/-- The section of TRUST.md on the models that say less or other than what they model, from
`modelDefects`. Each constant of an item must exist. -/
def defectLines (env : Environment) : CommandElabM (Array String) := do
  let mut lines := #["", s!"## {defectsTitle}: {modelDefects.length}", "",
    "Each model below says less or other than what it models for some caller: a dependency,",
    "or the contract of the runtime. A statement whose cone reaches one of its constants rests",
    "on it, and its entry of HEADLINES.md names it. Each item says of which callers the model",
    "is still true. The generated code that reaches each item is computed from the generated",
    "files."]
  for d in modelDefects do
    let text := wrapWords 2 d.text
    lines := lines ++ text.mapIdx fun i l => if i == 0 then "- " ++ (l.drop 2).toString else l
    let users := if d.usersOf.isEmpty then d.consts else d.usersOf
    lines := lines ++ (← usersLines env d.users users)
  return lines

/-- The section of TRUST.md on the known defects of the translation, from `translationDefects`. -/
def knownLines : Array String := Id.run do
  let mut lines := #["", s!"## {knownTitle}: {translationDefects.length}", "",
    "Each item below is a place where the extractor, the meaning of Rust (Core) or a refusal",
    "rule of the extractor is known to differ from Rust, and is not fixed. A theorem about code",
    "that takes such a path can say what Rust does not do."]
  for d in translationDefects do
    let text := wrapWords 2 d
    lines := lines ++ text.mapIdx fun i l => if i == 0 then "- " ++ (l.drop 2).toString else l
  return lines

/-- The generated functions that differential/COVERAGE.md lists, each with `none` when no case
ran it, else the arms of its own body that ran and their count: the column "ran" names the
harnesses whose cases ran the function and ends with `hit/arms`. -/
def coverageMap : CommandElabM (Std.HashMap Name (Option (Nat × Nat))) := do
  let path := "../differential/COVERAGE.md"
  let text ← try IO.FS.readFile path catch _ => throwError "report: {path} is missing"
  let mut out : Std.HashMap Name (Option (Nat × Nat)) := {}
  for l in text.splitOn "\n" do
    let cells := tableCells l
    unless cells.size == 10 do continue
    let f := cells[1]!
    unless f.startsWith "`" && f.endsWith "`" && f.length > 2 do continue
    let n := (String.ofList ((f.toList.drop 1).dropLast)).toName
    let ran := cells[5]!
    if ran.isEmpty then
      out := out.insert n none
    else
      let arms := ((ran.splitOn " ").getLast?.getD "").splitOn "/"
      match arms with
      | [hit, all] =>
        match hit.toNat?, all.toNat? with
        | some h, some a => out := out.insert n (some (h, a))
        | _, _ => throwError "report: {path}: the column ran of {n} does not end with hit/arms"
      | _ => throwError "report: {path}: the column ran of {n} does not end with hit/arms"
  if out.isEmpty then throwError "report: {path} has no row of generated functions"
  return out

/-- The generated functions of this tree, from the lists the extractor writes, as
differential/coverage.lean reads them. -/
def generatedFunctionNames : IO (Array Name) := do
  let mut out := #[]
  for d in ← System.FilePath.readDir "Commonware/Extracted" do
    let file := d.path / "names-funs.txt"
    unless ← file.pathExists do continue
    for line in ← IO.FS.lines file do
      if line.isEmpty || line.startsWith "#" then continue
      out := out.push line.toName
  return out

/-- The summary line of differential/COVERAGE.md, which the differential suite writes, without
its label. -/
def coverageLine : CommandElabM String := do
  let path := "../differential/COVERAGE.md"
  let text ← try IO.FS.readFile path catch _ => throwError "report: {path} is missing"
  let some l := (text.splitOn "\n").find? (·.startsWith "coverage: ")
    | throwError "report: {path} has no line that starts with \"coverage: \". Run \
        verification/differential/run.sh to write it"
  let line := (l.drop "coverage: ".length).toString
  -- The file is as old as the last differential run. When the generated functions of the tree
  -- moved since, the line says by how many, so a page never passes its counts off as current.
  let listed ← coverageMap
  let funs ← generatedFunctionNames
  let current := funs.foldl (·.insert ·) ({} : NameSet)
  let added := (funs.filter fun f => !listed.contains f).size
  let gone := (listed.toArray.filter fun (f, _) => !current.contains f).size
  if added == 0 && gone == 0 then return line
  return line ++ s!". These counts are older than this tree, which has {funs.size} " ++
    s!"generated functions: {added} that the file does not list, and {gone} that it lists " ++
    "are gone. A run of verification/differential/run.sh rewrites the file"

/--
`#headlines "target" T .. adequacy "status" "text" ..` writes or checks the headline page,
the cones and the trust base. A name that does not exist is an error.
-/
elab "#headlines " items:headlineItem+ adequacy:adequacyItem* : command => do
  let env ← getEnv
  let ctx := mkCtx env
  let marked := ctx.marked
  let follow := ctx.follow
  let covered ← coverageMap
  let rc := { mkRestsCtx env (← loadConfigData) with
    defects := modelDefects.toArray.map fun d => (d.label, d.consts)
    coverage := covered }
  for d in modelDefects do
    for c in d.consts do
      unless env.contains c do
        throwError "modelDefects: the constant {c} of {d.label} does not exist"
  -- The opaque list of targets.toml against the declarations of the library.
  let decls := bodiedDecls env
  let bodied := blockedBodies env rc.data decls
  unless bodied.isEmpty do
    throwError m!"declarations with a body that a blocked entry of the opaque list of \
      targets.toml names: {bodied.toList}"
  let defaults := providedDefaults rc.data decls
  unless defaults.isEmpty do throwError m!"{"\n".intercalate defaults.toList}"
  -- Each entry: its theorem, its section, what it rests on, and whether its statement
  -- mentions generated code.
  let mut rested : Array Rested := #[]
  let mut extraAxioms := 0
  let mut page : Array String := #[]
  let mut vacuous : Array String := #[]
  let mut findings : Array String := #[]
  let mut scopeExamples : Array Name := #[]
  let mut assumed : Array String := #[]
  let mut handLines : Array String := #[]
  let mut codePremLines : Array String := #[]
  let mut headlinePremCount : Nat := 0
  -- The listed theorems whose statement reaches each item of code of a dependency without a model.
  let mut depReached : Std.HashMap String (Array Name) := {}
  let mut headlineHypConsts : Std.HashMap Name (Array Name) := {}
  let mut cones : Array String := #[]
  let mut worldLines : Array String := #[]
  let mut base : NameSet := {}
  let mut weakHits : Std.HashMap Name (Array Name) := {}
  let mut index := 0
  let mut aboutNone := 0
  let mut modelPage : Array String := #[]
  let mut modelCount := 0
  let mut lemmaPage : Array String := #[]
  let mut lemmaCount := 0
  let mut lemmaUnused := 0
  -- For each generated function that no case ran, the headlines whose statement reaches it.
  let mut unran : Std.HashMap Name Nat := {}
  -- The headlines over the interface and what of the proof layer their proofs use, whole and
  -- by clause of a structure value: the "serves" lines of the internal lemmas.
  let proofLayer (c : Name) := under proofRoots (moduleOf env c)
  let mut users : Array (Name × NameSet × Array (String × NameSet)) := #[]
  for item in items do
    let `(headlineItem| $_:str $id:ident $[vacuous_by $v:ident]? $[witness $_:ident]?
        $[finding%$fd]? $[scope%$sc]?) := item
      | throwUnsupportedSyntax
    let name ← headlineName id
    unless v.isNone && fd.isNone && sc.isNone && under [`Commonware.Proofs.Interface] (moduleOf env name) do
      continue
    let ci ← getConstInfo name
    let value := match ci with | .thmInfo i => i.value | .defnInfo i => i.value | _ => .sort .zero
    let whole := closure env true proofLayer (ci.type.getUsedConstants ++ value.getUsedConstants)
    let mut clauses := #[]
    for (fld, a) in clauseArgs env value do
      clauses := clauses.push (← clauseLabel fld, closure env true proofLayer a.getUsedConstants)
    users := users.push (name, whole, clauses)
  -- The bodies in which a panic runs the drops of its unwind (targets key unwind_edges).
  let unwindPats ← unwindPatterns
  for item in items do
    let `(headlineItem| $target:str $id:ident $[vacuous_by $v:ident]? $[witness $wid:ident]?
        $[finding%$fd]? $[scope%$sc]?) := item
      | throwUnsupportedSyntax
    let name ← headlineName id
    -- The witness of the premises must be a theorem of the library.
    let witness ← wid.mapM fun w => do
      let wn ← headlineName w
      unless (env.find? wn).any (·.isTheorem) do
        throwErrorAt w "the witness {wn} of {name} is no theorem"
      pure wn
    let ci ← getConstInfo name
    let (lines, flags) ← withRef id (report ctx name)
    -- The trust base: the full cone.
    let value := match ci with | .thmInfo v => v.value | .defnInfo v => v.value | _ => .sort .zero
    let cone := closure env true (fun _ => true)
      (ci.type.getUsedConstants ++ value.getUsedConstants)
    base := cone.foldl (·.insert ·) base
    for (site, _) in ctx.weak do
      if cone.contains site then
        weakHits := weakHits.insert site ((weakHits.getD site #[]).push name)
    -- The first line: what the statement is about.
    let (hyps, concl) := splitStatement ci.type
    -- A statement that binds nothing and states that something exists has no premise to
    -- witness. Any other may hide premises: in its binders, behind a definition, or in the
    -- clauses of a structure it builds.
    let noPremise := hyps.isEmpty && concl.isAppOf ``Exists
    let opensSurface (c : Name) := under proofRoots (moduleOf env c) ||
      (layerOf (moduleOf env c) == .generated &&
        (env.find? c).map (roleOf env c) == some Role.inst)
    let genIn (cs : Array Name) :=
      members env (closure env false opensSurface cs) .generated [.function]
    let direct := (concl.getUsedConstants.filter fun c =>
      layerOf (moduleOf env c) == .generated &&
        (env.find? c).map (roleOf env c) == some Role.function).qsort (·.toString < ·.toString)
    let inConcl := if direct.isEmpty then genIn concl.getUsedConstants else direct
    let inHyps := genIn (hyps.foldl (fun acc h => acc ++ h.getUsedConstants) #[])
    let first :=
      if inConcl.isEmpty && inHyps.isEmpty then
        "Mentions no generated definition: a statement about Lean written directly."
      else if inConcl.isEmpty then
        "Its only generated definitions sit inside premises."
      else
        let shown := (inConcl.extract 0 6).map rustPath
        let more := if inConcl.size > 6 then s!", and {inConcl.size - 6} more" else ""
        s!"About generated code: {", ".intercalate shown.toList}{more}."
    let stmt ← ppStatement name
    let posts ← liftTermElabM (readPosts ci.type)
    -- A wp judgment admits no undefined behaviour. A statement with only Always judgments
    -- holds of a run that reaches it, in the worlds before it.
    let posts := if posts.contains "every visited world: stated" &&
        !posts.any (fun p => p.startsWith "terminal: " && p != "terminal: not stated") then
      posts.push "undefined behaviour: not excluded, the claim covers the worlds before it"
      else posts
    let codePrem := premisesOf env marked follow name ci.type
    let opens := (printOpens name).map (OpenDecl.simple · [])
    let worlds ← liftTermElabM <|
      withTheReader Core.Context (fun c => { c with openDecls := opens ++ c.openDecls }) <|
        worldPremises ci.type
    unless codePrem.isEmpty do
      headlinePremCount := headlinePremCount + codePrem.size
      codePremLines := codePremLines ++ #["", s!"{name}:"] ++ codePrem.map fun p =>
        s!"  {p.binder.eraseMacroScopes}: {", ".intercalate p.ops.toList}"
    let hypConsts := hyps.foldl (fun acc h => acc ++ h.getUsedConstants) #[]
    for hc in hypConsts do
      let cur := headlineHypConsts.getD hc #[]
      unless cur.contains name do
        headlineHypConsts := headlineHypConsts.insert hc (cur.push name)
    let hand := handPremises env marked follow ci.type
    let rests := restsOn ctx rc (groupOf env) name codePrem.size flags cone
    let about := RanCount.of covered inConcl
    cones := cones ++ #["", s!"## {name}", "", s!"Target: {target.getString}.", "", "```text"] ++
      lines ++ ranConeLines rests ++ #["```"]
    -- Every member of the statement's cone is silent or named by the entry.
    let stmtCone := closure env false (fun _ => true) ci.type.getUsedConstants
    let genFns := members env stmtCone .generated [.function]
    let noUnwind := genFns.filter (!unwindSelected unwindPats ·)
    let dep := depCode env stmtCone
    let unmodelled := dep.filter fun d => !pendingDepCode.any (·.1 == d)
    unless unmodelled.isEmpty do
      throwErrorAt id m!"the statement of {name} reaches code of a dependency that has no model \
        (Core/DepCode.lean): {unmodelled.toList}"
    for d in dep do depReached := depReached.insert d ((depReached.getD d #[]).push name)
    let missing := unaccounted env (groupOf env) stmtCone rests
    -- A statement that reaches a thread local prints the scope T1 and T2 with what it rests on.
    let printedLines := rests.lines rc
    if threadLocalNames.any stmtCone.contains &&
        !(wrapWords 0 threadLocalScope).all printedLines.contains then
      throwErrorAt id m!"{name} reaches LocalKey.with, and what it rests on does not print the \
        scope of thread locals (T1 one thread, T2 no thread exit)"
    unless missing.isEmpty do
      throwErrorAt id m!"the entry of {name} does not name {missing.size} members of the cone \
        of its statement that are no generated code, meaning of Rust, model of a dependency \
        or part of Lean: {(missing.extract 0 8).toList}"
    unless hand.isEmpty do
      handLines := handLines ++ #["", s!"{name}:"] ++ hand.map fun (b, cs) =>
        s!"  {b.eraseMacroScopes}: {", ".intercalate cs.toList}"
    worldLines := worldLines ++ #["", s!"{name}:"] ++
      (if worlds.isEmpty then #["  none"] else worlds.map ("  " ++ ·))
    let flagLines := flags.foldl (fun acc f => acc ++ #[s!"  {f.kind}"] ++ Flag.lines f) #[]
    let block := #["", s!"### {name}", "", first, "", s!"Target: {target.getString}. " ++
        (← docLine name), "", "```lean", stmt, "```", "", "```text", "outcomes:"] ++
      (if posts.isEmpty then #["  no wp, wpv or Always judgment that the page reads: an " ++
          "equation, a fact about values, or judgments inside the fields of a structure"]
        else posts.map ("  " ++ ·)) ++
      #["premises about code (an operation with a body, or a method of a variable instance):"] ++
      (if codePrem.isEmpty then #["  none"] else codePrem.map fun p =>
        s!"  {p.binder.eraseMacroScopes}: {", ".intercalate p.ops.toList}") ++
      #["premises about constants written directly without a body:"] ++
      (if hand.isEmpty then #["  none"] else hand.map fun (b, cs) =>
        s!"  {b.eraseMacroScopes}: {", ".intercalate cs.toList}") ++
      rests.lines rc ++ wrapWords 0 (ranLine rests.ran about) ++
      wrapWords 0 (unwindLine noUnwind genFns.size) ++
      #[s!"world premises: {worlds.size}, listed in TRUST.md",
        s!"witness of the premises: {witnessText witness noPremise}",
        s!"flags: {flags.size}"] ++
      flagLines ++ #["```"]
    let generated := !(inConcl.isEmpty && inHyps.isEmpty)
    -- The entry of the status page. The match below decides its section.
    let (deps, shaped, boundary, weakIn) :=
      coneParts env (groupOf env) stmtCone ctx.weak rc.defects
    let entry : StatusEntry := {
      name, target := target.getString, kind := "headline", says := (← docLine name), posts,
      rests := { rests with printed := {} },
      gen := genFns.size, about := inConcl,
      aboutRan := (about.ran, about.total), deps, shaped, boundary, weak := weakIn,
      premises := codePrem.map fun p => toString p.binder.eraseMacroScopes,
      bodyOf := inConcl.filterMap fun c => (asyncParent? env c).map (c, ·),
      fields := statementFields env ci.type, witness, noPremise, noUnwind }
    match v, fd <|> sc with
    | _, some _ =>
      if sc.isSome then
        scopeExamples := scopeExamples.push name
        rested := rested.push (name, "scope", rests, generated)
        modifyEnv (statusExt.addEntry · { entry with kind := "scope" })
        continue
      findings := findings ++ block
      rested := rested.push (name, "finding", rests, generated)
      modifyEnv (statusExt.addEntry · { entry with kind := "finding" })
    | some vid, none =>
      rested := rested.push (name, "not a headline", rests, generated)
      modifyEnv (statusExt.addEntry · { entry with kind := "not a headline" })
      let vname ← headlineName vid
      vacuous := vacuous ++ #["", s!"### {name}", "", s!"Shown empty by {vname}: " ++
        (← docLine vname), ""] ++ block.extract 3 block.size
    | none, none =>
      if rests.laws.isEmpty && under headlineRoots (moduleOf env name) then
        index := index + 1
        if about.total > 0 && about.ran == 0 then aboutNone := aboutNone + 1
        for c in rests.neverRan do unran := unran.insert c (unran.getD c 0 + 1)
        if under [`Commonware.Proofs.Interface] (moduleOf env name) then page := page ++ block
        else
          modelPage := modelPage ++ block
          modelCount := modelCount + 1
        rested := rested.push (name, "headline", rests, generated)
        modifyEnv (statusExt.addEntry · entry)
        if flags.any (·.kind == "axiom") then extraAxioms := extraAxioms + 1
      else if rests.laws.isEmpty then
        -- An internal lemma, whatever its entry says: the interface statements whose proofs
        -- use it, by clause.
        let mut serves : Array String := #[]
        for (h, whole, clauses) in users do
          unless whole.contains name do continue
          let cs := (clauses.filter (·.2.contains name)).map (·.1)
          serves := serves.push
            (if cs.isEmpty then toString h else s!"{h}: {", ".intercalate cs.toList}")
        let servesLines := if serves.isEmpty then #["serves: no interface statement uses it"]
          else #["serves: the proofs of these interface statements use it:"] ++
            serves.foldl (fun acc s => acc ++ wrapWords 2 s) #[]
        lemmaCount := lemmaCount + 1
        if serves.isEmpty then lemmaUnused := lemmaUnused + 1
        lemmaPage := lemmaPage ++ block.pop ++ servesLines ++ #["```"]
        rested := rested.push (name, "lemma", rests, generated)
        modifyEnv (statusExt.addEntry · { entry with kind := "lemma" })
      else if let some (_, sentence, wit) := ownerPremiseReal.find? (·.1 == name) then
        -- An interface statement whose premise on the owner destructors is needed: a headline
        -- that says what it asks of the caller, with the table at which the premise holds.
        unless rests.laws.all (·.1 == ownerLaw) &&
            under [`Commonware.Proofs.Interface] (moduleOf env name) do
          throwErrorAt id m!"ownerPremiseReal names {name}: it is no interface statement whose \
            only assumed law is {ownerLaw}"
        unless (env.find? wit).any (·.isTheorem) do
          throwErrorAt id m!"the witness {wit} of the premise of {name} is no theorem"
        index := index + 1
        if about.total > 0 && about.ran == 0 then aboutNone := aboutNone + 1
        for c in rests.neverRan do unran := unran.insert c (unran.getD c 0 + 1)
        page := page ++ block.extract 0 3 ++
          wrapWords 0 s!"Rests on the caller: {sentence} Witness of the premise: {wit}." ++ #[""] ++
          block.extract 3 block.size
        rested := rested.push (name, "headline", rests, generated)
        modifyEnv (statusExt.addEntry · entry)
      else
        -- A statement that takes an assumed law is no headline, whatever its entry says. An
        -- interface statement that takes the premise on the owner destructors is listed in
        -- ownerArtifactsLeft (its proof brings the premise in) or in ownerPremiseReal.
        let artifact := ownerArtifactsLeft.contains name
        if rests.laws.any (·.1 == ownerLaw) && !artifact &&
            under [`Commonware.Proofs.Interface] (moduleOf env name) then
          throwErrorAt id m!"{name} takes {ownerLaw}. When no run its statement describes drops \
            a buffer that a caller made, its proof can do without it (the lemmas that turn a \
            footprint fact into a fact about one world can take Buf.Bufs instead). Otherwise list \
            it in ownerPremiseReal of Core/TrustPage.lean with its witness."
        let mut why : Array String := #[]
        for (b, real, _) in rests.laws do
          let status := if real then "a real instance at this use" else
            "no real instance at this use"
          why := why ++ #[s!"Rests on {b} ({status}): " ++ (← docLine b), ""]
        if artifact then
          why := why ++ wrapWords 0 ("ARTIFACT PREMISE LEFT: no run this statement " ++
            "describes drops a buffer that a caller made. The premise on the owner destructors " ++
            "comes from a footprint lemma of its proof and is to be removed " ++
            "(Core/TrustPage.lean, ownerArtifactsLeft).") ++ #[""]
        assumed := assumed ++ #["", s!"### {name}", ""] ++ why ++ block.extract 3 block.size
        rested := rested.push (name, "assumes", rests, generated)
        modifyEnv (statusExt.addEntry · { entry with kind := "assumes" })
  -- The list of ARTIFACT premises only shrinks: an entry that is no listed statement taking the
  -- premise fails the page.
  for n in ownerArtifactsLeft do
    unless rested.any (fun (m, k, r, _) => m == n && k == "assumes" &&
        r.laws.any (·.1 == ownerLaw)) do
      throwError m!"ownerArtifactsLeft of Core/TrustPage.lean names {n}, which is no listed \
        statement that takes {ownerLaw}: remove it from the list"
  -- A renamed read method would silently drop the reads line of every statement.
  for n in blobReadNames do
    unless env.contains n do
      throwError m!"blobReadNames of Core/RestsOn.lean names {n}, which does not exist"
  let artifactsLeft := (rested.filter fun (m, k, _, _) =>
    k == "assumes" && ownerArtifactsLeft.contains m).size
  -- The page.
  let headRests := rested.filter (·.2.1 == "headline")
  let noRunHeads := (headRests.filter fun (_, _, r, _) => r.ran.ran == 0).size
  let noGenHeads := (headRests.filter fun (_, _, r, _) => r.ran.total == 0).size
  -- The generated crates in which the targets key unwind_edges selects no body.
  let unwind ← unwindPatterns
  let crates :=
    ((← System.FilePath.readDir "Commonware/Extracted").map (·.fileName)).qsort (· < ·)
  let noUnwind := crates.filter fun c => !unwind.any (·.startsWith (c ++ "::"))
  let head := #["# Headline theorems", "",
    "Generated by #headlines in Commonware/Proofs/Headlines.lean. Do not edit. Run",
    "verification/lean/reports.sh to write it. The rules are in Commonware/Core/TrustPage.lean.",
    "The full cone of each headline is in HEADLINES-CONES.md. The trust base is in TRUST.md.",
    ""] ++ wrapWords 0 ("A headline is what a user of the code is promised: a theorem stated " ++
      "over the public functions of the crates and their documented behaviour " ++
      "(Proofs/Interface, where the statement guard checks every statement), or a theorem " ++
      "about the storage and crash model those statements are stated in. The refactor test " ++
      "measures whether a refactor that keeps the public functions and their documented " ++
      "behaviour changes one of these statements (verification/refactor/run.sh, STATUS.md, " ++
      "Refactor cost). Every other theorem that Commonware/Proofs/Headlines.lean lists is an " ++
      "internal lemma, whatever its entry says: LEMMAS.md lists each with the interface " ++
      "statements whose proofs use it.") ++ #["",
    "Each entry gives what the statement is about, the statement as Lean prints it, how its",
    "post treats each outcome (never, any, world unchanged only, stated), the premises about",
    "code, the witness of its premises (a theorem that exhibits, at the generated code, a case",
    "where every premise holds, none needed when the statement binds nothing and states that",
    "something exists, or none) and the flags. A post that accepts divergence is partial.",
    "\"every visited world\" is a prefix-closed statement: it holds in every world a run passes",
    "through, also when the run stops early.",
    ""] ++ wrapWords 0 ("A body that the targets key unwind_edges does not select passes a " ++
      "panic on to its caller without the destructors that Rust runs for the live locals of " ++
      "its frame while it unwinds. So a post that allows a panic, and a fact of every visited " ++
      "world, say nothing of the worlds those destructors pass through. A post whose panic " ++
      "is never shows that no panic happens, and so no unwind. README.md, State of the " ++
      "claims, lists the bodies the key selects" ++ (if noUnwind.isEmpty then "." else
        s!". It selects no body of {", ".intercalate noUnwind.toList}.")) ++ #["",
    "Under \"rests on\" each entry lists what its statement reaches besides generated code, the",
    "models of dependencies and the Lean kernel (Commonware/Core/RestsOn.lean): code without a",
    "body, about which the claim says nothing, assumed laws, hand models of Commonware's own",
    "code and the trusted entries of targets.toml with their kind of claim. An entry marked",
    "crate-wide leaves no trace in the Lean and counts for every statement that reaches a",
    "generated function of its crate.",
    ""] ++ wrapWords 0 ("The line \"differential\" of each entry counts the generated " ++
      "functions that its statement reaches and those that its conclusion is about, by how the " ++
      "cases of the differential suite ran them, as its last run wrote " ++
      "differential/COVERAGE.md: on every arm, on some arms only, or never. An arm is a branch " ++
      "of the function's own " ++
      "body, and a function without one ran on every arm once a case ran it. A function ran " ++
      "when a case called it, directly or through other code. HEADLINES-CONES.md names, per " ++
      "entry, the functions that ran on some arms only and those that never ran. The last " ++
      "section of this page lists the functions that no case ran by the number of headlines " ++
      "whose statement reaches them. " ++
      s!"Of the {index} headlines, {noRunHeads} reach no generated function that a case ran " ++
      s!"({noGenHeads} reach no generated function at all), and {aboutNone} are about " ++
      "generated functions none of which a case ran.") ++
    #["", s!"## Headlines over the public interface: {index - modelCount}"]
  let modelHead := #["", s!"## Headlines about the storage and crash model: {modelCount}", "",
    "The model of Commonware/Runtime that the statements above are stated in: the Storage and",
    "Blob contract with its crash states (README.md, Crashes)."]
  let lemmaHead := #["# Internal lemmas", "",
    "Generated by #headlines in Commonware/Proofs/Headlines.lean. Do not edit. Run",
    "verification/lean/reports.sh to write it. The rules are in Commonware/Core/TrustPage.lean.",
    ""] ++ wrapWords 0 ("Internal lemmas may change with any refactor of the code. Each " ++
      "theorem below is listed in Commonware/Proofs/Headlines.lean outside Proofs/Interface " ++
      "and the storage model: it may name internal functions, private fields or a call " ++
      "composed by hand, and the statement guard does not check it. A user of the code is " ++
      "promised only what HEADLINES.md lists. Each entry has the parts of an entry of " ++
      "HEADLINES.md and a line \"serves\": the interface statements whose proofs use the " ++
      "lemma, with the clauses of an interface structure whose proofs use it (a clause is " ++
      "about the public function its documentation quotes), or that no interface statement " ++
      "uses it.") ++
    #["", s!"## Internal lemmas: {lemmaCount}, of which no interface statement uses {lemmaUnused}"]
  let vacHead := #["", s!"## Not headlines: the premises cannot hold at the real store",
    "", "Each theorem below takes a premise that a theorem shows to be false at the generated",
    "store. It says nothing about the real code."]
  let assHead := #["", s!"## Not headlines: they rest on an assumed law", "",
    "Each theorem below takes as a premise a law about code that is assumed, not proved (an",
    "item of the guard's pending list). It holds of the real code only if that law does. The",
    "command lists here every entry whose statement takes such a law, whatever the entry says:",
    "no headline takes one."] ++ #[""] ++
    wrapWords 0 (s!"ARTIFACT PREMISE LEFT: {artifactsLeft}. " ++
      "These interface statements take OwnerDropsRun callerOwners although no run they " ++
      "describe drops a buffer that a caller made: the premise comes from a footprint lemma of " ++
      "their proofs and is to be removed. The page fails for an interface statement that takes " ++
      "the premise and is neither such an entry nor one whose premise is needed " ++
      "(Core/TrustPage.lean, ownerArtifactsLeft and ownerPremiseReal).")
  let findHead := #["", "## Findings: counterexamples and limits", ""] ++ scopeLines scopeExamples ++
    #["", "Each theorem below shows where the code or the model does less than one might expect.",
    "It is no guarantee."]
  let ranked := unran.toArray.qsort fun (a, n) (b, m) =>
    n > m || (n == m && a.toString < b.toString)
  let unranLines := #["", s!"## Generated functions that no case ran: {ranked.size}", ""] ++
    wrapWords 0 ("Each line gives a generated function that the statement of some headline " ++
      "reaches and that no case of the differential suite ran, with the number of headlines " ++
      "whose statement reaches it, most first.") ++ #["", "```text", "headlines  function"] ++
    ranked.map (fun (c, n) => s!"{padLeft (toString n) 9}  {c}") ++ #["```"]
  syncFile "../HEADLINES.md"
    ("\n".intercalate (head ++ page ++ modelHead ++ modelPage ++ assHead ++ assumed ++
      findHead ++ findings ++ vacHead ++ vacuous ++ unranLines).toList ++ "\n")
  syncFile "../LEMMAS.md" ("\n".intercalate (lemmaHead ++ lemmaPage).toList ++ "\n")
  syncFile "../HEADLINES-CONES.md" ("\n".intercalate (#["# Cones of the headline theorems",
    "", "Generated by #headlines in Commonware/Proofs/Headlines.lean. Do not edit.", ""] ++ key ++
    cones).toList ++ "\n")
  -- The trust base.
  let mut groups : Std.HashMap Char (Array Name) := {}
  for c in base do
    let some ci := env.find? c | continue
    if let some g := groupOf env c ci then groups := groups.insert g ((groups.getD g #[]).push c)
  let mut trust := #["# Trust base of the headline theorems", "",
    "Generated by #headlines in Commonware/Proofs/Headlines.lean. Do not edit. Run",
    "verification/lean/reports.sh to write it. The groups are defined in",
    "Commonware/Core/TrustPage.lean. Every declaration below is written directly in Lean or",
    "declared without a body, and the cone (statement or proof) of a theorem that",
    "Commonware/Proofs/Headlines.lean lists reaches it.",
    "Lean, its kernel, rustc's MIR and the extractor are trusted as well (README.md, The trust",
    "boundary)."]
  for (g, title) in groupTitles do
    let names := ((groups.getD g #[]).qsort (·.toString < ·.toString))
    trust := trust ++ #["", s!"## {title}: {names.size}", "", "```text"] ++
      byModule env 0 names ++ #["```"]
  trust := trust ++ trustSection env rc.data rested
  trust := trust ++ #["", "## Premises about constants written directly without a body", "",
    "Hypotheses of a listed theorem that name a constant of Std, Runtime, Glue, Core.Sync or",
    "Extracted that has no body. The fact is assumed of a constant that only Lean declares.", "",
    "```text"] ++ (if handLines.isEmpty then #["none"] else handLines) ++ #["```"]
  trust := trust ++ #["", "## (g) World premises of each headline", "",
    "The hypotheses that mention a world: idle, single owner, well formed.", "", "```text"] ++
    worldLines ++ #["```"]
  trust := trust ++ #["", "## Crash points", "",
    "The model lets the process die at a wait, at a yield and at an abort only (World.exec).",
    "A death anywhere else leaves a crash state of the world it happens in. That disk is a",
    "crash state at a modelled crash point of a run with the same oracle answers up to the",
    "death, or of the world that run returns in: after the death point the run completes",
    "nothing in the background, and a request in flight may have done nothing at a crash",
    "(Prog.death_covered, Runtime/DeathPoints.lean). So a judgment over every visited world",
    "(wpv, Always, IssuesSafe) covers a death at every point, and so does a wp judgment for",
    "every tape that rejects panic and divergence and states the crash invariant at the",
    "return and at every crash outcome (M.crashSafe_of_wp). A wp judgment that states it at",
    "the crash outcomes only covers the deaths up to the last wait or yield of a run: issue",
    "then return has no crash outcome at all (death_after_last_issue)."]
  trust := trust ++ #["", "## Unwinding", "",
    "A panic runs the drops on the unwind edge of the call, assert or drop that panicked (the",
    "leaves of rustc's elaborated cleanup chain), one entry per destructor call, then leaves the",
    "frame (M.unwinding, Core/Unwind.lean). A panic that leaves one of those drops aborts, after",
    "that value dropped its own later parts (Prog.unwindAll, Core/UnwindTests.lean, the select!",
    "tuple of pos_select_attack.rs m: Rust and the model abort at 132). The drop glue that the",
    "extractor writes for a struct or an enum drops the later parts too when the drop of a part",
    "panics, one stack entry each (M.dropParts in emit_types.rs, pos_select_attack.rs n: Rust",
    "and the model abort at 134). A callee",
    "that borrows values by &mut and was lent its caller's drops runs them after its own, on",
    "the values as it left them, where Rust's caller drops them next: a future of a coroutine of",
    "the crate, a generated function of the crate that unwind_edges selects and sync_lent",
    "names, also as the impl rustc chose for a trait method, and a trait method whose class",
    "field takes them at any Self (extractor/TRUSTED-RULES.md, LENT_METHODS: Iterator::next and",
    "next_back), every instance of which runs them on the iterator as it left it (Std/Iter.lean,",
    "the extractor tests rdx_uw_iter). A cleanup block that moved a new",
    "value into a part of them first (a drop and replace whose drop panicked) gives the lent",
    "that value. Any other call that changes a value it borrows by &mut and may panic after is",
    "refused where the caller would drop that value, unless the callee is a function of a",
    "dependency that changes it only after its last panic (extractor/TRUSTED-RULES.md,",
    "UNWIND_UNCHANGED). An await of a future that panics with its state as left (a model not on",
    "AWAIT_HANDS_BACK) is refused where its drop runs code (neg_await_receiver of",
    "extractor/tests/run.sh). This holds in the bodies that the targets key unwind_edges",
    "selects. Every other body ends at a panic without those drops (gen_plain_rdx_uw_call of",
    "extractor/tests/run.sh): the worlds",
    "Rust visits while it unwinds there are not visited, and crash safety of a run that panics",
    "is stated up to the panic. Post.panic is a Prop, so a theorem that rules a panic out holds",
    "with any cleanups (M.wp_unwinding). A drop of a future (M.cancel) runs its cleanups the",
    "same way (Prog.runAll, Prog.unwindAll).",
    "",
    "Arms the extractor claims unreachable. M.unreachable is a panic of the model",
    "(Core/Monad.lean), so a scope of cleanups around it would run them there. The extractor",
    "writes it in five places, and each is dead on every run of Rust and of the model: (1) the",
    "other arms of a read through a downcast (extractor emit_place.rs): MIR reads a field of a",
    "variant only after a switch on the discriminant of the same place, and the match is on the",
    "same value (through a reference made from a raw pointer the arm is M.ub instead); (2) the",
    "end of a call without a return edge (lower.rs): the callee returns an uninhabited type,",
    "whose Lean type is empty, so its model cannot return; (3) MIR's Unreachable terminator",
    "(lower.rs), which rustc writes where no run arrives, as the otherwise arm of a switch over",
    "every discriminant of an enum (core::hint::unreachable_unchecked, which could put it",
    "elsewhere, has no use in the extracted crates); (4) MIR's cleanup blocks (lower.rs): no",
    "edge leads there, the unwind edges are scopes of their own (drops_gen.rs); (5) the table of",
    "stored futures (dynfut.rs): a decode of the environment the extractor encoded for the same",
    "code, which Cell.dec_enc returns, and a code that no stored future has. The blocks that the",
    "extractor empties while it rewrites a body have no predecessor and are not written.",
    "unreachable!() is no such arm: it is a call of core::panicking, a panic in both.",
    "",
    "A poll gets its future as Pin<&mut Self>, so a future keeps what its poll wrote before a",
    "panic, and its owner drops it as left. A poll of Core or of a model hands that state back",
    "(PollOut.Panicked): the await drops it as the first entry of its unwind, a select! drops",
    "its tuple as left (Future.selectPollWith, Core/PanicStateTests.lean), the in-task join its",
    "two children (Future.joinPoll, futures::future::join), try_join_all its slice",
    "(Std/TryJoinAllDropTests.lean), FuturesUnordered the future at once (its task's Bomb). A",
    "select! owns the tuple of its branch futures: it drops it once, as the polls left it, after",
    "its await, at a panic, or when the frame is dropped while it waits, before the frame's",
    "values (extractor select.rs, Body::selects). A computation that a select!, a join or",
    "try_join_all polls (Future.branchPoll, Future.Child.poll) ran the drops of its own unwind in",
    "that poll and is spent after it, as a poisoned coroutine is. A data type is no computation:",
    "Rust's owner drops it after a panic of its poll. So a future that is a data type with a",
    "destructor becomes the computation that awaits it only where that computation drops it",
    "where Rust does: an await of a future that an impl Future hides, or a move of it (poll.rs",
    "hidden_uses refuses any other use, located), and never as an item that a generic callee",
    "takes as a computation (poll.rs embed_items) or as a type parameter that a generated poll or",
    "a model takes as one (exact.rs data_future_poll, data_future_to_model). A generated poll",
    "hands its state back too: each",
    "statement of its body that can panic hands back the state as Rust has it there (M.handBack,",
    "extractor poll.rs hand_back_plan): after the refill of a drop and replace, and a poll or a",
    "function of HANDS_BACK_MODELS that it calls is checked after its state is written back",
    "(PollOut.check, M.rethrow). Rust drop logs = Lean logs for these sites, also through inner",
    "polls, refills, temporaries, Pin::get_mut and overflow checks (the rdx_handback,",
    "rdx_hb_inner, rdx_hb_refill and rdx_hb_attack cases of extractor/tests/run.sh), in a",
    "select! (pos_select_handback.rs, pos_select_attack.rs) and in a FuturesUnordered",
    "(pos_unordered_handback.rs and the other pos_unordered cases). A site where that state is",
    "not followed (a call that may change the state before it panics, a view of the state whose",
    "write-back waits) is refused, located (the rdx_hb_neg and rdx_hb_view cases, whose Rust",
    "logs extractor/tests/droplogs states). FuturesOrdered hands its state back at the overflow",
    "of its outgoing index (Std/TryJoinAllDropTests.lean). One model does not: futures' Shared",
    "panics inside its poll when the future it shares panics (SharedCell.poll), and the drop of",
    "that handle does not run."]
  trust := trust ++ #["", "## Recursion", "",
    "A function that reaches itself, by a call of itself or through a callee that takes the",
    "instance of its own impl, is the fixed point of its body (M.fix, Core/Fix.lean). Its run",
    "at fuel n runs the body with the nested calls unfolded n levels deep and the deeper ones",
    "cut off as div. So it means its body with itself in place of its nested calls, on every",
    "world (M.fix_unfold, M.wp_fix, Core/FixLaws.lean), and it is unfolded no further than any",
    "function that its body does not unfold further (M.fix_least). The extractor writes the",
    "proof that the body is monotone (M.FMono, the tactic fmono_step), and Lean checks it. The",
    "tactic does not prove it when the function of the fixed point is kept in data, as by a",
    "Debug impl that formats a value of its own type (the format machinery keeps the instance",
    "in an Argument value): the Lean build then fails at that theorem, whose doc names the Rust",
    "function and its location (extractor/tests/inputs/lean_fix_debug.rs).",
    "",
    "A recursion that never returns has the outcome div, as a loop that never exits",
    "(M.fix_div_of_approx). Rust overflows its stack there and aborts, or loops where it",
    "reuses the frame. Neither returns, so a post that rules out divergence rules out both,",
    "and a partial post says nothing of such a run. The stack is not modelled: a recursion that",
    "returns, panics or diverges here may overflow the stack in Rust at some depth, as an",
    "allocation that the model grants may fail there. The overflow aborts the process: a death,",
    "which the section Crash points covers at every point. So a judgment over every visited",
    "world holds of it, and a statement about the value returned holds of the runs that do not",
    "overflow. A panic of a nested call unwinds through the frames of the calls above it, each",
    "running its own drops, in a body that the targets key unwind_edges selects (section",
    "Unwinding).",
    "",
    "Refused, located (extractor assemble.rs, emit_types.rs): two or more functions that reach",
    "each other, also through a closure, an async body or a stored future. A recursive function",
    "with type parameters or instance binders. A knot in a generic impl or at a pinned bound. A",
    "recursive function that takes its caller's drops as lent (LENT_METHODS, sync_lent). A",
    "destructor that reaches itself: a type with a field that names it again and needs a drop,",
    "or a Drop impl whose drop drops a value of its own type. An unsizing to a trait object other",
    "than a stored future or a dyn Debug value is refused where it is made, and so is a call",
    "through a function pointer inside a function it may call (fnptr.rs). Rust values and drop",
    "logs = Lean ones:",
    "extractor/tests/inputs/lean_fix_direct.rs, lean_fix_mut.rs, lean_fix_spin.rs,",
    "lean_fix_item.rs, lean_fix_turn.rs, rdx_fix_drops.rs."]
  trust := trust ++ #["", "## Reads that overlap a mutation", "",
    "Checked. The model takes a read at the instant it completes: it sees the bytes visible",
    "then, with each write or resize of its blob still in flight ordered and cut as a crash",
    "would (readView, Runtime/CompleteBlob.lean). The contract allows more (runtime/src/lib.rs,",
    "Blob, Concurrency): \"A read that overlaps a write or resize is not an atomic snapshot and",
    "may observe different stages of that mutation.\" The two agree on a read that no write or",
    "resize of its blob overlaps: it sees exactly the visible bytes (complete_read_quiet). Every",
    "read of the generated code is such a read in the theorems that cover it. A read issued on",
    "an idle world is the only request in flight until its reply (wp_read_at_alone, from the",
    "premise of wp_read_at and wp_readAtFut). A started read keeps its blob Steady",
    "until its reply: no write, resize or close of it is pending (ReadTicket.quiet, from the",
    "premise of ReadTicket.of_issue). Two checks of Proofs/ReadSites.lean fail the build:",
    "- #check_read_sites, unless every generated function that calls a read method of Blob",
    "  (read_at, read_at_buf, start_read_many, read_many) or of its impl for Arc<B> is listed",
    "  with a theorem whose statement reaches it and whose proof uses one of these rules. The",
    "  impl for Arc<B> forwards each read to the blob the Arc holds (Proofs/ArcBlob.lean), so",
    "  each forwarder is a site. The model leaves read_at_buf and read_many uninterpreted: no",
    "  proof can take a reply from them, and a site that calls only those needs no rule. The",
    "  sites: Inner.load, recoverable_prefix_len_at_most, read_last_valid_page,",
    "  get_page_with_checksum_from_blob, start_batch, and read_at, start_read_many,",
    "  read_at_buf and read_many of Arc<B>.",
    "- #check_read_cones, unless no declaration that a checked declaration reaches takes a reply",
    "  from the model itself. Checked: every declaration of every kind in every module Lean",
    "  numbers after the model's read that imports generated code, whatever its name. The walk",
    "  reads every kind (the value of an opaque constant too) and those modules. Such a",
    "  declaration mentions Disk.completeRead or readView, is an axiom, or needs them unfolded:",
    "  the kernel checks each one that can reach them again with the two as axioms, so a reply",
    "  computed by rfl, decide or simp without naming the read fails too. Only the laws of",
    "  quietReads may: the read",
    "  rules, and laws whose claim holds of a read that overlaps a mutation as well (a premise",
    "  that none is in flight, the read alone in flight, the reply as readView, or nothing",
    "  about the bytes of the reply). The statement of each law has the shape of its kind",
    "  (ReadSites.lawShape).",
    "A read with a write of its blob pending has neither premise (rules_refuse_pending_write), and",
    "a proof that applies the idle rule there does not check (a test in Proofs/ReadSites.lean).",
    "What the checks do not see: the claim of a law of quietReads is checked by the shape of its",
    "statement, not by its proof. A declaration that no declaration of the proofs reaches is not",
    "checked. Disk.complete, the model's own use of the read, is not entered (readModelDefs)."]
  trust := trust ++ #["", "## Ownership of handles", "",
    "Assumed where stated. A handle to a blob is owned in three ways in generated code:",
    "- Arc<Blob> is counted in the runtime and storage crates (memory = [\"arc\"] in",
    "  verification/targets.toml, Std/Arc.lean): a clone adds one to a count cell, a drop takes",
    "  one off, and the drop that takes it from 1 to 0 drops the blob, which closes it. So the",
    "  blob closes once, at the drop of its last clone, as in Rust.",
    "- A bare Blob closes on every drop (Glue/Destructors.lean: Destruct Blob is Blob.close).",
    "  The trait Blob has no Clone bound, so generic code cannot clone a bare Blob: each is one",
    "  open (runtime/src/lib.rs: \"A blob represents one open\"). Blob.close issues the close,",
    "  which takes effect at its issue (Request.instant, Core/Exec.lean): the lease is released",
    "  at once, with no wait, no oracle answer and no crash point, as Rust's drop releases the",
    "  open (storage/pending.rs: \"Dropping a handle performs no I/O\"). Requests issued through",
    "  the handle stay in flight, and the next open of the blob waits for them (Disk.drains).",
    "- A dropped Handle drops its future where it stands (Std/HandleDrop.lean, drop_models in",
    "  verification/targets.toml): it runs what the future owes and cancels no issued request. A",
    "  ready handle drops its result until an await or a ready poll takes it out (drop_ready), as",
    "  tokio's Receiver::drop does. A poll that returns the result leaves the spent handle",
    "  (Std/Handle.lean, Handle.spent): its next poll or await panics, as tokio's receiver",
    "  panics when polled after it completed, and its drop runs nothing (drop_spent). A single",
    "  poll of a spent handle draws the task budget first, so the model may answer None where",
    "  Rust panics. The handle of a started read or sync runs nothing: the buffers",
    "  of a read reply are made by the poll that reads it, so a dropped read leaves its reply as",
    "  bytes in the world (Glue/ReadManyLaws.lean). Rust drops those buffers at the drop of the",
    "  handle when the reply was sent, else at the send. So no theorem bounds the memory of the",
    "  process by the handles a caller holds while a dropped read is pending. Generated code never",
    "  drops a handle it awaited (drops.rs finishes_empty, borrows.rs refuses an await through",
    "  &mut): drop_after_await_runs_again shows what such a hand-written sequence would run."]
  trust := trust ++ #["", "## Mutations of a removed blob", "",
    "Checked against Storage::remove, Write-after-remove (runtime/src/lib.rs): \"[Blob::write_at]",
    "without [WriteOptions::SYNC] and [Blob::resize] act on the removed blob as they do on a",
    "stored one\" and \"Nothing written to a removed blob can become durable. [Blob::sync],",
    "[Blob::start_sync] and [Blob::write_at] with [WriteOptions::SYNC] either succeed or return",
    "[Error::BlobMissing]. The bytes of such a write are visible to the removed blob's handles",
    "in both cases. A write whose offsets [Blob::write_at] rejects returns",
    "[Error::OffsetOverflow] instead, as it does on a stored blob.\" In the model",
    "(Disk.completeWrite, Disk.completeResize, Disk.completeSync,",
    "Disk.interrupt) a write without SYNC and a resize act as on a stored blob, failed and",
    "interrupted ones included (failed_write_logs, failed_resize_between,",
    "Disk.interrupt_resize_between). A SYNC write, a sync and a start_sync reply Ok or",
    "blobMissing with the written bytes visible, and nothing else replies blobMissing but a",
    "remove of a name that is not linked (complete_blobMissing). An empty SYNC write may reply",
    "blobMissing too: the paragraph allows it and the write changes nothing either way. No",
    "backend does. A write at an offset no blob can have replies offsetOverflow first, empty",
    "or not, on a removed blob too (Disk.empty_write_far_offsetOverflow, Disk.completeWrite_error).",
    "Nothing becomes durable: an Ok remove",
    "leaves the object with no name and a settled entry (complete_remove_ok_gone,",
    "complete_remove_partition_ok_gone), and every crash state of every world a computation then",
    "passes through holds it as an empty tombstone (M.always_gone). Wider than the words: an",
    "injected failure, the model of an I/O error, can end each of these calls on a removed blob",
    "as on a stored one. The differential replay rejects the two behaviours the paragraph forbids",
    "(verification/differential/rejected)."]
  trust := trust ++ #["", "## Storage contract points the model narrows", "",
    "Assumed. Each sentence of the Storage and Blob docs (runtime/src/lib.rs) was compared with",
    "the model. Where the model allows less than the words, the difference is a premise:", "",
    "- Blob layouts. Storage::open_versioned: \"Reopening an existing blob honors the layout",
    "  recorded in its header when the runtime's configured layout range allows it, and returns",
    "  [Error::BlobLayoutMismatch] otherwise.\" The model has one layout, V1: blob data starts at",
    "  dataOffset = 4096 (Runtime/FileOps.lean). Premise: every blob a run reopens has a V1",
    "  header, and the runtime's layout range contains V1, as the default BlobLayout::ALL does.",
    "  Then Rust never returns BlobLayoutMismatch, and \"New blobs are created with the latest",
    "  layout allowed by the runtime\" is V1. The model still lets every open fail with an",
    "  injected error, which is how Error.ofRust maps BlobLayoutMismatch, with no effect on a",
    "  known blob. A blob of layout V0 (data at offset 8) is outside the model.",
    "- Blob versions need no premise: \"If the blob's version is not in `versions`, returns",
    "  [Error::BlobVersionMismatch]\" holds in the model in both directions",
    "  (open_version_mismatch, complete_blobVersionMismatch).",
    "- Partition names. \"On case-insensitive filesystems, partition names that differ only by",
    "  letter case must not both be used.\" The model compares names exactly. Premise: the",
    "  partitions a run uses do not differ only by letter case.",
    "- Errors the docs do not name. Where the docs name no error, the model replies the typed",
    "  error that every backend returns there: offsetOverflow for a resize past the largest",
    "  length (memory/mod.rs, tokio/blob.rs, iouring.rs), and partitionNameInvalid for a",
    "  partition name that the docs say \"will return an error\" (validate_partition_name). Any",
    "  other failure is an injected error.",
    "- The largest offset. The docs leave \"an offset a blob can have\" to the runtime. The model",
    "  fixes it as every backend checks a nonempty write: a physical offset (offset plus",
    "  dataOffset) of at most fileMax = i64::MAX. Premise: the runtime's blobs can have exactly",
    "  these offsets.",
    "- Reads past the largest offset. Blob::read_at_buf: \"A range whose end is not an offset a",
    "  blob can have may fail with another error instead.\" The model reads \"another error\" as",
    "  the typed errors the backends reply there, besides injected ones: a nonempty range past",
    "  the end whose physical end passes i64::MAX replies blobInsufficientLength or",
    "  offsetOverflow, one answer decides (read_far_offsetOverflow, read_past_end). tokio/blob.rs",
    "  replies OffsetOverflow to an uncached read whose physical start passes i64::MAX. A read",
    "  whose physical end passes u64::MAX, or whose length passes isize::MAX, replies",
    "  offsetOverflow, as every backend does (read_offsetOverflow). An empty range whose physical",
    "  start passes i64::MAX replies Ok or offsetOverflow, one answer decides (empty_read_far):",
    "  every backend replies Ok. Premise: a runtime replies no other typed error there.",
    "- Reads that overlap a mutation: see that section.",
    "- Reopening a blob while requests of its earlier open are in flight. The docs: \"Opening",
    "  the blob again after every handle to this open is dropped waits for such a mutation to",
    "  finish\". The model replies an injected error when such a request is still pending at the",
    "  open's completion (Runtime/CompleteStorage.lean), and opens when a background pass",
    "  completed it first. Rust's run is one of the model's runs. The extra failure is wider.",
    s!"- Blob::write_at keeps its buffers: see {defectsTitle}."]
  trust := trust ++ #["", "## Allocation", "",
    "Assumed. Every allocation succeeds and stays below 2^62 bytes: Rust aborts the process",
    "when an allocation fails, and the model has no outcome for that. Capacity overflow panics",
    "are modelled for Vec::with_capacity and VecDeque::with_capacity when the capacity times",
    "the element size is 2^63 or more (Std/WriteBack.lean, Std/Deque.lean), for vec![x; n] the",
    "same way (Std/VecClone.lean), for hashbrown's HashTable::with_capacity and the growth of",
    "HashTable::insert_unique when the buckets or their layout pass isize::MAX",
    "(Std/HashTableOps.lean), for Vec::push when",
    "the length would pass usize::MAX, which only a zero-sized type reaches",
    "(Std/Collections.lean), and for BytesMut::with_capacity and the growth of",
    "BytesMut::extend_from_slice above isize::MAX (Std/BytesMutRaw.lean).",
    "IoBufMut::with_capacity and IoBufMut::zeroed are generated: they",
    "panic when Layout::from_size_align refuses the size (Core/RawPtr.lean). Not modelled: the",
    "panic of Vec::push of a sized type, which needs a vector above 2^62 bytes (the Vec model",
    "holds no capacity).",
    "A size that no buffer can have is an error where the code checks it: Blob::read_at and",
    "read_many return OffsetOverflow for a read of more than isize::MAX bytes or a batch whose",
    "ranges cannot share one buffer (Runtime/BlobErrorLaws.lean, Runtime/ReadMany.lean), and",
    "the generated View::read_at of the paged buffer does so through Layout::array.",
    "Generated callers: Vec::push in codec read_vec of U16, U32 and U64, runtime",
    "RetireGuard::drop and Subscription::joining, storage Partition::indices,",
    "Writable::recover and Recovery::open. VecDeque::with_capacity has no generated caller.",
    "Assumed the same way: the operating system's random source answers. ahash's",
    "RandomState::new reads it on its first call in a process and panics when the read fails",
    "(Std/Sets.lean instDefaultAhashRandomState)."]
  let heads ← items.mapM fun item => headlineName item.raw[1]
  trust := trust ++ ownerLines env ++ (← ownerWitnessLines) ++ (← ownerPremiseLines heads)
  let stale := stalePendingDepCode env
  unless stale.isEmpty do
    throwError m!"pendingDepCode names items that no generated declaration holds: {stale.toList}"
  let named := unpendingNamed env
  unless named.isEmpty do
    throwError m!"generated functions name code of a dependency that has no model \
      (Core/DepCode.lean): {named.toList}"
  let diffDep := diffDepCode env
  for (m, items) in diffDep do
    let unmodelled := items.filter fun d => !pendingDepCode.any (·.1 == d)
    unless unmodelled.isEmpty do
      throwError m!"the differential harness module {m} reaches code of a dependency that has no \
        model (Core/DepCode.lean): {unmodelled.toList}"
  trust := trust ++ depCodeLines env depReached (diffReached diffDep)
  trust := trust ++ (← defectLines env) ++ knownLines
  trust := trust ++ (← refusedLines)
  trust := trust ++ #["", "## Extractor rules", ""] ++ (← extractorRules)
  -- The sites of generated code with a weak atomic ordering, each with its note.
  let sites := (ctx.weak.toArray.map (·.1)).qsort (·.toString < ·.toString)
  for site in sites do
    unless weakSiteNotes.any (·.1 == site) do
      throwError "{site} accesses an atomic with a weak ordering ({weakText
        (ctx.weak.getD site #[])}) and has no entry in weakSiteNotes of Core/TrustPage.lean"
  for (site, _) in weakSiteNotes do
    unless ctx.weak.contains site do
      throwError "weakSiteNotes of Core/TrustPage.lean names {site}, which is no generated \
        function with a weak atomic ordering"
  trust := trust ++ #["",
    s!"## Atomic accesses weaker than SeqCst in generated code: {sites.size}", "",
    "Each generated function below passes an ordering other than SeqCst to an atomic",
    "operation. They are found in the generated code. In a crate extracted with the switch",
    "memory = [\"weak\"] the access runs on the weak memory (Core/WeakSync.lean), otherwise as",
    "one SeqCst step on a cell. Every site rests on these two assumptions:", "",
    "  Atomics follow C++20 without load buffering: no read takes its value from a store that",
    "  comes after it in program order and reads-from. RC11 has the same axiom (sb + rf",
    "  acyclic), so here the model and RC11 agree (verification/rc11/README.md). It is a",
    "  difference from C++20, which allows such outcomes, and from ARMv8: assumed of the",
    "  compiled code, not derived. LLVM may move a later store above a Relaxed load, and ARMv8",
    "  CPUs may run such a store first. x86-64 CPUs never do. The assumption is about every",
    "  atomic access with a weak ordering, read-modify-writes included, not about some of",
    "  them.", "",
    "  SeqCst accesses: the model runs each at its place in one order along program order and",
    "  reads-from (sb + rf + psc acyclic), where RC11 asks only that sb + rf and psc each be",
    "  acyclic (psc: RC11's order of SeqCst accesses and fences). The reference check against",
    "  herd7's rc11.cat (verification/rc11/README.md) finds this the one difference of the",
    "  model from RC11, in programs that mix SeqCst with weaker accesses. Smallest witness,",
    "  where RC11 allows r0 = 1, r1 = 0 and the model forbids it:",
    "    T0: store(x0, 1, SeqCst); store(x1, 1, Relaxed)",
    "    T1: r0 = load(x1, Relaxed); if r0 == 1 { r1 = load(x0, SeqCst) }",
    "  So a proof over the model could miss that behaviour. LLVM and ARMv8 CPUs produce such",
    "  outcomes (a later store made visible before an earlier SeqCst store, stlr; litmus",
    "  scWeak and p13 in Core/WeakRC11Audit.lean). x86-64 CPUs do not. The extractor refuses",
    "  a SeqCst access in a crate with the weak switch unless targets.toml lists its function",
    "  under seqcst_sites with a reason (TRUSTED-RULES.md). No generated access is SeqCst",
    "  today.",
    "",
    "Core/Weak.lean gives these orderings their meaning by views, and Core/WeakRC11.lean checks",
    "it against an axiomatic RC11 on a litmus corpus. A crate extracted with the switch",
    "memory = [\"weak\"] runs its atomics on it (Core/WeakSync.lean). For each site the page",
    "says where its accesses run and which theorems cover it: a theorem whose statement names",
    "the function of the site and whose proof uses a theorem of the weak semantics",
    "(Core/Weak*.lean), as Lean records them. A site that no theorem covers also rests on its",
    "note: why its results are results Rust can give there. The note names the theorem of the",
    "weak semantics that covers the pattern of the site, and says whether the property survives",
    "load buffering.",
    "",
    "A weak access runs with the view of its task (Core/WeakWorld.lean). M.par interleaves two",
    "tasks with a view each: forked from the parent, joined back when they return. M.both,",
    "M.join and M.select share one view, so a weak access in their sides is undefined behaviour",
    "there and no theorem accepts such a run (M.noWeak, Core/Conc.lean). M.joinUntil, Future.join",
    "and Future.select interleave futures that one task polls, with the view of that task.",
    "", "```text"]
  for site in sites do
    let (_, note, loom) := (weakSiteNotes.find? (·.1 == site)).getD (site, #[], "")
    let hNames := (weakHits.getD site #[]).qsort (·.toString < ·.toString)
    let hs := hNames.map toString
    let acc := ctx.weak.getD site #[]
    let by_ := (ctx.coveredBy site).map toString
    trust := trust ++ #[rustPath site, s!"  accesses: {weakText acc}",
      if onWeakMemory acc then "  runs: on the weak memory"
        else "  runs: as one SeqCst step on a cell"] ++
      #[if by_.isEmpty then "  covered by: no theorem"
        else s!"  covered by: {", ".intercalate by_.toList}"] ++
      #["  note:"] ++ note.map ("    " ++ ·) ++ #[s!"  loom test: {loom}"] ++
      (if hs.isEmpty then #["  headlines whose cone contains it: none"]
        else match weakSitePremise.lookup site with
        | some p =>
          #[s!"  headlines whose cone contains it: {hs.size}, and where each carries {p}:"] ++
            hNames.foldl (fun acc h => acc ++ #[s!"    {h}", s!"      {premiseWhere env p site h}"])
              #[]
        | none => titled 2 s!"headlines whose cone contains it: {hs.size}" hs) ++ #[""]
  trust := (if sites.isEmpty then trust.push "none" else trust.pop) ++ #["```"]
  let findPend (b c : Name) : Option Pending :=
    ctx.pending.find? fun p => p.bundle == b && p.const == c
  let pend := sortDedup (ctx.items.map fun (b, h) =>
    match findPend b h.const with
    | some p => s!"  {b}: {h.text} ({p.owner}). {p.reason}"
    | none => s!"  {b}: {h.text}")
  let pendReg := sortDedup (ctx.pending.map fun p => s!"{p.bundle}:{p.const}")
  let pendNote :=
    if pend.size == pendReg.size then
      "Facts about code with a body that bundles still assume. BUNDLES.md has the uses."
    else
      s!"Facts about code with a body that bundles still assume ({pend.size} mentions from " ++
      s!"{pendReg.size} bundle_pending entries, matching BUNDLES.md: a trait method entry " ++
      "covers each concrete instance). BUNDLES.md has the uses."
  trust := trust ++ #["", s!"## Pending items of the guard: {pend.size}", "",
    pendNote, "", "```text"] ++ pend ++ #["```"]
  let normReason (s : String) : String :=
    " ".intercalate (((s.splitOn "\n").map (·.trimAscii.toString)).filter (!·.isEmpty))
  let mut scopedMap : Std.HashMap Name (Array String) := {}
  let mut globalExcs : Array String := #[]
  for a in ctx.allowed do
    let line := s!"  {a.const}: {normReason a.reason}"
    if a.bundle.isAnonymous then
      globalExcs := globalExcs.push line
    else
      scopedMap := scopedMap.insert a.bundle ((scopedMap.getD a.bundle #[]).push line)
  let crcBundle := `Commonware.Proofs.Metadata.Real.CrcOk
  let mut excBundles := (scopedMap.toArray.map (·.1)).qsort (·.toString < ·.toString)
  if ctx.marked.contains crcBundle && !scopedMap.contains crcBundle then
    excBundles := (excBundles.push crcBundle).qsort (·.toString < ·.toString)
  let mut excLines : Array String := #[]
  let mut scopedCount : Nat := 0
  for b in excBundles do
    let ls := sortDedup (scopedMap.getD b #[])
    scopedCount := scopedCount + ls.size
    let shown := if ls.isEmpty then #["  (no scoped entries, uses global exceptions)"] else ls
    let tag := if b == crcBundle then " [CRC proviso: no collision]" else ""
    let hs := ((headlineHypConsts.getD b #[]).map toString).qsort (· < ·)
    let hText := if hs.isEmpty then "none" else ", ".intercalate hs.toList
    excLines := excLines ++ #[s!"{b}{tag}:"] ++ shown ++
      #[s!"  listed headlines taking it directly: {hText}"]
  let globalLines := sortDedup globalExcs
  unless globalLines.isEmpty do
    excLines := excLines ++ #["global (_):"] ++ globalLines
  trust := trust ++ #["",
    s!"## Scoped bundle exceptions: {excBundles.size} bundles ({scopedCount} entries)", "",
    "Constants with a body that a marked bundle may mention via bundle_exception",
    "(BundleGuard.allowedExt). Each entry is a premise on values or disk contents rather than",
    "a code law. Commonware.Proofs.Metadata.Real.CrcOk is the CRC proviso: no collision.",
    "", "```text"] ++
    (if excLines.isEmpty then #["none"] else excLines) ++ #["```"]
  let laws := codeLaws env marked follow ctx.inHyps
  let allPrems := allPremises env marked follow
  let mut lawLines : Array String := #[]
  for (c, ops) in laws do
    let hs := ((headlineHypConsts.getD c #[]).map toString).qsort (· < ·)
    let hText := if hs.isEmpty then "none" else ", ".intercalate hs.toList
    lawLines := lawLines ++ #[s!"  {c}: {", ".intercalate ops.toList}",
      s!"    listed headlines taking it directly: {hText}"]
  trust := trust ++ #["", s!"## Unmarked code-law candidates: {laws.size}", "",
    "Unmarked definitions of propositions, of any module the walks look through, used in a",
    "theorem hypothesis, whose walk reaches an operation (Core/PremiseCheck.lean).", "",
    "```text"] ++
    (if lawLines.isEmpty then #["none"] else lawLines) ++ #["```"]
  trust := trust ++ #["",
    s!"## Inline premises about code: {allPrems.size} across the use sites " ++
      s!"({headlinePremCount} on listed headlines)", "",
    "Hypotheses that reach an operation with a body or a trait method at a variable instance",
    "(Core/PremiseCheck.lean), of the use sites: the declarations of any kind of every module",
    "that can name guarded code, but generated code (BundleGuard.isSite). Listed below for the",
    "headlines. Run #report_premises for the full list.", "", "```text"] ++
    (if codePremLines.isEmpty then #["none"] else codePremLines) ++ #["```"]
  let mut adq := #[]
  for a in adequacy do
    let `(adequacyItem| adequacy $st:str $txt:str) := a | throwUnsupportedSyntax
    unless statuses.contains st.getString do
      throwErrorAt st "adequacy status must be one of {statuses}"
    adq := adq.push s!"- {st.getString}: {txt.getString}"
  let coverage ← coverageLine
  trust := trust ++ (← censusLines)
  trust := trust ++ #["", s!"## Adequacy: {adq.size}", "",
    "What a reader must accept about the link between the Lean model and the running system,",
    "each marked assumed, argued, tested or proved.", ""] ++ adq ++
    #["", "The differential suite, as its last run wrote differential/COVERAGE.md:", "",
      "```text"] ++ wrapWords 0 coverage ++ #["```"]
  syncFile "../TRUST.md" ("\n".intercalate trust.toList ++ "\n")
  -- For each assumed law: what it says, and the reasons of its pending entries.
  let mut lawNotes : Array (Name × String × Array String) := #[]
  for (b, _, _, _) in lawIndex rested do
    let reasons := sortDedup ((ctx.pending.filter (·.bundle == b)).map (·.reason))
    lawNotes := lawNotes.push (b, ← docLine b, reasons)
  syncPart "../README.md"
    (stateLines rc rested extraAxioms translationDefects.length coverage lawNotes
      { iface := index - modelCount, model := modelCount, lemmas := lemmaCount,
        unused := lemmaUnused } (← unwindPatterns))

end Commonware.TrustReport
