import Commonware.Core.BundleGuard

/-!
# The check of the hypothesis bundles

`#check_bundles` walks every marked bundle at its declaration and at every use, judges each
mention by the rule of `Commonware/Core/BundleGuard.lean` and prints the report: every
bundle, where it is defined, the code without a body it still assumes facts about, its
exceptions, its pending items and the items that fail.

```text
 error     a mention with a body that has no exception and no pending entry
 error     entries of the lists that match nothing, and proof modules that the file with
           the command does not import
 warning   the pending items
 error     a report file that differs from the report
 info      the report, with the unmarked candidates at its end, when no file is given
```

A candidate is a structure, a class or a definition of a proposition of proof code that is
not marked, occurs in a hypothesis of a theorem and mentions guarded code.
-/

namespace Commonware.BundleGuard

open Lean Elab Command

/-- Constants the walks look through (`looksThrough` with `start`) from which a marked bundle is
reachable through definitions. -/
partial def reaches (env : Environment) (start : Nat) (marked : NameSet) (c : Name) :
    StateM (NameMap Bool) Bool := do
  if marked.contains c then return true
  if let some b := (← get).find? c then return b
  modify (·.insert c false)
  let any (e : Expr) := e.getUsedConstants.anyM (reaches env start marked)
  let r ← if !looksThrough env start c then pure false else
    match env.find? c with
    | some (.defnInfo dv) => any dv.value
    | some (.inductInfo iv) =>
      iv.ctors.anyM fun k => match env.find? k with
        | some ci => any ci.type
        | none => pure false
    | _ => pure false
  modify (·.insert c r)
  return r

/-- What the scan of one hypothesis has seen, and the reachability memo. -/
structure ScanState where
  seen : Std.HashSet Expr := {}
  found : Std.HashSet Expr := {}
  reach : NameMap Bool := {}
  /-- Each inductive type whose constructors the scan read, applied to its parameters. -/
  expanded : Std.HashSet Expr := {}

/-- The variable that stands for a field of a constructor while the scan reads a later field. -/
def fieldVar : Expr := .fvar ⟨`_bundle_field⟩

/-- Find the applications of marked bundles in a hypothesis, also behind the definitions and
structures the walks look through (`looksThrough` with `start`).

An inductive type is read through its constructors, once for each list of parameters. A
recursive field names the type again with the same parameters, since Lean keeps the parameters
of a type uniform, so the scan ends on every recursive, mutual and nested type. The fields
before the one read stand as one free variable (`fieldVar`): no bound variable is left loose,
and a parameter is the same term in every field.

```text
 RecLaws n      constructors read once        base : wrapLaws -> RecLaws 0   finds LawsAt op
                                              step : RecLaws n -> ...        RecLaws again: skip
```
-/
partial def scan (env : Environment) (start : Nat) (marked : NameSet) (e : Expr) :
    StateM ScanState Unit := do
  if (← get).seen.contains e then return
  modify fun s => { s with seen := s.seen.insert e }
  match e with
  | .mdata _ b => scan env start marked b
  | .forallE _ d b _ | .lam _ d b _ => scan env start marked d; scan env start marked b
  | .letE _ t v b _ => scan env start marked t; scan env start marked v; scan env start marked b
  | .proj _ _ s => scan env start marked s
  | .app .. | .const .. =>
    let args := e.getAppArgs
    match e.getAppFn with
    | .const c us =>
      if marked.contains c then
        modify fun s => { s with found := s.found.insert e }
        return
      let (r, m) := (reaches env start marked c).run (← get).reach
      modify fun s => { s with reach := m }
      if r then
        match env.find? c with
        | some (.defnInfo dv) =>
          if dv.levelParams.length == us.length then
            scan env start marked ((dv.value.instantiateLevelParams dv.levelParams us).beta args)
        | some (.inductInfo iv) =>
          let ps := args.extract 0 iv.numParams
          let key := mkAppN (.const c us) ps
          if iv.levelParams.length == us.length && !(← get).expanded.contains key then
            modify fun s => { s with expanded := s.expanded.insert key }
            for k in iv.ctors do
              let some (.ctorInfo cv) := env.find? k | continue
              let mut t := instForall (cv.type.instantiateLevelParams cv.levelParams us) ps
              repeat
                match t with
                | .forallE _ d b _ => scan env start marked d; t := b.instantiate1 fieldVar
                | _ => break
        | _ => pure ()
      args.forM (scan env start marked)
    | f => scan env start marked f; args.forM (scan env start marked)
  | _ => pure ()

/-- The premises inside a conclusion, after those of the state: the domain of each implication
or universal quantifier, found under any application, binder or projection and behind the
definitions of a proposition or a type that the walks look through (`looksThrough` with
`start`). A part of the conclusion is vacuous when such a premise is false. The rest the
statement claims: a side of an iff, the argument of a negation (a refutation), a conjunct, the
body of an existential. -/
partial def nestedPremises (env : Environment) (start : Nat) (e : Expr) :
    StateM (Std.HashSet Expr × Array Expr) Unit := do
  if (← get).1.contains e then return
  modify fun (seen, out) => (seen.insert e, out)
  let push (p : Expr) : StateM (Std.HashSet Expr × Array Expr) Unit :=
    modify fun (seen, out) => (seen, out.push p)
  match e with
  | .mdata _ b => nestedPremises env start b
  | .forallE _ d b _ => push d; nestedPremises env start b
  | .lam _ _ b _ => nestedPremises env start b
  | .letE _ _ v b _ => nestedPremises env start (b.instantiate1 v)
  | .proj _ _ s => nestedPremises env start s
  | .app .. =>
    let args := e.getAppArgs
    match e.getAppFn with
    | .const c us =>
      match env.find? c with
      | some (.defnInfo dv) =>
        if looksThrough env start c && resultIsSort dv.type &&
            dv.levelParams.length == us.length then
          nestedPremises env start ((dv.value.instantiateLevelParams dv.levelParams us).beta args)
        else args.forM (nestedPremises env start)
      | _ => args.forM (nestedPremises env start)
    | f => nestedPremises env start f; args.forM (nestedPremises env start)
  | _ => pure ()

/-- The premises of a statement: its leading hypotheses, then the premises nested in its
conclusion (`nestedPremises`). -/
def premisesOfStatement (env : Environment) (start : Nat) (type : Expr) : Array Expr := Id.run do
  let mut hyps := #[]
  let mut t := type
  repeat
    match t with
    | .forallE _ d b _ => hyps := hyps.push d; t := b
    | _ => break
  return hyps ++ ((nestedPremises env start t).run ({}, #[])).2.2

/-- One mention of a bundle, at its declaration or at a use. -/
structure Finding where
  bundle : Name
  /-- The bundle itself at its declaration, else the theorem or definition that takes it. -/
  site : Name
  /-- The field of the bundle, or `body` for a definition. -/
  field : Name
  hit : Hit
  deriving BEq, Hashable

/-- A use site: a declaration a person wrote, of any kind, of a module that Lean numbers at or
after the first module of guarded code (`start`, from `guardedStart`), other than generated
code, whatever the name of the module. A module numbered before cannot name guarded code, and
generated code takes no hypothesis (check.sh: it is what the extractor writes). -/
def isSite (env : Environment) (start : Nat) (c : Name) : Bool :=
  DeclWalk.indexOf env c ≥ start && !DeclWalk.isGeneratedModule (moduleOf env c) &&
    !derived env c

/-- The use sites of the environment (`isSite`), read off the modules (`DeclWalk.declsFrom`),
each with its constant. -/
def sitesOf (env : Environment) (start : Nat) : Array (Name × ConstantInfo) :=
  (DeclWalk.declsFrom env start).filterMap fun c =>
    if isSite env start c then (env.find? c).map (c, ·) else none

/-- The result of the walks. -/
structure Collected where
  findings : Std.HashSet Finding := {}
  /-- The use sites of each bundle. -/
  uses : Std.HashMap Name NameSet := {}
  /-- The constants that occur in a hypothesis of a theorem of proof code. -/
  inHyps : NameSet := {}

/-- Walk every marked bundle at its declaration and at every use. -/
def collect (env : Environment) (marked follow : NameSet) : Collected := Id.run do
  let start := guardedStart env
  let mut r : Collected := {}
  let mut reach : NameMap Bool := {}
  -- The work list: a site and an application of a bundle. The declarations come first.
  let mut work : Array (Name × Expr) := marked.toArray.map fun b =>
    (b, .const b ((env.find? b).map (·.levelParams.map Level.param) |>.getD []))
  let mut queued : Std.HashSet (Name × Expr) := work.foldl (·.insert ·) {}
  -- Use sites: the hypotheses of every declaration of `sitesOf`.
  let sites := (sitesOf env start).map fun (c, ci) => (c, ci.type, ci matches .thmInfo _)
  for (c, type, isThm) in sites do
    let mut st : ScanState := { reach }
    for d in premisesOfStatement env start type do
      if isThm then r := { r with inHyps := d.getUsedConstants.foldl (·.insert ·) r.inHyps }
      st := ((scan env start marked d).run { st with seen := {} }).2
    reach := st.reach
    for app in st.found do
      let item := (c, canon app)
      unless queued.contains item do
        queued := queued.insert item
        work := work.push item
  -- Walk each application once.
  let mut memo : Std.HashMap Expr (Array (Name × Hit) × Array Expr) := {}
  let mut i := 0
  while h : i < work.size do
    let (site, app) := work[i]
    i := i + 1
    let .const b _ := app.getAppFn | continue
    if site != b then r := { r with uses := r.uses.insert b ((r.uses.getD b {}).insert site) }
    let w := match memo[app]? with
      | some w => w
      | none => walkBundle env marked follow app
    memo := memo.insert app w
    for (field, hit) in w.1 do
      r := { r with findings := r.findings.insert { bundle := b, site, field, hit } }
    for n in w.2 do
      let item := (site, canon n)
      unless queued.contains item do
        queued := queued.insert item
        work := work.push item
  return r

/-! ## The report -/

/-- Sorted, without duplicates. -/
def sortDedup (xs : Array String) : Array String :=
  (xs.qsort (· < ·)).foldl (fun acc x => if acc.back? == some x then acc else acc.push x) #[]

/-- The source file and line of a declaration. -/
def location (c : Name) : CommandElabM String := do
  let file := (moduleOf (← getEnv) c).toString.replace "." "/" ++ ".lean"
  match ← findDeclarationRanges? c with
  | some r => return s!"{file}:{r.selectionRange.pos.line}"
  | none => return file

/-- A mention as printed. -/
def Hit.text (h : Hit) : String :=
  match h.inst with
  | some i => s!"{h.const} at {i}"
  | none => toString h.const

/-- Where a bundle mentions a constant: its fields at the declaration, then the use sites
with the fields that mention it there. -/
def whereText (bundle : Name) (places : Array (Name × Name)) : String :=
  let own := sortDedup ((places.filter (·.1 == bundle)).map (toString ·.2))
  let used := places.filter (·.1 != bundle)
  let sites := sortDedup (used.map (toString ·.1))
  let fields := sortDedup (used.map (toString ·.2))
  let a := if own.isEmpty then [] else ["field " ++ ", ".intercalate own.toList]
  let b := if h : 0 < sites.size then
      [s!"use sites: {sites.size}, field " ++ ", ".intercalate fields.toList ++
        s!", first {sites[0]}"]
    else []
  "; ".intercalate (a ++ b)

/-- The proof modules on disk that the current file does not import. A module that imports
the current file cannot be imported by it and is left out. -/
def missingModules : CommandElabM (Array Name) := do
  let env ← getEnv
  let imported : NameSet := env.header.moduleNames.foldl (·.insert ·) {}
  let mut missing := #[]
  for root in proofRoots do
    let dir : System.FilePath := root.toString.replace "." "/"
    unless ← dir.isDir do continue
    for path in ← System.FilePath.walkDir dir do
      unless path.extension == some "lean" do continue
      let m := (path.withExtension "").components.foldl (fun n s => Name.str n s) .anonymous
      if imported.contains m || m == env.mainModule then continue
      let src ← IO.FS.readFile path
      unless src.contains s!"import {env.mainModule}\n" do missing := missing.push m
  return missing.qsort (·.toString < ·.toString)

/-- How a kind without a body is printed. -/
def Kind.text : Kind → String
  | .bodiless => "opaque constant or axiom"
  | .method => "trait method, the instance is a variable"
  | .uninterpreted => "trait method, uninterpreted at this instance"
  | .bodied => "has a body"

/-- The unmarked candidates, each with its mentions without a body and with one. A candidate is
a declaration of a module the walks look through (`looksThrough`), whatever its name. -/
def candidates (env : Environment) (marked follow inHyps : NameSet) :
    Array (Name × Nat × Nat) := Id.run do
  let start := guardedStart env
  let cands := (DeclWalk.declsFrom env start).filterMap fun c =>
    if looksThrough env start c && !marked.contains c && inHyps.contains c
        && isBundleShape env c && !(privateToUserName c).isInternalDetail then
      (env.find? c).map fun ci => (c, ci.levelParams.map Level.param) else none
  let mut out := #[]
  for (c, us) in cands do
    let hits : Std.HashSet Hit :=
      (walkBundle env marked follow (.const c us)).1.foldl (·.insert ·.2) {}
    let bodied := (hits.toArray.filter (·.kind == .bodied)).size
    unless hits.isEmpty do out := out.push (c, hits.size - bodied, bodied)
  return out.qsort (·.1.toString < ·.1.toString)

/-- What the check has to say, by severity. -/
structure Verdict where
  report : Array String := #[]
  pending : Array String := #[]
  stale : Array String := #[]
  failures : Array String := #[]
  exceptions : Nat := 0

/-- Judge every mention of the marked bundles and write the report. -/
def judge (col : Collected) : CommandElabM Verdict := do
  let env ← getEnv
  let allowed : Array Allowed := allowedExt.getState env
  let pending : Array Pending := pendingExt.getState env
  let mut groups : Std.HashMap (Name × Hit) (Array (Name × Name)) := {}
  for f in col.findings do
    let key := (f.bundle, f.hit)
    groups := groups.insert key ((groups.getD key #[]).push (f.site, f.field))
  let mut v : Verdict := {}
  let mut usedAllowed : Std.HashSet Nat := {}
  let mut usedPending : Std.HashSet Nat := {}
  for b in (bundleExt.getState env).toArray.qsort (·.toString < ·.toString) do
    let kind := if isClass env b then "class"
      else if env.find? b matches some (.inductInfo _) then "structure" else "definition"
    let loc ← location b
    let uses := (col.uses.getD b {}).size
    let head := #["", s!"## {b}", s!"{kind}, {loc}, use sites: {uses}"]
    let hits := (groups.toArray.filter (·.1.1 == b)).qsort (·.1.2.text < ·.1.2.text)
    let mut free := #[]
    let mut exc := #[]
    let mut pend := #[]
    let mut fail := #[]
    for ((_, h), places) in hits do
      let wh := s!"      {whereText b places}"
      if h.kind != .bodied then
        free := free ++ #[s!"  {h.text} ({h.kind.text})", wh]
      else if let some i := allowed.findIdx? fun a =>
          (a.bundle.isAnonymous || a.bundle == b) && a.const == h.const then
        usedAllowed := usedAllowed.insert i
        v := { v with exceptions := v.exceptions + 1 }
        exc := exc ++ #[s!"  {h.text}: {allowed[i]!.reason}", wh]
      else if let some i := pending.findIdx? fun p => p.bundle == b && p.const == h.const then
        usedPending := usedPending.insert i
        let p : Pending := pending[i]!
        pend := pend ++ #[s!"  {h.text}: {p.date}, {p.owner}. {p.reason}", wh]
        v := { v with pending := v.pending.push s!"  {b}: {h.text} ({p.date}, {p.owner})" }
      else
        fail := fail ++ #[s!"  {h.text}", wh]
        let msg := s!"hypothesis bundle {b} ({loc}), {whereText b places}: {h.text} has a " ++
          s!"body (module {moduleOf env (h.inst.getD h.const)}). State the fact as a " ++
          "theorem. A premise about a value needs a bundle_exception entry in the registry."
        v := { v with failures := v.failures.push msg }
    let block (title : String) (ls : Array String) : Array String :=
      if ls.isEmpty then #[] else #[title] ++ ls
    let body := block "assumes, no body:" free ++ block "exceptions:" exc ++
      block "pending:" pend ++ block "FAILS:" fail
    v := { v with report := v.report ++ head ++ body }
  -- Entries of the lists that no mention needs.
  for h : i in [0:allowed.size] do
    unless usedAllowed.contains i do
      let b := if allowed[i].bundle.isAnonymous then "_" else toString allowed[i].bundle
      v := { v with stale := v.stale.push s!"  bundle_exception {b} {allowed[i].const}" }
  for h : i in [0:pending.size] do
    unless usedPending.contains i do
      let entry := s!"  bundle_pending {pending[i].bundle} {pending[i].const}"
      v := { v with stale := v.stale.push entry }
  return v

/-- Compare a report with its file, relative to the package directory, or write the file
when `COMMONWARE_WRITE_REPORTS` is set. A difference is an error. -/
def syncFile (path text : String) : CommandElabM Unit := do
  if (← IO.getEnv "COMMONWARE_WRITE_REPORTS").isSome then
    IO.FS.writeFile path text
    return
  let onDisk ← try some <$> IO.FS.readFile path catch _ => pure none
  unless onDisk == some text do
    logError m!"report: {path} differs from what this command computes. It is stale, was \
      edited or is missing. Run verification/lean/reports.sh to write it."

/--
`#check_bundles "file"` checks every marked hypothesis bundle by the rule of
`Commonware/Core/BundleGuard.lean` and checks the report against the file, by `syncFile`.
Without a file it prints the report. A mention with a body that has no exception and no
pending entry is an error.
-/
elab "#check_bundles" path:(ppSpace str)? : command => do
  let env ← getEnv
  let marked := bundleExt.getState env
  let follows := followExt.getState env
  let follow : NameSet := follows.foldl (fun s f => s.insert f.1) {}
  let col := collect env marked follow
  let v ← judge col
  let cands := candidates env marked follow col.inHyps
  let mut lines := #["", "# Hypothesis bundles", "",
    s!"Printed by #check_bundles in {env.mainModule}.",
    "The rule is in Commonware/Core/BundleGuard.lean.",
    s!"{marked.toArray.size} bundles. {v.failures.size} items fail, {v.pending.size} are " ++
      s!"pending, {v.exceptions} pass by an exception. {cands.size} unmarked candidates."]
  lines := lines ++ v.report ++ #["", "# Unmarked candidates", "",
    "Not marked, in a hypothesis of a theorem, and mentions guarded code:"]
  for (c, free, bodied) in cands do
    lines := lines.push s!"  {c} ({← location c}): {free} without a body, {bodied} with a body"
  lines := lines ++ #["", "# Looked through", ""]
  for (c, why) in follows do
    lines := lines.push s!"  {c}: {why}"
  let text := "\n".intercalate (lines.push "" |>.push "# End of the report").toList
  match path with
  | some p => syncFile p.getString ((text.dropWhile (· == '\n')).toString ++ "\n")
  | none => logInfo text
  unless v.pending.isEmpty do
    logWarning ("bundle guard: pending items. Each is a fact about code with a body that " ++
      "is still an assumption:\n" ++ "\n".intercalate v.pending.toList)
  unless v.stale.isEmpty do
    logError ("bundle guard: these entries match no mention. Remove them:\n" ++
      "\n".intercalate v.stale.toList)
  let missing ← missingModules
  unless missing.isEmpty do
    logError ("bundle guard: proof modules that this file does not import. Their " ++
      s!"bundles and theorems are not checked:\n  {missing.toList}")
  for f in v.failures do
    logError f

/--
`#check_bundle_uses` judges every use of a marked bundle that the environment of the file holds,
by the rule and the lists of `#check_bundles`, and writes no report. In Core/LibraryChecks.lean,
which imports every module of the library but those listed on the trust page, it reads the use
sites of the modules that the registry does not import. A mention with a
body that no exception or pending entry admits is an error. Pending items and stale entries are
the registry's to report.
-/
elab "#check_bundle_uses" : command => do
  let env ← getEnv
  let marked := bundleExt.getState env
  let follow : NameSet := (followExt.getState env).foldl (fun s f => s.insert f.1) {}
  let v ← judge (collect env marked follow)
  for f in v.failures do
    logError f

end Commonware.BundleGuard
