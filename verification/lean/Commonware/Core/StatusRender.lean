import Commonware.Core.TrustPage
import Commonware.Core.RefactorCost
import Commonware.Core.PromisePage
import Commonware.Core.InterfaceGuard

/-!
# The status page: its rules

`verification/STATUS.md` says, for each component that the headlines cover, every listed
theorem, what it says in one line, how its conclusion treats each outcome, and what it rests on.
`#headlines` (Core/TrustPage.lean) records one entry for each listed theorem in `statusExt`
(Core/StatusPage.lean). `#status_page`, which Core/LibraryChecks.lean runs, writes the page from
those entries and from the cone of the Lean side of the differential std suite (`stdSuites`),
which that file imports.

```text
 item                 computed from
 says                 the first paragraph of the documentation of the theorem
 outcomes             the judgments of the conclusion (wp, wpv, Always), read as HEADLINES.md
                      reads them
 generated            the generated functions of the statement cone, those the conclusion is
                      about, and those a case of the differential suite ran (COVERAGE.md)
 buffer laws          the theorems of LawProof/ in the cone of the proof
 dependency models    the declarations of trust groups (b) and (c) in the statement cone, by
                      module: how many, how many the replay of the differential std suite
                      reaches, the refused uses of the module and the models that say less or
                      other than what they model (the two lists of TRUST.md)
 runtime boundary     the declarations of Handle, Shared and Abortable (group (d2)), of the
                      storage and crash model (group (e)) and of the glue (group (f)) in the
                      statement cone
 uninterpreted        the constants without a body that the entry of HEADLINES.md names
 trusted entries      the HUMAN entries of targets.toml that the cone passes through, by kind
 premises about code  the hypotheses that state a fact about an operation with a body
 assumed laws         the hypothesis bundles about code that no theorem proves
 undefined behaviour  excluded by a wp or wpv judgment, not by an Always judgment alone
 unwinding            a panic that the conclusion allows, and where the drops of its unwind run
 unwind               the generated functions of the statement cone that the targets key
                      unwind_edges does not select, by crate: a panic skips their drops
 atomics              the sites of the statement cone with an ordering weaker than SeqCst
```

The component of an entry is the first of `components` with a prefix that its target starts
with. An entry whose target starts with none of them is listed at the end of the page.
-/

namespace Commonware.TrustReport

open Lean Elab Command Commonware.BundleGuard

/-- A component of the status page: its title, its code, and the prefixes of the targets of its
entries in Proofs/Headlines.lean. -/
structure Component where
  title : String
  code : String
  targets : List String

/-- The entry belongs to the component: its target starts with a prefix of the component. -/
def Component.owns (c : Component) (e : StatusEntry) : Bool :=
  c.targets.any fun p => e.target.startsWith p

/-- The components of the page, in order. -/
def components : List Component := [
  { title := "Buffers", code := "runtime/src/iobuf"
    targets := ["paged interface, the buffer types"] },
  { title := "Paged buffer", code := "runtime/src/utils/buffer/paged", targets := ["paged"] },
  { title := "Fixed journal"
    code := "storage/src/journal/contiguous/fixed.rs and its durability barrier"
    targets := ["fixed journal", "journal durability barrier"] },
  { title := "Metadata"
    code := "storage/src/metadata/storage.rs and the checkpoint stored in it"
    targets := ["Metadata", "Checkpoint on Metadata"] }]

/-- The modules that a text names as `Std/Name.lean`. -/
def stdModulesIn (text : String) : Array Name := Id.run do
  let mut out := #[]
  for part in (text.splitOn "Std/").drop 1 do
    let stem := String.ofList (part.toList.takeWhile Char.isAlphanum)
    if !stem.isEmpty && (String.ofList (part.toList.drop stem.length)).startsWith ".lean" then
      out := out.push (Name.mkStr `Commonware.Std stem)
  return out

/-- The label of an item of a list of TRUST.md: its text up to the first parenthesis. -/
def itemLabel (text : String) : String :=
  ((text.splitOn " (").headD text).trimAscii.toString

/-- The modules of the Lean side of the differential std suite: the replay of its runs of
std collections, iterators and formatting, of task handles and of joins. -/
def stdSuites : List Name := [`Commonware.Differential.StdColl,
  `Commonware.Differential.HandleColl, `Commonware.Differential.JoinColl]

/-- The cone of the replay of the differential std suite: every constant that the declarations
of `stdSuites` reach. A module of the list that the environment lacks is an error. -/
def diffStdCone (env : Environment) : Except String NameSet := do
  let mut roots : Array Name := #[]
  for m in stdSuites do
    let some i := env.getModuleIdx? m
      | throw s!"status page: the module {m} of the differential std suite is not imported"
    let some md := env.header.moduleData[i.toNat]?
      | throw s!"status page: no data for the module {m}"
    roots := roots ++ md.constNames
  return closure env false (fun _ => true) roots

/-! ## The interface -/

/-- The visibility of generated code as the extractor records it, from rustc: the generated
functions and the fields of generated structures that are exported, reachable from outside their
crate as public. The extractor writes one file a crate, `Extracted/<crate>/visibility.txt`, with
lines `fn <name> exported|internal` and `field <name> exported|internal` (tab separated), and
`type` and `trait` lines that the page does not read. None when no crate has one: the page
then says that the visibility is not recorded. -/
structure Visibility where
  fns : NameSet := {}
  fields : NameSet := {}
  deriving Inhabited

/-- The visibility files of the generated crates. A line of another form is an error. -/
def loadVisibility : IO (Option Visibility) := do
  let dir : System.FilePath := "Commonware/Extracted"
  let mut vis : Visibility := {}
  let mut found := false
  for crate in (← dir.readDir).qsort (·.fileName < ·.fileName) do
    let path := crate.path / "visibility.txt"
    unless ← path.pathExists do continue
    found := true
    for l in (← IO.FS.readFile path).splitOn "\n" do
      if l.startsWith "#" || l.trimAscii.toString.isEmpty then continue
      match l.splitOn "\t" with
      | ["fn", n, v] => if v == "exported" then vis := { vis with fns := vis.fns.insert n.toName }
      | ["field", n, v] =>
        if v == "exported" then vis := { vis with fields := vis.fields.insert n.toName }
      | ["type", _, _] | ["trait", _, _] => pure ()
      | _ => throw (IO.userError s!"status page: {path}: a line of no known form: {l}")
  return if found then some vis else none

/-- What a conclusion is about, by the visibility of its generated functions: PUB an exported
function, BODY the async body of one (what awaiting its call runs), INT a function that is not
exported or the body of one, NONE no generated function. -/
def aboutKind (vis : Option Visibility) (e : StatusEntry) : String :=
  if e.about.isEmpty then "NONE" else
  let kinds := e.about.map fun c =>
    let parent := (e.bodyOf.find? (·.1 == c)).map (·.2)
    let subject := parent.getD c
    match vis with
    | some v => if !v.fns.contains subject then "INT" else if parent.isSome then "BODY" else "PUB"
    | none => if parent.isSome then "BODY" else "fn"
  let uniq := kinds.foldl (fun acc k => if acc.contains k then acc else acc.push k) #[]
  " ".intercalate uniq.toList

/-- The fields the statement names that are not exported, or all when the visibility is not
recorded. -/
def privateFields (vis : Option Visibility) (e : StatusEntry) : Array Name :=
  match vis with
  | some v => e.fields.filter (!v.fields.contains ·)
  | none => e.fields

/-! ## Text -/

/-- The terminal judgments of an entry: those of a wp or wpv. -/
def terminalPosts (posts : Array String) : Array String :=
  posts.filter fun p => p.startsWith "terminal: " && p != "terminal: not stated"

/-- Only Always judgments: a fact about the worlds a run visits, nothing about its outcome. -/
def alwaysOnly (posts : Array String) : Bool :=
  (terminalPosts posts).isEmpty && posts.contains "every visited world: stated"

/-- No judgment of a run that the page reads: an equation, a fact about values, or judgments
inside the fields of a structure, which the page does not open. -/
def noJudgment (posts : Array String) : Bool :=
  (terminalPosts posts).isEmpty && !alwaysOnly posts

/-- Undefined behaviour is not excluded by a judgment that the page reads. -/
def ubOpen (posts : Array String) : Bool :=
  alwaysOnly posts || noJudgment posts

/-- What the conclusion says of undefined behaviour. -/
def ubText (posts : Array String) : String :=
  if !(terminalPosts posts).isEmpty then
    "excluded: the conclusion judges the run by wp, which a run that reaches it does not meet"
  else if alwaysOnly posts then
    "not excluded: every judgment is M.Always, which a run that reaches it meets in the " ++
      "worlds before it"
  else
    "no judgment of a run that the page reads (an equation, a fact about values, or judgments " ++
      "inside a structure: HEADLINES.md prints the statement)"

/-- A panic is an outcome the conclusion allows, or that no judgment the page reads judges. -/
def panicAllowed (posts : Array String) : Bool :=
  (terminalPosts posts).any (fun p => (p.splitOn "panic never").length < 2) || alwaysOnly posts ||
    noJudgment posts

/-- What the conclusion says of the drops that run while a task unwinds. -/
def unwindText (posts : Array String) : String :=
  if panicAllowed posts then
    (if noJudgment posts then "the page reads no judgment of a run here (HEADLINES.md prints " ++
      "the statement). Where a clause of it allows a panic or states a fact of every visited " ++
      "world: " else "a panic is an outcome the conclusion allows or does not judge. ") ++
    "a body that the targets key unwind_edges does not select passes a panic on without the " ++
      "drops Rust runs in its frame, and nothing is claimed of the worlds those drops pass " ++
      "through. The bodies it selects run them (TRUST.md, Unwinding)"
  else "no panic outcome: the drops of an unwind do not arise"

/-- One judgment of the entry accepts divergence. -/
def partialPost (posts : Array String) : Bool :=
  (terminalPosts posts).any (·.endsWith "(partial)")

/-- The short name of a module of the tree: `Std/Iter` for `Commonware.Std.Iter`. -/
def shortModule (m : Name) : String :=
  "/".intercalate ((m.replacePrefix `Commonware .anonymous).components.map toString)

/-- A title and its items, or the title alone when there are none. -/
def titledOrNone (indent : Nat) (title : String) (items : Array String) : Array String :=
  if items.isEmpty then #["".pushn ' ' indent ++ title] else titled indent title items

/-- The lines of one entry. `refused` holds, for each refused use of TRUST.md, its label and
the modules it names. `diffStd` is the cone of the replay of the differential std suite. -/
def StatusEntry.lines (e : StatusEntry) (refused : Array (String × Array Name))
    (diffStd : NameSet) (vis : Option Visibility) : Array String := Id.run do
  let r := e.rests
  let mut out := #["", s!"#### {shortName e.name}", ""] ++ wrapWords 0 e.says ++
    #["", "```text", "outcomes:"]
  out := out ++ (e.posts.filter (!·.startsWith "undefined")).map ("  " ++ ·)
  -- Generated code and the laws of the buffers.
  out := out ++ wrapWords 0 (s!"generated: the statement reaches {e.gen} generated functions. " ++
    s!"A case of the differential suite ran {r.ran.ran} of the {r.ran.total} that COVERAGE.md lists")
  unless e.about.isEmpty do
    let more := if e.about.size > 6 then #[s!"and {e.about.size - 6} more"] else #[]
    out := out ++ titled 2 (s!"the conclusion is about {e.about.size}, a case ran " ++
      s!"{e.aboutRan.1} of the {e.aboutRan.2} listed:") ((e.about.extract 0 6).map rustPath ++ more)
  -- The interface: what the conclusion is about, and the fields of Rust values named.
  let visText := if vis.isSome then "" else
    ". The visibility of generated code is not recorded (Extracted/*/visibility.txt)"
  out := out ++ wrapWords 0 (s!"interface: about {aboutKind vis e}" ++
    (if e.bodyOf.isEmpty then "" else ", the async body of " ++
      ", ".intercalate (e.bodyOf.map fun (_, p) => rustPath p).toList) ++ visText)
  let pf := privateFields vis e
  let fieldTitle := if vis.isSome then "private fields of Rust values the statement names"
    else "fields of Rust values the statement names"
  out := out ++ titledOrNone 0 s!"{fieldTitle}: {pf.size}"
    (pf.map fun f => toString (f.replacePrefix f.getPrefix.getPrefix .anonymous))
  out := out ++ wrapWords 0 (s!"buffer laws: {r.buffers.laws} theorems of LawProof/ in the cone " ++
    s!"of the proof. The statement reaches {r.buffers.gen} generated iobuf functions")
  -- Hand models of dependencies.
  let declared := e.deps.foldl (fun a (_, cs) => a + cs.size) 0
  let called := e.deps.foldl (fun a (_, cs) => a + (cs.filter diffStd.contains).size) 0
  if e.deps.isEmpty then out := out.push "dependency models: none"
  else
    out := out ++ wrapWords 0 (s!"dependency models: {declared} declarations in " ++
      s!"{e.deps.size} modules, {called} of them reached by the replay of the differential std " ++
      "suite")
    for (m, cs) in e.deps do
      let k := (cs.filter diffStd.contains).size
      let rs := refused.filterMap fun (l, ms) => if ms.contains m then some l else none
      let ss := e.shaped.filterMap fun (sm, l) => if sm == m then some l else none
      out := out.push s!"  {shortModule m}: {cs.size}, {k} in the std suite"
      unless rs.isEmpty do
        out := out ++ wrapWords 4 s!"refused uses of the module: {"; ".intercalate rs.toList}"
      unless ss.isEmpty do
        out := out ++ wrapWords 4 s!"says less or other, reached: {"; ".intercalate ss.toList}"
  -- The runtime boundary and code without a body.
  out := out ++ titled 0 "runtime boundary:" (if e.boundary.isEmpty then #["none"] else
    e.boundary.map fun (p, n) => s!"{p} {n}")
  let own := r.own.map (·.item)
  out := out ++ titledOrNone 0
    s!"uninterpreted Commonware code, the claim holds whatever it does: {own.size}" own
  unless r.deps.isEmpty && r.hand.isEmpty do
    out := out.push (s!"uninterpreted code or types of dependencies: {r.deps.size}, " ++
      s!"in hand models: " ++
      s!"{r.hand.size} (HEADLINES.md names them)")
  -- The trusted entries of targets.toml, by kind of claim, in the order of the census.
  let kinds := r.config.foldl (fun acc row =>
    match acc.findIdx? (·.1 == row.kind) with
    | some i => acc.modify i fun (k, n) => (k, n + 1)
    | none => acc.push (row.kind, 1)) (#[] : Array (String × Nat))
  unless kinds.isEmpty do
    out := out ++ titled 0 s!"trusted entries of targets.toml (TRUST.md): {r.config.size}, by kind:"
      (kinds.map fun (k, n) => s!"{k} {n}")
  out := out ++ titledOrNone 0 s!"premises about code: {e.premises.size}" e.premises
  out := out.push s!"witness of the premises: {witnessText e.witness e.noPremise}"
  out := out ++ titledOrNone 0 s!"assumed laws: {r.laws.size}" (r.laws.map fun (b, real, _) =>
    s!"{b} ({if real then "a real instance at this use" else "no real instance at this use"})")
  -- What the statement leaves open.
  out := out ++ wrapWords 0 s!"undefined behaviour: {ubText e.posts}"
  out := out ++ wrapWords 0 s!"unwinding: {unwindText e.posts}"
  out := out ++ wrapWords 0 (unwindLine e.noUnwind e.gen)
  if e.weak.isEmpty then
    out := out.push "atomics: no access with an ordering weaker than SeqCst in the statement cone"
  else
    let cells := (e.weak.filter (!·.2)).size
    out := out ++ titled 0 (s!"atomics: {e.weak.size} sites with an ordering weaker than " ++
      s!"SeqCst, {cells} run as one SeqCst step on a cell:") (e.weak.map fun (s, w) =>
        s!"{rustPath s}{if w then " (weak memory)" else ""}")
  return out.push "```"

/-- The counts of a component. -/
def summaryLines (vis : Option Visibility) (iface : NameSet) (es : Array StatusEntry) :
    Array String :=
  let heads := es.filter (·.kind == "headline")
  let line (label : String) (p : StatusEntry → Bool) : Array String :=
    let ns := (heads.filter p).map fun e => shortName e.name
    if ns.isEmpty then #[s!"  {label}: 0"] else titled 2 s!"{label}: {ns.size}:" ns
  #[s!"headlines: {heads.size}. Internal lemmas (LEMMAS.md): " ++
      s!"{(es.filter (·.kind == "lemma")).size}. Listed apart because they rest on an " ++
      s!"assumed law: " ++
      s!"{(es.filter (·.kind == "assumes")).size}. Findings: " ++
      s!"{(es.filter (·.kind == "finding")).size}. Of the headlines:"] ++
    line "undefined behaviour not excluded by a judgment the page reads (M.Always only, or none)"
      (fun e => ubOpen e.posts) ++
    line "no judgment of a run that the page reads" (fun e => noJudgment e.posts) ++
    line "a panic allowed, or not judged by a judgment the page reads"
      (fun e => panicAllowed e.posts) ++
    line ("reach a generated function that the targets key unwind_edges does not select: a " ++
      "panic skips the drops of its frame") (fun e => !e.noUnwind.isEmpty) ++
    line "partial: a run that diverges meets the claim" (fun e => partialPost e.posts) ++
    line "reach uninterpreted Commonware code" (fun e => !e.rests.own.isEmpty) ++
    line "reach a model that says less or other than what it models"
      (fun e => !e.shaped.isEmpty) ++
    line "take a premise about code" (fun e => !e.premises.isEmpty) ++
    line "reach an access weaker than SeqCst" (fun e => !e.weak.isEmpty) ++
    line "name a field of a Rust value that is not exported, or any when not recorded"
      (fun e => !(privateFields vis e).isEmpty) ++
    line "over the interface: the interface guard accepts the statement" (iface.contains ·.name) ++
    line "a theorem exhibits a case where every premise holds, or none is needed (witness)"
      (fun e => e.witness.isSome || e.noPremise)

/-- One row of the overview: a component and its counts of headlines. -/
def overviewRow (vis : Option Visibility) (iface : NameSet) (title : String)
    (es : Array StatusEntry) : String :=
  let heads := es.filter (·.kind == "headline")
  let n (p : StatusEntry → Bool) := padLeft (toString (heads.filter p).size) 9
  s!" {padRight title 14}" ++ padLeft (toString heads.size) 9 ++
    padLeft (toString (es.filter (·.kind == "lemma")).size) 9 ++
    n (fun e => ubOpen e.posts) ++ n (fun e => panicAllowed e.posts) ++
    n (fun e => !e.noUnwind.isEmpty) ++ n (fun e => partialPost e.posts) ++ n (fun e => !e.rests.own.isEmpty) ++
    n (fun e => !e.shaped.isEmpty) ++ n (fun e => !e.premises.isEmpty) ++
    n (fun e => !e.weak.isEmpty) ++ n (fun e => aboutKind vis e == "NONE") ++
    n (fun e => !e.bodyOf.isEmpty) ++ n (fun e => !(privateFields vis e).isEmpty) ++
    n (iface.contains ·.name) ++ n (fun e => e.witness.isSome || e.noPremise)

/-- The entries of one section, under a title. -/
def sectionLines (title : String) (es : Array StatusEntry)
    (refused : Array (String × Array Name)) (diffStd : NameSet) (vis : Option Visibility) :
    Array String :=
  if es.isEmpty then #[] else
    es.foldl (fun acc e => acc ++ e.lines refused diffStd vis) #["", s!"### {title}: {es.size}"]

/-- The page. `refusedTexts` are the items of the refused uses of TRUST.md and `diffStd` the cone
of the replay of the differential std suite. -/
def statusPage (entries : Array StatusEntry) (refusedTexts : Array String) (diffStd : NameSet)
    (vis : Option Visibility) (iface : NameSet) : Array String := Id.run do
  let refused := refusedTexts.map fun t => (itemLabel t, stdModulesIn t)
  let mut out := #["# Status of the components", "",
    "Generated by #status_page in Commonware/Core/LibraryChecks.lean. Do not edit. Run",
    "verification/lean/reports.sh to write it. The rules are in Commonware/Core/StatusRender.lean.",
    ""] ++ wrapWords 0 ("For each component that the headlines cover: every listed theorem, " ++
      "what it says (the first paragraph of its documentation), how its conclusion treats " ++
      "each outcome, and what it rests on besides the Lean kernel and the meaning of Rust " ++
      "(Commonware.Core). Every item is computed from the cone of the statement or of the " ++
      "proof when the page is written. HEADLINES.md prints each statement in full, TRUST.md " ++
      "the trust base and the lists named below.") ++
    #["", "```text",
    " generated            generated functions the statement reaches, those its conclusion is",
    "                      about, and how many of each a case of the differential suite ran",
    " buffer laws          theorems of LawProof/ in the cone of the proof: the laws of the",
    "                      generated buffer code it uses, and the LawProof theorems they rest on",
    " dependency models    hand models of core, alloc, std and other crates (TRUST.md groups (b)",
    "                      and (c)) in the statement cone, by module: declarations, those the",
    "                      replay of the differential std suite reaches, the uses of the module",
    "                      that the extractor refuses (TRUST.md, Uses of dependencies the",
    "                      extractor refuses) and the models that say less or other than what",
    "                      they model for some caller (TRUST.md, Models that say less or other)",
    " runtime boundary     Handle, Shared and Abortable (TRUST.md group (d2)), Blob and Storage:",
    "                      the storage and crash model (group (e)) and the glue (group (f))",
    " uninterpreted        Commonware code without a body: the claim holds whatever it does",
    " trusted entries      entries of targets.toml a reviewer must believe, by kind of claim",
    " premises about code  hypotheses about an operation with a body (HEADLINES.md lists them)",
    " assumed laws         hypothesis bundles about code that no theorem proves",
    " undefined behaviour  excluded where the conclusion judges the run by wp or wpv",
    " unwinding            a panic in a body that the targets key unwind_edges selects runs the",
    "                      drops of its unwind (README.md, State of the claims, lists those",
    "                      bodies). Any other body ends the run at the panic, without them",
    " unwind               the generated functions of the statement cone that the key does not",
    "                      select, by crate: a panic skips the drops of their frames",
    " atomics              accesses weaker than SeqCst, and whether each runs as one SeqCst",
    "                      step on a cell or on the weak memory (TRUST.md, Atomic accesses)",
    " interface            what the conclusion is about: PUB an exported function, BODY the",
    "                      async body of one (what awaiting the call runs), INT another function,",
    "                      NONE no generated function. Exported is rustc's effective visibility,",
    "                      as the extractor records it (Extracted/*/visibility.txt). Then the",
    "                      fields of Rust values that the statement names and that are not",
    "                      exported. Without that record the page shows BODY and NONE, and every",
    "                      field named",
    "```", ""] ++
    wrapWords 0 ("The replay of the differential std suite is the Lean side of its runs: " ++
      ", ".intercalate (stdSuites.map shortModule) ++ ". A declaration is in the std suite " ++
      "when one of their declarations reaches it, directly or through other code.")
  -- The overview: one row for each component, then the rest.
  let mut groups : Array (String × Array StatusEntry) := #[]
  let mut left := entries
  for comp in components do
    groups := groups.push (comp.title, left.filter fun e => comp.owns e)
    left := left.filter fun e => !comp.owns e
  groups := groups.push ("storage model", left)
  out := out ++ #["", "## Overview", "",
    "Headlines of each component, its internal lemmas (lemmas), and how many headlines have",
    "each mark. ub: undefined behaviour not excluded by a judgment the page reads (Always only,",
    "or judgments inside a structure, which the page does not open: HEADLINES.md prints them).",
    "panic: a panic allowed, or not judged by a judgment the page reads. unwind: reach a",
    "generated function that the targets key unwind_edges does not select: a panic that passes",
    "through it skips the drops Rust runs in its frame (README.md, Destructors). Each entry",
    "below counts them by crate. partial: a diverging run meets the claim. uninterp: reach",
    "uninterpreted Commonware code. less: reach a model that says less or other than what it",
    "models. premise: take a premise about code. weak: reach an access weaker than SeqCst. none:",
    "about no",
    "generated function. body: about the async body of a function. field: name a field of a",
    "Rust value that is not exported (any field while the visibility is not recorded).",
    "iface: the interface guard accepts the statement (Core/InterfaceGuard.lean): what it means",
    "reaches only exported code, the vocabulary and the runtime boundary. A statement of",
    "Proofs/Interface that the guard rejects fails the build.",
    "witness: the entry names a theorem that exhibits, at the generated code, a case where",
    "every premise holds (Proofs/Headlines.lean), so the headline is not vacuous, or the",
    "statement binds nothing and states that something exists, so it has no premise. Each",
    "headline below names its witness, none needed, or none. Out of scope by the owner's rule:",
    "a torn image that passes its checksum (HEADLINES.md, Findings).",
    "", "```text",
    s!" {padRight "component" 14}" ++ String.join (["heads", "lemmas", "ub", "panic", "unwind",
      "partial",
      "uninterp", "less", "premise", "weak", "none", "body", "field", "iface", "witness"].map
      (padLeft · 9))] ++
    groups.map (fun (t, es) => overviewRow vis iface t es) ++ #["```"]
  let mut rest := entries
  for comp in components do
    let mine := rest.filter fun e => comp.owns e
    rest := rest.filter fun e => !comp.owns e
    out := out ++ #["", s!"## {comp.title} ({comp.code})", "", "```text"] ++
      summaryLines vis iface mine ++ #["```"] ++
      sectionLines "Headlines" (mine.filter (·.kind == "headline")) refused diffStd vis ++
      sectionLines "Internal lemmas: they may change with any refactor (LEMMAS.md)"
        (mine.filter (·.kind == "lemma")) refused diffStd vis ++
      sectionLines "Listed apart: they rest on an assumed law" (mine.filter (·.kind == "assumes"))
        refused diffStd vis ++
      sectionLines "Findings: counterexamples and limits, no guarantee"
        (mine.filter (·.kind == "finding")) refused diffStd vis ++
      sectionLines "Not headlines: a premise is false at the generated store"
        (mine.filter (·.kind == "not a headline")) refused diffStd vis
  let others := rest
  unless others.isEmpty do
    out := out ++ #["", "## Other listed theorems: the storage model itself", "", "```text"] ++
      summaryLines vis iface others ++ #["```"] ++
      sectionLines "Theorems" others refused diffStd vis
  return out


/-- `#status_page` writes or checks verification/STATUS.md from the entries that `#headlines`
recorded (`statusExt`) and from the Lean side of the differential std suite (`stdSuites`), which
the file that runs it must import (Core/LibraryChecks.lean). -/
elab "#status_page" : command => do
  let env ← getEnv
  let entries := statusExt.getState env
  if entries.isEmpty then
    throwError "status page: no entry of #headlines. The file must import Proofs/Headlines.lean"
  let diffStd ← match diffStdCone env with
    | .ok s => pure s
    | .error e => throwError e
  let vis ← loadVisibility
  -- Over the interface: the statements that the interface guard accepts.
  let iface ← Commonware.Proofs.Interface.Guard.acceptedOf (entries.map (·.name))
  let page := statusPage entries (refusedUses.toArray.map (·.1)) diffStd vis iface ++
    (← promiseLines env) ++ (← refactorLines)
  syncFile "../STATUS.md" ("\n".intercalate page.toList ++ "\n")

end Commonware.TrustReport
