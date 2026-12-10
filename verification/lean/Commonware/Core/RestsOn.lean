import Commonware.Core.TrustReport
import Commonware.Core.ExtractedGuard

/-!
# What a headline rests on

A theorem about code that calls a function without a body says nothing about what that
function does: it holds for every value of the function's Lean type. So the headline page
lists, for each theorem, what its statement rests on besides generated code, the models of
dependencies and the Lean kernel. Each part is computed from the cone of the statement
(`closure` of Core/TrustReport.lean, which opens every definition and every type), from the
registry of the bundles and from two files of the extractor.

```text
 part                     a member of the statement cone that is          why, read from
 uninterpreted code       a constant without a body that stands for Rust:
   of Commonware          an opaque declaration or opaque type of         not-generated.allow,
                          generated code, or Opaque.pick in a generated   else the opaque list
                          value, of a Commonware crate                    of targets.toml
   of a dependency        the same, of another crate                      no model exists
   in a hand model        a constant without a body of Std, Runtime,      its module, or the
                          Glue or Core.Sync, or Opaque.pick held there    constant that holds it
 assumed law              a hypothesis bundle that mentions code with a   the registry: pending
                          body (pending or unlisted for the guard)        and refuted entries
 hand model of            a declaration of trust group (d) or (d2)        Core/TrustPage.lean
   Commonware code        written directly
 trusted configuration    a HUMAN entry of the census of targets.toml     extractor/
                          whose crate has a generated function in the     TRUSTED-RULES.md
                          cone and whose pattern names a member of it
```

An uninterpreted value that a constructor of a structure takes as a field, as an instance of a
class does, counts only when the cone holds the projection of that field: otherwise no member
of the cone reads it.

An entry whose pattern names no constant of the tree leaves no trace in the Lean: an erase
entry, for one, removes calls from generated bodies. Such an entry counts for every cone that
holds a generated function of its crate.

The cone is an upper bound: a member may sit on no path that the theorem covers. An item of
the opaque list that the generated Lean does not declare is in no cone: generated code that
called it would not build. What such an item would build enters a theorem only as a premise,
which the page lists with the premises.
-/

namespace Commonware.TrustReport

open Lean Commonware.BundleGuard

/-! ## The configuration as the extractor records it -/

/-- A row of the census of the entries of targets.toml, which config_check.rs writes into
TRUSTED-RULES.md. -/
structure ConfigRow where
  /-- The kind of claim of a HUMAN row, else the class of the row. -/
  kind : String
  crate : String
  list : String
  pattern : String
  reason : String
  /-- The pattern names no constant of the tree, so the row counts for every cone that holds a
  generated function of its crate. -/
  wide : Bool := false
  deriving Inhabited

/-- What the extractor records about its configuration. -/
structure ConfigData where
  /-- The HUMAN rows of the census. -/
  human : Array ConfigRow := #[]
  /-- The CHECKABLE rows of the census: claims that no check confirms yet. -/
  checkable : Array ConfigRow := #[]
  /-- Each kind of claim of the HUMAN rows, with the sentence a reviewer must believe. -/
  kinds : Array (String × String) := #[]
  /-- The rows of the opaque list, of every class. -/
  opaques : Array ConfigRow := #[]
  /-- The lines of not-generated.allow: the item, the reason, and whether the line is in the
  part that this phase models with the runtime. -/
  notGenerated : Array (String × String × Bool) := #[]
  deriving Inhabited

/-- The trimmed cells of a table row, the empty ones at both ends included. -/
def tableCells (line : String) : Array String :=
  ((line.splitOn "|").map fun s => s.trimAscii.toString).toArray

/-- The title and the number of a heading such as `#### cell (13)`. -/
def headingCount (h : String) : String × Nat :=
  match h.splitOn " (" with
  | [t, n] => (t, (n.replace ")" "").toNat?.getD 0)
  | _ => (h, 0)

/-- The census of TRUSTED-RULES.md, section "Entries of targets.toml". A missing section, a
HUMAN row before a kind of claim, a kind whose rows differ from the number in its heading, or a
class whose rows differ from the number in the table of classes is an error: the page would
then list less than the census holds. -/
def parseCensus (text : String) : Except String ConfigData := do
  let lines := (text.splitOn "\n").toArray
  let some start := lines.findIdx? (·.startsWith "## Entries of targets.toml")
    | throw "TRUSTED-RULES.md has no section Entries of targets.toml"
  let mut data : ConfigData := {}
  -- The table of classes: the number of rows of each class.
  let mut classCount : Std.HashMap String Nat := {}
  for i in [start + 1:lines.size] do
    let l := lines[i]!
    if l.startsWith "#" then break
    match tableCells l with
    | #["", c, n, ""] => if let some k := n.toNat? then classCount := classCount.insert c k
    | _ => pure ()
  let mut cls := ""
  let mut kind := ""
  let mut want := 0
  let mut seen := 0
  let mut sentence := false
  for i in [start + 1:lines.size] do
    let l := lines[i]!
    if l.startsWith "## " then break
    if l.startsWith "###" then
      if seen != want then
        throw s!"census: the kind {kind} has {seen} rows and its heading says {want}"
      seen := 0
      want := 0
      if l.startsWith "#### " then
        let (k, n) := headingCount (l.drop 5).toString
        kind := k
        want := n
        sentence := true
      else
        cls := ((l.drop 4).toString.splitOn ",").headD ""
        kind := ""
      continue
    let trimmed := l.trimAscii.toString
    if sentence && !trimmed.isEmpty && !l.startsWith "|" then
      data := { data with kinds := data.kinds.push (kind, trimmed) }
      sentence := false
      continue
    let cells := tableCells l
    unless l.startsWith "|" && cells.size == 7 do continue
    unless ["HUMAN", "CHECKABLE", "CHECKED"].contains cls do continue
    if cells[1]! == "crate" || cells[1]!.startsWith "---" then continue
    let row : ConfigRow := {
      kind := if cls == "HUMAN" then kind else cls, crate := cells[1]!, list := cells[2]!,
      pattern := cells[3]!, reason := cells[4]! }
    if cls == "HUMAN" then
      if kind.isEmpty then throw s!"census: a HUMAN row before a kind of claim: {l}"
      seen := seen + 1
      data := { data with human := data.human.push row }
    if cls == "CHECKABLE" then data := { data with checkable := data.checkable.push row }
    if row.list == "opaque" then data := { data with opaques := data.opaques.push row }
  if seen != want then
    throw s!"census: the kind {kind} has {seen} rows and its heading says {want}"
  if data.human.isEmpty then throw "census: no HUMAN row"
  for (c, rows) in [("HUMAN", data.human.size), ("CHECKABLE", data.checkable.size)] do
    unless classCount.get? c == some rows do
      throw s!"census: the class {c} has {rows} rows and the table of classes says \
        {classCount.get? c}"
  return data

/-- The lines of not-generated.allow: item, reason, and whether the line follows the
heading of the part that this phase models with the runtime. -/
def parseAllow (text : String) : Array (String × String × Bool) := Id.run do
  let mut out := #[]
  let mut plumbing := false
  for l in text.splitOn "\n" do
    if l.startsWith "# Modelled with the runtime" then plumbing := true
    if l.startsWith "#" || l.trimAscii.toString.isEmpty then continue
    match l.splitOn "\t" with
    | item :: rest => out := out.push (item, "\t".intercalate rest, plumbing)
    | [] => pure ()
  return out

/-- The census and the list of Commonware items that are not generated, read relative to the
package directory. -/
def loadConfigData : IO ConfigData := do
  let census ← IO.FS.readFile "../extractor/TRUSTED-RULES.md"
  let allow ← IO.FS.readFile "../extractor/not-generated.allow"
  match parseCensus census with
  | .ok d => return { d with notGenerated := parseAllow allow }
  | .error e => throw (IO.userError e)

/-! ## Patterns of targets.toml -/

/-- The pattern matches the whole text. A star matches any run of characters. -/
partial def globMatch : List Char → List Char → Bool
  | [], s => s.isEmpty
  | '*' :: ps, s => globMatch ps s || match s with
    | [] => false
    | _ :: ss => globMatch ('*' :: ps) ss
  | c :: ps, d :: ss => c == d && globMatch ps ss
  | _ :: _, [] => false

/-- The name with `::` between its components: the form of the patterns of targets.toml. -/
def configPath (c : Name) : String :=
  "::".intercalate ((privateToUserName c).components.map fun
    | .str _ s => s
    | .num _ k => toString k
    | .anonymous => "")

/-- The pattern of the row matches the path. -/
def ConfigRow.matches (r : ConfigRow) (path : String) : Bool :=
  path.startsWith ((r.pattern.splitOn "*").headD "") && globMatch r.pattern.toList path.toList

/-- The crate of a module of generated code: `c` of `Commonware.Extracted.c.File`. -/
def extractedCrate? (m : Name) : Option String :=
  match m.components with
  | a :: b :: c :: _ => if a == `Commonware && b == `Extracted then some c.toString else none
  | _ => none

/-! ## What a statement rests on -/

/-- An uninterpreted item: the Rust item it stands for, why it has no body, for an
uninterpreted value the constants that hold it, and the first column of its line of
not-generated.allow (empty when no line lists it). -/
structure Uninterp where
  item : String
  why : String
  held : Array Name := #[]
  key : String := ""
  deriving Inhabited, BEq

/-- How the cases of the differential suite ran some generated functions: on every arm of the
function's own body (and how many of those have a branch), on some arms only, or never. -/
structure RanCount where
  every : Nat := 0
  branching : Nat := 0
  partly : Nat := 0
  never : Nat := 0
  deriving Inhabited

/-- The functions that a case ran. -/
def RanCount.ran (c : RanCount) : Nat := c.every + c.partly

/-- The functions counted. -/
def RanCount.total (c : RanCount) : Nat := c.every + c.partly + c.never

/-- Count one function: `none` when no case ran it, else the arms that ran and its arm count. -/
def RanCount.add (c : RanCount) : Option (Nat × Nat) → RanCount
  | none => { c with never := c.never + 1 }
  | some (hit, arms) =>
    if hit < arms then { c with partly := c.partly + 1 }
    else { c with every := c.every + 1, branching := c.branching + if arms > 0 then 1 else 0 }

/-- Count the functions of `cs` that the coverage map lists. -/
def RanCount.of (cov : Std.HashMap Name (Option (Nat × Nat))) (cs : Array Name) : RanCount :=
  cs.foldl (init := {}) fun acc c => match cov[c]? with
    | some r => acc.add r
    | none => acc
/-- What a statement rests on through the buffer code of `runtime/src/iobuf`, which is generated
over raw memory: counts of the declarations of each part. -/
structure BufBase where
  /-- Generated functions of `runtime/src/iobuf` that the statement reaches. -/
  gen : Nat := 0
  /-- Theorems of `LawProof/`, the buffer laws over the generated code, in the cone of the
  proof: the laws it names and every theorem of `LawProof/` they rest on. -/
  laws : Nat := 0
  /-- Definitions of the model of `bytes` over raw memory that the statement uses. -/
  bytes : Nat := 0
  /-- Definitions of the meaning of raw memory that the statement uses. -/
  raw : Nat := 0
  /-- Definitions of the counting layer of buffer handles that the statement uses. -/
  counting : Nat := 0
  /-- Generated functions of `runtime/src/iobuf` that the statement reaches and that pass an
  atomic ordering weaker than `SeqCst`: each runs as one `SeqCst` step on a cell. -/
  weak : Nat := 0
  deriving Inhabited

/-- The modules of the model of `bytes` over raw memory. -/
def bytesRawModules : List Name :=
  [`Commonware.Std.BytesRaw, `Commonware.Std.BytesRep, `Commonware.Std.BytesMutRaw]

/-- The modules of the meaning of raw memory (DESIGN.md 4.7). -/
def rawMemModules : List Name :=
  [`Commonware.Core.RawPtr, `Commonware.Core.RawMem, `Commonware.Core.RawUninit]

/-- The modules of the counting layer of buffer handles and its steps of tasks. -/
def countingModules : List Name :=
  [`Commonware.Core.RawRep, `Commonware.Core.RawConcRep, `Commonware.Core.RawConc]

/-- What the statement of one theorem rests on besides generated code, the models of
dependencies and the Lean kernel. -/
structure RestsOn where
  /-- Uninterpreted Commonware code. -/
  own : Array Uninterp := #[]
  /-- The constants without a body among them. -/
  ownConsts : Array Name := #[]
  /-- Uninterpreted code of other crates. -/
  deps : Array String := #[]
  /-- Constants without a body of hand models, and Opaque.pick held there. -/
  hand : Array Uninterp := #[]
  /-- Assumed laws: the bundle, whether it has a real instance at this use (the word of the
  registry, judged as in the report of the theorem), the theorems that refute its earlier
  forms. -/
  laws : Array (Name × Bool × Array Name) := #[]
  /-- Hand models of Commonware's own code: module, trust group and declarations. -/
  models : Array (Name × Char × Nat) := #[]
  /-- For each assumed law, the constants without a body it constrains. -/
  lawCode : Array (Name × Array String) := #[]
  /-- The HUMAN rows of the census that the cone passes through. -/
  config : Array ConfigRow := #[]
  /-- The CHECKABLE rows of the census that the cone passes through: no check confirms them. -/
  unchecked : Array ConfigRow := #[]
  /-- The number of premises about code written inline. -/
  premises : Nat := 0
  /-- The definitions written in the proofs that the statement uses, by module. -/
  vocab : Array (Name × Nat) := #[]
  /-- What the cone of the proof holds beyond the cone of the statement: declarations written
  directly, by trust group, and constants without a body. -/
  beyond : Array (String × Nat) := #[]
  /-- The constants the entry names one by one. -/
  printed : NameSet := {}
  /-- The models that say less or other than what they model for some caller and that the cone
  reaches, by label (`RestsCtx.defects`). -/
  shaped : Array String := #[]
  /-- How the differential cases ran the generated functions of the cone that
  differential/COVERAGE.md lists. -/
  ran : RanCount := {}
  /-- Those that a case ran on some arms only, with the arms that ran and the arm count. -/
  partlyRan : Array (Name × Nat × Nat) := #[]
  /-- Those that no case ran. -/
  neverRan : Array Name := #[]
  /-- What the statement rests on through the buffer code. -/
  buffers : BufBase := {}
  /-- The statement reaches a thread local (`threadLocalNames`). -/
  threadLocals : Bool := false
  /-- The statement reaches a read method of `Blob` (`blobReadNames`). -/
  reads : Bool := false
  deriving Inhabited

/-- The models of `LocalKey::with` and the effect they run: a statement whose cone holds one
rests on the scope of thread locals (TRUST.md, Adequacy). -/
def threadLocalNames : List Name :=
  [`std.thread.«local».LocalKey.«with», `std.thread.«local».LocalKey.«with'lend», `M.tls]

/-- The scope of thread locals, printed for each statement that reaches one. -/
def threadLocalScope : String :=
  "thread locals (Std/ThreadLocal.lean): T1 one thread, a key holds one value for the whole " ++
  "run; T2 no thread exit, a value is never dropped and AccessError never happens " ++
  "(TRUST.md, Adequacy)"

/-- The read methods of `Blob` and of its impl for `Arc<B>`, as generated code calls them. -/
def blobReadNames : List Name :=
  [`commonware_runtime.Blob.read_at, `commonware_runtime.Blob.read_at_buf,
    `commonware_runtime.Blob.start_read_many, `commonware_runtime.Blob.read_many,
    `commonware_runtime.Arc_Global.Blob.read_at, `commonware_runtime.Arc_Global.Blob.read_at_buf,
    `commonware_runtime.Arc_Global.Blob.start_read_many,
    `commonware_runtime.Arc_Global.Blob.read_many]

/-- What the model's one-instant read rests on, printed for each statement that reaches a read
of `Blob`. Proofs/ReadSites.lean fails the build unless every read a proof covers is quiet. -/
def blobReadScope : String :=
  "reads (TRUST.md, Reads that overlap a mutation): the model reads a blob at one instant, " ++
  "where the Blob contract lets a read that overlaps a write or resize see stages of it. The " ++
  "two agree on a read with no write or resize of its blob pending from issue to reply, and " ++
  "every read of the generated code that a proof covers is one (wp_read_at_alone, " ++
  "ReadTicket.quiet: #check_read_sites and #check_read_cones fail the build otherwise)"

/-- The statement rests on nothing besides generated code, the meaning of Rust, the models of
dependencies and the Lean kernel. -/
def RestsOn.isEmpty (r : RestsOn) : Bool :=
  r.own.isEmpty && r.deps.isEmpty && r.hand.isEmpty && r.laws.isEmpty && r.models.isEmpty &&
    r.config.isEmpty && r.unchecked.isEmpty && r.premises == 0 && r.shaped.isEmpty

/-- What every statement of a page is judged against. -/
structure RestsCtx where
  data : ConfigData
  /-- For each HUMAN row, whether its pattern names some constant of the tree. -/
  visible : Array Bool
  /-- The same for each CHECKABLE row. -/
  visibleChk : Array Bool
  refuted : Array Refuted
  /-- The generated modules, and those elaborated with Lean's instance search closed to the
  instances of Rust classes (Core/ExtractedGuard.lean). -/
  guard : Nat × Nat
  /-- The models that say less or other than what they model for some caller: a label and the
  constants that carry the part left out (`modelDefects` of Core/TrustPage.lean). -/
  defects : Array (String × Array Name) := #[]
  /-- The generated functions that differential/COVERAGE.md lists: `none` when no case ran the
  function, else the arms of its own body that ran and their count. -/
  coverage : Std.HashMap Name (Option (Nat × Nat)) := {}

/-- The tags of the uninterpreted values in the type and the value of one constant. -/
def tagsOf (ci : ConstantInfo) : Array String :=
  let value := match ci with
    | .defnInfo v => some v.value
    | _ => none
  let st := ([some ci.type, value].filterMap id).foldl
    (fun st e => ((pickTags e).run st).2) (({}, {}) : Std.HashSet Expr × Std.HashSet String)
  st.2.toArray.qsort (· < ·)

/-- The tags of the uninterpreted values in one term. -/
def termTags (e : Expr) : Array String :=
  (((pickTags e).run (({}, {}) : Std.HashSet Expr × Std.HashSet String)).2.2).toArray

/-- The tags of the uninterpreted values that a constant holds and that a run inside the cone
can evaluate. A value that the constructor of a structure takes as a field, as in an instance
of a class, is read only through the projection of that field, a primitive projection or a
match on the structure (`projReads`): when the cone does none of these, no member of the cone
reads the field and its values do not count. -/
def reachedTags (env : Environment) (cone : NameSet)
    (projs : Std.HashSet (Name × Nat) × NameSet) (ci : ConstantInfo) : Array String :=
  Id.run do
  let .defnInfo v := ci | return tagsOf ci
  let rec strip : Expr → Expr
    | .lam _ _ b _ => strip b
    | .mdata _ b => strip b
    | e => e
  let body := strip v.value
  let .const ctor _ := body.getAppFn | return tagsOf ci
  let some (.ctorInfo cv) := env.find? ctor | return tagsOf ci
  unless isStructure env cv.induct do return tagsOf ci
  let fields := getStructureFields env cv.induct
  let args := body.getAppArgs
  let mut out : Array String := termTags ci.type
  for h : i in [0:args.size] do
    let read := if i < cv.numParams then true else
      match fields[i - cv.numParams]? with
      | some f => cone.contains (cv.induct ++ f) || projs.1.contains (cv.induct, i - cv.numParams)
          || projs.2.contains cv.induct
      | none => true
    if read then out := out ++ termTags args[i]
  return sortDedup out

/-- The crate of a constant that holds an uninterpreted value: for a generated instance named
after its impl, the crate of the impl, else the root of the name. -/
def holderCrate (c : Name) : String :=
  let u := privateToUserName c
  let impl := u.components.reverse.find? fun n => ((toString n).splitOn "::").length > 1
  match impl with
  | some n => (((toString n).replace "«" "").splitOn "::").headD ""
  | none => u.getRoot.toString

/-- The text without parentheses, to compare an instance head with a line of
not-generated.allow. -/
def bare (s : String) : String := (s.replace "(" "").replace ")" ""

/-- The traits of the runtime boundary. Their meaning is the runtime model, and check.sh does
not list them in not-generated.allow. -/
def runtimeBoundary : List String := ["commonware_runtime::Blob", "commonware_runtime::Storage",
  "commonware_runtime::Clock", "commonware_runtime::Supervisor"]

/-- Why a Commonware constant or value has no body: its line of not-generated.allow, else the
opaque entry of targets.toml that names it, else the runtime boundary that it belongs to. -/
def ownWhy (data : ConfigData) (keys paths : List String) : String :=
  match data.notGenerated.find? fun (k, _, _) => keys.contains (bare k) with
  | some (_, why, true) => s!"modelled with the runtime this phase: {why}"
  | some (_, why, false) => why
  | none =>
    match data.opaques.find? fun r => paths.any fun p =>
        r.matches p || r.matches s!"{r.crate}::{p}" || r.pattern.endsWith s!"::{p}" with
    | some r => s!"targets.toml, opaque: {r.reason}"
    | none =>
      if paths.any fun p => runtimeBoundary.any fun t => p == t || p.startsWith s!"{t}::" then
        "a method of a trait of the runtime boundary that the runtime model does not define"
      else "no reason recorded in not-generated.allow or in the opaque list of targets.toml"

/-- The first column of the line of not-generated.allow that lists a Commonware constant or
value (the line ownWhy reads), or empty. -/
def ownKey (data : ConfigData) (keys : List String) : String :=
  ((data.notGenerated.find? fun (k, _, _) => keys.contains (bare k)).map (·.1)).getD ""

/-- The context of a page: the configuration, which rows name a constant of the tree, and the
refuted laws. -/
def mkRestsCtx (env : Environment) (data : ConfigData) : RestsCtx := Id.run do
  let mut paths : Array String := #[]
  for h : i in [0:env.header.moduleNames.size] do
    unless (`Commonware).isPrefixOf env.header.moduleNames[i] do continue
    let some md := env.header.moduleData[i]? | continue
    for c in md.constNames do paths := paths.push (configPath c)
  let visible := data.human.map fun r => paths.any r.matches
  let visibleChk := data.checkable.map fun r => paths.any r.matches
  let gen := env.header.moduleNames.filter (layerOf · == .generated)
  let closed := gen.filter (Commonware.Extracted.Guard.guarded.getState env).contains
  return {
    data := data
    visible := visible
    visibleChk := visibleChk
    refuted := refutedExt.getState env
    guard := (gen.size, closed.size) }

/-- The primitive projections in a term, each as its structure and field index. -/
partial def projsIn (e : Expr) : StateM (Std.HashSet Expr × Std.HashSet (Name × Nat)) Unit := do
  if (← get).1.contains e then return
  modify fun (v, o) => (v.insert e, o)
  match e with
  | .proj s i b => modify (fun (v, o) => (v, o.insert (s, i))); projsIn b
  | .app f a => projsIn f; projsIn a
  | .lam _ d b _ | .forallE _ d b _ => projsIn d; projsIn b
  | .letE _ t v b _ => projsIn t; projsIn v; projsIn b
  | .mdata _ b => projsIn b
  | _ => pure ()

/-- The fields that the values of a cone read without the projection function of the field:
by a primitive projection, and every field of a structure whose recursor the cone holds (a
match takes the structure apart through it). -/
def projReads (env : Environment) (cone : NameSet) : Std.HashSet (Name × Nat) × NameSet :=
  Id.run do
  let mut st : Std.HashSet Expr × Std.HashSet (Name × Nat) := ({}, {})
  let mut whole : NameSet := {}
  for c in cone do
    match env.find? c with
    | some (.recInfo v) => whole := whole.insert v.getMajorInduct
    | some (.defnInfo v) => st := ((projsIn v.value).run st).2
    | _ => pure ()
  return (st.2, whole)

/-- A member of a statement cone that an entry need not name: a declaration of Lean itself, a
theorem or what Lean derives from one (the kernel checks a proof, it assumes nothing),
generated code with a body, the
meaning of Rust (trust group (a)), or a model of a dependency (groups (b) and (c)). A
derived declaration counts as the declaration it belongs to. Any other member, a constant
without a body above all, is named by the entry (`unaccounted`). -/
def silentMember (env : Environment) (group : Name → ConstantInfo → Option Char) (c : Name)
    (ci : ConstantInfo) : Bool :=
  let m := moduleOf env c
  if !(`Commonware).isPrefixOf m then true
  else if ci matches .thmInfo _ then true
  else if roleOf env c ci == .bodiless then false
  -- What Lean derives from a theorem (a match of its proof) belongs to that theorem.
  else if (env.find? (ownerOf env c)) matches some (.thmInfo _) then true
  else match layerOf m with
    | .generated | .core => true
    | .direct =>
      let o := ownerOf env c
      match (env.find? o).bind (group o) with
      | some g => g == 'a' || g == 'b' || g == 'c'
      | none => false
    | _ => false

/-- The trust group of a member of a hand model, through the declaration it belongs to. -/
def ownerGroup (env : Environment) (group : Name → ConstantInfo → Option Char) (c : Name) :
    Option Char :=
  let o := ownerOf env c
  (env.find? o).bind (group o)

/-- The members of a statement cone that the entry neither names nor may leave out
(`silentMember`). The build fails when one exists: the entry would then hide what its
statement reaches. -/
def unaccounted (env : Environment) (group : Name → ConstantInfo → Option Char)
    (stmt : NameSet) (r : RestsOn) : Array Name := Id.run do
  let models : NameSet := r.models.foldl (fun s (m, _) => s.insert m) {}
  let vocab : NameSet := r.vocab.foldl (fun s (m, _) => s.insert m) {}
  let mut out := #[]
  for c in stmt do
    let some ci := env.find? c | continue
    if silentMember env group c ci || r.printed.contains c then continue
    let m := moduleOf env c
    let named : Bool := match layerOf m with
      | .direct => roleOf env c ci != .bodiless && models.contains m &&
          ['d', 'p', 'e', 'f'].contains ((ownerGroup env group c).getD 'x')
      | .proofs => roleOf env c ci != .bodiless && vocab.contains m
      | _ => false
    unless named do out := out.push c
  return out.qsort (·.toString < ·.toString)

/-- What the statement of `name` rests on. `group` is the trust group of a declaration
(Core/TrustPage.lean), `premises` the number of its premises about code written inline,
`flags` the flags of its report, which say whether a bundle has a real instance at this use,
and `full` the cone of its statement and its proof. -/
def restsOn (ctx : Ctx) (rc : RestsCtx) (group : Name → ConstantInfo → Option Char)
    (name : Name) (premises : Nat) (flags : Array Flag) (full : NameSet) : RestsOn := Id.run do
  let env := ctx.env
  let some ci := env.find? name | return {}
  let stmt := closure env false (fun _ => true) ci.type.getUsedConstants
  let projs := projReads env stmt
  let mut out : RestsOn := { premises }
  -- Opaque.pick counts by the tags of the values a member of the cone reads (reachedTags).
  let mut printed : NameSet := ({} : NameSet).insert pickName
  let mut crates : Std.HashSet String := {}
  let mut paths : Array String := #[]
  let mut models : Std.HashMap Name (Char × Nat) := {}
  let mut vocab : Std.HashMap Name Nat := {}
  let mut buf : BufBase := {}
  let mut tls := false
  let mut reads := false
  -- Each uninterpreted value of Commonware code: its tag, the constants that hold it, why, and
  -- its line of not-generated.allow.
  let mut picks : Std.HashMap String (Array Name × String × String) := {}
  for c in stmt do
    let some cci := env.find? c | continue
    let m := moduleOf env c
    let layer := layerOf m
    let role := roleOf env c cci
    let lean := !(`Commonware).isPrefixOf m
    paths := paths.push (configPath c)
    if threadLocalNames.contains c then tls := true
    if blobReadNames.contains c then reads := true
    if layer == .generated && role == .function then
      if let some k := extractedCrate? m then crates := crates.insert k
      if (`commonware_runtime.iobuf).isPrefixOf (privateToUserName c) then
        buf := { buf with gen := buf.gen + 1 }
        if ctx.weak.contains c then buf := { buf with weak := buf.weak + 1 }

    -- The models the buffer code runs on: their definitions and types, as the cones count them.
    if [Role.function, .inst, .type].contains role then
      if bytesRawModules.contains m then buf := { buf with bytes := buf.bytes + 1 }
      if rawMemModules.contains m then buf := { buf with raw := buf.raw + 1 }
      if countingModules.contains m then buf := { buf with counting := buf.counting + 1 }

    -- Constants without a body.
    if role == .bodiless && c != pickName && !lean then
      let u := privateToUserName c
      printed := printed.insert c
      if layer == .generated then
        if u.getRoot.toString.startsWith "commonware_" then
          let why := ownWhy rc.data [toString u] [configPath u]
          let key := ownKey rc.data [toString u]
          out := { out with own := out.own.push ⟨rustPath u, why, #[], key⟩ }
          out := { out with ownConsts := out.ownConsts.push u }
        else out := { out with deps := out.deps.push (rustPath u) }
      else out := { out with hand := out.hand.push ⟨toString u, s!"in {m}", #[], ""⟩ }

    -- Uninterpreted values that a constant holds.
    if (layer == .generated || layer == .direct) && (refs cci false).contains pickName then
      for tag in reachedTags env stmt projs cci do
        if layer == .direct then
          out := { out with
            hand := out.hand.push ⟨s!"\"{tag}\"", s!"Opaque.pick in {c}", #[], ""⟩ }
        else if (holderCrate c).startsWith "commonware_" then
          let keys := if isInstanceConst env cci.type
            then [s!"instance {bare (headText cci.type)}"] else []
          let (hs, why, key) := picks.getD tag (#[], ownWhy rc.data keys [tag], ownKey rc.data keys)
          picks := picks.insert tag (hs.push c, why, key)
        else out := { out with deps := out.deps.push s!"\"{tag}\"" }

    -- Hand models of Commonware's own code, the storage and crash model and the glue.
    if layer == .direct || layer == .core then
      if let some g := group c cci then
        if ['d', 'p', 'e', 'f'].contains g then
          models := models.insert m (g, (models.getD m (g, 0)).2 + 1)

    -- The definitions of the proofs that the statement uses.
    if layer == .proofs && role != .theorem && role != .aux && role != .bodiless then
      vocab := vocab.insert m (vocab.getD m 0 + 1)

  for (tag, hs, why, key) in picks.toArray do
    let u : Uninterp :=
      ⟨s!"\"{tag}\" (Opaque.pick)", why, hs.qsort (·.toString < ·.toString), key⟩
    out := { out with own := out.own.push u }

  -- The assumed laws: hypothesis bundles that mention code with a body, or constrain code
  -- without one.
  let (hyp, _) := statementUses env ctx.marked ctx.follow ci.type
  let mut laws := #[]
  let mut lawCode := #[]
  for (b, hits) in hyp do
    let hs := hits.toArray.filter fun h => h.kind != .method && ctx.verdict b h != .exception
    unless hs.isEmpty do
      let shownBy := rc.refuted.foldl (init := #[]) fun acc r =>
        if r.bundle == b then acc ++ r.shownBy else acc
      let unreal := flags.any fun f => f.subject == toString b &&
        ["no instance", "stand-in only", "conditional only"].contains f.kind
      laws := laws.push (b, !unreal, shownBy)
      let bodiless := (hs.filter (·.kind != .bodied)).map fun h => rustPath h.const
      unless bodiless.isEmpty do lawCode := lawCode.push (b, sortDedup bodiless)

  -- The rows of the census that the cone passes through.
  let pick (rows : Array ConfigRow) (visible : Array Bool) : Array ConfigRow := Id.run do
    let mut acc := #[]
    for h : i in [0:rows.size] do
      let r := rows[i]
      unless crates.contains r.crate do continue
      if !(visible[i]?.getD false) then acc := acc.push { r with wide := true }
      else if paths.any r.matches then acc := acc.push r
    return acc
  let config := pick rc.data.human rc.visible
  let unchecked := pick rc.data.checkable rc.visibleChk

  -- The models known to differ from what they model, and the differential runs of the cone.
  let shaped := rc.defects.filterMap fun (label, cs) =>
    if cs.any stmt.contains then some label else none
  let covered := (rc.coverage.toArray.filter fun (c, _) => stmt.contains c).qsort
    (·.1.toString < ·.1.toString)
  let ran := covered.foldl (fun acc (_, r) => acc.add r) {}
  let partlyRan := covered.filterMap fun
    | (c, some (hit, arms)) => if hit < arms then some (c, hit, arms) else none
    | _ => none
  let neverRan := covered.filterMap fun (c, r) => if r.isNone then some c else none

  -- The theorems of LawProof/ in the cone of the proof, those Lean derives left out.
  for c in full do
    if let some (.thmInfo _) := env.find? c then
      if (`Commonware.LawProof).isPrefixOf (moduleOf env c) && !c.isInternal then
        buf := { buf with laws := buf.laws + 1 }

  -- What the proof reaches beyond the statement.
  let mut beyond : Std.HashMap String Nat := {}
  for c in full do
    if stmt.contains c then continue
    let some cci := env.find? c | continue
    let m := moduleOf env c
    let key := if !(`Commonware).isPrefixOf m || cci matches .thmInfo _ then none
      else if roleOf env c cci == .bodiless then some "without a body"
      else match layerOf m, group c cci with
        | .direct, some g => some s!"written directly, group ({g})"
        | _, _ => none
    if let some k := key then beyond := beyond.insert k (beyond.getD k 0 + 1)

  let dedup (xs : Array Uninterp) : Array Uninterp :=
    (xs.foldl (fun acc x => if acc.contains x then acc else acc.push x) #[]).qsort
      (·.item < ·.item)
  return { out with
    own := dedup out.own, deps := sortDedup out.deps, hand := dedup out.hand,
    laws := laws.qsort (·.1.toString < ·.1.toString),
    lawCode := lawCode.qsort (·.1.toString < ·.1.toString),
    models := (models.toArray.map fun (m, g, n) => (m, g, n)).qsort
      (·.1.toString < ·.1.toString),
    config, unchecked,
    vocab := vocab.toArray.qsort (·.1.toString < ·.1.toString),
    beyond := beyond.toArray.qsort (·.1 < ·.1),
    printed, shaped, ran, partlyRan, neverRan, buffers := buf, threadLocals := tls,
    reads }

/-! ## Checks of the opaque list against the library -/

/-- The written declarations of the library, of every kind, with a value: definitions,
instances and theorems, and the defaults of structure fields. -/
def bodiedDecls (env : Environment) : Array (Name × ConstantInfo) := Id.run do
  let mut out := #[]
  for h : i in [0:env.header.moduleNames.size] do
    unless (`Commonware).isPrefixOf env.header.moduleNames[i] do continue
    let some md := env.header.moduleData[i]? | continue
    for c in md.constNames do
      let some ci := env.find? c | continue
      if ci matches .defnInfo _ || ci matches .thmInfo _ then out := out.push (c, ci)
  return out

/-- Check (d) of the blocked entries of the opaque list: no declaration of the library that a
blocked entry names has a body a proof could unfold, whatever its module and namespace. Each
offending declaration with the pattern of its entry. -/
def blockedBodies (env : Environment) (data : ConfigData) (decls : Array (Name × ConstantInfo)) :
    Array (Name × String) := Id.run do
  let blocked := data.opaques.filter (·.reason.startsWith "blocked")
  let mut out := #[]
  for (c, _) in decls do
    let p := configPath c
    for r in blocked do
      if r.matches p && !derived env c then out := out.push (c, r.pattern)
  return out

/-- The value of a field default without its parameters: Lean records `fun params => id v`. -/
partial def defaultValue (e : Expr) : Expr :=
  match e with
  | .lam _ _ b _ | .mdata _ b => defaultValue b
  | _ => if e.isAppOfArity ``id 2 then defaultValue e.appArg! else e

/-- The entries of the opaque list for provided methods: the class gives each method a default
that is an uninterpreted value (`Opaque.pick`), so an impl that does not override it calls code
about which no theorem says anything, and the entry of each statement that reaches it names it.
Each entry whose pattern names no field default, and each field default it names whose value is
no `Opaque.pick`. -/
def providedDefaults (data : ConfigData) (decls : Array (Name × ConstantInfo)) :
    Array String := Id.run do
  let rows := data.opaques.filter (·.reason.startsWith "provided method")
  let mut out := #[]
  for r in rows do
    let mut found := 0
    for (c, ci) in decls do
      let .str field "_default" := c | continue
      unless r.matches (configPath field) do continue
      found := found + 1
      let .defnInfo v := ci | continue
      unless (defaultValue v.value).getAppFn.constName? == some pickName do
        out := out.push s!"{c}: the default of a field that the entry {r.pattern} says is \
          uninterpreted has a body"
    if found == 0 then
      out := out.push s!"the opaque entry {r.pattern} names no field default of a class"
  return out

/-! ## Text -/

/-- The name of a theorem on the tables, without `Commonware.Proofs`. -/
def shortName (n : Name) : String :=
  ((n.replacePrefix `Commonware.Proofs .anonymous).replacePrefix `Commonware .anonymous).toString

/-- The words of a text on lines of at most `width` characters, each line indented. -/
def wrapTo (width indent : Nat) (text : String) : Array String := Id.run do
  let pad := "".pushn ' ' indent
  let mut lines := #[]
  let mut cur := pad
  for w in (text.splitOn " ").filter (!·.isEmpty) do
    if cur.length == indent then cur := cur ++ w
    else if cur.length + 1 + w.length ≤ width then cur := cur ++ " " ++ w
    else
      lines := lines.push cur
      cur := pad ++ w
  if cur.length > indent then lines := lines.push cur
  return lines

/-- The words of a text on lines of at most 100 characters, each line indented. -/
def wrapWords (indent : Nat) (text : String) : Array String := wrapTo 100 indent text

/-- The line of an entry that rests on nothing else. -/
def restsOnNothing : String :=
  "rests on: generated code, the meaning of Rust, the models of dependencies and the Lean " ++
    "kernel only"

/-- The kinds of claim of the rows, in the order of the census, each with its patterns and the
crates they hold for. -/
def configByKind (data : ConfigData) (rows : Array ConfigRow) :
    Array (String × Array String) :=
  data.kinds.filterMap fun (k, _) =>
    let mine := rows.filter (·.kind == k)
    if mine.isEmpty then none else some (k, patternsOf mine)
where
  /-- Each pattern of the rows with the crates it holds for. -/
  patternsOf (mine : Array ConfigRow) : Array String :=
    let pats := mine.foldl (fun acc r => if acc.contains r.pattern then acc else
      acc.push r.pattern) #[]
    pats.map fun p =>
      let rs := mine.filter (·.pattern == p)
      let cs := sortDedup (rs.map (·.crate.replace "commonware_" ""))
      let wide := if rs.any (·.wide) then ", crate-wide" else ""
      s!"{p} ({", ".intercalate cs.toList}{wide})"

/-- The words for a trust group of a hand model of Commonware code. -/
def modelLabel (g : Char) : String :=
  match g with
  | 'p' => ", runtime plumbing"
  | 'e' => ", storage and crash model"
  | 'f' => ", glue"
  | _ => ""

/-- The line on the instance search of the generated files. -/
def guardLine (guard : Nat × Nat) : String :=
  if guard.1 == guard.2 then
    s!"the {guard.1} generated modules close Lean's search to the instances of " ++
      "Rust classes (Core/ExtractedGuard.lean). Lean's own classes and some classes of the " ++
      "hand models stay open: Lean's search picks their instances"
  else
    s!"{guard.1 - guard.2} of {guard.1} generated modules leave Lean's search open: " ++
      "an instance argument the generated code does not name is whatever Lean finds " ++
      "(Core/ExtractedGuard.lean is off for them)"

/-- The line on the differential runs: `ran` counts the generated functions of the statement
cone, `about` those that the conclusion names, by how the cases ran them. -/
def ranLine (ran about : RanCount) : String :=
  let part (c : RanCount) : String :=
    s!"{c.every} ran on every arm ({c.branching} of them branch), {c.partly} on some arms " ++
    s!"only and {c.never} never ran"
  let aboutText := if about.total == 0 then "" else
    s!". Of the {about.total} that the conclusion is about, {part about}"
  "differential: " ++
    if ran.total == 0 then "the statement reaches no generated function"
    else s!"of the {ran.total} generated functions the statement reaches, {part ran}{aboutText}"

/-- The lines of a cone on the differential runs: the generated functions of the statement that a
case ran on some arms only, with the arms that ran and the arm count, and those that no case
ran. -/
def ranConeLines (r : RestsOn) : Array String :=
  #["DIFFERENTIAL (differential/COVERAGE.md; an arm is a branch of the function's own body)",
    s!"generated functions of the statement: {r.ran.total}, ran on every arm: {r.ran.every} " ++
      s!"({r.ran.branching} of them branch)",
    s!"ran on some arms only: {r.ran.partly} (arms that ran/arms)"] ++
  r.partlyRan.map (fun (c, hit, arms) => s!"  {c} {hit}/{arms}") ++
  #[s!"never ran: {r.ran.never}"] ++ r.neverRan.map (s!"  {·}")

/-- The lines of one entry of the headline page. -/
def RestsOn.lines (r : RestsOn) (rc : RestsCtx) : Array String := Id.run do
  let data := rc.data
  let mut out := if r.isEmpty then #[restsOnNothing] else
    #["rests on, besides generated code, the meaning of Rust, the models of dependencies and " ++
      "the kernel:"]
  unless r.own.isEmpty do
    out := out.push
      s!"  uninterpreted Commonware code: {r.own.size}. The claim holds whatever it does"
    for u in r.own do
      out := out ++ wrapWords 4 u.item ++ wrapWords 6 u.why
      unless u.held.isEmpty do out := out ++ titled 6 "held by:" (u.held.map toString)
  unless r.deps.isEmpty do
    out := out ++ titled 2
      s!"uninterpreted code or types of dependencies, no model: {r.deps.size}"
      r.deps
  unless r.hand.isEmpty do
    out := out.push s!"  uninterpreted in hand models: {r.hand.size}"
    for u in r.hand do out := out ++ wrapWords 4 s!"{u.item} ({u.why})"
  unless r.shaped.isEmpty do
    out := out ++ titled 2 (s!"models that say less or other than what they model for some " ++
      s!"caller (TRUST.md): {r.shaped.size}") r.shaped
  unless r.laws.isEmpty do
    out := out.push s!"  assumed laws about code: {r.laws.size}"
    for (b, real, shownBy) in r.laws do
      let status := if real then "a real instance at this use" else "no real instance at this use"
      let refuted := if shownBy.isEmpty then "" else
        s!". Refuted in an earlier form: {", ".intercalate (shownBy.map shortName).toList}"
      let bodiless := match r.lawCode.find? (·.1 == b) with
        | some (_, cs) => s!". Constrains code without a body: {", ".intercalate cs.toList}"
        | none => ""
      out := out ++ wrapWords 4 s!"{b}: {status}{refuted}{bodiless}"
  unless r.models.isEmpty do
    let ms := r.models.map fun (m, g, n) => s!"{m} ({n}{modelLabel g})"
    out := out ++ titled 2 "hand models of Commonware code, declarations used:" ms
  unless r.config.isEmpty do
    out := out.push
      s!"  trusted entries of targets.toml (HUMAN, reasons in TRUST.md): {r.config.size}"
    for (k, pats) in configByKind data r.config do
      out := out ++ titled 4 s!"{k}:" pats
  unless r.unchecked.isEmpty do
    out := out ++ titled 2 (s!"entries of targets.toml whose check does not run yet " ++
      s!"(CHECKABLE): {r.unchecked.size}") (configByKind.patternsOf r.unchecked)
  if r.premises > 0 then
    out := out.push s!"  premises about code written inline: {r.premises}, listed above"
  unless r.vocab.isEmpty do
    let n := r.vocab.foldl (fun a (_, k) => a + k) 0
    out := out ++ titled 0 s!"definitions of the proofs the statement uses: {n}"
      (r.vocab.map fun (m, k) => s!"{m} ({k})")
  unless r.beyond.isEmpty do
    out := out ++ wrapWords 0 ("the proof reaches beyond the statement, with no assumption " ++
      "(the kernel checks it): " ++
        ", ".intercalate (r.beyond.map fun (k, n) => s!"{n} {k}").toList)
  let b := r.buffers
  if b.gen + b.laws > 0 then
    out := out.push "buffers: the buffer code of runtime/src/iobuf is generated over raw memory"
    out := out ++ wrapWords 2 s!"generated iobuf functions the statement reaches: {b.gen}"
    out := out ++ wrapWords 2 (s!"buffer laws in the cone of the proof (theorems of LawProof/, " ++
      s!"the laws it names and those they rest on): {b.laws}")
    out := out ++ wrapWords 2 (s!"model of bytes over raw memory (Std/BytesRaw.lean, " ++
      s!"BytesRep.lean, BytesMutRaw.lean): {b.bytes} definitions and types")
    out := out ++ wrapWords 2 (s!"meaning of raw memory (Core/RawPtr.lean, RawMem.lean, " ++
      s!"RawUninit.lean): {b.raw} definitions and types")
    out := out ++ wrapWords 2 (s!"counting layer of the handles (Core/RawRep.lean, " ++
      s!"RawConcRep.lean, RawConc.lean): {b.counting} definitions and types")
    out := out ++ wrapWords 2 (s!"atomics of runtime/src/iobuf: each runs as one SeqCst step on " ++
      s!"a cell (atomic_cells of targets.toml). Of the iobuf functions the statement reaches, " ++
      s!"{b.weak} pass a weaker ordering, each with its note in TRUST.md (Atomic accesses " ++
      "weaker than SeqCst in generated code)")
  if r.threadLocals then
    out := out ++ wrapWords 0 threadLocalScope
  if r.reads then
    out := out ++ wrapWords 0 blobReadScope
  return out ++ wrapWords 0 ("instances: " ++ guardLine rc.guard)

/-! ## Tables of TRUST.md and README.md -/

/-- One listed theorem: its name, its section, what it rests on, and whether its statement
mentions generated code. -/
abbrev Rested := Name × String × RestsOn × Bool

/-- The text padded with spaces on the right to the width. -/
def padRight (s : String) (n : Nat) : String := s.pushn ' ' (n - s.length)

/-- The text padded with spaces on the left to the width. -/
def padLeft (s : String) (n : Nat) : String := "".pushn ' ' (n - s.length) ++ s

/-- A letter for each kind of claim of the census: its first letter, or its number when two
kinds share a letter. -/
def kindLetters (data : ConfigData) : Array (String × String) :=
  let firsts := data.kinds.map fun (k, _) => String.ofList (k.toList.take 1)
  let unique := firsts.all fun f => (firsts.filter (· == f)).size == 1
  data.kinds.mapIdx fun i (k, _) => (k, if unique then firsts[i]! else toString (i + 1))

/-- The letter of a section on the tables. -/
def sectionLetter (s : String) : String :=
  if s == "headline" then "H" else if s == "finding" then "F" else if s == "assumes" then "A"
  else if s == "lemma" then "L" else if s == "scope" then "S" else "N"

/-- The table of TRUST.md: one row for each listed theorem. -/
def restsTable (data : ConfigData) (rows : Array Rested) : Array String := Id.run do
  let letters := kindLetters data
  let w := rows.foldl (fun m (n, _) => max m (shortName n).length) 7
  let col (n : Nat) := padLeft (toString n) 5
  let mut out := titled 1 "kinds of claim:" (letters.map fun (k, l) => s!"{l} {k}")
  out := out.push s!"   {padRight "theorem" w}  own  dep hand  law model  cfg  chk  kinds"
  for (n, sec, r, _) in rows do
    let kinds := String.join (letters.filter (fun (k, _) => r.config.any (·.kind == k))
      |>.map (·.2)).toList
    out := out.push (s!" {sectionLetter sec} {padRight (shortName n) w}" ++ col r.own.size ++
      col r.deps.size ++ col r.hand.size ++ col r.laws.size ++ col r.models.size ++
      col r.config.size ++ col r.unchecked.size ++ (if kinds.isEmpty then "" else "  " ++ kinds))
  return out

/-- Each uninterpreted Commonware item with why it has no body and the theorems whose
statement reaches it, the most reached first. -/
def ownIndex (rows : Array Rested) : Array String := Id.run do
  let mut items : Array (Uninterp × Array String) := #[]
  for (n, _, r, _) in rows do
    for u in r.own do
      match items.findIdx? (·.1.item == u.item) with
      | some i => items := items.modify i fun (v, ns) =>
          ({ v with held := v.held ++ u.held.filter (!v.held.contains ·) }, ns.push (shortName n))
      | none => items := items.push (u, #[shortName n])
  let sorted := items.qsort fun a b =>
    a.2.size > b.2.size || (a.2.size == b.2.size && a.1.item < b.1.item)
  let mut out := #[]
  for (u, ns) in sorted do
    let held := u.held.qsort (·.toString < ·.toString)
    out := out ++ wrapWords 0 s!"{u.item}: {ns.size} theorems" ++ wrapWords 2 u.why ++
      (if held.isEmpty then #[] else titled 2 "held by:" (held.map toString)) ++
      titled 2 "theorems:" ns ++ #[""]
  return if out.isEmpty then #["none"] else out.pop

/-- The headlines whose statement reaches the item of the line of not-generated.allow whose
first column is `key`. -/
def allowReach (rows : Array Rested) (key : String) : Array String :=
  (rows.filter fun (_, sec, r, _) => sec == "headline" && r.own.any (·.key == key)).map
    fun (n, _) => shortName n

/-- Every line of not-generated.allow, in the order of the file: the Commonware item that is not
generated, why, and the headlines whose statement reaches it. The code still to generate comes
first, then the code that this phase models with the runtime. -/
def allowTable (data : ConfigData) (rows : Array Rested) : Array String := Id.run do
  let mut out := #[]
  for (plumbing, title) in [(false, "still to generate"),
      (true, "modelled with the runtime this phase")] do
    let part := data.notGenerated.filter (·.2.2 == plumbing)
    let reached := (part.filter fun (k, _) => !(allowReach rows k).isEmpty).size
    out := out.push s!"{title}: {part.size} items, {reached} of them reached by a headline"
    for (k, why, _) in part do
      let hs := allowReach rows k
      out := out ++ wrapWords 2 k ++ wrapWords 4 why ++
        (if hs.isEmpty then #["    headlines: none"] else titled 4 s!"headlines ({hs.size}):" hs)
    out := out.push ""
  return out.pop

/-- Each assumed law with whether a real instance proves it, the theorems that refute its
earlier forms and the listed theorems that take it. -/
def lawIndex (rows : Array Rested) : Array (Name × Bool × Array Name × Array String) :=
  Id.run do
  let mut laws : Array (Name × Bool × Array Name × Array String) := #[]
  for (n, _, r, _) in rows do
    for (b, real, shownBy) in r.laws do
      match laws.findIdx? (·.1 == b) with
      | some i => laws := laws.modify i fun (b, real, shownBy, ns) => (b, real, shownBy, ns.push
          (shortName n))
      | none => laws := laws.push (b, real, shownBy, #[shortName n])
  return laws.qsort (·.1.toString < ·.1.toString)

/-- The status of an assumed law as printed. -/
def lawStatus (real : Bool) (shownBy : Array Name) : String :=
  (if real then "a real instance" else "no real instance") ++
    if shownBy.isEmpty then "" else
      s!", refuted in an earlier form ({", ".intercalate (shownBy.map shortName).toList})"

/-- The blocked entries of the opaque list of targets.toml: those the generated Lean declares
without a body, with the theorems whose statement reaches them, and those it does not
declare. -/
def blockedLines (env : Environment) (data : ConfigData) (rows : Array Rested) :
    Array String := Id.run do
  let blocked := data.opaques.filter (·.reason.startsWith "blocked:")
  let mut gen : Array Name := #[]
  for h : i in [0:env.header.moduleNames.size] do
    unless layerOf env.header.moduleNames[i] == .generated do continue
    let some md := env.header.moduleData[i]? | continue
    gen := gen ++ md.constNames
  let mut declared := #[]
  let mut missing := #[]
  for r in blocked do
    let cs := gen.filter fun c => r.matches (configPath c)
    if cs.isEmpty then missing := missing.push r.pattern
    else
      let ns := rows.filterMap fun (n, _, rr, _) =>
        if cs.any rr.ownConsts.contains then some (shortName n) else none
      declared := declared.push (r.pattern, ns)
  let mut out := wrapWords 0 (s!"{blocked.size} entries of the opaque list are blocked. " ++
    s!"Declared without a body in the generated Lean: {declared.size}. A theorem whose " ++
    "statement reaches one holds whatever the item does.")
  out := out.push ""
  for (p, ns) in declared do
    out := out.push s!"  {p}: {ns.size} theorems"
    out := out ++ wrap 4 ns
  out := out ++ #[""] ++ wrapWords 0 (s!"Not declared: {missing.size}. They are in no cone: " ++
    "generated code that called one would not build, so no theorem rests on what it does. " ++
    "A value one of them would build enters a theorem only as a premise: about the " ++
    "starting world (the world premises below) or about code (the premises of " ++
    "HEADLINES.md).") ++ #[""] ++
    missing.map ("  " ++ ·)
  return out

/-- The title of the section of TRUST.md on the models that say less or other than what they
model for some caller. -/
def defectsTitle : String := "Models that say less or other than what they model"

/-- The title of the section of TRUST.md on the known defects of the translation. -/
def knownTitle : String := "Known defects of the translation"

/-- The width of the lines of the part of README.md. -/
def readmeWidth : Nat := 92

/-- A label in front of the first of the lines, which start with 13 spaces. -/
def labelled (label : String) (lines : Array String) : Array String :=
  lines.mapIdx fun i s =>
    if i == 0 then " " ++ padRight label 12 ++ String.ofList (s.toList.drop 13) else s

/-- A row of a table: the cells before the last, then the last cell wrapped under itself. -/
def tableRow (cells : String) (last : String) : Array String :=
  let ls := wrapTo readmeWidth cells.length last
  ls.mapIdx fun i s => if i == 0 then cells ++ String.ofList (s.toList.drop cells.length) else s

/-- The listed theorems by kind, for the part of README.md: the headlines over the interface
and about the storage model, the internal lemmas, and the lemmas that no interface statement
uses. -/
structure HeadCounts where
  iface : Nat
  model : Nat
  lemmas : Nat
  unused : Nat

/-- The patterns of the targets key `unwind_edges` of verification/targets.toml, in the order of
the file: the bodies in which a panic runs the drops of its unwind. -/
def unwindPatterns : IO (Array String) := do
  let text ← IO.FS.readFile "../targets.toml"
  let mut out := #[]
  let mut inKey := false
  for line in text.splitOn "\n" do
    let l := line.trimAscii.toString
    if l.startsWith "unwind_edges" then inKey := true
    if inKey then
      let mut i := 0
      for part in l.splitOn "\"" do
        if i % 2 == 1 then out := out.push part
        i := i + 1
      if l.endsWith "]" then inKey := false
  return out

/-- The Rust path of the function whose body a generated definition is part of: its closures,
its async body and its lend variants carry its name, and the targets key `unwind_edges`
selects them with it (the extractor's typeck root). -/
def unwindRoot (c : Name) : String :=
  let part (n : Name) : String := match n with
    | .str _ s => s
    | .num _ k => toString k
    | .anonymous => ""
  let isClosure (s : String) : Bool :=
    let digits := (s.toList.drop "closure_".length).takeWhile Char.isDigit
    s.startsWith "closure_" && !digits.isEmpty
  let parts := (c.components.map part).takeWhile (!isClosure ·)
  let strip (s : String) : String :=
    let s := if s.endsWith "'lend" then String.ofList (s.toList.take (s.length - 5)) else s
    if s.endsWith "'" then String.ofList s.toList.dropLast else s
  "::".intercalate (parts.map strip)

/-- Whether a pattern of `unwind_edges` selects the generated definition `c`. -/
def unwindSelected (patterns : Array String) (c : Name) : Bool :=
  let path := (unwindRoot c).toList
  patterns.any fun p => globMatch p.toList path

/-- The part of README.md that the page writes: what the listed theorems show and rest on,
counted. `extraAxioms` is the number of headlines with an axiom beyond Lean's three, `known`
the number of known defects of the translation that TRUST.md lists, `coverage` the summary
line of differential/COVERAGE.md, `laws` for each assumed law the first line of its
documentation and the reasons of its pending entries in the registry (what would prove it),
`counts` the listed theorems by kind and `unwind` the patterns of `unwindPatterns`. -/
def stateLines (rc : RestsCtx) (rows : Array Rested) (extraAxioms known : Nat)
    (coverage : String) (laws : Array (Name × String × Array String)) (counts : HeadCounts)
    (unwind : Array String) : Array String := Id.run do
  let data := rc.data
  let heads := rows.filter (·.2.1 == "headline")
  let count (p : RestsOn → Bool) := (heads.filter fun (_, _, r, _) => p r).size
  let finds := (rows.filter (·.2.1 == "finding")).size
  let vac := (rows.filter (·.2.1 == "not a headline")).size
  let assumes := (rows.filter (·.2.1 == "assumes")).size
  let text (s : String) := wrapTo readmeWidth 13 s
  let theorems (n : Nat) := if n == 1 then "1 theorem" else s!"{n} theorems"
  let line (label : String) (n : Nat) :=
    s!"               {padRight label 66}{padLeft (toString n) 4}"
  let axiomText := if extraAxioms == 0 then
      "No headline uses an axiom beyond propext, Classical.choice and Quot.sound."
    else s!"{extraAxioms} headlines use an axiom beyond Lean's three: see HEADLINES.md."
  let kinds := data.kinds.map fun (k, _) => s!"{k} {count fun r => r.config.any (·.kind == k)}"
  let defects := data.human.filter (·.kind == "admitted defect")
  let reach := count fun r => r.config.any (·.kind == "admitted defect")
  let shapedReach := count (!·.shaped.isEmpty)
  let defectText :=
    s!"{rc.defects.size} models say less or other than what they model for some caller, and " ++
    s!"the statements of {shapedReach} headlines reach one (TRUST.md, {defectsTitle}). " ++
    s!"{known} defects of the translation are known and not fixed (TRUST.md, {knownTitle}). " ++
    (if defects.isEmpty then "No entry of targets.toml admits a known defect."
    else s!"{defects.size} entries of targets.toml admit a known difference from Rust, and " ++
      s!"the statements of {reach} headlines reach one.")
  let noRun := count fun r => r.ran.ran == 0
  let todo := (data.notGenerated.filter (!·.2.2)).size
  let mut out := #["```text"] ++
    labelled "proved" (text (s!"{heads.size} headline theorems: {counts.iface} over the " ++
      "public functions of the crates and their documented behaviour (Proofs/Interface, which " ++
      s!"the statement guard checks), {counts.model} about the storage and crash model. Each " ++
      "states its outcomes as HEADLINES.md prints them. The kernel checks every proof. " ++
      axiomText)) ++
    labelled "lemmas" (text (s!"{counts.lemmas} more listed theorems are internal lemmas " ++
      "(LEMMAS.md): outside Proofs/Interface, they may name internal functions or private " ++
      "fields, and they may change with any refactor. The proofs of the interface headlines " ++
      s!"use {counts.lemmas - counts.unused} of them and none uses {counts.unused}")) ++
    labelled "rests on" (text ("besides generated code, the meaning of Rust, the models of " ++
      "dependencies and the kernel. Headlines whose statement reaches:")) ++
    #[line "uninterpreted Commonware code (the claim holds whatever it does)"
      (count (!·.own.isEmpty)),
    line "uninterpreted code or types of dependencies, no model" (count (!·.deps.isEmpty)),
    line "uninterpreted values of hand models" (count (!·.hand.isEmpty)),
    line "a model that says less or other than what it models" shapedReach,
    line "a hand model of Commonware's own code" (count fun r => r.models.any fun (_, g, _) =>
      g == 'd' || g == 'p'),
    line "the storage and crash model or a glue instance" (count fun r =>
      r.models.any fun (_, g, _) => g == 'e' || g == 'f'),
    line "a trusted entry of targets.toml (HUMAN)" (count (!·.config.isEmpty))] ++
    wrapTo readmeWidth 17 ("by kind of claim: " ++ ", ".intercalate kinds.toList) ++
    #[line "an entry of targets.toml whose check does not run yet (CHECKABLE)"
      (count (!·.unchecked.isEmpty)),
    line "premises about code written inline" (count (·.premises > 0)),
    line "none of these" (count (·.isEmpty))] ++
    labelled "instances" (text (guardLine rc.guard)) ++
    labelled "assumes" (text (s!"{theorems assumes} take a law about code that is assumed, " ++
      "not proved. The build lists each such theorem apart, never as a headline (HEADLINES.md, " ++
      "Not headlines: they rest on an assumed law). No headline takes one. The laws are below")) ++
    labelled "findings" (text s!"{theorems finds}: counterexamples and limits, listed apart") ++
    labelled "scope" (text ("out of scope by the owner's rule: a torn image that passes its " ++
      "checksum. The statements name it once, as a scope assumption (HEADLINES.md, Findings)")) ++
    labelled "vacuous" (text (s!"{theorems vac}: a theorem shows a premise false at the " ++
      "generated store. Listed apart, not as headlines")) ++
    labelled "wrong" (text defectText) ++
    labelled "unwinding" (text (if unwind.isEmpty then
        "a panic runs the drops of its unwind in every body (README.md, Destructors)"
      else "a panic runs the drops of its unwind in the bodies that the targets key " ++
        s!"unwind_edges selects: {", ".intercalate unwind.toList}. Every other body ends the " ++
        "run at the panic, without the drops Rust runs while it unwinds (README.md, " ++
        "Destructors)")) ++
    labelled "tested" (text ("by the differential suite, as its last run wrote " ++
      s!"differential/COVERAGE.md: {coverage}. Headlines whose statement reaches no " ++
      s!"generated function that a case ran: {noRun} of {heads.size}.")) ++
    labelled "ungenerated" (text (s!"{data.notGenerated.size} Commonware items are not " ++
      s!"generated (extractor/not-generated.allow): {todo} still to generate, " ++
      s!"{data.notGenerated.size - todo} modelled with the runtime this phase. Headlines whose " ++
      s!"statement reaches one: {count fun r => r.own.any (·.key != "")} of {heads.size}. " ++
      "TRUST.md lists each item with why and the headlines that reach it.")) ++
    #["```", "",
    "The assumed laws of the theorems listed apart: what each says, and what would prove it",
    "(the reasons of its entries in the pending list of the guard, Proofs/BundleRegistry.lean).",
    "The column theorems counts every listed theorem whose statement takes the law: those",
    "listed apart and the lemmas and findings that take it too.",
    "", "```text"]
  let index := lawIndex rows
  let w := index.foldl (fun m (b, _) => max m (shortName b).length) 3
  out := out.push s!" {padRight "law" w}  theorems  status"
  for (b, real, shownBy, ns) in index do
    out := out ++ tableRow s!" {padRight (shortName b) w}  {padLeft (toString ns.size) 8}  "
      (lawStatus real shownBy)
    let (doc, reasons) := ((laws.find? (·.1 == b)).map (·.2)).getD ("", #[])
    out := out ++ tableRow "   says           " doc
    for reason in reasons do
      out := out ++ tableRow "   proved when    " reason
  if index.isEmpty then out := out.push " none"
  return out.push "```"

/-- The lines of the section of TRUST.md about what the listed theorems rest on. -/
def trustSection (env : Environment) (data : ConfigData) (rows : Array Rested) :
    Array String :=
  #["", s!"## What each listed theorem rests on: {rows.size}", "",
    "Besides generated code, the models of dependencies and the Lean kernel, computed from the",
    "cone of each statement by the rules of Commonware/Core/RestsOn.lean. HEADLINES.md prints",
    "the items of each theorem. Columns: the uninterpreted items of Commonware code (own), of",
    "dependencies (dep) and of hand models (hand), the assumed laws (law), the hand models of",
    "Commonware's own code (model) and the trusted entries of targets.toml (cfg) that the",
    "statement reaches, and the kinds of claim of those entries. H marks a headline, L an",
    "internal lemma (LEMMAS.md), A a theorem listed apart because it rests on an assumed law, F",
    "a finding, S an example of what the owner's rule puts out of scope, N a theorem that is",
    "no headline because a premise is false.", "", "```text"] ++
    restsTable data rows ++ #["```", "",
    "### Uninterpreted Commonware code, by item", "",
    "Each item with why it is not generated and the listed theorems whose statement reaches",
    "it, the most reached first.", "", "```text"] ++ ownIndex rows ++ #["```", "",
    "### Commonware items not generated, and the headlines that reach them", "",
    "Each line of extractor/not-generated.allow, in its order: the item, why it is not generated,",
    "and the headlines whose statement reaches it.", "", "```text"] ++ allowTable data rows ++
    #["```", "",
    "### Blocked entries of the opaque list of targets.toml", "", "```text"] ++
    blockedLines env data rows ++ #["```"]

end Commonware.TrustReport
