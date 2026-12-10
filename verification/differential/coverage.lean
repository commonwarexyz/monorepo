import Commonware.Differential.Async
import Commonware.Differential.Forward
import Commonware.Differential.Replay
import Commonware.Differential.StdColl
import Commonware.Differential.JoinColl
import Commonware.Proofs.Headlines
import Std.Data.HashMap

/-!
# Which generated functions the differential tests run

Reads the generated function lists (`Commonware/Extracted/*/names-funs.txt`), the constants of
each harness and the traces of the instrumented runs (`Commonware/Differential/Executed.lean`),
writes the table to the file named by `COVERAGE_OUT` and prints one summary line. `run.sh`
runs it from `verification/lean`, with `EXEC_DIR` the directory of the traces:

```text
 lake env lean ../differential/coverage.lean
```

```text
 column          meaning
 tested by       a harness calls the function (or the function is a closure that runs inside
                 one it calls), compares the result with the Rust, and its cases ran every arm
                 of the function. A function with no arm is tested when a case ran it
 partly by       the same, except that the cases ran only some arms: a/b
 reached by      a tested function calls it, directly or through others
 ran             the harnesses whose cases ran it, and how many of its arms ran: an arm is an
                 alternative of an if or of a match with two or more alternatives
 headline cone   a headline theorem of HEADLINES-CONES.md refers to it, in its statement
                 or its proof, directly or through others
 not tested      for a function that no harness reaches, what the harness lacks to call it
 uninterpreted   for a tested or partly tested function, the declarations without a body
                 that its body reaches through generated code: a case that takes such a path
                 stops there, so a run says nothing of what the Rust does after it
```

Reached is read off the code: a branch that no case takes still counts. Ran is read off the
instrumented runs on the inputs of the mutation check.

An arm belongs to the function whose own body has the branch. A branch inside a callee, a
generated function or a model of a dependency, counts for the callee only. So the summary line
tells apart the tested functions that branch, whose cases ran every arm, and those whose body
has no branch, which count as tested once a case ran them, whatever their callees do.
-/

namespace Commonware.Differential.Coverage

open Lean Elab Command Commonware.BundleGuard

/-- A harness: its name and the constants that drive it. -/
structure Harness where
  name : String
  roots : Array Name

/-- The constants defined in the module. -/
def constantsOf (env : Environment) (m : Name) : Array Name :=
  env.constants.map₁.fold (init := #[]) fun acc c _ =>
    if moduleOf env c == m then acc.push c else acc

/-- The harnesses. The raw memory check is not one of them: it runs functions that it
extracts itself from `raw/programs.rs`, none of the generated tree. -/
def harnesses (env : Environment) : Array Harness := #[
  ⟨"pure", #[``Commonware.Differential.Pure.evalCase]⟩,
  ⟨"barrier", #[``Commonware.Differential.Pure.scriptLine]⟩,
  ⟨"forward", #[``Commonware.Differential.Forward.evalCase]⟩,
  ⟨"async", #[``Commonware.Differential.Async.step]⟩,
  ⟨"trace", constantsOf env `Commonware.Differential.Replay⟩,
  ⟨"std", constantsOf env `Commonware.Differential.StdColl⟩,
  ⟨"join", constantsOf env `Commonware.Differential.JoinColl⟩]

/-- Every constant reachable from the roots, reading only the constants `opens` accepts. -/
def reach (env : Environment) (opens : Name → Bool) (roots : Array Name) : NameSet :=
  Commonware.TrustReport.closure env true opens roots

/-- The harness's own code: the Differential modules. -/
def ownCode (env : Environment) (c : Name) : Bool :=
  (`Commonware.Differential).isPrefixOf (moduleOf env c)

/-- Generated code. -/
def generated (env : Environment) (c : Name) : Bool :=
  (`Commonware.Extracted).isPrefixOf (moduleOf env c)

/-- The last component of a name. -/
def last (n : Name) : String :=
  match n with
  | .str _ s => s
  | _ => n.toString

/-- A closure: a function the extractor names after the item it runs inside. -/
def isClosure (c : Name) : Bool :=
  c.components.any fun s => (s.toString.splitOn "closure_").length > 1

/-- The binders and the result of a function type. -/
partial def binders (e : Expr) : Array (BinderInfo × Expr) × Expr :=
  match e with
  | .forallE _ t b bi =>
    let (bs, r) := binders b
    (#[(bi, t)] ++ bs, r)
  | _ => (#[], e)

/-- The head constant of a type, if any. -/
def head (e : Expr) : Name :=
  match e.getAppFn with
  | .const n _ => n
  | _ => .anonymous

/-- What a harness lacks to call a generated function, read off its name and type. -/
def reason (c : Name) (type : Expr) : String :=
  let (bs, res) := binders type
  let classes := bs.filterMap fun (bi, t) => if bi.isInstImplicit then some (head t) else none
  let storage := classes.any fun k =>
    k == `commonware_runtime.Storage || k == `commonware_runtime.Blob
  let runtime := classes.any fun k => (`commonware_runtime).isPrefixOf k
  let async := (res.getAppArgs.back?.map fun a => last (head a) == "Future").getD false
  let generic := bs.any fun (bi, t) => bi.isImplicit && t.isSort
  if isClosure c then "closure: runs inside its parent"
  else if storage then "needs the storage model"
  else if runtime then "needs a runtime trait"
  else if async then "async"
  else if generic then "generic"
  else "no case yet"

/-- The generated functions, from the lists the extractor writes. -/
def generatedFunctions : IO (Array Name) := do
  let mut out := #[]
  let dirs ← System.FilePath.readDir "Commonware/Extracted"
  for d in dirs.qsort (·.fileName < ·.fileName) do
    let file := d.path / "names-funs.txt"
    unless ← file.pathExists do continue
    for line in ← IO.FS.lines file do
      if line.isEmpty || line.startsWith "#" then continue
      out := out.push line.toName
  return out

/-- The headline theorems: the sections of `HEADLINES-CONES.md`. -/
def headlines : IO (Array Name) := do
  let lines ← IO.FS.lines "../HEADLINES-CONES.md"
  return lines.filterMap fun l =>
    if l.startsWith "## " then some (l.drop 3).toString.toName else none

/-- What the instrumented run of one harness saw of one generated function. -/
structure Ran where
  harness : String
  /-- The function's arm count. -/
  arms : Nat
  /-- The arms that ran. -/
  hit : Array Nat
  deriving Inhabited

/-- Read the traces of a directory: for each harness `h`, `exec-h.arms` (`<number> <function>
<arms>`) and `exec-h.marks` (`exec <number> e` on entry, `exec <number> <arm>`). A function
that ran has an entry mark. -/
def readTraces (dir : System.FilePath) : IO (Std.HashMap Name (Array Ran)) := do
  let mut out : Std.HashMap Name (Array Ran) := {}
  for d in ← dir.readDir do
    let some h := (d.fileName.dropPrefix? "exec-").bind (·.toString.dropSuffix? ".arms")
      | continue
    let h := h.toString
    let mut table : Std.HashMap Nat (Name × Nat) := {}
    for line in ← IO.FS.lines d.path do
      match line.splitOn " " with
      | [i, f, n] => table := table.insert i.toNat! (f.toName, n.toNat!)
      | _ => pure ()
    let mut entered : Std.HashMap Nat (Array Nat) := {}
    for line in ← IO.FS.lines (dir / s!"exec-{h}.marks") do
      match line.splitOn " " with
      | ["exec", i, "e"] => entered := entered.alter i.toNat! (some <| ·.getD #[])
      | _ => pure ()
    for line in ← IO.FS.lines (dir / s!"exec-{h}.marks") do
      match line.splitOn " " with
      | ["exec", i, a] =>
        if a ≠ "e" then entered := entered.modify i.toNat! (·.push a.toNat!)
      | _ => pure ()
    for (i, hit) in entered do
      let some (f, n) := table[i]? | throw (IO.userError s!"exec-{h}: unknown function {i}")
      out := out.alter f fun rs => some ((rs.getD #[]).push ⟨h, n, hit⟩)
  return out

/-- One row of the table. -/
structure Row where
  name : Name
  tested : Array String
  reached : Array String
  ran : Array String
  /-- Arms that ran in some harness, and the arm count. -/
  arms : Nat × Nat
  /-- The harnesses that call the function but ran only some of its arms. -/
  partly : Array String
  /-- Declarations without a body that the body reaches through generated code. -/
  uninterp : Array Name
  cone : Bool
  why : String

/-- The generated declarations without a model that a function reaches: those whose value picks
an opaque stand-in (`Commonware.Std.Opaque.pick`), as the extractor declares the instances of a
dependency it has no body for. -/
def withoutModel (env : Environment) (c : Name) : Array Name :=
  ((reach env (generated env) #[c]).toArray.filter fun d =>
    generated env d && match env.find? d with
      | some ci => (ci.value?.map fun v =>
          (v.find? fun e => e.isConstOf `Commonware.Std.Opaque.pick).isSome).getD false
      | none => false).qsort (·.toString < ·.toString)

/-- A headline theorem whose statement and proof reach no generated function that a case ran. -/
structure Head where
  name : Name
  /-- The generated functions of its cone. -/
  gen : Nat
  /-- The definitions of its cone that are models (not generated, not proofs), and how many of
  them the trace replay also reaches. -/
  models : Nat
  traced : Nat
  /-- Why no case reaches it: a statement about the models, or the reasons of the table for the
  generated functions of its cone, each with the number of functions it holds for. -/
  why : String

/-- The headlines whose cone holds no generated function that a case ran. A case of generated
code cannot reach a headline whose cone holds no generated function at all: it is a statement
about the models. The trace replay compares the runtime model with the deterministic runtime,
so the count of the cone's model definitions that the replay reaches says how much of what the
statement is about a case checks. -/
def unreachedHeads (env : Environment) (funs heads : Array Name) (rows : Array Row)
    (hs : Array Harness) : Array Head :=
  let commonware (c : Name) := (`Commonware).isPrefixOf (moduleOf env c)
  let model (c : Name) := commonware c && !generated env c && !ownCode env c &&
    !(`Commonware.Proofs).isPrefixOf (moduleOf env c) &&
    match env.find? c with
    | some (.defnInfo _) => true
    | _ => false
  let trace := ((hs.find? (·.name == "trace")).map fun h => reach env commonware h.roots).getD {}
  let ranSet : NameSet := rows.foldl (fun s r => if r.ran.isEmpty then s else s.insert r.name) {}
  let whyOf : Std.HashMap Name String := rows.foldl (fun m r => m.insert r.name r.why) {}
  heads.filterMap fun h =>
    let cone := reach env commonware #[h]
    let gen := funs.filter cone.contains
    if gen.any ranSet.contains then none else
      let reasons := gen.toList.map fun c => match whyOf.getD c "" with
        | "" => "a harness calls or reaches it, no case ran it"
        | w => w
      let why := if gen.isEmpty then
          "a statement about the models: no generated function in its cone"
        else "; ".intercalate (reasons.eraseDups.map fun w =>
          s!"{w} ({(reasons.filter (· == w)).length})")
      let (m, t) := Id.run do
        let mut m := 0
        let mut t := 0
        for c in cone do
          if model c then
            m := m + 1
            if trace.contains c then t := t + 1
        return (m, t)
      some ⟨h, gen.size, m, t, why⟩

/-- The rows and the summary line. -/
def compute (env : Environment) (funs heads : Array Name) (ran : Std.HashMap Name (Array Ran)) :
    Except String (Array Row × String × Array Head) := do
  for c in funs do
    unless env.contains c do throw s!"{c} is in names-funs.txt but not in the environment"
  for c in heads do
    unless env.contains c do throw s!"headline {c} is not in the environment"
  for (c, _) in ran do
    unless funs.contains c do throw s!"a trace names {c}, which is not a generated function"
  let hs := harnesses env
  let direct := hs.map fun h => reach env (ownCode env) h.roots
  let reached := hs.map fun h => reach env (fun c => ownCode env c || generated env c) h.roots
  let cone := reach env (fun c => (`Commonware).isPrefixOf (moduleOf env c)) heads
  let rows := funs.map fun c =>
    let rs := ran.getD c #[]
    -- A harness tests the function when it calls it (a closure runs inside the function a
    -- harness calls) and a run of it took every arm of the function.
    let full (h : Harness) := rs.any fun r =>
      r.harness == h.name && (List.range r.arms).all r.hit.contains
    let calls := (hs.zip direct).filterMap fun (h, s) =>
      if s.contains c || (isClosure c && rs.any (·.harness == h.name)) then some h else none
    let tested := calls.filterMap fun h => if full h then some h.name else none
    let partly := calls.filterMap fun h => if full h then none else some h.name
    let rch := (hs.zip reached).filterMap fun (h, s) =>
      if s.contains c && !tested.contains h.name && !partly.contains h.name then some h.name
      else none
    let uninterp := if tested.isEmpty && partly.isEmpty then #[] else
      ((reach env (generated env) #[c]).toArray.filter fun d =>
        generated env d && match env.find? d with
          | some (.opaqueInfo _) | some (.axiomInfo _) => true
          | _ => false).qsort (·.toString < ·.toString)
    let hit := (List.range ((rs[0]?.map (·.arms)).getD 0)).filter fun a =>
      rs.any (·.hit.contains a)
    let missing := if rs.isEmpty then withoutModel env c else #[]
    let why := if !missing.isEmpty then
        "not run, reaches a dependency without a model: " ++
          ", ".intercalate (missing.toList.map toString)
      else if tested.isEmpty && partly.isEmpty && rch.isEmpty then
        match env.find? c with
        | some ci => reason c ci.type
        | none => ""
      else ""
    -- The harnesses that ran it, in the order of the harness list, as in the other columns. The
    -- traces are read in the order of their directory, which differs between directories.
    let ranBy := hs.filterMap fun h => if rs.any (·.harness == h.name) then some h.name else none
    ⟨c, tested, rch, ranBy, (hit.length, (rs[0]?.map (·.arms)).getD 0), partly,
      uninterp, cone.contains c, why⟩
  let count (p : Row → Bool) := (rows.filter p).size
  let perHarness := hs.filterMap fun h =>
    let n := count fun r => r.tested.contains h.name
    if n = 0 then none else some s!"{h.name} {n}"
  let whys := (rows.map (·.why)).toList.eraseDups.filter (· ≠ "")
  let byWhy := whys.map fun w => s!"{w} {count fun r => r.why == w}"
  let ranRows := rows.filter (!·.ran.isEmpty)
  let armsHit := ranRows.foldl (fun a r => a + r.arms.1) 0
  let armsAll := ranRows.foldl (fun a r => a + r.arms.2) 0
  let branchy (r : Row) := r.arms.2 > 0
  let line := s!"coverage: {rows.size} generated functions. Tested against the Rust: " ++
    s!"{count fun r => !r.tested.isEmpty} (by harness: {", ".intercalate perHarness.toList}), " ++
    s!"of which {count fun r => !r.tested.isEmpty && branchy r} branch and ran on every arm " ++
    s!"and {count fun r => !r.tested.isEmpty && !branchy r} have no branch in their own body " ++
    "and ran. " ++
    s!"A harness calls {count fun r => r.tested.isEmpty && !r.partly.isEmpty} more: " ++
    s!"{count fun r => r.tested.isEmpty && !r.partly.isEmpty && !r.ran.isEmpty} ran on some " ++
    s!"arms only, {count fun r => r.tested.isEmpty && !r.partly.isEmpty && r.ran.isEmpty} " ++
    "never ran. " ++
    s!"{count fun r => (!r.tested.isEmpty || !r.partly.isEmpty) && !r.uninterp.isEmpty} of " ++
    "the tested and called reach code without a body, " ++
    s!"{count fun r => r.tested.isEmpty && r.partly.isEmpty && !r.reached.isEmpty} more " ++
    "reached. " ++
    s!"Ran {ranRows.size}, arms {armsHit} of {armsAll}: an arm is a branch of the function's " ++
    "own body. " ++
    s!"In headline cones {count (·.cone)}: every arm " ++
    s!"{count fun r => r.cone && !r.tested.isEmpty && branchy r}, no branch and run " ++
    s!"{count fun r => r.cone && !r.tested.isEmpty && !branchy r}, " ++
    s!"called, not run on every arm " ++
    s!"{count fun r => r.cone && r.tested.isEmpty && !r.partly.isEmpty}, " ++
    s!"reached {count fun r => r.cone && r.tested.isEmpty && r.partly.isEmpty &&
      !r.reached.isEmpty}, " ++
    s!"ran {count fun r => r.cone && !r.ran.isEmpty}. " ++
    s!"Not reached: {", ".intercalate byWhy}"
  return (rows, line, unreachedHeads env funs heads rows hs)

/-- The table as Markdown, then the headlines that no case reaches. -/
def render (rows : Array Row) (line : String) (heads : Array Head) : String := Id.run do
  let mut out := "# Differential coverage of the generated functions\n\n" ++
    "Generated by verification/differential/coverage.lean, which run.sh runs. Do not edit.\n" ++
    "That file explains the columns.\n\n" ++ "```text\n" ++ line ++ "\n```\n\n" ++
    "| function | tested by | partly by | reached by | ran | headline cone | not tested | " ++
    "uninterpreted |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n"
  for r in rows do
    let cone := if r.cone then "yes" else ""
    let ran := if r.ran.isEmpty then "" else
      s!"{" ".intercalate r.ran.toList} {r.arms.1}/{r.arms.2}"
    let un := ", ".intercalate (r.uninterp.toList.map fun n => s!"`{n}`")
    out := out ++ s!"| `{r.name}` | {" ".intercalate r.tested.toList} | " ++
      s!"{" ".intercalate r.partly.toList} | {" ".intercalate r.reached.toList} | {ran} | " ++
      s!"{cone} | {r.why} | {un} |\n"
  out := out ++ "\n## Headlines that no case reaches\n\n" ++
    "Headline theorems (HEADLINES-CONES.md) whose statement and proof reach no generated " ++
    "function that a case ran. With no generated function in its cone, a headline is a " ++
    "statement about the models, which no case of generated code can reach: the trace replay " ++
    "checks the runtime model against the deterministic runtime, and reaches the counted model " ++
    "definitions of the cone.\n\n" ++
    "| headline | generated functions in its cone | model definitions in its cone | " ++
    "of them reached by the trace replay | why no case reaches it |\n" ++
    "| --- | --- | --- | --- | --- |\n"
  for h in heads do
    out := out ++ s!"| `{h.name}` | {h.gen} | {h.models} | {h.traced} | {h.why} |\n"
  return out

end Commonware.Differential.Coverage

open Commonware.Differential.Coverage in
run_cmd do
  let env ← Lean.getEnv
  let funs ← generatedFunctions
  let heads ← headlines
  let ran ← match ← IO.getEnv "EXEC_DIR" with
    | some d => readTraces d
    | none => pure {}
  match compute env funs heads ran with
  | .error e => throwError e
  | .ok (rows, line, heads) =>
    if let some out ← IO.getEnv "COVERAGE_OUT" then
      IO.FS.writeFile out (render rows line heads)
    IO.println line
