import Commonware.Core.RestsOn

/-!
# The cost of a refactor, for the status page

A refactor of the Rust that keeps its pub API and its documented behaviour must change no
interface statement, only proofs. `verification/refactor/<case>/` holds such a refactor and
its proof repair, and `verification/refactor/run.sh` measures what it costs:

```text
 file                    holds
 rust.patch              the refactor of the Rust, one "# refactor: " line per refactor, and
                         the lines of verification/fields.toml that a field rename changes
 repair.patch            the proof repair that makes the library build again after it
 repair-nolayer.patch    the repair the same refactor needed before verification/fields.toml
                         listed the struct (optional, a "# measured: " line says where)
 ../RUNS.tsv             one row per run of run.sh, which applies rust.patch and
                         repair.patch to a scratch copy, extracts, builds, and compares the
                         fingerprints of the interface statements before and after
                         (#interface_fingerprint). A row holds what the run measured
 ../tests/<name>/        tests of run.sh itself, not cases
```

The status page prints, for each case, its last run as RUNS.tsv records it: the result, the
accepted interface statements that changed (none is the target), the statements that reached
private code and were kept apart when the run measured them, the changed lines of the field
table, the lines and files of the repair (added and removed lines) and the lines of generated
Lean that the refactor changed. A case whose repair.patch has another size now than the run
measured is marked: the run measured an older repair.
-/

namespace Commonware.TrustReport

/-- What a proof repair edits: changed lines (added and removed) and files, and the changed
lines under Proofs/Interface. -/
structure RepairCount where
  lines : Nat
  files : Nat
  ifaceLines : Nat

/-- Counts a patch in unified diff format. -/
def repairCount (patch : String) : RepairCount := Id.run do
  let mut c : RepairCount := ⟨0, 0, 0⟩
  let mut iface := false
  for l in patch.splitOn "\n" do
    if l.startsWith "+++ " then
      c := { c with files := c.files + 1 }
      iface := (l.splitOn "/Proofs/Interface/").length > 1
    else if l.startsWith "--- " then
      continue
    else if l.startsWith "+" || l.startsWith "-" then
      c := { c with lines := c.lines + 1, ifaceLines := c.ifaceLines + if iface then 1 else 0 }
  return c

/-- The text after a marker at the start of some lines. -/
def markedLines (text marker : String) : Array String :=
  ((text.splitOn "\n").filter (·.startsWith marker)).toArray.map
    fun l => (l.drop marker.length).toString

/-- The columns of RUNS.tsv, in order. -/
def runColumns : List String := ["case", "date", "proofs", "result",
  "accepted statements changed", "kept statements changed", "table lines", "repair lines",
  "repair files", "generated lines", "wall seconds"]

/-- What a helper extraction costs and why no attribute unfolds helpers, under the table. -/
def helperLines : Array String :=
  wrapWords 0 ("Helpers. A private function that a refactor extracts costs each proof that " ++
    "steps through one of its callers one mention of it in a simp set (the cases " ++
    "*-extract-helper above). An attribute that would unfold every generated helper by itself " ++
    "was built and is not used: a simproc that a simp only call does not name does not run in " ++
    "this Lean, so it would have to be named in every simp only list that steps generated " ++
    "code, an edit of every proof file, to save the few lines that each extraction costs.")

/-- What the field table does for renames and reorders of struct fields. -/
def fieldLines : Array String :=
  wrapWords 0 ("Fields. verification/fields.toml lists every generated struct whose field, " ++
    "constructor or recursor a proof names, with the proof-side name of each field, in the " ++
    "order of the Lean structure. A rename or a reorder of the Rust fields of such a struct is " ++
    "then a change of the table and of no proof: the generated Lean keeps the names and the " ++
    "order, but for a doc line that names the Rust field, the names rustc gives bound " ++
    "variables and the destructor, which drops the fields in the Rust order (the cases " ++
    "*-rename-* and *-reorder-* above). Core/FieldTable.lean refuses a proof that names a " ++
    "member of a struct the table does not list, and the extraction refuses a section that " ++
    "leaves out a field.")

/-- The rows of the refactor section of the status page, from verification/refactor. -/
def refactorLines : IO (Array String) := do
  let dir : System.FilePath := "../refactor"
  unless ← dir.isDir do return #[]
  let runsPath := dir / "RUNS.tsv"
  let runs ← if ← runsPath.pathExists then IO.FS.readFile runsPath else pure ""
  let lines := runs.splitOn "\n"
  let header := "# " ++ "\t".intercalate runColumns
  unless lines.head? == some header || runs.isEmpty do
    throw (IO.userError s!"refactor: the first line of {runsPath} is not \"{header}\"")
  let mut rows : Array String := #[]
  let entries := (← dir.readDir).qsort (·.fileName < ·.fileName)
  -- The case column is as wide as the longest name, with two spaces after it.
  let width := entries.foldl (fun w e => max w (e.fileName.length + 2)) 26
  for e in entries do
    unless ← e.path.isDir do continue
    if e.fileName == "tests" then continue
    let rust ← IO.FS.readFile (e.path / "rust.patch")
    let repairPath := e.path / "repair.patch"
    let repair ← if ← repairPath.pathExists then IO.FS.readFile repairPath else pure ""
    let c := repairCount repair
    let last := (lines.filter (·.startsWith (e.fileName ++ "\t"))).getLast?
    let cells := match last with
      | some l => (l.splitOn "\t").toArray
      | none => #[]
    let cell (i : Nat) := cells.getD i "-"
    let stale := cells.size == runColumns.length &&
      (cell 7 != toString c.lines || cell 8 != toString c.files)
    rows := rows.push (s!" {padRight e.fileName width}" ++
      (if cells.isEmpty then "never run" else
        s!"{padRight (cell 4) 9}{padRight (cell 5) 6}{padRight (cell 6) 7}" ++
        s!"{padRight s!"{cell 7} / {cell 8}" 14}{padRight (cell 9) 11}{cell 1}"))
    unless cells.isEmpty do
      rows := rows.push s!"   result: {cell 3}"
    if stale then
      rows := rows.push (s!"   repair.patch changed since this run: now {c.lines} lines, " ++
        s!"{c.files} files")
    if cells.isEmpty && !repair.isEmpty then
      rows := rows.push s!"   repair.patch: {c.lines} lines, {c.files} files, not measured yet"
    for r in markedLines rust "# refactor: " do
      rows := rows.push s!"   refactor: {r}"
    let noLayer := e.path / "repair-nolayer.patch"
    if ← noLayer.pathExists then
      let text ← IO.FS.readFile noLayer
      let n := repairCount text
      let note := (markedLines text "# measured: ").getD 0 ""
      rows := rows.push s!"   without the field table: {n.lines} lines, {n.files} files ({note})"
  if rows.isEmpty then return #[]
  return #["", "## Refactor cost", ""] ++
    wrapWords 0 ("What a refactor of the Rust that keeps the pub API and the documented " ++
      "behaviour costs the proofs, as verification/refactor/run.sh measured it " ++
      "(Core/RefactorCost.lean): for each case of verification/refactor, its last run as " ++
      "RUNS.tsv records it. accepted: interface statements that the interface guard accepts " ++
      "whose fingerprint changed between the tree before the refactor and the tree after " ++
      "the repair (the target: none). kept: those that reached private code and that the " ++
      "build kept apart when the run measured them. table: changed lines of " ++
      "verification/fields.toml, the proof-side names of struct fields. repair: changed " ++
      "lines (added and removed) and files of repair.patch, the proof repair that makes the " ++
      "library build again. " ++
      "generated: changed lines of the generated Lean after the extraction of the " ++
      "refactored Rust.") ++
    #["", "```text",
      s!" {padRight "case" width}{padRight "accepted" 9}{padRight "kept" 6}{padRight "table" 7}" ++
        s!"{padRight "repair" 14}{padRight "generated" 11}last run"] ++
    rows ++ #["```", ""] ++ fieldLines ++ #[""] ++ helperLines

end Commonware.TrustReport
