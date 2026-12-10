import Commonware.Differential.Async
import Commonware.Differential.IoBufCases
import Std.Data.HashMap

/-!
# The `differential-pure` executable

Usage: `lake exe differential-pure <case file or directory>...`. Compares every case the Rust
driver wrote with the extracted Lean function. Prints the number of cases and mismatches per
function and, for each function that mismatched, its shortest mismatching case, then the rows of
`Buf.Spec` (`Clauses.lean`) that the buffer programs drive, counted from the programs that
returned (`iobCalls`), each on a line that starts with `clause`. Exits with 1 on any mismatch.

`lake exe differential-pure async <file>` checks the async storage cases of the file instead
(`Commonware/Differential/Async.lean`).
-/

open Commonware.Differential Commonware.Differential.Pure

/-- The case files named by an argument: the file itself or every file in a directory. -/
def caseFiles (arg : String) : IO (Array System.FilePath) := do
  let p : System.FilePath := arg
  if ← p.isDir then
    let entries ← p.readDir
    return (entries.map (·.path)).qsort (·.toString < ·.toString)
  else
    return #[p]

/-- Check one line: `none` when the model agrees, else the model's tokens or an error. -/
def checkLine (toks : List String) : Option String :=
  match toks with
  | "barrier" :: _ =>
    match scriptLine toks with
    | .ok model => if model = toks then none else some (" ".intercalate model)
    | .error e => some s!"error: {e}"
  | name :: rest =>
    match rest.splitOn "=" with
    | [args, rec] =>
      match evalCaseWith name args with
      | .ok model => if model = rec then none else some (" ".intercalate model)
      | .error e => some s!"error: {e}"
    | _ => some "error: no result"
  | [] => none

def main (args : List String) : IO UInt32 := do
  if let ["async", path] := args then
    return ← Commonware.Differential.Async.main path
  let mut cases : Std.HashMap String Nat := {}
  let mut bad : Std.HashMap String Nat := {}
  let mut shortest : Std.HashMap String (String × String) := {}
  let mut iob : Std.HashMap String Nat := {}
  for arg in args do
    for path in ← caseFiles arg do
      for line in (← IO.FS.readFile path).splitOn "\n" do
        let toks := (line.splitOn " ").filter (· ≠ "")
        let some name := toks.head? | continue
        cases := cases.insert name (cases.getD name 0 + 1)
        if let some model := checkLine toks then
          bad := bad.insert name (bad.getD name 0 + 1)
          let better : Bool := match shortest.get? name with
            | some (l, _) => decide (line.length < l.length)
            | none => true
          if better then shortest := shortest.insert name (line, model)
        else if name == Clauses.iob && ((toks.dropWhile (· ≠ "=")).drop 1).head? == some "ok" then
          -- A buffer program that returned ran each public function it calls to its end.
          for f in iobCalls ((toks[1]?.bind String.toNat?).getD 0) do
            iob := iob.insert f (iob.getD f 0 + 1)
  for (name, n) in cases.toArray.qsort (·.1 < ·.1) do
    IO.println s!"  {name}: {n} cases, {bad.getD name 0} mismatches"
  for (name, (line, model)) in shortest.toArray.qsort (·.1 < ·.1) do
    IO.println s!"MISMATCH {name}\n  runtime: {line}\n  model:   {model}"
  unless iob.isEmpty do
    let tally := iob.toList.map fun (f, n) => ((Clauses.iob, f, "ok"), n)
    for l in Clauses.render tally (Clauses.table.filter (·.onIob)) do
      IO.println s!"clause {l}"
  let total := cases.fold (fun a _ n => a + n) 0
  let failures := bad.fold (fun a _ n => a + n) 0
  IO.println s!"cases {total} mismatches {failures}"
  return if failures = 0 ∧ 0 < total then 0 else 1
