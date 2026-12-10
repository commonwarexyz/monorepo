import Commonware.Differential.Replay
import Std.Data.HashMap

/-!
# The `differential` executable

Usage: `lake exe differential <trace file or directory>...`. Replays every trace and prints one
line per failing trace and a summary. Exits with 1 when any trace fails.
-/

open Commonware.Differential

/-- The trace files named by an argument: the file itself or every file in a directory. -/
def traceFiles (arg : String) : IO (Array System.FilePath) := do
  let p : System.FilePath := arg
  if ← p.isDir then
    let entries ← p.readDir
    return (entries.map (·.path)).qsort (·.toString < ·.toString)
  else
    return #[p]

def main (args : List String) : IO UInt32 := do
  let mut traces := 0
  let mut ops := 0
  let mut checks := 0
  let mut failures := 0
  let mut stats : Std.HashMap String Nat := {}
  for arg in args do
    for path in ← traceFiles arg do
      let s ← IO.FS.readFile path
      traces := traces + 1
      match replay s with
      | .ok st =>
        ops := ops + st.ops
        checks := checks + st.checks
        for (k, n) in st.stats do
          stats := stats.insert k (stats.getD k 0 + n)
      | .error e =>
        failures := failures + 1
        IO.println s!"FAIL {path}: {e}"
  for (k, n) in stats.toArray.qsort (·.1 < ·.1) do
    IO.println s!"  {n}  {k}"
  IO.println s!"traces {traces} operations {ops} checks {checks} failures {failures}"
  return if failures = 0 ∧ 0 < traces then 0 else 1
