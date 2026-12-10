import Commonware.Differential.JoinColl

/-!
# The `differential-join` executable

Usage: `lake exe differential-join <case file>...`. Replays every `join` line the Rust driver
wrote through the generated `try_join_all` and compares the results. Prints the number of
operations and mismatches and the first mismatching line. Exits with 1 on any mismatch.
-/

open Commonware.Differential.JoinColl

def main (args : List String) : IO UInt32 := do
  let mut total := 0
  let mut bad := 0
  let mut first : Option (String × String) := none
  for arg in args do
    for line in (← IO.FS.readFile arg).splitOn "\n" do
      let toks := (line.splitOn " ").filter (· ≠ "")
      let ["join", op, "=", rec] := toks | continue
      total := total + 1
      let model := match replayOp op with
        | .ok out => if out = rec then none else some out
        | .error e => some s!"error: {e}"
      if let some m := model then
        bad := bad + 1
        if first.isNone then first := some (line, m)
  if let some (line, m) := first then
    IO.println s!"MISMATCH\n  rust:  {line}\n  model: {m}"
  IO.println s!"operations {total} mismatches {bad}"
  return if bad = 0 ∧ 0 < total then 0 else 1
