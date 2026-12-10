import Commonware.Differential.StdColl

/-!
# The `differential-std` executable

Usage: `lake exe differential-std <case file>...`. Replays every `std` line the Rust driver
wrote through the hand models and compares the results. Prints the number of sequences and
mismatches and the shortest mismatching sequence. Exits with 1 on any mismatch.
-/

open Commonware.Differential.StdColl

def main (args : List String) : IO UInt32 := do
  let mut total := 0
  let mut bad := 0
  let mut shortest : Option (String × String) := none
  for arg in args do
    for line in (← IO.FS.readFile arg).splitOn "\n" do
      let toks := (line.splitOn " ").filter (· ≠ "")
      let "std" :: rest := toks | continue
      let [ops, rec] := rest.splitOn "=" | continue
      total := total + 1
      let model := match replay ops with
        | .ok out => if out = rec then none else some (" ".intercalate out)
        | .error e => some s!"error: {e}"
      if let some m := model then
        bad := bad + 1
        if shortest.all (fun (l, _) => line.length < l.length) then
          shortest := some (line, m)
  if let some (line, m) := shortest then
    IO.println s!"MISMATCH\n  rust:  {line}\n  model: {m}"
  IO.println s!"sequences {total} mismatches {bad}"
  return if bad = 0 ∧ 0 < total then 0 else 1
