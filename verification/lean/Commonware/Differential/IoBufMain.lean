import Commonware.Differential.IoBufCases

/-!
# The buffer programs alone, for the mutation check

`lean --run` of this module checks each line `iob <program> <bytes> <a> <b> = <result>` of the
case files it is given against the thirteen programs of Differential/IoBufCases.lean, as
`differential-pure` does. The mutation check (differential/mutants.py, harness `iob`) joins a
mutant of the generated buffer code with the modules up to this one. It imports no proof, so the
mutant builds whatever the buffer laws say of the code it edits, and the cases must catch it.
Exits with 1 on a mismatch or when no case ran.
-/

open Commonware.Differential.Pure

def main (args : List String) : IO UInt32 := do
  let mut total := 0
  let mut bad := 0
  for arg in args do
    for line in (← IO.FS.readFile arg).splitOn "\n" do
      let toks := (line.splitOn " ").filter (· ≠ "")
      unless toks.head? == some "iob" do continue
      total := total + 1
      let model : Except String (List String) := match toks.tail.splitOn "=" with
        | [as, rec] => (iobCase as).bind fun m =>
            if m = rec then .ok m else .error s!"model: {" ".intercalate m}"
        | _ => .error "no result"
      if let .error e := model then
        bad := bad + 1
        IO.println s!"MISMATCH {line}\n  {e}"
  IO.println s!"iob cases {total} mismatches {bad}"
  return if bad = 0 ∧ 0 < total then 0 else 1
