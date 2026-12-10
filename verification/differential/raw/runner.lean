
/-! The runner of raw/check.sh: the generated definitions above, run on the lines of raw.txt.
Its report counts the cases whose result differs from the Rust side's (mismatches) apart from the
lines it cannot read (errors). With a second file it also writes the result of each case there:
its line number in raw.txt, a tab and the result, which raw/miri.py sets beside Miri's verdict.
The theorems about the programs are in theorems.lean. -/

namespace Commonware.Differential.Raw

open Commonware Commonware.Differential Commonware.Differential.Pure

def usize (t : String) : Except String Usize := do pure ⟨(← nat t).toUInt64⟩

def num (o : Outcome U64) : List String := outcome (fun v => [toString v.toNat]) o

/-- The generated program on one line of raw.txt, rendered as the Rust side renders it. -/
def evalCase (name : String) (args : List String) : Except String (List String) :=
  match name, args with
  | "write_read", [h] => do pure (num (run (raw_programs.write_read (← bytes h))))
  | "offset_read", [h, k] => do pure (num (run (raw_programs.offset_read (← bytes h) (← usize k))))
  | "zeroed", [n] => do pure (num (run (raw_programs.zeroed (← usize n))))
  | "fill", [h, v] => do
    pure (num (run (raw_programs.fill (← bytes h) (← nat v).toUInt8)))
  | "copy_back", [h, len] => do
    let out := Array.replicate (← nat len) (0 : U8)
    pure (outcome (fun (d, o) => [toString d.toNat, hexOf o])
      (run (raw_programs.copy_back (← bytes h) out)))
  | "box_ref", [a] => do pure (num (run (raw_programs.box_ref (← nat a).toUInt64)))
  | "ub_use_after_free", [h] => do pure (num (run (raw_programs.ub_use_after_free (← bytes h))))
  | "ub_double_free", [n] => do pure (num (run (raw_programs.ub_double_free (← usize n))))
  | "ub_out_of_bounds", [h, e] => do
    pure (num (run (raw_programs.ub_out_of_bounds (← bytes h) (← usize e))))
  | "ub_read_past_end", [h] => do pure (num (run (raw_programs.ub_read_past_end (← bytes h))))
  | "ub_unwritten_read", [n] => do pure (num (run (raw_programs.ub_unwritten_read (← usize n))))
  | "ub_ref_after_free", [a] => do
    pure (num (run (raw_programs.ub_ref_after_free (← nat a).toUInt64)))
  | "ub_wrong_layout", [n] => do pure (num (run (raw_programs.ub_wrong_layout (← usize n))))
  | "slice_mut", [h, v] => do
    pure (num (run (raw_programs.slice_mut (← bytes h) (← nat v).toUInt8)))
  | "ub_slice_mut_unwritten", [n] => do
    pure (num (run (raw_programs.ub_slice_mut_unwritten (← usize n))))
  | "from_vec", [h, k, extra] => do
    let v := (← bytes h).extract 0 (← nat k)
    pure (num ((raw_programs.from_vec_read v).run fuel (World.init [← nat extra])))
  | "aligned_read", [a] => do pure (num (run (raw_programs.aligned_read (← nat a).toUInt64)))
  | "ub_misaligned_read", [a] => do
    pure (num (run (raw_programs.ub_misaligned_read (← nat a).toUInt64)))
  | "alias_read_write", [h, v] => do
    pure (num (run (raw_programs.alias_read_write (← bytes h) (← nat v).toUInt8)))
  | "slice_read_write", [h, v] => do
    pure (num (run (raw_programs.slice_read_write (← bytes h) (← nat v).toUInt8)))
  | _, _ => .error s!"unknown case {name} with {args.length} arguments"

end Commonware.Differential.Raw

open Commonware.Differential.Raw in
def main (args : List String) : IO UInt32 := do
  let (file, out) ← match args with
    | [file] => pure (file, none)
    | [file, out] => pure (file, some out)
    | _ => do IO.eprintln "usage: <raw.txt> [<file for the result of each case>]"; return 2
  let mut cases := 0
  let mut mismatches := 0
  let mut errors := 0
  let mut lineNo := 0
  let mut results := ""
  for line in (← IO.FS.lines file) do
    lineNo := lineNo + 1
    let toks := (line.splitOn " ").filter (· ≠ "")
    let some (name :: rest) := some toks | continue
    match rest.splitOn "=" with
    | [args, rec] =>
      cases := cases + 1
      let result := evalCase name args
      let shown := match result with
        | .ok model => " ".intercalate model
        | .error e => s!"error: {e}"
      results := results ++ s!"{lineNo}\t{shown}\n"
      match result with
      | .ok model =>
        if model ≠ rec then
          mismatches := mismatches + 1
          if mismatches + errors ≤ 3 then
            IO.println s!"mismatch: {line}\n  model: {" ".intercalate model}"
      | .error e =>
        errors := errors + 1
        if mismatches + errors ≤ 3 then IO.println s!"error: {line}: {e}"
    | _ => continue
  if let some out := out then IO.FS.writeFile out results
  IO.println s!"  raw programs: {cases} cases, {mismatches} mismatches, {errors} errors"
  return if mismatches + errors = 0 then 0 else 1
