import Commonware.Differential.Pure

/-!
# Calls through a forwarding impl for `&mut T`, against the production Rust

The Rust driver (`commonware-differential forward`) runs production functions that call a
`&self` method through the impl of a trait for `&mut T` (extractor/src/forward.rs) and writes
one line per case to `forward.txt`: `<function> <arguments> = <result>`. This file runs the
extracted definition on the same arguments and renders its outcome the same way. The replay
buffer's own `new`, `push`, `clear` and `remaining` have cases here too (`replay_push`): the
states they build are the ones `try_copy_to_slice` reads.

Usage: `lake env lean --run Commonware/Differential/Forward.lean <forward.txt>`. Exits with 1 on
any mismatch.
-/

namespace Commonware.Differential.Forward

open Commonware Commonware.Differential Commonware.Differential.Pure
open commonware_runtime.utils.buffer.paged.read

/-- One buffer of a replay buffer: `<hex bytes>:<num_pages>:<last_page_len>`. -/
def bufferState (t : String) : Except String (Array U8 × Usize × Usize) :=
  match t.splitOn ":" with
  | [b, n, l] => do
    pure (← bytes b, ⟨(← nat n).toUInt64⟩, ⟨(← nat l).toUInt64⟩)
  | _ => .error s!"bad buffer {t}"

/-- The buffer state, its `Bytes` made from a vector of the bytes, as the Rust side makes it
(`Bytes::from(Vec<u8>)`). The `Bytes` lives in raw memory, so a case may change memory only. -/
def makeState (s : Array U8 × Usize × Usize) : M BufferState := do
  pure ⟨← Commonware.RawBytes.Bytes.fromVec s.1, s.2.1, s.2.2⟩

/-- The extracted function on one case, rendered as the Rust driver renders it. -/
def evalCase (name : String) (args : List String) : Except String (List String) :=
  match name, args with
  | "replay_try_copy_to_slice", [phys, page, spec, cp, off, rem, len] => do
    let specs ← if spec = "-" then pure [] else (spec.splitOn ",").mapM bufferState
    let usize (t : String) : Except String Usize := do pure ⟨(← nat t).toUInt64⟩
    let (phys, page, cp, off, rem) := (← usize phys, ← usize page, ← usize cp, ← usize off,
      ← usize rem)
    let dst := Array.replicate (← nat len) (0xee : U8)
    let m := do
      let r : ReplayBuf := ⟨phys, page, ⟨← specs.mapM makeState⟩, cp, off, rem⟩
      ReplayBuf.Buf.try_copy_to_slice r dst
    pure <| memOutcome (fun (res, r, d) => match res with
      | .Ok () => ["ok", hexOf d, toString r.buffers.items.length,
          toString r.current_page.val.toNat, toString r.offset_in_page.val.toNat,
          toString r.remaining.val.toNat]
      | .Err e => ["err", toString e.requested.val.toNat, toString e.available.val.toNat])
      (m.run loopFuel (World.init []))
  | "replay_push", [phys, page, ops] => do
    let usize (t : String) : Except String Usize := do pure ⟨(← nat t).toUInt64⟩
    let start := ReplayBuf.new (← usize phys) (← usize page)
    let mut m : M (List String × ReplayBuf) := do pure ([], ← start)
    for op in ops.splitOn "," do
      let step : ReplayBuf → M ReplayBuf ← match op.splitOn ":" with
        | ["c"] => pure fun r => do pure (← ReplayBuf.clear r).2
        | ["o", o] => do
          let o ← usize o
          pure fun r => pure { r with offset_in_page := o }
        | ["p", b, n, l, lg] => do
          let st := (← bytes b, ← usize n, ← usize l)
          let lg ← usize lg
          pure fun r => do pure (← ReplayBuf.push r (← makeState st) lg).2
        | _ => .error s!"bad push operation {op}"
      m := do
        let (out, r) ← m
        let r ← step r
        pure (out ++ [toString r.buffers.items.length, toString r.current_page.val.toNat,
          toString r.offset_in_page.val.toNat, toString r.remaining.val.toNat], r)
    let all := do
      let (out, r) ← m
      pure (out ++ [toString (← ReplayBuf.Buf.remaining r).val.toNat])
    pure (memOutcome (fun out => "ok" :: out) (all.run loopFuel (World.init [])))
  | _, _ => .error s!"unknown case {name} with {args.length} arguments"

/-- The name, arguments and result tokens of a case line, if it has them. -/
def parseLine (line : String) : Option (String × List String × List String) :=
  match (line.splitOn " ").filter (· ≠ "") with
  | name :: rest =>
    match rest.splitOn "=" with
    | [args, rec] => some (name, args, rec)
    | _ => none
  | [] => none

end Commonware.Differential.Forward

open Commonware.Differential.Forward in
def main (args : List String) : IO UInt32 := do
  let [file] := args | do IO.eprintln "usage: Forward.lean <forward.txt>"; return 2
  let mut cases := 0
  let mut bad := 0
  for line in (← IO.FS.lines file) do
    match parseLine line with
    | some (name, args, rec) =>
      cases := cases + 1
      match evalCase name args with
      | .ok model =>
        if model ≠ rec then
          bad := bad + 1
          if bad ≤ 3 then IO.println s!"mismatch: {line}\n  model: {" ".intercalate model}"
      | .error e =>
        bad := bad + 1
        if bad ≤ 3 then IO.println s!"error: {line}: {e}"
    | none => continue
  IO.println s!"  forward: {cases} cases, {bad} mismatches"
  return if bad = 0 then 0 else 1
