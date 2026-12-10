import Commonware.Differential.StdColl
import Commonware.Extracted.commonware_utils.Funs

/-!
# The generated `try_join_all` against `commonware_utils::futures::try_join_all`

The Rust driver (`commonware-differential std`) also writes `join.txt`: one call of
`commonware_utils::futures::try_join_all` per line, `join cj,L,F,lo,hi,P,D = <value>;<log>`
(`commonware_join_case` of `src/stdcoll.rs`). This file replays each through the function the
extractor generates from utils/src/futures/try_join_all.rs, on the ticks of `tj`, with the
oracle answers `D`, and renders the result the same way. It is a harness of its own: the
generated code of `commonware_utils` stays out of the std replay.
-/

namespace Commonware.Differential.JoinColl

open Commonware Commonware.Differential.StdColl

erase_fallback_destructor

/-- `commonware_join_case` of `src/stdcoll.rs`: the generated `try_join_all` of the ticks from
`Hinted`, polled `polls` times or until it is ready, each poll a single poll of the future it
returned (`M.pollOnce`), then dropped where it stands. -/
def commonwareJoinCase (lefts fails : List Nat) (lo : Nat) (hi : Option Nat) (polls : Nat) :
    M String := do
  let ticks := (List.range lefts.length).zip (lefts.zip fails) |>.map fun (i, l, f) =>
    tick i.toUInt64 l (f == 1)
  let h : Hinted := ⟨ticks, Commonware.Std.Iter.usz lo, hi.map Commonware.Std.Iter.usz⟩
  let mut fut ← commonware_utils.futures.try_join_all.try_join_all (T := Noisy) (E := Noisy)
    (Impl3 := Hinted) h
  let mut out := []
  for _ in [0:polls] do
    let (r, rest) ← M.pollOnce fut
    fut := rest
    match r with
    | none => out := out ++ ["p"]
    | some r =>
      out := out ++ [← joinToken r]
      break
  core.mem.drop_glue fut
  pure (join out)

/-- The result of one operation, its value, `;` and its log, or the failure. -/
def replayOp (op : String) : Except String String := do
  match op.splitOn "," with
  | ["cj", l, f, lo, hi, p, d] =>
    let draws := (← nums d).map (·.toNat)
    let hi ← if hi == "-" then pure none else some <$> (num hi).map (·.toNat)
    let (value, events) ← evLogAt draws
      (commonwareJoinCase (← stepsOf l) (← stepsOf f) (← num lo).toNat hi (← num p).toNat)
    pure s!"{value};{events}"
  | _ => .error s!"unknown op {op}"

end Commonware.Differential.JoinColl
