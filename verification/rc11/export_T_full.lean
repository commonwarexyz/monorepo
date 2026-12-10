import Commonware.Core.WeakGen

namespace RC11Ref.ExportT

open Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.RC11
open Commonware.Weak.Gen Commonware.Weak.Litmus.Instr Commonware.Weak.Ord

def dq : String := String.singleton '"'
def q (s : String) : String := dq ++ s ++ dq
def arr (xs : List String) : String := "[" ++ String.intercalate "," xs ++ "]"
def obj (kvs : List (String × String)) : String :=
  "{" ++ String.intercalate "," (kvs.map fun (k, v) => q k ++ ":" ++ v) ++ "}"

def ordJson : Ord → String
  | .rlx => q "rlx" | .acq => q "acq" | .rel => q "rel" | .acqRel => q "acqRel" | .sc => q "sc"

partial def instrJson : Instr → String
  | .load x o r => obj [("op", q "load"), ("x", toString x), ("o", ordJson o), ("r", toString r)]
  | .store x v o => obj [("op", q "store"), ("x", toString x), ("v", toString v), ("o", ordJson o)]
  | .faa x d o r => obj [("op", q "faa"), ("x", toString x), ("d", toString d), ("o", ordJson o), ("r", toString r)]
  | .fsub x d o r => obj [("op", q "fsub"), ("x", toString x), ("d", toString d), ("o", ordJson o), ("r", toString r)]
  | .cas x a b os of r => obj [("op", q "cas"), ("x", toString x), ("a", toString a), ("b", toString b), ("os", ordJson os), ("of", ordJson of), ("r", toString r)]
  | .fence o => obj [("op", q "fence"), ("o", ordJson o)]
  | .create x v => obj [("op", q "create"), ("x", toString x), ("v", toString v)]
  | .naRead x r => obj [("op", q "naRead"), ("x", toString x), ("r", toString r)]
  | .naWrite x v => obj [("op", q "naWrite"), ("x", toString x), ("v", toString v)]
  | .read p => obj [("op", q "read"), ("p", toString p)]
  | .write p => obj [("op", q "write"), ("p", toString p)]
  | .free p => obj [("op", q "free"), ("p", toString p)]
  | .whenEq r v i => obj [("op", q "whenEq"), ("r", toString r), ("v", toString v), ("i", instrJson i)]

def natListJson (xs : List Nat) : String := arr (xs.map toString)
def optNatJson : Option Nat → String | none => "null" | some v => toString v

def summaryJson (outs : List Outcome) : String :=
  let racy := outs.any (·.2.2)
  let states := outs.foldl (fun acc o => let s := (o.1, o.2.1); if acc.contains s then acc else acc ++ [s]) []
  let statesStr := arr (states.map fun (r, f) => arr [arr (r.map natListJson), natListJson f])
  obj [("ub", if racy then "true" else "false"), ("states", statesStr)]

def modeTag : List Bool → String
  | [false, false] => "ww" | [true, false] => "sw" | [false, true] => "ws" | [true, true] => "ss" | _ => "xx"

def main : IO Unit := do
  let outDir ← IO.getEnv "RC11REF_OUT"
  let dir := outDir.getD "."
  let h ← IO.FS.Handle.mk (dir ++ "/gen_T_full.jsonl") .write
  let mut cnt := 0
  for m in modes do
    let tag := modeTag m
    for (p, i) in (shapeT m).zipIdx do
      let rcPlain := RC11.outcomes (sm [0, 0]) p 0 false
      let rcJoint := RC11.outcomes (sm [0, 0]) p 0 true
      h.putStrLn (obj [
        ("id", q s!"T_{tag}_{i}"), ("group", q "genT"),
        ("inits", "[0,0]"), ("plains", "0"),
        ("progs", arr (p.map fun t => arr (t.map instrJson))),
        ("rc11_plain", summaryJson rcPlain),
        ("rc11_joint", summaryJson rcJoint),
        ("weak", "null")
      ])
      cnt := cnt + 1
  h.flush
  IO.println s!"Exported genT full: {cnt}"

#eval main
end RC11Ref.ExportT
