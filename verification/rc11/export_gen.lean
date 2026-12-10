import Commonware.Core.WeakGen

namespace RC11Ref.ExportGen

open Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.RC11
open Commonware.Weak.Gen Commonware.Weak.Litmus.Instr Commonware.Weak.Ord

def dq : String := String.singleton '"'
def q (s : String) : String := dq ++ s ++ dq
def arr (xs : List String) : String := "[" ++ String.intercalate "," xs ++ "]"
def obj (kvs : List (String × String)) : String :=
  "{" ++ String.intercalate "," (kvs.map fun (k, v) => q k ++ ":" ++ v) ++ "}"

def ordJson : Ord → String
  | .rlx => q "rlx"
  | .acq => q "acq"
  | .rel => q "rel"
  | .acqRel => q "acqRel"
  | .sc => q "sc"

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
def optNatJson : Option Nat → String
  | none => "null"
  | some v => toString v

def summaryJson (outs : List Outcome) : String :=
  let racy := outs.any (·.2.2)
  let states := outs.foldl (fun acc o =>
    let s := (o.1, o.2.1)
    if acc.contains s then acc else acc ++ [s]) []
  let statesStr := arr (states.map fun (r, f) =>
    arr [arr (r.map natListJson), natListJson f])
  obj [("ub", if racy then "true" else "false"), ("states", statesStr)]

structure Entry where
  id : String
  group : String
  inits : List (Option Nat)
  plains : Nat := 0
  progs : List (List Instr)
  evalWeak : Bool := true

def entryJson (e : Entry) : String :=
  let rcPlain := RC11.outcomes e.inits e.progs e.plains false
  let rcJoint := RC11.outcomes e.inits e.progs e.plains true
  let weakJson := if e.evalWeak then
      summaryJson (Litmus.outcomes e.inits e.progs (plains := e.plains))
    else "null"
  obj [
    ("id", q e.id),
    ("group", q e.group),
    ("inits", arr (e.inits.map optNatJson)),
    ("plains", toString e.plains),
    ("progs", arr (e.progs.map fun t => arr (t.map instrJson))),
    ("rc11_plain", summaryJson rcPlain),
    ("rc11_joint", summaryJson rcJoint),
    ("weak", weakJson)
  ]


def modeTag : List Bool → String
  | [false, false] => "ww"
  | [true, false] => "sw"
  | [false, true] => "ws"
  | [true, true] => "ss"
  | _ => "xx"

def uniformSample {α : Type} (k : Nat) (xs : List α) : List (Nat × α) :=
  let a := xs.toArray
  let n := a.size
  if n <= k then
    (List.range n).filterMap fun i => a[i]?.map (i, ·)
  else
    (List.range k).filterMap fun j =>
      let idx := (j * n) / k
      a[idx]?.map (idx, ·)

def main : IO Unit := do
  let outDir ← IO.getEnv "RC11REF_OUT"
  let dir := outDir.getD "."
  let samplePerMode := 250

  let hP ← IO.FS.Handle.mk (dir ++ "/gen_P_full.jsonl") .write
  let mut pCnt := 0
  for m in modes do
    let tag := modeTag m
    let ps := shapeP m
    for (p, i) in ps.zipIdx do
      hP.putStrLn (entryJson { id := s!"P_{tag}_{i}", group := "genP", inits := sm [0, 0], progs := p })
      pCnt := pCnt + 1
  hP.flush
  IO.println s!"Exported genP full: {pCnt}"

  let hS ← IO.FS.Handle.mk (dir ++ "/gen_STR_sample.jsonl") .write
  for (fname, fgen) in [("genS", shapeS), ("genT", shapeT), ("genR", shapeR)] do
    let mut cnt := 0
    for m in modes do
      let tag := modeTag m
      let ps := fgen m
      let sampled := uniformSample samplePerMode ps
      for (origIdx, p) in sampled do
        hS.putStrLn (entryJson { id := s!"{fname}_{tag}_{origIdx}", group := fname, inits := sm [0, 0], progs := p })
        cnt := cnt + 1
    IO.println s!"Exported {fname} uniform sample: {cnt} (250/mode)"
  hS.flush

#eval main

end RC11Ref.ExportGen
