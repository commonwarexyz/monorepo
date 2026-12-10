import Commonware.Core.WeakRC11

namespace RC11Ref.ExportClassic

open Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.RC11
open Commonware.Weak.Litmus.Instr Commonware.Weak.Ord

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

structure CEntry where
  id : String
  inits : List (Option Nat)
  progs : List (List Instr)

def classicEntries : List CEntry := [
  { id := "SB_rlx", inits := sm [0, 0], progs := sb rlx },
  { id := "SB_rel_acq", inits := sm [0, 0], progs := [[store 0 1 rel, load 1 acq 0], [store 1 1 rel, load 0 acq 0]] },
  { id := "SB_sc", inits := sm [0, 0], progs := sb sc },
  { id := "SB_fences_sc", inits := sm [0, 0], progs := [[store 0 1 rlx, fence sc, load 1 rlx 0], [store 1 1 rlx, fence sc, load 0 rlx 0]] },
  { id := "SB_fences_ra", inits := sm [0, 0], progs := sbFences },
  { id := "SB_rfis", inits := sm [0, 0], progs := [[store 0 1 rel, load 0 sc 0, load 1 sc 1], [store 1 1 rel, load 1 sc 0, load 0 sc 1]] },
  { id := "LB_rlx", inits := sm [0, 0], progs := lb },
  { id := "LB_ctrl", inits := sm [0, 0], progs := [[load 0 rlx 0, whenEq 0 1 (store 1 1 rlx)], [load 1 rlx 0, whenEq 0 1 (store 0 1 rlx)]] },
  { id := "LB_acq_rel", inits := sm [0, 0], progs := [[load 0 acq 0, store 1 1 rel], [load 1 acq 0, store 0 1 rel]] },
  { id := "MP_rlx", inits := sm [0, 0], progs := mp rlx rlx },
  { id := "MP_ra", inits := sm [0, 0], progs := mp rel acq },
  { id := "MP_sc", inits := sm [0, 0], progs := mp sc sc },
  { id := "MP_fences", inits := sm [0, 0], progs := mpFence },
  { id := "IRIW_ra", inits := sm [0, 0], progs := iriw },
  { id := "IRIW_sc", inits := sm [0, 0], progs := [[store 0 1 sc], [store 1 1 sc], [load 0 sc 0, load 1 sc 1], [load 1 sc 0, load 0 sc 1]] },
  { id := "IRIW_acq_sc", inits := sm [0, 0], progs := [[store 0 1 sc], [store 1 1 sc], [load 0 acq 0, load 1 sc 1], [load 1 acq 0, load 0 sc 1]] },
  { id := "IRIW_fences_sc", inits := sm [0, 0], progs := [[store 0 1 rlx], [store 1 1 rlx], [load 0 rlx 0, fence sc, load 1 rlx 1], [load 1 rlx 0, fence sc, load 0 rlx 1]] },
  { id := "WW2_rlx", inits := sm [0, 0], progs := ww2 },
  { id := "WW2_rel", inits := sm [0, 0], progs := [[store 0 1 rel, store 1 2 rel], [store 1 1 rel, store 0 2 rel]] },
  { id := "WW2_sc", inits := sm [0, 0], progs := [[store 0 1 sc, store 1 2 sc], [store 1 1 sc, store 0 2 sc]] },
  { id := "WW2_fences_sc", inits := sm [0, 0], progs := [[store 0 1 rlx, fence sc, store 1 2 rlx], [store 1 1 rlx, fence sc, store 0 2 rlx]] },
  { id := "RWC_rlx", inits := sm [0, 0], progs := [[store 0 1 rlx], [load 0 rlx 0, load 1 rlx 1], [store 1 1 rlx, load 0 rlx 0]] },
  { id := "RWC_ra", inits := sm [0, 0], progs := [[store 0 1 rel], [load 0 acq 0, load 1 acq 1], [store 1 1 rel, load 0 acq 0]] },
  { id := "RWC_sc", inits := sm [0, 0], progs := [[store 0 1 sc], [load 0 sc 0, load 1 sc 1], [store 1 1 sc, load 0 sc 0]] },
  { id := "RWC_rlx_sc", inits := sm [0, 0], progs := [[store 0 1 rlx], [load 0 sc 0, load 1 sc 1], [store 1 1 sc, load 0 sc 0]] },
  { id := "RWC_syncs", inits := sm [0, 0], progs := [[store 0 1 rlx], [load 0 rlx 0, fence sc, load 1 rlx 1], [store 1 1 rlx, fence sc, load 0 rlx 0]] },
  { id := "W_RWC", inits := sm [0, 0, 0], progs := [[store 0 1 rlx, store 2 1 rel], [load 2 acq 0, fence sc, load 1 rlx 1], [store 1 1 rlx, fence sc, load 0 rlx 0]] },
  { id := "WRC_rlx", inits := sm [0, 0], progs := [[store 0 1 rlx], [load 0 rlx 0, store 1 1 rlx], [load 1 rlx 0, load 0 rlx 1]] },
  { id := "WRC_ra", inits := sm [0, 0], progs := wrcRA },
  { id := "WRC_sc", inits := sm [0, 0], progs := [[store 0 1 sc], [load 0 sc 0, store 1 1 sc], [load 1 sc 0, load 0 sc 1]] },
  { id := "CoRR_1W", inits := sm [0], progs := corr },
  { id := "CoRR_2W", inits := sm [0], progs := [[store 0 1 rlx], [store 0 2 rlx], [load 0 rlx 0, load 0 rlx 1], [load 0 rlx 0, load 0 rlx 1]] },
  { id := "Z6_U", inits := sm [0, 0], progs := [[store 0 1 sc, store 1 1 rel], [faa 1 1 sc 0, load 1 rlx 1], [store 1 3 sc, load 0 sc 0]] },
  { id := "WWmerge_src", inits := sm [0, 0], progs := [[store 0 1 sc, store 0 2 sc], [load 0 acq 0, load 1 sc 1], [store 1 1 sc, load 0 sc 0]] },
  { id := "WWmerge_tgt", inits := sm [0, 0], progs := [[store 0 2 sc], [load 0 acq 0, load 1 sc 1], [store 1 1 sc, load 0 sc 0]] },
  { id := "L4_relSeqStore", inits := sm [0, 0, 0], progs := relSeqStore },
  { id := "scWeak", inits := sm [0, 0, 0], progs := scWeak }
]

def main : IO Unit := do
  let outDir ← IO.getEnv "RC11REF_OUT"
  let dir := outDir.getD "."
  let h ← IO.FS.Handle.mk (dir ++ "/classic.jsonl") .write
  for e in classicEntries do
    let rcPlain := RC11.outcomes e.inits e.progs 0 false
    let rcJoint := RC11.outcomes e.inits e.progs 0 true
    h.putStrLn (obj [
      ("id", q e.id), ("group", q "classic"),
      ("inits", arr (e.inits.map optNatJson)), ("plains", "0"),
      ("progs", arr (e.progs.map fun t => arr (t.map instrJson))),
      ("rc11_plain", summaryJson rcPlain),
      ("rc11_joint", summaryJson rcJoint),
      ("weak", "null")
    ])
  h.flush
  IO.println s!"Exported {classicEntries.length} classic entries."

#eval main
end RC11Ref.ExportClassic
