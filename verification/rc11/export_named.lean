import Commonware.Core.WeakRC11
import Commonware.Core.WeakRC11Owner
import Commonware.Core.WeakRC11Audit
import Commonware.Core.WeakGen
import Commonware.Core.WeakGenC
import Commonware.Core.WeakGenD

namespace RC11Ref.Export

open Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.RC11 Commonware.Weak.RC11.Audit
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


def namedEntries : List Entry := [
  -- WeakRC11.lean v2 named litmus (33)
  { id := "sb_rlx", group := "litmus_v2", inits := sm [0, 0], progs := sb rlx },
  { id := "sb_ra", group := "litmus_v2", inits := sm [0, 0], progs := sb acqRel },
  { id := "mp_rlx", group := "litmus_v2", inits := sm [0, 0], progs := mp rlx rlx },
  { id := "mp_ra", group := "litmus_v2", inits := sm [0, 0], progs := mp rel acq },
  { id := "lb", group := "litmus_v2", inits := sm [0, 0], progs := lb },
  { id := "corr", group := "litmus_v2", inits := sm [0], progs := corr },
  { id := "ww2", group := "litmus_v2", inits := sm [0, 0], progs := ww2 },
  { id := "iriw", group := "litmus_v2", inits := sm [0, 0], progs := iriw },
  { id := "ids", group := "litmus_v2", inits := sm [0], progs := ids },
  { id := "L1_mpFence", group := "litmus_v2", inits := sm [0, 0], progs := mpFence },
  { id := "L2_mpFenceNoAcq", group := "litmus_v2", inits := sm [0, 0], progs := mpFenceNoAcq },
  { id := "L3_relSeqRmw", group := "litmus_v2", inits := sm [0, 0, 0], progs := relSeqRmw },
  { id := "L4_relSeqStore", group := "litmus_v2", inits := sm [0, 0, 0], progs := relSeqStore },
  { id := "L5_wrcRA", group := "litmus_v2", inits := sm [0, 0], progs := wrcRA },
  { id := "L6_wrcRlx", group := "litmus_v2", inits := sm [0, 0, 0], progs := wrcRlx },
  { id := "L6b_wrcCoh", group := "litmus_v2", inits := sm [0, 0], progs := wrcCoh },
  { id := "L7_coWR", group := "litmus_v2", inits := sm [0], progs := coWR },
  { id := "L8_coRW", group := "litmus_v2", inits := sm [0], progs := coRW },
  { id := "L9_rmwAtom", group := "litmus_v2", inits := sm [0], progs := rmwAtom },
  { id := "L10_sbFences", group := "litmus_v2", inits := sm [0, 0], progs := sbFences },
  { id := "L11_relSeqFence", group := "litmus_v2", inits := sm [0, 0, 0], progs := relSeqFence },
  { id := "R1", group := "litmus_v2", inits := sm [0], plains := 1,
    progs := [[write 0, store 0 1 rlx], [load 0 rlx 0, whenEq 0 1 (read 0)]] },
  { id := "R2", group := "litmus_v2", inits := sm [0], plains := 1,
    progs := [[write 0, store 0 1 rel], [load 0 acq 0, whenEq 0 1 (read 0)]] },
  { id := "R3", group := "litmus_v2", inits := sm [0], plains := 1,
    progs := [[read 0, store 0 1 rel], [read 0], [load 0 acq 0, whenEq 0 1 (write 0)]] },
  { id := "R4", group := "litmus_v2", inits := [], plains := 1, progs := [[read 0], [read 0]] },
  { id := "O1", group := "litmus_v2", inits := sm [2], plains := 1, progs := uniq acq },
  { id := "O2", group := "litmus_v2", inits := sm [2], plains := 1, progs := uniq rlx },
  { id := "I2", group := "litmus_v2", inits := [none, some 0], progs := publish rlx rlx },
  { id := "I3", group := "litmus_v2", inits := [none, some 0], progs := publish rel acq },
  { id := "N1", group := "litmus_v2", inits := sm [0], progs := [[load 0 rlx 0], [naWrite 0 5]] },
  { id := "N2", group := "litmus_v2", inits := sm [0, 0],
    progs := [[load 0 rlx 0, store 1 1 rel], [load 1 acq 0, whenEq 0 1 (naWrite 0 5)]] },
  { id := "N3", group := "litmus_v2", inits := sm [0], progs := [[store 0 1 rlx], [naRead 0 0]] },
  { id := "N7", group := "litmus_v2", inits := sm [0],
    progs := [[cas 0 0 1 acqRel acq 0], [cas 0 0 1 acqRel acq 0]] },
  -- WeakRC11Owner.lean (8)
  { id := "drop2", group := "litmus_owner", inits := sm [2], plains := 1, progs := drop2 false },
  { id := "drop2_fence", group := "litmus_owner", inits := sm [2], plains := 1, progs := drop2 true },
  { id := "ownerDrop", group := "litmus_owner", inits := sm [2], plains := 1, progs := ownerDrop acq true },
  { id := "ownerDrop_nofence", group := "litmus_owner", inits := sm [2], plains := 1, progs := ownerDrop acq false },
  { id := "ownerDrop_rlx", group := "litmus_owner", inits := sm [2], plains := 1, progs := ownerDrop rlx true },
  { id := "O3", group := "litmus_owner", inits := sm [3], plains := 1,
    progs := [[load 0 acq 0, whenEq 0 1 (write 0)], [read 0, fsub 0 1 rel 0], [read 0, fsub 0 1 rel 0]] },
  { id := "O4", group := "litmus_owner", inits := sm [2], plains := 1, progs := cloneDrops true },
  { id := "O5", group := "litmus_owner", inits := sm [2], plains := 1, progs := cloneDrops false },
  -- WeakRC11.lean F1 (6)
  { id := "naRead_rlx", group := "litmus_f1", inits := sm [0], progs := naReadRlx },
  { id := "naWrite_rlx", group := "litmus_f1", inits := sm [0], progs := naWriteRlx },
  { id := "naWrite_acq", group := "litmus_f1", inits := sm [0], progs := naWriteAcq },
  { id := "naTransitive", group := "litmus_f1", inits := sm [0, 0], progs := naTransitive },
  { id := "naAfterFence", group := "litmus_f1", inits := sm [0], progs := naAfterFence },
  { id := "naWrite_ra", group := "litmus_f1", inits := sm [0],
    progs := [[store 0 1 rel], [load 0 acq 0, whenEq 0 1 (naWrite 0 2)]] },
  -- WeakRC11.lean SC (5)
  { id := "sb_sc", group := "litmus_sc", inits := sm [0, 0], progs := sb sc },
  { id := "mp_sc", group := "litmus_sc", inits := sm [0, 0], progs := mp sc sc },
  { id := "iriw_sc", group := "litmus_sc", inits := sm [0, 0],
    progs := [[store 0 1 sc], [store 1 1 sc], [load 0 sc 0, load 1 sc 1], [load 1 sc 0, load 0 sc 1]] },
  { id := "N4", group := "litmus_sc", inits := sm [0], plains := 1,
    progs := [[write 0, store 0 1 sc], [load 0 sc 0, whenEq 0 1 (read 0)]] },
  { id := "scWeak", group := "litmus_sc", inits := sm [0, 0, 0], progs := scWeak },
  -- WeakRC11.lean RC11-only SC fence tests (2)
  { id := "sb_fences_sc", group := "litmus_rc11only", inits := sm [0, 0], evalWeak := false,
    progs := [[store 0 1 rlx, fence sc, load 1 rlx 0], [store 1 1 rlx, fence sc, load 0 rlx 0]] },
  { id := "scWeakFenced", group := "litmus_rc11only", inits := sm [0, 0, 0], evalWeak := false,
    progs := scWeakFenced },
  -- WeakRC11Audit.lean (28)
  { id := "audit_p1", group := "audit", inits := sm [0], progs := p1 },
  { id := "audit_p2", group := "audit", inits := sm [0], progs := p2 },
  { id := "audit_p3", group := "audit", inits := sm [0, 0], progs := p3 },
  { id := "audit_p4", group := "audit", inits := sm [0, 0, 0], progs := p4 },
  { id := "audit_p5", group := "audit", inits := sm [0, 0, 0], progs := p5 },
  { id := "audit_p6", group := "audit", inits := sm [0, 0], progs := p6 },
  { id := "audit_p7_rlx", group := "audit", inits := [none, some 0], progs := p7_rlx },
  { id := "audit_p8_ra", group := "audit", inits := [none, some 0], progs := p8_ra },
  { id := "audit_p9_cas_fail_rlx", group := "audit", inits := sm [0, 0], progs := p9_cas_fail_rlx },
  { id := "audit_p10_cas_fail_acq", group := "audit", inits := sm [0, 0], progs := p10_cas_fail_acq },
  { id := "audit_p11_cas_fail_fence", group := "audit", inits := sm [0, 0], progs := p11_cas_fail_fence },
  { id := "audit_p12a_data_ok", group := "audit", inits := sm [0, 0], progs := p12a_data_ok },
  { id := "audit_p12b_flag_race", group := "audit", inits := sm [0, 0], progs := p12b_flag_race },
  { id := "audit_p13_sc_load_reorder", group := "audit", inits := sm [0, 0, 0], progs := p13_sc_load_reorder },
  { id := "audit_p14_uncreated", group := "audit", inits := [none], progs := p14_uncreated },
  { id := "audit_p15_plain_3task", group := "audit", inits := sm [0], plains := 1, progs := p15_plain_3task },
  { id := "audit_p16_3task_trans_na", group := "audit", inits := sm [0, 0, 0], progs := p16_3task_trans_na },
  { id := "audit_p17_store_uncreated", group := "audit", inits := [none], progs := p17_store_uncreated },
  { id := "audit_p18_naWrite_uncreated", group := "audit", inits := [none], progs := p18_naWrite_uncreated },
  { id := "audit_p19_storeLoad_uncreated", group := "audit", inits := [none], progs := p19_storeLoad_uncreated },
  { id := "audit_p20_rmw_uncreated", group := "audit", inits := [none], progs := p20_rmw_uncreated },
  { id := "audit_p21_store_before_create", group := "audit", inits := [none], progs := p21_store_before_create },
  { id := "audit_p22_double_create", group := "audit", inits := [none], progs := p22_double_create },
  { id := "audit_p23_create_existing", group := "audit", inits := [some 0], progs := p23_create_existing },
  { id := "audit_p24_create_synced_twice", group := "audit", inits := [none, some 0], progs := p24_create_synced_twice },
  { id := "audit_p25_read_no_alloc", group := "audit", inits := [], plains := 0, progs := p25_read_no_alloc },
  { id := "audit_p26_write_no_alloc", group := "audit", inits := [], plains := 0, progs := p26_write_no_alloc },
  { id := "audit_p27_store_no_slot", group := "audit", inits := [some 0], progs := p27_store_no_slot }
]

def genSmallEntries : List Entry :=
  (famK false).zipIdx.map (fun (p, i) => { id := s!"K_weak_{i}", group := "genK", inits := [some 0], progs := p }) ++
  (famK true).zipIdx.map (fun (p, i) => { id := s!"K_sc_{i}", group := "genK", inits := [some 0], progs := p }) ++
  famW.zipIdx.map (fun (p, i) => { id := s!"W_{i}", group := "genW", inits := sm [0, 0], progs := p }) ++
  famC.zipIdx.map (fun (p, i) => { id := s!"C_{i}", group := "genC", inits := [none, some 0], progs := p }) ++
  famD1.zipIdx.map (fun (p, i) => { id := s!"D1_none_{i}", group := "genD", inits := [none], plains := 1, progs := p }) ++
  famD1.zipIdx.map (fun (p, i) => { id := s!"D1_some_{i}", group := "genD", inits := [some 0], plains := 1, progs := p }) ++
  famD2.zipIdx.map (fun (p, i) => { id := s!"D2_{i}", group := "genD", inits := [none, some 0], progs := p })

def main : IO Unit := do
  let outDir ← IO.getEnv "RC11REF_OUT"
  let dir := outDir.getD "."
  let h1 ← IO.FS.Handle.mk (dir ++ "/named_and_audit.jsonl") .write
  for e in namedEntries do
    h1.putStrLn (entryJson e)
  h1.flush
  let h2 ← IO.FS.Handle.mk (dir ++ "/gen_kwcd.jsonl") .write
  for e in genSmallEntries do
    h2.putStrLn (entryJson e)
  h2.flush
  IO.println s!"Exported {namedEntries.length} named+audit and {genSmallEntries.length} gen_kwcd entries."

#eval main

end RC11Ref.Export
