import Commonware.Core.WeakRC11
import Commonware.Core.WeakRC11Owner
import Commonware.Core.WeakRC11Audit
import Commonware.Core.WeakGenD

namespace RC11Ref.Hostile

open Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.RC11 Commonware.Weak.RC11.Audit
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

/-- Verify whether afterFree ever triggers in any RC11-consistent execution of a program. -/
def hasAfterFree (inits : List (Option Nat)) (progs : List (List Instr)) (plains : Nat) : Bool :=
  let D := RC11.domain inits progs
  let initEvs := (inits.zipIdx.map fun (v, x) => mk 0 (2 * x) false true .rlx 0 (v.getD 0) (na := true)) ++
    (List.range plains).map (fun p => mk 0 (2 * p + 1) false true .rlx 0 0 (na := true))
  let per := progs.zipIdx.map fun (p, t) => RC11.traces D (t + 1) p [0, 0, 0]
  let keys := (inits.zipIdx.map fun (_, x) => 2 * x) ++ (List.range plains).map (2 * · + 1)
  (RC11.product per).any fun combo =>
    let evs := initEvs ++ (combo.map (·.1)).flatten
    let idx := List.range evs.length
    let evAt := fun i => (evs[i]?).getD noEv
    let fed := idx.all fun i => !(evAt i).isR || idx.any fun w =>
      w != i && (evAt w).isW && (evAt w).key == (evAt i).key && (evAt w).wv == (evAt i).rv
    let chained := fun (l : List Nat) => (List.range l.length).all fun j =>
      let u := (l[j]?).getD 0
      !((evAt u).isR && (evAt u).isW) ||
        (j > 0 && (evAt ((l[j - 1]?).getD 0)).wv == (evAt u).rv)
    let moChoices := if !fed then [] else RC11.product (keys.map fun k =>
      let ws := idx.filter fun w => (evAt w).isW && (evAt w).key == k
      let (ini, rest) := ws.partition fun w => (evAt w).tid == 0
      ((RC11.perms rest).map (ini ++ ·)).filter chained)
    moChoices.any fun mo =>
      let rfChoices := idx.map fun i =>
        if (evAt i).isR && (evAt i).isW then
          match (mo.find? (·.contains i)).bind fun l => (l.take (l.idxOf i)).getLast? with
          | some w => if (evAt w).wv == (evAt i).rv then [w] else []
          | none => []
        else if (evAt i).isR then idx.filter fun w =>
          w != i && (evAt w).isW && (evAt w).key == (evAt i).key && (evAt w).wv == (evAt i).rv
        else [i]
      (RC11.product rfChoices).any fun rf =>
        let ex : Exec := ⟨evs, rf, mo⟩
        match ex.check false with
        | none => false
        | some _ =>
          match RC11.topo evs.length (idx.map fun j => ex.sbImm j ++ (if (ex.ev j).isR then [(rf[j]?).getD j] else [])) with
          | none => false
          | some order =>
            let pre := ex.hb order
            let hb := fun i j => ((pre[j]?).getD []).contains i
            let access := fun i => (ex.ev i).isR || (ex.ev i).isW
            let same := fun i j => (ex.ev i).key == (ex.ev j).key
            idx.any fun f => (ex.ev f).free && idx.any fun a => a != f && access a && same a f && hb f a

structure HEntry where
  id : String
  inits : List (Option Nat)
  plains : Nat := 0
  progs : List (List Instr)

def hostileEntries : List HEntry := [
  { id := "H1_w_rwc_rmw", inits := sm [0, 0, 0],
    progs := [[store 0 1 rlx, store 2 1 rel],
              [faa 2 1 rlx 0],
              [load 2 acq 0, fence sc, load 1 rlx 1],
              [store 1 1 rlx, fence sc, load 0 rlx 0]] },
  { id := "H3_rmw_relseq_facq", inits := sm [0, 0],
    progs := [[store 1 1 rlx, store 0 1 rel],
              [faa 0 1 rlx 0, fence acq, load 1 rlx 1],
              [load 0 acq 0, load 1 rlx 1]] },
  { id := "H5_frel_rmw_rlx_facq", inits := sm [0, 0],
    progs := [[store 1 1 rlx, fence rel, faa 0 1 rlx 0],
              [load 0 rlx 0, fence acq, load 1 rlx 1]] },
  { id := "H6_na_after_rel_rmw_on_rlx", inits := sm [0],
    progs := [[store 0 1 rlx],
              [faa 0 1 rel 0],
              [load 0 acq 0, whenEq 0 2 (naWrite 0 3)]] },
  { id := "H6b_na_after_acqrel_rmw_on_rel", inits := sm [0],
    progs := [[store 0 1 rel],
              [faa 0 1 acqRel 0],
              [load 0 acq 0, whenEq 0 2 (naWrite 0 3)]] },
  { id := "H7_z6u_2rmw", inits := sm [0, 0],
    progs := [[store 0 1 sc, store 1 1 rel],
              [faa 1 1 rlx 0],
              [faa 1 1 sc 0, load 1 rlx 1],
              [store 1 4 sc, load 0 sc 0]] },
  { id := "H9_rel_then_naWrite_same_thread", inits := sm [0, 0],
    progs := [[store 1 1 rlx, store 0 1 rel, naWrite 0 2],
              [load 0 acq 0, load 1 rlx 1]] },
  { id := "H10_frel_naWrite_rlxWrite", inits := sm [0, 0],
    progs := [[store 1 1 rlx, fence rel, naWrite 0 1, store 0 2 rlx],
              [load 0 acq 0, load 1 rlx 1]] },
  { id := "H11_wwmerge_cas", inits := sm [0, 0],
    progs := [[store 0 1 sc, cas 0 1 2 sc sc 0],
              [load 0 acq 0, load 1 sc 1],
              [store 1 1 sc, load 0 sc 0]] },
  { id := "H12_fsc_acts_as_rel_acq", inits := sm [0, 0],
    progs := [[store 0 1 rlx, fence sc, store 1 1 rlx],
              [load 1 rlx 0, fence sc, load 0 rlx 1]] },
  { id := "H13_rmw_rel_before_facq", inits := sm [0, 0],
    progs := [[store 1 1 rlx, store 0 1 rel],
              [faa 0 1 rel 0, fence acq, load 1 rlx 1]] },
  { id := "H14_na_write_synced_vs_unsynced_read", inits := sm [0, 0],
    progs := [[load 0 rlx 0],
              [store 0 1 rel],
              [load 0 acq 0, whenEq 0 1 (naWrite 0 2)]] }
]

def freePrograms : List (String × List (Option Nat) × List (List Instr) × Nat) := [
  ("drop2", sm [2], drop2 false, 1),
  ("drop2_fence", sm [2], drop2 true, 1),
  ("ownerDrop", sm [2], ownerDrop acq true, 1),
  ("ownerDrop_nofence", sm [2], ownerDrop acq false, 1),
  ("ownerDrop_rlx", sm [2], ownerDrop rlx true, 1),
  ("O4", sm [2], cloneDrops true, 1),
  ("O5", sm [2], cloneDrops false, 1),
  ("audit_p15", sm [0], p15_plain_3task, 1),
  ("D1_some_13", [some 0], [[free 0]], 1)
]

def main : IO Unit := do
  IO.println "=== AFTER-FREE CHECK ON ALL 9 TRANSLATED FREE PROGRAMS ==="
  for (nm, ini, pr, pl) in freePrograms do
    let af := hasAfterFree ini pr pl
    IO.println s!"  {nm}: hasAfterFree={af}"
  let outDir ← IO.getEnv "RC11REF_OUT"
  let dir := outDir.getD "."
  let h ← IO.FS.Handle.mk (dir ++ "/hostile.jsonl") .write
  for e in hostileEntries do
    let rcPlain := RC11.outcomes e.inits e.progs e.plains false
    let rcJoint := RC11.outcomes e.inits e.progs e.plains true
    h.putStrLn (obj [
      ("id", q e.id), ("group", q "hostile"),
      ("inits", arr (e.inits.map optNatJson)), ("plains", toString e.plains),
      ("progs", arr (e.progs.map fun t => arr (t.map instrJson))),
      ("rc11_plain", summaryJson rcPlain),
      ("rc11_joint", summaryJson rcJoint),
      ("weak", "null")
    ])
  h.flush
  IO.println s!"Exported {hostileEntries.length} hostile entries."

#eval main
end RC11Ref.Hostile
