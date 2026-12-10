import Commonware.Core.WeakPar
import Commonware.Core.WeakCorpus

/-!
# The litmus corpus through Core's interleaving

Each two-task program of Core/WeakCorpus.lean runs here as a Core computation: its tasks are
`M` programs whose instructions are `Eff.weak` accesses, run under `M.parJoin` (fork, the
interleaving of `Prog.both`, join) by `M.run` on a world. Every schedule is a tape of 0 and 1
of the length of the run, and every choice of each access is a parameter from 0 to 2. Each
check says, by the kernel, that the outcomes of Core (registers and final values, and whether
some run is undefined) are exactly those of the corpus interpreter on the same program.
-/

namespace Commonware.Weak.CoreLitmus

open Commonware Commonware.Weak Commonware.Weak.Litmus Instr Commonware.Weak.Ord

/-- The access of an instruction and the register that takes its answer. -/
def access : Instr → Option (WeakAccess × Option Nat)
  | .load x o r => some (.load x o, some r)
  | .store x v o => some (.store x (.int v) o, none)
  | .fence o => some (.fence o, none)
  | _ => none

/-- A task: its instructions as weak accesses with the given choices. Returns its registers. -/
def task : List Instr → List Nat → List Nat → M (List Nat)
  | [], _, regs => pure regs
  | i :: rest, ks, regs =>
    match access i with
    | none => M.panic
    | some (a, reg) => do
      let r ← M.lift (.op (.weak [] (.access a (ks.headD 0))) .ret)
      match r with
      | none => M.ub
      | some v =>
        task rest ks.tail (match reg, v with
          | some j, some (.int n) => regs.set j n.toNat
          | _, _ => regs)

/-- A location made by event 0 with value v, in the weak mode. -/
def initLoc (v : Nat) : Loc Val :=
  ⟨[⟨Val.int (Int.ofNat v), 0, [0], false, []⟩], false, 0, [], []⟩

/-- The world of the corpus: locations made by event 0 with these values, which the task at
path [] has seen. The oracle answers the tape, then 0. -/
def start (inits : List Nat) (tape : List Nat) : World :=
  { World.init tape with
    weak := ⟨inits.map fun v => some (initLoc v), [], 1⟩
    views := [([], ⟨[0], [], [], [0], [], []⟩)] }

/-- The last value of each location. -/
def finals (m : Mem Val) : List Nat :=
  m.locs.map fun l => match (((l.map (·.hist)).getD []).getLast?.map (·.val) : Option Val) with
    | some (.int n) => n.toNat
    | _ => 0

/-- Every list of length n over 0 .. b - 1. -/
def words (b : Nat) : Nat → List (List Nat)
  | 0 => [[]]
  | n + 1 => (words b n).flatMap fun w => (List.range b).map (· :: w)

/-- The outcome of one run: none when it is undefined. -/
def runOnce (inits : List Nat) (p q : List Instr) (kp kq tape : List Nat) :
    Option (List (List Nat) × List Nat) :=
  match (M.parJoin (task p kp [0, 0, 0]) (task q kq [0, 0, 0])).run 1 (start inits tape) with
  | .ok (a, b) w => some ([a, b], finals w.weak)
  | _ => none

/-- Every outcome of Core over every schedule and choice, without repeats. -/
def coreOutcomes (inits : List Nat) (p q : List Instr) :
    List (Option (List (List Nat) × List Nat)) :=
  let all := (words 3 p.length).flatMap fun kp => (words 3 q.length).flatMap fun kq =>
    (words 2 (p.length + q.length)).map fun t => runOnce inits p q kp kq t
  all.foldl (fun acc o => if acc.contains o then acc else acc ++ [o]) []

/-- The outcomes of the corpus interpreter in the same form. -/
def corpusOutcomes (inits : List Nat) (progs : List (List Instr)) :
    List (Option (List (List Nat) × List Nat)) :=
  (outcomes (sm inits) progs).map fun o => if o.2.2 then none else some (o.1, o.2.1)

/-- Core and the corpus have the same outcomes. -/
def agree (inits : List Nat) (progs : List (List Instr)) : Bool :=
  match progs with
  | [p, q] =>
    let c := coreOutcomes inits p q
    let d := corpusOutcomes inits progs
    c.all d.contains && d.all c.contains
  | _ => false

theorem sb_rlx_agrees : agree [0, 0] (sb rlx) = true := by decide +kernel
theorem sb_acqRel_agrees : agree [0, 0] (sb acqRel) = true := by decide +kernel
theorem mp_rlx_agrees : agree [0, 0] (mp rlx rlx) = true := by decide +kernel
theorem mp_ra_agrees : agree [0, 0] (mp rel acq) = true := by decide +kernel
theorem lb_agrees : agree [0, 0] lb = true := by decide +kernel
theorem corr_agrees : agree [0] corr = true := by decide +kernel
theorem ww2_agrees : agree [0, 0] ww2 = true := by decide +kernel
theorem coWR_agrees : agree [0] coWR = true := by decide +kernel
theorem coRW_agrees : agree [0] coRW = true := by decide +kernel

end Commonware.Weak.CoreLitmus
