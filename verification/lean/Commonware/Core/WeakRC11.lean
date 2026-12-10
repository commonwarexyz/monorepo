import Commonware.Core.WeakCorpus

/-!
# An axiomatic RC11 check of the weak atomic semantics

Evidence, not a proof. The claim that the view rules of Core/Weak.lean have every outcome
that RC11 allows (and no other) is a cited assumption of TRUST.md (obligation O2 of the
design). This file gives an independent executable reading of RC11 and compares the two on
the litmus corpus of Core/WeakLitmus.lean, program by program, by decide with the kernel.

The axiomatic side:

```text
 candidate   per task an event list for a guess of every value read, an init write per
             location, rf (every read takes a write of its location with its value), mo
             (a total order of the writes of each location, the init write first)
 sb          program order, init writes before every task event
 rs          C++20 release sequence: a write and the RMWs that read from it, transitively
 sw          a release write, or a release fence sb-before a write, heads rs, an rs member
             is read by a read that is acquire or sb-before an acquire fence
 hb          (sb + sw)+
 consistent  sb + rf acyclic (no load buffering), hb irreflexive, coherence (CoWW, CoRW,
             CoWR, CoRR over hb, mo, rf), atomicity (an RMW is right after its source in mo),
             psc acyclic (RC11's SC axiom, over SeqCst accesses and fences)
 joint       optional, the model's SeqCst assumption: sb + rf + psc acyclic together
 race        two accesses of one location by different tasks, one a write, one non-atomic,
             unordered by hb. A free is a write. An access after a free in hb is also ub
 uncreated   a location that starts uncreated has an init write of a value no instruction
             writes. An access of it (read, write, RMW, non-atomic) with no creation of the
             location before it in hb, or itself the creation, is ub. A read that takes the
             init write is one
 creation    a creation of a location that does not start uncreated, and a second creation
             of one location, are ub. Creation is allocation: a real run never creates a
             location that is live
 missing     a location the program has no slot for (an atomic location past the list of
             initial values, an allocation past the number of allocations) has an init write
             of its own. Every access of it is ub
```

Release sequences follow C++20 (P0982R1), not C11: a later store of the same task does not
continue them. RC11 as published keeps the C11 form. The view rules follow C++20 (litmus L4).
Coherence is stated as its four classic axioms, which together with hb irreflexive are
equivalent to RC11's "hb ; eco? irreflexive".

A program agrees when both sides find a race, or neither does and both give the same set of
outcomes: every task's registers and the last value of each location in mo. The view rules
make an SeqCst fence and an access whose ordering does not fit its location's mode undefined
(the extractor rejects both), so programs with those are outside the comparison.
-/

namespace Commonware.Weak.RC11

open Commonware.Weak Commonware.Weak.Litmus

/-- An event. key: 2 x for atomic location x, 2 p + 1 for allocation p. tid 0: init writes. -/
structure Ev where
  tid : Nat
  key : Nat
  isR : Bool
  isW : Bool
  isF : Bool
  na : Bool
  free : Bool
  o : Ord
  rv : Nat
  wv : Nat
  /-- The init write of a location that starts uncreated. Reading it is ub. -/
  uncreated : Bool := false
  /-- The creation of an atomic location (`Instr.create`). -/
  create : Bool := false
  /-- The init write of a location the program has no slot for. Every access of it is ub. -/
  missing : Bool := false
  deriving DecidableEq, Repr

/-- A read, write or RMW of task t. -/
def mk (t key : Nat) (isR isW : Bool) (o : Ord) (rv wv : Nat) (na : Bool := false)
    (free : Bool := false) : Ev :=
  ⟨t, key, isR, isW, false, na, free, o, rv, wv, false, false, false⟩

/-- The event used for an index out of range. -/
def noEv : Ev := mk 0 0 false false .rlx 0 0

/-- Every way one instruction can run under a guess of the value it reads from D. -/
def stepT (D : List Nat) (t : Nat) (regs : List Nat) : Instr → List (List Ev × List Nat)
  | .load x o r => D.map fun v => ([mk t (2 * x) true false o v 0], regs.set r v)
  | .store x v o => [([mk t (2 * x) false true o 0 v], regs)]
  | .faa x d o r => D.map fun v => ([mk t (2 * x) true true o v (v + d)], regs.set r v)
  | .fsub x d o r => D.map fun v => ([mk t (2 * x) true true o v (v - d)], regs.set r v)
  | .cas x a b os of r => D.map fun v =>
    (if v = a then [mk t (2 * x) true true os v b] else [mk t (2 * x) true false of v 0],
      regs.set r v)
  | .fence o =>
    [([⟨t, 0, false, false, true, false, false, o, 0, 0, false, false, false⟩], regs)]
  | .create x v =>
    [([{ mk t (2 * x) false true .rlx 0 v (na := true) with create := true }], regs)]
  | .naRead x r => D.map fun v => ([mk t (2 * x) true false .rlx v 0 (na := true)], regs.set r v)
  | .naWrite x v => [([mk t (2 * x) false true .rlx 0 v (na := true)], regs)]
  | .read p => [([mk t (2 * p + 1) true false .rlx 0 0 (na := true)], regs)]
  | .write p => [([mk t (2 * p + 1) false true .rlx 0 0 (na := true)], regs)]
  | .free p => [([mk t (2 * p + 1) false true .rlx 0 0 (na := true) (free := true)], regs)]
  | .whenEq r v i => if regs.getD r 0 = v then stepT D t regs i else [([], regs)]

/-- Every event list of a task with its final registers. -/
def traces (D : List Nat) (t : Nat) : List Instr → List Nat → List (List Ev × List Nat)
  | [], regs => [([], regs)]
  | i :: rest, regs => (stepT D t regs i).flatMap fun (es, regs') =>
    (traces D t rest regs').map fun (es', regs'') => (es ++ es', regs'')

/-- Every choice of one element from each list. -/
def product {β : Type} : List (List β) → List (List β)
  | [] => [[]]
  | l :: rest => l.flatMap fun a => (product rest).map (a :: ·)

/-- Every order of a list. -/
def perms : List Nat → List (List Nat)
  | [] => [[]]
  | a :: l => (perms l).flatMap fun p => (List.range (p.length + 1)).map fun i =>
    p.take i ++ [a] ++ p.drop i

/-- A candidate execution. rf: the write each event reads (itself when it reads nothing).
mo: the writes of each location in order. -/
structure Exec where
  evs : List Ev
  rf : List Nat
  mo : List (List Nat)

/-- The event at an index. -/
def Exec.ev (x : Exec) (i : Nat) : Ev := (x.evs[i]?).getD noEv

/-- sb: program order, init writes first. -/
def Exec.sb (x : Exec) (i j : Nat) : Bool :=
  let a := x.ev i
  let b := x.ev j
  (a.tid == 0 && b.tid != 0) || (a.tid != 0 && a.tid == b.tid && i < j)

/-- w is before w' in the modification order of their location. -/
def Exec.moLt (x : Exec) (w w' : Nat) : Bool :=
  x.mo.any fun l => match l.idxOf? w, l.idxOf? w' with
    | some a, some b => a < b
    | _, _ => false

/-- The previous event of the task, or every init write for the first event of a task. -/
def Exec.sbImm (x : Exec) (j : Nat) : List Nat :=
  let e := x.ev j
  if e.tid == 0 then [] else
    match ((List.range j).filter fun i => (x.ev i).tid == e.tid).getLast? with
    | some i => [i]
    | none => (List.range j).filter fun i => (x.ev i).tid == 0

/-- An order of the events in which every event comes after its direct predecessors, in
rounds. none when the predecessors form a cycle. -/
def topo (n : Nat) (preds : List (List Nat)) : Option (List Nat) :=
  let rec go : Nat → List Nat → Option (List Nat)
    | 0, placed => if placed.length == n then some placed else none
    | fuel + 1, placed =>
      if placed.length == n then some placed else
        let ready := (List.range n).filter fun i =>
          !placed.contains i && ((preds[i]?).getD []).all placed.contains
        if ready.isEmpty then none else go fuel (placed ++ ready)
  go n []

/-- The heads of the release sequences that contain write w: w, and through an RMW the heads
of its source. -/
def Exec.heads (x : Exec) : Nat → Nat → List Nat
  | 0, w => [w]
  | fuel + 1, w =>
    let e := x.ev w
    if e.isR && e.isW then w :: x.heads fuel ((x.rf[w]?).getD w) else [w]

/-- The events that synchronize with event b. -/
def Exec.swInto (x : Exec) (b : Nat) : List Nat :=
  let n := x.evs.length
  let idx := List.range n
  let eb := x.ev b
  -- the reads whose acquire is b: b itself, or the reads sb-before the acquire fence b
  let reads := if eb.isF then
      (if eb.o.isAcq then idx.filter fun r => (x.ev r).isR && !(x.ev r).na && x.sb r b else [])
    else if eb.isR && !eb.na && eb.o.isAcq then [b] else []
  reads.flatMap fun r =>
    (x.heads n ((x.rf[r]?).getD r)).flatMap fun h =>
      let eh := x.ev h
      if eh.na then [] else
        (if eh.o.isRel then [h] else []) ++
          idx.filter fun f => (x.ev f).isF && (x.ev f).o.isRel && x.sb f h

/-- hb: for each event, every event that happens before it, computed along an order of
sb + rf. Every sw edge goes forward in such an order, since it follows an rf chain. -/
def Exec.hb (x : Exec) (order : List Nat) : List (List Nat) :=
  order.foldl (fun pre j =>
    let ds := x.sbImm j ++ x.swInto j
    pre.set j (ds.foldl (fun acc d => View.join acc (d :: (pre[d]?).getD [])) []))
    (List.replicate x.evs.length [])

/-- Two accesses of one location. A fence has no location. -/
def Exec.sameLoc (x : Exec) (i j : Nat) : Bool :=
  !(x.ev i).isF && !(x.ev j).isF && (x.ev i).key == (x.ev j).key

/-- A SeqCst access or fence. -/
def Exec.isSc (x : Exec) (i : Nat) : Bool :=
  (x.ev i).o == .sc && ((x.ev i).isR || (x.ev i).isW || (x.ev i).isF)

/-- RC11's psc (Lahav, Vafeiadis, Kang, Hur, Dreyer, PLDI 2017, section 3.2): for each event b,
the SeqCst events a with a psc b, none when b is not SeqCst. Below, r.s is r followed by s,
and sb|!=loc is sb between events of different locations.

```text
 scb       sb + sb|!=loc.hb.sb|!=loc + hb|loc + mo + rb
 psc_base  ([Esc] + [Fsc].hb?).scb.([Esc] + hb?.[Fsc])
 psc_F     [Fsc].(hb + hb.eco.hb).[Fsc]
```

rb is rf^-1.mo and eco is rf + (mo + rb).rf?. An RMW is one event here, so rb leaves out the
pair of an RMW and itself. -/
def Exec.psc (x : Exec) (pre : List (List Nat)) : List (List Nat) :=
  let idx := List.range x.evs.length
  let hb := fun i j => ((pre[j]?).getD []).contains i
  let rfOf := fun i => (x.rf[i]?).getD i
  let fsc := fun i => (x.ev i).isF && (x.ev i).o == .sc
  let sbNe := fun i j => x.sb i j && !x.sameLoc i j
  let rb := fun i j => (x.ev i).isR && (x.ev j).isW && i != j && x.sameLoc i j &&
    x.moLt (rfOf i) j
  let morb := fun i j => x.moLt i j || rb i j
  let rfTo := fun c j => (x.ev j).isR && c != j && rfOf j == c
  let eco := fun i j => rfTo i j || morb i j || idx.any fun c => morb i c && rfTo c j
  let scb := fun i j => x.sb i j || (x.sameLoc i j && hb i j) || morb i j ||
    idx.any fun c => sbNe i c && idx.any fun d => hb c d && sbNe d j
  let left := fun a => if fsc a then idx.filter fun c => c == a || hb a c else [a]
  let right := fun b => if fsc b then idx.filter fun c => c == b || hb c b else [b]
  idx.map fun b => if !x.isSc b then [] else idx.filter fun a => x.isSc a &&
    (((left a).any fun c => (right b).any fun d => scb c d) ||
      (fsc a && fsc b &&
        (hb a b || idx.any fun c => hb a c && idx.any fun d => eco c d && hb d b)))

/-- RC11's SC axiom: psc is acyclic. With joint, the SeqCst assumption of the view rules
instead: sb + rf + psc is acyclic. -/
def Exec.scOk (x : Exec) (pre : List (List Nat)) (joint : Bool) : Bool :=
  let n := x.evs.length
  let idx := List.range n
  if !idx.any x.isSc then true else
    let ps := x.psc pre
    if joint then
      (topo n (idx.map fun j => x.sbImm j ++
        (if (x.ev j).isR then [(x.rf[j]?).getD j] else []) ++ (ps[j]?).getD [])).isSome
    else (topo n ps).isSome

/-- The RC11 axioms. none: inconsistent. some b: consistent, b: it has ub. joint: see
`Exec.scOk`. -/
def Exec.check (x : Exec) (joint : Bool := false) : Option Bool :=
  let n := x.evs.length
  let idx := List.range n
  let rfOf := fun i => (x.rf[i]?).getD i
  let reads := idx.filter fun i => (x.ev i).isR
  let writes := idx.filter fun i => (x.ev i).isW
  -- no load buffering: sb + rf has an order, so it is acyclic
  match topo n (idx.map fun j => x.sbImm j ++ (if (x.ev j).isR then [rfOf j] else [])) with
  | none => none
  | some order =>
    let pre := x.hb order
    let hb := fun i j => ((pre[j]?).getD []).contains i
    let same := fun i j => (x.ev i).key == (x.ev j).key
    let coWW := writes.all fun a => writes.all fun b =>
      a == b || !same a b || !hb a b || x.moLt a b
    let coRW := reads.all fun r => writes.all fun w =>
      !same r w || !hb r w || x.moLt (rfOf r) w
    let coWR := reads.all fun r => writes.all fun w =>
      !same r w || !hb w r || w == rfOf r || x.moLt w (rfOf r)
    let coRR := reads.all fun a => reads.all fun b =>
      !same a b || !hb a b || !x.moLt (rfOf b) (rfOf a)
    let atomic := reads.all fun u => !(x.ev u).isW ||
      x.mo.any fun l => match l.idxOf? (rfOf u), l.idxOf? u with
        | some a, some b => b == a + 1
        | _, _ => false
    let irr := idx.all fun i => !hb i i
    if irr && atomic && coWW && coRW && coWR && coRR && x.scOk pre joint then
      let access := fun i => (x.ev i).isR || (x.ev i).isW
      let race := idx.any fun a => idx.any fun b => a < b && access a && access b &&
        same a b && ((x.ev a).isW || (x.ev b).isW) && ((x.ev a).na || (x.ev b).na) &&
        (x.ev a).tid != (x.ev b).tid && !hb a b && !hb b a
      let afterFree := idx.any fun f => (x.ev f).free && idx.any fun a =>
        a != f && access a && same a f && hb f a
      let startsUncreated := fun a => idx.any fun i => (x.ev i).uncreated && same i a
      let created := fun a => idx.any fun c => (x.ev c).create && same c a && (c == a || hb c a)
      let uncreated := idx.any fun a =>
        access a && (x.ev a).tid != 0 && startsUncreated a && !created a
      let creates := idx.filter fun c => (x.ev c).create
      let badCreate := creates.any fun c =>
        !startsUncreated c || creates.any fun c' => c' != c && same c c'
      let missing := idx.any fun a =>
        access a && (x.ev a).tid != 0 && idx.any fun i => (x.ev i).missing && same i a
      some (race || afterFree || uncreated || badCreate || missing)
    else none

/-- The key of the location an instruction accesses: 2 x for atomic x, 2 p + 1 for allocation p. -/
def key : Instr → Option Nat
  | .load x _ _ | .store x _ _ | .faa x _ _ _ | .fsub x _ _ _ | .cas x _ _ _ _ _ => some (2 * x)
  | .create x _ | .naRead x _ | .naWrite x _ => some (2 * x)
  | .read p | .write p | .free p => some (2 * p + 1)
  | .fence _ => none
  | .whenEq _ _ i => key i

/-- The constant and the increment an instruction contributes to the values of a program. -/
def consts : Instr → Nat × Nat
  | .store _ v _ | .create _ v | .naWrite _ v => (v, 0)
  | .faa _ d _ _ => (0, d)
  | .cas _ a b _ _ _ => (max a b, 0)
  | .whenEq _ _ i => consts i
  | _ => (0, 0)

/-- The values a program can read: every constant, and every sum of increments on top. -/
def domain (inits : List (Option Nat)) (progs : List (List Instr)) : List Nat :=
  let cs := progs.flatten.map consts
  let top := (cs.map (·.1) ++ inits.map (·.getD 0)).foldl max 0 +
    (cs.map (·.2)).foldl (· + ·) 0
  List.range (top + 1)

/-- The outcomes of every consistent execution, in the form Litmus.outcomes gives them. -/
def outcomes (inits : List (Option Nat)) (progs : List (List Instr)) (plains : Nat := 0)
    (joint : Bool := false) : List Outcome :=
  -- A location that starts uncreated gets an init write of a value outside the domain, which
  -- a read can only take from that write.
  -- A location with no slot gets an init write of its own, of the same value for an atomic
  -- location and of 0, the only value of an allocation, for an allocation.
  let D0 := domain inits progs
  let gone := D0.length
  let slots := (inits.zipIdx.map fun (_, x) => 2 * x) ++ (List.range plains).map (2 * · + 1)
  let missing := (progs.flatten.filterMap key).foldl
    (fun acc k => if slots.contains k || acc.contains k then acc else acc ++ [k]) []
  let D := if inits.any Option.isNone || missing.any (· % 2 == 0) then D0 ++ [gone] else D0
  let initEvs := (inits.zipIdx.map fun (v, x) => match v with
      | some v => mk 0 (2 * x) false true .rlx 0 v (na := true)
      | none => { mk 0 (2 * x) false true .rlx 0 gone (na := true) with uncreated := true }) ++
    (List.range plains).map (fun p => mk 0 (2 * p + 1) false true .rlx 0 0 (na := true)) ++
    missing.map fun k =>
      { mk 0 k false true .rlx 0 (if k % 2 == 0 then gone else 0) (na := true) with
        missing := true }
  let per := progs.zipIdx.map fun (p, t) => traces D (t + 1) p [0, 0, 0]
  let keys := slots ++ missing
  let all := (product per).flatMap fun combo =>
    let evs := initEvs ++ (combo.map (·.1)).flatten
    let regs := combo.map (·.2)
    let idx := List.range evs.length
    let evAt := fun i => (evs[i]?).getD noEv
    -- Pruning that changes no outcome: every value read must be written by another write of
    -- its location (rf), and an RMW reads the write right before it in mo (atomicity), so it
    -- reads that write's value. Candidates that fail either are inconsistent.
    let fed := idx.all fun i => !(evAt i).isR || idx.any fun w =>
      w != i && (evAt w).isW && (evAt w).key == (evAt i).key && (evAt w).wv == (evAt i).rv
    let chained := fun (l : List Nat) => (List.range l.length).all fun j =>
      let u := (l[j]?).getD 0
      !((evAt u).isR && (evAt u).isW) ||
        (j > 0 && (evAt ((l[j - 1]?).getD 0)).wv == (evAt u).rv)
    let moChoices := if !fed then [] else product (keys.map fun k =>
      let ws := idx.filter fun w => (evAt w).isW && (evAt w).key == k
      let (ini, rest) := ws.partition fun w => (evAt w).tid == 0
      ((perms rest).map (ini ++ ·)).filter chained)
    moChoices.flatMap fun mo =>
      let rfChoices := idx.map fun i =>
        if (evAt i).isR && (evAt i).isW then
          match (mo.find? (·.contains i)).bind fun l => (l.take (l.idxOf i)).getLast? with
          | some w => if (evAt w).wv == (evAt i).rv then [w] else []
          | none => []
        else if (evAt i).isR then idx.filter fun w =>
          w != i && (evAt w).isW && (evAt w).key == (evAt i).key && (evAt w).wv == (evAt i).rv
        else [i]
      (product rfChoices).filterMap fun rf =>
      (Exec.check ⟨evs, rf, mo⟩ joint).map fun ub =>
        let fin := inits.zipIdx.map fun (_, k) =>
          match (mo[k]?).bind (·.getLast?) with
          | some w => if (evAt w).uncreated then 0 else (evAt w).wv
          | none => 0
        ((regs, fin, ub) : Outcome)
  all.foldl (fun acc o => if acc.contains o then acc else acc ++ [o]) []

/-- The view rules and RC11 agree on a program: both find a race, or neither does and the
outcomes are the same set. RC11 with the SeqCst assumption of the view rules unless joint is
false. -/
def agree (inits : List (Option Nat)) (progs : List (List Instr)) (plains : Nat := 0)
    (joint : Bool := true) : Bool :=
  let v := Litmus.outcomes inits progs (plains := plains)
  let a := outcomes inits progs plains joint
  let vr := v.any (·.2.2)
  let ar := a.any (·.2.2)
  let strip := fun (l : List Outcome) => l.map fun o => (o.1, o.2.1)
  vr == ar && (vr || ((strip v).all (strip a).contains && (strip a).all (strip v).contains))

open Instr Commonware.Weak.Ord

/-! ## The checker itself separates synchronized from unsynchronized programs -/

-- RC11 allows flag 1 and stale data with Relaxed accesses.
theorem rc11_mp_rlx : (outcomes (sm [0, 0]) (mp rlx rlx)).any (·.1 == [[0, 0, 0], [1, 0, 0]]) =
    true := by decide +kernel
-- RC11 forbids it with a Release store and an Acquire load.
theorem rc11_mp_ra : (outcomes (sm [0, 0]) (mp rel acq)).any (·.1 == [[0, 0, 0], [1, 0, 0]]) =
    false := by decide +kernel
-- RC11 forbids load buffering.
theorem rc11_lb : (outcomes (sm [0, 0]) lb).any (·.1 == [[1, 0, 0], [1, 0, 0]]) = false := by
  decide +kernel
-- RC11 finds the race of plain data published by a Relaxed flag.
theorem rc11_race : (outcomes (sm [0]) [[write 0, store 0 1 rlx],
    [load 0 rlx 0, whenEq 0 1 (read 0)]] 1).any (·.2.2) = true := by decide +kernel

-- RC11 forbids both reads 0 when every access is SeqCst.
theorem rc11_sb_sc : (outcomes (sm [0, 0]) (sb sc)).any (·.1 == [[0, 0, 0], [0, 0, 0]]) =
    false := by decide +kernel
-- RC11 forbids both reads 0 with SeqCst fences between Relaxed accesses (psc_F).
theorem rc11_sb_fences_sc : (outcomes (sm [0, 0])
    [[store 0 1 rlx, Instr.fence sc, load 1 rlx 0], [store 1 1 rlx, Instr.fence sc, load 0 rlx 0]]
    ).any (·.1 == [[0, 0, 0], [0, 0, 0]]) = false := by decide +kernel

/-! ## The view rules agree with RC11 on the litmus programs

SeqCst fences and mixed modes (N5, N6 of Core/WeakLitmus.lean) are outside the comparison. -/

theorem agree_sb_rlx : agree (sm [0, 0]) (sb rlx) = true := by decide +kernel
theorem agree_sb_ra : agree (sm [0, 0]) (sb acqRel) = true := by decide +kernel
theorem agree_mp_rlx : agree (sm [0, 0]) (mp rlx rlx) = true := by decide +kernel
theorem agree_mp_ra : agree (sm [0, 0]) (mp rel acq) = true := by decide +kernel
theorem agree_lb : agree (sm [0, 0]) lb = true := by decide +kernel
theorem agree_corr : agree (sm [0]) corr = true := by decide +kernel
theorem agree_ww2 : agree (sm [0, 0]) ww2 = true := by decide +kernel
theorem agree_iriw : agree (sm [0, 0]) iriw = true := by decide +kernel
theorem agree_ids : agree (sm [0]) ids = true := by decide +kernel
theorem agree_L1 : agree (sm [0, 0]) mpFence = true := by decide +kernel
theorem agree_L2 : agree (sm [0, 0]) mpFenceNoAcq = true := by decide +kernel
theorem agree_L3 : agree (sm [0, 0, 0]) relSeqRmw = true := by decide +kernel
theorem agree_L4 : agree (sm [0, 0, 0]) relSeqStore = true := by decide +kernel
theorem agree_L5 : agree (sm [0, 0]) wrcRA = true := by decide +kernel
theorem agree_L6 : agree (sm [0, 0, 0]) wrcRlx = true := by decide +kernel
theorem agree_L6b : agree (sm [0, 0]) wrcCoh = true := by decide +kernel
theorem agree_L7 : agree (sm [0]) coWR = true := by decide +kernel
theorem agree_L8 : agree (sm [0]) coRW = true := by decide +kernel
theorem agree_L9 : agree (sm [0]) rmwAtom = true := by decide +kernel
theorem agree_L10 : agree (sm [0, 0]) sbFences = true := by decide +kernel
theorem agree_L11 : agree (sm [0, 0, 0]) relSeqFence = true := by decide +kernel
theorem agree_R1 : agree (sm [0]) [[write 0, store 0 1 rlx],
    [load 0 rlx 0, whenEq 0 1 (read 0)]] 1 = true := by decide +kernel
theorem agree_R2 : agree (sm [0]) [[write 0, store 0 1 rel],
    [load 0 acq 0, whenEq 0 1 (read 0)]] 1 = true := by decide +kernel
theorem agree_R3 : agree (sm [0])
    [[read 0, store 0 1 rel], [read 0], [load 0 acq 0, whenEq 0 1 (write 0)]] 1 = true := by
  decide +kernel
theorem agree_R4 : agree [] [[read 0], [read 0]] 1 = true := by decide +kernel
theorem agree_O1 : agree (sm [2]) (uniq acq) 1 = true := by decide +kernel
theorem agree_O2 : agree (sm [2]) (uniq rlx) 1 = true := by decide +kernel
theorem agree_I2 : agree [none, some 0] (publish rlx rlx) = true := by decide +kernel
theorem agree_I3 : agree [none, some 0] (publish rel acq) = true := by decide +kernel
theorem agree_N1 : agree (sm [0]) [[load 0 rlx 0], [naWrite 0 5]] = true := by decide +kernel
theorem agree_N2 : agree (sm [0, 0])
    [[load 0 rlx 0, store 1 1 rel], [load 1 acq 0, whenEq 0 1 (naWrite 0 5)]] = true := by
  decide +kernel
theorem agree_N3 : agree (sm [0]) [[store 0 1 rlx], [naRead 0 0]] = true := by decide +kernel
theorem agree_N7 : agree (sm [0]) [[cas 0 0 1 acqRel acq 0], [cas 0 0 1 acqRel acq 0]] = true := by
  decide +kernel
theorem agree_naRead_rlx : agree (sm [0]) naReadRlx = true := by decide +kernel
theorem agree_naWrite_rlx : agree (sm [0]) naWriteRlx = true := by decide +kernel
theorem agree_naWrite_acq : agree (sm [0]) naWriteAcq = true := by decide +kernel
theorem agree_naTransitive : agree (sm [0, 0]) naTransitive = true := by decide +kernel
theorem agree_naAfterFence : agree (sm [0]) naAfterFence = true := by decide +kernel
theorem agree_naWrite_ra : agree (sm [0])
    [[store 0 1 rel], [load 0 acq 0, whenEq 0 1 (naWrite 0 2)]] = true := by decide +kernel

/-! ## SeqCst

With every access of a location SeqCst, the view rules agree with RC11 under their SeqCst
assumption (sb + rf + psc acyclic). Without it they do not: scWeak is its witness, as lb is
the witness of no load buffering. -/

theorem agree_sb_sc : agree (sm [0, 0]) (sb sc) = true := by decide +kernel
theorem agree_mp_sc : agree (sm [0, 0]) (mp sc sc) = true := by decide +kernel
theorem agree_iriw_sc : agree (sm [0, 0]) [[store 0 1 sc], [store 1 1 sc],
    [load 0 sc 0, load 1 sc 1], [load 1 sc 0, load 0 sc 1]] = true := by decide +kernel
theorem agree_N4 : agree (sm [0])
    [[write 0, store 0 1 sc], [load 0 sc 0, whenEq 0 1 (read 0)]] 1 = true := by decide +kernel
theorem agree_scWeak : agree (sm [0, 0, 0]) scWeak = true := by decide +kernel
-- RC11 allows task 1 to read 1 and task 2 to read 1 and then 0.
theorem rc11_scWeak : (outcomes (sm [0, 0, 0]) scWeak).any
    (·.1 == [[0, 0, 0], [1, 0, 0], [1, 0, 0]]) = true := by decide +kernel
-- So without the assumption the view rules and RC11 disagree on scWeak.
theorem disagree_scWeak : agree (sm [0, 0, 0]) scWeak (joint := false) = false := by
  decide +kernel
-- A global SeqCst view gives an SeqCst access the strength of SeqCst fences around it. RC11
-- forbids the outcome then too, so such a view does not remove the assumption.
theorem rc11_scWeakFenced : (outcomes (sm [0, 0, 0]) scWeakFenced).any
    (·.1 == [[0, 0, 0], [1, 0, 0], [1, 0, 0]]) = false := by decide +kernel


end Commonware.Weak.RC11
