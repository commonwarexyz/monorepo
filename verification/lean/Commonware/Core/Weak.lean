import Commonware.Core.SorryGuard
/-!
# Weak atomics: a view semantics

Rust atomics follow C++20 (std::sync::atomic::Ordering). This file gives the meaning of
atomic accesses, fences, the creation of an atomic and non-atomic accesses to it, and plain
accesses to raw memory, as pure functions of a memory and the view of the task that runs the
access. Core does not use it yet. Core/WeakLitmus.lean checks it on a litmus corpus.

```text
 location x    hist      messages in modification order: val, id, view, glued, hb
               sc        SeqCst mode: a load reads the last message, a write goes at the end
               na        its creation or last non-atomic write. Every access must have seen it
               naReads   non-atomic reads since na
               aReads    atomic reads since na
 task view     hb        events that happen before the next step
               cur       hb, and the writes that the reads in hb read from
               acq       message views read by relaxed reads, joined at an acquire fence
               rel       the view at the last release fence, carried by relaxed writes
               (acq, rel each have an hb part: acqHb, relHb)
 allocation p  live, last write, reads since it

 load x o      read a message m with no later message of x in cur.
               cur += {m.id, e}, hb += {e}.
               acquire: cur += m.view, hb += m.hb. Else acq += m.view, acqHb += m.hb
 store x v o   insert <v, e, view, hb> after every message in cur, never right after a glued
               one. release: view = cur + {e}, hb = hb + {e}. Else view = rel + {e}, hb = relHb
 rmw x f o     read m (not glued) as a load, insert <f m.val, ..> right after m, glue m.
               The new message also carries m.view and m.hb (release sequences)
```

Two views, because coherence and races need different sets. A message id enters cur alone
when a relaxed read takes it: read-read coherence needs it, since a task ordered after that
read never reads an older message of the location. It never enters hb that way: a relaxed
read synchronizes with nothing ([intro.races], [atomics.order] p2), so the write is no
happens-before predecessor of the reader. Every race check (an access to an atomic whose
creation or non-atomic write the task has not seen, a non-atomic access against the atomic
ones, plain memory) tests hb. A relaxed store's message carries the view of the last release
fence (relHb), not its own id: a release fence synchronizes, the store after it does not.

Which message a load reads and where a store goes are choices. `Op.options` lists them,
`Op.step k` takes choice k modulo their number, so every k is valid and the effect is
deterministic in k. `Op.step` answers `ub` for a data race, an access to a location whose
creation does not happen before it, an access whose ordering does not fit the location's mode, an
SeqCst fence, and a location or allocation that does not exist.

The rules follow ORC11 (Dang, Jourdan, Kaiser, Dreyer, POPL 2020) and the promise-free
promising semantics (Kang, Hur, Lahav, Vafeiadis, Dreyer, POPL 2017), with event sets as views
and race detection by happens-before. They have no load buffering: a read never takes a write
that comes after it in a cycle of program order and reads-from (RC11). SeqCst accesses take
their place in the single order S where they run, so program order, reads-from and S have no
cycle together (RC11 asks each part alone). That this semantics has every outcome RC11 allows
under these two restrictions is a cited assumption, not a theorem here. Core/WeakRC11.lean
checks it program by program.
-/

namespace Commonware.Weak

/-- The ordering argument of an atomic access or fence. `sc` is SeqCst. -/
inductive Ord where
  | rlx | acq | rel | acqRel | sc
  deriving DecidableEq, Repr

/-- The access or fence acquires. -/
def Ord.isAcq : Ord → Bool
  | .acq | .acqRel | .sc => true
  | _ => false

/-- The access or fence releases. -/
def Ord.isRel : Ord → Bool
  | .rel | .acqRel | .sc => true
  | _ => false

/-- A set of event ids. Order and repetition carry no meaning. -/
abbrev View := List Nat

/-- The union of two views. -/
def View.join (a b : View) : View := a ++ b.filter (fun x => !a.contains x)

/-- Every listed event is in the view. -/
def View.hasAll (v : View) (es : List Nat) : Bool := es.all v.contains

/-- A write of an atomic location. `view`: the coherence view released with it. `hb`: the
events that happen before a task that acquires it. `glued`: an RMW that read it sits right
after it. -/
structure Msg (α : Type) where
  val : α
  id : Nat
  view : View
  glued : Bool
  hb : View
  deriving DecidableEq, Repr

/-- An atomic location once created. -/
structure Loc (α : Type) where
  hist : List (Msg α)
  sc : Bool
  na : Nat
  naReads : List Nat
  aReads : List Nat
  deriving DecidableEq, Repr

/-- An allocation of plain memory, raced as one unit. -/
structure Plain where
  live : Bool
  last : Nat
  reads : List Nat
  deriving DecidableEq, Repr

/-- What a task knows. `cur`, `acq`, `rel` serve coherence. `hb`, `acqHb`, `relHb` are
their happens-before parts, which every race check reads. -/
structure TView where
  cur : View
  acq : View
  rel : View
  hb : View
  acqHb : View
  relHb : View
  deriving DecidableEq, Repr

/-- The view of a task that has seen nothing. -/
def TView.empty : TView := ⟨[], [], [], [], [], []⟩

/-- Atomic locations and allocations by index, `none` before creation, and the next event id. -/
structure Mem (α : Type) where
  locs : List (Option (Loc α))
  plains : List (Option Plain)
  next : Nat
  deriving DecidableEq, Repr

/-- No location, no allocation, no event yet. -/
def Mem.empty : Mem α := ⟨[], [], 0⟩

/-- One access, fence or creation. -/
inductive Op (α : Type) where
  | load (x : Nat) (o : Ord)
  | store (x : Nat) (v : α) (o : Ord)
  | rmw (x : Nat) (f : α → α) (o : Ord)
  | cas (x : Nat) (expected new : α) (success failure : Ord)
  | fence (o : Ord)
  | create (x : Nat) (v : α) (sc : Bool)
  | naRead (x : Nat)
  | naWrite (x : Nat) (v : α)
  | alloc (p : Nat)
  | read (p : Nat)
  | write (p : Nat)
  | free (p : Nat)

/-- The answer of an access: a race or another undefined access, or the value read (if any),
the new view and the new memory. -/
inductive Out (α : Type) where
  | ub
  | ok (r : Option α) (t : TView) (m : Mem α)
  deriving DecidableEq, Repr

variable {α : Type}

/-- One more than the index of the last message whose id is in cur, or 0 if none is. -/
def seenUpTo (cur : View) : List (Msg α) → Nat
  | [] => 0
  | m :: rest =>
    let r := seenUpTo cur rest
    if r > 0 then r + 1 else if cur.contains m.id then 1 else 0

/-- The message at an index is glued. -/
def gluedAt (h : List (Msg α)) (i : Nat) : Bool := (h[i]?.map (·.glued)).getD false

/-- Indexes a load may read: the last message in cur and every later one. SeqCst mode: the
last message only. -/
def readable (l : Loc α) (cur : View) : List Nat :=
  if l.sc then [l.hist.length - 1] else
    let s := seenUpTo cur l.hist - 1
    List.range' s (l.hist.length - s)

/-- Positions where a store may insert: after every message in cur, never right after a glued
one. SeqCst mode: the end. -/
def slots (l : Loc α) (cur : View) : List Nat :=
  if l.sc then [l.hist.length] else
    let s := seenUpTo cur l.hist
    (List.range' s (l.hist.length + 1 - s)).filter fun p => p == 0 || !gluedAt l.hist (p - 1)

/-- Inserts a message at a position. -/
def insertAt (h : List (Msg α)) (p : Nat) (m : Msg α) : List (Msg α) :=
  h.take p ++ [m] ++ h.drop p

/-- Marks the message at an index as glued. -/
def glue (h : List (Msg α)) (i : Nat) : List (Msg α) :=
  h.modify i fun m => { m with glued := true }

/-- The location exists. -/
def Mem.loc (m : Mem α) (x : Nat) : Option (Loc α) := (m.locs[x]?).getD none

/-- The allocation exists. -/
def Mem.plain (m : Mem α) (p : Nat) : Option Plain := (m.plains[p]?).getD none

/-- An atomic access with ordering o is undefined: its ordering does not fit the mode, or the
creation or last non-atomic write does not happen before it. -/
def badAccess (l : Loc α) (t : TView) (o : Ord) : Bool :=
  (o == .sc) != l.sc || !t.hb.contains l.na

/-- The choices of an operation: message indexes for loads, RMWs and compare-exchanges, slots
for stores. An operation without a choice has the single choice 0. -/
def Op.options [DecidableEq α] (m : Mem α) (t : TView) : Op α → List Nat
  | .load x _ => ((m.loc x).map fun l => readable l t.cur).getD [0]
  | .store x _ _ => ((m.loc x).map fun l => slots l t.cur).getD [0]
  | .rmw x _ _ =>
    ((m.loc x).map fun l => (readable l t.cur).filter fun i => !gluedAt l.hist i).getD [0]
  | .cas x a _ _ _ =>
    ((m.loc x).map fun l => (readable l t.cur).filter fun i =>
      !gluedAt l.hist i || (l.hist[i]?.map (·.val)) != some a).getD [0]
  | _ => [0]

/-- A load with view t reads message i: the new view. The message id enters cur only. -/
def loadView (t : TView) (o : Ord) (msg : Msg α) (e : Nat) : TView :=
  let cur := t.cur.join [msg.id, e]
  let hb := t.hb.join [e]
  if o.isAcq then { t with cur := cur.join msg.view, hb := hb.join msg.hb }
  else
    { t with cur := cur, acq := t.acq.join msg.view, hb := hb, acqHb := t.acqHb.join msg.hb }

/-- The task view after an own event e that reads no message: e enters cur and hb. -/
def TView.add (t : TView) (e : Nat) : TView :=
  { t with cur := t.cur.join [e], hb := t.hb.join [e] }

/-- An RMW of location x, read index i, new value v: the answer. -/
def rmwAt (m : Mem α) (t : TView) (x : Nat) (l : Loc α) (o : Ord) (i : Nat) (f : α → α) :
    Out α :=
  match l.hist[i]? with
  | none => .ub
  | some msg =>
    if badAccess l t o || !t.hb.hasAll l.naReads || msg.glued then .ub else
      let e := m.next
      let mv := ((if o.isRel then t.cur else t.rel).join [e]).join msg.view
      let mh := (if o.isRel then t.hb.join [e] else t.relHb).join msg.hb
      let h := insertAt (glue l.hist i) (i + 1) ⟨f msg.val, e, mv, false, mh⟩
      .ok (some msg.val) (loadView t o msg e)
        { m with locs := m.locs.set x (some { l with hist := h, aReads := l.aReads ++ [e] }),
                 next := e + 1 }

/-- One operation with the choice at index i of its options. -/
def Op.stepAt [DecidableEq α] (m : Mem α) (t : TView) : Op α → Nat → Out α
  | .load x o, i => match m.loc x with
    | none => .ub
    | some l => match l.hist[i]? with
      | none => .ub
      | some msg =>
        if badAccess l t o then .ub else
          let e := m.next
          .ok (some msg.val) (loadView t o msg e)
            { m with locs := m.locs.set x (some { l with aReads := l.aReads ++ [e] }),
                     next := e + 1 }
  | .store x v o, p => match m.loc x with
    | none => .ub
    | some l =>
      if badAccess l t o || !t.hb.hasAll l.naReads || p > l.hist.length then .ub else
        let e := m.next
        let mv := (if o.isRel then t.cur else t.rel).join [e]
        let mh := if o.isRel then t.hb.join [e] else t.relHb
        .ok none (t.add e)
          { m with
            locs := m.locs.set x
              (some { l with hist := insertAt l.hist p ⟨v, e, mv, false, mh⟩ }),
            next := e + 1 }
  | .rmw x f o, i => match m.loc x with
    | none => .ub
    | some l => rmwAt m t x l o i f
  | .cas x a b os of, i => match m.loc x with
    | none => .ub
    | some l => match l.hist[i]? with
      | none => .ub
      | some msg =>
        if msg.val = a then rmwAt m t x l os i (fun _ => b) else
          if badAccess l t of then .ub else
            let e := m.next
            .ok (some msg.val) (loadView t of msg e)
              { m with locs := m.locs.set x (some { l with aReads := l.aReads ++ [e] }),
                       next := e + 1 }
  | .fence o, _ => match o with
    | .sc => .ub
    | .rlx => .ok none t m
    | .acq => .ok none { t with cur := t.cur.join t.acq, hb := t.hb.join t.acqHb } m
    | .rel => .ok none { t with rel := t.cur, relHb := t.hb } m
    | .acqRel =>
      let cur := t.cur.join t.acq
      let hb := t.hb.join t.acqHb
      .ok none { t with cur := cur, rel := cur, hb := hb, relHb := hb } m
  | .create x v sc, _ =>
    if x < m.locs.length && (m.loc x).isNone then
      let e := m.next
      let l : Loc α := ⟨[⟨v, e, t.cur.join [e], false, []⟩], sc, e, [], []⟩
      .ok none (t.add e) { m with locs := m.locs.set x (some l), next := e + 1 }
    else .ub
  | .naRead x, _ => match m.loc x with
    | none => .ub
    | some l => match l.hist.getLast? with
      | none => .ub
      | some msg =>
        if !t.hb.hasAll (l.hist.map (·.id)) then .ub else
          let e := m.next
          .ok (some msg.val) (t.add e)
            { m with locs := m.locs.set x (some { l with naReads := l.naReads ++ [e] }),
                     next := e + 1 }
  | .naWrite x v, _ => match m.loc x with
    | none => .ub
    | some l =>
      if !t.hb.hasAll (l.hist.map (·.id) ++ l.naReads ++ l.aReads) then .ub else
        let e := m.next
        let l' : Loc α := ⟨l.hist ++ [⟨v, e, t.cur.join [e], false, []⟩], l.sc, e, [], []⟩
        .ok none (t.add e) { m with locs := m.locs.set x (some l'), next := e + 1 }
  | .alloc p, _ =>
    if p < m.plains.length && (m.plain p).isNone then
      let e := m.next
      .ok none (t.add e) { m with plains := m.plains.set p (some ⟨true, e, []⟩), next := e + 1 }
    else .ub
  | .read p, _ => match m.plain p with
    | none => .ub
    | some c =>
      if !c.live || !t.hb.contains c.last then .ub else
        let e := m.next
        .ok none (t.add e)
          { m with plains := m.plains.set p (some { c with reads := c.reads ++ [e] }),
                   next := e + 1 }
  | .write p, _ => match m.plain p with
    | none => .ub
    | some c =>
      if !c.live || !t.hb.hasAll (c.last :: c.reads) then .ub else
        let e := m.next
        .ok none (t.add e)
          { m with plains := m.plains.set p (some ⟨true, e, []⟩), next := e + 1 }
  | .free p, _ => match m.plain p with
    | none => .ub
    | some c =>
      if !c.live || !t.hb.hasAll (c.last :: c.reads) then .ub else
        let e := m.next
        .ok none (t.add e)
          { m with plains := m.plains.set p (some ⟨false, e, []⟩), next := e + 1 }

/-- One operation with the choice k drawn by the oracle: choice k modulo the number of
options. -/
def Op.step [DecidableEq α] (m : Mem α) (t : TView) (op : Op α) (k : Nat) : Out α :=
  let os := op.options m t
  op.stepAt m t ((os[k % os.length]?).getD 0)

/-! ## Task views by path

A task is named by its path: the sides it took at each fork above it. The world keeps one view
per path. A fork copies the parent's `cur` and `hb` into each child. A join adds the `cur` and
`hb` of the children that finished and synchronize with the parent. `acq` and `rel` (and their
hb parts) do not cross a fork or a join: C++20 fences synchronize only through accesses
sequenced before or after them in one thread ([atomics.fences]).
-/

/-- The views of tasks, by path. An absent path has the empty view. -/
abbrev Views := List (List Bool × TView)

/-- The view of a path. -/
def Views.get (vs : Views) (p : List Bool) : TView :=
  ((vs.find? (·.1 == p)).map (·.2)).getD TView.empty

/-- Replaces the view of a path. The new entry shadows the old one. -/
def Views.set (vs : Views) (p : List Bool) (t : TView) : Views := (p, t) :: vs

/-- The view a child starts with: the parent's `cur` and `hb` only. -/
def TView.forked (t : TView) : TView := ⟨t.cur, [], [], t.hb, [], []⟩

/-- A fork at path p: both children start with a copy of the parent's cur and hb. -/
def Views.fork (vs : Views) (p : List Bool) : Views :=
  (vs.set (p ++ [false]) (vs.get p).forked).set (p ++ [true]) (vs.get p).forked

/-- A join at path p: the parent's cur and hb gain those of each side that synchronizes. -/
def Views.join (vs : Views) (p : List Bool) (l r : Bool) : Views :=
  let t := vs.get p
  let lt := vs.get (p ++ [false])
  let rt := vs.get (p ++ [true])
  let c := if l then t.cur.join lt.cur else t.cur
  let c := if r then c.join rt.cur else c
  let h := if l then t.hb.join lt.hb else t.hb
  let h := if r then h.join rt.hb else h
  vs.set p { t with cur := c, hb := h }

theorem Views.get_set_self (vs : Views) (p : List Bool) (t : TView) : (vs.set p t).get p = t := by
  simp [Views.get, Views.set]

theorem Views.get_set_ne (vs : Views) {p q : List Bool} (t : TView) (h : q ≠ p) :
    (vs.set p t).get q = vs.get q := by
  have hb : (p == q) = false := by simpa [beq_iff_eq] using Ne.symm h
  simp [Views.get, Views.set, hb]

theorem child_ne (p : List Bool) (b : Bool) : p ++ [b] ≠ p := by
  intro h
  have := congrArg List.length h
  simp at this

/-- A child starts with the parent's cur and hb, nothing else. -/
theorem Views.fork_child (vs : Views) (p : List Bool) (b : Bool) :
    (vs.fork p).get (p ++ [b]) = (vs.get p).forked := by
  cases b with
  | true => exact Views.get_set_self _ _ _
  | false =>
    rw [Views.fork, Views.get_set_ne _ _ (by simp), Views.get_set_self]

/-- A fork leaves the parent's view as it was. -/
theorem Views.fork_parent (vs : Views) (p : List Bool) : (vs.fork p).get p = vs.get p := by
  rw [Views.fork, Views.get_set_ne _ _ (child_ne p true).symm,
    Views.get_set_ne _ _ (child_ne p false).symm]

/-- A later step of the parent leaves a child's view as it was: a child never sees the
parent's events after the fork unless they synchronize. -/
theorem Views.set_parent_child (vs : Views) (p : List Bool) (t : TView) (b : Bool) :
    (vs.set p t).get (p ++ [b]) = vs.get (p ++ [b]) :=
  Views.get_set_ne _ _ (child_ne p b)

end Commonware.Weak
