
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it) after
its future is dropped before its first poll, polled once and dropped (cancel), or awaited to
its end, and whether a panic ended the run. -/

/-- The world a program ends in, and whether a panic ended it. -/
def logRun {α : Type} : Commonware.Prog α → World → Option (Bool × World)
  | .ret _, w => some (false, w)
  | .panic, w => some (true, w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => logRun (k r) w'
    | _ => none
  | .mark _ p, w => logRun p w
  | _, _ => none

/-- Whether a panic ended body, and the log it leaves. -/
def logOf (body : core.sync.atomic.Atomic Usize → M Unit) : Option (Bool × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok c w0 =>
    match logRun ((body c).tree 80) w0 with
    | some (p, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (p, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: P 9213. The for loop assigns 3 to last, which drops 9. Then next pops 2 and panics: its
-- drop of 2, then the loop's iterator as next left it (1), then last (3).
example : logOf (fun c => rdx_uw_iter2.f c) = some (true, 9213) := by rfl

-- Rust: P 251234. Rev asks next_back, which pops 5, then 2 and panics: its drop of 2, then a (5),
-- then the Rev as next_back left it: back (1, 2, 3), then front (4).
example : logOf (fun c => rdx_uw_iter2.g c) = some (true, 251234) := by rfl

-- Rust: P 251234. next_back called directly: the same drops.
example : logOf (fun c => rdx_uw_iter2.h c) = some (true, 251234) := by rfl

-- Rust: P 2314. The outer next asks the inner next, which pops 2 and panics: its drop of 2, then a
-- (3), then the outer iterator as the inner left it: the inner (1), then the tag (4).
example : logOf (fun c => rdx_uw_iter2.k c) = some (true, 2314) := by rfl
