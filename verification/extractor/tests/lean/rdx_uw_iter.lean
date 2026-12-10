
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

/-- The future dropped before its first poll. -/
def unpolled {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) :
    Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    M.cancel fut

/-- The future polled once, then dropped. -/
def cancelled {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) :
    Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    let (_, rest) ← M.pollOnce fut
    M.cancel rest

/-- The future awaited to its end. -/
def finished {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) :
    Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    let _ ← Future.await fut
    pure ()

-- Rust: P 213. The closure of the Map panics at 2 and drops it, then the caller drops a (1) and
-- the Map as next left it, past 2 (3): Map::next runs the caller's drops on the advanced Map.
example : logOf (fun c => rdx_uw_iter.f c) = some (true, 213) := by rfl

-- Rust: P 231. Countdown::next pops 2 and panics: its own drop of 2, then the drops of its caller
-- (twice, generic over the iterator) on the Countdown as next left it: a (3), then the rest (1).
example : logOf (fun c => do let _ ← rdx_uw_iter.g c; pure ()) = some (true, 231) := by rfl

-- Rust: P 254. Take hands the caller's drops to the inner next: 2, then a (5), then the rest (4).
example : logOf (fun c => do let _ ← rdx_uw_iter.h c; pure ()) = some (true, 254) := by rfl

-- Rust: P 213. The predicate of the Filter panics at 2: find drops 2, then the caller drops a (1)
-- and the Filter as the search left it (3).
example : logOf (fun c => rdx_uw_iter.k c) = some (true, 213) := by rfl

-- Rust: P 213. The first iterator of the Chain ends and is dropped, the second pops 2 and panics:
-- its drop of 2, then a (1), then the Chain that holds no first iterator (3).
example : logOf (fun c => rdx_uw_iter.m c) = some (true, 213) := by rfl
