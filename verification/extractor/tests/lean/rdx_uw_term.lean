/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it) and
whether a panic ended the run. -/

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
    match logRun ((body c).tree 400) w0 with
    | some (p, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (p, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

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

-- Rust: a closure that owns a clone, called with an Option made by a call: new drops the
-- Option and the clone (2), the caller the last Arc (1): 21. The assertion of new fails: P 21,
-- and the unwind edge of call_once does not drop the closure again.
example : logOf (fun c => do let _ ← rdx_uw_term.f c (8 : U64); pure ()) =
    some (false, 21) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_term.f c (7 : U64); pure ()) =
    some (true, 21) := by rfl
-- Rust: a clone moved into the call whose future is awaited. Dropped after the first poll: 1.
-- Awaited: 21. start fails, or its future fails when polled: P 21 both.
example : cancelled (fun c => rdx_uw_term.f_await c (8 : U64) false M.yield) =
    some (false, 1) := by rfl
example : finished (fun c => rdx_uw_term.f_await c (8 : U64) false M.yield) =
    some (false, 21) := by rfl
example : cancelled (fun c => rdx_uw_term.f_await c (7 : U64) false M.yield) =
    some (false, 1) := by rfl
example : finished (fun c => rdx_uw_term.f_await c (7 : U64) false M.yield) =
    some (true, 21) := by rfl
example : cancelled (fun c => rdx_uw_term.f_await c (8 : U64) true M.yield) =
    some (false, 1) := by rfl
example : finished (fun c => rdx_uw_term.f_await c (8 : U64) true M.yield) =
    some (true, 21) := by rfl
-- Rust: a method called through a reference, given a clone: 21 and P 21.
example : logOf (fun c => do let _ ← rdx_uw_term.f_ref c false; pure ()) =
    some (false, 21) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_term.f_ref c true; pure ()) =
    some (true, 21) := by rfl
-- Rust: a value moved on one branch only. Kept: 4. Moved: 24. Moved into a call that fails:
-- P 24, the value dropped once, by eat.
example : logOf (fun c => do let _ ← rdx_uw_term.f_cond c false false; pure ()) =
    some (false, 4) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_term.f_cond c true false; pure ()) =
    some (false, 24) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_term.f_cond c true true; pure ()) =
    some (true, 24) := by rfl
-- Rust: a value moved in each turn of a loop and made again by a call: 242553. eat fails in
-- the second turn: P 24253. make fails in the first turn, after eat took the value: P 243.
example : logOf (fun c => do let _ ← rdx_uw_term.f_loop c (9 : Usize) (9 : Usize); pure ()) =
    some (false, 242553) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_term.f_loop c (1 : Usize) (9 : Usize); pure ()) =
    some (true, 24253) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_term.f_loop c (9 : Usize) (0 : Usize); pure ()) =
    some (true, 243) := by rfl
