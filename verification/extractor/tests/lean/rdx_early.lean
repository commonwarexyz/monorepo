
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

-- Rust: fail=false: cancel 21, end 21. fail=true: cancel 1, end 1. h: unpolled 9, cancel 59,
-- end 95.
example : cancelled (fun c => rdx_early.f c false M.yield) = some (false, 21) := by rfl
example : finished (fun c => rdx_early.f c false M.yield) = some (false, 21) := by rfl
example : cancelled (fun c => rdx_early.f c true M.yield) = some (false, 1) := by rfl
example : finished (fun c => rdx_early.f c true M.yield) = some (false, 1) := by rfl
/-- The value that h takes. -/
def d9 (c : core.sync.atomic.Atomic Usize) : rdx_early.D := { log := c, id := (9 : Usize) }

example : unpolled (fun c => rdx_early.h c (d9 c) M.yield) = some (false, 9) := by rfl
example : cancelled (fun c => rdx_early.h c (d9 c) M.yield) = some (false, 59) := by rfl
example : finished (fun c => rdx_early.h c (d9 c) M.yield) = some (false, 95) := by rfl
