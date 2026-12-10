
/-! ## The log of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program after its future is polled once
and dropped (cancel), or awaited to its end, and whether a panic ended the run. -/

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

/-- The future polled once, then dropped. -/
def cancelled {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) : Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    let (_, rest) ← M.pollOnce fut
    M.cancel rest

/-- The future awaited to its end. -/
def finished {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) : Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    let _ ← Future.await fut
    pure ()

-- Rust: cancel P 1: the drop of the callee's Boom panics, and the drop of the future goes on
-- with x. End P 1: Boom panics at the end of the callee's body, and the callee runs the drop of
-- x it was lent at the unwind edge of that drop.
example : cancelled (fun c => rd_l7.f c M.yield) = some (true, 1) := by rfl
example : finished (fun c => rd_l7.f c M.yield) = some (true, 1) := by rfl
