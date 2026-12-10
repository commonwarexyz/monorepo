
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

-- Rust: cancel 2, 21, 2, 21 and end 2, 21, 32, 321 for n = 0 .. 3; g: 2, 21, 32, 321.
example : cancelled (fun c => rd_flagloop.f c (0 : U32) M.yield) = some (false, 2) := by rfl
example : cancelled (fun c => rd_flagloop.f c (1 : U32) M.yield) = some (false, 21) := by rfl
example : cancelled (fun c => rd_flagloop.f c (2 : U32) M.yield) = some (false, 2) := by rfl
example : cancelled (fun c => rd_flagloop.f c (3 : U32) M.yield) = some (false, 21) := by rfl
example : finished (fun c => rd_flagloop.f c (0 : U32) M.yield) = some (false, 2) := by rfl
example : finished (fun c => rd_flagloop.f c (1 : U32) M.yield) = some (false, 21) := by rfl
example : finished (fun c => rd_flagloop.f c (2 : U32) M.yield) = some (false, 32) := by rfl
example : finished (fun c => rd_flagloop.f c (3 : U32) M.yield) = some (false, 321) := by rfl
example : logOf (fun c => rd_flagloop.g c (0 : U32)) = some (false, 2) := by rfl
example : logOf (fun c => rd_flagloop.g c (1 : U32)) = some (false, 21) := by rfl
example : logOf (fun c => rd_flagloop.g c (2 : U32)) = some (false, 32) := by rfl
example : logOf (fun c => rd_flagloop.g c (3 : U32)) = some (false, 321) := by rfl
