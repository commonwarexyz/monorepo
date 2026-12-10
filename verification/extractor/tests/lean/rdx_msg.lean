
/-! ## The logs of the Rust program

Each Debug or Display of the program appends its digit to one atomic counter (the log v
becomes 10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it)
after the panic of each case, and whether a panic ended the run. -/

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

-- Rust: the message is formatted before the unwind starts, so each Debug and Display it runs
-- logs: k=0 (panic! of a Debug) P 1, k=1 (assert_eq!: left, then right) P 12, k=2 (assert_ne! with
-- a message: the message, then left, then right) P 311, k=3 (a generic T: Debug) P 1, k=4 (a
-- Debug that returns Err: the next argument is not formatted) P 1, k=5 (assert! of a Display) P 5,
-- k=6 (an integer only: a plain panic) P 0.
example : logOf (fun c => rdx_msg.f c 0) = some (true, 1) := by rfl
example : logOf (fun c => rdx_msg.f c 1) = some (true, 12) := by rfl
example : logOf (fun c => rdx_msg.f c 2) = some (true, 311) := by rfl
example : logOf (fun c => rdx_msg.f c 3) = some (true, 1) := by rfl
example : logOf (fun c => rdx_msg.f c 4) = some (true, 1) := by rfl
example : logOf (fun c => rdx_msg.f c 5) = some (true, 5) := by rfl
example : logOf (fun c => rdx_msg.f c 6) = some (true, 0) := by rfl
