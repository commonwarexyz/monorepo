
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

/-- The future awaited to its end. -/
def finished {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) :
    Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    let _ ← Future.await fut
    pure ()

-- Rust: P 31, and 321 at the end. The put of A is an async fn: its frame drops 3 at its panic,
-- and the unwind edge of the await in g drops nothing for the future, then 1.
example : finished (fun c => rdx_uw_rpit.f c true) = some (true, 31) := by rfl
example : finished (fun c => rdx_uw_rpit.f c false) = some (false, 321) := by rfl

-- Rust: P 41, 421. An async block.
example : finished (fun c => rdx_uw_rpit.f_block c true) = some (true, 41) := by rfl
example : finished (fun c => rdx_uw_rpit.f_block c false) = some (false, 421) := by rfl

-- Rust: P 31, 321. Two forwards to the async fn.
example : finished (fun c => rdx_uw_rpit.f_wrap c true) = some (true, 31) := by rfl
example : finished (fun c => rdx_uw_rpit.f_wrap c false) = some (false, 321) := by rfl

-- Rust: P 51, 51. The provided method.
example : finished (fun c => rdx_uw_rpit.f_default c true) = some (true, 51) := by rfl
example : finished (fun c => rdx_uw_rpit.f_default c false) = some (false, 51) := by rfl

-- Rust: P 471, 471. The provided method that awaits put at Self, over the async block: the
-- block of put drops 4, the provided method's block 7, then g's frame 1.
example : finished (fun c => rdx_uw_rpit.f_self c true) = some (true, 471) := by rfl
example : finished (fun c => rdx_uw_rpit.f_self c false) = some (false, 471) := by rfl
