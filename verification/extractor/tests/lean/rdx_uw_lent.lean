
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

-- Rust: the future that borrows s changes it, then panics. Its own frame drops first (_c 3,
-- _e 6), then the lender's frame, s as the future left it (2), in the lender's order.
-- Dropped after the first poll, the lender's s holds 1.
example : cancelled (fun c => rdx_uw_lent.f c M.yield) = some (false, 31) := by rfl
example : finished (fun c => rdx_uw_lent.f c M.yield) = some (true, 132) := by rfl
example : cancelled (fun c => rdx_uw_lent.g c M.yield) = some (false, 3514) := by rfl
example : finished (fun c => rdx_uw_lent.g c M.yield) = some (true, 13524) := by rfl
example : cancelled (fun c => rdx_uw_lent.h c M.yield) = some (false, 361) := by rfl
example : finished (fun c => rdx_uw_lent.h c M.yield) = some (true, 1362) := by rfl
example : cancelled (fun c => rdx_uw_lent.k c M.yield) = some (false, 1) := by rfl
example : finished (fun c => rdx_uw_lent.k c M.yield) = some (true, 12) := by rfl
example : cancelled (fun c => rdx_uw_lent.p c M.yield true) = some (false, 431) := by rfl
example : finished (fun c => rdx_uw_lent.p c M.yield true) = some (true, 4132) := by rfl
example : cancelled (fun c => rdx_uw_lent.p c M.yield false) = some (false, 314) := by rfl
example : finished (fun c => rdx_uw_lent.p c M.yield false) = some (true, 1324) := by rfl

-- Rust: the shape of the paged writer's sync state. The method that borrows the state waits,
-- replaces Pending(1) by Dirty(3) (1 drops), then awaits x. When x panics, the lender drops the
-- state as the method left it (3), then the rest of its value (2). When the wait panics, the
-- state is still Pending(1). A lender that dropped the state from before the call would log 112.
example : cancelled (fun c => rdx_uw_lent.q c M.yield M.panic) = some (false, 12) := by rfl
example : finished (fun c => rdx_uw_lent.q c M.yield M.panic) = some (true, 132) := by rfl
example : cancelled (fun c => rdx_uw_lent.q c M.panic M.yield) = some (true, 12) := by rfl
example : finished (fun c => rdx_uw_lent.q c M.panic M.yield) = some (true, 12) := by rfl
example : cancelled (fun c => rdx_uw_lent.q c M.yield M.yield) = some (false, 12) := by rfl
example : finished (fun c => rdx_uw_lent.q c M.yield M.yield) = some (false, 132) := by rfl
