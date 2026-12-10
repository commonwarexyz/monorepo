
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

-- Rust: P 342. The drop of the old part (3) of the element the body borrows through an index
-- panics, the cleanup block moves the new part (2) in, and the lender drops the array with it:
-- through a borrow of the element (f), the same across an await (g, at its end; a cancel at the
-- await drops 4 then 3, which panics: P 43), the element's field assigned directly (h), and two
-- elements borrowed in turn (k: the first replace drops 4, the second panics in 3: P 4352), the
-- same in a loop whose index the body writes once per turn (m: P 4352), and an element of an
-- array of arrays, through two indices (n: P 36728).
example : logOf (fun c => rdx_uw_index.f c) = some (true, 342) := by rfl
example : cancelled (fun c => rdx_uw_index.g c M.yield) = some (true, 43) := by rfl
example : finished (fun c => rdx_uw_index.g c M.yield) = some (true, 342) := by rfl
example : logOf (fun c => rdx_uw_index.h c) = some (true, 342) := by rfl
example : logOf (fun c => rdx_uw_index.k c) = some (true, 4352) := by rfl
example : logOf (fun c => rdx_uw_index.m c) = some (true, 4352) := by rfl
example : logOf (fun c => rdx_uw_index.n c) = some (true, 36728) := by rfl
