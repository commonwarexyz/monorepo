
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

-- Rust: the poll's own unwind drops what it moved out, then the awaiting frame drops the future
-- as the poll left it, then its own locals. Temp: P 5129 (the temporary logs and panics, then the
-- moved a, the b left, x). Check, Assert, Count, Unwrap: P 129 (the moved a, the b left, x).
-- A cancel after the first poll is the same: that poll panics.
example : cancelled (fun c => rdx_hb_attack.f c) = some (true, 5129) := by rfl
example : cancelled (fun c => rdx_hb_attack.g c) = some (true, 129) := by rfl
example : cancelled (fun c => rdx_hb_attack.h c) = some (true, 129) := by rfl
example : cancelled (fun c => rdx_hb_attack.k c) = some (true, 129) := by rfl
example : cancelled (fun c => rdx_hb_attack.m c) = some (true, 129) := by rfl
example : finished (fun c => rdx_hb_attack.f c) = some (true, 5129) := by rfl
example : finished (fun c => rdx_hb_attack.g c) = some (true, 129) := by rfl
example : finished (fun c => rdx_hb_attack.h c) = some (true, 129) := by rfl
example : finished (fun c => rdx_hb_attack.k c) = some (true, 129) := by rfl
example : finished (fun c => rdx_hb_attack.m c) = some (true, 129) := by rfl
