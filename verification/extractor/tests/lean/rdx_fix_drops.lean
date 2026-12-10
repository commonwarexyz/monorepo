
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it), and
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
    match logRun ((body c).tree 80) w0 with
    | some (p, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (p, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: a panic at depth at unwinds through the frames of the calls above it, innermost first,
-- each dropping its own value.
example : logOf (fun c => rdx_fix_drops.f c (0 : Usize)) = some (true, 1239) := by rfl
example : logOf (fun c => rdx_fix_drops.f c (1 : Usize)) = some (true, 239) := by rfl
example : logOf (fun c => rdx_fix_drops.f c (2 : Usize)) = some (true, 39) := by rfl
-- Rust: no panic. The drop between the two nested calls runs after the first returned.
example : logOf (fun c => rdx_fix_drops.f c (9 : Usize)) = some (false, 12173121779) := by rfl
-- Rust: each level drops the value it was given when it returns, innermost first.
example : logOf (fun c => rdx_fix_drops.g c) = some (false, 2341) := by rfl
