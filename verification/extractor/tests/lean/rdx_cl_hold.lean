
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state what the Rust program returns (none when a panic ended the
run) and its log (tests/droplogs runs it). -/

/-- The world a program ends in, and its result (none when a panic ended it). -/
def resRun {α : Type} : Commonware.Prog α → World → Option (Option α × World)
  | .ret a, w => some (some a, w)
  | .panic, w => some (none, w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => resRun (k r) w'
    | _ => none
  | .mark _ p, w => resRun p w
  | _, _ => none

/-- The result of body (none when a panic ended it) and the log it leaves. -/
def runOf (body : core.sync.atomic.Atomic Usize → M Usize) : Option (Option Nat × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok c w0 =>
    match resRun ((body c).tree 80) w0 with
    | some (r, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (r.map (·.val.toNat), v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: called through the field, then e, then the struct with d: 21, returns 8.
example : runOf rdx_cl_hold.f = some (some 8, 21) := by rfl
-- Rust: taken out of the Option and called, which drops d, then e: 12, returns 1.
example : runOf rdx_cl_hold.p_option = some (some 1, 12) := by rfl
-- Rust: the Option dropped with its closure uncalled: 1, returns 0.
example : runOf rdx_cl_hold.p_option_drop = some (some 0, 1) := by rfl
