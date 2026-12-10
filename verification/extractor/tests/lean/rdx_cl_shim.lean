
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

-- Rust: c called by reference, then used up by call_once, whose shim drops d: 1, returns 2.
example : runOf rdx_cl_shim.f = some (some 2, 1) := by rfl
-- Rust: the call panics, the shim drops d, then guard_call's guard: P 13.
example : runOf rdx_cl_shim.p_unwind = some (none, 13) := by rfl
-- Rust: outer hands its Fn callable to call_once, whose shim drops d: 1, returns 1.
example : runOf rdx_cl_shim.p_forward = some (some 1, 1) := by rfl
