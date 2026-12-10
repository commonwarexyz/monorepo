
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it) and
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

-- Rust: the closure sets the value to 5 and panics: the value (5), then the guard (1): P 51.
example : logOf (fun c => do let _ ← rdx_uw_argl.f c; pure ()) = some (true, 51) := by rfl
-- Rust: the closure panics before any change: P 21.
example : logOf (fun c => do let _ ← rdx_uw_argl.p_keep c; pure ()) = some (true, 21) := by rfl
-- Rust: the closure sets the value to 7 and returns: 71.
example : logOf (fun c => do let _ ← rdx_uw_argl.p_ok c; pure ()) = some (false, 71) := by rfl
-- Rust: the closure owns a guard (4), which the call uses up first: P 451.
example : logOf (fun c => do let _ ← rdx_uw_argl.p_owned c; pure ()) = some (true, 451) := by rfl
-- Rust: reset_slot's drops where the callable of pass_on panics, then pass_on's guard: P 513.
example : logOf (fun c => do let _ ← rdx_uw_argl.p_pass c; pure ()) = some (true, 513) := by rfl
-- Rust: two values the callable changes, b (8) drops before a (6): P 86.
example : logOf (fun c => rdx_uw_argl.p_two c) = some (true, 86) := by rfl
-- Rust: the first call changes the value to 3, the second to 9 and panics: P 9.
example : logOf (fun c => rdx_uw_argl.p_twice c) = some (true, 9) := by rfl

/-! A caller that is not extracted gives reset_slot any callable. Each one below is the Lean
value of the Rust closure that tests/droplogs gives reset_slot: it runs the drops lent to it on
its argument as it is where it panics, and owns nothing, so its drop runs nothing. -/

-- Rust: |d| { d.id = 5; panic!() }: P 51.
example : logOf (fun c => do
    let _ ← rdx_uw_argl.reset_slot c (Commonware.Std.Callable.plain fun d lent =>
      M.unwinding (lent.map (· { d with id := 5 })) M.panic)
    pure ()) = some (true, 51) := by rfl
-- Rust: |d| { d.id = 7; 7 }: 71.
example : logOf (fun c => do
    let _ ← rdx_uw_argl.reset_slot c
      (Commonware.Std.Callable.plain fun d _ => pure ((7 : Usize), { d with id := 7 }))
    pure ()) = some (false, 71) := by rfl
