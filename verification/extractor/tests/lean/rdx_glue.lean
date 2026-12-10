
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it) after the
drop of each value, and whether a panic ended the run. -/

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

-- Rust: k=0 123. Each part of a value drops with a call of its own: after a part panics, the
-- later parts still drop, then the panic goes on: k=1 (a struct) P 123, k=2 (a tuple struct)
-- P 123, k=3 (an enum) P 123, k=4 (the inner struct drops its b, then the outer its y) P 123,
-- k=5 (the drop method logs 9 and panics, then the fields drop) P 912, k=6 P 1.
example : logOf (fun c => rdx_glue.f c 0) = some (false, 123) := by rfl
example : logOf (fun c => rdx_glue.f c 1) = some (true, 123) := by rfl
example : logOf (fun c => rdx_glue.f c 2) = some (true, 123) := by rfl
example : logOf (fun c => rdx_glue.f c 3) = some (true, 123) := by rfl
example : logOf (fun c => rdx_glue.f c 4) = some (true, 123) := by rfl
example : logOf (fun c => rdx_glue.f c 5) = some (true, 912) := by rfl
example : logOf (fun c => rdx_glue.f c 6) = some (true, 1) := by rfl
