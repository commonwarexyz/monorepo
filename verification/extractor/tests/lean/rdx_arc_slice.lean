
/-! ## The logs of the Rust program

Each destructor of the program appends the id of its value to one atomic counter, and each
clone appends 7 (the log v becomes 10 v + d). A clone has the id plus 3. The checks below state
the log of the Rust program (tests/droplogs runs it) after each run, and whether a panic ended
it. -/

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
    match logRun ((body c).tree 200) w0 with
    | some (p, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (p, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust, Arc: boom=0 777456123 (three clones in order, the Arc drops them, then the vector its
-- values), boom=1 P 7123 (the first clone panics: no clone made, the vector drops), boom=2
-- P 774123 (the second clone panics: the first clone drops, then the vector), boom=3 P 77745123.
example : logOf (fun c => rdx_arc_slice.f c 0) = some (false, 777456123) := by rfl
example : logOf (fun c => rdx_arc_slice.f c 1) = some (true, 7123) := by rfl
example : logOf (fun c => rdx_arc_slice.f c 2) = some (true, 774123) := by rfl
example : logOf (fun c => rdx_arc_slice.f c 3) = some (true, 77745123) := by rfl
-- Rust, through the generic function and through Into: the logs of f.
example : logOf (fun c => rdx_arc_slice.k c 0) = some (false, 777456123) := by rfl
example : logOf (fun c => rdx_arc_slice.k c 2) = some (true, 774123) := by rfl
example : logOf (fun c => rdx_arc_slice.i c 0) = some (false, 777456123) := by rfl
example : logOf (fun c => rdx_arc_slice.i c 3) = some (true, 77745123) := by rfl
-- Rust, a second handle of the Arc: boom=0 777123456 (it keeps the clones while the vector
-- drops), boom=2 P 774123.
example : logOf (fun c => rdx_arc_slice.g c 0) = some (false, 777123456) := by rfl
example : logOf (fun c => rdx_arc_slice.g c 2) = some (true, 774123) := by rfl
