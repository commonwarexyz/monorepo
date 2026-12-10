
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

-- Rust: the drop method replaces a (the old 1 drops) and returns, then 7 and 2 drop: 172.
example : logOf (fun c => rdx_uw_dropwrite.f c) = some (false, 172) := by rfl
-- Rust: the drop method takes a out and panics: the taken 1 drops with its frame, then b: P 12.
example : logOf (fun c => rdx_uw_dropwrite.g c) = some (true, 12) := by rfl
-- Rust: a callee replaces b (the old 2 drops) and panics, then 1 and the new 7: P 217.
example : logOf (fun c => rdx_uw_dropwrite.h c) = some (true, 217) := by rfl
-- Rust: a method of the whole value replaces a (1 drops) and panics, then 7 and 2: P 172.
example : logOf (fun c => rdx_uw_dropwrite.k c) = some (true, 172) := by rfl
-- Rust: the old 9 of a drops and panics, the new 7 moves in, then 7 and 2 drop: P 972.
example : logOf (fun c => rdx_uw_dropwrite.m c) = some (true, 972) := by rfl
-- Rust: the part s unwinds as in h, then the part c (3) still drops: P 2173.
example : logOf (fun c => rdx_uw_dropwrite.n c) = some (true, 2173) := by rfl
-- Rust: the generic value takes a out and panics: the taken 1 drops, then b: P 12.
example : logOf (fun c => rdx_uw_dropwrite.p c) = some (true, 12) := by rfl
