
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it) at the
end of its run, and whether a panic escaped it. -/

/-- How a run ends: a return or a panic, and the world after it. -/
def builtRun {α : Type} : Commonware.Prog α → World → Option (Bool × World)
  | .ret _, w => some (false, w)
  | .panic, w => some (true, w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => builtRun (k r) w'
    | _ => none
  | .mark _ p, w => builtRun p w
  | _, _ => none

/-- Whether a panic escaped body, and the log it leaves. -/
def builtLog (body : core.sync.atomic.Atomic Usize → M Unit) : Option (Bool × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok c w0 =>
    match builtRun ((body c).tree 200) w0 with
    | some (p, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (p, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: the clones drop at the end, then the originals (123123). When the clone of 9 panics, the
-- clones made so far drop first to last, then the originals (P 1195, P 12129, P 912).
example : builtLog (fun c => rdx_built.to_vec_three c 1 2 3) = some (false, 123123) := by rfl
example : builtLog (fun c => rdx_built.to_vec_three c 1 9 5) = some (true, 1195) := by rfl
example : builtLog (fun c => rdx_built.to_vec_three c 1 2 9) = some (true, 12129) := by rfl
example : builtLog (fun c => rdx_built.to_vec_three c 9 1 2) = some (true, 912) := by rfl
-- Rust: the closure panics at index 2, and the two elements made so far drop (P 12).
example : builtLog (fun c => rdx_built.from_fn_flag c) = some (true, 12) := by rfl
