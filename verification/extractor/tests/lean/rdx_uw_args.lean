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
    match logRun ((body c).tree 200) w0 with
    | some (p, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (p, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: the last Arc given, both assertions hold: 21 (the Option, then the Arc and its content).
example : logOf (fun c => do let _ ← rdx_uw_args.f c (8 : U64) true; pure ()) =
    some (false, 21) := by rfl
-- Rust: the first assertion fails: P 21. The unwind of new drops the Option, then the last
-- Arc, whose content's destructor runs before the panic leaves new.
example : logOf (fun c => do let _ ← rdx_uw_args.f c (7 : U64) true; pure ()) =
    some (true, 21) := by rfl
-- Rust: the assertion on the Option fails: P 21, the same drops.
example : logOf (fun c => do let _ ← rdx_uw_args.f c (8 : U64) false; pure ()) =
    some (true, 21) := by rfl
-- Rust: the caller keeps the Arc: new drops the Option and a clone (2), the caller its value
-- (3) and the last Arc (1).
example : logOf (fun c => do let _ ← rdx_uw_args.g c (8 : U64); pure ()) =
    some (false, 231) := by rfl
-- Rust: P 231, the same drops through the unwind of new, then of the caller.
example : logOf (fun c => do let _ ← rdx_uw_args.g c (7 : U64); pure ()) =
    some (true, 231) := by rfl
-- Rust: as g. The call between the clone and new holds the clone on its unwind edge, and the
-- unwind edge of new does not drop it again.
example : logOf (fun c => do let _ ← rdx_uw_args.h c (8 : U64); pure ()) =
    some (false, 231) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_args.h c (7 : U64); pure ()) =
    some (true, 231) := by rfl
-- Rust: two operands made before a last call, both moved into new: 231 and P 231.
example : logOf (fun c => do let _ ← rdx_uw_args.h2 c (8 : U64); pure ()) =
    some (false, 231) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_args.h2 c (7 : U64); pure ()) =
    some (true, 231) := by rfl
-- Rust: a named clone moved into new after a call: 21 and P 21.
example : logOf (fun c => do let _ ← rdx_uw_args.h3 c (8 : U64); pure ()) =
    some (false, 21) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_args.h3 c (7 : U64); pure ()) =
    some (true, 21) := by rfl
-- Rust: a clone moved in each turn of a loop: 221 and P 221.
example : logOf (fun c => do let _ ← rdx_uw_args.h4 c (8 : U64); pure ()) =
    some (false, 221) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_args.h4 c (7 : U64); pure ()) =
    some (true, 221) := by rfl
-- Rust: a value made by a call and moved into a method that takes self: 243 and P 243.
example : logOf (fun c => do let _ ← rdx_uw_args.h5 c false; pure ()) =
    some (false, 243) := by rfl
example : logOf (fun c => do let _ ← rdx_uw_args.h5 c true; pure ()) =
    some (true, 243) := by rfl
-- Rust: the call between the clone and new returns: as h, 231.
example : logOf (fun c => do let _ ← rdx_uw_args.h6 c false; pure ()) =
    some (false, 231) := by rfl
-- Rust: that call panics: P 31. Its unwind edge drops the clone, which is not the last Arc,
-- then the caller drops its value (3) and the last Arc (1). Without the drop of the clone the
-- log would be P 3, with a second drop of it 13 and a release of a freed Arc.
example : logOf (fun c => do let _ ← rdx_uw_args.h6 c true; pure ()) =
    some (true, 31) := by rfl
