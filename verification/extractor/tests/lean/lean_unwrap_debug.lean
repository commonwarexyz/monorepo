
-- The counter of the E's of the input at the panic of a run, or at its return: Debug adds 1,
-- a drop 10, as the Rust program counts them.

/-- The world where a tree panics, when it gets there without stopping. -/
def worldAtPanic {α : Type} : Commonware.Prog α → World → Option World
  | .panic, w => some w
  | .mark _ p, w => worldAtPanic p w
  | .op e k, w =>
    match w.exec e with
    | .next r w' => worldAtPanic (k r) w'
    | _ => none
  | _, _ => none

/-- The count after `f` of an E over a new counter panicked. -/
def countAtPanic (f : lean_unwrap_debug.E → M U8) : Option Nat :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 5 (World.init []) with
  | .ok c w0 =>
    match worldAtPanic ((f ⟨c⟩).tree 30) w0 with
    | some w1 =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 5 w1 with
      | .ok v _ => some v.val.toNat
      | _ => none
    | none => none
  | _ => none

-- Err(e).unwrap(): Debug of e, then its drop, then the panic.
example : countAtPanic (fun e => lean_unwrap_debug.unwrap_of (.Err e)) = some 11 := by rfl

-- Err(e).expect("m"): the same.
example : countAtPanic (fun e => lean_unwrap_debug.expect_of (.Err e)) = some 11 := by rfl

-- Ok(e).unwrap_err(): Debug of the Ok value, then its drop, then the panic.
example : countAtPanic (fun e => lean_unwrap_debug.unwrap_err_of (.Ok e)) = some 11 := by rfl

-- A Debug that never returns: unwrap never returns, at every fuel.
example : (lean_unwrap_debug.unwrap_spin (.Err ⟨⟩)).run 30 (World.init []) = .div := by rfl
