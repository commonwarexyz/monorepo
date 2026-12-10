
/-! ## The logs of the Rust program

Each destructor appends its digit to one atomic counter (the log v becomes 10 v + d); the Debug
of a Loud appends 8 when it starts, the Debug of an Inner 7. The checks state the log of the Rust
program, run on the same input, at the end of its run, and how the
run ends: a return, a panic, or the abort of the process. -/

/-- How a run ends. -/
inductive HookEnd where
  | ret
  | panic
  | abort
  deriving DecidableEq

/-- The world a program ends in, and how it ends. -/
def hookRun {α : Type} : Commonware.Prog α → World → Option (HookEnd × World)
  | .ret _, w => some (.ret, w)
  | .panic, w => some (.panic, w)
  | .abort, w => some (.abort, w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => hookRun (k r) w'
    | _ => none
  | .mark _ p, w => hookRun p w
  | _, _ => none

/-- How body ends, and the log it leaves. -/
def hookLog (body : core.sync.atomic.Atomic Usize → M Unit) : Option (HookEnd × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok c w0 =>
    match hookRun ((body c).tree 80) w0 with
    | some (e, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (e, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

/-- Err(Loud with this mode).unwrap(). -/
def unwrapOf (m : rdx_uw_hook2.Mode) : Option (HookEnd × Nat) :=
  hookLog fun c => do
    let _ ← rdx_uw_hook2.unwrap_case c m
    pure ()

/-- The Debug of a Loud with this mode outside a panic hook (format!). -/
def outsideOf (m : rdx_uw_hook2.Mode) : Option (HookEnd × Nat) :=
  hookLog fun c => do
    let _ ← rdx_uw_hook2.outside c m
    pure ()

-- Rust, in the hook: the panic aborts before any cleanup, of the nested Debug's frame (5) and of
-- the frame around it (the Inner, 4); of a value a callee was lent (6); of the frame whose drop
-- of a D (3) panicked (9); of a vector (1, 2). expect formats as unwrap.
example : unwrapOf .Nested = some (.abort, 87) := by rfl
example : unwrapOf .Lent = some (.abort, 8) := by rfl
example : unwrapOf .DropBoom = some (.abort, 83) := by rfl
example : unwrapOf .Vector = some (.abort, 8) := by rfl
example : hookLog (fun c => do let _ ← rdx_uw_hook2.expect_case c .Nested; pure ()) =
    some (.abort, 87) := by rfl
-- Rust, outside a panic hook: the same cleanups run.
example : outsideOf .Nested = some (.panic, 8754) := by rfl
example : outsideOf .Lent = some (.panic, 86) := by rfl
example : outsideOf .DropBoom = some (.panic, 839) := by rfl
example : outsideOf .Vector = some (.panic, 812) := by rfl
