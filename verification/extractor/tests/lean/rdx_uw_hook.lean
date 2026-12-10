
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d), and the Debug of a Loud appends 8 when it starts. The checks below state the log that
the Rust program prints at the end of its run,
and how the run ends: a return, a panic, or the abort of the process. -/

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
def unwrapOf (m : rdx_uw_hook.Mode) : Option (HookEnd × Nat) :=
  hookLog fun c => do
    let _ ← rdx_uw_hook.unwrap_case c m
    pure ()

-- Rust: the Debug runs in the hook and logs 8. A panic in it aborts before any cleanup: of the
-- Debug's own frame (Local: 5), of a function it calls (Callee: 7), of the later part of a value
-- it drops (Parts: the first part logs 3 and panics, the second never drops), of the error that
-- unwrap owns (2) and of the frame around (1).
example : unwrapOf .Plain = some (.abort, 8) := by rfl
example : unwrapOf .Local = some (.abort, 8) := by rfl
example : unwrapOf .Callee = some (.abort, 8) := by rfl
example : unwrapOf .Parts = some (.abort, 83) := by rfl
-- Rust: a Debug that returns drops its own value (6) in the hook, then the panic unwinds: the
-- error (2), then the frame (1).
example : unwrapOf .Fine = some (.panic, 8621) := by rfl
-- Rust: the same Debug outside a panic hook (format!): its unwind drops its value (5), then the
-- frame drops the Loud (2).
example : hookLog (fun c => do let _ ← rdx_uw_hook.outside c; pure ()) = some (.panic, 852) := by
  rfl
