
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

-- Rust: dropped uncalled at the end of maybe: 1, returns 0.
example : runOf rdx_cl_uncalled.f = some (some 0, 1) := by rfl
-- Rust: the call drops d, then e: 12, returns 1.
example : runOf rdx_cl_uncalled.p_called = some (some 1, 12) := by rfl
-- Rust: a Copy closure owns nothing: d drops at the end of p_copy: 1, returns 0.
example : runOf rdx_cl_uncalled.p_copy = some (some 0, 1) := by rfl
-- Rust: called twice by reference, dropped at the end of twice: 1, returns 2.
example : runOf rdx_cl_uncalled.p_twice = some (some 2, 1) := by rfl

/-! A caller that is not extracted gives maybe any callable, with any drop: here one that owns a
value whose drop adds 7 to the log, as tests/droplogs gives maybe `move || { let _s = s; 5 }`. -/

/-- The drop of the callable below: it adds 7 to the log. -/
def addSeven (c : core.sync.atomic.Atomic Usize) : M Unit := do
  let _ ← core.sync.atomic.Atomic_Usize.fetch_add c (7 : Usize) core.sync.atomic.Ordering.Relaxed
  pure ()

-- Dropped uncalled at the end of maybe: its drop runs. 7, returns 0.
example : runOf (fun c => rdx_cl_uncalled.maybe false ⟨fun _ => pure (5 : Usize), addSeven c⟩)
    = some (some 0, 7) := by rfl
-- Called under the FnOnce bound, which uses it up: its call drops what it owns, maybe does not
-- drop it again. 7, returns 5.
example : runOf (fun c => rdx_cl_uncalled.maybe true
      ⟨fun _ => do addSeven c; pure (5 : Usize), addSeven c⟩)
    = some (some 5, 7) := by rfl
