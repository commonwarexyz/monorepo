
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

-- Rust: the key (1), then the caller's vector with the value the closure pushed (2, 3): P 123.
example : logOf (fun c => rdx_uw_fnst.f c) = some (true, 123) := by rfl
-- Rust: the closure drops the value it took (2), then the key (1). The slot is empty: P 21.
example : logOf (fun c => rdx_uw_fnst.p_take c) = some (true, 21) := by rfl
-- Rust: the closure's own guard (4), then the key (1): P 41.
example : logOf (fun c => do let _ ← rdx_uw_fnst.p_guard c; pure ()) = some (true, 41) := by rfl
-- Rust: called once, the closure uses itself up and drops its guard in the call (4), then the
-- key (1): P 41.
example : logOf (fun c => rdx_uw_fnst.p_once c) = some (true, 41) := by rfl
-- Rust: the inner closure's guard (5), fill's key (1), the outer key (6), then the vector with
-- the pushed value (2, 3): P 51623.
example : logOf (fun c => rdx_uw_fnst.p_nested c) = some (true, 51623) := by rfl

/-! A caller that is not extracted gives fill any callable. Each one below is the Lean value of
the Rust closure that tests/droplogs gives fill: its state is what it owns, its call runs the
drops lent to it on its state where it panics, and its drop drops its state. -/

/-- The destructor of D. -/
def dropD (d : rdx_uw_fnst.D) : M Unit :=
  (letI : core.marker.Destruct rdx_uw_fnst.D := rdx_uw_fnst.D.instDestruct; core.mem.drop_glue) d

/-- The callable of fill that the caller makes with the log. -/
abbrev Maker (S : Type) :=
  core.sync.atomic.Atomic Usize → Commonware.Std.FnSt S (S → Unit → M (rdx_uw_fnst.D × S))

/-- The log of fill with the callable g. -/
def fillLog {S : Type} (g : Maker S) : Option (Bool × Nat) :=
  logOf fun c => do
    let _ ← rdx_uw_fnst.fill c (g c)
    pure ()

-- Rust: move || { v.push(D 3); panic!() } that owns v = [D 2]: the key (1), then the closure
-- with 2 and 3 in its vector: P 123.
example : fillLog (fun c =>
    ⟨fun lent s _ => M.unwinding (lent.map (· (s ++ [⟨c, 3⟩]))) M.panic, [⟨c, 2⟩],
      fun s => s.forM dropD⟩) = some (true, 123) := by rfl
-- Rust: move || { let _d = slot.take(); panic!() } that owns slot = Some(D 2): the closure
-- drops what it took (2), then the key (1), then itself with an empty slot: P 21.
example : fillLog (fun c => ⟨fun lent s _ =>
      M.unwinding ((match s with | some d => dropD d | none => pure ()) :: lent.map (· none))
        M.panic,
    some ⟨c, 2⟩, fun s => match s with | some d => dropD d | none => pure ()⟩) =
    some (true, 21) := by rfl
-- Rust: move || { let _r = &g; panic!() } that owns g = D 4, given as FnMut: the key (1), then
-- the closure and its guard (4): P 14. Given as FnOnce (p_once), the guard drops first.
example : fillLog (fun c => ⟨fun lent s _ => M.unwinding (lent.map (· s)) M.panic, ⟨c, 4⟩,
    dropD⟩) = some (true, 14) := by rfl
