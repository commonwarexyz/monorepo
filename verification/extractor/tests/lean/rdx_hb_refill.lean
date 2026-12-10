
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it) after
its future is dropped before its first poll, polled once and dropped (cancel), or awaited to
its end, and whether a panic ended the run. -/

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

/-- The future dropped before its first poll. -/
def unpolled {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) :
    Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    M.cancel fut

/-- The future polled once, then dropped. -/
def cancelled {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) :
    Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    let (_, rest) ← M.pollOnce fut
    M.cancel rest

/-- The future awaited to its end. -/
def finished {α : Type} (mk : core.sync.atomic.Atomic Usize → M (Future α)) :
    Option (Bool × Nat) :=
  logOf fun c => do
    let fut ← mk c
    let _ ← Future.await fut
    pure ()

-- Rust: the old value logs and panics in its drop, rustc's cleanup moves the new value in, the
-- poll's own locals drop, then the awaiting frame drops the future with the new value, then its
-- own locals. Nested: P 13259 (the old a, then the new a, b, c, x). Opt: P 1329 (the old a, the
-- new a, b, x). Two: P 153249 (the first old value quietly, the second old value panics, then a,
-- b, the new c, x). Outer: P 13259 (the inner old a, the inner new a, the inner b, c, x).
-- WithLocal: P 16329 (the old a, then the poll's local d, then the new a, b, x). A cancel after
-- the first poll is the same: that poll panics.
example : cancelled (fun c => rdx_hb_refill.f c) = some (true, 13259) := by rfl
example : cancelled (fun c => rdx_hb_refill.g c) = some (true, 1329) := by rfl
example : cancelled (fun c => rdx_hb_refill.h c) = some (true, 153249) := by rfl
example : cancelled (fun c => rdx_hb_refill.k c) = some (true, 13259) := by rfl
example : cancelled (fun c => rdx_hb_refill.m c) = some (true, 16329) := by rfl
example : finished (fun c => rdx_hb_refill.f c) = some (true, 13259) := by rfl
example : finished (fun c => rdx_hb_refill.g c) = some (true, 1329) := by rfl
example : finished (fun c => rdx_hb_refill.h c) = some (true, 153249) := by rfl
example : finished (fun c => rdx_hb_refill.k c) = some (true, 13259) := by rfl
example : finished (fun c => rdx_hb_refill.m c) = some (true, 16329) := by rfl
