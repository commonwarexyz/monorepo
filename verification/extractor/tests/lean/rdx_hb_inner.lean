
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

-- Rust: the inner poll's unwind drops what it moved out, then the outer poll's own locals, then
-- the awaiting frame drops the outer future as both polls left it, then its own locals. Top:
-- P 12569 (the inner moved a, then the inner b, the middle c, the outer e, then x). WriteFirst:
-- P 51279 (the old c at its write, the inner moved a, the inner b, the new c, x). Seq: P 31259
-- (the ready inner drops what it moved as its poll returns, then the panicking inner's moved a,
-- its b, c, x). BoxInner: P 1259 (the inner moved a, the inner b in its box, c, x). A cancel after the first poll is the same: that poll panics. Wrap: its first poll writes
-- b (the old b drops) and is pending, so a cancel drops the rest as written: 21759. Awaited to
-- its end, the second poll moves the new b out and panics: P 27159.
example : cancelled (fun c => rdx_hb_inner.f c) = some (true, 12569) := by rfl
example : cancelled (fun c => rdx_hb_inner.g c) = some (true, 51279) := by rfl
example : cancelled (fun c => rdx_hb_inner.h c) = some (true, 31259) := by rfl
example : cancelled (fun c => rdx_hb_inner.k c) = some (true, 1259) := by rfl
example : cancelled (fun c => rdx_hb_inner.m c M.yield) = some (false, 21759) := by rfl
example : finished (fun c => rdx_hb_inner.f c) = some (true, 12569) := by rfl
example : finished (fun c => rdx_hb_inner.g c) = some (true, 51279) := by rfl
example : finished (fun c => rdx_hb_inner.h c) = some (true, 31259) := by rfl
example : finished (fun c => rdx_hb_inner.k c) = some (true, 1259) := by rfl
example : finished (fun c => rdx_hb_inner.m c M.yield) = some (true, 27159) := by rfl
