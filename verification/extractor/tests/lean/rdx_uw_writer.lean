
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

-- Rust: the future that borrows s changes it, then panics. Its own frame drops first (_c 3,

-- Rust: the shapes of the paged writer. sync owns the writer and awaits the flush that borrows
-- it. The flush drains the tip (1) into a local and puts it back, which drops the tip it held
-- (3). Then the writer drops (1, 2), then g (9). Dropped at the wait, the flush drops its local
-- (1), then sync the writer as the flush left it (3, 2).
example : finished (fun c => rdx_uw_writer.f c M.yield (0 : U64)) = some (false, 3129) := by rfl
example : cancelled (fun c => rdx_uw_writer.f c M.yield (0 : U64)) = some (false, 1329) := by rfl

-- The first checked step of the flush overflows before the drain: the writer drops as it was
-- (1, 2), then g.
example : finished (fun c => rdx_uw_writer.f c M.yield (18446744073709551615 : U64)) =
    some (true, 129) := by rfl
example : cancelled (fun c => rdx_uw_writer.f c M.yield (18446744073709551615 : U64)) =
    some (true, 129) := by rfl

-- The second step overflows while the drained local is live: the local drops first (1), then
-- the writer as the flush left it (3, 2), then g. A lender that dropped the writer from before
-- the call would log 1129.
example : finished (fun c => rdx_uw_writer.f c M.yield (9223372036854775808 : U64)) =
    some (true, 1329) := by rfl
example : cancelled (fun c => rdx_uw_writer.f c M.yield (9223372036854775808 : U64)) =
    some (false, 1329) := by rfl

-- seal: the flush (3), then the handle (5) is live when the size overflows: the handle drops,
-- then the writer (1, 2). Without a panic the writer drops at the end of seal and the handle
-- after it. Dropped at the wait: the local of the flush (1), then the writer (3, 2).
example : finished (fun c => rdx_uw_writer.s c M.yield (0 : U64)) = some (false, 3125) := by rfl
example : cancelled (fun c => rdx_uw_writer.s c M.yield (0 : U64)) = some (false, 132) := by rfl
example : finished (fun c => rdx_uw_writer.s c M.yield (18446744073709551615 : U64)) =
    some (true, 3512) := by rfl
example : cancelled (fun c => rdx_uw_writer.s c M.yield (18446744073709551615 : U64)) =
    some (false, 132) := by rfl

-- open: the blob handle (7) is live when the length overflows, and drops while the panic
-- unwinds. Without a panic the tip (8) drops, then the handle.
example : logOf (fun c => do let _ ← rdx_uw_writer.open_at c (1 : U64); pure ()) =
    some (false, 87) := by rfl
example : logOf (fun c => do
      let _ ← rdx_uw_writer.open_at c (18446744073709551615 : U64); pure ()) =
    some (true, 7) := by rfl

-- append_owned: the method owns the writer and a buffer (6). Without a panic the buffer drops,
-- then the caller drops the writer (1, 2). An overflow drops the buffer, then the writer.
example : finished (fun c => rdx_uw_writer.a c (0 : U64)) = some (false, 612) := by rfl
example : finished (fun c => rdx_uw_writer.a c (18446744073709551615 : U64)) =
    some (true, 612) := by rfl

-- truncate: the sync puts the drained tip back (3), then the writer drops (1, 2). A failed size
-- before the sync drops the writer as it was. A failed step after the sync drops the writer the
-- sync returned.
example : finished (fun c => rdx_uw_writer.t c M.yield (0 : U64) (0 : U64)) =
    some (false, 312) := by rfl
example : finished (fun c => rdx_uw_writer.t c M.yield (18446744073709551615 : U64) (0 : U64)) =
    some (true, 12) := by rfl
example : finished (fun c => rdx_uw_writer.t c M.yield (0 : U64) (18446744073709551615 : U64)) =
    some (true, 312) := by rfl

