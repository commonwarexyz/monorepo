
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

-- Rust: put clones key 3 into key 7, stores (7, 4) and returns the entry (1, 2). The key drops
-- at the end of put (3), then the caller drops the returned entry (1, 2), the store (7, 4) and
-- the guard (9).
example : logOf (fun c => rdx_uw_meta.f c (0 : U64) (0 : U64)) = some (false, 312749) := by rfl

-- The clone of the key fails: put drops its value (4), then its key (3), then the store as put
-- left it (1, 2), then the guard.
example : logOf (fun c => rdx_uw_meta.f c (18446744073709551615 : U64) (0 : U64)) =
    some (true, 43129) := by rfl

-- The cursor step fails after the insert: put drops the previous entry (1, 2), then its key (3),
-- then the store as put left it (7, 4), then the guard. An unwind edge without the previous
-- entry would log 3749.
example : logOf (fun c => rdx_uw_meta.f c (0 : U64) (2 : U64)) = some (true, 123749) := by rfl

-- remove: the removed entry (1, 2) drops in the caller, or in remove when its checked step
-- fails. Then the guard.
example : logOf (fun c => rdx_uw_meta.remove_at c (0 : U64)) = some (false, 129) := by rfl
example : logOf (fun c => rdx_uw_meta.remove_at c (18446744073709551615 : U64)) =
    some (true, 129) := by rfl

-- empty: the blob handle (5) drops with the copy, or in empty when its checked step fails.
example : logOf (fun c => rdx_uw_meta.empty_at c (0 : U64)) = some (false, 59) := by rfl
example : logOf (fun c => rdx_uw_meta.empty_at c (18446744073709551615 : U64)) =
    some (true, 59) := by rfl
