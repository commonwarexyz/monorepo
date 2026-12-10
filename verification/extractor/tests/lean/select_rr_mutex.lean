
/-! ## The end of a run of the generated code, against the Rust program -/

/-- How a program ends, and the world it ends in. -/
def runEnd {α : Type} : Commonware.Prog α → World → Option (String × World)
  | .ret _, w => some ("ret", w)
  | .panic, w => some ("panic", w)
  | .abort, w => some ("abort", w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => runEnd (k r) w'
    | _ => none
  | .mark _ p, w => runEnd p w
  | _, _ => none

/-- A mutex that holds (false, some D old) and the log 0, then a run of f: how it ends, the id
of the part the mutex holds then, and the log. -/
def mutexAfter (old : Usize) : Option (String × Option Nat × Nat) :=
  match (do
      let a ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let m ← lock_api.mutex.Mutex.new (R := parking_lot.raw_mutex.RawMutex)
        (T := Bool × Option select_cases.rr_mutex.D)
          (false, some (select_cases.rr_mutex.D.mk a old))
      pure (a, m)).run 40 (World.init []) with
  | .ok (a, m) w0 =>
    match runEnd ((select_cases.rr_mutex.f m a).tree 80) w0 with
    | some (e, w1) =>
      match (do
          let v ← lock_api.mutex.Mutex.into_inner (R := parking_lot.raw_mutex.RawMutex) m
          let n ← core.sync.atomic.Atomic_Usize.load a core.sync.atomic.Ordering.Relaxed
          pure (v, n)).run 10 w1 with
      | .ok (v, n) _ => some (e, v.2.map (fun d => d.id.val.toNat), n.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust (tests/select rr_mutex_values): panic, the mutex holds the new part (id 2), log 9.
example : mutexAfter 9 = some ("panic", some 2, 9) := by rfl
-- Without a panic the generated code agrees with Rust: ret, id 2, log 1.
example : mutexAfter 1 = some ("ret", some 2, 1) := by rfl
