
/-! ## The logs of the Rust program

Each destructor of the program appends its digit to one atomic counter (the log v becomes
10 v + d). The checks below state the log of the Rust program (tests/droplogs runs it) at the
end of its run, and how the run ends: a return, a panic, or the abort of the process. -/

/-- How a run ends. -/
inductive SliceEnd where
  | ret
  | panic
  | abort
  deriving DecidableEq

/-- The world a program ends in, and how it ends. -/
def sliceRun {α : Type} : Commonware.Prog α → World → Option (SliceEnd × World)
  | .ret _, w => some (.ret, w)
  | .panic, w => some (.panic, w)
  | .abort, w => some (.abort, w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => sliceRun (k r) w'
    | _ => none
  | .mark _ p, w => sliceRun p w
  | _, _ => none

/-- How body ends, and the log it leaves. -/
def sliceLog (body : core.sync.atomic.Atomic Usize → M Unit) : Option (SliceEnd × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok c w0 =>
    match sliceRun ((body c).tree 120) w0 with
    | some (e, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (e, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: the elements of a Vec drop first to last (12). After the drop of one panics, the later
-- ones still drop, then the panic goes on (P 95, P 59). A second panic aborts (A 99).
example : sliceLog (fun c => rdx_slice_drop.vec_two c 1 2) = some (.ret, 12) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_two c 9 5) = some (.panic, 95) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_two c 5 9) = some (.panic, 59) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_two c 9 9) = some (.abort, 99) := by rfl
-- Rust: an array drops so too.
example : sliceLog (fun c => rdx_slice_drop.array_two c 1 2) = some (.ret, 12) := by rfl
example : sliceLog (fun c => rdx_slice_drop.array_two c 9 5) = some (.panic, 95) := by rfl
example : sliceLog (fun c => rdx_slice_drop.array_two c 9 9) = some (.abort, 99) := by rfl
-- Rust: a deque drops so too: its front half, then its back half (Dropper), each element its own
-- stack entry (P 956, P 196, A 996).
example : sliceLog (fun c => rdx_slice_drop.deque_three c 1 2 3) = some (.ret, 123) := by rfl
example : sliceLog (fun c => rdx_slice_drop.deque_three c 9 5 6) = some (.panic, 956) := by rfl
example : sliceLog (fun c => rdx_slice_drop.deque_three c 1 9 6) = some (.panic, 196) := by rfl
example : sliceLog (fun c => rdx_slice_drop.deque_three c 9 9 6) = some (.abort, 99) := by rfl
-- Rust: an inner Vec drops its own rest after its panic, then the outer one drops the next
-- inner Vec (P 956). A second panic inside the inner Vec aborts before the next one drops
-- (A 99), and so does a panic of the next one (A 959).
example : sliceLog (fun c => rdx_slice_drop.vec_nested c 1 2 3) = some (.ret, 123) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_nested c 9 5 6) = some (.panic, 956) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_nested c 9 9 6) = some (.abort, 99) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_nested c 9 5 9) = some (.abort, 959) := by rfl
-- Rust: the field after a Vec drops after a panic in the Vec (P 956), and a panic of that field
-- then aborts (A 959).
example : sliceLog (fun c => rdx_slice_drop.vec_in_struct c 1 2 3) = some (.ret, 123) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_in_struct c 9 5 6) = some (.panic, 956) := by rfl
example : sliceLog (fun c => rdx_slice_drop.vec_in_struct c 9 5 9) = some (.abort, 959) := by rfl
