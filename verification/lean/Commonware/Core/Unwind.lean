import Commonware.Core.Conc

/-!
# Unwinding

A Rust panic unwinds. Before it leaves a function, the function drops the values it owns at the
panic point: rustc's cleanup blocks on the unwind edge of the call, assert or drop that panicked.
Each such drop is called with `UnwindAction::Terminate`: a panic that leaves one of them aborts
the process (`Prog.unwindAll`).

```text
 Rust                                          model
 a call panics, its unwind edge drops b, a     M.unwinding [drop b, drop a] call
                                               each panic of call: drop b, drop a, then panic
 a drop on the unwind edge panics              the process aborts (Prog.unwindAll)
 a callee panics                               its own cleanups ran inside it, then the caller's
 a panic starts in the panic hook              abort before the first entry (Mark.unwind)
```

Each entry of an unwind that runs anything starts with the mark `unwind` (`Cleanup.unwindStep`).
A mark has no effect on a run. It tells std's panic hook (`Std.Fmt.hookTree`) where a panic
started to unwind: a panic inside the hook aborts there, before any cleanup, as in Rust.

`M.unwinding cs m` replaces each panic of `m` by the cleanups `cs`, one stack entry each,
followed by the panic. A run that does not panic runs none of them. The generated code puts it
around each statement whose unwind edge drops a value that runs code (extractor drops_gen.rs).
The laws for `wp` and footprints are in `Core/UnwindLaws.lean`.
-/

namespace Commonware

namespace Prog

variable {α β : Type}

/-- `p` with every panic replaced by `h`. -/
def onPanic : Prog α → Prog α → Prog α
  | .panic, h => h
  | .op e k, h => .op e fun r => onPanic (k r) h
  | .mark m p, h => .mark m (onPanic p h)
  | .ret a, _ => .ret a
  | .ub, _ => .ub
  | .abort, _ => .abort
  | .div, _ => .div

theorem onPanic_le {h h' : Prog α} (hh : h.le h') {p p' : Prog α} (hp : p.le p') :
    (p.onPanic h).le (p'.onPanic h') := by
  induction hp with
  | div q => exact .div _
  | ret a => exact .ret a
  | panic => exact hh
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => exact .op e _ _ ih
  | mark p p' hm _ ih => exact .mark _ _ hm ih

/-- A panic replaced by a panic changes nothing. -/
@[simp] theorem onPanic_panic (p : Prog α) : p.onPanic .panic = p := by
  induction p with
  | op e k ih => simp only [onPanic, ih]
  | mark m p ih => simp only [onPanic, ih]
  | _ => rfl

/-- The cleanups of a stack run while a panic unwinds, then the panic goes on. -/
def unwindThen (s : List Cleanup) : Prog α := (unwindAll s).bind fun _ => .panic

theorem unwindThen_le {s s' : List Cleanup} (h : Cleanup.StackLe s s') :
    (unwindThen s : Prog α).le (unwindThen s') :=
  bind_le (unwindAll_le h) fun _ => le_refl _

/-- An unwind never returns, so nothing after it runs. -/
@[simp] theorem unwindThen_bind (s : List Cleanup) (g : α → Prog β) :
    (unwindThen s : Prog α).bind g = unwindThen s := by
  simp only [unwindThen, bind_assoc]
  rfl

/-- The unwind of a sequence is the unwind of each part. -/
theorem onPanic_bind (s : List Cleanup) (p : Prog α) (f : α → Prog β) :
    (p.bind f).onPanic (unwindThen s) =
      (p.onPanic (unwindThen s)).bind fun a => (f a).onPanic (unwindThen s) := by
  induction p with
  | ret a => rfl
  | panic => exact (unwindThen_bind s _).symm
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih => simp only [bind_op, onPanic, ih]
  | mark m p ih => simp only [bind_mark, onPanic, ih]

/-- The cleanup `c` followed by `k`, its panic by `kp`, then `g`. -/
theorem andThen_bind (c : Cleanup) (k kp : Prog Unit) (g : Unit → Prog Unit) :
    (c.andThen k kp).bind g = c.andThen (k.bind g) (kp.bind g) := by
  induction c with
  | op e f ih => simp only [Cleanup.andThen, bind_op, ih]
  | _ => rfl

/-- The panics of `c.andThen k kp` are those of `k` and `kp`: `c`'s own went to `kp`. -/
theorem andThen_onPanic (c : Cleanup) (k kp h : Prog Unit) :
    (c.andThen k kp).onPanic h = c.andThen (k.onPanic h) (kp.onPanic h) := by
  induction c with
  | op e f ih => simp only [Cleanup.andThen, onPanic, ih]
  | _ => rfl

/-- An entry of an unwind followed by `g`: its rest and its panic followed by `g`. -/
theorem unwindStep_bind (c : Cleanup) (k kp : Prog Unit) (g : Unit → Prog Unit) :
    (c.unwindStep k kp).bind g = c.unwindStep (k.bind g) (kp.bind g) := by
  cases c with
  | done => rfl
  | div => rfl
  | _ => exact congrArg (Prog.mark .unwind) (andThen_bind _ k kp g)

/-- The panics of an entry of an unwind are those of its rest and of its panic. -/
theorem unwindStep_onPanic (c : Cleanup) (k kp h : Prog Unit) :
    (c.unwindStep k kp).onPanic h = c.unwindStep (k.onPanic h) (kp.onPanic h) := by
  cases c with
  | done => rfl
  | div => rfl
  | _ => exact congrArg (Prog.mark .unwind) (andThen_onPanic _ k kp h)

/-- An unwind never returns. -/
theorem unwindAll_bind (s : List Cleanup) (g : Unit → Prog Unit) :
    (unwindAll s).bind g = unwindAll s := by
  induction s with
  | nil => rfl
  | cons c s ih => rw [unwindAll, unwindStep_bind, ih]; rfl

/-- Replacing the panics of a tree, then those of the result, is one replacement. -/
theorem onPanic_onPanic (p h₁ h₂ : Prog α) :
    (p.onPanic h₁).onPanic h₂ = p.onPanic (h₁.onPanic h₂) := by
  induction p with
  | op e k ih => simp only [onPanic, ih]
  | mark m p ih => simp only [onPanic, ih]
  | _ => rfl

/-- A replacement of panics without marks is the replacement of the tree without marks. -/
theorem erase_onPanic (p h : Prog α) : (p.onPanic h).erase = p.erase.onPanic h.erase := by
  induction p with
  | op e k ih => simp only [onPanic, erase, ih]
  | mark m p ih => simp only [onPanic, erase, ih]
  | _ => rfl

/-- The unwind of a longer stack: the unwind of its first part, whose final panic goes on into
the unwind of the rest. -/
theorem unwindAll_append (s₁ s₂ : List Cleanup) :
    unwindAll (s₁ ++ s₂) = (unwindAll s₁).onPanic (unwindAll s₂) := by
  induction s₁ with
  | nil => rfl
  | cons c s ih =>
    simp only [List.cons_append, unwindAll, unwindStep_onPanic, ih]
    rfl

/-- A tree that never returns, whose panics go on into `q`, then a panic. -/
theorem NoRet.onPanic_bind_panic {p : Prog Unit} (hp : p.NoRet) (q : Prog Unit) :
    ((p.onPanic q).bind fun _ => (.panic : Prog α)) =
      (p.bind fun _ => (.panic : Prog α)).onPanic (q.bind fun _ => .panic) := by
  induction hp with
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k _ ih => simp only [onPanic, bind_op, ih]
  | mark m p _ ih => simp only [onPanic, bind_mark, ih]

/-- The unwind of a longer stack, then the panic: the first part, whose panic goes on into the
rest. -/
theorem unwindThen_append (s₁ s₂ : List Cleanup) :
    (unwindThen (s₁ ++ s₂) : Prog α) = (unwindThen s₁ : Prog α).onPanic (unwindThen s₂) := by
  simp only [unwindThen, unwindAll_append]
  exact NoRet.onPanic_bind_panic (unwindAll_noRet s₁) _

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type}

/--
`m`, whose panics unwind through the cleanups `cs`: the drops on the unwind edge of a call,
an assert or a drop, one stack entry each, the first one first.
-/
def unwinding (cs : List (M Unit)) (m : M α) : M α :=
  ⟨fun n => (m.tree n).onPanic (Prog.unwindThen (stackAt cs n)),
    fun n => Prog.onPanic_le (Prog.unwindThen_le (stackAt_le cs n)) (m.mono n)⟩

/-- The cleanups `cs` while a panic unwinds, then the panic. -/
def unwindAll (cs : List (M Unit)) : M Unit :=
  ⟨fun n => Prog.unwindAll (stackAt cs n), fun n => Prog.unwindAll_le (stackAt_le cs n)⟩

@[simp] theorem tree_unwinding (cs : List (M Unit)) (m : M α) (n : Nat) :
    (unwinding cs m).tree n = (m.tree n).onPanic (Prog.unwindThen (stackAt cs n)) := rfl

@[simp] theorem unwinding_nil (m : M α) : unwinding [] m = m :=
  M.ext fun n => Prog.onPanic_panic _

@[simp] theorem unwinding_pure (cs : List (M Unit)) (a : α) : unwinding cs (pure a) = pure a :=
  rfl

/-- A cleanup that does nothing is no stack entry: a drop under a flag that says the place
moved out (`core.mem.drop_glue_if false x`) unfolds to it. -/
@[simp] theorem unwinding_cons_pure (cs : List (M Unit)) (m : M α) :
    unwinding ((pure () : M Unit) :: cs) m = unwinding cs m :=
  rfl

/-- A cleanup that does nothing is no stack entry after another one either. -/
@[simp] theorem unwinding_cons_cons_pure (c : M Unit) (cs : List (M Unit)) (m : M α) :
    unwinding (c :: (pure () : M Unit) :: cs) m = unwinding (c :: cs) m :=
  rfl

/-- A cleanup that does nothing is no stack entry after two others. -/
@[simp] theorem unwinding_cons_cons_cons_pure (c d : M Unit) (cs : List (M Unit)) (m : M α) :
    unwinding (c :: d :: (pure () : M Unit) :: cs) m = unwinding (c :: d :: cs) m :=
  rfl

/-- The cleanups of a frame, then those its caller lent it: the unwind of the frame goes on into
the lent ones. -/
theorem unwinding_append (cs ds : List (M Unit)) (m : M α) :
    unwinding (cs ++ ds) m = unwinding ds (unwinding cs m) :=
  M.ext fun n => by
    simp only [tree_unwinding, stackAt, List.map_append, Prog.unwindThen_append,
      Prog.onPanic_onPanic]

/-- Programs with the same runs have the same runs under the same cleanups. -/
theorem erase_unwinding_congr {m m' : M α} (h : m.erase = m'.erase) (cs : List (M Unit)) :
    (unwinding cs m).erase = (unwinding cs m').erase :=
  M.ext fun n => by
    have hn := congrArg (fun x : M α => x.tree n) h
    simp only [tree_erase] at hn
    simp only [tree_erase, tree_unwinding, Prog.erase_onPanic, hn]

theorem unwinding_bind (cs : List (M Unit)) (m : M α) (f : α → M β) :
    unwinding cs (m >>= f) = unwinding cs m >>= fun a => unwinding cs (f a) :=
  M.ext fun n => Prog.onPanic_bind _ _ _

/-- A panic under cleanups runs them, then panics. -/
theorem unwinding_panic (cs : List (M Unit)) :
    unwinding cs (M.panic : M α) = unwindAll cs >>= fun _ => M.panic := rfl

/-- A panic under cleanups ends the computation: what would follow it never runs. -/
theorem unwinding_panic_bind (cs : List (M Unit)) (f : α → M β) :
    (unwinding cs (M.panic : M α) >>= f) = unwinding cs (M.panic : M β) :=
  M.ext fun _ => Prog.unwindThen_bind _ _

/-- `unwinding_panic_bind` for a map of the result. -/
theorem unwinding_panic_map (cs : List (M Unit)) (f : α → β) :
    (f <$> unwinding cs (M.panic : M α)) = unwinding cs (M.panic : M β) :=
  M.ext fun _ => Prog.unwindThen_bind _ _

/--
An await whose poll hands back its state with a panic (`PollOut.Panicked`, `ofPollStep`), in
the scope of the cleanups `cs` of the awaiting frame: the state drops first, then the frame's
cleanups, as one unwind, the order of Rust's cleanup chain at the await. So the chain that the
extractor puts around an await leaves the awaited future out.
-/
theorem unwinding_unwindRun_panic (d : M Unit) (cs : List (M Unit)) :
    unwinding cs (unwindRun [d] >>= fun _ => (M.panic : M Unit)) = unwindAll (d :: cs) :=
  M.ext fun n => by
    simp only [tree_unwinding, tree_bind, tree_unwindRun]
    show (((Prog.unwindRun (stackAt [d] n)).bind fun _ => .panic).onPanic _) =
      Prog.unwindAll (stackAt (d :: cs) n)
    simp only [stackAt, List.map, Prog.unwindRun, Prog.unwindAll, Prog.unwindStep_bind,
      Prog.unwindStep_onPanic, Prog.unwindThen, Prog.unwindAll_bind]
    rfl

end M
