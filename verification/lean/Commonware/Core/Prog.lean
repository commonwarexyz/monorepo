import Commonware.Core.WeakWorld

/-!
# Programs as trees of effects

```text
 Prog a  =  ret x | panic | ub | abort | div | op e k        k : e.Resp -> Prog a

 effect      response         meaning
 draw        Nat              one oracle answer
 emit e      Unit             append an event to the trace
 issue r     Nat (ticket)     submit a storage request, it is now pending
 wait t      Reply            block until ticket t has completed, return its reply
 poll t      Option Reply     the reply of ticket t if it has completed, without blocking
 cell op     op.Resp          one operation on the cell store (Core/Val.lean)
 yield       Unit             a scheduling point: a single poll stops here (Core/Conc.lean)
 weak p op   op.Resp          a weak atomic effect of the task at path p (Core/WeakWorld.lean)
 task op     op.Resp          the task waits for a wake, or asks whether it is panicking
 tls k p     Option Val       the thread's local storage at static k: the value there, then p
                              stored there when it is a value (Core/World.lean, local?)
```

A `mark` node has no effect. It tells what a future owns where a poll leaves it, so that a drop
of the future runs those destructors (`M.cancel` in Core/Conc.lean), or where a panic unwinds:

```text
 push c    from here on a drop also runs the cleanup c, before the ones pushed earlier
 pop       the last pushed cleanup is no longer owed
 here      the future stands here: a drop runs what was pushed before this point
 unwind    a panic unwinds from here: what follows runs only because a panic started
```

A tree says what a task does next and how it continues on each response. It has no state of its
own, so an interpreter can run it, two trees can be interleaved, and a tree can be dropped half
way. `div` marks a point the tree was not unfolded past (out of fuel). The order `Prog.le` is
"less unfolded": `div` is below everything.

```text
 panic    a Rust panic, or a path the translation claims is unreachable
 ub       undefined behaviour: the Rust program has no meaning from here. No post accepts it
 abort    std::process::abort: the process dies here, a crash at the current world
```
-/

namespace Commonware

/--
What a task asks of the executor and of its own thread, not of the world.

```text
 sleep       Unit   a poll loop got Pending: the task waits until a waker it gave is woken.
                    It may never be (Core/Exec.lean). A single poll stops here, as at yield
 panicking   Bool   std::thread::panicking(): true while a panic unwinds. The world answers
                    false (Core/Exec.lean): no model asks it inside a cleanup of an unwind
```
-/
inductive TaskOp where
  | sleep
  | panicking
  deriving DecidableEq, Repr, Inhabited

/-- The response type of each task operation. -/
abbrev TaskOp.Resp : TaskOp → Type
  | .sleep => Unit
  | .panicking => Bool

/-- The effects of extracted code. Closed and first order, so that `Prog a` is a `Type`. -/
inductive Eff where
  | draw
  | emit (e : Event)
  | issue (r : Runtime.Request)
  | wait (t : Nat)
  | poll (t : Nat)
  | cell (op : CellOp)
  | yield
  /-- A weak atomic effect, or the view bookkeeping of an interleaving, at task path `path`. -/
  | weak (path : List Bool) (op : WeakOp)
  | task (op : TaskOp)
  /-- The thread's local storage at the static named `key`: answers the value stored there,
  then stores `put` when it is a value. -/
  | tls (key : String) (put : Option Val)
  deriving DecidableEq, Repr, Inhabited

/-- The response type of each effect. -/
abbrev Eff.Resp : Eff → Type
  | .draw => Nat
  | .emit _ => Unit
  | .issue _ => Nat
  | .wait _ => Runtime.Reply
  | .poll _ => Option Runtime.Reply
  | .cell op => op.Resp
  | .yield => Unit
  | .weak _ op => op.Resp
  | .task op => op.Resp
  | .tls _ _ => Option Val

/--
What a dropped future runs: a destructor, with the shape of `Prog Unit` and no marks. It is a
type of its own because a `Prog α` cannot hold a `Prog Unit`.
-/
inductive Cleanup where
  | done
  | panic
  | ub
  | abort
  | div
  | op (e : Eff) (k : e.Resp → Cleanup)

/-- `c` is `c'` unfolded less far, as `Prog.le`. -/
inductive Cleanup.le : Cleanup → Cleanup → Prop where
  | div (c : Cleanup) : le .div c
  | done : le .done .done
  | panic : le .panic .panic
  | ub : le .ub .ub
  | abort : le .abort .abort
  | op (e : Eff) (k k' : e.Resp → Cleanup) (h : ∀ r, le (k r) (k' r)) : le (.op e k) (.op e k')

/-- A mark (see the second table above). -/
inductive Mark where
  | push (c : Cleanup)
  | pop
  | here
  /-- The cleanups of an unwind start here (`Cleanup.unwindStep`). Rust runs them only after
  the panic left its panic hook: a panic inside the hook aborts before any of them
  (`Std.Fmt.hookTree`). A future's drop owes nothing for it. -/
  | unwind

/-- Marks compare by their cleanups. -/
inductive Mark.le : Mark → Mark → Prop where
  | push {c c' : Cleanup} (h : c.le c') : le (.push c) (.push c')
  | pop : le .pop .pop
  | here : le .here .here
  | unwind : le .unwind .unwind

/-- A program: what to do next, and how to continue on each response. -/
inductive Prog (α : Type) where
  | ret (a : α)
  | panic
  /-- Undefined behaviour. -/
  | ub
  /-- The process ends itself (`std::process::abort`). -/
  | abort
  | div
  | op (e : Eff) (k : e.Resp → Prog α)
  /-- A scope mark. It has no effect. -/
  | mark (m : Mark) (p : Prog α)

namespace Prog

variable {α β γ : Type}

instance : Inhabited (Prog α) := ⟨.panic⟩

/-- Run `p`, then continue with `f` on its result. -/
def bind : Prog α → (α → Prog β) → Prog β
  | .ret a, f => f a
  | .panic, _ => .panic
  | .ub, _ => .ub
  | .abort, _ => .abort
  | .div, _ => .div
  | .op e k, f => .op e fun r => (k r).bind f
  | .mark m p, f => .mark m (p.bind f)

@[simp] theorem bind_ret (a : α) (f : α → Prog β) : (Prog.ret a).bind f = f a := rfl
@[simp] theorem bind_panic (f : α → Prog β) : (Prog.panic : Prog α).bind f = .panic := rfl
@[simp] theorem bind_ub (f : α → Prog β) : (Prog.ub : Prog α).bind f = .ub := rfl
@[simp] theorem bind_abort (f : α → Prog β) : (Prog.abort : Prog α).bind f = .abort := rfl
@[simp] theorem bind_div (f : α → Prog β) : (Prog.div : Prog α).bind f = .div := rfl
@[simp] theorem bind_op (e : Eff) (k : e.Resp → Prog α) (f : α → Prog β) :
    (Prog.op e k).bind f = .op e fun r => (k r).bind f := rfl
@[simp] theorem bind_mark (m : Mark) (p : Prog α) (f : α → Prog β) :
    (Prog.mark m p).bind f = .mark m (p.bind f) := rfl

theorem bind_ret_right (p : Prog α) : p.bind .ret = p := by
  induction p with
  | op e k ih => simp only [bind_op]; congr 1; funext r; exact ih r
  | mark m p ih => simp only [bind_mark, ih]
  | _ => rfl

theorem bind_assoc (p : Prog α) (f : α → Prog β) (g : β → Prog γ) :
    (p.bind f).bind g = p.bind fun a => (f a).bind g := by
  induction p with
  | op e k ih => simp only [bind_op]; congr 1; funext r; exact ih r
  | mark m p ih => simp only [bind_mark, ih]
  | _ => rfl

/-- `p` is `q` unfolded less far: `q` with some subtrees replaced by `div`. -/
inductive le : Prog α → Prog α → Prop where
  | div (q : Prog α) : le .div q
  | ret (a : α) : le (.ret a) (.ret a)
  | panic : le .panic .panic
  | ub : le .ub .ub
  | abort : le .abort .abort
  | op (e : Eff) (k k' : e.Resp → Prog α) (h : ∀ r, le (k r) (k' r)) : le (.op e k) (.op e k')
  | mark {m m' : Mark} (p p' : Prog α) (hm : m.le m') (h : le p p') : le (.mark m p) (.mark m' p')

theorem _root_.Commonware.Cleanup.le_refl (c : Cleanup) : c.le c := by
  induction c with
  | done => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div _
  | op e k ih => exact .op e k k ih

theorem _root_.Commonware.Cleanup.le_trans {c d e : Cleanup} (h₁ : c.le d) (h₂ : d.le e) :
    c.le e := by
  induction h₁ generalizing e with
  | div _ => exact .div _
  | done => exact h₂
  | panic => exact h₂
  | ub => exact h₂
  | abort => exact h₂
  | op e k k' _ ih =>
    cases h₂ with
    | op _ _ k'' h' => exact .op e k k'' fun x => ih x (h' x)

/-- Two stacks of cleanups, compared entry by entry. -/
inductive _root_.Commonware.Cleanup.StackLe : List Cleanup → List Cleanup → Prop where
  | nil : StackLe [] []
  | cons {c c' : Cleanup} {s s' : List Cleanup} (h : c.le c') (t : StackLe s s') :
      StackLe (c :: s) (c' :: s')

theorem _root_.Commonware.Mark.le_refl (m : Mark) : m.le m := by
  cases m with
  | push c => exact .push c.le_refl
  | pop => exact .pop
  | here => exact .here
  | unwind => exact .unwind

theorem _root_.Commonware.Mark.le_trans {m m' m'' : Mark} (h₁ : m.le m') (h₂ : m'.le m'') :
    m.le m'' := by
  cases h₁ with
  | push h => cases h₂ with | push h' => exact .push (Cleanup.le_trans h h')
  | pop => exact h₂
  | here => exact h₂
  | unwind => exact h₂

theorem le_refl (p : Prog α) : le p p := by
  induction p with
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div _
  | op e k ih => exact .op e k k ih
  | mark m p ih => exact .mark p p m.le_refl ih

theorem le_trans {p q r : Prog α} (h₁ : le p q) (h₂ : le q r) : le p r := by
  induction h₁ generalizing r with
  | div q => exact .div _
  | ret a => exact h₂
  | panic => exact h₂
  | ub => exact h₂
  | abort => exact h₂
  | op e k k' _ ih =>
    cases h₂ with
    | op _ _ k'' h' => exact .op e k k'' fun x => ih x (h' x)
  | mark p p' hm _ ih =>
    cases h₂ with
    | mark _ p'' hm' h' => exact .mark p p'' (Mark.le_trans hm hm') (ih h')

/-- `bind` respects the order in both arguments. -/
theorem bind_le {p p' : Prog α} {f f' : α → Prog β} (hp : le p p')
    (hf : ∀ a, le (f a) (f' a)) : le (p.bind f) (p'.bind f') := by
  induction hp with
  | div q => exact .div _
  | ret a => exact hf a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => exact .op e _ _ ih
  | mark p p' hm _ ih => exact .mark _ _ hm ih

/-- `p` without any mark: what a task runs, with no point where it is dropped. -/
def erase : Prog α → Prog α
  | .op e k => .op e fun r => erase (k r)
  | .mark _ p => erase p
  | p => p

@[simp] theorem erase_bind (p : Prog α) (f : α → Prog β) :
    (p.bind f).erase = p.erase.bind fun a => (f a).erase := by
  induction p with
  | op e k ih => simp only [bind_op, erase, ih]
  | mark m p ih => simp only [bind_mark, erase, ih]
  | _ => rfl

theorem erase_le {p p' : Prog α} (h : le p p') : le p.erase p'.erase := by
  induction h with
  | div _ => exact .div _
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => exact .op e _ _ ih
  | mark _ _ _ _ ih => exact ih

/-- The root of `p` without its `here` marks: the place a poll stopped at is the next node. -/
def dropHeres : Prog α → Prog α
  | .mark .here p => dropHeres p
  | .mark m p => .mark m (dropHeres p)
  | p => p

theorem dropHeres_le {p p' : Prog α} (h : le p p') : le p.dropHeres p'.dropHeres := by
  induction h with
  | mark p p' hm _ ih =>
    cases hm with
    | push hc => exact .mark _ _ (.push hc) ih
    | pop => exact .mark _ _ .pop ih
    | here => exact ih
    | unwind => exact .mark _ _ .unwind ih
  | div _ => exact .div _
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' h _ => exact .op e k k' h

end Prog

namespace Cleanup

/-- A cleanup as a program. -/
def toProg : Cleanup → Prog Unit
  | .done => .ret ()
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op e k => .op e fun r => (k r).toProg

theorem toProg_le {c c' : Cleanup} (h : c.le c') : c.toProg.le c'.toProg := by
  induction h with
  | div _ => exact .div _
  | done => exact .ret ()
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => exact .op e _ _ ih

/-- Run `c`, then `k` when it finished and `kp` when it panicked. -/
@[simp] def andThen : Cleanup → Prog Unit → Prog Unit → Prog Unit
  | .done, k, _ => k
  | .panic, _, kp => kp
  | .ub, _, _ => .ub
  | .abort, _, _ => .abort
  | .div, _, _ => .div
  | .op e f, k, kp => .op e fun r => andThen (f r) k kp

theorem andThen_le {c c' : Cleanup} (h : c.le c') {k k' kp kp' : Prog Unit} (hk : k.le k')
    (hkp : kp.le kp') : (c.andThen k kp).le (c'.andThen k' kp') := by
  induction h with
  | div _ => exact .div _
  | done => exact hk
  | panic => exact hkp
  | ub => exact .ub
  | abort => exact .abort
  | op e f f' _ ih => exact .op e _ _ ih

/-- The entry `c` of a stack that runs while a panic unwinds, then `k`, or `kp` when `c`
panics. An entry that runs anything starts with the mark `unwind`: Rust runs it only once the
panic left its panic hook (`Mark.unwind`). An entry that runs nothing adds no node, and one that
is not unfolded yet stays `div`, below every unfolding. -/
def unwindStep (c : Cleanup) (k kp : Prog Unit) : Prog Unit :=
  match c with
  | .done => k
  | .div => .div
  | c => .mark .unwind (c.andThen k kp)

theorem unwindStep_le {c c' : Cleanup} (h : c.le c') {k k' kp kp' : Prog Unit} (hk : k.le k')
    (hkp : kp.le kp') : (c.unwindStep k kp).le (c'.unwindStep k' kp') := by
  cases h with
  | div _ => exact .div _
  | done => exact hk
  | panic => exact .mark _ _ .unwind hkp
  | ub => exact .mark _ _ .unwind .ub
  | abort => exact .mark _ _ .unwind .abort
  | op e f f' h => exact .mark _ _ .unwind (andThen_le (.op e f f' h) hk hkp)

/-- A cleanup that cannot panic. -/
inductive NoPanic : Cleanup → Prop where
  | done : NoPanic .done
  | ub : NoPanic .ub
  | abort : NoPanic .abort
  | div : NoPanic .div
  | op (e : Eff) (f : e.Resp → Cleanup) (h : ∀ r, NoPanic (f r)) : NoPanic (.op e f)

/-- A cleanup that cannot panic runs as the sequence of the cleanup and `k`. -/
theorem andThen_of_noPanic {c : Cleanup} (h : c.NoPanic) (k kp : Prog Unit) :
    c.andThen k kp = c.toProg.bind fun _ => k := by
  induction h with
  | done => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e f _ ih => simp only [andThen, toProg, Prog.bind_op, ih]

end Cleanup

namespace Prog

/-- A destructor as a cleanup. A destructor runs to its end, so its own marks are dropped. -/
def toCleanup : Prog Unit → Cleanup
  | .ret _ => .done
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op e k => .op e fun r => (k r).toCleanup
  | .mark _ p => p.toCleanup

theorem toCleanup_le {p p' : Prog Unit} (h : p.le p') : p.toCleanup.le p'.toCleanup := by
  induction h with
  | div _ => exact .div _
  | ret _ => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => exact .op e _ _ ih
  | mark _ _ _ _ ih => exact ih

/--
The rest of a stack of cleanups while a panic unwinds: each still runs, a panic that leaves one
aborts the process, and the panic goes on after the last. Rust calls each drop of an unwind path
with `UnwindAction::Terminate`: when an unwind leaves that call, `core::panicking::panic_in_cleanup`
aborts ("panic in a destructor during cleanup"). Inside the call the destructor runs as a
function, so an entry that is itself a stack drops its own rest before the abort (`runAll`).
-/
@[simp] def unwindAll : List Cleanup → Prog Unit
  | [] => .panic
  | c :: s => c.unwindStep (unwindAll s) .abort

/--
Run a stack of cleanups, the most recently pushed first. A cleanup that panics starts an
unwind, and the cleanups pushed before it still run (`unwindAll`). Rust: a destructor that
panics in a normal drop unwinds, and the unwind drops the values that are still live.

One entry is one call of a destructor, and the stack is the chain of calls of one drop glue or
of one suspension point. A value whose drop runs a chain of its own (a future dropped where it
stands, the parts of a struct, a tuple or a slice) is one entry `(runAll cs).toCleanup`. Rust's
std lets a panic unwind while another one unwinds, so after its first panic such a value still
drops its own rest, and the abort comes when that unwind leaves it (Core/UnwindTests.lean):

```text
 runAll [c1, c2, c3]     c1 done    c2 panics    c3 runs, a panic that leaves it aborts, then panic

 a tuple (b1, b2, n3)     b1 panics    b2 panics: abort                   n3 never drops
 a tuple (b1, (b2, n3))   b1 panics    the entry (b2, n3): b2 panics, n3 drops, then abort
```
-/
def runAll : List Cleanup → Prog Unit
  | [] => .ret ()
  | c :: s => c.andThen (runAll s) (unwindAll s)

theorem unwindAll_le {s s' : List Cleanup} (h : Cleanup.StackLe s s') :
    le (unwindAll s) (unwindAll s') := by
  induction h with
  | nil => exact .panic
  | cons hc _ ih => exact Cleanup.unwindStep_le hc ih .abort

theorem runAll_le {s s' : List Cleanup} (h : Cleanup.StackLe s s') :
    le (runAll s) (runAll s') := by
  induction h with
  | nil => exact .ret ()
  | cons hc ht ih => exact Cleanup.andThen_le hc ih (unwindAll_le ht)

/-- Cleanups that cannot panic run one after the other. -/
theorem runAll_of_noPanic {c : Cleanup} (h : c.NoPanic) (s : List Cleanup) :
    runAll (c :: s) = c.toProg.bind fun _ => runAll s :=
  Cleanup.andThen_of_noPanic h _ _

/-- A cleanup that panics: the next one still runs, as part of the unwind, then the panic goes
on. -/
theorem runAll_panic_runs_rest (c : Cleanup) :
    runAll [.panic, c] = c.unwindStep .panic .abort := rfl

/-- A second panic while unwinding aborts the process. -/
theorem runAll_second_panic_aborts : runAll [.panic, .panic] = .mark .unwind .abort := rfl

/--
What a drop of the future `p` runs when the cleanups `s` were pushed before it: the marks at
its root up to `here` or the first node give the stack, which runs innermost first.
-/
def cancel : Prog α → List Cleanup → Prog Unit
  | .mark (.push c) p, s => cancel p (c :: s)
  | .mark .pop p, s => cancel p s.tail
  | .mark .here _, s => runAll s
  | .mark .unwind p, s => cancel p s
  | .div, _ => .div
  | .ret _, s => runAll s
  | .panic, s => runAll s
  | .ub, s => runAll s
  | .abort, s => runAll s
  | .op _ _, s => runAll s

theorem cancel_le {p p' : Prog α} (h : le p p') {s s' : List Cleanup}
    (hs : Cleanup.StackLe s s') : le (cancel p s) (cancel p' s') := by
  induction h generalizing s s' with
  | div _ => exact .div _
  | ret _ => exact runAll_le hs
  | panic => exact runAll_le hs
  | ub => exact runAll_le hs
  | abort => exact runAll_le hs
  | op _ _ _ _ _ => exact runAll_le hs
  | mark p p' hm _ ih =>
    cases hm with
    | push hc => exact ih (.cons hc hs)
    | pop =>
      cases hs with
      | nil => exact ih .nil
      | cons _ t => exact ih t
    | here => exact runAll_le hs
    | unwind => exact ih hs

/-- Two stacks that agree entry by entry agree after one more entry on each. -/
theorem _root_.Commonware.Cleanup.StackLe.append {s s' t t' : List Cleanup}
    (hs : Cleanup.StackLe s s') (ht : Cleanup.StackLe t t') :
    Cleanup.StackLe (s ++ t) (s' ++ t') := by
  induction hs with
  | nil => exact ht
  | cons hc _ ih => exact .cons hc ih

/-- The stack after the mark `m`: a `push` adds its cleanup on top, a `pop` removes the top. -/
def _root_.Commonware.Mark.step : Mark → List Cleanup → List Cleanup
  | .push c, s => c :: s
  | .pop, s => s.tail
  | .here, s => s
  | .unwind, s => s

theorem _root_.Commonware.Mark.step_le {m m' : Mark} (hm : m.le m') {s s' : List Cleanup}
    (hs : Cleanup.StackLe s s') : Cleanup.StackLe (m.step s) (m'.step s') := by
  cases hm with
  | push hc => exact .cons hc hs
  | pop =>
    cases hs with
    | nil => exact .nil
    | cons _ t => exact t
  | here => exact hs
  | unwind => exact hs

/--
The stack a drop of `p` runs when the cleanups `s` were pushed before it (`cancel`), or
`none` when its root is `div`.
-/
def owes : Prog α → List Cleanup → Option (List Cleanup)
  | .mark (.push c) p, s => owes p (c :: s)
  | .mark .pop p, s => owes p s.tail
  | .mark .here _, s => some s
  | .mark .unwind p, s => owes p s
  | .div, _ => none
  | .ret _, s => some s
  | .panic, s => some s
  | .ub, s => some s
  | .abort, s => some s
  | .op _ _, s => some s

/-- A drop runs the stack the tree owes. -/
theorem cancel_eq_owes (p : Prog α) (s : List Cleanup) :
    p.cancel s = match p.owes s with
      | some l => runAll l
      | none => .div := by
  induction p generalizing s with
  | mark m p ih => cases m <;> simp only [cancel, owes, ih]
  | _ => rfl

theorem owes_le {p p' : Prog α} (h : le p p') {s s' : List Cleanup}
    (hs : Cleanup.StackLe s s') {l : List Cleanup} (hl : p.owes s = some l) :
    ∃ l', p'.owes s' = some l' ∧ Cleanup.StackLe l l' := by
  induction h generalizing s s' with
  | div _ => simp [owes] at hl
  | ret _ => simp only [owes, Option.some.injEq] at hl; subst hl; exact ⟨s', rfl, hs⟩
  | panic => simp only [owes, Option.some.injEq] at hl; subst hl; exact ⟨s', rfl, hs⟩
  | ub => simp only [owes, Option.some.injEq] at hl; subst hl; exact ⟨s', rfl, hs⟩
  | abort => simp only [owes, Option.some.injEq] at hl; subst hl; exact ⟨s', rfl, hs⟩
  | op _ _ _ _ _ => simp only [owes, Option.some.injEq] at hl; subst hl; exact ⟨s', rfl, hs⟩
  | mark p p' hm _ ih =>
    cases hm with
    | push hc => exact ih (.cons hc hs) hl
    | pop => exact ih (Mark.step_le .pop hs) hl
    | here => simp only [owes, Option.some.injEq] at hl ⊢; subst hl; exact ⟨s', rfl, hs⟩
    | unwind => exact ih hs hl

/-- `t` with the cleanups `s` pushed in front of it, so that the first of `s` is on top. -/
def pushAll : List Cleanup → Prog α → Prog α
  | [], t => t
  | c :: s, t => pushAll s (.mark (.push c) t)

theorem pushAll_le {s s' : List Cleanup} (hs : Cleanup.StackLe s s') {t t' : Prog α}
    (ht : le t t') : le (pushAll s t) (pushAll s' t') := by
  induction hs generalizing t t' with
  | nil => exact ht
  | cons hc _ ih => exact ih (.mark _ _ (.push hc) ht)

/-- A tree that never returns: each of its runs panics, aborts, has no meaning or is not
unfolded. -/
inductive NoRet : Prog α → Prop where
  | panic : NoRet .panic
  | ub : NoRet .ub
  | abort : NoRet .abort
  | div : NoRet .div
  | op (e : Eff) (k : e.Resp → Prog α) (h : ∀ r, NoRet (k r)) : NoRet (.op e k)
  | mark (m : Mark) (p : Prog α) (h : NoRet p) : NoRet (.mark m p)

/-- A tree that never returns, then anything: it never returns. -/
theorem NoRet.bind {p : Prog α} (h : p.NoRet) (f : α → Prog β) : (p.bind f).NoRet := by
  induction h with
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k _ ih => exact .op e _ ih
  | mark m p _ ih => exact .mark m _ ih

/-- A cleanup run before rests that never return never returns. -/
theorem _root_.Commonware.Cleanup.andThen_noRet (c : Cleanup) {k kp : Prog Unit} (hk : k.NoRet)
    (hkp : kp.NoRet) : (c.andThen k kp).NoRet := by
  induction c with
  | done => exact hk
  | panic => exact hkp
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e f ih => exact .op e _ ih

/-- An unwind never returns. -/
theorem unwindAll_noRet (s : List Cleanup) : (unwindAll s).NoRet := by
  induction s with
  | nil => exact .panic
  | cons c s ih =>
    cases c with
    | done => exact ih
    | div => exact .div
    | _ => exact .mark _ _ (Cleanup.andThen_noRet _ ih .abort)

/-- A tree without any scope mark: no mark of what a drop of a future owes. It may mark where an
unwind starts, ahead of a part that never returns, which a drop owes nothing for. -/
inductive NoMarks : Prog α → Prop where
  | ret (a : α) : NoMarks (.ret a)
  | panic : NoMarks .panic
  | ub : NoMarks .ub
  | abort : NoMarks .abort
  | div : NoMarks .div
  | op (e : Eff) (k : e.Resp → Prog α) (h : ∀ r, NoMarks (k r)) : NoMarks (.op e k)
  | unwind (p : Prog α) (h : NoMarks p) (hr : p.NoRet) : NoMarks (.mark .unwind p)

/-- A tree without marks owes what was pushed before it, or it is not unfolded yet. -/
theorem NoMarks.owes {p : Prog α} (h : p.NoMarks) (s : List Cleanup) :
    p.owes s = some s ∨ p.owes s = none := by
  induction h with
  | unwind p _ _ ih => simpa only [Prog.owes] using ih
  | _ => simp [Prog.owes]

/-- Every subtree that a step reaches has no marks either. -/
theorem NoMarks.next {e : Eff} {k : e.Resp → Prog α} (h : (Prog.op e k).NoMarks) (r : e.Resp) :
    (k r).NoMarks := by
  cases h with
  | op _ _ hk => exact hk r

end Prog

end Commonware
