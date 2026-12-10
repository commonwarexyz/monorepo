import Commonware.Core.PollCell

/-!
# Futures as data: a stored future is a code, its captures and the answers it received

Rust makes every async body a value of its coroutine type: the captures and the state it
stopped in. `Box<dyn Future<Output = T>>` erases that type, and a lock keeps such boxes in a cell
of the world, which holds first-order data only (`Val`, Core/Cells.lean). A program cannot be
such data: a cell answers a continuation with a `Val`, so a `Val` that held a program would
occur to the left of an arrow in its own type. So a future that may reach a cell is kept as
data, and its program is computed from that data where it is polled:

```text
 DynFut T       code   : String                  the async body, by the Rust path of its coroutine
                env    : Val                     its captures, encoded by their Cell instances
                polls  : List (List Answer)      the answers each poll received, in order
                spent  : Bool                    a poll returned: the future is finished
 DynTable T     body   : String -> Val -> M T    the generated async bodies of output T, by code,
                                                 and DynFut.foreign for a code it does not hold

 prog f  =  body f.code f.env  after the answers of poll 1, then of poll 2, ...    (M.after)
 prog f  =  M.unreachable      when f is spent: a poll panics, a drop runs nothing
```

A future put under a lock by one task and polled by another:

```text
 task A                                  cell c                     task B
 f := DynFut.mk "k" (enc u)              -
 lock c, unlock c (some f)  ---------->  some <"k", u, []>
                                         some <"k", u, []>  ----->  lock c: f
                                                                    poll f: run body "k" u until it
                                                                    returns or is pending, record
                                                                    the answers p
                                         some <"k", u, [p]> <-----  unlock c (some f')
```

A poll replays the program to where it stopped (no effect runs again: `Prog.follow` only takes
the recorded branches) and runs it on (`M.pollOnceWithPath`). A drop runs what the program owes
where it stands (`M.cancel`). A future never polled owes what its body pushes before its first
node: the drop of its captures, for a generated async body (`M.onDrop`).
-/

namespace Commonware

/-- A future that can live in a cell: the code of its async body, the encoded captures, the
answers each of its polls received, and whether a poll returned (`M.pollRest`). -/
structure DynFut (T : Type) where
  make ::
  code : String
  env : Val
  polls : List (List Prog.Answer)
  spent : Bool

instance {T : Type} : Cell (DynFut T) where
  enc f := Val.ctor 0 [Cell.enc f.code, Cell.enc f.env, Cell.enc f.polls, Cell.enc f.spent]
  dec v := match v.unctor with
    | some (0, [a, b, c, d]) => do pure ⟨← Cell.dec a, ← Cell.dec b, ← Cell.dec c, ← Cell.dec d⟩
    | _ => none
  dec_enc := by intro x; cases x; simp [Val.unctor_ctor]

/-- The async bodies of output `T`, by code. Generated code takes it as an instance argument, and
one instance for all crates is generated after the last one. -/
class DynTable (T : Type) where
  body : String → Val → M T

/-- The body of a stored future that the table of its output type does not hold: a future made
outside the generated crates, such as a caller's, that reaches generated code as a dyn Future.
Rust runs that future's own code, which the model does not know, so the body is uninterpreted.
-/
opaque DynFut.foreign {T : Type} (code : String) (env : Val) : M T

/-- A poll's result as `Poll`. -/
def core.task.poll.Poll.ofOption {T : Type} : Option T → core.task.poll.Poll T
  | some t => .Ready t
  | none => .Pending

namespace DynFut

variable {T : Type}

/-- The future of body `code` with captures `env`, not polled yet: what an unsizing coercion
to `dyn Future` makes. -/
def mk (code : String) (env : Val) : DynFut T := ⟨code, env, [], false⟩

/-- The program a stored future stands for: its body after the answers of its polls, or the
spent future once a poll returned. -/
def prog [DynTable T] (f : DynFut T) : M T :=
  if f.spent then M.unreachable else f.polls.foldl M.after (DynTable.body f.code f.env)

/-- `.await`: the program, run to its end. -/
def await [DynTable T] (f : DynFut T) : M T := f.prog

/-- One poll: the program runs until it returns or is pending, and the future afterwards is
data again, with the answers this poll received, spent when it returned. -/
def poll [DynTable T] (f : DynFut T) : M (core.task.poll.Poll T × DynFut T) := do
  let (r, p) ← M.pollOnceWithPath f.prog
  pure (core.task.poll.Poll.ofOption r, { f with polls := f.polls ++ [p], spent := r.isSome })

/-- A drop where the future stands: the cleanups its program owes there. -/
def drop [DynTable T] (f : DynFut T) : M Unit := M.cancel f.prog

/-- A future not polled yet stands for its body. -/
@[simp] theorem prog_mk [DynTable T] (code : String) (env : Val) :
    (mk code env : DynFut T).prog = DynTable.body code env := rfl

/-- After a poll of a future that is not spent, the future stands for what the poll leaves of
its program (`M.pollRest`). -/
theorem prog_after_poll [DynTable T] (f : DynFut T) (r : Option T) (p : List Prog.Answer)
    (h : f.spent = false) :
    ({ f with polls := f.polls ++ [p], spent := r.isSome } : DynFut T).prog =
      f.prog.pollRest (r, p) := by
  cases r with
  | some a => rfl
  | none => simp [prog, h, List.foldl_append]

end DynFut

/-- `M.pollOnce` is the poll that records its answers, followed by the program after them. -/
theorem M.pollOnce_eq_withPath {α : Type} (m : M α) :
    M.pollOnce m = (M.pollOnceWithPath m >>= fun x => pure (x.1, m.pollRest x)) :=
  M.ext fun _ => rfl

/-- A poll of a stored future is Core's single poll of its program: the same result, and the
future afterwards stands for the rest that `M.pollOnce` returns. -/
theorem DynFut.poll_prog {T : Type} [DynTable T] (f : DynFut T) :
    (f.poll >>= fun r => pure (r.1, r.2.prog)) =
      (M.pollOnce f.prog >>= fun r => pure (core.task.poll.Poll.ofOption r.1, r.2)) := by
  rw [M.pollOnce_eq_withPath]
  cases hs : f.spent with
  | true =>
    have hp : f.prog = M.unreachable := by simp [DynFut.prog, hs]
    have hw : M.pollOnceWithPath (M.unreachable : M T) = M.unreachable := M.ext fun _ => rfl
    simp only [DynFut.poll, hp, hw, M.unreachable_bind]
  | false =>
    simp only [DynFut.poll, bind_assoc, pure_bind]
    congr 1
    funext x
    rw [DynFut.prog_after_poll f x.1 x.2 hs]

/-- Awaiting a future not polled yet runs its body. -/
@[simp] theorem DynFut.await_mk {T : Type} [DynTable T] (code : String) (env : Val) :
    (DynFut.mk code env : DynFut T).await = DynTable.body code env := rfl

/-- Dropping a future not polled yet runs what its body owes before its first node. -/
@[simp] theorem DynFut.drop_mk {T : Type} [DynTable T] (code : String) (env : Val) :
    (DynFut.mk code env : DynFut T).drop = M.cancel (DynTable.body (T := T) code env) := rfl

/-- A stored future round-trips through a cell. -/
theorem DynFut.dec_enc {T : Type} (f : DynFut T) : Cell.dec (T := DynFut T) (Cell.enc f) = some f :=
  Cell.dec_enc f

end Commonware
