import Commonware.Core.Prog

/-!
# The monad of extracted code

```text
 M a  =  a family of trees  tree : Nat -> Prog a  with  tree n <= tree (n + 1)

 tree n      the program with every loop cut off after n iterations (div below the cut)
 monotone    more fuel only replaces div by more program
```

Extracted code never sees the fuel. `pure`, bind, `rustLoop` and the primitives below build
monotone families, so every `M` value is one. Running `tree n` on a world is executable. The
meaning of a computation is the limit over all fuel, see `M.result` in `Run.lean`.
-/

/-- Computations of extracted code: a monotone family of finite unfoldings. -/
structure M (α : Type) : Type where
  /-- The program unfolded with the given fuel. -/
  tree : Nat → Commonware.Prog α
  /-- More fuel unfolds further and changes nothing else. -/
  mono : ∀ n, (tree n).le (tree (n + 1))

namespace M

open Commonware

variable {α β : Type}

@[ext] theorem ext {m₁ m₂ : M α} (h : ∀ n, m₁.tree n = m₂.tree n) : m₁ = m₂ := by
  cases m₁; cases m₂; congr; exact funext h

theorem mono_le (m : M α) {n n' : Nat} (h : n ≤ n') : (m.tree n).le (m.tree n') := by
  induction h with
  | refl => exact Prog.le_refl _
  | step _ ih => exact Prog.le_trans ih (m.mono _)

/-- A program that does not depend on the fuel. -/
def lift (p : Prog α) : M α := ⟨fun _ => p, fun _ => Prog.le_refl _⟩

@[inline] protected def pure (a : α) : M α := lift (.ret a)

@[inline] protected def bind (m : M α) (f : α → M β) : M β :=
  ⟨fun n => (m.tree n).bind fun a => (f a).tree n,
    fun n => Prog.bind_le (m.mono n) fun a => (f a).mono n⟩

instance : Monad M where
  pure := M.pure
  bind := M.bind

@[simp] theorem tree_pure (a : α) (n : Nat) : (pure a : M α).tree n = .ret a := rfl

@[simp] theorem tree_bind (m : M α) (f : α → M β) (n : Nat) :
    (m >>= f).tree n = (m.tree n).bind fun a => (f a).tree n := rfl

@[simp] theorem tree_lift (p : Prog α) (n : Nat) : (lift p).tree n = p := rfl

instance : LawfulMonad M := LawfulMonad.mk' M
  (id_map := by
    intro α x; apply M.ext; intro n
    show (x.tree n).bind (fun a => Prog.ret (id a)) = x.tree n
    exact Prog.bind_ret_right _)
  (pure_bind := by intros; rfl)
  (bind_assoc := by
    intro α β γ x f g; apply M.ext; intro n
    simp only [tree_bind, Prog.bind_assoc])

/-- A Rust panic. -/
def panic : M α := lift .panic

/-- A path the translation claims is unreachable. Same outcome as `panic`. -/
def unreachable : M α := lift .panic

/--
Undefined behaviour: the operation's safety precondition does not hold. No postcondition
accepts it, so every `wp` fact shows that it is not reached.
-/
def ub : M α := lift .ub

/--
`std::process::abort`: the process ends here without unwinding. Its outcome is a crash at the
current world: requests already issued stay pending and may still reach the disk.
-/
def abort : M α := lift .abort

/-- The computation that never returns. -/
def div : M α := lift .div

/-- Consume one oracle answer. -/
def draw : M Nat := lift (.op .draw .ret)

/-- Append an event to the trace. -/
def emit (e : Event) : M Unit := lift (.op (.emit e) .ret)

/-- Submit a storage request. It is pending from now on. Returns its ticket. -/
def issue (r : Runtime.Request) : M Nat := lift (.op (.issue r) .ret)

/-- Block until the request of a ticket has completed. Returns its reply. -/
def wait (t : Nat) : M Runtime.Reply := lift (.op (.wait t) .ret)

/-- The reply of a ticket if its request has completed. Never blocks. -/
def poll (t : Nat) : M (Option Runtime.Reply) := lift (.op (.poll t) .ret)

/-- One operation on the cell store. The typed operations are in `Core/Sync.lean`. -/
def cell (op : CellOp) : M op.Resp := lift (.op (.cell op) .ret)

/-- Yield control: a scheduling point during `await`, and Pending during `pollOnce`. The task
has woken itself, so it is polled again. -/
def yield : M Unit := lift (.op .yield .ret)

/-- Wait for a wake that something else must give: what a poll loop does after `Pending`. It
may never come (`World.exec`). Pending during `pollOnce`, as `yield`. -/
def sleep : M Unit := lift (.op (.task .sleep) .ret)

/-- `std::thread::panicking()`. -/
def panicking : M Bool := lift (.op (.task .panicking) .ret)

/-- The thread's local storage at the static named `key`: the value stored there, then `put`
stored there when it is a value (Std/ThreadLocal.lean). -/
def tls (key : String) (put : Option Val) : M (Option Val) := lift (.op (.tls key put) .ret)

instance : Inhabited (M α) := ⟨M.panic⟩

@[simp] theorem tree_panic (n : Nat) : (M.panic : M α).tree n = .panic := rfl
@[simp] theorem tree_unreachable (n : Nat) : (M.unreachable : M α).tree n = .panic := rfl
@[simp] theorem tree_ub (n : Nat) : (M.ub : M α).tree n = .ub := rfl
@[simp] theorem tree_abort (n : Nat) : (M.abort : M α).tree n = .abort := rfl
@[simp] theorem tree_div (n : Nat) : (M.div : M α).tree n = .div := rfl

end M

/-- Rust `assert!` and MIR `Assert`: panic unless `b` holds. -/
def massert (b : Bool) : M Unit := if b then pure () else M.panic

/-- A future is a suspended computation. Building one runs nothing. -/
abbrev Future (α : Type) := M α

/-- Rust `.await`: run the suspended computation. -/
abbrev Future.await (f : Future α) : M α := f
