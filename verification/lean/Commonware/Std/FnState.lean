import Commonware.Std.Lends
import Commonware.Std.CoreData
import Commonware.Core.Unwind

/-!
# Callables with state

A Rust closure value is `FnSt S F`: its function, which takes the state first and returns the
new state right after its result, the current `state`, and `drop`, what dropping the closure
runs on its state. The extractor (DESIGN.md 4.4) makes one in two places:

```text
 where                                   state                     drop
 a closure that keeps a mutable borrow   the borrowed place         nothing (mkLent1, mkPlain1)
 the callable parameter of a root        the caller's captures      the caller's destructor
```

A closure that keeps a mutable borrow owns nothing with a destructor (borrows.rs
stateful_closure). The caller reads the borrowed place back from the state with
`Commonware.Std.Lends.lends`. A root whose parameter is a type parameter bounded by `FnMut` or
`Fn` takes any such value: its state type is a parameter of the root, so a statement about the
root holds for every Rust callable whose captures are data. A function that receives an `FnSt`
is written as a variant `'lend` that threads the state through every call, runs `drop` where
Rust drops the closure, and returns the callable after its result:

```text
 Rust                                Lean
 let c = |x| out.put(x);             let c := FnSt.mkLent1 (fun s_ => closure_0 s_) out
 bufs.for_each(c);                   let (r, c) <- for_each'lend bufs c
                                     let out <- Lends.lends c
 f(x)            (inside for_each)   let (r, f) <- FnSt.run f x
 f(k, v)                             let (r, f) <- FnSt.run2 f k v
 end of for_each (f dropped)         f.drop f.state
```

## A call that panics

A call that panics gives no state back, and Rust drops the callable and the place it borrows as
the call left them. So a caller hands the call the drops of its unwind edge as `lent`, each a
function of the callable, and the callable runs them at each of its panics, after its own drops,
on its state as it is there (`callWith`):

```text
 Rust (utils Cache::prefill)             Lean
 Entry { key: K::default(),              let key <- K.default
         value: make(), .. }             let (v, make) <- FnSt.run make ()
                                           (lent := [fun m => drop key, fun m => drop m])
 make() panics: drop key, drop make      the callable runs both where it panics, on its state
```

A closure runs its lent at its own unwind edges (`mkLent1`, `mkLent2`) when its maker hands it
to a root together with the maker's drops, which may read the place it borrows. Any other
closure runs its lent where it panics, on its state at the call (`mkPlain1`, `mkPlain2`). That
is exact: a drop that reads the place a closure borrows comes from a frame that owns or lends
that place, and reaches the closure only through such a call of its maker (extractor fnstate.rs
closure_takes_lent). The other drops do not read that place, and the drop of a closure runs
nothing.
-/

/-- A callable with state `S`. `callWith lent` is its function: it takes the state first,
returns its new value after its result, and runs `lent`, the drops of its caller's unwind edge,
at each of its panics on its state there. `drop` is what dropping the callable runs on its
state. -/
structure Commonware.Std.FnSt (S : Type) (F : Type) where
  ofParts ::
  callWith : List (S → M Unit) → F
  state : S
  drop : S → M Unit

namespace Commonware.Std.FnSt

variable {S A B R X F β : Type}

/-- The function of the callable when its caller hands it no drops. -/
def call (g : FnSt S F) : F := g.callWith []

/-- A callable whose function runs no drop of its caller: a callable that does not panic. Its
drop runs nothing. -/
def mk (call : F) (state : S) : FnSt S F := ⟨fun _ => call, state, fun _ => pure ()⟩

/-- A closure that keeps a mutable borrow and takes one argument, whose body runs the drops it
is lent at its own unwind edges. Its state is the borrowed place, and its drop runs nothing. -/
def mkLent1 (f : S → A → List (S → M Unit) → M β) (state : S) :
    FnSt S (S → A → M β) :=
  ⟨fun lent s a => f s a lent, state, fun _ => pure ()⟩

/-- `mkLent1` with two arguments. -/
def mkLent2 (f : S → A → B → List (S → M Unit) → M β) (state : S) :
    FnSt S (S → A → B → M β) :=
  ⟨fun lent s a b => f s a b lent, state, fun _ => pure ()⟩

/-- A closure that keeps a mutable borrow and takes one argument, whose body does not run the
drops it is lent: they run where it panics, on its state at the call (module doc). Its state is
the borrowed place, and its drop runs nothing. -/
def mkPlain1 (f : S → A → M β) (state : S) : FnSt S (S → A → M β) :=
  ⟨fun lent s a => M.unwinding (lent.map (· s)) (f s a), state, fun _ => pure ()⟩

/-- `mkPlain1` with two arguments. -/
def mkPlain2 (f : S → A → B → M β) (state : S) : FnSt S (S → A → B → M β) :=
  ⟨fun lent s a b => M.unwinding (lent.map (· s)) (f s a b), state, fun _ => pure ()⟩

/-- A closure without state that takes one argument, as the callable of a root whose callable
has state: `f` is the closure applied to its captures. Its state is `()` and never changes,
it runs the drops it is lent where it panics, and its drop runs nothing (the extractor passes
only a closure whose captures have no destructor). -/
def ofFn1 (f : A → M β) : FnSt Unit (Unit → A → M (β × Unit)) :=
  ⟨fun lent s a => M.unwinding (lent.map (· s)) (do let r ← f a; pure (r, s)), (),
    fun _ => pure ()⟩

/-- `ofFn1` with two arguments. -/
def ofFn2 (f : A → B → M β) : FnSt Unit (Unit → A → B → M (β × Unit)) :=
  ⟨fun lent s a b => M.unwinding (lent.map (· s)) (do let r ← f a b; pure (r, s)), (),
    fun _ => pure ()⟩

/-- One call: the result and the callable with the state the call left. `lent` are the drops of
the caller's unwind edge, each a function of the callable: where the call panics, each gets the
callable as the call left it. -/
def run (g : FnSt S (S → A → M (R × S))) (a : A)
    (lent : List (FnSt S (S → A → M (R × S)) → M Unit) := []) :
    M (R × FnSt S (S → A → M (R × S))) := do
  let (r, s) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a
  pure (r, { g with state := s })

/-- One call with mutable arguments: the result, the callable with its new state, then the new
values of the arguments. `lent` as for `run`. -/
def run' (g : FnSt S (S → A → M (R × S × X))) (a : A)
    (lent : List (FnSt S (S → A → M (R × S × X)) → M Unit) := []) :
    M (R × FnSt S (S → A → M (R × S × X)) × X) := do
  let (r, s, x) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a
  pure (r, { g with state := s }, x)

/-- One call with two arguments. `lent` as for `run`. -/
def run2 (g : FnSt S (S → A → B → M (R × S))) (a : A) (b : B)
    (lent : List (FnSt S (S → A → B → M (R × S)) → M Unit) := []) :
    M (R × FnSt S (S → A → B → M (R × S))) := do
  let (r, s) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a b
  pure (r, { g with state := s })

/-- One call with two arguments, some of them mutable: the result, the callable with its new
state, then the new values of the mutable arguments. `lent` as for `run`. -/
def run2' (g : FnSt S (S → A → B → M (R × S × X))) (a : A) (b : B)
    (lent : List (FnSt S (S → A → B → M (R × S × X)) → M Unit) := []) :
    M (R × FnSt S (S → A → B → M (R × S × X)) × X) := do
  let (r, s, x) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a b
  pure (r, { g with state := s }, x)

/-- Drops the callable: its destructor on its current state. -/
def dropNow (g : FnSt S F) : M Unit := g.drop g.state

theorem run_eq (g : FnSt S (S → A → M (R × S))) (a : A) :
    run g a = (do let (r, s) ← g.call g.state a; pure (r, { g with state := s })) := rfl

theorem run'_eq (g : FnSt S (S → A → M (R × S × X))) (a : A) :
    run' g a = (do let (r, s, x) ← g.call g.state a; pure (r, { g with state := s }, x)) := rfl

theorem run2_eq (g : FnSt S (S → A → B → M (R × S))) (a : A) (b : B) :
    run2 g a b = (do let (r, s) ← g.call g.state a b; pure (r, { g with state := s })) := rfl

theorem run2'_eq (g : FnSt S (S → A → B → M (R × S × X))) (a : A) (b : B) :
    run2' g a b = (do let (r, s, x) ← g.call g.state a b; pure (r, { g with state := s }, x)) :=
  rfl

theorem run_lent_eq (g : FnSt S (S → A → M (R × S))) (a : A)
    (lent : List (FnSt S (S → A → M (R × S)) → M Unit)) :
    run g a lent = (do
      let (r, s) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a
      pure (r, { g with state := s })) := rfl

theorem run'_lent_eq (g : FnSt S (S → A → M (R × S × X))) (a : A)
    (lent : List (FnSt S (S → A → M (R × S × X)) → M Unit)) :
    run' g a lent = (do
      let (r, s, x) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a
      pure (r, { g with state := s }, x)) := rfl

theorem run2_lent_eq (g : FnSt S (S → A → B → M (R × S))) (a : A) (b : B)
    (lent : List (FnSt S (S → A → B → M (R × S)) → M Unit)) :
    run2 g a b lent = (do
      let (r, s) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a b
      pure (r, { g with state := s })) := rfl

theorem run2'_lent_eq (g : FnSt S (S → A → B → M (R × S × X))) (a : A) (b : B)
    (lent : List (FnSt S (S → A → B → M (R × S × X)) → M Unit)) :
    run2' g a b lent = (do
      let (r, s, x) ← g.callWith (lent.map fun e s => e { g with state := s }) g.state a b
      pure (r, { g with state := s }, x)) := rfl

theorem dropNow_eq (g : FnSt S F) : dropNow g = g.drop g.state := rfl

theorem call_eq (g : FnSt S F) : g.call = g.callWith [] := rfl

@[simp] theorem call_ofParts (callWith : List (S → M Unit) → F) (state : S)
    (drop : S → M Unit) : (ofParts callWith state drop).call = callWith [] := rfl

@[simp] theorem mk_call (call : F) (state : S) : (mk call state).call = call := rfl
@[simp] theorem mk_callWith (call : F) (state : S) (lent : List (S → M Unit)) :
    (mk call state).callWith lent = call := rfl
@[simp] theorem mk_state (call : F) (state : S) : (mk call state).state = state := rfl
@[simp] theorem mk_drop (call : F) (state : S) : (mk call state).drop = fun _ => pure () := rfl

@[simp] theorem mkLent1_call (f : S → A → List (S → M Unit) → M β) (state : S) :
    (mkLent1 f state).call = fun s a => f s a [] := rfl
@[simp] theorem mkLent1_callWith (f : S → A → List (S → M Unit) → M β) (state : S)
    (lent : List (S → M Unit)) : (mkLent1 f state).callWith lent = fun s a => f s a lent := rfl
@[simp] theorem mkLent1_state (f : S → A → List (S → M Unit) → M β) (state : S) :
    (mkLent1 f state).state = state := rfl
@[simp] theorem mkLent1_drop (f : S → A → List (S → M Unit) → M β) (state : S) :
    (mkLent1 f state).drop = fun _ => pure () := rfl

@[simp] theorem mkLent2_call (f : S → A → B → List (S → M Unit) → M β) (state : S) :
    (mkLent2 f state).call = fun s a b => f s a b [] := rfl
@[simp] theorem mkLent2_callWith (f : S → A → B → List (S → M Unit) → M β) (state : S)
    (lent : List (S → M Unit)) :
    (mkLent2 f state).callWith lent = fun s a b => f s a b lent := rfl
@[simp] theorem mkLent2_state (f : S → A → B → List (S → M Unit) → M β) (state : S) :
    (mkLent2 f state).state = state := rfl
@[simp] theorem mkLent2_drop (f : S → A → B → List (S → M Unit) → M β) (state : S) :
    (mkLent2 f state).drop = fun _ => pure () := rfl

/-- Without drops of its caller, the function of `mkPlain1` is the closure's. -/
@[simp] theorem mkPlain1_call (f : S → A → M β) (state : S) : (mkPlain1 f state).call = f := by
  funext s a
  exact M.unwinding_nil (f s a)
@[simp] theorem mkPlain1_callWith (f : S → A → M β) (state : S) (lent : List (S → M Unit)) :
    (mkPlain1 f state).callWith lent = fun s a => M.unwinding (lent.map (· s)) (f s a) := rfl
@[simp] theorem mkPlain1_callWith_nil (f : S → A → M β) (state : S) :
    (mkPlain1 f state).callWith [] = f :=
  mkPlain1_call f state
@[simp] theorem mkPlain1_state (f : S → A → M β) (state : S) :
    (mkPlain1 f state).state = state := rfl
@[simp] theorem mkPlain1_drop (f : S → A → M β) (state : S) :
    (mkPlain1 f state).drop = fun _ => pure () := rfl

/-- Without drops of its caller, the function of `mkPlain2` is the closure's. -/
@[simp] theorem mkPlain2_call (f : S → A → B → M β) (state : S) :
    (mkPlain2 f state).call = f := by
  funext s a b
  exact M.unwinding_nil (f s a b)
@[simp] theorem mkPlain2_callWith (f : S → A → B → M β) (state : S)
    (lent : List (S → M Unit)) :
    (mkPlain2 f state).callWith lent = fun s a b => M.unwinding (lent.map (· s)) (f s a b) :=
  rfl
@[simp] theorem mkPlain2_callWith_nil (f : S → A → B → M β) (state : S) :
    (mkPlain2 f state).callWith [] = f :=
  mkPlain2_call f state
@[simp] theorem mkPlain2_state (f : S → A → B → M β) (state : S) :
    (mkPlain2 f state).state = state := rfl
@[simp] theorem mkPlain2_drop (f : S → A → B → M β) (state : S) :
    (mkPlain2 f state).drop = fun _ => pure () := rfl

@[simp] theorem ofFn1_callWith (f : A → M β) (lent : List (Unit → M Unit)) :
    (ofFn1 f).callWith lent
      = fun s a => M.unwinding (lent.map (· s)) (do let r ← f a; pure (r, s)) := rfl
@[simp] theorem ofFn1_state (f : A → M β) : (ofFn1 f).state = () := rfl
@[simp] theorem ofFn1_drop (f : A → M β) : (ofFn1 f).drop = fun _ => pure () := rfl
@[simp] theorem ofFn2_callWith (f : A → B → M β) (lent : List (Unit → M Unit)) :
    (ofFn2 f).callWith lent
      = fun s a b => M.unwinding (lent.map (· s)) (do let r ← f a b; pure (r, s)) := rfl
@[simp] theorem ofFn2_state (f : A → B → M β) : (ofFn2 f).state = () := rfl
@[simp] theorem ofFn2_drop (f : A → B → M β) : (ofFn2 f).drop = fun _ => pure () := rfl

/-- One call of a closure without state: its result, the lent running where it panics on the
callable itself, which comes back unchanged. -/
theorem run_ofFn1 (f : A → M β) (a : A)
    (lent : List (FnSt Unit (Unit → A → M (β × Unit)) → M Unit)) :
    run (ofFn1 f) a lent
      = (do let r ← M.unwinding (lent.map (· (ofFn1 f))) (f a); pure (r, ofFn1 f)) := by
  simp only [run, ofFn1, List.map_map, M.unwinding_bind, M.unwinding_pure, bind_assoc,
    pure_bind]
  rfl

/-- `run_ofFn1` with two arguments. -/
theorem run2_ofFn2 (f : A → B → M β) (a : A) (b : B)
    (lent : List (FnSt Unit (Unit → A → B → M (β × Unit)) → M Unit)) :
    run2 (ofFn2 f) a b lent
      = (do let r ← M.unwinding (lent.map (· (ofFn2 f))) (f a b); pure (r, ofFn2 f)) := by
  simp only [run2, ofFn2, List.map_map, M.unwinding_bind, M.unwinding_pure, bind_assoc,
    pure_bind]
  rfl

end Commonware.Std.FnSt

/-- The borrowed place is the state the last call left. -/
instance {S F : Type} : Commonware.Std.Lends (Commonware.Std.FnSt S F) S where
  lends g := pure g.state

/-- Dropping the callable runs its destructor on its current state. -/
instance _root_.instDestructFnSt {S F : Type} : core.marker.Destruct (Commonware.Std.FnSt S F) :=
  ⟨fun g => g.drop g.state⟩

theorem Commonware.Std.FnSt.lends_eq {S F : Type} (g : Commonware.Std.FnSt S F) :
    Commonware.Std.Lends.lends g = pure g.state := rfl

theorem Commonware.Std.FnSt.drop_glue_eq {S F : Type} (g : Commonware.Std.FnSt S F) :
    core.mem.drop_glue g = g.drop g.state := rfl

/-! ## Callables without state

A callable whose captures no call changes is `Callable F`: its function and `drop`, what dropping
it runs, fixed where it is made. The extractor (DESIGN.md 4.4) gives this type to a callable type
parameter that is not threaded as an `FnSt`, and to a closure that owns a value whose drop runs
code. Its value carries its drop, as Rust's drop glue of a closure is the drop of its captures:

```text
 Rust                                      Lean
 maybe(c, move || { let x = d; x.id })     maybe c ⟨fun u => closure_0 d u, drop d⟩
 fn maybe<F: FnOnce() -> usize>(c, f: F)   maybe c (f : Callable (Unit → M Usize))
     if c { f() } else { 0 }                 if c then f.call () else do f.drop; pure 0
 cache.get(k, || 0)                        a closure that owns nothing whose drop runs code
                                           is its function: Callable.plain (fun u => ..)
```

Under an `FnOnce` bound a call uses the callable up: the body of an `FnOnce` closure drops what it
did not move out. Under `FnMut` or `Fn` a call borrows it and its owner drops it later. A closure
of kind `Fn` or `FnMut` called through `FnOnce::call_once` runs Rust's shim (`shim`): the call,
then the drop, which also runs while a panic of the call unwinds.
-/

/-- A callable without state: its function `call`, and `drop`, what dropping it runs. -/
structure Commonware.Std.Callable (F : Type) where
  call : F
  drop : M Unit

namespace Commonware.Std.Callable

variable {F β L : Type}

/-- A callable that owns nothing whose drop runs code: a function item, or a closure whose
captures drop without code. -/
def plain (f : F) : Callable F := ⟨f, pure ()⟩

/-- Rust's `FnOnce` shim for a callable `c` whose call borrows it: `m`, the call, then the
drop of `c`, which also runs where `m` panics. -/
def shim (c : Callable F) (m : M β) : M β := do
  let r ← M.unwinding [c.drop] m
  c.drop
  pure r

/-- `shim` for a callable that takes the drops of its caller's unwind edge as lent over its
mutable arguments (extractor fnstate.rs arg_lent): `call` gets `e`, the drop of `c` as a lent
entry, in front of `lent`, so it runs where the call panics, before the drops of the caller. -/
def shimLent (c : Callable F) (call : List L → M β) (lent : List L) (e : L) : M β := do
  let r ← call (e :: lent)
  c.drop
  pure r

@[simp] theorem call_mk (f : F) (d : M Unit) : (Callable.mk f d).call = f := rfl
@[simp] theorem drop_mk (f : F) (d : M Unit) : (Callable.mk f d).drop = d := rfl
@[simp] theorem plain_call (f : F) : (plain f).call = f := rfl
@[simp] theorem plain_drop (f : F) : (plain f).drop = pure () := rfl

theorem shim_eq (c : Callable F) (m : M β) :
    shim c m = (do let r ← M.unwinding [c.drop] m; c.drop; pure r) := rfl

theorem shimLent_eq (c : Callable F) (call : List L → M β) (lent : List L) (e : L) :
    shimLent c call lent e = (do let r ← call (e :: lent); c.drop; pure r) := rfl

/-- The shim of a callable that owns nothing whose drop runs code is its call. -/
@[simp] theorem shim_plain (f : F) (m : M β) : shim (plain f) m = m := by
  simp only [shim, plain, M.unwinding_cons_pure, M.unwinding_nil, pure_bind, bind_pure]

end Commonware.Std.Callable

/-- Dropping a callable without state runs its `drop`. -/
instance _root_.instDestructCallable {F : Type} :
    core.marker.Destruct (Commonware.Std.Callable F) :=
  ⟨fun c => c.drop⟩

theorem Commonware.Std.Callable.drop_glue_eq {F : Type} (c : Commonware.Std.Callable F) :
    core.mem.drop_glue c = c.drop := rfl

/-- `Option::map` (core/src/option.rs 1160-1168) with a callable that has state: `Some(x)` calls
it once on `x`, `None` does not call it. The callable is moved into `map` and dropped there,
after its call or unrun, and while a panic of its call unwinds: the call gets that drop as its
lent, so it runs on the state the call left. Either way the callable comes back, with the
state its call left, and the caller reads a borrowed place from it. -/
def core.option.Option.map'lend {T U S : Type} (self : Option T)
    (f : Commonware.Std.FnSt S (S → T → M (U × S))) :
    M (Option U × Commonware.Std.FnSt S (S → T → M (U × S))) :=
  match self with
  | some x => do
    let (u, f) ← Commonware.Std.FnSt.run f x (lent := [fun f => f.dropNow])
    f.dropNow
    pure (some u, f)
  | none => do
    f.dropNow
    pure (none, f)

theorem core.option.Option.map'lend_eq {T U S : Type} (self : Option T)
    (f : Commonware.Std.FnSt S (S → T → M (U × S))) :
    core.option.Option.map'lend self f
      = (match self with
        | some x => do
          let (u, f) ← Commonware.Std.FnSt.run f x (lent := [fun f => f.dropNow])
          f.dropNow
          pure (some u, f)
        | none => do
          f.dropNow
          pure (none, f)) := rfl
