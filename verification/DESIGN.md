# Rust to Lean 4 verification stack: design

This directory holds a Commonware-owned pipeline that turns the real Rust sources into Lean 4
definitions and checks safety and recovery theorems about them with the Lean kernel.

```text
 cargo (pinned nightly)                      lake build
 ┌───────────────────────┐   .lean files   ┌─────────────────────────────────────┐
 │ rustc + extractor      │ ─────────────▶ │ Extracted/*  (generated, never edited)│
 │ callbacks (pre-        │                │ Core/*       (monad, ints, loops)     │
 │ transform MIR)         │  externals.txt │ Std/*        (hand models of std)     │
 └───────────────────────┘ ─────────────▶ │ Runtime/*    (Blob crash model)       │
                                           │ Proofs/*     (theorems)               │
                                           └─────────────────────────────────────┘
```

## Generated first

The goal is a proof about the code that ships, and one that stays true as the code changes:
after a Rust change the Lean is regenerated, and every proof either still checks or fails.
Only generated Lean has that property. Lean written directly does not follow the code. A test
that compares it with the code is evidence, not a proof.

```text
 Commonware code                    always extracted, never modelled
 a dependency with Rust source      extracted, from the version Cargo.lock pins
 written directly in Lean           the meaning of Rust itself, and a stated assumption for
                                    what has no Rust source to read (operating system, FFI)
```

Everything written directly is an assumption. Each one is listed in `Std/README.md` with the
Rust item it stands for and with what would let it be generated. A dependency that is modelled
directly today, and a placeholder for an item of ours, are debts. `extractor/COVERAGE.md`
lists them. Differential tests check the extractor. They do not make a directly written
model acceptable.

## 1. Layout

```text
verification/
  DESIGN.md        this file
  targets.toml     what to extract, what stays opaque, what is erased
  extractor/       rustc driver crate (rustc_private, excluded from the cargo workspace)
  lean/            Lake package "Commonware"
    Commonware/Core/       semantics shared by all extracted code
    Commonware/Std/        hand-written models of core/alloc/std and third-party items
    Commonware/Runtime/    model of commonware_runtime traits (Storage, Blob, crash cuts)
    Commonware/Extracted/  generated files, one Types.lean and one Funs.lean per crate
    Commonware/Proofs/     theorems about Extracted, stated against Runtime
  differential/    Rust tests and a Lean executable that replay the same traces
```

## 2. Why MIR, and which MIR

The extractor never parses Rust. It reads MIR from rustc, so name resolution, type inference,
trait selection, macro expansion, pattern compilation and borrow checking are all done by the
compiler that builds the production binary.

rustc lowers a body through several MIR phases. The coroutine state-machine transform
(`StateTransform`, the source of `Pin`/`MaybeUninit`/`unsafe` state machines) runs inside
`mir_drops_elaborated_and_const_checked`. The extractor reads `mir_built`, which is earlier:

```text
 mir_built ──▶ mir_promoted ──▶ borrowck ──▶ drops elaborated + StateTransform ──▶ optimized
    ▲ read here (cloned before analysis steals it)
```

In `mir_built` an `async fn foo(args) -> T` is two bodies:

- the outer `foo`, which only builds the coroutine value from its arguments, and
- the coroutine body `foo::{closure#0}`, an ordinary CFG whose only unusual terminator is
  `Yield`.

Every `.await` is the same CFG shape (HIR desugaring, spans carry `DesugaringKind::Await`):

```text
 fut  = IntoFuture::into_future(expr)
 loop:
   pin  = Pin::new_unchecked(&mut fut)
   cx   = get_context(resume_arg)
   poll = Future::poll(pin, cx)
   switch discriminant(poll):
     Ready(v)  -> continue with v
     Pending   -> resume_arg = yield (); goto loop
```

The extractor recognises exactly this shape and replaces it with one monadic bind
(`let v ← Future.await fut`). A `Yield` that is still reachable after the rewrite is a hard
error. The borrow checker must still accept the crate: the driver lets compilation continue
after extraction, so a crate that fails borrowck fails the run.

The driver is used as `RUSTC_WORKSPACE_WRAPPER` under the nightly it pins
(`extractor/rust-toolchain.toml`, with `rustc-dev`). It clones `mir_built` for the
selected bodies in `Callbacks::after_expansion`, before `mir_promoted` steals them. Section 3
says which build profile that MIR comes from and what a proof about it covers in a release
build.

## 3. Configuration (targets.toml)

Per crate:

- `roots`: def-path globs to extract. A glob selects functions, or a whole trait impl named
  `SelfType::Trait` (all its methods are extracted and it becomes an `instance`). Local
  callees, closures, generic constants and data types are extracted transitively. A constant
  is a root when a pattern names it in full. So is a data type: its definition is generated
  without its functions, for a crate that imports it (utils `Shared`, which the page cache of
  the runtime holds). A pattern that matches nothing is an error.
- `opaque`: def-path globs that are referenced by name but not extracted. Each needs a
  hand-written Lean model. Use this to cut a layer boundary (for example `metadata::*`).
- `erase`: def-path globs for observability (`tracing`, metrics). Calls of matching items
  vanish under the rules below, erased types become `Commonware.Erased` (a unit type, Lean
  core owns the root name `Erased`). A macro that matches is erased as a region (section 5).
- Each `opaque` entry carries a reason after ` | `. A reason that starts with `blocked` marks
  a function that does not extract yet. A root pattern never overrides `opaque` or `erase`.
- `unsafe_models`: def-path globs of unsafe functions that extracted code may call. A call of
  any other unsafe function is a hard error. Each listed function needs a hand model that
  turns its safety condition into `massert`, so a proof has to discharge it
  (`IoBufMut::set_len`: new length within the capacity and every byte below it initialised).
- `quiet_drop`: def-path globs of data types whose destructor is assumed to only release
  memory and drop its type arguments. This is a stated assumption: a destructor on the list
  that panics or has an effect is not seen. A type with a `Drop` impl of its own, or with a
  field whose drop runs code, needs an entry that names it exactly with a reason after
  ` | `. A pattern alone covering such a type is a hard error at its drop. The types of core,
  alloc and std that drop only memory and their type arguments are listed with reasons in
  `extractor/src/drops.rs` (`STD_QUIET`). Any other std type is followed into its fields,
  and one with a `Drop` impl of its own is a hard error at its drop unless `drop_models`
  names it. The drop of any other type with a `Drop` impl is kept as an uninterpreted effect
  (section 5).
- `cells`: def-path globs of data types that hold a cell, which is state that can change
  behind a shared reference (`Cell`, `Mutex`, atomics, and whatever contains one by value or
  through `Arc`, `Box` or a reference). An entry may carry a reason after ` | `. Listing a
  type states that a copy of its Lean value is still right: the model is opaque, the state
  never changes what the program can observe, or the model keeps the state in the world.
  Any other type that holds a cell is a hard error where it is first named (section 4.4).
- `holders`: def-path globs of data types whose Lean model is a handle to a cell that holds
  a value of their last type argument, besides the locks and atomics of `Std/Sync.lean`
  (section 6.1). The value type of each gets the `Cell` instances it needs.
- `forwards`: def-path globs of traits whose impl for `&mut T` calls the same method on `T`
  for every method. Listing one states that, with its source as the reason. A `&self` method
  of such a trait called on a `&mut T` is then the call on `T` (section 4.4).
- `tickets`: def-path globs of future types whose await reads one reply that the world
  stores: a task or sync handle, and a `Shared` made from one. Section 4.4 says what the
  extractor checks about them.
- `no_drop`: def-path globs of data types whose own drop runs no code the model could
  observe. What such a value holds is still followed: a held value whose drop runs code is a
  hard error at the drop. A future held by a type that is also a ticket counts by its output,
  because only a ticket can be made into a ticket. An entry may only name a hand-modelled
  type: one that names a type whose definition is generated is a hard error, because that
  drop follows from its fields.
- `drop_models`: def-path globs of data types whose drop is a model of its own. The drops
  pass emits `<Type>.drop x` for such a value instead of `core.mem.drop_glue x`. A lock
  guard releases its lock there.
- `imports`: Lean modules that the generated `Stubs.lean` imports besides `Core` and `Std`.
  Importing `Commonware.Extracted.<crate>.Types`, `.Decls` or `.Funs` of another extracted
  crate gives its names up to that module, so they are not declared again. With `.Funs` the
  importing crate also takes the instances of the impls that crate extracted
  (`instances.txt`): storage gets `WriteOptions::SYNC`, `BitOr for WriteOptions` and the paged
  writer from the runtime crate that way. A data type of an imported crate (`types.txt`) is
  used like a local one: naming it asks for the instances its definition needs, and a
  function of an imported crate follows the conventions of generated code.
- `base`: def-path globs of data types that go to `Base.lean`, together with the types they
  need. `type_imports`: hand-model modules that `Types.lean` imports. A hand model that
  uses a type of the crate, and that other types of the crate use, sits between the two:
  `Std/Handle.lean` imports the base file for `commonware_runtime.Error`, and the paged
  writer has a field of type `Handle`. The names of such a module get no generated
  declaration.

An erased call vanishes. Its result stays bound when it is `()`, becomes the one value of
`Commonware.Erased` when its type is erased, and must be unused otherwise. A method of any
trait called on an erased value (`Deref` on a registered metric) is erased too, and so is
a field read out of erased state. An erased call must not carry effects in its arguments:
one that takes a closure, a function, a future, a `&mut` to state that is not erased, or
state that can change behind a shared reference (`Span::in_scope(|| ..)`, an `&AtomicUsize`
inside a struct) is a hard error. The argument is searched through its fields, variants,
captures, type arguments and referents (`walk.rs`). When an erased macro region is skipped, the
locals of type `()` or of an erased type that it assigns are bound on the bypass, because
they have only one value. Any other local it assigns must not be read outside, and a return
counts as a read of the return place.

Every entry of `opaque`, `unsafe_models`, `erase`, `quiet_drop`, `cells`, `holders`,
`forwards`, `tickets`, `no_drop`, `drop_models` and `counted_arcs` carries a reason after
` | `, and a missing or empty one is an error. `extractor/TRUSTED-RULES.md` lists them with
the tables and rules of the extractor that a reviewer must trust. extract.sh writes it from
those tables and this file (`trust.rs`), and check.sh fails when it is stale.

`targets-survey.toml` has the same format. It holds targets that extract but whose Lean
output does not build yet. Its output goes to `extractor/survey`, which lake does not build,
and only its coverage table is used.

Each crate gets these generated files, in import order:

```text
 Stubs.lean      declarations of external types and classes (see below)
 Base.lean       the data types named under base, when there are any
 Types.lean      the other extracted data types
 Decls.lean      declarations of external instances and functions
 Funs.lean       extracted functions and instances
 externals.txt   every referenced item that is not extracted
 names.txt       every Lean name these modules define, read by crates that import them
 instances.txt   the heads of the instances of extracted impls, read the same way
 types.txt       the names of the extracted data types, read the same way
 reqs.txt        the instance binders of every definition and instance, read the same way
 unextracted.md  the used items that are not generated: every Commonware one, counts for the rest
 coverage.md     the status of each function in the touched source files
```

**Generated declarations.** An external item without a hand model gets a declaration with
the exact shape extracted code expects and no behaviour, so the output builds before every
model exists. A function is an `opaque` constant whose type follows section 4 from the
declared Rust signature. A type is `opaque`, or a copy of its real definition when extracted
code uses its constructors or fields. A trait is a class with its associated types and
constants. When the crate has a local impl of the trait, the methods it uses are class
fields, with an uninterpreted default where Rust has a default body. Otherwise a method is
a function of its own that takes `Self` as a type argument. An impl of another crate is an
instance that gives the associated types and leaves every method uninterpreted
(`Commonware.Std.Opaque.pick` with a tag of its own). The extractor reads the names, class
fields and instance heads that the hand models declare (the Std modules the crate imports)
and never declares one of them again. A hand model replaces a declaration by defining the
same name. `extractor/COVERAGE.md` is assembled from the coverage files on every run.

Every run writes `Extracted/<crate>/externals.txt`: each referenced item that was not
extracted, with its Rust signature. That file is the exact list of hand-modelled assumptions.

### 3.1 Which build the extracted MIR is

`extract.sh` runs `cargo check --lib` in the dev profile, so the MIR is `mir_built` with
overflow checks on and debug assertions on. The driver refuses a crate built with either off.

```text
                         extracted MIR     this workspace's release    a dependent's release
 overflow checks         on                on                          its own choice (default off)
 debug_assert!, cfg      present           absent                      absent
```

A proof that a generated function never panics, for all inputs its premises allow, carries
over to a release build of the same source as follows:

- Overflow. Every `+`, `-`, `*` and shift is a checked operation that panics in Lean. A
  no-panic proof shows none of them overflows, so a build that wraps instead computes the
  same values.
- Debug assertions. A `debug_assert!` is a panic path in the extracted code. A no-panic proof
  shows it never fails, so a build without it takes the same path. Code under
  `cfg(debug_assertions)` that does more than assert is a different program in release: the
  extracted crates have none today, and such code must be erased or the proof does not apply.
- What it does not cover: the compiler's code generation and optimiser, and the hand models
  in Std, which are assumptions. Inputs that the premises exclude are not covered either.

### 3.2 Reproducible output

Generated files depend only on the sources, `targets.toml`, the Std models, the pinned
compiler and the extractor. A source location never names a path of the machine: the
toolchain directory, `CARGO_HOME` and the registry index become `<rust>/`, `<cargo>/` and
`<cargo-git>/` (`extractor/src/portable.rs`). `reqs.txt` names an item by its crate name and
def path, not by its def path hash, because cargo derives a workspace crate's stable crate id
from the workspace path and both halves of the hash depend on it.

Every generated file starts with a provenance line: the extractor version, the rustc version
string and a hash of the targets file. The revision of the extracted sources is not in it,
so a commit that leaves the generated text alone leaves the files alone.

`verification/check.sh` regenerates everything into a temporary directory and fails on any
difference from the checked-in tree, on an absolute path in a generated file, and on a
Commonware item that is written directly or declared but not listed in
`extractor/not-generated.allow`. A line of that file that matches no item fails as well, so
the file lists exactly the items that are not generated. The runtime traits `Blob`, `Storage`, `Clock` and `Supervisor` are
the runtime boundary and are not listed.

## 4. The Lean target language

This section is the contract between the extractor and `Commonware/Core`.

### 4.1 Monad

```lean
inductive Prog (α : Type) where            -- a program: a tree of effects
  | ret (a : α) | panic | div              -- div: not unfolded further (out of fuel)
  | ub | abort                             -- undefined behaviour, std::process::abort
  | op (e : Eff) (k : e.Resp → Prog α)     -- Eff: draw | emit | issue req | wait t | poll t
                                           --      | cell op (section 6.1)

structure M (α : Type) where               -- what extracted code returns
  tree : Nat → Prog α                      -- tree n: every loop cut off after n iterations
  mono : ∀ n, (tree n).le (tree (n + 1))   -- more fuel only replaces div by more program

abbrev Future (α : Type) := M α            -- a future is a suspended computation
abbrev Future.await (f : Future α) : M α := f

inductive Outcome (α : Type) where         -- what an interpreter returns
  | ok (a : α) (w : World) | panic | ub | crash (w : World) | div   -- abort runs to crash w
```

A computation is a tree and has no state of its own. An interpreter runs it on a `World`
(`M.run m fuel w : Outcome α`, executable), two trees can be interleaved one effect at a
time, and a tree can be dropped half way. That is what makes pending work, `join`, `select`
and cancellation expressible. A function `World → Outcome α` cannot express them, because it
runs every operation to completion.

```text
 why fuel       an inductive tree is finite, so a loop is unfolded n times and then div.
                Trees are not chain complete, so partial_fixpoint is not available.
 why monotone   with it, all large enough fuel give one outcome: M.result m w, the meaning
                of m on w. wp is stated on M.result, so its rules are equalities and no
                theorem mentions fuel. A run that does not run out of fuel shows the result.
 who sees it    nobody. pure, bind, rustLoop and the primitives build monotone families,
                and extracted code uses nothing else.
```

`Eff` and its responses are closed and first order, so `Prog α`, `M α` and `Future α` live
in `Type` and bind freely with each other. `World` is defined in `Core/World.lean`: the disk
(`Runtime/Disk.lean`), the requests that were issued and are still pending, the replies of
completed requests, the oracle and a trace. The oracle is an infinite stream of answers that
resolves every nondeterministic choice: schedules, completion order, injected failures, crash
points. A theorem for every world covers all of them, including failures that never stop. A
store of typed cells must be first order, not a list of `(α : Type) × α`.

`M.ub` is undefined behaviour. `Post` has no field for it, so no `wp` fact accepts it: every
`wp` fact also says that the code reaches no UB. `M.abort` (`std::process::abort`,
`handle_alloc_error`) is a crash at the world where the process ends itself (section 7). A
footprint (`M.Within`) and a lock invariant (`M.Until`) speak about effects only: whether code
has a meaning depends on the world, as every memory row (`Core/RawMem.lean`) reads a cell and
reaches `ub` on a dead or foreign allocation. So their rules conclude `wpd m Q w` ("`Q` holds
unless the outcome is UB"), and `wp_and_wpd` adds such a fact to a `wp` fact of the same code.
`Keeps` (section 4.6) rules UB out from the worlds of its invariant.

Every extracted function returns `M ρ`. Core provides `M.panic`, `M.unreachable` (same
outcome as panic, different name for readers), `massert (b : Bool) : M Unit`, and

```lean
def rustLoop {S R : Type} (body : S → M (S ⊕ R)) (init : S) : M R   -- by recursion on the fuel
```

A function that reaches itself, by a call of itself or through a callee that takes the
instance of its own impl, is the least fixed point of its body (`Core/Fix.lean`):

```lean
def M.fix (F : (A → M B) → A → M B) (hF : M.FMono F) (a : A) : M B   -- n levels of calls at fuel n
```

The extractor writes the body over the tuple of the parameters (a definition whose name ends in
.body), proves it monotone by the tactic `fmono_step` (a theorem whose name ends in .body_mono,
whose doc names the Rust function and its location), and inside the body the instance of the
impl is a function of the method (a definition whose name ends in .of, `assemble.rs`
`fixed_point`), as for `commonware_runtime.utils.buffer.paged.read.ReplayBuf.Buf.copy_to_bytes`.
A recursion that never returns is `div`, where Rust overflows its stack. `M.fix_unfold`
(`Core/FixLaws.lean`) gives the body with the function on every world, and `M.fix_least` that
it is unfolded no further than any function that its body does not unfold further. The tactic
does not prove a body monotone when the function is kept in data (a Debug impl that formats its
own type): the Lean build fails at that theorem. Hard errors with a location: two or more
functions that reach each other (also through a closure, an async body or a stored future), a
function with type parameters or instance binders that reaches itself, a recursive function
that takes its caller's drops as lent (a method of `LENT_METHODS`, a function that sync_lent
names), and a destructor that reaches itself (a type with a field that names it again and needs
a drop, `emit_types.rs`, or a Drop impl whose drop drops a value of its own type). TRUST.md,
section Recursion, states the outcomes.

For hand models: `M.issue req : M Nat` submits a storage request and returns its ticket,
`M.wait t` blocks until it has completed, `M.poll t` asks without blocking. `Future.join` and
`Future.select` poll futures inside one task, `M.join`, `M.select` and `M.joinUntil`
interleave tasks, and `Future.poll f : M (Option α × Future α)` polls a
future once (`now_or_never`) and returns the rest of it. `M.cancel f` is the drop of a future
where it stands, `M.onDrop` and `M.withDrop` represent what an async body owns in Core (not yet
emitted by the extractor, section 6).

### 4.2 Names

A Rust def path maps to a dotted Lean name: crate, modules, then the item.

```text
 commonware_storage::journal::durability::{impl#0}::observe
   -> commonware_storage.journal.durability.Barrier.observe      (inherent impl: self type name)
 core::num::<impl u64>::is_multiple_of   -> core.num.U64.is_multiple_of
 <T as Trait<G>>::method                 -> Trait.method (Self := T) (G := G) args
 f::{closure#0}                          -> f.closure_0
 impl Write for Checksum { fn write }    -> ...Checksum.Write.write   (trait impl: Self.Trait)
 impl From<metadata::Error> for Error    -> ...Error.From_commonware_storage_metadata_Error.from
 Barrier::boundary (Barrier has a field boundary)  -> ...Barrier.boundary'
 <&mut T as Trait>::method(r)            -> Trait.method'mut (Self := T) r    (section 4.4)
```

- Two trait impls of one module whose names agree after the rule above name the type
  arguments of their trait arguments too: `From<Vec<u8>>` and `From<Vec<IoBuf>>` for one type
  are `From_alloc_vec_Vec_U8_Global` and `From_alloc_vec_Vec_IoBuf_Global`, and
  `From<[u8; N]>` next to `From<[IoBufMut; N]>` is `From_Array_U8`. An impl alone keeps the
  short name.
- Two impls whose Lean instance heads agree are a hard error that names both. Arrays, slices
  and shared references to them are all `Array T` in Lean, so `From<[u8; 4]>` and
  `From<&'static [u8]>` for one type would be one instance, and every use would take the
  last one.
- A const parameter of a trait impl that its Lean instance head does not name (it only sizes
  an array) is no binder of the instance or of its methods. A method that uses it as a value
  is a hard error, since no use of the instance could give it.
- A structure field owns the Lean name `Type.field`, so a method with the name of a field of
  its self type takes a prime. No Rust identifier contains a prime, so primed names cannot
  collide. Two items that still map to one Lean name are a hard error.
  The rule looks at every field of a type of this crate and of a type that an imported crate
  extracted, because the Lean structure has them all, and only at the public fields of any
  other type (`CacheRef::page_size` is `CacheRef.page_size'` in the runtime crate and in storage).
- Generic arguments are passed by name with the Rust parameter names
  (`Option.ok_or (T := U64) (E := Error) x e`). Lifetimes, `impl Trait` parameters and closure
  types are left to inference. A hand model must use the same parameter names.
- Traits are Lean classes with `Self` as the first parameter. Associated types and constants
  are class fields (`Storage.Blob E`, `FixedSize.SIZE A`). A selected local impl becomes an
  `instance` whose fields are its methods, types and evaluated constants. Trait calls always
  go through the class, also for std traits, whose instances live in `Std`.
- A function item used as a value (`opt.map(u64::from)`) is the Lean function itself.
- Instance binders are the obligations a definition uses, not the bounds it declares: every
  trait reference in its body, in its types (associated types), in the where clauses of the
  external items it calls and in the binders of the extracted items it calls. Each one is
  resolved the way rustc resolves it. When rustc selects an impl, Lean finds the instance
  of that impl, so there is no binder, and the where clauses of the impl are resolved in
  turn. Only a reference that rustc takes from the bounds in scope becomes a binder. A
  binder for an impl-resolved reference would be wrong, not just noisy: it would hide the
  associated types of the instance.
- A bound that fixes every associated type of a trait (`I: Iterator<Item = u8>`) cannot be
  an instance binder: Lean would not see the type. For a class without other fields the
  definition builds the instance itself (`letI : Iterator I := { Item := U8 }`). A
  hand-written class with methods needs help from its model: a second class for the bound,
  named after the fixed types, with the methods as fields, and an instance of the first
  class from it. The definition and its callers take that class as a binder
  (`K: Read<Cfg = ()>` is `[commonware_codec.codec.Read.Cfg_Unit K]`). Without that class
  the bound is a hard error.
- The hand models of std collections compare keys with a pure Lean function. So a binder
  for `Ord` comes with `[_root_.Ord K]`, and one for `Eq` with `[DecidableEq K]`. Stated
  assumption: for every type used as a key, the Lean instance agrees with the Rust impl,
  and that impl is a pure total function.
- `Clone` is a class of `Std` with the method `clone`. A local impl is extracted like any
  other, derived or not. For an impl of another crate the instance is generated without its
  body in two cases, where the clone is known to be a copy: the primitive types, whose impls
  in `core` are `*self`, and a derived impl of a type that also derives `Copy` and has no
  generic parameter, for which the derive emits `*self`. Any other impl of another crate
  stays uninterpreted until that crate is extracted.
- A reference is its referent in Lean, so Lean would answer the clone of a reference (core's
  `impl Clone for &T`, which copies it) with the referent's own Clone. That goal is never
  left to Lean's search: where rustc chose that impl for an obligation of a call, the head of
  the call binds the goal with `letI` to `core.clone.Clone.ofRef`, which returns its
  argument, and Lean tries a local instance before any global one (`dup(&c)` is
  `(letI : Clone C := Clone.ofRef; dup (T := C)) c`). A call that also asks for another
  instance at the same Lean goal is a hard error. The same holds for the destructor of a type
  that rustc gives no drop glue while a type it holds runs code (`&B`, a borrowing iterator):
  it is bound to `core.marker.Destruct.none`, and a call with another goal that holds the type
  is a hard error when the type holds a reference to a value whose drop runs code (a borrowing
  iterator has a Lean type of its own, which no owned value shares).
- In the same way Lean would answer `IntoIterator` at `&C` with the impl by value, whose
  iterator owns the elements. Where rustc chose an impl of `IntoIterator` for a shared
  reference, the head binds the goal to its hand model at `C` (`IntoIterator.ofRef` over the
  instance of `IntoIterator.Ref C I`, or `IntoIterator.Pinned.ofRef` when the callee takes
  the bound as the class `Pinned`), and each goal of the call at its iterator or item to the
  instance at the type rustc normalizes it to (Lean does not reduce the projection through a
  local instance). A `C` without such a model, the impl for `&mut C`, a callee of an imported
  crate (whose binders do not say whether it takes `Pinned`) and a call that also asks for
  the impl by value at `C` are hard errors.
- A drop of a value whose type holds a reference to a value whose drop runs code is a hard
  error, at a drop site, a destructor binder or a field of a generated destructor: the Lean
  destructor of a tuple, an array or a data type drops each part of its Lean type, which has
  the referent in place of the reference (`(B, &B)` is `B × B`). A model that drops the
  items of an iterator (`Iterator::filter`) asks for the destructor of `Self::Item`, so an
  item that is a reference drops by `core.marker.Destruct.none`.
- A local impl for a type that Lean writes as its content (a reference, `Box`, `Pin`, an
  `Arc` or `Rc` that does not count) has no instance of its own, so a use that rustc resolves
  to it is a hard error. A conversion `From<S>` into such a wrapper is the identity in Lean, so
  it is accepted only where std moves or copies bytes: `S` is the wrapper, its content, a
  `Vec` or `String` of it, or a slice of `Copy` elements.
- Instances by name (overlap.rs, destructs.rs): every instance argument of a Rust trait in
  generated code is the instance of the impl rustc chose, named by the extractor. Wrappers are
  not the only types the translation merges: `Vec<T>`, `[T; N]` and `[T]` are all `Array T`,
  `String` and `str` are `String`, so a hand model of one impl can meet the goal of another
  (`<[u8; 4]>::default()` would take the empty `Vec` of `Default for Vec<T>`). Lean's search
  therefore chooses among no instances: the head of each call binds them with `letI`, deeper
  instances outside the ones that take them as arguments.

  ```text
   rustc chose                                generated code passes
   an impl with a generated instance N        (self := N) at a method of the class, else letI N
   an impl with a hand model (NAMED)          letI of the row's name; a hand instance at the goal
                                              without a row is a hard error
   an impl of another crate without either    letI of its stub, whose binders are the impl's
                                              where clauses and whose methods are uninterpreted
   a builtin impl (Clone of (), a pair, a     letI of the term of its row of BUILTIN
   Copy closure or a function)                (builtin.rs); any other builtin Clone is refused
   an impl of FORWARD (Display for &T)        the clause below it (T: Display), whose Lean goal
                                              must be the same. An impl at a Pin over a pointer
                                              that is no reference and no Box is a hard error
   a where clause of the caller               the binder of the definition
   the drop glue of a type                    letI of its destructor by rustc's type: generated
                                              D.instDestruct (wired to D's Drop impl, which
                                              must be extracted), the named hand instance, or
                                              Destruct.none where rustc gives no drop glue and
                                              a part is held by reference (destructs.rs)
  ```

  A row of NAMED lists the named hand instances of one impl, and a use takes the one whose
  head meets its goal and fixes every variable of the instance. The instances an instance
  takes are bound outside it, each by the same rule: the where clauses of its impl, the
  supertraits a hand class takes in its header (`IndexMut` takes `Index`), and the destructors
  a hand model takes as binders (`[core.marker.Destruct T]` of the iterator of `Chain`), by
  the Rust type of each. A callee that takes a bound fixing
  associated types as the class of that bound (`[Read.Cfg_Unit K]`) gets the instance of that
  class for the impl rustc chose. So does a callee, generated or a hand model, that takes a
  bound `I: IntoIterator` as `[IntoIterator.Pinned I T]`: the row of NAMED of the impl lists
  its instance at that class (`instIntoIteratorPinnedIter` for `impl<I: Iterator>
  IntoIterator for I`), bound with the destructors of the iterable and of an item by their Rust
  types. Two letI of one call whose goals meet in Lean with different
  instances are a hard error, and so is a goal left to Lean's search that meets a letI of the
  same call, which the search would take.

  The build enforces this (Core/ExtractedGuard.lean): each generated file starts with
  `extracted_no_search`, which hides from Lean's search every imported instance of a Rust
  class, and hides each instance it declares right after it. `Commonware.Std.TypeEq`, which a
  hand model takes to state that two types are the same, is hidden as well but for the
  identity. So an instance argument that no letI, binder of the definition or bridge gives
  fails to elaborate at its line, and `extracted_end` fails while an instance of the file is
  visible. The bridges of guard.rs (`instPinnedItem`: `Iterator.Pinned I T` from
  `Iterator I`) and the generated instances tagged `extracted_bridge` (`Read.Cfg_Unit.toClass`)
  give an instance that the code names at another class. Lean's search may use them, and the
  guard checks that every instance binder of each is of a Rust class or `TypeEq`. A goal at
  the class of a bound whose impl is a hand model is left to such a bridge. Goals at the
  `impl Trait` result of a generated function are resolved at its hidden type, the type Lean
  writes, where rustc's codegen selects the impl. The Lean classes `Ord`, `DecidableEq` and
  `OfNat` give keys and literals their meaning: they are hidden too, but for the canonical
  instances that guard.rs lists as bridges (the order, equality and literals of the scalars,
  strings, options and arrays) and the `DecidableEq` a generated type derives (plain_eq). The
  classes of the models (`Commonware.Cell`, `Awaitable`, `ItemDrop`, ..) stay visible, and no
  two instances of one of them may meet one goal: each generated file checks the instances it
  sees, and Core/LibraryChecks.lean the whole library (`#check_unique_instances`), so the
  order of the imports chooses no instance anywhere. The classes still outside the guard are
  printed in TRUSTED-RULES.md (guard.rs OPEN_CLASSES), and each generated file names them:
  its last line fails when a declaration takes an instance of any other class that is not
  guarded (`checkOpen`). A default instance escapes hiding, so only a bridge may be the
  default instance of a guarded class.

  A `&mut [T]` that is a trait argument itself is the value `core.slice.MutSlice T`, a
  type of its own, and not a wrapper here.
- The destructor of a type is the class `core.marker.Destruct`, named after the Rust trait
  of every type that can be dropped. `core.mem.drop_glue x` is its method. A definition
  that drops a value asks for the destructor of each type parameter and associated type
  that the drop reaches, as instance binders (`[core.marker.Destruct K]`). Integers, `bool`
  and `()` have the instance that does nothing. Every extracted data type gets a generated
  instance: the destructors of its fields in declaration order, without the fields whose
  drop runs no code the model could observe (the rule of the drops pass), one stack entry
  each (`M.dropParts`), as rustc's drop glue calls them: after a field's drop panics the
  later fields still drop, and a drop method of a `Drop` impl comes first. `Std` has the
  instances of `Option`, `Result`, pairs, arrays and the map and set models, which drop
  their contents in order. A type with a `Drop` impl, a type with a drop model, a
  recursive type and a type without an instance of its own have an instance of low priority
  whose method is uninterpreted.
- A trait without items of its own only bundles its supertraits (storage `Context` is
  `Storage + Clock + Metrics`), so a bound on it stands for those. Auto traits and closure
  bounds need no instance. A trait with items is one obligation, and its supertraits are
  the business of its class. A local trait with items is not extracted as a class yet: a
  use of one is a hard error until it is listed under `opaque`. Its class then has every
  method as a field, and is the one declaration of the trait for all crates.
- A provided method of such a trait (one with a default body) that no `opaque` pattern
  covers and no impl visible from the crate of the trait replaces is extracted from that body
  as a function over any instance of the class: `Clock::timeout` is
  `commonware_runtime.Clock.timeout {Self} [Clock Self] ..`, and the class has no field for
  it. A call through the trait has the same text either way.
- When an impl replaces such a method, the method is a field of the class without a default,
  and its default body is `Trait.m.default`: a function of the fields the class declares
  before it, and of the supertrait instances it asks for at `Self`. The instance of every
  impl that does not replace the method sets the field to that function at the impl's type,
  and binds each supertrait instance by name to the instance of the impl rustc chose there:

  ```text
   impl Buf for Copying {}      take_owned := (letI : bytes.Buf Copying := <impl bytes::Buf for
                                    Copying>; Buf.take_owned.default (Self := Copying))
  ```

  A default body that calls a field declared after it, calls its own method, or asks at
  `Self` for an instance other than a destructor, the size of `Self` or a supertrait is a
  hard error, and so is a supertrait instance that no generated instance and no named hand
  model stands for.
- A definition asks its caller for every binder of the definitions it calls and of the
  instances it uses, in terms of its own parameters. For a callee or an instance of an
  imported crate the binders come from that crate's `reqs.txt`, where each one is a trait
  reference over the parameters of its item, written with def path hashes. Without this a
  caller would leave the binder to Lean, which could settle for an instance of lower
  priority, such as the uninterpreted destructor. `extractor/checks/fallback-uses.lean`
  lists every use of that destructor at a type that depends on a binder.
- An instance generated for an impl of another crate has low priority. A hand-written
  instance that also matches the type is the model, and it wins.
- A call of a trait method that rustc resolves to a method of the impl being extracted is
  a call of that definition. Through the class it would need the instance of the impl,
  which only exists after all its methods.
- The field of a generated class asks for the bounds of its method and for their
  supertraits (`read_cfg` takes `impl Buf`, and an impl may call a `bytes::Buf` method on
  it). A call through the class supplies the same binders.
- A bound that fixes associated types of a generated class with methods is a generated
  class of its own, written next to the class with an instance of low priority from it:
  `K: Read<Cfg = ()>` is `[commonware_codec.codec.Read.Cfg_Unit K]`. An extracted impl whose
  associated types match gets an instance of that class too. A type fixed to the type
  that has the bound is named `Self` (`Shl<usize, Output = Self>` is `Shl.Output_Self`).
- An instance with associated types comes with the destructor of each one
  (`Destruct (Read.Cfg X) := the destructor of ()`), because Lean does not reduce an
  associated type while it searches for an instance.
- A data type of another crate that holds values of a type parameter asks for the
  destructor of that parameter, also when a bound says that its drop runs no code
  (`RangeInclusive<T>` with `T: Copy`). Lean finds the destructor of such a type through
  the instance of its model, and inside a generic definition only a binder can supply the
  destructor of `T`. `PhantomData` holds no value and asks for nothing.
- Limit of the slice model: a slice is a Lean array, and its length as a `usize` is only
  right below 2^64 elements. A lemma about a read through `bytes::Buf for &[u8]` carries
  the hypothesis `size < 2^64`. A slice type that carries the bound belongs to the memory
  model of the next phase.
- A trait object other than `dyn Future` is an opaque type named after its trait
  (`core.error.Error.Dyn`). A value of it can be stored, moved and dropped. Making one is
  an unsizing cast, which is a hard error, with one exception: a shared reference unsized to
  `&dyn Debug`, which `derive(Debug)` hands to the formatter's builders, is the record of the
  `fmt` of the impl rustc chose at its referent, bound by name
  (`core.fmt.Debug.Dyn.ofRef`, Std/Formatter.lean). The builtin impl `Debug` of a trait
  object whose trait has `Debug` as a supertrait formats a type the object does not name: its
  instance, made with the trait object's type, keeps the uninterpreted class default
  (extractor/src/builtin.rs).
- Trait impls are discovered on demand. The local impl that rustc selects for a used trait
  reference is extracted with all its methods and emitted as an instance before its first
  user, also when the impl is generic. If it cannot be extracted the run stops with the
  location inside the impl. An impl of another crate or of an opaque item is listed in
  `externals.txt` as `instance <trait reference>`.

### 4.3 Types

```text
 u8..u64, usize, i8..i64, isize   U8..U64, Usize, I8..I64, Isize (Core, over Lean UIntN/IntN.
                                  Usize and Isize are 64-bit structures, distinct from U64, I64)
 bool, (), (A, B), [T; N], [T]    Bool, Unit, A × B, Array T
 &T, &mut T, Box<T>, Arc<T>, Rc<T>   T   (see 4.4 for &mut, 6 for interior mutability)
 Pin<&mut T>, Pin<&T>, Pin<Box<T>>   T   (a Pin over another pointer is refused: Rust reaches
                                  the pinned value through that pointer's Deref, types.rs unpinned)
 Box, Vec, Arc, a collection over  as over the global allocator. Another allocator is refused,
 an allocator A                    and so are a parameter of the crate that its bounds (with
                                  their supertraits) make an allocator and a crate that sets
                                  a #[global_allocator]: the models allocate and free without
                                  running code (types.rs Cx::custom_allocator, emit_fn.rs
                                  binder_list, extract.rs run)
 struct / enum                    structure / inductive, generated in Types.lean, same field
                                  and variant names and order
 Option, Result                   Option, core.result.Result (Ok | Err)
 closure                          A → B → M C  (captures applied when the closure is built)
 fn pointer fn(A) -> B            <crate>.FnPtr.fn_oA_c_s_d_g_sB (its Rust text, escaped): the
                                  code of the function it points to (below)
 impl Future<Output = T>, dyn Future<Output = T>,  Future T
 and the result of a trait method declared
 `-> impl Future<Output = T>`
 the coroutine of an async fn or block             Future (T × S1 × ...), one S per &mut it
                                                   captures (section 4.4)
 erased types, ResumeTy, Context<'_>              Commonware.Erased
 str, !                           String, Empty
 a type parameter bounded by Future<Output = T>    Future T
 a type parameter bounded by FnOnce(A) -> R        A → M R
 impl Trait results that are not futures           _ in extracted code (Lean infers the hidden
                                                   type from the body), an opaque type in a
                                                   generated declaration
 the result of a trait method declared             a field of the class before the field of the
 `-> impl Trait` that is not a future              method (commonware_runtime.Blob.read_many_Hidden),
                                                   which each instance sets to the type its method
                                                   returns. A provided method whose default body
                                                   is not generated has an uninterpreted default.
                                                   No field, and a refused call through the class,
                                                   when the hidden type depends on a type parameter
                                                   of the method or its default body is generated
 any other type of another crate  its def path applied to its type arguments
                                  (alloc.string.String, commonware_runtime.Handle T), a hand model
```

- A future that is a data type (`Handle<T>`, `Shared<F>`, `Join<A, B>`) is awaited through
  the model of its type: `<Type>.await fut`. Passed where a callee expects a type parameter
  bounded by `Future`, it is wrapped the same way. `into_future` is the identity for every
  type that rustc proves implements `Future`.
- A data type whose fields name associated types (`E::Blob`) takes the instances as binders
  (`structure Foo (E : Type) [Storage E]`), and every definition that names the type asks
  for them.
- A constant of a data type is a named item: extracted from its own body when it is local,
  declared when it is not. A tuple struct or variant constructor used as a function is the
  Lean constructor returned in `M`.
- An extracted data type derives `DecidableEq`, `Repr` and `Inhabited` when its Rust definition derives
  `PartialEq` and `Eq`, has no parameter and at least one value, and every field is plain data
  (integers, `bool`, arrays and tuples of them, local types of the same kind). Lean equality is
  then the equality that the derived impls compute.
- A tuple struct has fields `_0`, `_1`. A struct value is built with `Type.mk`, an enum value
  with `Type.Variant`. A one-element tuple is its element.
- A shared reference is a frozen copy of the value, so a type with interior mutability must
  be a hand model whose value is a handle (section 6). Every such type is outside the
  extracted crates and therefore shows up in `externals.txt`.
- A trait object other than `dyn Future` is a hard error unless its type is erased.
- In a crate whose targets list `dyn_futures`, a `dyn Future<Output = T>` is the data
  `Commonware.DynFut T`: the code of its async body, its captures (`Cell.enc`) and the answers
  of its polls, so a lock can hold it (Core/DynFut.lean). An async block that a selected
  function boxes (`Box::pin` and an unsizing cast, or `FutureExt::boxed`) is
  `DynFut.mk "<closure>" (Cell.enc captures)`, and a table per output type, generated after the
  last body, maps the code to the body. Await, poll and drop run the body after the recorded
  answers. Every other way to make a dyn future is a hard error (extractor/src/dynfut.rs).
- A fn pointer is data too: the code of the function it points to (extractor/src/fnptr.rs).
  Each fn pointer type, its regions erased, is an inductive of the crate with one constructor
  per function item or closure without captures that some body of the crate, generated or not,
  makes into a pointer of that type (rustc's typeck adjustments ReifyFnPointer and
  ClosureFnPointer). Its Cell instance is the constructor's index, and it drops nothing. A
  coercion is the constructor, and a call matches on the code, each arm the Lean value of the
  function, so the caller follows every function the pointer may call:

  ```text
   Rust   (b.insert)(&mut c, 7)          b.insert : k.FnPtr.fn_o_rmut_sCache_m_su64_c
   Lean   ((match b.insert with | .«Cache::cache» => k.Cache.cache | ..) : k.Cache → U64 →
            M (Unit × k.Cache)) c 7
  ```

  The list is closed because nothing else makes a value: an item that rustc exports and whose
  declared type names a used pointer type, where a caller outside could hand in any function,
  and an item of another crate whose declared type names a fn pointer, are hard errors. So are
  a fn pointer type that names a type parameter, is unsafe, has another ABI or takes or returns
  code, a coercion at a type parameter of its body to a type that may be a used one (each
  instance is another function), and a call through a pointer inside a function it may call.
  Comparing, hashing, ordering or formatting a pointer and casting it to an integer have no
  model: rustc fixes no address for a function.

### 4.4 Mutable references

Lean values are immutable, so `&mut` is compiled away using what the borrow checker proved.

```text
 Rust                                Lean
 fn f(&mut self, x: A) -> R          def f (self : S) (x : A) : M (R × S)
 r = &mut p.a; g(r, y)               let (t, new) ← g p.a y;  let p := { p with a := new }
 r = &mut p.a; *r = v                let p := { p with a := v }
 r = &p.a                            let r := p.a            (shared: a frozen copy)
```

- A `&mut` parameter is passed by value and returned next to the result, in parameter order.
- A local of type `&mut T` is not a Lean variable. A forward dataflow pass maps it to the place
  it borrows, and every read or write through it is rewritten to that place at the point of
  use. Nothing is copied when the borrow is made, so two-phase borrows need no special case.
- The mapping is only used while it is sound. Two predecessors that disagree on the place, an
  index local of the place that was reassigned, and a `&mut` stored in a struct, tuple or
  closure are hard errors.
- A function that returns a mutable reference into one of its arguments
  (`IndexMut::index_mut`, `Option::as_mut`, `BTreeMap::get_mut`) has a write-back model. It
  returns the result with the reference replaced by its referent, and a function from a new
  referent to the new value of the borrowed argument. The reference becomes a Lean variable
  that holds the referent, and every write through it is followed at once by the write-back
  into the borrowed place. When the reference sits inside the result (`Option<&mut T>`), it
  is followed once it is matched out. The result must hold exactly one mutable reference,
  into exactly one argument. `Option::unwrap` and `Option::expect` also take the reference out
  of its carrier: their result is the reference variable, which keeps the write-back.
  Passing the carrying value to any other call (`identity(m.get_mut(&k))`),
  two references (`split_at_mut`) and a reference that borrows no argument (`Box::leak`) are
  hard errors. The write-back stays with the reference variable after its scope ends, because
  a reborrow of the referent can outlive it (`let slot = match m.get_mut(&k) { Some(s) => s,
  None => return }`). When the reference variable is assigned again while such a reborrow
  lives, every mapping through its old referent is poisoned and a later use is a hard error.

- An extracted function can return a mutable reference into one `&mut` parameter, alone or
  inside a value (`Option<&mut V>`). It returns the result with the referent in place, the
  write-back function, and then its `&mut` parameters as they are at the return, the
  borrowed one included, because the body may have changed other parts of it.

  ```text
   Rust   fn get_mut(&mut self, k: &K) -> Option<&mut V>
   Lean   get_mut self k : M (Option V × (V → M Self) × Self)
   call   let (r, wb, self) ← get_mut self k       then  self ← wb v  after each write to v
  ```

  A struct of an extracted crate whose field is a mutable reference carries it the same way
  (utils' SlotEntry { slot, value: &mut V, prior }): its Lean structure holds the referent in
  that field (types.rs mut_refs, emit_types.rs), and the caller takes it apart at once, the
  reference field becoming the variable that keeps the write-back. A reference to a slice in
  such a field, and an enum that holds one, are hard errors.

  Inside the body every assignment of the result records how a new referent goes back:
  through the write-back of the reference a model lent, or into the place of the parameter
  it points at. A reference to a part of the referent of a lent reference
  (`&mut self.slots[i].value`) goes back in two steps: the part into the referent as it is
  when the result is made, then the referent through the lent write-back. This equals Rust
  because the result keeps the lent reference borrowed until the caller is done with it, so
  nothing else changes that referent in between. The early exit of `?` gives a result without a reference. A reference that
  could come from two parameters is a hard error. A hand model returns only the result and
  the write-back: by its contract it changes the argument through the reference only.
- A `&mut F` where `F` is a type parameter bounded by `FnMut` or `FnOnce` is a copy of the
  function value inside the extraction: a closure that changes a variable it captured by
  value is a hard error, and one that keeps a mutable borrow is a callable with state (below).
  A root is called by code that is not extracted, which can pass any callable. So a root's
  parameter whose type is a type parameter bounded by `FnMut` or `Fn` is a callable with
  state: `Commonware.Std.FnSt S F` (`Std/FnState.lean`), a function that takes the state
  first and returns the new state after its result, a state of a type `S` that the caller
  picks, and the caller's destructor (`fnstate.rs`, `captures.rs root_lend_param`). The root
  is written in the form of a variant `'lend` under its own name:

  ```text
   Rust   pub fn retain(&mut self, f: impl FnMut(&K, &V) -> bool)
   Lean   retain {Lend_S} (self) (f : FnSt Lend_S (Lend_S → K → V → M (Bool × Lend_S)))
            : M (Unit × Self × FnSt Lend_S ..)
  ```

  Each call threads the state (`FnSt.run`, `run2` for two arguments). The callable may go
  by value to an extracted function, whose variant `'lend` gives it back, or be captured by
  `&mut` in a closure, which keeps it as its state. Its drop runs its destructor where Rust
  drops it, and it comes back after the result. Any other use, two such parameters and more
  than two arguments are hard errors. An extracted caller may pass such a root a closure
  without state: it goes as an FnSt over the state `()`, which no call changes, that runs the
  drops it is lent around its call and whose drop runs nothing (`FnSt.ofFn1`, `ofFn2`). A
  function item, a closure whose captures have a destructor and a closure with a `&mut`
  argument are hard errors there. A root of another extracted crate is called the same way:
  that crate lists it with the index of its callable (reqs.txt `lend` lines,
  `captures.rs lend_param_of`). A callable whose state a root does not see in another form (a
  `dyn FnMut`, an `FnMut` in a field) may be called at most once per run and not handed on
  (`captures.rs fn_mut_params`, `walk.rs`). A call of a callable with a `&mut` argument
  passes the referent and gets the new value back.
- A call of a callable with state can panic. Rust then runs the drops of the call's unwind
  edge, the callable among them, on the values as the call left them, and the call gives no
  state back. So the call hands those drops to the callable as `lent`, each a function of the
  callable, and the callable runs them where it panics, after its own drops, on its state
  there (`Std/FnState.lean` `callWith`, `drops_gen.rs sync_lent_site`):

  ```text
   Rust   Pair { key: D(1), value: make() }       make() panics: drop key, then make
   Lean   let (v, make) ← FnSt.run make () (lent := [fun m => drop key, fun m => drop m])
  ```

  A root takes the drops of its caller over its `&mut` parameters and its callable
  (`sync_lent`), so the owner of a place that a closure borrows can hand its drop of that
  place to a root with the closure. A closure so handed runs its lent at its own unwind edges
  (`FnSt.mkLent1`, `fnstate.rs closure_takes_lent`), on the place as it left it. Any other
  closure runs its lent around its call (`FnSt.mkPlain1`), which is exact: no other drop it
  is lent reads the place it borrows, and the drop of a closure runs nothing. A model of a
  dependency and a function that is no root take no drops of their caller with a callable.
- A call of a callable value can also change a `&mut` argument before it panics. Rust drops
  the argument as the call left it, and the call gives no new value back. The rule is the one
  of `sync_lent`: the callee takes the drops of the call's unwind edge as `lent`, functions of
  what the call writes back, and runs them where it panics. A callable takes them as its last
  argument when its Lean type says so (`fnstate.rs arg_lent_params`): a parameter of a lent
  giver, a function that `sync_lent` names and `unwind_edges` selects, whose type is a type
  parameter bounded by `FnOnce`, `FnMut` or `Fn` with a `&mut` input, named by no other part
  of the signature and no callable with state:

  ```text
   Rust   fn take<F: FnOnce(&mut T)>(reset: F) { let mut v = ..; reset(&mut v) }
   Lean   take (reset : T → List (T → M Unit) → M (Unit × T))    reset v [fun v' => drop v']
   Rust   take(|v| { v.x = 5; panic!() })
   Lean   take (fun a lent => closure_0 a (lent := lent))      v.x := 5, lent on v, panic
  ```

  The value at such a parameter is a closure that the caller makes and uses nowhere else,
  which then takes that lent over its `&mut` arguments and runs it at its own unwind edges, or
  such a parameter of the caller. A closure whose body `unwind_edges` does not select must have
  no unwind edge. Any other value there is a hard error, and so is such an edge on a call
  through any other callable value (a field, an `Option`, a returned closure, a function
  pointer) or through a callable with state, whose `lent` is a function of its state alone.
- A callable whose state no call changes carries its drop: `Commonware.Std.Callable F`, its
  function and `drop`, what dropping it runs (`Std/FnState.lean`). Rust's drop glue of a
  closure is the drop of its captures in their order, a function item has none, and the drop
  of a type parameter `F` is its caller's. So a callable type parameter that no variant
  `'lend` threads, and a closure that owns a value whose drop runs code
  (`fnstate.rs closure_owns_drop`, one answer per closure definition), have that type, and
  the value of such a closure is made with it: `⟨closure_0 d, drop d⟩`. Every other closure
  is its function. Given to a `Callable` parameter of a generated function it is
  `Callable.plain f`, whose drop runs nothing.
- A callable type parameter that every caller must give as a callable whose drop runs no
  code is its function, and its drop runs nothing (`discards.rs plain_callables`). Such a
  parameter is one the function hands to a model that cannot run that drop, or one its
  signature holds where no value can be converted at the call: one Lean value crosses there
  both ways, inside another value.

  ```text
   where F stands                                Lean type     a caller gives there
   f: F, f: &F                                   Callable F'   any callable (handed)
   h: Hold<F>, o: Option<F>, f: &mut F, -> F,    F'            a callable whose drop runs
   -> impl Fn(F), G: Fn(F) -> R, impl for H<F>                 no code, checked at each call
  ```

  A function item given as a value takes each callable in the form its function does
  (`Callable.plain f` where that function takes a `Callable`). An imported crate lists its
  plain parameters in `reqs.txt`. Under an `FnOnce` bound a call uses the
  callable up, under `FnMut` or `Fn` it borrows it. A closure of kind `Fn` or `FnMut`, or a
  parameter so bounded, given to a parameter bounded by `FnOnce` alone or called through
  `FnOnce::call_once`, runs Rust's shim: the call, then the drop, also where the call panics
  (`Callable.shim`, `shimLent`):

  ```text
   Rust   let c = move || { let r = &d; r.id };   c();   call_once(c)
   Lean   c := ⟨closure_0 d, drop d⟩
          Callable.call c ()
          call_once ⟨fun u => Callable.shim c (Callable.call c u), c.drop⟩
  ```

  A hand model gets the function of such a callable behind a reference, or by value when it
  calls it once on every path (`discards.rs CALLS_ONCE`). Any other such value at a model is a
  hard error, and so are a callable that owns a value whose drop runs code where a generic
  callee takes it as a plain function, and a boxed closure that owns such a value (the model
  of `Box::new`). No drop of a function value is uninterpreted.
- A result can keep a mutable borrow inside a type that shows no reference: a map entry, an
  extracting or mutable iterator, a wrapper such as `Take<&mut B>`. Such a value is a
  handle. Its Lean value holds the state of what it borrows, and an instance of the class
  `Commonware.Std.Lends H S` (`Std/Lends.lean`) gives that state back:
  `Lends.lends h : M S`. The contract of `lends` is: the borrowed place as it is after
  dropping the handle now. `S` is an output of the instance, so the handle type fixes the
  type of the place and a model that gives back the wrong collection does not elaborate. A
  handle type that does not fix the type of its place (std's hash map entries do not name the
  map's hasher) has instead a model function `lends` in the namespace of its type, with the same
  contract and generic in what the handle type leaves open
  (`std.collections.hash.map.OccupiedEntry.lends`), and the extractor states the place's type at
  each read-back. A
  handle type without a hand-written instance is a hard error. The extractor emits
  `place ← Lends.lends h` when the handle is made and after every write to the handle
  variable, so the borrowed place is always current and the drop of a handle needs no code
  (`v.drain(1..3)` as a statement already updates `v`). A move, or the move of a variant
  payload, keeps the borrow. A tuple lends through its one component whose type keeps the
  borrow (`OccupiedEntry::remove` gives `(T, VacantEntry)`), and a tuple with more than one
  such component is a hard error. A `Result` of two handles on one place lends what the one it
  holds lends (`HashTable::find_entry`). A handle passed by value:

```text
 the result keeps the borrow, no reference       the result is a handle on the same place
 the result is one &mut (VacantEntry::insert)    write-back model, applied once at the call
 the result does not keep it (collect)           the model name gets 'lend and returns the
                                                 result and the final handle, then lends
```

  Whether a result can keep a borrow is read from the declared signature (it names a
  lifetime or type parameter of the argument) and from the result type at the call, which
  must have a place for a lifetime. A handle that is copied, stored in another value or
  passed to an extracted function is a hard error. So is a handle passed by value to a
  function that ends it without its destructor (`mem::forget`, `ManuallyDrop::new`,
  `MaybeUninit::new` and `write`, `ptr::write`, `Box::leak` and `into_raw`, `Vec::leak`:
  `emit_body.rs leaks_handle`), whatever model it has: `Lends` gives the place as the
  destructor leaves it, and Rust never runs it there. A handle passed to a function used as a
  value is a hard error too: the Lean type of the value gives nothing back for the place.
- A `&mut` that enters through a type parameter which the result type names (`Buf::take` on
  `&mut B`, `BufMut::limit`, `chain_mut`) gives a handle that wraps the reference. Its Lean
  value is the wrapper around the referent, the same value as for an owned argument, and it
  may wrap several references. Each borrowed place is read back from the field that holds its
  reference, not through `Lends`:

```text
 let h = (&mut t).limit(n).chain_mut(&mut u).limit(m)
 h : Limit<Chain<Limit<&mut T>, &mut U>>        t = h.inner.a.inner      u = h.inner.b
```

  The fields are those of the Rust data types, which the hand models keep, and Lean checks
  each projection. A data type is followed only when it has no `Drop` impl and each type
  parameter that carries a reference is the declared type of exactly one field that no other
  field names, so a drop of the value leaves each referent where it is. The places come in
  the order of the references in the result type: the declared result holds no reference of
  its own and names each type parameter once, and the arguments are declared as distinct type
  parameters (`Chain<Self, U>` puts the places of `self` before those of `next`). An enum, a
  `Drop` impl, a reference inside an `Option` field, two arguments of one type parameter and a
  part moved out are hard errors (`borrows.rs` `wrapped_leaves`, `result_slots`). A wrapper used
  up by a call is a hard error unless the callee is a model that returns the wrapper as it is at
  its drop (`raw_bytes.rs` `uses_up_wrapped`: `BytesMut::put`, whose model put'lend returns its
  `src`). Each place is then read back from that value, as after a write:

```text
 bytes.put(self.take(len))       let (r, bytes, t) ← BytesMut.put'lend bytes (Take.mk self len)
                                 let self := t.inner
```

  Lean writes a reference as its referent, so a reference that code put into a wrapper would
  read back as a new value of the borrowed place. A callee that receives a wrapper, by value
  or by `&mut`, or a reference that its result wraps, must take it as a type parameter that
  no other input names, and each bound of that parameter must be a trait without methods or
  `Buf` or `BufMut` of bytes. Those two bounds reach only impls of bytes: at its adapters
  `Limit`, `Chain` and `Take`, and at `&mut L` for a referent `L` that implements the trait
  itself, so that no other impl may overlap. Each calls the inner writers and leaves every
  reference in its field. A callee written for the wrapper type, any other bound, and a
  wrapped `&mut [T]` (a window in Lean) are hard errors (`borrows.rs` `keeps_refs`).
- A closure with a `&mut` parameter returns the new value after its result, like a
  function: `|k, v: &mut V| -> bool` is `K → V → M (Bool × V)`.

```text
 Rust   v[i] = 7                        (v: Vec<u64> behind p)
 MIR    r = IndexMut::index_mut(&mut p.v, i);  *r = 7
 Lean   let (r, wb) ← IndexMut.index_mut p.v i
        let r := 7
        let v' ← wb r
        let p := { p with v := v' }
```

- Moves, reborrows, unsizing coercions and the identity-like calls `<[T; N]>::as_mut_slice`,
  `Pin::new_unchecked`, `Pin::get_mut` and `Pin::as_mut` forward the borrow.
- A `&mut T` that is moved into a callee through one of its type parameters
  (`<&mut Shared<F> as FutureExt>::now_or_never(r)`) follows the same convention as a declared
  `&mut` parameter: the model takes the referent and returns it after the result. The Lean
  name gets the suffix `'mut`, so this model can never be confused with the one for an owned
  `Self`. For an extracted callee this is a hard error.
- A `&mut [T]` local whose address is taken (`len.write(&mut buf)` with `buf: &mut [u8]`, where
  the callee moves the slice reference forward) is materialized as a
  `core.slice.MutSlice T`: the borrowed array and the start of the window the reference still
  covers. Every write to that variable is followed at once by a write of its backing array
  into the borrowed place. Any other reference to a mutable reference is a hard error.

- A `&mut [T]` parameter that is re-pointed into its own referent (`dst = &mut dst[n..]` in a
  copy loop) keeps two Lean values: the current window, and a function `w` from a new window
  to the slice the caller passed. `w` starts as `pure`. At `dst = r` the write-back of `r`
  goes in front of it, and at each return the parameter goes back as `w dst`.

  ```text
   Rust   fn copy(mut dst: &mut [u8]) { ..; dst = &mut dst[n..]; .. }
   Lean   w := fun v => pure v            (entry)
          let (r, wr) ← IndexMut.index_mut dst (RangeFrom.mk n)
          w := fun x => do w (← wr x);  dst := r
          dst ← w dst                     (each return)
  ```

  Side conditions, each a hard error: the assigned value is a reference that a write-back
  model lent out of the current referent of the same parameter (not another parameter, not
  a window of another slice). The parameter is a slice of a plain function, not a capture,
  and the result does not keep its borrow. Why this equals Rust: `r` borrows the old window,
  so the borrow checker keeps the rest of the old window unreachable from then on. The old
  window only changes through `r`, and `wr` puts the new `r` into exactly the range it
  came from. Composing the write-backs maps the last window back into the caller's slice.

  The cursor can also be a local that takes over the whole parameter by a move in the entry
  block and is assigned again: `let mut rest = dst;`, and the binding of an `async fn`
  parameter in its coroutine body, where the parameter is a capture. The local keeps the
  window and `w`, and at each return the parameter gets `w rest`. The move ends every use
  of the parameter itself, and the entry block runs before every return. A local that is
  assigned once only renames the parameter and stays a mapped reference. Tests:
  lean_cursor_local and lean_cursor_async check the bytes the Rust programs write,
  neg_cursor_async_other is refused.

- `<[T]>::split_at_mut(s, mid)` of which the body reads one half only is the reborrow of
  that half: `&mut s[mid..]` or `&mut s[..mid]` (`split.rs`, before this pass). The
  half that is never read is a reference nothing reads or writes through, and all three
  panic exactly when `mid > s.len()`. A pair whose two halves are both read, or that is
  used as a whole, holds two references into one argument and stays an error.

- A `&self` method called on `x : &mut T` can resolve to the impl of its trait for `&mut T`:
  method lookup borrows the reference itself, `r = &x : & &mut T`. For a trait listed under
  `forwards` (section 3), whose impl for `&mut T` calls the same method on `T` through
  `(**self)`, the call is the call on `T` with the shared reborrow `r = &(*x) : &T`
  (`forward.rs`, before this pass). Why this equals Rust: the impl does exactly that call,
  and while `r` lives the borrow checker freezes `x`, so the copy of `T` that `r` stands for
  is the referent. The rewrite applies only when Self is `&mut T`, the receiver `&self` is
  the only parameter that names Self and the result does not name it, and `r` is assigned
  once, by a shared borrow of a place of type `&mut T`, and read only as that receiver. Any
  other shape keeps `r : & &mut T`, a mutable reference inside a value, which is an error.
  Tests: pos_forward_mut, and one reject per condition (neg_forward_unlisted,
  neg_forward_twice, neg_forward_self_arg). `bytes::Buf` is listed: its impl for `&mut T` is
  `deref_forward_buf!`, which forwards every method.

- A future can hold a mutable borrow: the result of an `async fn` with a `&mut` parameter,
  an async block that captures a `&mut`, or any call whose result type is a future that
  mentions the lifetime of a `&mut` argument. Such a future takes the current value of the
  place when it is made and returns the new value next to its output. The borrowed place
  changes at the await and nowhere else.

```text
 async fn bump(&mut self, by: u64) -> u64    def bump (self : S) (by : U64) : M (Future (U64 × S))
 let a = self.bump(3).await;                 let fut ← bump self 3
                                             let (a, self) ← Future.await fut
```

  The future may only be moved, awaited or dropped. Any other use is a hard error. Dropping
  it without an await is allowed when making it ran no code (an `async fn` or async block)
  and is a hard error otherwise, because code that ran before the future was returned may
  have changed the place and that change only comes back through the await. A coroutine
  body returns its output and then every `&mut` it captured, like a function returns its
  `&mut` parameters.

```text
 let mut bytes = [0; 6];              let bytes := Array.replicate 6 0
 let mut buf = bytes.as_mut_slice();  let buf := MutSlice.new bytes
 len.write(&mut buf);                 let (_, buf) ← Write.write len buf
                                      let bytes := buf.backing
```

Rewriting to the place equals in-place mutation because the borrowed place cannot be observed
or changed by anything else while the unique borrow is live. That is exactly the borrow
checker's guarantee, and the reason the driver lets borrowck run on the same sources.

#### What the pass relies on

Each rule of the pass rests on a property of safe Rust. Where the borrow checker gives the
property, the rule holds for every accepted program. Where it does not, the pass checks the
property itself and rejects the program.

```text
 rule                                        property it needs                  who gives it
 r = &mut P: map r to P, read P at each use  P is reached only through r while  borrowck
                                             r lives, and names one location
 a join that disagrees on the place          one place per reference            checked: error
 an index local of the place is written      only an index can change what P    checked: mapping
                                             names                              invalidated
 a &mut parameter or capture is its referent the parameter is never re-pointed, checked: error
                                             or only into its own referent
 a re-pointed slice: compose write-backs     the rest of the old window is      borrowck
                                             unreachable after the re-point
 split_at_mut with one half read: reborrow   nothing goes through the other     checked: rewrite
                                             half                               only then
 &self through the impl for &mut T of a      the impl calls the method on T,    forwards list,
 forwarding trait: the call on T             x is frozen while r lives          borrowck, checked
                                                                                shape
 a &mut argument: callee returns the new     the callee keeps no part of the    signature, and
 referent                                    borrow                             borrowck
 a returned &mut: referent and write-back    one reference into one argument,   checked: error
                                             and the local keeps its borrow
 a handle: lends when made and after each    every effect on the place is a     checked: error
 write                                       write to the handle variable
 a future that holds a &mut: the place       only moved, awaited or dropped.    checked: error
 changes at the await                        An unpolled async future runs
                                             no code
 a shared reference is a frozen copy         no state changes behind it         cells list
```

Read from the rules of the borrow checker and relied on without a check of their own:

- A join that disagrees on the place makes every later use an error, so no use sees a guess.
- MIR building copies every index into a fresh temporary. An index of a mapped place changes
  only when the indexing expression runs again, which borrows the base again, and borrowck
  forbids that while the old borrow is used.
- Two-phase borrows: only reads happen between reservation and activation, and the place is
  read at activation.
- Unsizing coercions and the `Pin` forwards return the same reference.
- A reference matched out of an `Option` or a map lookup by value (`if let Some(x) =
  m.get_mut(&k)`, let-else) is written back after each write.
- A future that holds a borrow: the snapshot at creation plus the write at the await equals
  Rust, because the place stays borrowed until the await and an unpolled async future runs
  no code.
- A closure cannot capture a `&mut`: a capture by reference puts a reference into an
  aggregate, and a move capture of a `&mut` parameter is rejected at emission.
- An error that the fixpoint swallowed is raised again in the final sweep, which starts from
  the stable states.

Programs the borrow checker accepts and the pass rejects, because a local would stop
standing for the borrow the model gave it:

- A `&mut` parameter or capture is assigned as a whole (`a = b`, a list cursor
  `list = next`), except a slice parameter, or a local that took it over, re-pointed into
  its own referent.
- A mutable reference to a local that stands for a borrow: a `&mut` parameter, a reference
  with a write-back, a value that carries one (`Option<&mut T>`), or a future that holds a
  borrow. `mem::swap`, `mem::replace` and `mem::take` could exchange it.
- A reference to a handle or to a materialized slice goes to a callee that could replace
  the value: one that has another input or a result of the same type parameter, or whose
  bounds on that parameter can make a value (`Default`, `Clone`, `From`). A callee that is
  written for the type itself, the receiver of a trait method, and a callee that can only
  use the value in place (`Write::write(&self, buf: &mut impl BufMut)`) are accepted. Two
  such references in one call are rejected.
- An awaited value that keeps a mutable borrow inside its type (`stream.next().await`): the
  await changes the borrowed place and uses the value up.
- A closure that can be called more than once and changes a variable it captured by value.
  A closure value is its body applied to the captures as they were when it was made.
- A type with interior mutability that is not listed under `cells` (section 3). A shared
  reference and a clone of an `Arc` are copies of the Lean value, so a change behind one would
  not reach the other. State that is shared through a raw pointer is not seen by this check.

#### Shared futures and tickets

`futures::Shared<F>` is modelled as a plain copy of the future it holds: a clone is a copy of
the Lean value, and awaiting a copy runs that value. This equals Rust exactly when the future
is a ticket, which is a future whose await reads one reply that the world stores (section 6).
A ticket read issues nothing, and once the reply is stored every read by any copy returns
that same reply. A second read is still an await: like every await it lets pending requests
complete and draws one oracle answer, but it never changes a stored reply. A future that
issues a request of its own would issue it once per copy in Lean and once in Rust. The extractor therefore
checks every place a ticket is made: a call of a function whose body is not generated, whose
result holds a ticket that no future of an argument returns (`FutureExt::shared`, `Handle::from_future`), and a
struct or variant literal of a ticket type. Every future inside an argument, found through
its fields, variants, captures, type arguments and referents (`walk.rs`), must be:

```text
 the argument is                                     verdict
 a ticket type (tickets in targets.toml)             accepted
 a join of tickets                                   accepted
 a ticket that was boxed just before (boxed, pin)    accepted
 an async block or async fn whose awaits are all     accepted
 on such futures, whose calls are the ? operator
 on a Result or an Option without a From
 conversion, or a join of tickets, and whose locals
 are such futures or have no destructor that runs
 code (peephole.rs PURE_IN_TICKETS, RELAYS)
 anything else                                       hard error
```

A call that takes a ticket and returns something else could poll it (`now_or_never`,
`Shared::peek`). A poll tells whether the reply is stored yet, so two copies of the block
that run at different times would disagree, while Rust runs the block once.

The models of the listed ticket types are trusted to be what the list says: reads of a stored
reply.

#### Locks and atomics

A lock and an atomic are handles to a cell that lives in the world (section 6). The extractor
needs no special case for them, only the lists of section 3:

```text
 Rust                               Lean
 let mut g = m.lock();              let g ← Mutex.lock m            m is a copy of the handle
 let old = *g;                      let old ← Deref.deref g         the guard holds the value
 *g = old + 1;                      let (r, wb) ← DerefMut.deref_mut g ... let g ← wb r
 (scope end)                        let _ ← MutexGuard.drop g       drop_models: release here
 a.fetch_add(1, SeqCst)             let x ← Atomic_U64.fetch_add a 1 ord
```

The lock types, their guards and the atomics are listed under `cells`, because a copy of
a handle names the same cell. The guard types are listed under `drop_models`, so the drop
that the drops pass places is the call that writes the value back and releases the lock.
The models are in `Core/Sync.lean` (section 6.1), and `Std/Sync.lean` binds the Rust names onto
them: `core::sync::atomic::Atomic<T>` and the `lock_api` locks that `parking_lot` and
`commonware_utils::sync` name. `Arc<T>` is its content, so `CacheRef` of the page cache is a
generated structure of a page size and two handles, and `CacheRef::next_id` is one
`fetch_add` on a cell. The value under a lock needs a `Commonware.Cell` instance. The
extractor does not write that instance yet, and a value that holds a future (the page cache
itself, with its shared fetches) can have none, so a function that locks such a value does
not build and stays under `opaque` with that reason. A guard that is still owned at an await
is a hard error: if the future is dropped while it waits, Rust runs the drop of the guard.
Core can say that (`M.withDrop`, section 6), but the extractor does not emit the scopes of an
await yet, so the rejection stays until it does. A guard passed to `mem::forget`,
`ManuallyDrop::new`, `leak` or `map` is a hard error too: the model stores what was written
through a guard at its drop, so every guard must end in one.

`COMMONWARE_EXTRACT_BORROW_LOG=file` makes a run append where these rules fired (rule,
function, location), to audit which functions a rule touches. `COMMONWARE_EXTRACT_DUMP=text`
prints the IR of every body whose path contains the text, as it is after the await pass.

### 4.5 Arithmetic, casts, asserts, constants

- `AddWithOverflow` + `Assert` becomes `let z ← U64.add x y`, which panics on overflow. The
  same holds for `Sub` and `Mul`. `Div`, `Rem` and shifts keep the `massert` that MIR puts in
  front of them and then use the checked Core operation. A plain `Add`, `Sub` or `Mul` would
  wrap, never appears in built MIR with overflow checks on, and is a hard error.
- A call that cannot return to a `core::panicking` function whose message formats nothing or
  only integers, `bool`, `char`, `str` and `String` is `M.panic`, and the format arguments built
  only for it are removed as dead code. A message that formats a value of another type is a
  call of the function's hand model (`Std/Panicking.lean`), which runs that formatting in the
  panic hook as std does, then panics; a function without a model is a hard error
  (`lower.rs message_runs_code`). A function that never unwinds (`#[rustc_nounwind]`) is a hard
  error: Rust aborts there (`lower.rs never_unwinds`).
- `as` casts are total Core functions (`U64.toU16`, truncating like Rust).
- `Assert` terminators become `massert`. A panic unwinds: in a body that the targets key
  `unwind_edges` selects, each call, assert and drop whose unwind edge drops values that run
  code runs those drops when it panics, then the panic goes on (section 5, drops;
  `Core/Unwind.lean`). Every other body ends at the panic without them (TRUST.md, Unwinding).
  Nothing models `catch_unwind`.

  ```text
   Rust at a panic                          model
   the unwind edge of the call drops the    M.unwinding [drop b, drop a] (call): the leaves of
   live values, the callee's frame first    rustc's elaborated cleanup chain, then M.panic. The
                                            callee's own unwinding ran inside the call
   a panic inside such a drop aborts        Prog.unwindAll: an entry that panics aborts
   the callee changed a value it borrows    a callee lent the caller's drops (section 5) runs
   by &mut, then panicked                   them after its own at each of its unwind edges, on
                                            the values as it left them, and the caller's edge
                                            at that await or call runs nothing more: a future
                                            of a coroutine of the crate, and a generated
                                            function of the crate that unwind_edges selects
                                            and the key sync_lent names (drops_gen.rs
                                            takes_sync_lent), also the impl that rustc chose
                                            for a trait method. A dependency
                                            function that changes no such value before it can
                                            panic (drops_gen.rs UNWIND_UNCHANGED) leaves the
                                            value the model holds. Any other such call: refused
                                            where it is, as the model holds the value from
                                            before the call
   a cleanup block moves the new value      the lent gets the borrowed value with that part
   into a borrowed part (drop and replace   moved in (a holder local, drops_gen.rs
   whose drop panicked)                     refill_holders)
  ```

  The panic outcome carries no world (Post.panic is a Prop, `Core/Wp.lean`): a `wp` fact
  that rules a panic out holds with any cleanups (`M.wp_unwinding`), and the worlds the
  unwind visits are worlds of the run (`wpv`, `M.Always`).
- Scalar, string and byte-array constants are evaluated by rustc and printed as typed
  literals. A local constant whose generic arguments mention a type parameter is extracted
  from its own MIR body as a definition in `M` and bound where it is used. It is never
  evaluated first, because evaluation steals the MIR the extractor reads. A trait constant
  on a type parameter is a class field (`FixedSize.SIZE (Self := A)`). An inline const block
  (`const { .. }`) is such a constant without a name: `<item>.const_N` over the generics of
  the item around it. Rust evaluates it once per instance at compile time and rejects an
  instance at which it panics, so a panic of the Lean constant is a behaviour of no compiled
  program. A block of type `()`, a compile-time assert, has no Lean code.
- A `Drop` runs where rustc's drop elaboration runs it, guarded by rustc's drop flag where
  rustc guards it (section 5, drops). A drop of plain data runs no code and is left out.

### 4.6 Proof layer

`Core` also holds what proofs about extracted code use. The extractor does not emit these.

```text
 Commonware.Post α        one predicate per outcome: ok, panic, crash, div
 Commonware.wp m Q w      the meaning of m on w, M.result m w, is an outcome that Q accepts
 wp_rustLoop              invariant rule, partial correctness (div of Q must hold), by induction
                          on the fuel
 wp_rustLoop_variant      invariant rule with a decreasing measure, total correctness
 wp_step, wp_run          tactics that push wp through binds, asserts, checked ops, ifs, matches
 rint_omega               omega over RInt.toInt with the range of every integer in scope
 wp_of_run                an executed run that did not run out of fuel satisfies every wp fact
```

All integer types are instances of `Commonware.RInt` (`toInt`, `ofInt`, range laws), and
`T.add` and friends unfold to its generic operations, so one lemma set serves every type.

Single-task code is proved with these rules as before. Code that joins, selects or polls is
proved from the interpreter laws: `M.poll_then_wait_agree` (a polled handle and an awaited one
read the same reply), `World.background_can_complete` and `World.poll_can_complete` (every
pending request can complete at any later effect of any task, in any order), and
`World.background_quiet` (on an oracle that answers 0 nothing completes behind the caller's
back). There are no `wp` rules for `M.both` yet.

Polling and interleaving have their own rules (`Core/PollTree`, `PollLaws`, `BothLaws`,
`Footprint`, `ConcLaws`, `ExecSteps`):

```text
 wp_poll_awaitUnit, wp_poll_awaitBytes    one poll of a handle: pending with the same handle
                                          in the world after the background step, or ready
                                          with the stored reply
 run_pollGo, follow_pollPath              the future a poll returns is the remaining tree
 wp_poll_after, wp_poll_cases             sufficient rules for a poll of any future
 both_* (BothLaws)                        unfolding of M.both for every head shape, exact rules
                                          when a side is pure
 Prog.Within, World.Stable, Prog.Keeps    footprint and invariant rule: a world predicate that
                                          every allowed effect step keeps is kept by any
                                          computation within the footprint, on every schedule,
 wpd_within, wp_and_wpd                   where it has a meaning (a wp fact rules UB out)
 wp_lockCell .., Mutex.wp_lock_of_free,   cells (section 6.1): one exact rule per cell operation
 Atomic.wp_fetch_add_of_holds             and per lock or atomic operation (Core/CellRules,
                                          SyncLaws, AtomicLaws, polled locks in LockPoll)
 Prog.Until, wpd_until, wpd_held          invariant rule with blocked effects, and mutual
                                          exclusion from it (Core/Until, LockLaws)
 Mutex.wp_join_withLock,                  two joined critical sections are serial, two joined
 Atomic.wp_join_fetch_add                 fetch_add add both, for every oracle (SerialLaws)
```

A rule that derives a fact about `join f g` from sequential `wp` facts of `f` and `g` is
unsound: the other side changes the world between two effects. Facts about joined futures come
from `Keeps` (an invariant that the scheduling draws and both sides keep) or from stepping a
chosen schedule.

Hypothesis bundles are guarded (`Core/BundleGuard`, `Core/BundleCheck`,
`Proofs/BundleRegistry`, report `lean/BUNDLES.md`). A structure, class or Prop definition that
theorems take as an assumption is marked `@[hyp_bundle]`, at its declaration or in the
registry. `#check_bundles` runs in `lake build` and fails when a marked bundle, at its
declaration or where a theorem takes it, states a fact about a constant of `Extracted` or `Std`
that has a body: a fact about generated or modelled code must be a theorem. Constants without
a body (opaque constants, trait methods at a variable instance) are listed in the report.
Premises about values go on a commented exception list. Violations that existed when the
guard landed are on a dated pending list with their owners and are warnings until removed.

Headline theorems have a trust report (`Core/TrustReport`, list `Proofs/Headlines`, text
`verification/HEADLINES.md`). `#trust_report T` prints what the statement of `T` means: the
generated functions it mentions with their Rust paths, each hypothesis bundle with what the
guard finds at this use and with its registered instances, and everything the statement
depends on by layer (constants without a body, definitions written directly, counts for
`Core` and for generated code). It then prints what only the proof uses, the pending items of
the guard in reach, and the axioms. `#trust_headlines` runs in `lake build` over the list
in `Proofs/Headlines`, fails on a name that no longer exists and warns when `HEADLINES.md`
differs from what it prints. The flags are the summary: hand-written only (no generated
definition in the statement), stand-in only, conditional only and no instance (a bundle that
is not shown to hold of the real code, by the instance lines of the registry), pending taken
and pending in the cone (items of the pending list of the guard), bundle in the result,
unlisted, and axiom (anything but `propext`, `Classical.choice`, `Quot.sound`). A headline
without flags assumes nothing about generated or modelled code beyond its written premises.

### 4.7 Raw memory

A crate whose section of targets.toml has `memory = ["raw"]` gets the meaning of raw memory:
the rows of `Core/RawPtr.lean`, `Core/RawMem.lean` and `Core/RawUninit.lean`, and with
`memory = ["raw", "bytes"]` also those of `Std/BytesRaw.lean` for `bytes::Bytes`. The codec
and runtime crates have both on, so the buffer code of `runtime/src/iobuf` is generated over
raw memory. The pass is `extractor/src/raw.rs`, the table `raw_rows.rs` and `raw_bytes.rs`.

```text
 Rust                                        Lean
 *mut T, *const T, NonNull<T>, casts         Commonware.Raw.Ptr, the identity
 p.add(n) on a byte pointer                  Commonware.Raw.add p n.val.toNat
 alloc(l), dealloc(p, l), from_raw_parts     Commonware.Raw.alloc l false, dealloc p l, fromRawParts p n
 copy_nonoverlapping(s.as_ptr(), p, n)       Commonware.Raw.copyFromValue s p n      (s a slice value)
 copy_nonoverlapping(p, d.as_mut_ptr(), n)   d := copyToValue p d n                  (d a &mut [u8])
 ManuallyDrop::new(v); v.capacity();
   v.as_mut_ptr()                            Commonware.Raw.adoptVec v cap           (one capacity read)
 Box::into_raw(Box::new(x : T))              Commonware.Raw.boxIntoRaw tag(T) x (layout of T)
 &*p, NonNull::as_ref(p)                     Commonware.Raw.Ref.ofPtr (R := T) tag(T) p
 &(*r).f, &((*r) as V).k                     r.field (fun v => v.f), r.variant (fun v => match ..)
 (*r).f, match *r, r passed to a call        (<- Commonware.Raw.Ref.get r) then the use
```

A count, offset or length that Rust passes as a usize enters a row as a Nat (`.val.toNat`).
`tag(T)` is `(Commonware.Raw.typeTag "crate::path::T")`: the crate name and def path of T,
which are the same on every machine and at every checkout path. `typeTag` maps distinct
paths to distinct numbers (`typeTag_inj`, Core/RawMem.lean). The layout of T is `layout_of`
on the extraction target.

A reference made from a raw pointer is a value of `Commonware.Raw.Ref R T`: the pointer, the
tag of the pointee R and a projection, which reads nothing. A dataflow over the locals marks
each local that holds one (copies, Option and tuple values, the result of a function of the
crate that returns one), and the Lean type of such a local has a Ref for each reference at
the top of its type. Each use reads the value with `Ref.get`, which is undefined behaviour
unless the R is still live and, through a downcast, has that variant. So a reference used
after its record is freed reaches `M.ub`, where Rust has undefined behaviour too. A local
that one path fills with such a reference and another with an ordinary one is a hard error.

An unsafe function of the crate is generated like any other: `unsafe` carries no meaning, the
rows say where the behaviour is undefined. An unsafe function of another crate needs a row.

A vector holds no capacity in the value model. `Vec::capacity` draws one oracle answer between
the length and `isize::MAX` bytes (`Std/WriteBack.lean`), so two reads of one vector could
disagree where Rust's cannot. So a read is accepted only where it is the last read of its
vector (`exact.rs`, with or without `memory = ["raw"]`):

```text
 r = &v; c = Vec::capacity(r)        v a whole local of type Vec that the body holds by value:
                                     no reference, no field, no capture of a closure body
 the only read of v in the body      and on no cycle of the body's graph
 every later use of v                a shared borrow, the drop of v, or the move of v into a
                                     parameter that takes c instead of reading again
```

A local held by value is the only way to its vector, so after such a read no code reads the
vector again. Every accepted read ends its vector so, hence no code read it before either.
Each vector gets one answer, which can be any answer Rust gives, wherever and however often
the reading function runs. A read through a reference is refused: the caller still holds the
vector and can read it again. A capture of a closure body is a field of the closure, read
again at the next call. A capture of a coroutine body counts as held by value: the body
runs once per coroutine. A function that adopts a vector
parameter (moved whole into `ManuallyDrop::new`, then `capacity` and `as_mut_ptr`) takes its
caller's answer as an extra parameter instead of reading again (`raw_cap.rs`):

```text
 Rust                                          Lean
 fn from(vec: Vec<u8>) -> Self {
     if vec.capacity() == 0 { .. }             let c <- alloc.vec.Vec.capacity vec     one draw
     adopt_vec(vec) }                          adopt_vec vec c
 fn adopt_vec(vec: Vec<u8>) {                  def adopt_vec (vec : ..) (vec_cap : Usize)
     let mut vec = ManuallyDrop::new(vec);
     let cap = vec.capacity(); .. }            let cap : Usize := vec_cap
```

The caller's read comes before the call on every path, and the vector has no other use in
between. Only a function that every caller names directly (not a trait method, closure or
coroutine) takes the extra parameter.

Hard errors (each with the source location): pointer arithmetic on a pointee that is not
`u8`, `wrapping_add`, `offset_from` and the other pointer arithmetic; a raw pointer to a
field or a place (`&raw`, `addr_of!`) and a reference to a part of a value made directly from
a raw pointer; an int-to-pointer cast with provenance; a copy between two raw regions,
`ptr::copy`, `ptr::read`, `ptr::write` and any other typed read or write through a raw pointer;
`from_raw_parts` at an element type other than `u8`; `from_owner` of a type that is not
local; a Bytes or BytesMut method without a row (`slice_ref`); `as_ptr` of a slice value
other than a `&'static [u8]` of the signature, the deref of a Bytes or the source of one copy;
`chunk_mut` or `advance_mut` at `Vec<u8>` or `BytesMut`; a vector moved into a function that
takes its capacity without one read before the call on every path, and a function that takes a
capacity named as a value; a mixed reference; an unsafe function of another crate without a
row, `transmute`, `Box::from_raw`, `realloc`, `Layout` methods without a row; an `AtomicPtr` or
`AtomicUsize` method without a row; a destructor Rust runs that the model would skip (an
`Arc`, `Rc` or `Shared` over a value whose drop runs code, and a Std model that discards such
elements without running their drop); a range argument of `Bytes::slice` that is not one of
the five std ranges.

A `&mut [u8]` made by `from_raw_parts_mut` borrows raw memory. The borrow pass binds the slice
and its write-back, which stores the slice through the pointer, and applies it after each
write. A function that returns such a slice returns that write-back with its parameter
unchanged. A `&mut UninitSlice` is a value: the region (a pointer and a length) whose writes go
to memory, so nothing is written back and a result that holds one keeps no borrow.
`UninitSlice::new` of a whole `&mut [u8]` parameter or capture moves the slice into a fresh
region for the time of the borrow, and the end of the borrow reads the bytes back and frees the
region (Core/RawUninit.lean `ofMutSlice`, extractor views.rs). A future dropped while a value
that may hold the region is live hands each cleanup of the lender of the slice the bytes of the
region (`UninitSlice.peek`), and the end of the borrow runs after every cleanup.

```text
 Rust                                        Lean
 let s = from_raw_parts_mut(p, n);           let (s, w) <- Commonware.Raw.fromRawPartsMut p n
 s[i] = v;                                   let s := set s i v; let _ <- w s
 fn as_mut(&mut self) -> &mut [u8]           as_mut self : M (Array U8 × (Array U8 -> M Self) × Self)
 UninitSlice::from_raw_parts_mut(p, n)       Commonware.Raw.UninitSlice.fromRawPartsMut p n
 &mut region[a..b], copy_from_slice(src)     UninitSlice.index r a b, UninitSlice.copyFromSlice r src
```

`Bytes::from_owner(x)` with `x : T` needs the address of the view that `T::as_ref` returns.
T must be local, without parameters, and its `as_ref` must return the slice of its one
`from_raw_parts`, directly, by a copy or by a reborrow. The extractor then writes a companion
`T.as_ref_at` right after `as_ref`: the same body, with `fromRawPartsAt` in place of that
`from_raw_parts`. Any other shape is a hard error with the reason.

```text
 Rust                                        Lean
 fn as_ref(&self) -> &[u8] {                 def T.as_ref_at (self : T) : M (Ptr × Nat) := do
     from_raw_parts(self.ptr, self.len) }      ..; Commonware.Raw.fromRawPartsAt p n
 Bytes::from_owner(x)                        Bytes.fromOwner T.as_ref_at tag(T) x
 Vec::from(b)                                Bytes.toVec OwnerDrops.dropOwner b
```

The drop that frees an owner runs that owner's destructor, which a crate below the owner's
cannot name. With `bytes` on, every generated file opens with
`variable [Commonware.RawBytes.OwnerDrops]`, and Lean adds it to exactly the definitions that
drop a `Bytes`. The crate that calls `from_owner` writes the instance `<crate>.ownerDrops`
after its functions: the destructor of each owner type, chosen by its tag. An owner's own
destructor gets `ownerDropsUnreached`, which is undefined behaviour at every tag, so a run
in which it drops a `Bytes` made by `from_owner` has no theorem.

## 5. Extractor passes

```text
 mir_built ─▶ lower ─▶ raw ─▶ erase ─▶ await ─▶ select ─▶ borrows ─▶ drops ─▶ simplify ─▶ structure ─▶ emit
```

1. **lower**: MIR to a small IR. Storage markers, `FakeRead`, `PlaceMention`, type ascriptions
   and coverage are dropped. `FalseEdge`/`FalseUnwind` become `Goto` to the real target.
   `Call`, `Assert` and `Drop` become statements followed by `Goto`. Cleanup blocks vanish.
   A `WithOverflow` operation and its `Assert` fold into one checked operation, which is
   only done when every other use of the pair reads its value half. `d = discriminant(p)`
   followed at once by `switchInt(d)` becomes a match on the variants of `p`. A
   discriminant read anywhere else is a hard error. In a closure or coroutine body the fields
   of the environment become capture parameters, and any other use of the environment is a
   hard error. The cancellation path of a coroutine (`CoroutineDrop` and the drop targets of
   `Drop` and `Yield`) is not followed. The only raw pointer operation that is accepted is
   the one MIR building inserts to read the length of a slice. The conversion of a slice
   into an array of a known length (`try_into`, `try_from`) becomes
   `core.array.try_from_slice n s`, because the Lean type of an array does not carry the
   length that the conversion checks. An intrinsic or a foreign item is never translated:
   MIR building gives an intrinsic a placeholder body that ends in unreachable, so it is a
   named declaration instead. The call of a callable that is passed by value gets its
   arguments one by one when one of them is a mutable reference.
   **raw** (only with raw memory on, section 4.7): rows, references made from raw pointers,
   and a hard error for every other operation on raw memory.
2. **erase**: the region of an erased macro call is every statement the call expanded to,
   the argument expressions written inside the call, and the position-less glue blocks whose
   predecessors all lie in the region. The region must have one entry block and one exit
   block, must not return, and no local assigned inside may be read outside. It is replaced
   by a jump to its exit. This models a build where the event is disabled, in which its
   field expressions are never evaluated. A block of the region that runs whether or not the
   event is enabled may only assign locals of the region, build format arguments, drop values
   whose drop runs no code, and call erased items, closures of the erased macro, and std
   methods on erased values: any other call, checked operation, assert, await or panic there
   is a hard error. A block that only a branch on erased calls reaches (tracing's
   `if enabled { .. }`) runs only when the event is enabled. Its effects (the same list) are
   the evaluation of the event's arguments, such as a checked `pages - 1`. In a function that
   `events` names, the bypass draws one oracle answer `en` and, when it is true, runs those
   effects once with the statements of the region that compute what they read: every arm of
   the event that has effects must have the same ones, one arm must be a straight line, and
   only checked operations, asserts and calls without mutable references are drawn. In a
   function that `quiet_events` names, they are skipped for the reason of its entry.
   Anywhere else they are a hard error. Outside a region, a call matching `erase` that
   returns `()` is replaced by `()`. In and outside a region, every argument of an erased
   call must be inert (gate.rs): no part a callee could run or act through (a closure, a
   future, a `&mut`, a raw pointer, a type that is not `Freeze`, a type parameter, a trait
   object, an opaque type) and a drop that runs no code. A callee that `erase_params` names
   is exempt for the reason of its entry.
3. **await**: section 2. The pass checks every part of the shape: the only statements between
   the loop head and the poll build the pin and the context, the poll result is matched at
   once on `Ready` and `Pending`, the `Pending` arm does nothing but yield, the resume path
   only stores the resume argument and returns to the loop head, and the poll result is used
   only for its `Ready` payload. Then the poll becomes `aw ← Future.await fut`, the branch
   becomes a jump to the `Ready` arm, payload reads become `aw`, and the `Pending` arm with
   its `Yield` is unreachable. `IntoFuture::into_future` on a future is the identity. A poll
   that does not fit, a `Yield` that is still reachable (reported at the `Yield`), and a use
   of the resume argument are hard errors.
   **select** (runs after await): `commonware_macros::select!` expands to a biased
   `tokio::select!`: a mask of switched-off branches, a tuple of the branch futures, a closure
   that polls them in order under `poll_fn`, an await of that, and a match on an output enum
   with one variant per branch. The pass replaces the closure, the `poll_fn` and the await by
   one statement, and keeps the match with the branch bodies:

   ```text
    out ← do match ← Future.selectWith p0 d0 (Future.selectPollWith p1 p2)
                         (Future.selectDropWith d1 d2) f0 (f1, f2) with
               | .inl v => pure (Out._0 v) | .inr (.inl v) => pure (Out._1 v) | ..
   ```

   Each branch is its state with its poll and its drop: a computation polls once per poll
   (`Future.branchPoll`) and drops where it stands (`M.cancel`), a data type polls with its
   poll (section 6.2) and drops with its destructor. `Future.selectWith` of Core prefers its
   first branch, so nesting to the right keeps the order of the branches. The futures move
   into it, and after the winning poll the tuple of states drops in the order of the branches,
   the winner in its place, as tokio's `select!` drops its tuple. That is how cancellation
   shows in the model. Rejected with a hard error: a select
   written with the tokio macro itself or with `select_loop!` (conditions, an else branch
   and the polling order are only fixed by `select!`), a branch pattern that can fail (the
   macro would switch the branch off and keep polling), a branch future that holds a mutable
   borrow (it stops half way when it loses, section 4.4), and an expansion of any other
   shape.
4. **borrows**: section 4.4. After this pass no `&mut` local remains.
5. **drops**: every drop and every await cleanup is the one rustc's own drop elaboration runs
   there (`extractor/src/drops_table.rs`, `drops2.rs`, `drops_gen.rs`). The extractor decides no
   drop of its own. Built MIR keeps a `Drop` for every value that goes out of scope, also one
   that was moved, and rustc's `ElaborateDrops` decides later which of them run, with drop
   flags. Two compiler sessions take that decision from rustc:

   ```text
    session 1   rustc's mir_built provider tags each statement with its built location;
                a clone of mir_promoted with the yield type cleared goes through rustc's
                analysis-to-runtime passes: drops elaborated, yields kept. Self-check: a body
                that is not a coroutine decides every drop and flag as rustc's own query
                does, and the drop path of each yield of a coroutine is that of its drop shim
                (hard error otherwise). Table: per built block the flag sets, per built drop
                its elaborated tree (flag tests, variant tests, the drops, a Box's free), per
                yield its drop path
    session 2   the extraction, with the table in COMMONWARE_DROPS2_GEN (a body without it is
                a hard error)
   ```

   ```text
    rustc (table)                       generated IR
    flag f set in built block b         f := v at the start of b's IR block (a flag is read
                                        only by the drop or yield that ends a built block)
    drop of p, elaborated tree          d q -> drop_glue q   s f v -> f := v   c -> nothing
                                        f g {A} {B} -> if g ..   v q {..} -> match q ..
    drop path of the yield of an await  M.withDrops [leaf, ..] (Future.await fut): each leaf
                                        of the trees of the path, guarded by the tests on its
                                        way that the flags at the await leave open, minus the
                                        awaited future (Core/Drops.lean: one entry per drop)
    the captures of an async body       M.onDrops [leaf, ..] at its start: what a drop of the
                                        unpolled future drops
    the cleanup chain of the unwind     M.unwinding [leaf, ..] (stmt) around the call, await,
    edge of a call, an assert or a      assert, checked operation or drop it became: each
    drop (W, C lines; M: the move of a  leaf of the elaborated cleanup drops, guarded as at an
    drop and replace)                   await, minus an awaited future (a coroutine that
                                        panicked owes nothing). A part of an open drop that
                                        panics drops the later parts first (the ladder). A
                                        leaf that reads a value the call writes back (&mut)
                                        is a hard error, unless the callee takes the leaves
                                        as its lent (below) or is on UNWIND_UNCHANGED
    a leaf, or the lent of the body,    the future, made right before by a coroutine, takes
    reads a place the future borrows    the leaves as lent : List (X -> M Unit), one function
                                        per drop of the values it holds. Each replays the
                                        write-backs of the await (borrows.rs) it reads, then
                                        drops one value. The lent of the body follows, each
                                        entry on the values the body borrows with the new
                                        ones written in, through write-backs that may run code.
                                        The future runs its lent where it is dropped and, in
                                        a body unwind_edges selects, at each of its unwind
                                        edges after its own leaves
    a leaf of the unwind edge of a      the callee takes the leaves of the edge as lent in the
    call, or the lent of the body,      same way, built at the call: a generated function of
    reads a place the call writes back  the crate that unwind_edges selects and sync_lent
                                        names, whose &mut parameters all come back after its
                                        result (takes_sync_lent: the signature and the targets
                                        file decide, so its definition and every caller
                                        agree), or the impl of the crate that rustc resolves a
                                        trait method to. It runs the lent at each of its unwind
                                        edges on its parameters as it left them. The key keeps
                                        the bodies that run lent to those that a caller hands
                                        drops: in such a body each call that writes back what
                                        the lent reads must hand it on or leave it as it was
   ```

   One function per drop keeps the number of stack entries independent of the values, so a
   write-back that runs code is replayed in each entry. Running it once and then the whole
   list as one entry differs from Rust while a panic unwinds: Rust aborts at the first panic
   inside, the joined entry runs the rest of its list first (`Core/DropList.lean`,
   `Prog.joined_entry_unwinds_further`, `Prog.no_joined_entry`). A slice parameter that a
   cursor took over (borrows.rs) reaches its lender through the cursor's write-back, which
   each entry of the body's lent runs on the current window.

   The lent is built where the future is made, so only moves of the future and flag sets may
   lie between there and the await: a value made or assigned between, such as a region of
   `UninitSlice::new`, would be missing from the lent or stale in it, and is a hard error at
   the await. A lent site whose future is not made by a coroutine of the crate (a hand-written
   future, a model of a dependency, a coroutine of another crate) is a hard error too. A
   function whose body is not generated and whose future is a coroutine that borrows by
   `&mut` is declared with lent as well: the declaration says nothing about what its future
   runs.

   What a leaf runs is the destructor of its type. A part whose type runs no code the model
   could observe is left out (`runs_code`): types without drop glue, erased types and the
   types of `quiet_drop`. Unknown code is the destructor of a type parameter,
   an associated type, a trait object, a future, or a data type with a `Drop` impl that is not
   on `quiet_drop`: it stays as `core.mem.drop_glue` of the `Destruct` instance, an
   uninterpreted effect unless the type's destructor is generated or modelled. A future that an
   await of the body ran to its end owes nothing then (`finishes_empty`): a finished future,
   also inside a `quiet_drop` wrapper whose output has no unknown destructor, drops without
   effect, and a ticket that an await owns (moved into it, not reached through a reference) is
   such a future: its await hands out its one reply, and it is made only from ticket futures
   (section 4.4), which finished with it. The Lean value of a future does not change when it
   is awaited, so a drop there would run what it owed before its first poll. A local whose
   opaque type, revealed, has no drop glue drops nothing. A local that rustc initialises on some paths only is dropped through an
   `Option` shadow (none at the start, some of the local after each write to it), whose drop
   is the drop of its content, because its Lean variable is not bound on every path. A part of
   an enum's payload in a cleanup is read where its variant test holds, into such an `Option`.
   `core::mem::drop(x)` drops `x` where it is called (the model of `mem::drop`). The unwind
   paths of a panic are not followed: a panic ends the run (section 4.5).

   A Std model of a function that drops a value it does not keep runs the destructor of that
   value where the Rust source runs it, and its binders say which: `[core.marker.Destruct T]`,
   or a class that stands for no Rust trait (`IntoItems`, `ItemDrop`) whose instances take
   such a binder (`extractor/src/discards.rs`, `Std/DropTests.lean` tests each model). The
   extractor reads them from the model (`stubs.rs` `open_destructs`), and no table names them.
   A model file is not guarded, so Lean's search would fill a missing binder with the fallback
   destructor of `Std/CoreData.lean`: `#check_model_drops` (`Core/ExtractedGuard.lean`, run on
   every module under `Commonware.Std` by `Core/LibraryChecks.lean`) refuses a model that drops
   a value of a type its caller chooses that way, and `Core/ModelDropsTest.lean` shows it fail. A
   call of one asks for those destructors as a drop does, so a generic caller takes them as
   binders, also for a parameter whose bound says that its drop runs no code. A type with a
   `Drop` impl whose `drop` is generated gets the destructor "`Drop::drop`, then the drops of
   the fields" right after the instance of the impl, and a definition that drops such a value follows that
   instance. A generated destructor that runs nothing is `pure ()` and comes with a
   `Commonware.Std.QuietDrop` instance. The `_eq` theorem of each model above is its equation
   without the drop, under `QuietDrop`. Two drops cannot be modelled and are hard errors: a
   closure whose captured values have a destructor that can run code, given by value to a hand
   model (a Lean function has no destructor), and a drop of a lock that the value owns, whose
   value has a destructor that can run code (the model of a lock is a handle to a cell and drops
   nothing). A lock behind an `Arc` is not checked: the translation erases `Arc`, so no drop
   of one is known to be the last. A `Weak` never drops the value it points to.
6. **simplify**: drop unreachable blocks, merge straight-line chains, and remove an
   assignment whose result is never read when it cannot panic and has no other effect.
7. **structure**: dominators, back edges (an edge `u -> h` where `h` dominates `u`), natural
   loops, liveness of locals. A retreating edge that is not a back edge (irreducible CFG) is a
   hard error.
8. **emit**: every block is emitted in tail position.

```text
 jump from b to t:
   back edge to loop header t      pure (.inl state)        wrapped in .inr once per loop left
   t has one forward predecessor   inline t
   t is a merge point              bb_t live_locals         (a local function, see below)
 return v                          pure v                   wrapped in .inr once per open loop
```

- A merge point `t` is emitted as `let bb_t := fun (live locals of t) => do ...` at the top of
  its immediate dominator's code, later blocks first, so every predecessor has it in scope.
  It takes every local that is live on entry, so it never depends on lexical capture.
- A loop header `h` is emitted as `rustLoop (fun s => do let (live) := s; ...) (live)`. Code
  after the loop is emitted inside the body at each exit edge, wrapped in `.inr`. The loop
  rule in `Core` therefore proves the body and the continuation together.
- Assignments are `let` rebindings. A field write is a record update. A downcast read is a
  `match` whose other arms are `M.unreachable`.
- Locals keep their debug names when unique (`watermark`), otherwise `name_N_`. Temporaries
  are `tN`, the return place is `ret`, closure captures are `capN`. A source name that could
  equal a generated one or a crate name takes the `name_N_` form, so no binding shadows
  another binding or the root of a dotted item name by accident.
  Every binding of a local carries its type.
- The code after a loop is bound with its type (`let r : T ← do ...`) and then wrapped, so
  the `.inl` and `.inr` of nested loops always have an expected type.

The Lean elaborator is the last line of defence: output that is ill-scoped or ill-typed does
not build.

### Hard errors

The extractor stops with a located message on: reachable `Yield` outside an await, inline
assembly, tail calls, raw pointer operations and transmutes outside an allow-listed model,
`SetDiscriminant`, thread locals other than the const form of `thread_local!` (section 6.3),
statics with interior mutability, trait objects that are not
erased, an unresolved or conflicting mutable borrow, irreducible control flow, an erased call
whose result is used or whose arguments carry effects, a call of an unsafe function outside
`unsafe_models`, a comparison of values that are not `bool` or integers, an erased region
that is not single-entry and single-exit or that leaks a local, a drop with an unknown
destructor whose effect depends on the path and that no flag can guard, a local that would
stop standing for its borrow (section 4.4), a type with interior mutability outside `cells`,
a ticket made from a future that is not one, a drop of a std type with a `Drop` impl that
neither `STD_QUIET` nor `drop_models` covers, a no_drop value that holds one whose drop runs
code, a no_drop entry for a generated type, a type with its own destructor that quiet_drop
covers by a pattern only, a `Vec::capacity` read that is not the last read of its vector
(section 4.7), a root that calls a callable with hidden state twice or
hands it on, a value whose drop has a model held across an
await or given to a callee whose body is not generated or to a call whose result holds code
that runs later, a value of any type argument whose drop runs code put into an `io::Error`
or a `dyn Error` by a call whose body is not generated, an erased call with an argument that
is not inert, a `select!` branch future whose drop (captures and the locals it keeps at a
suspension point) runs code, a ticket made by a call whose declared result names a ticket
type from a future that is not a ticket, an erased macro region with an effect outside its
enabled branch, an effect inside its enabled branch in a function under neither `events` nor
`quiet_events`, or one that cannot be drawn there, a trusted list entry without a reason, a
closure that owns a value with a destructor given to a hand model, a drop of an owned lock
whose value has such a destructor, a select outside the recognised shape, an impl that
replaces an extracted provided method, an instance argument that Lean's search would decide
and that no rule of the strict instance check admits (section 4.2), an await whose future
needs the lent of the body and is not made by a coroutine of the crate, or is made before a
statement other than a move of it (section 5, drops), a body without the table of rustc's
drops, unchecked integer arithmetic, a local trait that is not opaque, a generic trait impl,
mutual recursion, two items with one Lean name, and any MIR construct the lowering does not
name. Nothing is skipped silently.

Setting `COMMONWARE_EXTRACT_KEEP_GOING` turns a run into a survey: a body that fails is
recorded and skipped, unsupported types get a placeholder, and the run ends with the list of
all failures and writes nothing.

Each pass states the invariant it relies on at the top of its source file. The inputs under
`extractor/tests/inputs` break one invariant each and must be rejected
(`extractor/tests/run.sh`). Irreducible control flow cannot be written in safe Rust, so that
check is covered by a unit test on the graph algorithm instead.

## 6. Async, cancellation, locks, select

A hand-written `Future::poll` of a local data type is generated by the poll rule (section 6.2):
`commonware_utils::futures::try_join_all` (`utils/src/futures/try_join_all.rs`) is generated
that way, over the models of upstream `try_join_all`, `FuturesUnordered` and `Either`
(Std/TryJoinAll.lean, Std/Futures.lean). Some of the runtime's own future plumbing is still
modelled with the runtime boundary: the hand-written `Future::poll` code of
`runtime/src/utils/handle.rs` (`Handle`, `AbortOnDrop`), `runtime/src/utils/abort.rs`
(`Abortable`) and `utils/src/futures/shared.rs` (`Shared`), listed under opaque in targets.toml
or in extractor/not-generated.allow. It sits directly on tokio and
futures, which are modelled dependencies. Like the traits `Blob`, `Storage`, `Clock` and
`Supervisor` it is not proved here: the phase that proves the runtime backends proves it
against the executor. Everything above it is generated: the journal, Metadata and the paged
buffer call `Handle::from_future`,
`Handle::ready`, `.shared()` and `now_or_never`, and await handles. What those callers may
rely on is the contract, and each model says it (Std/Handle.lean, Std/Futures.lean, tests in
Std/HandleTests.lean):

```text
 item                       a caller may rely on                          model
 Handle await               the result, once the work ended               the future of the
                                                                          result
 Handle single poll         None or the result. None also when the        budget draw, then
 (now_or_never)             result is there (tokio's task budget)         one poll
 Handle::ready(r)           r, after at most one budget yield. A single   readyFut r: owes the
                            poll may be None. A drop before r is read     drop of r until it
                            drops r (the channel owns it)                 returns r
 Handle::from_future(f)     nothing runs until polled. A poll is f's poll the handle of f
 drop of a Handle           the work goes on. A pending from_future block Handle.drop: the
                            drops what it captured. After its await       drop of its future
                            nothing runs                                  (Std/HandleDrop),
                                                                          none after an await
 a poll after the result    a panic: the receiver was emptied ("called    the spent handle
 was taken                  after complete", tokio oneshot), before any   (Handle.spent): a
                            budget check                                  panic at every poll
                                                                          and await. A single
                                                                          poll draws first,
                                                                          so it may be None
 futures Shared             one driver, every clone gets a clone of the   a copy of a ticket
                            one output, a dropped clone only stops        future (4.4)
                            waiting, a single poll may be None
 futures::join              both outputs, children polled in one task     Future.join
 abort, select, AbortOnDrop, closed, the utils Shared                     no model. No
                                                                          generated caller
```

Where these models differ from Rust, each a stated limit:

- A single poll (`now_or_never`) of a spent handle draws the budget first and may return
  None, where Rust panics before any budget check: one more outcome than Rust
  (`Handle.poll_once`). The panic of Rust is one of the model's outcomes.

- A child of an in-task join that reads a ready receiver can yield once more in Rust when the
  task budget is spent. The world does not change there, but the yield is a scheduling point
  and a point where the process can die. The model has neither. A statement about every
  visited world covers a crash there. A statement about crash outcomes alone does not. The
  await of a ready handle has that yield (`Handle.readyFut`).
- Rust runs the destructors of the live locals of every dropped future. The model runs the
  cleanups that scope marks push (`M.cancel`). The in-task `Future.select` drops its loser
  with `M.cancel`. The task-level `Prog.both` keeps, per side, the stack of cleanups of the
  marks it passed and where the side stands. A side it stops runs `Prog.cancel` there, and
  each state of the run pushes the drops of both sides (`Prog.dropTwo`), so a drop of the run
  drops both (Core/DropTests.lean). `Within`, `Until`, `NoIssue` and `Keeps` check every
  pushed cleanup. The `RG` rule of `both`, `join` and `select` is proved only for trees
  without marks (`RG.both`): `RG` does not check cleanups yet. Generated code has marks: at
  each await the drops Rust runs when the future is dropped there (`M.withDrops`), and for an
  async body what it captured (`M.onDrops`). Those drops are rustc's own drop elaboration
  (section 5, drops).
- A destructor that panics in a drop unwinds: the cleanups pushed before it still run, and a
  second panic aborts the process (`Prog.runAll`, `Prog.unwindAll`), as in Rust.
- The await of a `futures::join` is a poll loop and can diverge in the model where tokio
  wakes the task at the completion: a statement that awaits a join is partial.
- Shared as a copy: each copy's await is its own ticket read with a crash point and oracle
  answers, where Rust's later clones return the cached output. More runs, none fewer.

Totality of an await rests on the runtime model: the wait of an issued ticket completes the
request or the process dies there (Core/Exec.lean, `exec` of `wait`, and
`World.exec_wait_ne_hang`). So awaiting a handle or a shared handle terminates when the
work behind it does. The Rust fact it stands for is the backends' contract that every started
request completes or the process stops, which the backend phase proves. The await of a poll
loop (`Future.ofPoll`: a generated poll such as `try_join_all`, `Future.join`,
`Future.select`) need not terminate: a poll in front of a ticket is pending on an oracle
answer other than 0, so a statement over such an await is partial.

- Calling an `async fn` runs nothing: the outer body returns the coroutine as a `Future` value.
  `.await` binds it. Leaf futures are the `commonware_runtime` operations modelled in
  `Runtime`: each issues one request and waits on its ticket.
- A request that was issued is pending until it completes. It completes at the `wait` on its
  ticket at the latest, and before that at any `issue`, `wait` or `poll` of any task when the
  oracle says so, in any order with other pending requests.
- Separate tasks (`M.both`, `M.join`, `M.select`) interleave their trees one effect at a time.
  The oracle picks the side. `M.select` returns the first result and drops the other tree.
- Futures joined or selected inside one task (`futures::join`, `Join`, `select!`) are polled
  by that task: `Future.join` polls each child that has not returned once per poll, and
  `Future.select` polls its futures in order and drops the loser after the poll in which the
  winner was ready. Between two polls the task yields. The select owns its branch futures:
  the extractor moves the macro's tuple of branch futures into `Future.select`, and the await
  of the select owes only the other live locals, so every branch destructor runs once wherever
  the select is dropped (Core/PollJoinTests counts the runs). tokio's `select!` first checks
  the task budget (tokio-1.52.3 src/macros/select.rs:660-662, `poll_budget_available`, which
  consumes nothing) and is Pending without polling a branch when it is spent. `Future.select`
  has no such check: a single poll of a select whose first branch is ready is Ready in Core
  and can be Pending under tokio, and an await of a select can yield once more under tokio,
  with no change of the world. No reached code polls a select once.
- A single poll (`now_or_never`, `Shared`, a child of an in-task join) runs a future until it
  returns, yields, or reaches a lock or a ticket it cannot take. In front of a polled ticket it
  consumes one scheduling draw: not 0 is pending although the reply may be stored. Every
  storage backend hands out a tokio oneshot receiver, whose poll runs `coop::poll_proceed`
  first. An await of a ticket is not affected. `now_or_never` of a `Handle` or of a
  `futures::Shared` consumes one more draw first (`Std.coopPoll`): the receiver behind every
  handle that extracted code holds checks the budget at every poll, so a single poll can be
  pending whatever the future holds, also again at the next poll with no yield between.
- The yield after a Pending (`Future.ofPoll`) is a crash point, as a `wait` is: the task waits
  to be polled again and the process can die there.
- A dropped future runs the destructors of what it owns where it stands, and nothing else.
  Requests it had issued stay pending and can still complete, also after a later sync
  returned. Nothing is replaced by a crash cut. Core represents what an async body owns as
  scope marks with no effect (`Prog.mark`): `M.onDrops [drops of its captures] body` wraps an
  async body, and `M.withDrops [drops of the locals live across it] awaitee` wraps an
  `.await`, one mark per destructor (Core/Drops.lean). The extractor takes each list from
  rustc's own drop elaboration (section 5, drops). `M.cancel f` (the `Destruct` of
  `Future`) runs the cleanups the marks owe at the point the rest of `f` stands, innermost
  first:

  ```text
   point                     drop runs
   never polled              the drop of the captures
   pending in an await       the awaitee's own cleanups, then the live locals of the body
   after a yield             what is owed at the yield (the rest keeps a here mark there)
   returned                  nothing
  ```

  A future with a hand-written poll (`Future.ofPoll drop poll s`) owns its state: `drop s`
  before the first poll, `drop s'` of the state a Pending poll left while it waits, and at
  `Ready` it runs the drop of the state that poll left before it returns. That is the drop of
  the awaitee at the end of an `.await` by value, and the drop of a child that `Join`,
  `FuturesUnordered` and `Shared` run at the poll in which the child was ready. `select!`
  drops its tuple after the winning poll in field order, so a winner after a loser has its
  state dropped after that loser in Rust and before it in Core. No reached winner has a
  state whose drop is observable after `Ready` (a `Handle` or a `Receiver` took its value).
  A holder that keeps a finished future and drops it later (`now_or_never` on `&mut`, the box
  inside a `Handle`) runs that drop later in Rust. The state of `Future.join` drops each
  child (a pending one where it stands, a finished one's output) and the state of
  `Future.select` drops both futures, so the loser of a select is dropped right after the
  winning poll. A task is not dropped where it stands: `M.join`, `M.select` and `M.both`
  erase the marks of what they run.
- A future is not polled again after it returned `Ready`. Core answers the same result again.
  Rust panics for a coroutine, and a hand-written poll runs again on the state it left
  (a oneshot receiver, `Shared` and `MaybeDone` panic). No reached code polls a finished
  future: `Barrier::observe` drops its entry at `Ready`, and the joins and selects drop theirs.
- A `start_sync` handle is a ticket. Its completion stores one reply, and every poll and every
  await, by any owner, reads that reply.
- A ticket read (`M.wait t`, `M.poll t`, and futures built only from them) issues nothing and
  never changes a stored reply. That is why a clone of a `Handle` or of a `futures::Shared` is a
  plain copy of the future: every copy reads the same reply. The extractor rejects a `Shared`
  over anything else (section 4.4), because a copied future that issues a request would run
  once per copy. A ticket read is still an effect: like every await it lets other pending
  requests complete first and it can be the point where the process dies.
- `RwLock`, `Mutex` and atomics from `commonware_utils::sync` are handles to cells in `World`,
  see 6.1.

### 6.1 Cells: locks and atomics

State that Rust keeps behind a shared reference (`Mutex`, `RwLock` and the async locks from
`commonware_utils::sync`, atomics from `core::sync::atomic`) lives in cells of the `World`. A
lock or atomic value in extracted code is a handle: the index of its cell.

```text
 World.cells   List CellSlot:  value : Val   +   lock : free | held | shared n   (n + 1 readers)

 Val           unit | int i | pair a b: a first-order tree, so World stays in Type
 class Cell T  enc : T -> Val,  dec : Val -> Option T,  dec (enc x) = some x

 effect (one constructor Eff.cell op, semantics CellOp.step in Core/Val.lean)
   new v            a new free cell holding v, returns its handle
   get id           the value, whatever the lock state
   upd id u         read-modify-write in one step, returns the old value:
                    put v (store, swap), cas old new (compare_exchange), add d (fetch_add)
   lock id          take the lock, returns the value.  Held or shared: the effect hangs
   tryLock id       as lock, answers busy instead of hanging
   unlock id v      write v back and release
   rlock id         one more shared holder, returns the value.  Held: the effect hangs
   tryRlock id      as rlock, answers busy instead of hanging
   runlock id       one shared holder less
   downgrade id v   write v back, the exclusive hold becomes one shared hold
```

- A cell effect is not a storage step. It consumes no oracle answer, runs no background pass
  and is no crash point: the disk, the pending requests, the stored replies, the oracle
  position and the trace are unchanged (`World.exec_cell_frame`, `exec_cell_ne_crash`). No
  storage step touches a cell (`World.exec_cells`).
- Hang or panic. A `lock` of a cell that is not free and an `rlock` of a held cell hang
  (outcome `div`): the schedule ran a task at a step it cannot take. Every real execution
  takes each lock while it is available, so a safety theorem, which accepts `div`, covers
  every real execution. Progress under contention needs a fairness premise and is not claimed.
  What the Rust type system excludes is a panic: a handle without a cell, an `unlock` or
  `downgrade` of a cell that is not held, a `runlock` without shared holder, a cell value that
  does not decode. The effect answers a fault and the typed operation panics, so a theorem
  that shows no panic also shows that the code never reaches such a state, and a guard that
  is dropped twice shows up.
- Typed layer (`Core/Sync.lean`, namespace `Commonware.Sync`): `Mutex T`, `RwLock T` and
  `Atomic T` are structures over a cell index. The async locks are the same handles. A guard
  is the handle and the value read at the lock, an ordinary Lean value that the code updates
  like any `&mut`. Dropping a write guard is a modelled destructor: it encodes the value and
  runs `unlock`. Dropping a read guard runs `runlock`.
- Other tasks run between critical sections, and inside them wherever the section has an
  effect, through the interleaving of section 6. An awaited lock under a join or select
  waits. A polled future (`Future.poll`) at a `lock` or `rlock` consumes one scheduling draw:
  not 0 is pending, 0 asks with `tryLock` or `tryRlock`, and busy is pending. The `try`
  operations of `RwLock` and of the async locks consume a draw the same way, because Rust
  lets them fail on a lock that looks free (a waiting writer, a lock handed to the oldest
  waiter). `Mutex::try_lock` of the blocking lock fails only when the lock is held.
- A cell holds a value through its `Cell` instance. Scalars, the ten integer types, `char`,
  strings, pairs, `Option`, `Sum`, `Result`, `List`, `Array` and the handles have instances
  in `Core`. Std models have their own (`VecDeque`, `Weak`, `RangeInclusive`, `io::Error`,
  `NonZero`, the maps, hashbrown's table, the allocators). The extractor
  writes one for every extracted data type whose values can live in a cell
  (`extractor/src/cells.rs`), also where its own crate locks none, so that a crate that
  imports the type can. After the pattern of `Core/CellExample.lean`:

  ```text
   instance     constructor i with fields f1 .. fn  ->  Val.ctor i [Cell.enc f1, .., Cell.enc fn]
                dec decodes the fields in order, dec_enc := by cell_dec_enc
                a type parameter T asks for [Commonware.Cell T] when a field stores a
                value of T, not when T lies only under the handle of another cell
   reqs.txt     cell <type> <generic indices of the parameters the instance asks for>:
                a crate that names the type checks those arguments only
   check        a call of a method of a lock or an atomic whose value cannot live in a
                cell is a hard error that names the field that blocks it
  ```

  A value can live in a cell when it is first-order data: the types above and extracted data
  types made of them. A future, a closure, a float, a mutable reference, a type without an
  instance and a type that contains itself cannot, and the check names which one blocks. A
  future under the lock of another cell is not part of the value. The page cache of
  `runtime/src/utils/buffer/paged/cache.rs` holds `Shared` futures of
  `utils/src/futures/shared.rs`, whose generated type is a counted `Arc` of an atomic count
  and a mutex, and a key: handles and integers, so the page cache lives in a cell.
- An atomic is a cell that holds a scalar. `load` is `get`. `store`, `swap`,
  `compare_exchange`, `fetch_add` and `fetch_sub` are one `upd` each, so they are atomic by
  construction. The model runs every access as one SeqCst step whatever its ordering. The
  orderings Rust rejects with a panic panic (`load_ord`, `store_ord`,
  `compare_exchange_ord`). A weaker ordering is an assumption: see the limits below.
- Cells are process memory: `World.init` and `reboot` start with none, and a crash state says
  nothing about them (`crashStates_exec_cell`).

What the model assumes of the code. Each point is a case where Rust does something the model
does not, so the extractor must reject it or a proof must state it:

- No future is dropped while it holds a guard, unless its tree carries the scope of that
  guard (section 6). Rust runs the destructor of the guard and releases the lock. Core runs it
  when the marks say so (`M.withDrop`), but the extractor does not emit them yet and rejects a
  guard owned at an await (section 4.4). Without the marks the cell stays held and later
  lockers hang.
- Every guard is dropped. The value of a guard is stored at its drop. Rust writes through
  the guard at once, so a leaked guard (`mem::forget`, `MutexGuard::leak`) followed by
  `get_mut` or `into_inner` is not covered. Mapped guards have no model.
- Atomics are sequentially consistent: one effect at a time. That holds for tasks on one
  thread, and for code whose atomic accesses are all `SeqCst`. Tasks on several threads with
  a weaker ordering can show results that no interleaving has. What is assumed instead, of
  the compiled code: atomics follow C++20 without load buffering (RC11): no read takes its
  value from a store that comes after it in program order and reads-from. LLVM may move a
  later store above a `Relaxed` load, and ARMv8 CPUs may run such a store first. x86-64
  CPUs never do. And for `SeqCst` accesses sb + rf + psc is acyclic, where RC11 asks it of
  sb + rf and of psc apart. That excludes a later store made visible before an earlier
  `SeqCst` store (litmus scWeak) and a `SeqCst` load that reads before an earlier load of
  its task (litmus p13, `Core/WeakRC11Audit.lean`). LLVM and ARMv8 CPUs do both. No
  generated access is `SeqCst` today. TRUST.md lists every generated access with an ordering other
  than `SeqCst`, found in the generated code, with why the SeqCst step gives a result Rust
  can give there, and flags each headline whose cone reaches one (`Core/TrustPage.lean`).
  `Core/Weak.lean` gives the orderings their meaning: what each task has seen is a set of
  events (a view), and a load may read any message that view does not hide. Races on plain
  memory and on an atomic's creation are undefined behaviour. `Core/WeakLitmus.lean` checks
  it on a litmus corpus and `Core/WeakRC11.lean` against an axiomatic RC11. Its adequacy
  against RC11 is cited, not proved. `Core/WeakCount.lean` uses its views in a standalone
  model of the count of `runtime/src/iobuf/owner.rs`: every step of every task keeps the
  count invariant, a holder that reads 1 holds the only handle, and the Acquire load and
  fence give the final owner every payload access. Without the fence or with a Relaxed load
  a reachable state shows the race. `Core/WeakCountSim.lean` runs that count as location 0 of
  a `Core/Weak.lean` memory, each access `Op.step` with its task's view, and proves every such
  step a step of the standalone model, so those facts hold of the weak semantics. Handles and
  payload accesses stay ghost there. The generated buffer code does not run on it: its count
  atomics are cell steps (`atomic_cells` of `targets.toml`), so those facts are about the
  standalone model of the count, not about the generated `owner.rs`.
- A panic unwinds through the drops of each frame (section 4.5), so a guard that a frame owns
  unlocks on the unwind edge when its drop has a model that unlocks.
- `fetch_max`, `fetch_xor`, `fetch_update`, condition variables, `Once`, `Notify` and
  `Barrier` have no model. Wakers are not modelled: a poll cannot observe that it was woken.

### 6.2 Futures with a hand-written poll (the poll rule)

An `impl Future` of a local data type whose `poll` is ordinary code is generated
(`extractor/src/poll.rs`). Its poll returns Rust's `Poll` and the state it left, and the impl
is an instance of `Commonware.Std.Pollable` besides the instance of the class of `Future`,
which keeps only `Output`.

```text
 Rust                                          Lean
 impl Future for T { type Output = O;          def T.Future.poll (self : T) : M (Poll O × T)
   fn poll(self: Pin<&mut Self>, cx) .. }      instance : Pollable T := ⟨O, T.Future.poll⟩
 t.await, t: T                                 Commonware.Future.ofPoll core.mem.drop_glue
                                                 (Commonware.PollFn.ofRust T.Future.poll) t
 Future::poll(pin, cx), outside a coroutine    (p, t') ← <poll of the type of t> t, then t := t'
 fn f() -> impl Future<Output = O> { t }       pure (Commonware.Future.ofPoll core.mem.drop_glue
                                                 (Commonware.PollFn.ofRust T.Future.poll) t)
```

Core's `PollFn S T` is `S → M (PollOut T × S)`: a poll hands back the state it left on every
path, a panic included (`PollOut.Panicked`). A poll gets its receiver as `Pin<&mut Self>`, so
after a panic the future keeps what the poll wrote, and its owner drops it as left: an await
first in its unwind, a `select!` with its tuple. Core's `ofPollStep` and `Future.selectPollWith`
do that. A generated poll is written with Rust's `Poll` and goes to Core as `PollFn.ofRust`:
its panic stays a panic of `M`, so the state it left at a panic is dropped by nobody (TRUST.md,
Unwinding). A call from generated code to a Core or model poll goes through `PollFn.toRust`,
which panics where the poll hands back `Panicked`.

A generic function takes a type parameter bounded by `Future` as a computation. A caller that
fills it with a data type `D` passes `D.await` of its argument, and for a parameter
`impl IntoIterator<Item = F>` it passes `Commonware.Std.Awaits.mk items poll`, which hands out
each item as `Future.ofPoll` of the poll of `D` (`Emit::embed_items`). Such an `F` that the
caller fills with a data type anywhere else in the callee's signature or bounds is refused.

The poll of a type the translation writes as a computation (a coroutine, a type parameter
bounded by `Future`, a boxed `dyn Future`) is `Future.branchPoll`. The poll of a data type of
another crate is its model `X.poll`, applied to the polls of the futures that rustc's impl
bounds by `Future` or `TryFuture`, in the order of the impl's parameters. A type with neither
is refused at the poll.

Pin and the task context:

```text
 Rust                                          IR before the borrows pass
 p: Pin<&mut X>, Pin<&X>, Pin<Box<X>>          p: &mut X, &X, Box<X>       (same Lean type)
 Pin::new(r), new_unchecked, get_mut, ..       a reborrow of *r, or the Box moved
 DerefMut::deref_mut(&mut p), Pin::as_mut      &mut *p
 Pin::as_ref(&p)                               &*p
 x.project() of #[pin_project]                 r_f = &mut (*p).f for each field f
 cx: &mut Context                              no parameter, no argument
```

A pinned value inside another value (a field of type `Pin<Box<F>>`), a Pin over another
pointer and a projection that does not borrow every field of the struct by name are refused.
The context is only handed on to a parameter of type `&mut Context`, which is what every poll
takes: a read of it (`cx.waker()`) is refused, because the model has no waker.

Termination across `Pending`. Rust polls a task again only after a waker of its context is
woken, and nothing says that one will be. The model's poll loop (`Future.ofPoll`) therefore
sleeps after every `Pending` (`M.sleep`): the process may die there, the task may never be
woken (divergence), or it is polled again. No total post holds across a `Pending` of a poll
loop (`wp_ofPoll_pending_div`), whatever the poll and its children do, and a partial one covers
every executor. What a total post rests on are the leaves alone:

```text
 leaf                      model                               Rust fact
 wait t (await a ticket)   World.exec completes t              a backend completes every request
                                                               and wakes its waker
 M.yield (budget check of  goes on after one oracle answer     tokio's budget check wakes the
 Handle::ready, coopYield)                                     task before its Pending
 lock, rlock               hangs on a busy cell                (total posts impossible there)
```

The Pending rule. A poll (a body with a task context that returns `Poll`) may return `Pending`
only as the `Pending` of an inner poll that got its context: by the Future contract that poll
registered the waker of the context. Any other `Pending` is a lost wake-up in the Rust code,
and the extractor refuses it. The model does not rest on the rule: the sleep covers a future
that registered nothing as well.

```text
 accepted                                        refused, with the location of the return
 inner.poll(cx)             the result itself    Poll::Pending with no inner Pending before it
 inner.poll(cx).map(f)      map, map_ok, map_err the Poll of a call that got no context
 match inner.poll(cx) {     an arm that only     a call or a drop between the inner Pending
   Poll::Pending =>         Pending reaches      and the return: it can drop the future that
     return Poll::Pending,  (ready! is one)      holds the registration
```

A forward analysis over the blocks of the poll decides it (`poll.rs`, `pendings`). A future
that stores `cx.waker()` itself (utils `Shared`) needs wakers as data and stays refused.

Drops. The poll function drops what its body drops, by the rules of section 5. A poll step
drops nothing: a child that returned `Ready` is dropped where its holder drops it in Rust
(the model of `FuturesUnordered` at the end of the poll that returned it, `TryMaybeDone` when
it stores the output). The await of `t` owns `t` (Core `Future.ofPoll`):

```text
 point                        drop runs
 never polled                 drop t
 pending after a poll         drop of the state that poll left
 ready                        drop of the state that poll left, before the output is returned
 panicked                     drop of the state the poll handed back, as one entry of the
                              unwind, before the drops of the awaiting frame
 after the await              nothing: the awaitee local owes no drop (drops.rs finishes_empty)
```

This is where Rust drops the awaitee of `.await`, at the end of the await. A result written
`impl Future` is returned as that await, so its caller's `.await` runs the same drops. A caller
that keeps a finished future of such a result and drops it later sees its drop at the `Ready`
poll instead.

State behind `&self`. `FuturesUnordered` keeps its futures behind cells, and its model holds
them by value. `value_cells` in targets.toml lists such a type, and a call that gets a value of
it by shared reference is refused unless `shared_reads` lists the callee as one that only
reads: `FuturesUnordered::push(&self)` adds a future through `&self`, and the model would lose
it.

Tests: `extractor/tests/futures` (one module per case, `cargo test` checks the Rust values) and
`extractor/tests/lean/futures_*.lean` (the same values and drop logs, proved on the generated
Lean by `rfl`).

### 6.3 Thread locals

A static of `thread_local!` and the `RefCell` it usually holds (`Std/ThreadLocal.lean`,
`extractor/src/tls.rs`):

```text
 Rust                                       Lean
 thread_local! {                            def m.K : M (std.thread.«local».LocalKey T) :=
     static K: T = const { e };               pure (LocalKey.ofConst "m::K"
 }                                                    m.K.__RUST_STD_INTERNAL_INIT)
 LocalKey::with(&K, f)                      LocalKey.with: the value stored at "m::K" (the
                                            last tls event of the trace), else the constant's,
                                            stored as such an event; then f
 RefCell<T>                                 a handle to a cell (section 6.1)
 c.borrow() / c.borrow_mut()                tryRlock / tryLock, a busy cell panics as Rust does
 Ref<T> / RefMut<T>                         the hold and the value read; the drop of a RefMut
                                            stores the value back and frees the cell
```

The store is part of the trace: the first access of a key appends the event `tls` with the
Rust path of its static and its value, and `World.local?` reads the last such event. The effect
`tls` reads and writes it (`Core/Prog.lean`, `Core/Exec.lean`): no crash point, no oracle
answer, and volatile like the cells, so `World.init` and `Runtime.reboot` start without any.
Every statement that keeps the trace as it was (`Stays` of LawProof/Vocab.lean among them)
says that no thread local was stored, so no existing statement says less than it did. A new
field of `World` would not do that: a predicate that lists the fields one by one says nothing
about a field it does not list. Two scope assumptions (TRUST.md, Adequacy): T1, a key holds one
value for the whole run, as every poll runs on one thread; T2, the thread never exits, so a
value is never dropped and `with` never meets its `AccessError`. Each statement that reaches
`LocalKey::with` prints both with what it rests on, which the headline page checks.

The extractor accepts the const form of `thread_local!` only. Its initializer is a constant,
which Rust evaluates when it compiles the program, so at run time it neither panics nor reaches
the key, and `with` calls its callable exactly once (`CALLS_ONCE` of discards.rs). The lazy
form runs its initializer at the first access, where it can panic (Rust drops the callable
uncalled and runs the initializer again at the next access) or reach the key again: it is
refused at the declaration. So is a key whose value cannot live in a cell, any other call of
`LocalKey::new`, every method of `LocalKey`, `RefCell`, `Ref` and `RefMut` without a model
(tls.rs `REFUSED`) and a guard that ends without its drop (`drop_models`), such as one
handed to a std function without a model (`mem::forget`, `ManuallyDrop::new`). The key of a
static is its path, as unique as the Lean name of the static: two statics of one path, in two
blocks of one function, are refused as two items of one name.

Tests: `lean_tl_dtor`, `lean_tl_dtor_held`, `lean_tl_reenter`, `lean_tl_reenter_held`,
`lean_tl_two`, `lean_tl_await`, `lean_refcell_local` and `lean_refcell_temp` (values and
panics equal to native Rust runs), and the `neg_tl_*` cases of `extractor/tests/run.sh`.

## 7. Runtime model (`Commonware/Runtime`)

The model states the contract documented on `commonware_runtime::{Storage, Blob}` and nothing
stronger. Each definition quotes the contract sentence or names the backend line it encodes.

```text
 disk  = file objects (a blob handle is an index) + the partitions that exist
 file  = name + version + lease + link state (settled, or unsettled until a crash decides)
         + durable bytes: a guaranteed baseline
         + log of mutations that completed after the last completed sync: uncertainty
           (write(offset, bytes, synced) | resize(len)), in completion order

 request      issued -> pending -> completed with one reply (Disk.complete)
 read_at      sees durable with the whole log applied. A read that overlaps a write still in
              flight may see any part of it.
 write_at     appends write(offset, bytes). With the SYNC option the entry is marked: every
              crash keeps all of it. It is no barrier for earlier unsynced mutations.
 resize       appends resize(len)
 sync         folds the log entries that completed before the call into durable
 start_sync   issues the sync and returns its ticket as a future. One reply, shared.
 open         new name: a durable empty blob with a version of the requested range.
              Known name: waits for pending requests on the blob, resolves the log with byte
              cuts like a crash, then everything readable is durable. Holds a lease:
              a second open replies blobAlreadyOpen until close (drop of the handle).
 remove       unlinks the name durably. The object stays readable through open handles.
 scan         the names of the partition, in an order the oracle picks
 crash        every pending request is in flight. durable' = durable with the log and the
              in-flight mutations replayed, where each unsynced write lands ANY subset of its
              bytes and each resize stops at any length between. An in-flight resize is
              replayed as a failed one: it moved to any representable length between, on a
              removed blob too. Bytes outside written ranges do not change. Unsettled
              names are kept or dropped. A removed blob is gone.
```

The oracle answers, in order. A sequential operation consumes one answer at its `wait`, then
the answers of its completion (listed in `Runtime/Complete.lean`).

```text
 wait t       0      t completes without injected failure
              1      the process dies: Outcome.crash w, t and all other pending requests are
                     in flight in w
              c + 2  t completes with Error.injected c and the partial effect the contract
                     allows: a failed write leaves any byte subset visible and unsynced, a
                     failed resize any length between, a failed open or remove leaves the
                     name unsettled, a failed sync leaves the log as it is
 background   only while another ticket is pending, before every issue, wait and poll:
              0 = none, k + 1 = complete pending ticket k, then its fate (0 ok, c + 1 fail)
```

Typed errors that storage code matches on are replies of `Disk.complete` under exactly the
conditions the backends return them (`Runtime/ErrorLaws.lean`): `blobInsufficientLength`,
`offsetOverflow` (with the 4096 byte header and the `i64::MAX` file limit), `partitionMissing`,
`blobMissing`, `blobAlreadyOpen`, `partitionNameInvalid`, `blobVersionMismatch`. An injected
failure is never one of them, with one exception that the backends have: a named remove whose
unlink fails replies `blobMissing`. `Error.ofRust` is the projection from
`commonware_runtime::Error`. Where backends disagree the oracle picks: sync or SYNC write
on a removed blob (Ok or blobMissing). An empty read past the end is Ok, an empty write changes
nothing and a named remove of a missing blob replies blobMissing, on every backend.

Open, remove and scan check the names first and change nothing when they refuse them: a
partition name with characters the contract does not allow replies `partitionNameInvalid`, and
a partition name of more than 255 bytes, an empty blob name or a blob name of more than 127
bytes replies Rust's `Error::Io` (`namesFit`, `nameError` in `Runtime/CompleteStorage.lean`).
The model writes that `Error::Io` as an injected error of its code, although no oracle answer
chose it. A read of more than `isize::MAX` bytes replies `offsetOverflow`
(`Disk.completeRead_error`), and a batch of `start_read_many` whose ranges cannot share one
buffer returns a ready `offsetOverflow` and issues no read (`batchFits`,
`Runtime/ReadMany.lean`).

Theorems about recovery have this shape. `I` is an invariant on disks, `crashStates w` is every
disk a crash at world `w` can leave, `CrashSafe I w` says all of them satisfy `I`.

```text
 operation   for every world w with CrashSafe I w (and the operation's precondition):
             every world the operation can leave is CrashSafe I: the world it returns Ok in,
             the world it returns Err in, and the world of every Outcome.crash.
 recovery    for every disk d with I d and every oracle t, run recover (reboot d t):
             every world it can leave is CrashSafe I again (recovery may crash and be
             retried), and if it returns Ok state then Good state holds.
 liveness    for every disk d with I d and every oracle t that answers 0 (World.Quiet):
             recover (reboot d t) returns Ok.
```

No theorem gets termination from the oracle: it is infinite and may fail every attempt, so
success is only claimed under the explicit failure-free premise.

The model lets the process die at a wait (answer 1), a yield (answer 1) and an abort only. A
real process can die anywhere: after an issue, at a poll, at a cell operation, between two
issues. Such a death at a world `v` leaves a disk in `crashStates v`, and `Prog.death_covered`
(`Runtime/DeathPoints.lean`) shows the model already has it:

```text
 given run      w ---- ... ----> v -- poll -- issue -- cell -- wait t1 -- ...
                              
[stdout cut after its first 131072 bytes: the command printed 141316 bytes in all, stdout and stderr together, and /tmp/nanocode/01a23f00-96a1-78d1-8b87-a602f64c94c1/tasks/b32pzrjfp.output holds them]
