import Commonware.Std.Formatter
import Commonware.Std.Bytes

/-!
# Panics whose message formats a value

`panic!`, `assert!` with a message, `assert_eq!`, `assert_ne!`, `unreachable!` and `todo!` end in
a function of `core::panicking` (core/src/panicking.rs of nightly-2026-11-12). The functions here
take values that the message formats with their `Display` or `Debug` impl.

std's panic handler formats the message before it runs the panic hook (std/src/panicking.rs
`panic_handler`: `FormatStringPayload::fill`, which `payload.get()` in `panic_with_hook` calls).
It writes the `Display` of the `PanicMessage`, which is `Formatter::write_fmt` of the arguments
(`Std.Fmt.writeFmt`), on a formatter of default options over a new `String`. The answer and
the text are dropped. That formatting runs in the hook (`Std.Fmt.inHook`): its effects happen, it
may loop forever, and a panic in it aborts the process ("thread panicked while processing panic.
aborting."). Then the panic unwinds.

```text
 fmt of a formatted value     returns       panics      never returns
 the panic function           panic         abort       never returns
```

The other functions of `core::panicking` format only integers and static text with std's own
code (`panic`, `panic_bounds_check`, the `panic_const_*` overflows): no code of a caller runs.
-/

namespace Commonware.Std.Fmt

/-- The panic of a message: std formats it in the hook on a formatter of default options over a
new `String`, then the panic unwinds (`panic_handler`, `panic_with_hook`). -/
def panicWith {α : Type} (msg : core.fmt.Arguments) : M α := do
  let _ ← inHook (writeFmt (core.fmt.Formatter.ofString "") msg)
  M.panic

/-- The message of a template with only default placeholders, as its steps and its arguments.
`Formatter::write_fmt` of such a template with an argument is `fmt::write`, which runs the
steps in order (`Std.Fmt.runSteps`). -/
def panicSteps {α : Type} (ss : List Step) (args : Array core.fmt.rt.Argument) : M α := do
  let _ ← inHook (runSteps args ss (core.fmt.Formatter.ofString ""))
  M.panic

end Commonware.Std.Fmt

/-- `impl Display for Arguments` (core/src/fmt/mod.rs 916-920): `write(fmt.buf, *self)`, the
arguments on the formatter's writer with default options. -/
instance core.fmt.instDisplayArguments : core.fmt.Display core.fmt.Arguments :=
  ⟨fun a f => Commonware.Std.Fmt.fmtWrite f a⟩

/-- `core::panicking::panic_fmt` (core/src/panicking.rs 54-81), where `panic!` with a template ends:
the message is `fmt`. -/
def core.panicking.panic_fmt (fmt : core.fmt.Arguments) : M Empty :=
  Commonware.Std.Fmt.panicWith fmt

theorem core.panicking.panic_fmt_eq (fmt : core.fmt.Arguments) :
    core.panicking.panic_fmt fmt = Commonware.Std.Fmt.panicWith fmt := rfl

/-- `core::panicking::panic_nounwind_fmt` (core/src/panicking.rs 90-121): the same message, but
the panic may not unwind, so after the hook std aborts ("thread caused non-unwinding panic.
aborting.", std/src/panicking.rs 828-834). -/
def core.panicking.panic_nounwind_fmt (fmt : core.fmt.Arguments) (_force_no_backtrace : Bool) :
    M Empty := do
  let _ ← Commonware.Std.Fmt.inHook
    (Commonware.Std.Fmt.writeFmt (core.fmt.Formatter.ofString "") fmt)
  M.abort

/-- `core::panicking::panic_display` (core/src/panicking.rs 253-260), what `panic!("{}", x)`
expands to: `panic_fmt(format_args!("{}", *x))`, the `Display` of `x` and nothing else. -/
def core.panicking.panic_display {T : Type} [core.fmt.Display T] (x : T) : M Empty :=
  Commonware.Std.Fmt.panicSteps [.arg 0] #[⟨core.fmt.Display.fmt x⟩]

/-- `core::panicking::panic_str_2015` (core/src/panicking.rs 244-251): `panic_display(&expr)` of a
`&str`, whose `Display` is one `write_str`. -/
def core.panicking.panic_str_2015 (expr : String) : M Empty :=
  core.panicking.panic_display expr

/-- `core::panicking::unreachable_display` (core/src/panicking.rs 236-240), what `unreachable!(x)`
of the 2015 and 2018 editions expands to: the text, then the `Display` of `x`. -/
def core.panicking.unreachable_display {T : Type} [core.fmt.Display T] (x : T) : M Empty :=
  Commonware.Std.Fmt.panicSteps [.lit "internal error: entered unreachable code: ", .arg 0]
    #[⟨core.fmt.Display.fmt x⟩]

/-- `core::panicking::AssertKind` (core/src/panicking.rs 383-390): which assertion failed. -/
inductive core.panicking.AssertKind where
  | Eq
  | Ne
  | Match
  deriving DecidableEq, Repr

/-- An `AssertKind` holds no resource: its drop runs nothing. -/
instance core.panicking.AssertKind.instDestruct : core.marker.Destruct core.panicking.AssertKind :=
  ⟨fun _ => pure ()⟩

namespace Commonware.Std.Fmt

/-- The operator `assert_failed_inner` writes for a kind. -/
def assertOp : core.panicking.AssertKind → String
  | .Eq => "=="
  | .Ne => "!="
  | .Match => "matches"

/-- `assert_failed_inner` (core/src/panicking.rs 428-452): the message is a template over the
operator, the `Display` of `args` when there are some, and the `Debug` of `left` and of `right`.

```text
 assertion `left {op} right` failed: {args}       args: Some
   left: {left:?}
  right: {right:?}
 assertion `left {op} right` failed               args: None
   left: {left:?}
  right: {right:?}
```

The steps run in that order on one writer, and an argument whose `fmt` returns `Err` ends the
message: the arguments after it are not formatted. -/
def assertFailedInner {α : Type} (kind : core.panicking.AssertKind)
    (left right : core.fmt.Debug.Dyn) (args : Option core.fmt.Arguments) : M α :=
  match args with
  | some a =>
    panicSteps
      [.lit "assertion `left ", .arg 0, .lit " right` failed: ", .arg 1, .lit "\n  left: ", .arg 2,
        .lit "\n right: ", .arg 3]
      #[⟨core.fmt.Display.fmt (assertOp kind)⟩, ⟨core.fmt.Display.fmt a⟩,
        ⟨core.fmt.Debug.fmt left⟩, ⟨core.fmt.Debug.fmt right⟩]
  | none =>
    panicSteps
      [.lit "assertion `left ", .arg 0, .lit " right` failed\n  left: ", .arg 1, .lit "\n right: ",
        .arg 2]
      #[⟨core.fmt.Display.fmt (assertOp kind)⟩, ⟨core.fmt.Debug.fmt left⟩,
        ⟨core.fmt.Debug.fmt right⟩]

end Commonware.Std.Fmt

/-- `core::panicking::assert_failed` (core/src/panicking.rs 392-406), what a failed `assert_eq!` and
`assert_ne!` call: `assert_failed_inner(kind, &left, &right, args)` with the `Debug` of each
side (`Std.Fmt.assertFailedInner`). It borrows its values and drops none. -/
def core.panicking.assert_failed {T U : Type} [core.fmt.Debug T] [core.fmt.Debug U]
    (kind : core.panicking.AssertKind) (left : T) (right : U)
    (args : Option core.fmt.Arguments) : M Empty :=
  Commonware.Std.Fmt.assertFailedInner kind (core.fmt.Debug.Dyn.ofRef left)
    (core.fmt.Debug.Dyn.ofRef right) args

/-- `core::panicking::assert_matches_failed` (core/src/panicking.rs 408-424): the kind `Match`, and
for the right side a pattern whose `Debug` writes its text. -/
def core.panicking.assert_matches_failed {T : Type} [core.fmt.Debug T] (left : T) (right : String)
    (args : Option core.fmt.Arguments) : M Empty :=
  Commonware.Std.Fmt.assertFailedInner .Match (core.fmt.Debug.Dyn.ofRef left)
    ⟨fun f => f.write_str right, pure ()⟩ args

/-- `impl Display for bytes::TryGetError` (bytes-1.12.1 src/lib.rs 183-192): `write!(f, "Not enough
bytes remaining in buffer to read value (requested {} but only {} available)", self.requested,
self.available)`. That is `fmt::write` of the three literal pieces and the two counts in order,
each piece one `write_str`, each count the `Display` of a `usize` on a formatter of default
options. The first `Err` of the writer ends it. -/
instance bytes.instDisplayTryGetError : core.fmt.Display bytes.TryGetError :=
  ⟨fun e f => do
    let a ← core.fmt.rt.Argument.new_display e.requested
    let b ← core.fmt.rt.Argument.new_display e.available
    Commonware.Std.Fmt.runSteps #[a, b]
      [.lit "Not enough bytes remaining in buffer to read value (requested ", .arg 0,
        .lit " but only ", .arg 1, .lit " available)"] f⟩

