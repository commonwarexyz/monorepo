import Lean
import Commonware.Core.Prelude
import Commonware.Core.Cells
import Commonware.Core.Unwind

/-!
# Hand models of `core` data types and their inherent functions

Every function returns in `M`, like extracted code. Generic parameters keep their Rust names
because extracted calls pass them by name. Closure parameters are plain Lean functions.
-/

/-- `core::cmp::Ordering`. -/
inductive core.cmp.Ordering where
  | Less
  | Equal
  | Greater
  deriving DecidableEq, Repr

/-- `core::ops::ControlFlow<B, C>`. -/
inductive core.ops.control_flow.ControlFlow (B : Type) (C : Type) where
  | Continue (c : C)
  | Break (b : B)

/-- `core::ops::RangeFrom<Idx>`: `start..`. -/
structure core.ops.range.RangeFrom (Idx : Type) where
  start : Idx

/-- `core::ops::RangeTo<Idx>`: `..end`. -/
structure core.ops.range.RangeTo (Idx : Type) where
  «end» : Idx

/-- `core::ops::RangeInclusive<Idx>`: `start..=end` and its exhausted flag. -/
structure core.ops.range.RangeInclusive (Idx : Type) where
  start : Idx
  «end» : Idx
  exhausted : Bool

/-- `core::ops::Range<Idx>`: `start..end`. -/
structure core.ops.range.Range (Idx : Type) where
  start : Idx
  «end» : Idx

/-- `core::ops::RangeFull`: `..`. -/
structure core.ops.range.RangeFull where

/-- `core::num::NonZero<T>`: "A value that is known not to equal zero." `ne` is that invariant,
so no value of this type holds zero. -/
structure core.num.nonzero.NonZero (T : Type) [OfNat T 0] where
  val : T
  ne : val ≠ 0

/-- A cell holds a `NonZero` as its value. A stored zero is no encoding of one. -/
instance instCellNonZero {T : Type} [OfNat T 0] [DecidableEq T] [Commonware.Cell T] :
    Commonware.Cell (core.num.nonzero.NonZero T) where
  enc n := Commonware.Cell.enc n.val
  dec v := (Commonware.Cell.dec (T := T) v).bind fun x => if h : x = 0 then none else some ⟨x, h⟩
  dec_enc n := by cases n; simp [*]

/-- `core::num::IntErrorKind` (core/src/num/error.rs 85-123): why converting or parsing an
integer failed. -/
inductive core.num.error.IntErrorKind where
  | Empty
  | InvalidDigit
  | PosOverflow
  | NegOverflow
  | Zero
  | NotAPowerOfTwo
  deriving DecidableEq, Repr

/-- `core::num::TryFromIntError` (core/src/num/error.rs 6-9):
`pub struct TryFromIntError(pub(crate) IntErrorKind)`, the kind of the failed conversion. -/
structure core.num.error.TryFromIntError where
  kind : core.num.error.IntErrorKind
  deriving DecidableEq, Repr

/-- `std::io::Error` (core/src/io/error.rs:87): an OS error code, a kind, a kind with a static
message, or a kind with a boxed error (`ErrorData`, error.rs:142). The model keeps `id`, a
number that stands for that content: two errors are equal only when their ids are. No
operation that reads the content (`kind`, `raw_os_error`, `Display`) has a model, so a call
of one does not build. -/
structure core.io.error.Error where
  id : Nat
  deriving DecidableEq, Repr

/-- A cell holds an I/O error as its id. -/
instance : Commonware.Cell core.io.error.Error where
  enc e := Commonware.Cell.enc e.id
  dec v := (Commonware.Cell.dec (T := Nat) v).map core.io.error.Error.mk
  dec_enc e := by cases e; simp

/-- A cell holds `start..=end` as its start, its end and its exhausted flag. -/
instance {Idx : Type} [Commonware.Cell Idx] :
    Commonware.Cell (core.ops.range.RangeInclusive Idx) where
  enc r := Commonware.Cell.enc (r.start, r.«end», r.exhausted)
  dec v := (Commonware.Cell.dec (T := Idx × Idx × Bool) v).map fun (s, e, x) => ⟨s, e, x⟩
  dec_enc r := by cases r; simp

/-- `NonZero::new`: "Creates a non-zero if the given value is not zero." -/
def core.num.nonzero.NonZero.new {T : Type} [DecidableEq T] [OfNat T 0] (n : T) :
    M (Option (core.num.nonzero.NonZero T)) :=
  pure (if h : n = 0 then none else some ⟨n, h⟩)

theorem core.num.nonzero.NonZero.new_eq {T : Type} [DecidableEq T] [OfNat T 0] (n : T) :
    core.num.nonzero.NonZero.new n = pure (if h : n = 0 then none else some ⟨n, h⟩) := rfl

def core.num.nonzero.NonZero.get {T : Type} [OfNat T 0] (self : core.num.nonzero.NonZero T) :
    M T :=
  pure self.val

theorem core.num.nonzero.NonZero.get_eq {T : Type} [OfNat T 0]
    (self : core.num.nonzero.NonZero T) :
    core.num.nonzero.NonZero.get self = pure self.val := rfl

/-- `NonZero::<usize>::MIN`: "The smallest value that can be represented by this non-zero
integer type, 1." -/
def core.num.nonzero.NonZero_Usize.MIN : M (core.num.nonzero.NonZero Usize) :=
  pure ⟨1, by decide⟩

theorem core.num.nonzero.NonZero_Usize.MIN_eq :
    core.num.nonzero.NonZero_Usize.MIN = pure ⟨1, by decide⟩ := rfl

def core.option.Option.is_none {T : Type} (self : Option T) : M Bool :=
  pure self.isNone

theorem core.option.Option.is_none_eq {T : Type} (self : Option T) :
    core.option.Option.is_none self = pure self.isNone := rfl

def core.option.Option.is_some_and {T : Type} (self : Option T) (f : T → M Bool) : M Bool :=
  match self with
  | some x => f x
  | none => pure false

theorem core.option.Option.is_some_and_eq {T : Type} (self : Option T) (f : T → M Bool) :
    core.option.Option.is_some_and self f
      = (match self with
        | some x => f x
        | none => pure false) := rfl

/-- `Option::is_none_or`: "Returns `true` if the option is a `None` or the value inside of it
matches a predicate." -/
def core.option.Option.is_none_or {T : Type} (self : Option T) (f : T → M Bool) : M Bool :=
  match self with
  | some x => f x
  | none => pure true

theorem core.option.Option.is_none_or_eq {T : Type} (self : Option T) (f : T → M Bool) :
    core.option.Option.is_none_or self f
      = (match self with
        | some x => f x
        | none => pure true) := rfl

/-- `Option::as_ref`: "Converts from `&Option<T>` to `Option<&T>`." A shared reference is a
copy of the value. -/
def core.option.Option.as_ref {T : Type} (self : Option T) : M (Option T) :=
  pure self

theorem core.option.Option.as_ref_eq {T : Type} (self : Option T) :
    core.option.Option.as_ref self = pure self := rfl

def core.result.Result.is_ok {T E : Type} (self : core.result.Result T E) : M Bool :=
  match self with
  | .Ok _ => pure true
  | .Err _ => pure false

theorem core.result.Result.is_ok_eq {T E : Type} (self : core.result.Result T E) :
    core.result.Result.is_ok self
      = (match self with
        | .Ok _ => pure true
        | .Err _ => pure false) := rfl

def core.result.Result.map_err {T E F : Type} (self : core.result.Result T E) (op : E → M F) :
    M (core.result.Result T F) :=
  match self with
  | .Ok x => pure (.Ok x)
  | .Err e => do pure (.Err (← op e))

theorem core.result.Result.map_err_eq {T E F : Type} (self : core.result.Result T E)
    (op : E → M F) :
    core.result.Result.map_err self op
      = (match self with
        | .Ok x => pure (.Ok x)
        | .Err e => do pure (.Err (← op e))) := rfl

/-- `core::hint::must_use` is the identity. -/
def core.hint.must_use {T : Type} (value : T) : M T :=
  pure value

theorem core.hint.must_use_eq {T : Type} (value : T) : core.hint.must_use value = pure value := rfl

def core.option.Option.is_some {T : Type} (self : Option T) : M Bool :=
  pure self.isSome

theorem core.option.Option.is_some_eq {T : Type} (self : Option T) :
    core.option.Option.is_some self = pure self.isSome := rfl

/-- `Option<&T>::copied`. A shared reference is already a copy of the value. -/
def core.option.Option.copied {T : Type} (self : Option T) : M (Option T) :=
  pure self

theorem core.option.Option.copied_eq {T : Type} (self : Option T) :
    core.option.Option.copied self = pure self := rfl

def core.option.Option.map {T U : Type} (self : Option T) (f : T → M U) : M (Option U) :=
  match self with
  | some x => do pure (some (← f x))
  | none => pure none

theorem core.option.Option.map_eq {T U : Type} (self : Option T) (f : T → M U) :
    core.option.Option.map self f
      = (match self with
        | some x => do pure (some (← f x))
        | none => pure none) := rfl

/--
What dropping a value of type `Self` runs. `core::marker::Destruct` is the Rust trait of
every type that can be dropped. A definition that drops a value of a type parameter takes
this class for it, so the caller says what that destructor is.
-/
class core.marker.Destruct (Self : Type) where
  drop_glue : Self → M Unit

/--
An uninterpreted destructor. It is opaque with a body: a proof cannot unfold it, and compiled
code runs it as a no-op. An instance that names it states that the model does not know what
the drop of its type runs.
-/
opaque Commonware.Std.unknown_drop {T : Type} (x : T) : M Unit := pure ()

/--
A type without an instance of its own drops with an uninterpreted effect. Generated files
erase this instance, so a drop there resolves to an instance of its type or does not build.
-/
instance (priority := low) Commonware.Std.instDestructUnknown {T : Type} :
    core.marker.Destruct T := ⟨Commonware.Std.unknown_drop⟩

open Lean Elab Command in
/-- Erases `instDestructUnknown` in the file that runs it. Every generated file starts with
it. A file made by joining generated files runs it again, which then does nothing. -/
elab "erase_fallback_destructor" : command => do
  if ← liftCoreM (Meta.isInstance ``Commonware.Std.instDestructUnknown) then
    elabCommand (← `(attribute [-instance] Commonware.Std.instDestructUnknown))

/--
A future drops where it stands: it runs the destructors of what it owns there, as its scope
marks say (`M.cancel`). A future that never polled runs the drop of what it captured.
-/
instance _root_.instDestructFuture {α : Type} : core.marker.Destruct (Future α) := ⟨M.cancel⟩

/--
The destructor of a type whose drop runs no code in Rust while a type it holds does: a
reference or a borrowing iterator, which Lean writes as what it refers to. Lean's search never
finds it: generated code binds it with `letI` around the head of a call that asks for such a
destructor, so the destructor of the referent is not taken in its place.
-/
@[reducible] def core.marker.Destruct.none {T : Type} : core.marker.Destruct T :=
  ⟨fun _ => pure ()⟩

/-- Integers, `bool` and `()` have no destructor. -/
instance _root_.instDestructU8 : core.marker.Destruct U8 := ⟨fun _ => pure ()⟩
instance _root_.instDestructU16 : core.marker.Destruct U16 := ⟨fun _ => pure ()⟩
instance _root_.instDestructU32 : core.marker.Destruct U32 := ⟨fun _ => pure ()⟩
instance _root_.instDestructU64 : core.marker.Destruct U64 := ⟨fun _ => pure ()⟩
instance _root_.instDestructUsize : core.marker.Destruct Usize := ⟨fun _ => pure ()⟩
instance _root_.instDestructI8 : core.marker.Destruct I8 := ⟨fun _ => pure ()⟩
instance _root_.instDestructI16 : core.marker.Destruct I16 := ⟨fun _ => pure ()⟩
instance _root_.instDestructI32 : core.marker.Destruct I32 := ⟨fun _ => pure ()⟩
instance _root_.instDestructI64 : core.marker.Destruct I64 := ⟨fun _ => pure ()⟩
instance _root_.instDestructIsize : core.marker.Destruct Isize := ⟨fun _ => pure ()⟩
instance _root_.instDestructBool : core.marker.Destruct Bool := ⟨fun _ => pure ()⟩
instance _root_.instDestructUnit : core.marker.Destruct Unit := ⟨fun _ => pure ()⟩

/-- `TryFromIntError` (core/src/num/error.rs) is `Copy`: its drop runs no code. -/
instance _root_.instDestructTryFromIntError : core.marker.Destruct core.num.error.TryFromIntError :=
  ⟨fun _ => pure ()⟩

/-- The destructor of `x`, where the extractor places a drop it cannot remove. -/
def core.mem.drop_glue {T : Type} [core.marker.Destruct T] (x : T) : M Unit :=
  core.marker.Destruct.drop_glue x

/-- The destructor of `x` when `flag` says it still owns a value, and nothing otherwise. -/
def core.mem.drop_glue_if {T : Type} [core.marker.Destruct T] (flag : Bool) (x : T) : M Unit :=
  if flag then core.mem.drop_glue x else pure ()

/-- `Option::expect`: "Returns the contained `Some` value". "Panics if the value is a `None`".
`expect_failed(msg)` is `panic_display(&msg)` (core/src/option.rs 2261-2263): the message is the
`&str`, formatted by `Display` of `str`, which runs no code of the caller. So the panic comes at
once. `Result::expect` formats a value of the caller (Std/Formatter.lean, `Std.Fmt.unwrapFailed`). -/
def core.option.Option.expect {T : Type} (self : Option T) (_msg : String) : M T :=
  match self with
  | some v => pure v
  | none => M.panic

theorem core.option.Option.expect_eq {T : Type} (self : Option T) (msg : String) :
    core.option.Option.expect self msg
      = (match self with
        | some v => pure v
        | none => M.panic) := rfl

namespace Commonware.Std

/-- The destructors of the elements of a list, first to last. -/
def dropAll {T : Type} [core.marker.Destruct T] : List T → M Unit
  | [] => pure ()
  | x :: rest => do
    core.mem.drop_glue x
    dropAll rest

/-- A list of values whose destructor does nothing drops without effect. -/
theorem dropAll_pure {T : Type} [core.marker.Destruct T]
    (h : ∀ x : T, core.mem.drop_glue x = pure ()) (l : List T) : dropAll l = pure () := by
  induction l with
  | nil => rfl
  | cons x rest ih => simp [dropAll, h, ih]

/-- The drop of the elements of a slice, first to last, each its own stack entry, as the drop
glue of `[T]` runs them (`ptr::drop_in_place`): after the drop of one element panics, the later
ones still drop and the panic goes on, and a panic that leaves one of them then aborts
(`M.dropParts`). A `Vec`, an array, a `VecDeque` (front half, then back half: `Dropper`), their
`IntoIter`s and a `BTreeMap` (`DropGuard`) drop their elements so. -/
def dropSlice {T : Type} [core.marker.Destruct T] (l : List T) : M Unit :=
  M.dropParts (l.map core.mem.drop_glue)

@[simp] theorem dropSlice_nil {T : Type} [core.marker.Destruct T] :
    dropSlice ([] : List T) = pure () := M.ext fun _ => rfl

/-- The elements of a slice whose destructor does nothing drop without effect. -/
theorem dropSlice_pure {T : Type} [core.marker.Destruct T]
    (h : ∀ x : T, core.mem.drop_glue x = pure ()) (l : List T) : dropSlice l = pure () := by
  induction l with
  | nil => exact dropSlice_nil
  | cons x rest ih =>
    rw [← ih]
    show M.dropParts (core.mem.drop_glue x :: rest.map core.mem.drop_glue) = _
    rw [h x]
    exact M.ext fun _ => rfl

end Commonware.Std

/-- An `Option` drops its content. -/
instance _root_.instDestructOption {T : Type} [core.marker.Destruct T] : core.marker.Destruct (Option T) where
  drop_glue
    | some x => core.mem.drop_glue x
    | none => pure ()

/-- A `Result` drops the content of its variant. -/
instance _root_.instDestructResult {T : Type} {E : Type} [core.marker.Destruct T] [core.marker.Destruct E] :
    core.marker.Destruct (core.result.Result T E) where
  drop_glue
    | .Ok x => core.mem.drop_glue x
    | .Err e => core.mem.drop_glue e

/-- An array, a slice and a `Vec` drop their elements first to last, each its own stack entry
(`Std.dropSlice`): after the drop of one panics, the later ones still drop. -/
instance _root_.instDestructArray {T : Type} [core.marker.Destruct T] : core.marker.Destruct (Array T) where
  drop_glue a := Commonware.Std.dropSlice a.toList

/-- A `String` owns bytes only. -/
instance _root_.instDestructString : core.marker.Destruct String := ⟨fun _ => pure ()⟩

/-- `core::mem::drop`: "Disposes of a value." Extracted code has the drop itself where Rust
calls this function, so only proofs name it. -/
def core.mem.drop {T : Type} [core.marker.Destruct T] (x : T) : M Unit :=
  core.mem.drop_glue x

/-- `core::ops::RangeToInclusive<Idx>`: `..=end`. -/
structure core.ops.range.RangeToInclusive (Idx : Type) where
  «end» : Idx

/-- The range types are plain data: dropping one drops its endpoints, `start` then `end`, each
its own stack entry (the drop glue of a struct): `end` drops also when the drop of `start`
panicked. -/
instance _root_.instDestructRangeInclusive {Idx : Type} [core.marker.Destruct Idx] : core.marker.Destruct (core.ops.range.RangeInclusive Idx) :=
  ⟨fun r => M.dropParts
    [core.marker.Destruct.drop_glue r.start, core.marker.Destruct.drop_glue r.end]⟩
instance _root_.instDestructRange {Idx : Type} [core.marker.Destruct Idx] : core.marker.Destruct (core.ops.range.Range Idx) :=
  ⟨fun r => M.dropParts
    [core.marker.Destruct.drop_glue r.start, core.marker.Destruct.drop_glue r.end]⟩
instance _root_.instDestructRangeFrom {Idx : Type} [core.marker.Destruct Idx] : core.marker.Destruct (core.ops.range.RangeFrom Idx) :=
  ⟨fun r => core.marker.Destruct.drop_glue r.start⟩
instance _root_.instDestructRangeTo {Idx : Type} [core.marker.Destruct Idx] : core.marker.Destruct (core.ops.range.RangeTo Idx) :=
  ⟨fun r => core.marker.Destruct.drop_glue r.end⟩
instance _root_.instDestructRangeFull : core.marker.Destruct core.ops.range.RangeFull := ⟨fun _ => pure ()⟩

/-! ## Values a model drops

A model of a function that drops a value it does not return runs the destructor of that value
where Rust runs it. `QuietDrop T` says that the destructor of `T` does nothing. Each such
model keeps the equation it has without the drop as its `_eq` theorem under `QuietDrop`, and
states the drop in its `_eq_drop` theorem.
-/

namespace Commonware.Std

/-- The destructor of `T` does nothing: a drop returns at once in the same world. -/
class QuietDrop (T : Type) [core.marker.Destruct T] : Prop where
  drop_eq : ∀ x : T, core.mem.drop_glue x = pure ()

attribute [simp] QuietDrop.drop_eq

/-- A list of values whose destructor does nothing drops without effect. -/
@[simp] theorem dropAll_quiet {T : Type} [core.marker.Destruct T] [QuietDrop T] (l : List T) :
    dropAll l = pure () :=
  dropAll_pure QuietDrop.drop_eq l

/-- The elements of a slice whose destructor does nothing drop without effect. -/
@[simp] theorem dropSlice_quiet {T : Type} [core.marker.Destruct T] [QuietDrop T] (l : List T) :
    dropSlice l = pure () :=
  dropSlice_pure QuietDrop.drop_eq l

instance : QuietDrop U8 := ⟨fun _ => rfl⟩
instance : QuietDrop U16 := ⟨fun _ => rfl⟩
instance : QuietDrop U32 := ⟨fun _ => rfl⟩
instance : QuietDrop U64 := ⟨fun _ => rfl⟩
instance : QuietDrop Usize := ⟨fun _ => rfl⟩
instance : QuietDrop I8 := ⟨fun _ => rfl⟩
instance : QuietDrop I16 := ⟨fun _ => rfl⟩
instance : QuietDrop I32 := ⟨fun _ => rfl⟩
instance : QuietDrop I64 := ⟨fun _ => rfl⟩
instance : QuietDrop Isize := ⟨fun _ => rfl⟩
instance : QuietDrop Bool := ⟨fun _ => rfl⟩
instance : QuietDrop Unit := ⟨fun _ => rfl⟩
instance : QuietDrop String := ⟨fun _ => rfl⟩
instance : QuietDrop core.ops.range.RangeFull := ⟨fun _ => rfl⟩

instance {T : Type} [core.marker.Destruct T] [QuietDrop T] : QuietDrop (Option T) where
  drop_eq
    | some x => QuietDrop.drop_eq x
    | none => rfl

instance {T E : Type} [core.marker.Destruct T] [core.marker.Destruct E] [QuietDrop T]
    [QuietDrop E] : QuietDrop (core.result.Result T E) where
  drop_eq
    | .Ok x => QuietDrop.drop_eq x
    | .Err e => QuietDrop.drop_eq e

/-- The drop of two parts whose destructors do nothing has no effect. -/
theorem dropParts_two_pure {a b : M Unit} (ha : a = pure ()) (hb : b = pure ()) :
    M.dropParts [a, b] = pure () := by
  subst ha hb
  exact M.ext fun _ => rfl

/-- A part whose drop writes one note and returns never panics: the drop of the parts writes
it, then drops the rest. -/
theorem dropParts_emit_cons (e : Event) (cs : List (M Unit)) :
    M.dropParts (M.emit e :: cs) = (do M.emit e; M.dropParts cs) := M.ext fun _ => rfl

/-- A part whose drop writes a note first: the drop of the parts writes it, then goes on with
the rest of that part. -/
theorem dropParts_emit_bind (e : Event) (c : M Unit) (cs : List (M Unit)) :
    M.dropParts ((do M.emit e; c) :: cs) = (do M.emit e; M.dropParts (c :: cs)) :=
  M.ext fun _ => rfl

/-- The drop of no parts runs nothing. -/
@[simp] theorem dropParts_empty : M.dropParts [] = pure () := M.ext fun _ => rfl

/-- A note has no marks to erase. -/
@[simp] theorem erase_emit (e : Event) : (M.emit e).erase = M.emit e := M.ext fun _ => rfl

/-- A part whose drop does nothing is no stack entry. -/
@[simp] theorem dropParts_pure_cons (cs : List (M Unit)) :
    M.dropParts ((pure () : M Unit) :: cs) = M.dropParts cs := M.ext fun _ => rfl

/-- The cleanups around a mapped program are those around the program. -/
@[simp] theorem unwinding_map {α β : Type} (cs : List (M Unit)) (f : α → β) (m : M α) :
    M.unwinding cs (f <$> m) = f <$> M.unwinding cs m := by
  simp only [← bind_pure_comp, M.unwinding_bind, M.unwinding_pure]

/-- A note never panics, so the cleanups around it never run. -/
@[simp] theorem unwinding_emit (cs : List (M Unit)) (e : Event) :
    M.unwinding cs (M.emit e) = M.emit e := M.ext fun _ => rfl

/-- A pair drops its first part, then its second, each as its own stack entry: rustc's drop
glue of a tuple drops the second part also after the drop of the first panicked. -/
instance _root_.instDestructProd {A : Type} {B : Type} [core.marker.Destruct A] [core.marker.Destruct B] :
    core.marker.Destruct (A × B) where
  drop_glue x := M.dropParts [core.mem.drop_glue x.1, core.mem.drop_glue x.2]

instance {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] [QuietDrop A]
    [QuietDrop B] : QuietDrop (A × B) where
  drop_eq x := dropParts_two_pure (QuietDrop.drop_eq x.1) (QuietDrop.drop_eq x.2)

instance {T : Type} [core.marker.Destruct T] [QuietDrop T] : QuietDrop (Array T) :=
  ⟨fun a => dropSlice_quiet a.toList⟩

instance {Idx : Type} [core.marker.Destruct Idx] [QuietDrop Idx] :
    QuietDrop (core.ops.range.Range Idx) where
  drop_eq r := dropParts_two_pure (QuietDrop.drop_eq r.start) (QuietDrop.drop_eq r.end)

instance {Idx : Type} [core.marker.Destruct Idx] [QuietDrop Idx] :
    QuietDrop (core.ops.range.RangeInclusive Idx) where
  drop_eq r := dropParts_two_pure (QuietDrop.drop_eq r.start) (QuietDrop.drop_eq r.end)

end Commonware.Std

/--
`Option::ok_or`: "Transforms the `Option<T>` into a `Result<T, E>`, mapping `Some(v)` to
`Ok(v)` and `None` to `Err(err)`." Rust drops `err` when it returns `Ok`.
-/
def core.option.Option.ok_or {T E : Type} [core.marker.Destruct E] (self : Option T) (err : E) :
    M (core.result.Result T E) :=
  match self with
  | some x => do core.mem.drop_glue err; pure (.Ok x)
  | none => pure (.Err err)

theorem core.option.Option.ok_or_eq_drop {T E : Type} [core.marker.Destruct E]
    (self : Option T) (err : E) :
    core.option.Option.ok_or self err
      = (match self with
        | some x => do core.mem.drop_glue err; pure (.Ok x)
        | none => pure (.Err err)) := rfl

theorem core.option.Option.ok_or_eq {T E : Type} [core.marker.Destruct E]
    [Commonware.Std.QuietDrop E] (self : Option T) (err : E) :
    core.option.Option.ok_or self err
      = (match self with
        | some x => pure (.Ok x)
        | none => pure (.Err err)) := by
  cases self <;> simp [core.option.Option.ok_or]

/--
`Option::map_or`: "Returns the provided default result (if none), or applies a function to
the contained value (if any)." `map_or` owns `default` (core/src/option.rs 1224-1234): Rust
drops it after `f` returns, and while a panic of `f` unwinds.
-/
def core.option.Option.map_or {T U : Type} [core.marker.Destruct U] (self : Option T)
    (default : U) (f : T → M U) : M U :=
  match self with
  | some x => do
    let r ← M.unwinding [core.mem.drop_glue default] (f x)
    core.mem.drop_glue default
    pure r
  | none => pure default

theorem core.option.Option.map_or_eq_drop {T U : Type} [core.marker.Destruct U]
    (self : Option T) (default : U) (f : T → M U) :
    core.option.Option.map_or self default f
      = (match self with
        | some x => do
          let r ← M.unwinding [core.mem.drop_glue default] (f x)
          core.mem.drop_glue default
          pure r
        | none => pure default) := rfl

theorem core.option.Option.map_or_eq {T U : Type} [core.marker.Destruct U]
    [Commonware.Std.QuietDrop U] (self : Option T) (default : U) (f : T → M U) :
    core.option.Option.map_or self default f
      = (match self with
        | some x => f x
        | none => pure default) := by
  cases self <;> simp [core.option.Option.map_or, M.unwinding_cons_pure, M.unwinding_nil]
