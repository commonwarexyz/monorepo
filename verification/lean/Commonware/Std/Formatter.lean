import Commonware.Std.Alloc
import Commonware.Core.PollCell
import Commonware.Core.Unwind

/-!
# `core::fmt`: `Write`, `Formatter`, `Arguments`, `Display`, and `format!`

A formatter writes to a writer: core's `Formatter` holds its options and `buf`, a
`&mut dyn fmt::Write`. Each write through it is the writer's `write_str`, which "will only
return `Ok` if the entire string was successfully written" and can fail. Writing to a
`String` never fails.

```text
 Rust                        Lean
 &mut dyn fmt::Write         Formatter.state: the writer's value, encoded as a Val
                             Formatter.write: its write_str on that encoding
 f.write_str(s)              one write of s
 Argument::new_display(&x)   the argument's fmt: Display::fmt of x, called later
 fmt::write(w, args)         the steps of the template in order (Std/Format.lean): a literal
                             piece is one write_str, a placeholder calls the argument's fmt on
                             the formatter. The first Err ends the call
 f.write_fmt / w.write_fmt   fmt::write on the same writer
 format!(..)                 fmt::write into a formatter over an empty String; a panic on Err
```

The writer's value is encoded so that one Lean type holds a formatter over any writer, as
`dyn` does in Rust. Of the options of a formatter the model has the `#` flag only, which the
debug builders and `pad_integral` read. A template with a placeholder that has options has an
uninterpreted effect (`Std.Fmt.writeUninterpreted` of the template and the arguments' `fmt`).

A `Display` impl of a Commonware type is extracted from its MIR as an instance of
`core.fmt.Display`. Its `Std.Fmt.Display` text, which the differential suite prints, is what
its `fmt` writes into a formatter over an empty `String` (`textOf`). It is exact when that
`fmt` is `pure`: `textOf_exact`.
-/

open Commonware

/-- `core::fmt::Error`: "The error type which is returned from formatting a message into a
stream." It carries no data. -/
structure core.fmt.Error where
  deriving DecidableEq, Repr, Inhabited

/-- `core::fmt::Write`: "A trait for writing or formatting into Unicode-accepting buffers or
streams." `write_str` "will only return `Ok` if the entire string was successfully written".
The writer comes back after the result. -/
class core.fmt.Write (Self : Type) where
  write_str : Self → String → M (core.result.Result Unit core.fmt.Error × Self)

/-- `impl fmt::Write for String`: appends, and never fails. -/
instance core.fmt.instWriteString : core.fmt.Write alloc.string.String :=
  ⟨fun s data => pure (.Ok (), s ++ data)⟩

/-- `core::fmt::Formatter` over its writer: the writer's value, encoded, the writer's
`write_str` on that encoding, and the `#` flag of its options (`Formatter::alternate`). The
model has no other option: the extractor refuses a placeholder with options (exact.rs
template). A `fmt` gets a formatter with `#` from its caller (`{:#?}`), and a debug builder in
the `#` form wraps its formatter in a pad adapter with the same flag. -/
structure core.fmt.Formatter where
  state : Val
  write : Val → String → M (core.result.Result Unit core.fmt.Error × Val)
  alt : Bool := false

namespace core.fmt.Formatter

/-- A formatter with default options over the writer `w`, as `fmt::write` makes one over
`&mut w`. The writer's value must fit a cell (`Commonware.Cell`). Only `ofWriter` makes a
formatter, so its state always decodes, and the `M.ub` branch is never taken. -/
def ofWriter {W : Type} [Cell W] [core.fmt.Write W] (w : W) : core.fmt.Formatter where
  state := Cell.enc w
  write v data :=
    match Cell.dec (T := W) v with
    | some w => do
      let (r, w) ← core.fmt.Write.write_str w data
      pure (r, Cell.enc w)
    | none => M.ub

/-- The formatter that `format!` and `to_string` make: default options over the `String` `s`. -/
def ofString (s : String) : core.fmt.Formatter := ofWriter (W := alloc.string.String) s

/-- The `String` a formatter over a `String` writes to. -/
def stringOut (f : core.fmt.Formatter) : String := (Cell.dec (T := String) f.state).getD ""

/-- `Formatter::write_str`: "Writes some data to the underlying buffer contained within this
formatter." The writer's `write_str`: its answer, and the formatter over the writer's new
value. -/
def write_str (self : core.fmt.Formatter) (data : String) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) := do
  let (r, s) ← self.write self.state data
  pure (r, { self with state := s })

theorem write_str_eq (self : core.fmt.Formatter) (data : String) :
    write_str self data = (do
      let (r, s) ← self.write self.state data
      pure (r, { self with state := s })) := rfl

/-- `Formatter::write_char`: the writer's `write_char`. The one `fmt::Write` provides writes
the character's utf-8 text with `write_str`, and so do `String` (a push) and the pad adapter of
the debug builders. A writer with a `write_char` of its own does not elaborate: the `Write`
class of the model has no such field. -/
def write_char (self : core.fmt.Formatter) (c : Char) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  self.write_str (String.singleton c)

/-- `Formatter::alternate`: "Determines if the `#` flag was specified." -/
def alternate (self : core.fmt.Formatter) : M Bool :=
  pure self.alt

/-- `Formatter::new(output, FormattingOptions::new())`: a formatter of default options over the
writer of `self`, as `fmt::write` makes one for each placeholder of default options. -/
abbrev withDefaults (self : core.fmt.Formatter) : core.fmt.Formatter :=
  { self with alt := false }

end core.fmt.Formatter

/-- One argument of a template: what `fmt::write` calls at its placeholder, the `fmt` of the
value on the formatter. Rust keeps a reference to the value and its `fmt`. -/
structure core.fmt.rt.Argument where
  fmt : core.fmt.Formatter → M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)

/-- `core::fmt::Arguments`: a template (Std/Format.lean) and its arguments. -/
structure core.fmt.Arguments where
  template : Array U8
  args : Array core.fmt.rt.Argument

/-- `Arguments::new`: the template and the arguments. -/
def core.fmt.Arguments.new {N : Usize} {M : Usize} (template : Array U8)
    (args : Array core.fmt.rt.Argument) : _root_.M core.fmt.Arguments :=
  pure ⟨template, args⟩

/-- The template of literal pieces of the utf-8 bytes `bs`, with fuel: a piece of at most 65535
bytes (0x80, its length as a little-endian u16, the bytes) while bytes are left, then the end. An
empty `bs` is one empty piece. -/
def Commonware.Std.Fmt.literalGo : Nat → List U8 → List U8
  | 0, _ => [0]
  | fuel + 1, bs =>
    let n := min bs.length 65535
    let rest := bs.drop n
    [0x80, UInt8.ofNat (n % 256), UInt8.ofNat (n / 256)] ++ bs.take n ++
      (if rest.isEmpty then [0] else Commonware.Std.Fmt.literalGo fuel rest)

/-- `Arguments::from_str` (core/src/fmt/mod.rs 815-823): the arguments of one static string, which
`fmt::write` writes as it is with one `write_str` (mod.rs 1630-1633, `as_str`). The template is
one literal piece of the string's utf-8 bytes, whose `write_str` is that one, also for the empty
string. A piece holds at most 65535 bytes, so a longer string is written with one `write_str`
per 65535 bytes (TRUST.md, Models that say less or other). -/
def core.fmt.Arguments.from_str (s : String) : M core.fmt.Arguments :=
  pure ⟨(Commonware.Std.Fmt.literalGo (s.toUTF8.size + 1) s.toUTF8.toList).toArray, #[]⟩

namespace Commonware.Std.Fmt

/--
The steps of `fmt::write` on a formatter's writer, in order, and the first `Err` ends the call.
A literal piece is one `write_str` of the writer. A placeholder of default options (template
byte 0xC0) calls the argument's `fmt` on `Formatter::new(output, FormattingOptions::new())`:
a new formatter over the same writer with default options, whatever the options of the formatter
`fmt::write` was called through. Only the writer's state outlives the call. A step names an
argument that `steps` checked exists.

```text
 Formatter::write_fmt on f with #     each argument sees #: false     f keeps #: true
```
-/
def runSteps (args : Array core.fmt.rt.Argument) :
    List Step → core.fmt.Formatter →
      M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)
  | [], f => pure (.Ok (), f)
  | s :: rest, f => do
    let (r, f) ← match s with
      | .lit t => f.write_str t
      | .arg i => match args[i]? with
        | some a => do
          let (r, g) ← a.fmt f.withDefaults
          pure (r, { f with state := g.state })
        | none => M.ub
    match r with
    | .Ok () => runSteps args rest f
    | .Err e => pure (.Err e, f)

/-- What `fmt::write` does with a template that the model does not interpret: one with a
placeholder that has options. Uninterpreted. -/
opaque writeUninterpreted (template : List U8) (args : Array core.fmt.rt.Argument)
    (f : core.fmt.Formatter) : M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)

/-- `fmt::write` of the arguments on the formatter's writer. -/
def fmtWrite (f : core.fmt.Formatter) (args : core.fmt.Arguments) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  match steps args.template.toList args.args.size with
  | some ss => runSteps args.args ss f
  | none => writeUninterpreted args.template.toList args.args f

/-- `write_fmt` of a writer, `Formatter`'s and the provided one of `fmt::Write`: "if let
Some(s) = args.as_statically_known_str() { write_str(s) } else { fmt::write(self, args) }".
Both write a template of one literal piece with one `write_str`. For the empty template the
first writes `""` once and `fmt::write` writes nothing. Which runs depends on what the
compiler knows, so one oracle answer picks it. -/
def writeFmt (f : core.fmt.Formatter) (args : core.fmt.Arguments) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  match steps args.template.toList args.args.size with
  | some [] => do
    let d ← M.draw
    if d = 0 then pure (.Ok (), f) else f.write_str ""
  | _ => fmtWrite f args

end Commonware.Std.Fmt

/-- `Formatter::write_fmt`: "Writes some formatted information into this instance." core runs
`fmt::write` on the formatter's writer (`Std.Fmt.writeFmt`), which formats each argument on a
new formatter of default options (`Std.Fmt.runSteps`). The options of `self` do not change. -/
def core.fmt.Formatter.write_fmt (self : core.fmt.Formatter) (args : core.fmt.Arguments) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  Commonware.Std.Fmt.writeFmt self args

theorem core.fmt.Formatter.write_fmt_eq (self : core.fmt.Formatter) (args : core.fmt.Arguments) :
    core.fmt.Formatter.write_fmt self args = Commonware.Std.Fmt.writeFmt self args := rfl

/-- `fmt::Write::write_fmt`, the provided method: "Glue for usage of the `write!` macro with
implementors of this trait." `fmt::write` on a formatter over the writer. The writer's value
must fit a cell, as for any formatter (`Formatter.ofWriter`). -/
def core.fmt.Write.write_fmt {Self : Type} [core.fmt.Write Self] [Cell Self] (self : Self)
    (args : core.fmt.Arguments) : M (core.result.Result Unit core.fmt.Error × Self) := do
  let (r, f) ← Commonware.Std.Fmt.writeFmt (core.fmt.Formatter.ofWriter self) args
  match Cell.dec (T := Self) f.state with
  | some w => pure (r, w)
  | none => M.ub

/-- `alloc::fmt::format`: `fmt::write` into a new `String`, and "a formatting trait
implementation returned an error when the underlying stream did not" as a panic when an
argument's `fmt` returns `Err`. A template of one literal piece gives that piece, as std's
`as_str` shortcut does. -/
def alloc.fmt.format (args : core.fmt.Arguments) : M alloc.string.String := do
  let (r, f) ← Commonware.Std.Fmt.fmtWrite (core.fmt.Formatter.ofString "") args
  match r with
  | .Ok () => pure f.stringOut
  | .Err _ => M.panic

/-- `core::fmt::Display`, "Format trait for an empty format, `{}`". `fmt` "Formats the value
using the given formatter". The `&mut Formatter` is passed by value and returned. -/
class core.fmt.Display (Self : Type) where
  fmt : Self → core.fmt.Formatter →
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)

/--
`Formatter::pad_integral(true, "", digits)` (core/src/fmt/mod.rs) under the options of the model:
with `#` it writes the prefix `""` first (`write_prefix`), then the digits. Each is one
`write_str` of the writer, and an `Err` of the first ends it. A writer that logs or refuses
each call sees the empty write.

```text
 #: false    write_str digits
 #: true     write_str "", then write_str digits
```
-/
def Commonware.Std.Fmt.padIntegral (f : core.fmt.Formatter) (digits : String) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  if f.alt then do
    let (r, f) ← f.write_str ""
    match r with
    | .Err e => pure (.Err e, f)
    | .Ok () => f.write_str digits
  else f.write_str digits

/-- `impl Display for u8` (core/src/fmt/num.rs, `impl_Display`): `pad_integral` of the
decimal digits (Std/Format.lean), `Std.Fmt.padIntegral`. -/
instance core.fmt.instDisplayU8 : core.fmt.Display U8 :=
  ⟨fun x f => Commonware.Std.Fmt.padIntegral f (Commonware.Std.Fmt.Display.text x)⟩
/-- `impl Display for u16`: `pad_integral` of its decimal digits. -/
instance core.fmt.instDisplayU16 : core.fmt.Display U16 :=
  ⟨fun x f => Commonware.Std.Fmt.padIntegral f (Commonware.Std.Fmt.Display.text x)⟩
/-- `impl Display for u32`: `pad_integral` of its decimal digits. -/
instance core.fmt.instDisplayU32 : core.fmt.Display U32 :=
  ⟨fun x f => Commonware.Std.Fmt.padIntegral f (Commonware.Std.Fmt.Display.text x)⟩
/-- `impl Display for u64`: `pad_integral` of its decimal digits. -/
instance core.fmt.instDisplayU64 : core.fmt.Display U64 :=
  ⟨fun x f => Commonware.Std.Fmt.padIntegral f (Commonware.Std.Fmt.Display.text x)⟩
/-- `impl Display for usize`: `pad_integral` of its decimal digits. -/
instance core.fmt.instDisplayUsize : core.fmt.Display Usize :=
  ⟨fun x f => Commonware.Std.Fmt.padIntegral f (Commonware.Std.Fmt.Display.text x)⟩
/-- `impl Display for str`: `f.pad(self)`, which under default options writes the string
with one `write_str`. -/
instance core.fmt.instDisplayStr : core.fmt.Display String :=
  ⟨fun x f => f.write_str x⟩
/-- `impl Display for String`: displays as its `str`. -/
instance core.fmt.instDisplayString : core.fmt.Display alloc.string.String :=
  ⟨fun x f => f.write_str x⟩

/-- `Argument::new_display`: the argument that formats `x` with `Display` at its placeholder. -/
def core.fmt.rt.Argument.new_display {T : Type} [core.fmt.Display T] (x : T) :
    M core.fmt.rt.Argument :=
  pure ⟨core.fmt.Display.fmt x⟩

theorem core.fmt.rt.Argument.new_display_eq {T : Type} [core.fmt.Display T] (x : T) :
    core.fmt.rt.Argument.new_display x = pure ⟨core.fmt.Display.fmt x⟩ := rfl

/-- What the `Debug` impl of `x` does on a formatter, for an impl without a model.
Uninterpreted. -/
opaque Commonware.Std.Fmt.debugFmt {T : Type} (x : T) (f : core.fmt.Formatter) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)

/-- `core::fmt::Debug`, "`?` formatting". `fmt` "Formats the value using the given formatter".
The `&mut Formatter` is passed by value and returned. An impl without a model keeps the
uninterpreted default (`Std.Fmt.debugFmt`): no text is claimed for it. -/
class core.fmt.Debug (Self : Type) where
  fmt : Self → core.fmt.Formatter →
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) := Commonware.Std.Fmt.debugFmt

/-- `impl Debug for u64` (core/src/fmt/num.rs, `impl_Debug`): `LowerHex::fmt` under the `x?`
flag, `UpperHex::fmt` under `X?`, else `Display::fmt`. The model has no hex flag, so it is
`Display::fmt`: `pad_integral` of the decimal digits. -/
instance core.fmt.instDebugU64 : core.fmt.Debug U64 := ⟨core.fmt.Display.fmt⟩
/-- `impl Debug for u8`: `Display::fmt`, as for `u64`. -/
instance core.fmt.instDebugU8 : core.fmt.Debug U8 := ⟨core.fmt.Display.fmt⟩
/-- `impl Debug for u16`: `Display::fmt`, as for `u64`. -/
instance core.fmt.instDebugU16 : core.fmt.Debug U16 := ⟨core.fmt.Display.fmt⟩
/-- `impl Debug for u32`: `Display::fmt`, as for `u64`. -/
instance core.fmt.instDebugU32 : core.fmt.Debug U32 := ⟨core.fmt.Display.fmt⟩
/-- `impl Debug for usize`: `Display::fmt`, as for `u64`. -/
instance core.fmt.instDebugUsize : core.fmt.Debug Usize := ⟨core.fmt.Display.fmt⟩

/-- `impl Debug for bool`: `Display::fmt`, which is `f.pad("true")` or `f.pad("false")`: one
`write_str` with no width or precision. -/
instance core.fmt.instDebugBool : core.fmt.Debug Bool :=
  ⟨fun b f => f.write_str (if b then "true" else "false")⟩

/-- `impl Debug for ()`: `f.pad("()")`, one `write_str`. -/
instance core.fmt.instDebugUnit : core.fmt.Debug Unit := ⟨fun _ f => f.write_str "()"⟩

/--
`dyn Debug`: a value whose type the caller does not know, as Rust reaches it through the
vtable: its `Debug::fmt`, and what dropping a `Box<dyn Debug>` of it runs. A borrowed
`&dyn Debug`, which the derive hands to the builders, is never dropped: generated code binds
its destructor to `core.marker.Destruct.none`.
-/
structure core.fmt.Debug.Dyn where
  fmt : core.fmt.Formatter → M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)
  drop : M Unit

/-- `dyn Debug` formats through its vtable. -/
instance core.fmt.instDebugDyn : core.fmt.Debug core.fmt.Debug.Dyn := ⟨fun d f => d.fmt f⟩

/-- The drop of a `Box<dyn Debug>` runs the destructor of the value in it. -/
instance core.fmt.Debug.Dyn.instDestruct : core.marker.Destruct core.fmt.Debug.Dyn :=
  ⟨fun d => d.drop⟩

/-- The `dyn Debug` of a value whose `Debug` impl is known: its `fmt`, and a drop that runs
nothing, as for a borrow. -/
def core.fmt.Debug.Dyn.ofRef {T : Type} [core.fmt.Debug T] (x : T) : core.fmt.Debug.Dyn :=
  ⟨core.fmt.Debug.fmt x, pure ()⟩

namespace Commonware.Std.Fmt

/-- `m?` and then `k`: the first `Err` is the answer, and nothing after it runs. -/
def thenOk (m : M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter))
    (k : core.fmt.Formatter → M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) := do
  let (r, f) ← m
  match r with
  | .Err e => pure (.Err e, f)
  | .Ok () => k f

/-- `value.fmt(f)` for a `&dyn Debug`: the answer, and `f` with the writer state the value
left. A `fmt` gets `&mut Formatter` and can change only what its writer holds. -/
def callFmt (v : core.fmt.Debug.Dyn) (f : core.fmt.Formatter) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) := do
  let (r, g) ← v.fmt f
  pure (r, { f with state := g.state })

/-- The pieces `str::split_inclusive('\n')` gives from the characters `cs`, where `acc` holds
the characters of the open piece in reverse: each line with its newline, then the rest when it
is not empty. An empty string gives no piece. -/
def linesGo : List Char → List Char → List String
  | [], [] => []
  | [], acc => [String.ofList acc.reverse]
  | c :: rest, acc =>
    if c = '\n' then String.ofList (c :: acc).reverse :: linesGo rest []
    else linesGo rest (c :: acc)

/-- The pieces of `s.split_inclusive('\n')`. -/
def lines (s : String) : List String := linesGo s.toList []

/--
The writes of `PadAdapter::write_str` (core/src/fmt/builders.rs) on the writer `write`, from
its state `v` and `on_newline`: each piece, after four spaces when the last piece ended a line.
The first `Err` ends it.

```text
 on_newline   piece      writes                    on_newline after
 true         "a: 1,\n"  "    ", then "a: 1,\n"     true
 false        "b"        "b"                       false
```
-/
def padPieces (write : Val → String → M (core.result.Result Unit core.fmt.Error × Val)) :
    List String → Val → Bool → M (core.result.Result Unit core.fmt.Error × Val × Bool)
  | [], v, nl => pure (.Ok (), v, nl)
  | p :: ps, v, nl => do
    let (r, v) ← if nl then write v "    " else pure (.Ok (), v)
    match r with
    | .Err e => pure (.Err e, v, nl)
    | .Ok () =>
      let nl := p.endsWith "\n"
      let (r, v) ← write v p
      match r with
      | .Err e => pure (.Err e, v, nl)
      | .Ok () => padPieces write ps v nl

/-- The `write_str` of a `PadAdapter` over the writer `write`. Its state is the pair of the
wrapped writer's state and `on_newline`. -/
def padWrite (write : Val → String → M (core.result.Result Unit core.fmt.Error × Val))
    (v : Val) (s : String) : M (core.result.Result Unit core.fmt.Error × Val) :=
  match v with
  | .pair inner nl =>
    match Cell.dec (T := Bool) nl with
    | some nl => do
      let (r, inner, nl) ← padPieces write (lines s) inner nl
      pure (r, .pair inner (Cell.enc nl))
    | none => M.ub
  | _ => M.ub

/-- `PadAdapter::wrap`: a formatter with the options of `f` over a new pad adapter, at the start
of a line, over the writer of `f`. -/
def padded (f : core.fmt.Formatter) : core.fmt.Formatter :=
  { state := .pair f.state (Cell.enc true), write := padWrite f.write, alt := f.alt }

/-- `f` with the writer state that the pad adapter formatter `g` over it left. Only `padded`
makes such a formatter and `padWrite` keeps its state a pair, so the `M.ub` branch is never
taken. -/
def unpad (f g : core.fmt.Formatter) : M core.fmt.Formatter :=
  match g.state with
  | .pair inner _ => pure { f with state := inner }
  | _ => M.ub

/-- One field or entry of a builder in the `#` form: `first` on `f` when it is given, then
`body` and `,\n` on a pad adapter over `f`. -/
def prettyField (f : core.fmt.Formatter) (first : Option String)
    (body : core.fmt.Formatter → M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  thenOk (match first with
    | some s => f.write_str s
    | none => pure (.Ok (), f)) fun f => do
    let (r, w) ← thenOk (body (padded f)) fun w => w.write_str ",\n"
    pure (r, ← unpad f w)

/-- `DebugTuple` (core/src/fmt/builders.rs): its formatter, the result so far, how many fields
it wrote and whether its name was empty. -/
structure DebugTuple where
  fmt : core.fmt.Formatter
  result : core.result.Result Unit core.fmt.Error
  fields : Nat
  emptyName : Bool

/-- `debug_tuple_new`: writes the name. -/
def tupleNew (f : core.fmt.Formatter) (name : String) : M DebugTuple := do
  let (r, f) ← f.write_str name
  pure ⟨f, r, 0, name.isEmpty⟩

/-- `DebugTuple::field`: after an `Err` nothing. Else `(` before the first field and `, `
before the others, then the value. In the `#` form `(\n` before the first, then the value and
`,\n` through a pad adapter. -/
def tupleField (b : DebugTuple) (v : core.fmt.Debug.Dyn) : M DebugTuple := do
  let (r, f) ← match b.result with
    | .Err e => pure (.Err e, b.fmt)
    | .Ok () =>
      if b.fmt.alt then prettyField b.fmt (if b.fields = 0 then some "(\n" else none) (callFmt v)
      else thenOk (b.fmt.write_str (if b.fields = 0 then "(" else ", ")) (callFmt v)
  pure ⟨f, r, b.fields + 1, b.emptyName⟩

/-- `DebugTuple::finish`: with fields and no `Err`, `)`, after a `,` when one field has an
empty name outside the `#` form. The result so far is the answer. -/
def tupleFinish (b : DebugTuple) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  if b.fields = 0 then pure (b.result, b.fmt)
  else match b.result with
    | .Err e => pure (.Err e, b.fmt)
    | .Ok () =>
      if b.fields == 1 && b.emptyName && !b.fmt.alt then
        thenOk (b.fmt.write_str ",") fun f => f.write_str ")"
      else b.fmt.write_str ")"

/-- `DebugStruct` (core/src/fmt/builders.rs): its formatter, the result so far and whether it
wrote a field. -/
structure DebugStruct where
  fmt : core.fmt.Formatter
  result : core.result.Result Unit core.fmt.Error
  hasFields : Bool

/-- `debug_struct_new`: writes the name. -/
def structNew (f : core.fmt.Formatter) (name : String) : M DebugStruct := do
  let (r, f) ← f.write_str name
  pure ⟨f, r, false⟩

/-- `DebugStruct::field`: after an `Err` nothing. Else ` { ` before the first field and `, `
before the others, then the name, `: ` and the value. In the `#` form ` {\n` before the first,
then the name, `: `, the value and `,\n` through a pad adapter. -/
def structField (b : DebugStruct) (name : String) (v : core.fmt.Debug.Dyn) : M DebugStruct := do
  let (r, f) ← match b.result with
    | .Err e => pure (.Err e, b.fmt)
    | .Ok () =>
      if b.fmt.alt then
        prettyField b.fmt (if b.hasFields then none else some " {\n") fun w =>
          thenOk (w.write_str name) fun w => thenOk (w.write_str ": ") (callFmt v)
      else
        thenOk (b.fmt.write_str (if b.hasFields then ", " else " { ")) fun f =>
          thenOk (f.write_str name) fun f => thenOk (f.write_str ": ") (callFmt v)
  pure ⟨f, r, true⟩

/-- `DebugStruct::finish`: with fields and no `Err`, ` }`, or `}` in the `#` form. The result
so far is the answer. -/
def structFinish (b : DebugStruct) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  if b.hasFields then
    match b.result with
    | .Err e => pure (.Err e, b.fmt)
    | .Ok () => b.fmt.write_str (if b.fmt.alt then "}" else " }")
  else pure (b.result, b.fmt)

/-- The fields of `debug_struct_fields_finish` after the name: each value with the next name,
and the panic of `names.next().unwrap()` at the first value left without one. -/
def structFields (b : DebugStruct) :
    List String → List core.fmt.Debug.Dyn → M DebugStruct
  | _, [] => pure b
  | [], _ :: _ => M.panic
  | n :: ns, v :: vs => do structFields (← structField b n v) ns vs

/-- `DebugList` (core/src/fmt/builders.rs, `DebugInner`): its formatter, the result so far and
whether it wrote an entry. -/
structure DebugList where
  fmt : core.fmt.Formatter
  result : core.result.Result Unit core.fmt.Error
  hasFields : Bool

/-- `debug_list_new`: writes `[`. -/
def listNew (f : core.fmt.Formatter) : M DebugList := do
  let (r, f) ← f.write_str "["
  pure ⟨f, r, false⟩

/-- `DebugInner::entry`: after an `Err` nothing. Else `, ` before each entry but the first,
then the entry. In the `#` form `\n` before the first, then the entry and `,\n` through a pad
adapter. -/
def listEntry (b : DebugList) (v : core.fmt.Debug.Dyn) : M DebugList := do
  let (r, f) ← match b.result with
    | .Err e => pure (.Err e, b.fmt)
    | .Ok () =>
      if b.fmt.alt then prettyField b.fmt (if b.hasFields then none else some "\n") (callFmt v)
      else if b.hasFields then thenOk (b.fmt.write_str ", ") (callFmt v)
      else callFmt v b.fmt
  pure ⟨f, r, true⟩

/-- `DebugList::finish`: `]` when there was no `Err`. -/
def listFinish (b : DebugList) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  match b.result with
  | .Err e => pure (.Err e, b.fmt)
  | .Ok () => b.fmt.write_str "]"

/-- `split_str_by_space` from the characters `cs`, where `acc` holds the open piece in
reverse: the pieces between the spaces, empty ones kept, at least one. -/
def spacesGo : List Char → List Char → List String
  | [], acc => [String.ofList acc.reverse]
  | c :: rest, acc =>
    if c = ' ' then String.ofList acc.reverse :: spacesGo rest []
    else spacesGo rest (c :: acc)

/-- `split_str_by_space(s)` (core/src/fmt/mod.rs). -/
def spaces (s : String) : List String := spacesGo s.toList []

/-- `names.as_bytes().contains(&b' ')`: whether the text has a space. -/
def hasSpace (s : String) : Bool := s.toList.contains ' '

/-- Whether a character is escaped in `Debug` text outside ASCII. It depends on Unicode tables
(control, private use, whitespace, grapheme extend, default ignorable, format, unassigned) that
the model does not hold. Uninterpreted. -/
opaque escapesUnicode (c : Char) : Bool

/-- The lowercase hex digits of `n`, without leading zeros. -/
def hexLower (n : Nat) : String := String.ofList (Nat.toDigits 16 n)

/--
What `char::escape_debug_ext` gives a character of a `str`'s `Debug` text (core/src/char/
methods.rs, double quote escaped, single quote not): `none` when it stands for itself.

```text
 "  \  newline  tab  return  NUL        \"  \\  \n  \t  \r  \0
 0x20 ..= 0x7E, U+FF9E, U+FF9F           itself
 other ASCII (controls)                  \u{hex}
 other characters                        \u{hex} when escapesUnicode, else itself
```
-/
def escapeDebug (c : Char) : Option String :=
  if c = '"' then some "\\\""
  else if c = '\\' then some "\\\\"
  else if c = '\n' then some "\\n"
  else if c = '\t' then some "\\t"
  else if c = '\r' then some "\\r"
  else if c.toNat = 0 then some "\\0"
  else if 0x20 ≤ c.toNat ∧ c.toNat ≤ 0x7E then none
  else if c.toNat = 0xFF9E ∨ c.toNat = 0xFF9F then none
  else if c.toNat < 0x80 ∨ escapesUnicode c then some ("\\u{" ++ hexLower c.toNat ++ "}")
  else none

/-- The rest of `impl Debug for str` from the characters `cs`, with `run` the characters not
yet written in reverse: before each escaped character the run so far, even when empty, then its
escape; at the end the run and the closing quote. -/
def debugStrGo (cs : List Char) (run : List Char) (f : core.fmt.Formatter) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  match cs with
  | [] => thenOk (f.write_str (String.ofList run.reverse)) fun f => f.write_char '"'
  | c :: rest =>
    match escapeDebug c with
    | none => debugStrGo rest (c :: run) f
    | some e =>
      thenOk (f.write_str (String.ofList run.reverse)) fun f =>
        thenOk (f.write_str e) fun f => debugStrGo rest [] f

/--
`impl Debug for str` (core/src/fmt/mod.rs): the opening quote, the text with the characters
of `escapeDebug` escaped, and the closing quote. The writes, each after an `Ok`:

```text
 "a\nb"   write_char '"', write_str "a", write_str "\\n", write_str "b", write_char '"'
 "\n\n"   write_char '"', "", "\\n", "", "\\n", "", write_char '"'
```
-/
def debugStr (s : String) (f : core.fmt.Formatter) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  thenOk (f.write_char '"') (debugStrGo s.toList [])

end Commonware.Std.Fmt

/-- `Formatter::debug_struct_fields_finish` (core/src/fmt/mod.rs), what `derive(Debug)` calls
for a struct or variant with fields. `names` is the name alone for a tuple form and the name
and the field names joined by spaces for a struct form. With no space it is a tuple: the name,
then each value as a field of `DebugTuple`. Else a struct: the first piece, then each value
with the next piece as a field of `DebugStruct`, and a panic at a value with no piece left. -/
def core.fmt.Formatter.debug_struct_fields_finish (self : core.fmt.Formatter) (names : String)
    (values : Array core.fmt.Debug.Dyn) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  if Commonware.Std.Fmt.hasSpace names then
    match Commonware.Std.Fmt.spaces names with
    | [] => M.panic
    | n :: ns => do
      let b ← Commonware.Std.Fmt.structNew self n
      let b ← Commonware.Std.Fmt.structFields b ns values.toList
      Commonware.Std.Fmt.structFinish b
  else do
    let b ← Commonware.Std.Fmt.tupleNew self names
    let b ← values.toList.foldlM Commonware.Std.Fmt.tupleField b
    Commonware.Std.Fmt.tupleFinish b

/-- `Formatter::debug_struct_field1_finish`: `debug_struct_fields_finish` of one value. -/
def core.fmt.Formatter.debug_struct_field1_finish (self : core.fmt.Formatter) (names : String)
    (value1 : core.fmt.Debug.Dyn) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  core.fmt.Formatter.debug_struct_fields_finish self names #[value1]

/-- `Formatter::debug_struct_field2_finish`: `debug_struct_fields_finish` of two values. -/
def core.fmt.Formatter.debug_struct_field2_finish (self : core.fmt.Formatter) (names : String)
    (value1 value2 : core.fmt.Debug.Dyn) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  core.fmt.Formatter.debug_struct_fields_finish self names #[value1, value2]

/-- `Formatter::debug_struct_field3_finish`: `debug_struct_fields_finish` of three values. -/
def core.fmt.Formatter.debug_struct_field3_finish (self : core.fmt.Formatter) (names : String)
    (value1 value2 value3 : core.fmt.Debug.Dyn) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  core.fmt.Formatter.debug_struct_fields_finish self names #[value1, value2, value3]

/-- `Formatter::debug_struct_field4_finish`: `debug_struct_fields_finish` of four values. -/
def core.fmt.Formatter.debug_struct_field4_finish (self : core.fmt.Formatter) (names : String)
    (value1 value2 value3 value4 : core.fmt.Debug.Dyn) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  core.fmt.Formatter.debug_struct_fields_finish self names #[value1, value2, value3, value4]

/-- `Formatter::debug_struct_field5_finish`: `debug_struct_fields_finish` of five values. -/
def core.fmt.Formatter.debug_struct_field5_finish (self : core.fmt.Formatter) (names : String)
    (value1 value2 value3 value4 value5 : core.fmt.Debug.Dyn) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  core.fmt.Formatter.debug_struct_fields_finish self names
    #[value1, value2, value3, value4, value5]

/-- `impl Debug for str`: `Std.Fmt.debugStr`. -/
instance core.fmt.instDebugStr : core.fmt.Debug String := ⟨Commonware.Std.Fmt.debugStr⟩
/-- `impl Debug for String`: the `Debug` of its `str`. -/
instance core.fmt.instDebugString : core.fmt.Debug alloc.string.String :=
  ⟨Commonware.Std.Fmt.debugStr⟩

/-- `impl<T: Debug> Debug for [T]`, and `Vec<T>` through its slice:
`f.debug_list().entries(self.iter()).finish()`. -/
instance core.fmt.instDebugArray {T : Type} [core.fmt.Debug T] : core.fmt.Debug (Array T) where
  fmt a f := do
    let b ← Commonware.Std.Fmt.listNew f
    let b ← a.toList.foldlM
      (fun b x => Commonware.Std.Fmt.listEntry b (core.fmt.Debug.Dyn.ofRef x)) b
    Commonware.Std.Fmt.listFinish b

/--
The derived `impl<T: Debug> Debug for Option<T>` (core/src/option.rs): `None` is
`f.write_str("None")`, and `Some(x)` is `f.debug_struct_field1_finish("Some", &x)`, a tuple form.
Each write runs only after the one before returned `Ok`, and the first `Err` is the answer.

```text
 None              write_str "None"
 Some(12)          write_str "Some", "(", Debug::fmt 12, ")"
 Some(12) in {:#?} write_str "Some", "(\n", then through a pad adapter "    ", "12", ",\n",
                   then ")"
```
-/
instance core.fmt.instDebugOption {T : Type} [core.fmt.Debug T] : core.fmt.Debug (Option T) where
  fmt x f := match x with
    | none => f.write_str "None"
    | some v => core.fmt.Formatter.debug_struct_field1_finish f "Some" (core.fmt.Debug.Dyn.ofRef v)

/-- The variant name of an `IntErrorKind`. -/
def Commonware.Std.Fmt.kindName : core.num.error.IntErrorKind → String
  | .Empty => "Empty"
  | .InvalidDigit => "InvalidDigit"
  | .PosOverflow => "PosOverflow"
  | .NegOverflow => "NegOverflow"
  | .Zero => "Zero"
  | .NotAPowerOfTwo => "NotAPowerOfTwo"

/-- The derived `Debug` of `IntErrorKind` (core/src/num/error.rs 85-88), an enum without
fields: `f.write_str` of the variant's name. -/
instance core.fmt.instDebugIntErrorKind : core.fmt.Debug core.num.error.IntErrorKind :=
  ⟨fun k f => f.write_str (Commonware.Std.Fmt.kindName k)⟩

/-- The derived `Debug` of `TryFromIntError(pub(crate) IntErrorKind)` (core/src/num/error.rs
6-9), a tuple struct: `f.debug_struct_field1_finish("TryFromIntError", &&self.0)`, so
`TryFromIntError(PosOverflow)`. -/
instance core.fmt.instDebugTryFromIntError : core.fmt.Debug core.num.error.TryFromIntError :=
  ⟨fun e f => core.fmt.Formatter.debug_struct_field1_finish f "TryFromIntError"
    (core.fmt.Debug.Dyn.ofRef e.kind)⟩

/-- The derived `Debug` of `TryFromSliceError(())` (core/src/array/mod.rs 179-182):
`f.debug_struct_field1_finish("TryFromSliceError", &&self.0)`, so `TryFromSliceError(())`. -/
instance core.fmt.instDebugTryFromSliceError : core.fmt.Debug core.array.TryFromSliceError :=
  ⟨fun _ f => core.fmt.Formatter.debug_struct_field1_finish f "TryFromSliceError"
    (core.fmt.Debug.Dyn.ofRef ())⟩

/-- `Argument::new_debug`: the argument that formats `x` with `Debug` at its placeholder. -/
def core.fmt.rt.Argument.new_debug {T : Type} [core.fmt.Debug T] (x : T) :
    M core.fmt.rt.Argument :=
  pure ⟨core.fmt.Debug.fmt x⟩

theorem core.fmt.rt.Argument.new_debug_eq {T : Type} [core.fmt.Debug T] (x : T) :
    core.fmt.rt.Argument.new_debug x = pure ⟨core.fmt.Debug.fmt x⟩ := rfl

/-- `alloc::string::ToString`: "A trait for converting a value to a `String`." -/
class alloc.string.ToString (Self : Type) where
  to_string : Self → M alloc.string.String

/-- `impl<T: Display + ?Sized> ToString for T`: `Display::fmt` into a formatter over a new
`String`, and a panic when it returns `Err` ("a Display implementation returned an error
unexpectedly"). The impls std specializes give the same text. -/
instance alloc.string.instToStringOfDisplay {T : Type} [core.fmt.Display T] :
    alloc.string.ToString T where
  to_string x := do
    let (r, f) ← core.fmt.Display.fmt x (core.fmt.Formatter.ofString "")
    match r with
    | .Ok () => pure f.stringOut
    | .Err _ => M.panic

/-- thiserror's `AsDisplay` (thiserror/src/display.rs). Its derive of `Display` calls
`as_display` on each field it formats with `{}`. -/
class thiserror.display.AsDisplay (Self : Type) where
  Target : Type
  as_display : Self → M Target

/-- `impl<'a, T: Display + ?Sized + 'a> AsDisplay<'a> for &T` with `type Target = &'a T` and
`fn as_display(&'a self) -> Self::Target { *self }`: the field itself. References are
erased, so the instance is at `T`. -/
instance thiserror.display.instAsDisplayRef {T : Type} [core.fmt.Display T] :
    thiserror.display.AsDisplay T where
  Target := T
  as_display x := pure x

namespace Commonware.Std.Fmt

/-- The text a `fmt` writes into a formatter over an empty `String`: the `String` when the
computation is a returned `Ok` without any effect, loop or panic. Otherwise uninterpreted:
`format` would run the effect or panic on the error, which a text does not carry. -/
def textOf (m : M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)) : String :=
  match m.tree 0 with
  | .ret (.Ok (), f) => f.stringOut
  | _ => unknownText m

theorem textOf_eq (m : M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)) :
    textOf m = match m.tree 0 with
      | .ret (.Ok (), f) => f.stringOut
      | _ => unknownText m := rfl

/-- A computation that returns at fuel 0 is `pure`: more fuel only replaces a cut loop. So
`textOf` interprets only computations with no effect, and its text is exactly their output. -/
theorem textOf_exact {α : Type} (m : M α) (a : α) (h : m.tree 0 = .ret a) : m = pure a := by
  apply M.ext
  intro n
  have hle := m.mono_le (Nat.zero_le n)
  rw [h] at hle
  rw [M.tree_pure]
  generalize m.tree n = q at hle ⊢
  cases hle
  rfl

/-- A type with a `Display` impl displays as the text its `fmt` writes into a formatter over an
empty `String`. The instances above for integers and strings come first. -/
instance (priority := mid) displayOfFmt {T : Type} [core.fmt.Display T] : Display T :=
  ⟨fun x => textOf (core.fmt.Display.fmt x (core.fmt.Formatter.ofString ""))⟩

end Commonware.Std.Fmt

/-! ## Panics whose message formats a value -/

namespace Commonware.Std.Fmt

/-- The tree of a computation that std's panic hook runs. A panic that starts in it aborts the
process before anything unwinds ("thread panicked while processing panic. aborting.",
std/src/panicking.rs `panic_with_hook`, `MustAbort::PanicInHook`): a panic, and the first entry
of an unwind (`Mark.unwind`), which runs only after a panic, are the abort.

```text
 in the hook                    Rust                         model
 a panic                        abort                        abort
 a panic, the unwind drops x    abort, x is not dropped      abort at the mark before drop x
```
-/
def hookTree {α : Type} : Prog α → Prog α
  | .ret a => .ret a
  | .panic => .abort
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op e k => .op e fun r => hookTree (k r)
  | .mark .unwind _ => .abort
  | .mark m p => .mark m (hookTree p)

theorem hookTree_le {α : Type} {p q : Prog α} (h : p.le q) : (hookTree p).le (hookTree q) := by
  induction h with
  | div q => exact .div _
  | ret a => exact .ret a
  | panic => exact .abort
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => exact .op e _ _ ih
  | mark p p' hm _ ih =>
    cases hm with
    | unwind => exact .abort
    | push hc => exact .mark _ _ (.push hc) ih
    | pop => exact .mark _ _ .pop ih
    | here => exact .mark _ _ .here ih

/-- What the hook does not see (TRUST.md, known defects). A value with parts that is one entry
of a drop keeps no mark (`Prog.toCleanup`): when its first part panics in the hook, its second
part (4) drops before the abort, where Rust aborts at once. An entry that is not unfolded at any
fuel stays `div`. -/
theorem hookTree_unmarked :
    hookTree (Prog.runAll
        [(Prog.runAll [.panic, .op (.emit (.note "drop" [4])) fun _ => .done]).toCleanup,
          .op (.emit (.note "drop" [5])) fun _ => .done]) =
      (.op (.emit (.note "drop" [4])) fun _ => .abort : Prog Unit) ∧
    hookTree (Prog.unwindAll [.div]) = .div :=
  ⟨rfl, rfl⟩

/-- `m` run by std's panic hook: its effects happen and it may loop forever, and a panic in it
aborts the process. -/
def inHook {α : Type} (m : M α) : M α :=
  ⟨fun n => hookTree (m.tree n), fun n => hookTree_le (m.mono n)⟩

@[simp] theorem inHook_pure {α : Type} (a : α) : inHook (pure a : M α) = pure a := rfl

/--
`unwrap_failed(msg, error)` (core/src/result.rs 1858-1877) owns `error` and calls
`unwrap_failed_inner(msg, &error)`, which is `panic!("{msg}: {error:?}")`. std's panic handler
formats the message when the hook asks for the payload (std/src/panicking.rs `panic_handler`,
`FormatStringPayload::fill`), on a formatter of default options over a new `String`: `msg`,
then `": "`, then `<E as Debug>::fmt` of the error. That `fmt` runs in the hook. Its answer and
the text are dropped. Then the panic unwinds out of `unwrap_failed`, whose landing pad drops
`error`. A panic that leaves that drop aborts the process (`M.unwinding`).

```text
 Debug::fmt of the error    returns                  panics    never returns
 unwrap_failed              drop error, then panic   abort     never returns
```
-/
def unwrapFailed {α E : Type} [core.fmt.Debug E] [core.marker.Destruct E] (msg : String)
    (error : E) : M α := do
  let _ ← inHook (core.fmt.Debug.fmt error (core.fmt.Formatter.ofString (msg ++ ": ")))
  M.unwinding [core.mem.drop_glue error] M.panic

/-- When the value's `Debug::fmt` returns at once and its drop runs no code, `unwrap_failed`
is a panic. -/
theorem unwrapFailed_of_pure {α E : Type} [core.fmt.Debug E] [core.marker.Destruct E]
    (msg : String) (e : E) {r : core.result.Result Unit core.fmt.Error} {g : core.fmt.Formatter}
    (h : core.fmt.Debug.fmt e (core.fmt.Formatter.ofString (msg ++ ": ")) = pure (r, g))
    (hd : core.mem.drop_glue e = pure ()) : (unwrapFailed msg e : M α) = M.panic := by
  simp only [unwrapFailed, h, hd, inHook_pure, pure_bind] <;> exact M.ext fun _ => rfl

end Commonware.Std.Fmt

/-- `Result::unwrap`: "Returns the contained `Ok` value". "Panics if the value is an `Err`, with
a panic message provided by the `Err`'s value": `unwrap_failed`, which runs `<E as Debug>::fmt`
of the error, then drops it while the panic unwinds (`Std.Fmt.unwrapFailed`). -/
def core.result.Result.unwrap {T E : Type} [core.fmt.Debug E] [core.marker.Destruct E]
    (self : core.result.Result T E) : M T :=
  match self with
  | .Ok v => pure v
  | .Err e => Commonware.Std.Fmt.unwrapFailed "called `Result::unwrap()` on an `Err` value" e

theorem core.result.Result.unwrap_eq {T E : Type} [core.fmt.Debug E] [core.marker.Destruct E]
    (self : core.result.Result T E) :
    core.result.Result.unwrap self
      = (match self with
        | .Ok v => pure v
        | .Err e =>
          Commonware.Std.Fmt.unwrapFailed "called `Result::unwrap()` on an `Err` value" e) := rfl

/-- `Result::expect`: "Returns the contained `Ok` value". "Panics if the value is an `Err`, with
a panic message including the passed message, and the content of the `Err`": `unwrap_failed`
(`Std.Fmt.unwrapFailed`). -/
def core.result.Result.expect {T E : Type} [core.fmt.Debug E] [core.marker.Destruct E]
    (self : core.result.Result T E) (msg : String) : M T :=
  match self with
  | .Ok x => pure x
  | .Err e => Commonware.Std.Fmt.unwrapFailed msg e

theorem core.result.Result.expect_eq {T E : Type} [core.fmt.Debug E] [core.marker.Destruct E]
    (self : core.result.Result T E) (msg : String) :
    core.result.Result.expect self msg
      = (match self with
        | .Ok x => pure x
        | .Err e => Commonware.Std.Fmt.unwrapFailed msg e) := rfl

/-- `Result::unwrap_err`: "Returns the contained `Err` value". "Panics if the value is an
`Ok`, with a custom panic message provided by the `Ok`'s value": `unwrap_failed` of the
value (`Std.Fmt.unwrapFailed`). -/
def core.result.Result.unwrap_err {T E : Type} [core.fmt.Debug T] [core.marker.Destruct T]
    (self : core.result.Result T E) : M E :=
  match self with
  | .Ok t => Commonware.Std.Fmt.unwrapFailed "called `Result::unwrap_err()` on an `Ok` value" t
  | .Err e => pure e

/-- `Result::expect_err`: "Returns the contained `Err` value". "Panics if the value is an
`Ok`, with a panic message including the passed message, and the content of the `Ok`". -/
def core.result.Result.expect_err {T E : Type} [core.fmt.Debug T] [core.marker.Destruct T]
    (self : core.result.Result T E) (msg : String) : M E :=
  match self with
  | .Ok t => Commonware.Std.Fmt.unwrapFailed msg t
  | .Err e => pure e
