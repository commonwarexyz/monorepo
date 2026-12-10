import Commonware.Core.Run
import Commonware.Std.Collections
import Commonware.Std.Adapters
import Commonware.Std.Deque
import Commonware.Std.SliceIndex
import Commonware.Std.IterPinned
import Commonware.Std.TryJoinAll
import Commonware.Std.IterMut
import Commonware.Std.Sets
import Commonware.Std.CoreArray
import Commonware.Std.Arc
import Commonware.Std.Sync
import Commonware.Std.AsyncDeps
import Commonware.Std.Hex
import Commonware.Std.CrcFast
import Commonware.Std.RawDrops
import Commonware.Std.BytesMutRaw
import Commonware.Std.HashTableOps
import Commonware.Extracted.commonware_codec.Funs

/-!
# Std collection models against Rust std

The Rust driver (`commonware-differential std`) runs random operation sequences on a
`BTreeMap<u64, u64>`, a `Vec<u64>`, a `VecDeque<u64>`, `u64` ranges, `usize` arithmetic,
the `Display` text of integers, the `Formatter` of a `Display` impl, the text of
`commonware_codec::Error`, slice `get` and `get_mut` and the bound
`IntoIterator<Item = u64>`, and iterators, `extend`, `array::from_fn` and clones over elements
whose clone and drop are observable (`Noisy`, below), and writes one line per sequence:
`std <op> ... = <result> ...`. This file replays each sequence through the hand models in
`Std/Iter.lean`, `Std/Collections.lean`, `Std/Deque.lean`, `Std/CoreNum.lean`,
`Std/Format.lean`, `Std/Formatter.lean`, `Std/SliceIndex.lean` and `Std/IterPinned.lean`, calling
them by the names extracted code uses, and renders every result the same way. The text of a
codec error runs its extracted `Display` impl over the models. The operation codes are listed
in `verification/differential/src/stdcoll.rs`.
-/

namespace Commonware.Differential.StdColl

open Commonware alloc.collections.btree.map core.iter.traits.iterator
open core.iter.traits.double_ended core.iter.traits.collect

/-- Fuel for one call. Loops run once per item, and a sequence holds fewer than 100 items. -/
def fuel : Nat := 1000

abbrev Map := BTreeMap U64 U64 alloc.alloc.Global
abbrev Vec := alloc.vec.Vec U64 alloc.alloc.Global
abbrev Deq := alloc.collections.vec_deque.VecDeque U64 alloc.alloc.Global

/-- The collections a sequence works on. -/
structure State where
  map : Map
  vec : Vec
  deq : Deq

/-- The value of a model call, or the outcome that is not a value. -/
def ev {α : Type} (m : M α) : Except String α :=
  match m.run fuel (World.init []) with
  | .ok a _ => .ok a
  | .panic => .error "panic"
  | .ub => .error "ub"
  | .crash _ => .error "crash"
  | .div => .error "div"

/-- A `u64` token. -/
def num (t : String) : Except String U64 :=
  match t.toNat? with
  | some n => if n < 2 ^ 64 then .ok n.toUInt64 else .error s!"too big {t}"
  | none => .error s!"bad number {t}"

/-- An option as its value or `-`. -/
def opt (o : Option U64) : String := o.elim "-" toString

/-- Items joined by `:`, or `.` for none. -/
def join (xs : List String) : String := if xs.isEmpty then "." else ":".intercalate xs

/-- The items of `n` calls of `next`, and the iterator after them. -/
def nexts {I : Type} [Iterator I] (it : I) : Nat → M (List (Iterator.Item I) × I)
  | 0 => pure ([], it)
  | n + 1 => do
    let (x, it) ← Iterator.next it
    let (xs, it) ← nexts it n
    pure (x.toList ++ xs, it)

/-- The texts of `Error::Invalid` in `fe`, as `CONTEXTS` in `src/stdcoll.rs`. -/
def contexts : List String := ["Bytes", "", "keys not ascending"]

/-- The codec error of variant `k`, as `codec_error` in `src/stdcoll.rs`. -/
def codecError (k : Nat) (a : U64) (b c : Nat) : commonware_codec.error.Error :=
  match k with
  | 0 => .EndOfBuffer
  | 1 => .ExtraData ⟨a⟩
  | 2 => .InvalidVarint ⟨a⟩
  | 3 => .InvalidUsize
  | 4 => .InvalidBool
  | 5 => .InvalidEnum a.toUInt8
  | 6 => .InvalidLength ⟨a⟩
  | _ => .Invalid (contexts.getD b "") (contexts.getD c "")

/-- The generated derived `Debug::fmt` of `commonware_codec::Error`, by the name of its instance. -/
def codecDebug (e : commonware_codec.error.Error) (f : core.fmt.Formatter) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  core.fmt.Debug.fmt (self := commonware_codec.«commonware_codec::error::{impl#2}») e f

/-- `Framed(a, b)` of `src/stdcoll.rs` formatting itself into `f`: `write_str("<")`, the `fmt`
of `a`, `write!(f, "|{}", b)` and `write_str(">")`, each on the formatter the last one
returned, and the first `Err` returned at once as `?` does. -/
def framed (f : core.fmt.Formatter) (a : U64) (b : Usize) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) := do
  let (r, f) ← core.fmt.Formatter.write_str f "<"
  if let .Err e := r then return (.Err e, f)
  let (r, f) ← core.fmt.Display.fmt a f
  if let .Err e := r then return (.Err e, f)
  let arg ← core.fmt.rt.Argument.new_display b
  -- The template of "|{}": a literal piece of one byte, a default placeholder, the end.
  let args ← core.fmt.Arguments.new (N := (4 : Usize)) (M := (1 : Usize)) #[1, 0x7C, 0xC0, 0]
    #[arg]
  let (r, f) ← core.fmt.Formatter.write_fmt f args
  if let .Err e := r then return (.Err e, f)
  core.fmt.Formatter.write_str f ">"

/-- The writes of `Bad`: `b` `k` times, up to the first `Err`. -/
def badWrites : Nat → core.fmt.Formatter →
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)
  | 0, f => pure (.Ok (), f)
  | k + 1, f => do
    let (r, f) ← core.fmt.Formatter.write_str f "b"
    match r with
    | .Ok () => badWrites k f
    | .Err e => pure (.Err e, f)

/-- `Bad(n)` of `src/stdcoll.rs`: its `fmt` writes `b` n times and then fails when n is odd. -/
structure Bad where
  n : Nat

instance : core.fmt.Display Bad where
  fmt b f := do
    let (r, f) ← badWrites b.n f
    match r with
    | .Err e => pure (.Err e, f)
    | .Ok () => pure (if b.n % 2 = 1 then .Err ⟨⟩ else .Ok (), f)

/-- `Cap` of `src/stdcoll.rs`: a writer that holds at most `cap` bytes and refuses a write
that does not fit whole, leaving its text as it was. -/
structure Cap where
  text : String
  cap : U64

instance : Cell Cap where
  enc w := Cell.enc (w.text, w.cap)
  dec v := (Cell.dec (T := String × U64) v).map fun p => ⟨p.1, p.2⟩
  dec_enc w := by simp

instance : core.fmt.Write Cap where
  write_str w s :=
    if w.cap.toNat < w.text.utf8ByteSize + s.utf8ByteSize then pure (.Err ⟨⟩, w)
    else pure (.Ok (), { w with text := w.text ++ s })

/-- `write!(w, "{}", v)` into an empty `Cap` of `cap` bytes, where `fmt` is the `Display::fmt`
of `v`: `fmt::write` of the template `{}` calls it once on a formatter over `w`. The token of
`capped` in `src/stdcoll.rs`. -/
def capped (fmt : core.fmt.Formatter →
      M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)) (cap : U64) :
    Except String String := do
  let (r, f) ← ev (fmt (core.fmt.Formatter.ofWriter (⟨"", cap⟩ : Cap)))
  match Cell.dec (T := Cap) f.state with
  | some w =>
    let r := match r with
      | .Ok () => "ok"
      | .Err _ => "err"
    pure (r ++ ";" ++ w.text.replace " " "_")
  | none => .error "capped: the writer's value does not decode"

/-- `FailAt` of `src/stdcoll.rs`: a writer that keeps each write as one item and refuses the
write with index `fail`, and so every write after it. -/
structure FailAt where
  items : List String
  fail : Nat

instance : Cell FailAt where
  enc w := Cell.enc (w.items, w.fail)
  dec v := (Cell.dec (T := List String × Nat) v).map fun p => ⟨p.1, p.2⟩
  dec_enc w := by simp

instance : core.fmt.Write FailAt where
  write_str w s :=
    if w.items.length = w.fail then pure (.Err ⟨⟩, w)
    else pure (.Ok (), { w with items := w.items ++ [s] })

/-- Two lowercase hex digits of a byte. -/
def hex2 (b : UInt8) : String :=
  let d := Nat.toDigits 16 b.toNat
  String.ofList (if d.length < 2 then '0' :: d else d)

/-- An item of `FailAt` in a token: `x` and its utf-8 bytes in hex. -/
def hexItem (s : String) : String :=
  "x" ++ String.join (s.toUTF8.toList.map hex2)

/-- The token of `logged` in `src/stdcoll.rs`: `fmt` on a formatter over an empty `FailAt`
that refuses the write with index `fail`, with the `#` flag when `alt`. `ok` or `err`, `;`,
and the items joined by `.`. -/
def logged (fmt : core.fmt.Formatter →
      M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)) (alt : Bool) (fail : Nat) :
    Except String String := do
  let (r, f) ← ev (fmt { core.fmt.Formatter.ofWriter (⟨[], fail⟩ : FailAt) with alt := alt })
  match Cell.dec (T := FailAt) f.state with
  | some w =>
    let r := match r with
      | .Ok () => "ok"
      | .Err _ => "err"
    pure (r ++ ";" ++ ".".intercalate (w.items.map hexItem))
  | none => .error "logged: the writer's value does not decode"

/-- `STRS` of `src/stdcoll.rs`: ASCII only, where the escapes of `Debug` for `str` are exact
(Std/Formatter.lean `escapeDebug`). -/
def strs : List String :=
  ["", "ab", "a\"b", "x\ny", "t\tq\\", "\r\x00", "\x7f\x1b", "\n\n", "key: v,"]

/-- `AltProbe` of `src/stdcoll.rs`: its `Debug` writes `ALT` on a formatter with `#` and
`COMPACT` otherwise. -/
structure AltProbe where

instance : core.fmt.Debug AltProbe :=
  ⟨fun _ f => do f.write_str (if ← f.alternate then "ALT" else "COMPACT")⟩

/-- The value `k` of `debug_case` in `src/stdcoll.rs` formatted by its `Debug` as rustc
expands it (`rustc -Zunpretty=expanded`). A derived impl is `write_str` for a unit variant, else
`debug_struct_field1_finish` .. `field3_finish` or `debug_struct_fields_finish` of the fields
as `&dyn Debug`. `ViaWrite` (7) is `write!(f, "{:?}", self.0)`: `Formatter::write_fmt` of the
template of one default placeholder. `ViaDisplay` (8) is `Display::fmt` of the `u32` on `f`.
`x` is the `u8`, `o` picks the option and `n` is the length of the vector. The errors of core
are the `TryFromIntError` of the kind that `o` picks (9) and a `TryFromSliceError` (10). -/
def debugValue (k : Nat) (a : U64) (x : U8) (o n : Nat) (t : String) (f : core.fmt.Formatter) :
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter) :=
  match k with
  | 0 => core.fmt.Formatter.debug_struct_field3_finish f "DbgS a b c" (.ofRef a)
      (.ofRef (if o = 0 then (none : Option U8) else some x)) (.ofRef t)
  | 1 => core.fmt.Formatter.debug_struct_field2_finish f "DbgT" (.ofRef x) (.ofRef t)
  | 2 => f.write_str "A"
  | 3 => core.fmt.Formatter.debug_struct_field1_finish f "B" (.ofRef (⟨a⟩ : Usize))
  | 4 => core.fmt.Formatter.debug_struct_field1_finish f "C x" (.ofRef x)
  | 5 => core.fmt.Formatter.debug_struct_fields_finish f "DbgSix a b c d e f"
      #[.ofRef x, .ofRef (x + 1), .ofRef (2 : U8), .ofRef (3 : U8), .ofRef (4 : U8), .ofRef x]
  | 6 => core.fmt.Formatter.debug_struct_field2_finish f "DbgV v o"
      (.ofRef ((List.range n).map (fun i => (i.toUInt8 : U8))).toArray)
      (.ofRef (match o with
        | 0 => (none : Option (Option U64))
        | 1 => some none
        | _ => some (some a)))
  | 7 => do
      let arg ← core.fmt.rt.Argument.new_debug (⟨⟩ : AltProbe)
      core.fmt.Formatter.write_fmt f ⟨#[0xc0, 0x00], #[arg]⟩
  | 8 => core.fmt.Display.fmt a.toUInt32 f
  | 9 => core.fmt.Debug.fmt (⟨match o with
      | 0 => .PosOverflow
      | 1 => .NegOverflow
      | _ => .Zero⟩ : core.num.error.TryFromIntError) f
  | _ => core.fmt.Debug.fmt (⟨⟩ : core.array.TryFromSliceError) f

/-- Entries as keys and values joined by `:`. -/
def flat (es : List (U64 × U64)) : String := join (es.flatMap fun (k, v) => [toString k, toString v])

/-- The first `n` items of `into_iter()` under the bound `IntoIterator<Item = u64>`, as a
generated definition under that bound calls it. -/
def pinnedTake {Impl0 : Type} [IntoIterator.Pinned Impl0 U64] (items : Impl0) (n : Nat) :
    M (List U64) := do
  let it : IntoIterator.IntoIter Impl0 ← IntoIterator.into_iter (Self := Impl0) items
  let (xs, _) ← nexts it n
  pure xs

/-- `vec.drain(r)`, `n` calls of `next`, then the drop of the Drain: the items taken and the
vector the Drain leaves. -/
def drainNexts {R : Type} [core.ops.range.RangeBounds R Usize] [core.marker.Destruct R]
    (v : Vec) (r : R) (n : Nat) : M (List U64 × Vec) := do
  let d ← alloc.vec.Vec.drain v r
  let v ← Commonware.Std.Lends.lends d
  let (xs, d) ← nexts d n
  core.mem.drop_glue d
  pure (xs, v)

/-- A slice range of kind `k` (`a..b`, `..b`, `a..`, `..`, `..=b`), passed to `f` at its
index type. -/
def withRange {α : Type} (k : String) (a b : Usize)
    (f : {I : Type} → [core.slice.index.SliceIndex I (Array U64)] →
      [Commonware.Std.TypeEq (core.slice.index.SliceIndex.Output I (Array U64)) (Array U64)] →
      [Commonware.Std.TypeEq (Array U64) (core.slice.index.SliceIndex.Output I (Array U64))] →
      I → α) : Except String α :=
  match k with
  | "0" => .ok (f (⟨a, b⟩ : core.ops.range.Range Usize))
  | "1" => .ok (f (⟨b⟩ : core.ops.range.RangeTo Usize))
  | "2" => .ok (f (⟨a⟩ : core.ops.range.RangeFrom Usize))
  | "3" => .ok (f (⟨⟩ : core.ops.range.RangeFull))
  | "4" => .ok (f (⟨b⟩ : core.ops.range.RangeToInclusive Usize))
  | _ => .error s!"bad range kind {k}"

/-- The predicate of the `extract_if` sequences: bump the value, take it when value plus key
is a multiple of 3. -/
def bumpPred (k v : U64) : M (Bool × U64) :=
  let v := (v + 1) % 100
  pure (decide ((v + k) % 3 = 0), v)

/-! ## Elements whose clone and drop are observable

The operations whose code starts with `n` run on elements of `Noisy`. In Rust its clone logs
`c<v>` and its drop `d<v>`, and the closures of `map` and `array::from_fn` log `m<k>` and
`f<i>`. Here each writes a note to the trace of the world, and the result of the operation is
its value, `;` and the notes. Each operation makes its collections from the values in its code
and drops them at its end, so the log shows every clone and drop of an element: those the
models run, then those of the collections.
-/

/-- The element of the `n` operations: `Noisy` of `src/stdcoll.rs`. -/
structure Noisy where
  v : U64

instance : core.marker.Destruct Noisy := ⟨fun x => M.emit (.note "d" [x.v.toNat])⟩

instance : core.clone.Clone Noisy := ⟨fun x => do M.emit (.note "c" [x.v.toNat]); pure x⟩

abbrev NVec := alloc.vec.Vec Noisy alloc.alloc.Global
abbrev NDeq := alloc.collections.vec_deque.VecDeque Noisy alloc.alloc.Global
abbrev NMap := BTreeMap U64 Noisy alloc.alloc.Global

/-- The notes of a trace as `src/stdcoll.rs` logs its events: tag and number, joined by `:`,
or `.` for none. Any other event is an error. -/
def logOf (trace : List Event) : Except String String := do
  let mut out := []
  for e in trace do
    match e with
    | .note tag [k] => out := out ++ [tag ++ toString k]
    | _ => throw "an event that no element and no closure writes"
  pure (join out)

/-- The value of a model call and its notes, or the outcome that is not a value. -/
def evLog {α : Type} (m : M α) : Except String (α × String) :=
  match m.run fuel (World.init []) with
  | .ok a w => do pure (a, ← logOf w.trace)
  | .panic => .error "panic"
  | .ub => .error "ub"
  | .crash _ => .error "crash"
  | .div => .error "div"

/-- `evLog` with an oracle whose first 64 answers are 1. -/
def evLogOnes {α : Type} (m : M α) : Except String (α × String) :=
  match m.run fuel (World.init (List.replicate 64 1)) with
  | .ok a w => do pure (a, ← logOf w.trace)
  | .panic => .error "panic"
  | .ub => .error "ub"
  | .crash _ => .error "crash"
  | .div => .error "div"

/-- The value of a model call and its notes, from a world whose oracle answers `choices`. -/
def evLogAt {α : Type} (choices : List Nat) (m : M α) : Except String (α × String) :=
  match m.run fuel (World.init choices) with
  | .ok a w => do pure (a, ← logOf w.trace)
  | .panic => .error "panic"
  | .ub => .error "ub"
  | .crash _ => .error "crash"
  | .div => .error "div"

/-- A list token: values joined by `:`, or `.` for none. -/
def nums (t : String) : Except String (List U64) :=
  if t == "." then pure [] else (t.splitOn ":").mapM num

/-- The elements of a list, as `noisy` of `src/stdcoll.rs` makes them. -/
def noisy (l : List U64) : List Noisy := l.map Noisy.mk

/-- The map with the values of a list at the keys `0, 1, ..`. -/
def noisyMap (l : List U64) : NMap :=
  ⟨((List.range l.length).zip l).map fun (i, x) => (i.toUInt64, ⟨x⟩)⟩

/-- The values of elements joined by `:`, or `.` for none. -/
def values (xs : List Noisy) : String := join (xs.map fun x => toString x.v)

/-- `first_it` of `src/stdcoll.rs`: the first item, then the drop of the iterator. -/
def first {I : Type} [Iterator I] [core.marker.Destruct I] (it : I) :
    M (Option (Iterator.Item I)) := do
  let (x, it) ← Iterator.next it
  core.mem.drop_glue it
  pure x

/-- `take_into` of `src/stdcoll.rs` under the bound `IntoIterator<Item = T>`, as a generated
definition under that bound calls it: the items of `n` calls of `next`, then the drop of the
iterator. -/
def takeInto {Impl0 T : Type} [IntoIterator.Pinned Impl0 T] (items : Impl0) (n : Nat) :
    M (List T) := do
  let it ← IntoIterator.into_iter (Self := Impl0) items
  let (xs, it) ← nexts (I := IntoIterator.IntoIter Impl0) it n
  core.mem.drop_glue it
  pure xs

/-- The predicate of the `nl` operations: `|x| x.0 % 3 != 0`. -/
def keep (x : Noisy) : M Bool := pure (x.v % 3 != 0)

/-- The closure of `array::from_fn` in `from_fn_case` of `src/stdcoll.rs`: it counts its
calls in the place it borrows and makes the element `b * 10 + calls`. -/
def fromFnCall (b : U64) (calls : U64) (i : Usize) : M (Noisy × U64) := do
  let calls := calls + 1
  M.emit (.note "f" [i.val.toNat])
  pure (⟨b * 10 + calls⟩, calls)

/-- The closure of the `br` operations of `src/stdcoll.rs`: it counts its calls in its own
state, notes `p<key>`, keeps an entry when `(calls + k) % 3 != 0` and adds 10 to a kept value
when `k = 1`. -/
def retainCall (k : U64) (calls : U64) (key : U64) (v : Noisy) : M (Bool × U64 × Noisy) := do
  let calls := calls + 1
  M.emit (.note "p" [key.toNat])
  let keep := (calls + k) % 3 != 0
  pure (keep, calls, if keep && k == 1 then ⟨v.v + 10⟩ else v)

/-- The steps of an `nw`, `ml` or `rw` code: its digits, or `.` for none. -/
def stepsOf (t : String) : Except String (List Nat) :=
  if t == "." then pure [] else t.toList.mapM fun c =>
    if c.isDigit then pure (c.toNat - '0'.toNat) else throw s!"bad step {c}"

/-- `arc_case` of `src/stdcoll.rs`, on the counted `Arc` of `Std/Arc.lean`. -/
def arcCase (x : U64) (steps : List Nat) : M String := do
  let a ← Commonware.Std.Arc.new (Noisy.mk x)
  let mut held : List (Commonware.Std.Arc Noisy) := [a]
  let mut weak ← Commonware.Std.Arc.downgrade a
  let mut out := ""
  for s in steps do
    if s = 0 then
      match held.getLast? with
      | some b =>
        let c ← core.clone.Clone.clone b
        held := held ++ [c]
        out := out.push 'c'
      | none => out := out.push '-'
    else if s = 1 then
      match held.getLast? with
      | some b =>
        held := held.dropLast
        core.mem.drop_glue b
        out := out.push 'p'
      | none => out := out.push '-'
    else if s = 2 then
      match ← Commonware.Std.Arc.Weak.upgrade weak with
      | some b =>
        held := held ++ [b]
        out := out.push 's'
      | none => out := out.push 'n'
    else
      match held.head? with
      | some b =>
        weak ← Commonware.Std.Arc.downgrade b
        out := out.push 'w'
      | none =>
        weak := Commonware.Std.Arc.Weak.new
        out := out.push 'e'
  for b in held do
    core.mem.drop_glue b
  match ← Commonware.Std.Arc.Weak.upgrade weak with
  | some b =>
    core.mem.drop_glue b
    pure (out.push 's')
  | none => pure (out.push 'n')

/-- A channel cell holds a `Noisy` as its value. -/
instance : Cell Noisy where
  enc x := Cell.enc x.v
  dec v := (Cell.dec (T := U64) v).map Noisy.mk
  dec_enc x := by cases x; simp

/-- `oneshot_case` of `src/stdcoll.rs`, on the oneshot model of `Std/AsyncDeps.lean`. -/
def oneshotCase (x : U64) (steps : List Nat) : M String := do
  let (tx, rx) ← tokio.sync.oneshot.channel (T := Noisy)
  let mut tx : Option (tokio.sync.oneshot.Sender Noisy) := some tx
  let mut rx : Option (tokio.sync.oneshot.Receiver Noisy) := some rx
  let mut ready := false
  let mut out := ""
  for s in steps do
    match s, tx, rx with
    | 0, some t, _ =>
      tx := none
      match ← tokio.sync.oneshot.Sender.send t (Noisy.mk x) with
      | .Ok () => out := out.push 'o'
      | .Err v =>
        core.mem.drop_glue v
        out := out.push 'e'
    | 1, some t, _ =>
      tx := none
      core.mem.drop_glue t
      out := out.push 'x'
    | 2, _, some r =>
      if ready then out := out.push '-'
      else
        let (p, r') ← tokio.sync.oneshot.Receiver.poll r
        rx := some r'
        match p with
        | .Ready (.Ok v) =>
          ready := true
          core.mem.drop_glue v
          out := out.push 'v'
        | .Ready (.Err _) =>
          ready := true
          out := out.push 'c'
        | .Pending => out := out.push 'p'
    | 3, _, some r =>
      rx := none
      core.mem.drop_glue r
      out := out.push 'y'
    | _, _, _ => out := out.push '-'
  match tx with
  | some t => core.mem.drop_glue t
  | none => pure ()
  match rx with
  | some r => core.mem.drop_glue r
  | none => pure ()
  pure out

/-- `option_case` of `src/stdcoll.rs`, on the models of `Std/CoreData.lean` and
`Std/CoreOps.lean`. -/
def optionCase (k : Nat) (some' : Bool) (x y : U64) : M String := do
  let o : Option Noisy := if some' then some ⟨x⟩ else none
  if k = 0 then
    match ← core.option.Option.ok_or o (Noisy.mk y) with
    | .Ok v =>
      core.mem.drop_glue v
      pure s!"ok{v.v}"
    | .Err e =>
      core.mem.drop_glue e
      pure s!"err{e.v}"
  else if k = 1 then
    let v ← core.option.Option.unwrap_or o (Noisy.mk y)
    core.mem.drop_glue v
    pure (toString v.v)
  else if k = 2 then
    let v ← core.option.Option.map_or o (Noisy.mk y) fun v => do
      M.emit (.note "m" [v.v.toNat])
      let r : Noisy := ⟨v.v + 10⟩
      core.mem.drop_glue v
      pure r
    core.mem.drop_glue v
    pure (toString v.v)
  else if k = 3 then
    match ← core.option.Option.filter o (fun v => pure (v.v % 2 == 0)) with
    | some v =>
      core.mem.drop_glue v
      pure (toString v.v)
    | none => pure "-"
  else if k = 5 then
    let p (v : Noisy) : M Bool := if v.v % 3 == 0 then M.panic else pure (v.v % 2 == 0)
    match ← M.catchPanic (core.option.Option.filter o p) with
    | none => pure "panic"
    | some (some v) =>
      core.mem.drop_glue v
      pure (toString v.v)
    | some none => pure "-"
  else
    core.mem.drop_glue o
    let r : core.result.Result Noisy Noisy := if some' then .Ok ⟨x⟩ else .Err ⟨y⟩
    match ← core.result.Result.ok r with
    | some v =>
      core.mem.drop_glue v
      pure (toString v.v)
    | none => pure "-"

abbrev MGuard := lock_api.mutex.MutexGuard Unit U64
abbrev RGuard := lock_api.rwlock.RwLockReadGuard Unit U64
abbrev WGuard := lock_api.rwlock.RwLockWriteGuard Unit U64

/-- The value behind a guard, through its `Deref` model. -/
def derefText {G : Type} [core.ops.deref.Deref G] [ToString (core.ops.deref.Deref.Target G)]
    (g : G) : M String := do
  pure (toString (← core.ops.deref.Deref.deref g))

/-- The sum that a step writes through a guard. -/
def addU (v d : U64) : U64 := v + d

instance : ToString (core.ops.deref.Deref.Target MGuard) := inferInstanceAs (ToString U64)
instance : ToString (core.ops.deref.Deref.Target RGuard) := inferInstanceAs (ToString U64)
instance : ToString (core.ops.deref.Deref.Target WGuard) := inferInstanceAs (ToString U64)

/-- `mutex_case` of `src/stdcoll.rs`, on the lock models of `Std/Sync.lean`. -/
def mutexCase (x : U64) (steps : List Nat) : M String := do
  let m ← lock_api.mutex.Mutex.new (R := Unit) x
  let mut g : Option MGuard := none
  let mut out : List String := []
  for s in steps do
    if s = 0 then
      match g with
      | none =>
        g := some (← lock_api.mutex.Mutex.lock m)
        out := out ++ ["l"]
      | some _ =>
        match ← lock_api.mutex.Mutex.try_lock m with
        | none => out := out ++ ["b"]
        | some h =>
          lock_api.mutex.MutexGuard.drop h
          out := out ++ ["f"]
    else if s = 1 then
      match g with
      | some h =>
        let (v, back) ← core.ops.deref.DerefMut.deref_mut h
        g := some (← back (addU v 1))
        out := out ++ ["i"]
      | none =>
        match ← lock_api.mutex.Mutex.try_lock m with
        | some h =>
          let (v, back) ← core.ops.deref.DerefMut.deref_mut h
          lock_api.mutex.MutexGuard.drop (← back (addU v 2))
          out := out ++ ["t"]
        | none => out := out ++ ["b"]
    else if s = 2 then
      match g with
      | some h =>
        lock_api.mutex.MutexGuard.drop h
        g := none
        out := out ++ ["u"]
      | none => out := out ++ ["-"]
    else
      match g with
      | some h => out := out ++ [← derefText h]
      | none =>
        let h ← lock_api.mutex.Mutex.lock m
        let t ← derefText h
        lock_api.mutex.MutexGuard.drop h
        out := out ++ [t]
  match g with
  | some h => lock_api.mutex.MutexGuard.drop h
  | none => pure ()
  let v ← lock_api.mutex.Mutex.into_inner m
  pure (":".intercalate (out ++ [toString v]))

/-- `rwlock_case` of `src/stdcoll.rs`, on the lock models of `Std/Sync.lean`. -/
def rwlockCase (x : U64) (steps : List Nat) : M String := do
  let l ← lock_api.rwlock.RwLock.new (R := Unit) x
  let mut reads : List RGuard := []
  let mut w : Option WGuard := none
  let mut out : List String := []
  for s in steps do
    if s = 0 then
      if w.isSome then
        match ← lock_api.rwlock.RwLock.try_read l with
        | none => out := out ++ ["b"]
        | some h =>
          lock_api.rwlock.RwLockReadGuard.drop h
          out := out ++ ["f"]
      else
        reads := reads ++ [← lock_api.rwlock.RwLock.read l]
        out := out ++ ["r"]
    else if s = 1 then
      if w.isSome || !reads.isEmpty then
        match ← lock_api.rwlock.RwLock.try_write l with
        | none => out := out ++ ["b"]
        | some h =>
          lock_api.rwlock.RwLockWriteGuard.drop h
          out := out ++ ["f"]
      else
        let h ← lock_api.rwlock.RwLock.write l
        let (v, back) ← core.ops.deref.DerefMut.deref_mut h
        w := some (← back (addU v 1))
        out := out ++ ["w"]
    else if s = 2 then
      match reads.getLast? with
      | some h =>
        reads := reads.dropLast
        lock_api.rwlock.RwLockReadGuard.drop h
        out := out ++ ["u"]
      | none => out := out ++ ["-"]
    else if s = 3 then
      match w with
      | some h =>
        lock_api.rwlock.RwLockWriteGuard.drop h
        w := none
        out := out ++ ["v"]
      | none => out := out ++ ["-"]
    else
      match w, reads.getLast? with
      | some h, _ => out := out ++ [← derefText h]
      | none, some h => out := out ++ [← derefText h]
      | none, none =>
        let h ← lock_api.rwlock.RwLock.read l
        let t ← derefText h
        lock_api.rwlock.RwLockReadGuard.drop h
        out := out ++ [t]
  match w with
  | some h => lock_api.rwlock.RwLockWriteGuard.drop h
  | none => pure ()
  for h in reads do
    lock_api.rwlock.RwLockReadGuard.drop h
  let h ← lock_api.rwlock.RwLock.read l
  let t ← derefText h
  lock_api.rwlock.RwLockReadGuard.drop h
  pure (":".intercalate (out ++ [t]))

/-! ## Core data: `?`, `NonZero`, integer `TryFrom`, slices

The operations `tq`, `nz` and `sl` of `src/stdcoll.rs` (`core_op`), as the generated code
calls the models: `?` is `Try.branch` and, on a break, `FromResidual.from_residual`.
-/

/-- The error type of `tryCase`. -/
structure Wrapped where
  v : U64

/-- `From<Noisy> for Wrapped` of `src/stdcoll.rs`: logs `f v`, and the `Noisy` drops at its end. -/
instance : core.convert.From Wrapped Noisy := ⟨fun n => do
  M.emit (.note "f" [n.v.toNat])
  core.mem.drop_glue n
  pure ⟨n.v + 10⟩⟩

/-- `let v = r?; Ok(v)` in a function that returns `Result<Noisy, Wrapped>`. -/
def tryResult (r : core.result.Result Noisy Noisy) : M (core.result.Result Noisy Wrapped) := do
  let c : core.ops.control_flow.ControlFlow (core.result.Result Empty Noisy) Noisy ←
    core.ops.try_trait.Try.branch (Self := core.result.Result Noisy Noisy) r
  match c with
  | .Continue v => do
    M.emit (.note "k" [v.v.toNat])
    pure (.Ok v)
  | .Break res => core.ops.try_trait.FromResidual.from_residual res

/-- `let v = o?; Some(v)` in a function that returns `Option<Noisy>`. -/
def tryOption (o : Option Noisy) : M (Option Noisy) := do
  let c : core.ops.control_flow.ControlFlow (Option Empty) Noisy ←
    core.ops.try_trait.Try.branch (Self := Option Noisy) o
  match c with
  | .Continue v => do
    M.emit (.note "k" [v.v.toNat])
    pure (some v)
  | .Break res => core.ops.try_trait.FromResidual.from_residual res

/-- `try_case` of `src/stdcoll.rs`: the value or the converted error, then its drop. -/
def tryCase (k : Nat) (some' : Bool) (x y : U64) : M String := do
  if k = 0 then
    match ← tryResult (if some' then .Ok ⟨x⟩ else .Err ⟨y⟩) with
    | .Ok v => do
      core.mem.drop_glue v
      pure s!"o{v.v}"
    | .Err w => pure s!"e{w.v}"
  else
    match ← tryOption (if some' then some ⟨x⟩ else none) with
    | some v => do
      core.mem.drop_glue v
      pure s!"o{v.v}"
    | none => pure "-"

/-- The text that the `Debug` of `x` writes into a `String`, as `format!("{x:?}")`. -/
def debugText {T : Type} [core.fmt.Debug T] (x : T) : M String := do
  let (_, f) ← core.fmt.Debug.fmt x (core.fmt.Formatter.ofString "")
  pure f.stringOut

/-- `int_case` of `src/stdcoll.rs`: `NonZero::new` and integer `TryFrom`, an error as the text
of its `Debug`. -/
def intCase (k : Nat) (x : U64) : M String := do
  match k with
  | 0 => do
    match ← core.num.nonzero.NonZero.new (T := U16) x.toUInt16 with
    | some n => pure (toString (← core.num.nonzero.NonZero.get n).toNat)
    | none => pure "-"
  | 1 => do
    match ← core.num.nonzero.NonZero.new (T := Usize) ⟨x⟩ with
    | some n => pure (toString (← core.num.nonzero.NonZero.get n).val.toNat)
    | none => pure "-"
  | 2 => do
    match ← core.convert.TryFrom.try_from (Self := U32) (T := Usize) ⟨x⟩ with
    | .Ok v => pure (toString v.toNat)
    | .Err e => debugText (T := core.num.error.TryFromIntError) e
  | 3 => do
    match ← core.convert.TryFrom.try_from (Self := Usize) (T := U32) x.toUInt32 with
    | .Ok v => pure (toString v.val.toNat)
    | .Err e => debugText (T := core.num.error.TryFromIntError) e
  | _ => do
    match ← core.convert.TryFrom.try_from (Self := Usize) (T := U64) x with
    | .Ok v => pure (toString v.val.toNat)
    | .Err e => debugText (T := core.num.error.TryFromIntError) e

/-- `slice_case` of `src/stdcoll.rs`: one slice method on a vector of the list. -/
def sliceCase (k : Nat) (l : List U64) (a : Nat) (b : U64) : M String := do
  let v : Vec := l.toArray
  let i : Usize := ⟨a.toUInt64⟩
  match k with
  | 0 => pure (toString (← core.slice.Slice.len v).val.toNat)
  | 1 => do
    let x : U64 ← core.ops.index.Index.index v i
    pure (toString x)
  | 2 => do
    let (x, y) ← core.slice.Slice.split_at v i
    pure s!"{join (x.toList.map toString)}/{join (y.toList.map toString)}"
  | 3 => do
    let src : Array U64 := ((List.range a).map fun j => b + j.toUInt64).toArray
    let ((), v') ← core.slice.Slice.copy_from_slice v src
    pure (join (v'.toList.map toString))
  | 4 => pure (opt (← core.slice.Slice.first v))
  | 5 => do
    let (_, back) ← core.ops.index.IndexMut.index_mut v i
    let v' ← back b
    pure (join (v'.toList.map toString))
  | _ => pure (toString (← core.slice.Slice.is_empty v))

/-- A bound as `ri` of `src/stdcoll.rs` writes it. -/
def boundText : core.ops.range.Bound U64 → String
  | .Included x => s!"i{x}"
  | .Excluded x => s!"e{x}"
  | .Unbounded => "u"

/-- `range_case` of `src/stdcoll.rs`: `a..=b` walked by `next` until `None`, then its bounds and
one more `next` (k = 0), or `any` (k = 1) or `all` (k = 2) of `a..=b`, whose closure notes
each item it sees as `s`. -/
def rangeCase (k : Nat) (a b t : U64) : M String := do
  let r : core.ops.range.RangeInclusive U64 ← core.ops.range.RangeInclusive.new a b
  let see (x : U64) : M Unit := M.emit (.note "s" [x.toNat])
  if k == 0 then
    let (xs, r) ← Commonware.Std.Iter.drain r
    let s ← core.ops.range.RangeBounds.start_bound (T := U64) r
    let e ← core.ops.range.RangeBounds.end_bound (T := U64) r
    let (after, _) ← Iterator.next r
    let ys : List U64 := xs
    let next : Option U64 := after
    pure s!"{join (ys.map toString)};{boundText s};{boundText e};{opt next}"
  else if k == 1 then
    let (found, _) ← Iterator.any r fun (x : U64) => do see x; pure (x == t)
    pure (toString found)
  else
    let (all, _) ← Iterator.all r fun (x : U64) => do see x; pure (x != t)
    pure (toString all)

/-- `once_case` of `src/stdcoll.rs`: two `call_once` on one `Once` with closures that own
`Noisy x` and `Noisy y`. A closure that runs notes `r` and drops its value at its end. The
destructor of each closure drops its value. -/
def onceCase (x y : U64) : M String := do
  let once ← std.sync.once.Once.new
  std.sync.once.Once.call_once once
    (fun _ => do M.emit (.note "r" [x.toNat]); core.mem.drop_glue (Noisy.mk x))
    (fd := ⟨fun _ => core.mem.drop_glue (Noisy.mk x)⟩)
  std.sync.once.Once.call_once once
    (fun _ => do M.emit (.note "r" [y.toNat]); core.mem.drop_glue (Noisy.mk y))
    (fd := ⟨fun _ => core.mem.drop_glue (Noisy.mk y)⟩)
  pure "ok"

/-! ## `vec![x; n]` (op fe) -/

/-- The element of op `fe` (`Fussy` of src/stdcoll.rs): its clone logs `c<v>`, panics when the
oracle answers 1 (the Rust side counts the clones and panics at the one the op names), and makes
`v + 10`. Its drop logs `d<v>`. -/
structure Fussy where
  v : U64

instance : core.marker.Destruct Fussy := ⟨fun x => M.emit (.note "d" [x.v.toNat])⟩

instance : core.clone.Clone Fussy := ⟨fun x => do
  M.emit (.note "c" [x.v.toNat])
  if (← M.draw) = 1 then M.panic else pure ⟨x.v + 10⟩⟩

/-- rustc lays `Fussy(u64)` out in 8 bytes. -/
instance : Commonware.Std.MemSize Fussy := ⟨8⟩

/-- Op `fe` on the model: `vec![Fussy(x); n]`, its elements, then its drop, or `panic`. -/
def fromElemCase (x n : U64) : M String := do
  match ← M.catchPanic (alloc.vec.from_elem_global (⟨x⟩ : Fussy) ⟨n⟩) with
  | none => pure "panic"
  | some v =>
    let shown := join (v.toList.map fun f => toString f.v)
    core.mem.drop_glue v
    pure shown

/-- Op `wc` on the model: `Vec::<u8>::with_capacity(n)` (t=0) or `Vec::<u64>`, `ok` and its
length, or `panic`. -/
def withCapacityCase (t : Nat) (n : U64) : M String := do
  let r ← if t = 0 then
      Option.map Array.size <$> M.catchPanic (alloc.vec.Vec_Global.with_capacity (T := U8) ⟨n⟩)
    else
      Option.map Array.size <$> M.catchPanic (alloc.vec.Vec_Global.with_capacity (T := U64) ⟨n⟩)
  pure (r.elim "panic" fun l => s!"ok{l}")

/-- Op `up` on the model: `a.next_power_of_two()` or `panic`, then `a.saturating_mul(b)`. -/
def powCase (a b : U64) : M String := do
  let p ← M.catchPanic (core.num.Usize.next_power_of_two ⟨a⟩)
  let s ← core.num.Usize.saturating_mul ⟨a⟩ ⟨b⟩
  pure s!"{p.elim "panic" fun p => toString p.val}/{s.val}"

/-! ## hashbrown tables (op nh) -/

/-- rustc lays the test's `Noisy(u64)` out in 8 bytes (src/stdcoll.rs). -/
instance : Commonware.Std.MemSize Noisy := ⟨8⟩


/-- `table_hash` of src/stdcoll.rs. -/
def tableHash (mode k : U64) : U64 :=
  if mode == 0 then ((k % 3) <<< 57) ||| (k / 3 % 64) else k * 0x9E3779B97F4A7C15

abbrev NTable := hashbrown.table.HashTable Noisy hashbrown.alloc.inner.Global

/-- The elements of a table in bucket order and its capacity, as `table_script` shows them. -/
def tableState (t : NTable) : String :=
  let xs := Commonware.Std.HashTable.Bucket.values t.buckets.toList
  let items := if xs.isEmpty then "." else "-".intercalate (xs.map fun x => toString x.v)
  s!"{items}/{xs.length + t.growthLeft.val.toNat}"

/-- `table_script` of src/stdcoll.rs on the model: the value token. -/
def tableScript (mode cap p : U64) (steps : List (Char × U64)) : M String := do
  let made ← M.catchPanic (if cap == 0 then hashbrown.table.HashTable_Global.new
    else hashbrown.table.HashTable_Global.with_capacity (T := Noisy) ⟨cap⟩)
  let some t0 := made | return "panic"
  let mut t : NTable := t0
  let mut out : List String := []
  for (s, k) in steps do
    let eq (x : Noisy) : M Bool := do
      M.emit (.note "e" [x.v.toNat])
      pure (x.v == k)
    match s with
    | 'i' =>
      let hasher (x : Noisy) : M U64 := do
        M.emit (.note "h" [x.v.toNat])
        if x.v == p then M.panic else pure (tableHash mode x.v)
      match ← M.catchPanic (hashbrown.table.HashTable.insert_unique t (tableHash mode k) ⟨k⟩ hasher) with
      | none => return join (out ++ ["panic"])
      | some e =>
        t := e.table
        out := out ++ ["ok"]
    | 'f' =>
      let got ← hashbrown.table.HashTable.find t (tableHash mode k) eq
      out := out ++ [opt (got.map (·.v))]
    | 'r' =>
      match ← hashbrown.table.HashTable.find_entry t (tableHash mode k) eq with
      | .Ok e =>
        let (v, vac) ← hashbrown.table.OccupiedEntry.remove e
        t := vac.table
        core.mem.drop_glue v
        out := out ++ [toString v.v]
      | .Err a =>
        t := a.table
        out := out ++ ["-"]
    | _ => out := out ++ [tableState t]
  core.mem.drop_glue t
  pure (join out)

/-- The element of op `nb` (`Bomb` of src/stdcoll.rs): its drop logs `d<v>`, then panics when it
is loud. -/
structure Bomb where
  v : U64
  loud : Bool

instance : core.marker.Destruct Bomb :=
  ⟨fun x => do M.emit (.note "d" [x.v.toNat]); if x.loud then M.panic else pure ()⟩

/-- rustc lays `Bomb(u64, bool)` out in 16 bytes. -/
instance : Commonware.Std.MemSize Bomb := ⟨16⟩

/-- Op `nb` on the model: a table of the keys `l` in that order, the one at index `b` loud, then
its drop: `ok` or `panic`. -/
def bombTableCase (mode : U64) (l : List U64) (b : Nat) : M String := do
  let mut t : hashbrown.table.HashTable Bomb hashbrown.alloc.inner.Global ←
    hashbrown.table.HashTable_Global.new
  for (k, i) in l.zipIdx do
    let e ← hashbrown.table.HashTable.insert_unique t (tableHash mode k) ⟨k, i == b⟩
      (fun x => pure (tableHash mode x.v))
    t := e.table
  match ← M.catchPanic (core.mem.drop_glue t) with
  | some () => pure "ok"
  | none => pure "panic"

/-- A log token with its notes sorted (op `hd`, whose order of drops Rust's `RandomState`
decides). -/
def sortLog (e : String) : String :=
  if e == "." then "."
  else ":".intercalate ((e.splitOn ":").mergeSort fun a b => decide (a < b) || a == b)

/-- Op `hd` on the model: a `HashMap` of the keys `0..n` to `Bomb`s, loud when `loud`, then its
drop: `ok` or `panic`. -/
def hashMapDropCase (n : Nat) (loud : Bool) : M String := do
  let mut m : std.collections.hash.map.HashMap U64 Bomb std.hash.random.RandomState
    alloc.alloc.Global ← std.collections.hash.map.HashMap_RandomState_Global.new
  for k in List.range n do
    let (_, m') ← std.collections.hash.map.HashMap.insert m k.toUInt64 ⟨k.toUInt64, loud⟩
    m := m'
  match ← M.catchPanic (core.mem.drop_glue m) with
  | some () => pure "ok"
  | none => pure "panic"

/-- Op `tp` on the model: the drop of a pair of `Bomb`s whose part `s` is loud (0: none). -/
def pairDropCase (s : Nat) : M String := do
  match ← M.catchPanic (core.mem.drop_glue ((⟨1, s == 1⟩ : Bomb), (⟨2, s == 2⟩ : Bomb))) with
  | some () => pure "ok"
  | none => pure "panic"

/-- Op `sd` on the model: the drop of a collection of the `Bomb`s `0..n`, the one at `b` loud,
as `slice_drop_case` of src/stdcoll.rs builds it. An iterator is the one after one `next`, whose
item is forgotten: the elements after the first. -/
def sliceDropCase (k n b : Nat) : M String := do
  let bombs : List Bomb := (List.range n).map fun i => ⟨i.toUInt64, i == b⟩
  let entries : List (U64 × Bomb) := bombs.map fun x => (x.v, x)
  let drop : M Unit := match k with
    | 1 => core.mem.drop_glue
        (⟨bombs⟩ : alloc.collections.vec_deque.VecDeque Bomb alloc.alloc.Global)
    | 2 => core.mem.drop_glue
        (⟨entries⟩ : alloc.collections.btree.map.BTreeMap U64 Bomb alloc.alloc.Global)
    | 3 => core.mem.drop_glue
        (⟨bombs⟩ : alloc.collections.btree.set.BTreeSet Bomb alloc.alloc.Global)
    | 4 => core.mem.drop_glue
        (⟨bombs.tail⟩ : alloc.vec.into_iter.IntoIter Bomb alloc.alloc.Global)
    | 5 => core.mem.drop_glue
        (⟨bombs.tail⟩ : alloc.collections.vec_deque.into_iter.IntoIter Bomb alloc.alloc.Global)
    | 6 => core.mem.drop_glue
        (⟨entries.tail⟩ : alloc.collections.btree.map.IntoIter U64 Bomb alloc.alloc.Global)
    | _ => core.mem.drop_glue (⟨bombs.tail⟩ : Commonware.Std.ArrayIter Bomb)
  match ← M.catchPanic drop with
  | some () => pure "ok"
  | none => pure "panic"

/-- The steps of a table script token: a code and a key each, joined by `:`. -/
def tableSteps (t : String) : Except String (List (Char × U64)) :=
  if t == "." then pure [] else
  (t.splitOn ":").mapM fun s =>
    match s.toList with
    | c :: rest => do pure (c, ← num (String.ofList rest))
    | [] => throw "an empty step"

/-- Run one `n` operation: the value and the notes. -/
def noisyStep (op : List String) : Except String String := do
  let (value, events) ← match op with
  | ["nh", m, c, p, script] => do
    evLog (tableScript (← num m) (← num c) (← num p) (← tableSteps script))
  | ["fe", x, n, k] => do
    let k := (← num k).toNat
    evLogAt ((List.range 8).map fun i => if i + 1 = k then 1 else 0)
      (fromElemCase (← num x) (← num n))
  | ["up", a, b] => do
    evLog (powCase (← num a) (← num b))
  | ["wc", t, n] => do
    evLog (withCapacityCase (← num t).toNat (← num n))
  | ["nb", m, l, b] => do
    evLog (bombTableCase (← num m) (← nums l) (← num b).toNat)
  | ["ge", k, a, b, l] => do
    let v : Array U64 := (← nums l).toArray
    let (a, b) : Usize × Usize := (⟨← num a⟩, ⟨← num b⟩)
    if k == "5" then
      evLog (do pure (opt (← core.slice.Slice.get (I := Usize) v a)))
    else
      let m ← withRange k a b fun r => do
        let o ← core.slice.Slice.get v r
        pure (o.map Commonware.Std.TypeEq.cast)
      evLog (do
        let o : Option (Array U64) ← m
        pure (o.elim "-" fun s => join (s.toList.map toString)))
  | ["hd", n, s] => do
    let (value, events) ← evLog (hashMapDropCase (← num n).toNat (s == "1"))
    pure (value ++ "/" ++ sortLog events, ".")
  | ["tp", s] => do
    evLog (pairDropCase (← num s).toNat)
  | ["sd", k, n, b] => do
    evLog (sliceDropCase (← num k).toNat (← num n).toNat (← num b).toNat)
  | ["nf", s, l] =>
    let l ← nums l
    evLog (do
      if s == "0" then
        let q : NDeq := ⟨noisy l⟩
        let x ← first (← alloc.collections.vec_deque.VecDeque.iter q)
        core.mem.drop_glue q
        pure (opt (x.map Noisy.v))
      else
        let v : NVec := (noisy l).toArray
        let x ← first (← core.slice.Slice.iter v)
        core.mem.drop_glue v
        pure (opt (x.map Noisy.v)))
  | ["ne", s, n, l] =>
    let n := (← num n).toNat
    let l ← nums l
    evLog (match s with
      | "0" => do
        let q : NDeq := ⟨noisy l⟩
        let xs ← (letI : IntoIterator.Pinned NDeq Noisy := IntoIterator.Pinned.ofRef
          takeInto q n)
        core.mem.drop_glue q
        pure (values xs)
      | "1" => do
        let v : NVec := (noisy l).toArray
        let xs ← (letI : IntoIterator.Pinned NVec Noisy := IntoIterator.Pinned.ofRef
          takeInto v n)
        core.mem.drop_glue v
        pure (values xs)
      | "2" => do
        let o : Option Noisy := (noisy l).head?
        let xs ← (letI : IntoIterator.Pinned (Option Noisy) Noisy := IntoIterator.Pinned.ofRef
          takeInto o n)
        core.mem.drop_glue o
        pure (values xs)
      | "3" => do
        let m := noisyMap l
        let xs ← (letI : IntoIterator.Pinned NMap (U64 × Noisy) := IntoIterator.Pinned.ofRef
          takeInto m n)
        core.mem.drop_glue m
        pure (join (xs.map fun (k, v) => s!"{k}/{v.v}"))
      | _ => do
        let v : NVec := (noisy l).toArray
        let xs ← takeInto (← alloc.slice.Slice.to_vec v) n
        let got : NVec := xs.toArray
        core.mem.drop_glue got
        core.mem.drop_glue v
        pure (values xs))
  | ["nl", s, n, l] =>
    let n := (← num n).toNat
    let l ← nums l
    evLog (do
      if s == "0" then
        let q : NDeq := ⟨noisy l⟩
        let f ← Iterator.filter (← alloc.collections.vec_deque.VecDeque.iter q) keep
        let (xs, f) ← nexts f n
        core.mem.drop_glue f
        core.mem.drop_glue q
        pure (values xs)
      else
        let it : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global ←
          IntoIterator.into_iter (Self := NVec) (noisy l).toArray
        let f ← Iterator.filter it keep
        let (xs, f) ← nexts f n
        let got : NVec := xs.toArray
        core.mem.drop_glue f
        core.mem.drop_glue got
        pure (values xs))
  | ["nc", t, n, a, b] =>
    let t ← num t
    let n := (← num n).toNat
    let a ← nums a
    let b ← nums b
    evLog (do
      let it : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global ←
        IntoIterator.into_iter (Self := NVec) (noisy a).toArray
      let c : core.iter.adapters.chain.Chain
          (core.iter.adapters.take.Take (alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global))
          (alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global) ←
        Iterator.chain (U := NVec) (← Iterator.take it ⟨t⟩) (noisy b).toArray
      let (xs, c) ← nexts c n
      let got : NVec := xs.toArray
      core.mem.drop_glue c
      core.mem.drop_glue got
      pure (values xs))
  | ["nx", s, t, e, l] =>
    let t ← num t
    let e ← nums e
    let l ← nums l
    evLog (do
      if s == "0" then
        let items : alloc.vec.Vec (U64 × Noisy) alloc.alloc.Global :=
          (l.map fun x => (x % 4, (⟨x⟩ : Noisy))).toArray
        let it : alloc.vec.into_iter.IntoIter (U64 × Noisy) alloc.alloc.Global ←
          IntoIterator.into_iter items
        let mp ← Iterator.map (← Iterator.take it ⟨t⟩) fun (kv : U64 × Noisy) => do
          M.emit (.note "m" [kv.1.toNat])
          pure kv
        let ((), m) ← core.iter.traits.collect.Extend.extend (T := U64 × Noisy) (noisyMap e) mp
        let shown := join (m.entries.map fun (k, v) => s!"{k}/{v.v}")
        core.mem.drop_glue m
        pure shown
      else
        let it : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global ←
          IntoIterator.into_iter (Self := NVec) (noisy l).toArray
        let mp ← Iterator.map (← Iterator.take it ⟨t⟩) fun (x : Noisy) => do
          M.emit (.note "m" [x.v.toNat])
          pure x
        let ((), q) ← core.iter.traits.collect.Extend.extend (T := Noisy) (⟨noisy e⟩ : NDeq) mp
        let shown := values q.items
        core.mem.drop_glue q
        pure shown)
  | ["nv", k, l] =>
    let k ← num k
    let l ← nums l
    evLog (do
      match core.array.try_from_vec ⟨k⟩ (noisy l).toArray with
      | .Ok a =>
        let shown := values a.toList
        core.mem.drop_glue a
        pure shown
      | .Err v =>
        let shown := "err:" ++ values v.toList
        core.mem.drop_glue v
        pure shown)
  | ["na", k, b] =>
    let k ← num k
    let b ← num b
    evLog (do
      let (a, _) ← core.array.from_fn'lend (T := Noisy) (N := ⟨k⟩)
        (Commonware.Std.FnSt.mk (fromFnCall b) 0)
      let shown := values a.toList
      core.mem.drop_glue a
      pure shown)
  | ["no", s, x] =>
    let x ← num x
    evLog (do
      let o : Option Noisy := if s == "1" then some ⟨x⟩ else none
      let c ← core.clone.Clone.clone o
      let shown := opt (c.map Noisy.v)
      core.mem.drop_glue c
      core.mem.drop_glue o
      pure shown)
  | ["nw", x, s] =>
    let x ← num x
    let s ← stepsOf s
    -- The oracle answers 1: an upgrade answers by the count alone, whatever the oracle says.
    evLogOnes (arcCase x s)
  | ["nr", a, b, n, l] =>
    let (a, b) : Usize × Usize := (⟨← num a⟩, ⟨← num b⟩)
    let n := (← num n).toNat
    let l ← nums l
    evLog (do
      let d ← alloc.vec.Vec.drain (noisy l).toArray (⟨a, b⟩ : core.ops.range.Range Usize)
      let v : NVec ← Commonware.Std.Lends.lends d
      let (taken, d) ← nexts d n
      let taken : List Noisy := taken
      core.mem.drop_glue d
      let shown := values taken ++ "/" ++ values v.toList
      core.mem.drop_glue (taken.toArray : NVec)
      core.mem.drop_glue v
      pure shown)
  | ["br", k, l] =>
    let k ← num k
    let l ← nums l
    evLog (do
      -- The closure owns Noisy(90 + k), which drops with it at the end of retain. Its calls do
      -- not panic, so it runs none of the drops retain lends it.
      let f : Commonware.Std.FnSt U64 (U64 → U64 → Noisy → M (Bool × U64 × Noisy)) :=
        ⟨fun _ => retainCall k, 0, fun _ => core.mem.drop_glue (Noisy.mk (90 + k))⟩
      let ((), m, _) ← alloc.collections.btree.map.BTreeMap.retain'lend (noisyMap l) f
      let shown := join (m.entries.map fun (key, v) => s!"{key}/{v.v}")
      core.mem.drop_glue m
      pure shown)
  | ["nd", n, l] =>
    let n := (← num n).toNat
    let l ← nums l
    evLog (do
      let it : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global ←
        IntoIterator.into_iter (Self := NVec) (noisy l).toArray
      let t ← Iterator.take it ⟨n.toUInt64⟩
      let s ← Iterator.fold t (0 : U64) fun (a : U64) (x : Noisy) => do
        let r := a + x.v
        core.mem.drop_glue x
        pure r
      pure (toString s))
  | ["nk", k, s, x, y] =>
    let k ← num k
    let x ← num x
    let y ← num y
    evLog (optionCase k.toNat (s == "1") x y)
  | ["nq", x, s] =>
    let x ← num x
    let s ← stepsOf s
    evLog (oneshotCase x s)
  | ["tq", k, s, x, y] =>
    let k ← num k
    let x ← num x
    let y ← num y
    evLog (tryCase k.toNat (s == "1") x y)
  | _ => .error s!"unknown op {",".intercalate op}"
  pure s!"{value};{events}"

/-! ## `FuturesUnordered` after polls

The operation `fu` of `src/stdcoll.rs` (`unordered_case`): tickers in a set, polls of the set,
pushes and a clear, then the drop of the set. The oracle answers of the operation make the
model poll the tickers that Rust polled, in its order.
-/

/-- `Ticker` of `src/stdcoll.rs`: pending `left` times, then ready with `Noisy (tag + 10)`. -/
structure Ticker where
  tag : U64
  left : Nat

/-- A ticker holds `Noisy tag`, so its drop logs `d tag`. -/
instance : core.marker.Destruct Ticker := ⟨fun t => M.emit (.note "d" [t.tag.toNat])⟩

/-- One poll of a ticker logs `p tag`. A ready ticker keeps its tag. -/
instance : Commonware.Std.Pollable Ticker where
  Output := Noisy
  poll_step t := do
    M.emit (.note "p" [t.tag.toNat])
    match t.left with
    | 0 => pure (.Ready ⟨t.tag + 10⟩, t)
    | k + 1 => pure (.Pending, { t with left := k })

/-- The set of tickers. -/
abbrev TickerSet := futures_util.stream.futures_unordered.FuturesUnordered Ticker

/-- `unordered_case` of `src/stdcoll.rs`: a token per step, joined. -/
def unorderedCase (lefts steps : List Nat) : M String := do
  let mut set : TickerSet ← futures_util.stream.futures_unordered.FuturesUnordered.new
  let mut next : U64 := 0
  for left in lefts do
    set ← set.push ⟨next, left⟩
    next := next + 1
  let mut out : List String := []
  for s in steps do
    if s = 0 then
      let (r, set') : core.task.poll.Poll (Option Noisy) × TickerSet ←
        Commonware.PollFn.toRust
          futures_util.stream.futures_unordered.FuturesUnordered.poll_next_unpin set
      set := set'
      match r with
      | .Ready (some v) =>
        core.mem.drop_glue v
        out := out ++ [s!"r{v.v}"]
      | .Ready none => out := out ++ ["n"]
      | .Pending => out := out ++ ["p"]
    else if s = 1 then
      set ← set.push ⟨next, 1⟩
      next := next + 1
      out := out ++ ["u"]
    else
      let ((), set') ← set.clear
      set := set'
      out := out ++ ["c"]
  core.mem.drop_glue set
  pure (join out)

/-! ## Size hints, `enumerate` and `futures::future::try_join_all`

The operations `sh`, `en` and `tj` of `src/stdcoll.rs` (`hint_case`, `enumerate_case`,
`join_case`).
-/

/-- A size hint as `src/stdcoll.rs` prints it: `lo/hi`, `-` for no upper bound. -/
def hintToken (h : Usize × Option Usize) : String :=
  s!"{h.1.val.toNat}/{h.2.elim "-" fun x => toString x.val.toNat}"

/-- `hints` of `src/stdcoll.rs`: the size hint, then after each of `n` calls of `next`. -/
def hints {I : Type} [Iterator I] (it : I) (n : Nat) : M String := do
  let mut it := it
  let mut out := [hintToken (← Iterator.size_hint it)]
  for _ in [0:n] do
    let (_, it') ← Iterator.next it
    it := it'
    out := out ++ [hintToken (← Iterator.size_hint it)]
  pure (":".intercalate out)

/-- The predicate of `hint_case` 3. -/
def even (x : U64) : M Bool := pure (x % 2 == 0)

/-- `hint_case` of `src/stdcoll.rs` on the models. -/
def hintCase (k n : Nat) (l b : List U64) (t : Nat) (x y : U64) : M String := do
  let v : Vec := l.toArray
  let m : Map := ⟨(l.mergeSort (· ≤ ·)).eraseDups.map fun e => (e, e)⟩
  let set : alloc.collections.btree.set.BTreeSet U64 alloc.alloc.Global :=
    ⟨(l.mergeSort (· ≤ ·)).eraseDups⟩
  let q : Deq := ⟨b⟩
  let vi : alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global ← IntoIterator.into_iter v
  let si : core.slice.iter.Iter U64 ← core.slice.Slice.iter v
  match k with
  | 0 => hints vi n
  | 1 => hints si n
  | 2 => hints (← Iterator.map vi (fun e : U64 => pure (e + 1))) n
  | 3 => hints (← Iterator.filter vi even) n
  | 4 =>
    let c : core.iter.adapters.chain.Chain (alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global)
      (alloc.collections.vec_deque.into_iter.IntoIter U64 alloc.alloc.Global) ←
      Iterator.chain vi q
    hints c n
  | 5 =>
    let lb : alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global := ⟨l ++ b⟩
    hints (← Iterator.take lb (Commonware.Std.Iter.usz t)) n
  | 6 => hints (core.ops.range.Range.mk x y) n
  | 7 => hints (← core.ops.range.RangeInclusive.new x y) n
  | 8 => hints (← core.iter.sources.once.once x) n
  | 9 => hints (⟨some x⟩ : core.option.IntoIter U64) n
  | 10 => hints (← BTreeMap.keys m) n
  | 11 =>
    hints (⟨m.entries⟩ : alloc.collections.btree.map.IntoIter U64 U64 alloc.alloc.Global) n
  | 12 => hints (← alloc.collections.vec_deque.VecDeque.iter q) n
  | 13 => hints (⟨b⟩ : alloc.collections.vec_deque.into_iter.IntoIter U64 alloc.alloc.Global) n
  | 14 => hints (← Iterator.enumerate vi) n
  | 15 => hints (← core.slice.Slice.chunks v (Commonware.Std.Iter.usz (t + 1))) n
  | 16 => hints (← core.slice.Slice.chunks_exact v (Commonware.Std.Iter.usz (t + 1))) n
  | 17 => hints (← Iterator.rev (← BTreeMap.keys m)) n
  | 18 => hints (← Iterator.copied (T := U64) si) n
  | 19 => hints (← core.slice.Slice.iter_mut v) n
  | 20 => hints (⟨m.entries⟩ : alloc.collections.btree.map.Iter U64 U64) n
  | 21 => hints (← alloc.collections.btree.set.BTreeSet.iter set) n
  | 22 => hints (⟨some x⟩ : core.option.Iter U64) n
  | 23 => hints (← BTreeMap.extract_if m core.ops.range.RangeFull.mk
      (fun _ v => pure (v % 2 == 1, v))) n
  | 24 => hints (← alloc.collections.vec_deque.VecDeque.iter_mut q) n
  | _ => hints (⟨[x, y]⟩ : core.array.iter.IntoIter U64 2) n

/-- `enumerate_case` of `src/stdcoll.rs`. -/
def enumerateCase (l : List U64) (n : Nat) : M String := do
  let v : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global := ⟨noisy l⟩
  let mut it ← Iterator.enumerate v
  let mut out := []
  for _ in [0:n] do
    let (x, it') ← Iterator.next it
    it := it'
    match x with
    | some (i, v) =>
      let v : Noisy := v
      out := out ++ [s!"{i.val.toNat}/{v.v}"]
      core.mem.drop_glue v
    | none => pure ()
  core.mem.drop_glue it
  pure (join out)

/-- `Tick` of `src/stdcoll.rs`, as the computation that `try_join_all` polls. -/
def tick (id : U64) (left : Nat) (fail : Bool) : Future (core.result.Result Noisy Noisy) :=
  Future.ofPoll (fun (s : U64 × Nat) => core.mem.drop_glue (Noisy.mk s.1))
    (fun s => do
      M.emit (.note "p" [s.1.toNat])
      match s.2 with
      | 0 => pure (.Ready (if fail then .Err ⟨s.1 + 20⟩ else .Ok ⟨s.1 + 10⟩), s)
      | k + 1 => pure (.Pending, (s.1, k))) (id, left)

/-- `Hinted` of `src/stdcoll.rs`: the ticks not yet yielded and the hint it answers. -/
structure Hinted where
  items : List (Future (core.result.Result Noisy Noisy))
  lo : Usize
  hi : Option Usize

instance : Iterator Hinted where
  Item := Future (core.result.Result Noisy Noisy)
  next h _ := pure (h.items.head?, { h with items := h.items.tail })
  size_hint h := pure (h.lo, h.hi)

/-- Its drop drops the ticks not yet yielded. -/
instance : core.marker.Destruct Hinted := ⟨fun h => Commonware.Std.dropAll h.items⟩

/-- A tick it yields drops as a future: where it stands. -/
instance : Commonware.Std.ItemDrop Hinted :=
  ⟨fun (f : Future (core.result.Result Noisy Noisy)) => core.mem.drop_glue f⟩

/-- The token of the output of a join, which then drops. -/
def joinToken (r : core.result.Result (alloc.vec.Vec Noisy alloc.alloc.Global) Noisy) :
    M String := do
  let t := match r with
    | .Ok vs => "o" ++ ".".intercalate (vs.toList.map fun v => toString v.v)
    | .Err e => s!"e{e.v}"
  core.mem.drop_glue r
  pure t

/-- `join_case` of `src/stdcoll.rs` on the model of `try_join_all`. -/
def joinCase (lefts fails : List Nat) (lo : Nat) (hi : Option Nat) (polls : Nat) : M String := do
  let ticks := (List.range lefts.length).zip (lefts.zip fails) |>.map fun (i, l, f) =>
    tick i.toUInt64 l (f == 1)
  let h : Hinted := ⟨ticks, Commonware.Std.Iter.usz lo, hi.map Commonware.Std.Iter.usz⟩
  let mut fut ← futures_util.future.try_join_all.try_join_all (I := Hinted) h
  let mut out := []
  for _ in [0:polls] do
    let (p, f') ← Commonware.PollFn.toRust
      (futures_util.future.try_join_all.TryJoinAll.poll Future.branchPoll) fut
    fut := f'
    match p with
    | .Pending => out := out ++ ["p"]
    | .Ready r =>
      out := out ++ [← joinToken r]
      break
  core.mem.drop_glue fut
  pure (join out)

/-- The value of a program, or `none` at a panic, with the world it reached. A panicking case
is compared up to its panic: the model ends there (TRUST.md, Unwinding), and Rust's unwinding
logs nothing in the cases that use this. -/
def runUpToPanic {α : Type} : Prog α → World → Except String (Option α × World)
  | .ret a, w => pure (some a, w)
  | .panic, w => pure (none, w)
  | .mark _ p, w => runUpToPanic p w
  | .op e k, w =>
    match w.exec e with
    | .next r w' => runUpToPanic (k r) w'
    | _ => .error "an operation that stops the run"
  | _, _ => .error "an outcome that is neither a value nor a panic"

/-- The value, or `panic`, and the notes written before it. -/
def evLogPanic {α : Type} (m : M α) (render : α → String) : Except String String := do
  let (v, w) ← runUpToPanic (m.tree fuel) (World.init [])
  pure s!"{v.elim "panic" render};{← logOf w.trace}"

/-- `LogBuf` of `src/stdcoll.rs`: a `Buf` over `bytes` from `pos`, whose calls write notes:
`r<remaining>`, `k<chunk length>`, `a<n>`. -/
structure LBuf where
  bytes : Array U8
  pos : Nat

instance : bytes.buf.buf_impl.Buf LBuf where
  remaining b := do
    M.emit (.note "r" [b.bytes.size - b.pos])
    pure ⟨(b.bytes.size - b.pos).toUInt64⟩
  chunk b := do
    M.emit (.note "k" [b.bytes.size - b.pos])
    pure (b.bytes.extract b.pos b.bytes.size)
  advance b n := do
    M.emit (.note "a" [n.val.toNat])
    pure ((), { b with pos := b.pos + n.val.toNat })

instance : core.marker.Destruct LBuf := ⟨fun _ => pure ()⟩

/-- `HexSrc` of `src/stdcoll.rs`: bytes for `const_hex::encode` whose `as_ref` writes
`h<length>` and whose drop writes `d<length>`. -/
structure HexSrc where
  bytes : Array U8

instance : core.convert.AsRef HexSrc (Array U8) where
  as_ref s := do
    M.emit (.note "h" [s.bytes.size])
    pure s.bytes

instance : core.marker.Destruct HexSrc := ⟨fun s => M.emit (.note "d" [s.bytes.size])⟩

/-- `LogMut` of `src/stdcoll.rs`: a `BufMut` with room for `room` bytes whose `remaining_mut`
writes `m<room>`. The cases put nothing or more than fits, so they never reach `chunk_mut`. -/
structure LMut where
  room : Nat

instance : bytes.buf.buf_mut.BufMut LMut where
  remaining_mut b := do
    M.emit (.note "m" [b.room])
    pure ⟨b.room.toUInt64⟩
  advance_mut _ _ := M.panic
  chunk_mut _ := M.panic

/-- `bm` of `src/stdcoll.rs`: `put_slice` of `n` bytes (k = 0), `put_bytes(7, n)` (1) or `put`
of a `LogBuf` of `n` bytes (2) into a `LogMut` with room for `room`. -/
def putCase (k room n : Nat) : M Unit := do
  let b : LMut := ⟨room⟩
  match k with
  | 0 => discard <| bytes.buf.buf_mut.BufMut.put_slice b (Array.replicate n 7)
  | 1 => discard <| bytes.buf.buf_mut.BufMut.put_bytes b 7 ⟨n.toUInt64⟩
  | _ => discard <| bytes.buf.buf_mut.BufMut.put b (LBuf.mk (Array.replicate n 7) 0)

/-- `ClaimBuf` of `src/stdcoll.rs`: a `Buf` over `bytes` from `pos` that claims `claim` bytes.
`remaining` writes `r<claim>`, `chunk` `k<length>` and `advance` `a<n>`, which moves past `n`
bytes and lowers the claim by as many, down to 0. -/
structure CBuf where
  bytes : Array U8
  pos : Nat
  claim : Nat

instance : bytes.buf.buf_impl.Buf CBuf where
  remaining b := do
    M.emit (.note "r" [b.claim])
    pure ⟨b.claim.toUInt64⟩
  chunk b := do
    M.emit (.note "k" [b.bytes.size - b.pos])
    pure (b.bytes.extract b.pos b.bytes.size)
  advance b n := do
    M.emit (.note "a" [n.val.toNat])
    pure ((), { b with pos := min (b.pos + n.val.toNat) b.bytes.size,
                       claim := b.claim - n.val.toNat })

instance : core.marker.Destruct CBuf := ⟨fun _ => pure ()⟩

/-- `sp` of `src/stdcoll.rs`: `put` of a `ClaimBuf` of the `len` bytes 1, 2, .. that claims
`claim` into a `&mut [u8]` of `room` zeros: `ok`, the bytes and the room left. -/
def slicePutCase (room claim len : Nat) : M String := do
  let dst : core.slice.MutSlice U8 := ⟨Array.replicate room 0, 0⟩
  let src : CBuf := ⟨((List.range len).map fun i => (i + 1).toUInt8).toArray, 0, claim⟩
  let (_, s) ← bytes.buf.buf_mut.BufMut.put dst src
  pure s!"ok,{join (s.backing.toList.map toString)},{s.backing.size - s.start}"

/-! ## Models that a reading alone supported

The operations `cr`, `ts`, `at` and `le` of `src/stdcoll.rs` (`read_row_op`).
-/

/-- The atomic ordering numbered `o` by `ordering` of `src/stdcoll.rs`. -/
def orderingOf : Nat → core.sync.atomic.Ordering
  | 0 => .Relaxed
  | 1 => .Release
  | 2 => .Acquire
  | 3 => .AcqRel
  | _ => .SeqCst

/-- `atomic_case` of `src/stdcoll.rs`: one operation on `AtomicU64::new(x)` and a SeqCst load
after it, or `panic`. -/
def atomicCase (k o p : Nat) (x y : U64) : Except String String :=
  let o := orderingOf o
  let p := orderingOf p
  let res (r : core.result.Result U64 U64) : String := match r with
    | .Ok v => s!"o{v.toNat}"
    | .Err v => s!"e{v.toNat}"
  let m : M String := do
    let a ← Commonware.Std.AtomicOps.new x
    let r ← match k with
      | 0 => do pure (toString (← Commonware.Std.AtomicOps.load a o).toNat)
      | 1 => do
        Commonware.Std.AtomicOps.store a y o
        pure "ok"
      | 2 => do pure (toString (← Commonware.Std.AtomicOps.swap a y o).toNat)
      | 3 => do pure (toString (← Commonware.Std.AtomicOps.fetch_add a y o).toNat)
      | 4 => do pure (toString (← Commonware.Std.AtomicOps.fetch_sub a y o).toNat)
      | 5 => do pure (res (← Commonware.Std.AtomicOps.compare_exchange a x y o p))
      | _ => do pure (res (← Commonware.Std.AtomicOps.compare_exchange a (x ^^^ 1) y o p))
    let v ← Commonware.Std.AtomicOps.load a .SeqCst
    pure s!"{r};{v.toNat}"
  match m.run fuel (World.init []) with
  | .ok s _ => .ok s
  | .panic => .ok "panic"
  | _ => .error "the atomic case did not return"

/-! ## `Bytes` over raw memory

The operations `yo`, `yv`, `yf` and `yk` of `src/stdcoll.rs` run the model of `Bytes` and
`BytesMut` over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean, Std/BytesMutRaw.lean). Rust's
`Bytes::is_unique` is read from the model's state: a heap view is unique while its count is 1,
a static or an owner view never is (bytes.rs `static_is_unique`, `promotable_is_unique`,
`shared_is_unique`, `owned_is_unique`).
-/

/-- A byte list token: values joined by `:`, or `.` for none. -/
def byteArr (t : String) : Except String (Array U8) := do
  pure ((← nums t).map (·.toUInt8)).toArray

/-- Byte lists joined by `/`, or `.` for none. -/
def listsOf (t : String) : Except String (List (Array U8)) :=
  if t == "." then pure [] else (t.splitOn "/").mapM byteArr

/-- The owner of `yo` (`LogOwner` of `src/stdcoll.rs`): the block of its bytes, their number,
and its own number. -/
structure LOwner where
  ptr : Raw.Ptr
  len : Nat
  id : Nat

instance : Cell LOwner where
  enc o := Cell.enc (o.ptr, o.len, o.id)
  dec v := (Cell.dec (T := Raw.Ptr × Nat × Nat) v).map fun t => ⟨t.1, t.2.1, t.2.2⟩
  dec_enc o := by cases o; simp

/-- The destructors of the owners of `yo`: the owner of tag 1 writes `o<id>`, then its vector
frees the block of its bytes. A vector without bytes has no block. -/
def yoDrops (tag : Nat) (v : Val) : M Unit :=
  if tag = 1 then
    match (Cell.dec v : Option LOwner) with
    | some o => do
      M.emit (.note "o" [o.id])
      if o.len = 0 then pure () else Raw.dealloc o.ptr ⟨o.len, 1⟩
    | none => M.ub
  else M.ub

/-- Rust's `is_unique` of a view (see the section doc). -/
def isUnique (b : RawBytes.Bytes) : M Bool :=
  match b.kind with
  | .heap _ _ c => do pure ((← Sync.Atomic.load c).val.toNat = 1)
  | _ => pure false

/-- The bytes of a view joined by `:`, or `.` for none. -/
def bytesTok (v : Array U8) : String := join (v.toList.map toString)

/-- `owner_case` of `src/stdcoll.rs`: the owner's vector holds `data` at capacity `data.size`. -/
def yoCase (id : Nat) (data : Array U8) (steps : List Nat) : M String := do
  let p ← Raw.adoptVec data data.size
  let b0 ← (letI : RawBytes.OwnerDrops := ⟨yoDrops⟩
    RawBytes.Bytes.fromOwner (fun (o : LOwner) => Raw.fromRawPartsAt o.ptr o.len) 1
      (⟨p, data.size, id⟩ : LOwner))
  let mut held : List RawBytes.Bytes := [b0]
  let mut out := ""
  let mut reads : List String := []
  for s in steps do
    match held.getLast? with
    | none => out := out.push '-'
    | some b =>
      if s = 0 then
        let c ← b.clone
        held := held ++ [c]
        out := out.push 'c'
      else if s = 1 then
        held := held.dropLast
        RawBytes.Bytes.drop yoDrops b
        out := out.push 'p'
      else if s = 2 then
        let t ← if b.len = 0 then RawBytes.Bytes.slice b 0 (some 0)
          else RawBytes.Bytes.slice b 1 none
        held := held ++ [t]
        out := out.push 's'
      else
        reads := reads ++ [bytesTok (← b.asRef)]
        out := out.push 'r'
  for b in held.reverse do
    RawBytes.Bytes.drop yoDrops b
  pure s!"{out};{if reads.isEmpty then "." else "/".intercalate reads}"

/-- `from_vec_case` of `src/stdcoll.rs`: the oracle's answer `extra` makes the capacity
`l.size + extra` (`Std.vecCapacity`). -/
def yvCase (l : Array U8) : M String := do
  let b ← RawBytes.Bytes.fromVec l
  let unique ← isUnique b
  let c ← b.clone
  let after ← isUnique b
  RawBytes.Bytes.drop yoDrops c
  let v ← b.asRef
  RawBytes.Bytes.drop yoDrops b
  pure s!"{b.len},{bytesTok v},{unique},{after}"

/-- `freeze_case` of `src/stdcoll.rs`. -/
def yfCase (c : Nat) (lists : List (Array U8)) : M String := do
  let m ← RawBytes.BytesMut.withCapacity ⟨c.toUInt64⟩
  let m ← lists.foldlM (fun m s => do
    let ((), m) ← RawBytes.BytesMut.extendFromSlice m s
    pure m) m
  let b ← RawBytes.BytesMut.freeze m
  let v ← b.asRef
  let unique ← isUnique b
  RawBytes.Bytes.drop yoDrops b
  pure s!"{m.cap},{b.len},{bytesTok v},{unique}"

/-- `FadeBuf` of `src/stdcoll.rs`: a `Buf` over `bytes` from `pos` whose `remaining` answers
what is left at its first call and 0 at every later one. The cell `asked` counts the calls. -/
structure FBuf where
  bytes : Array U8
  pos : Nat
  asked : Sync.Atomic U64

instance : bytes.buf.buf_impl.Buf FBuf where
  remaining b := do
    let k ← Sync.Atomic.fetch_add b.asked 1
    let n := if k = 0 then b.bytes.size - b.pos else 0
    M.emit (.note "r" [n])
    pure ⟨n.toUInt64⟩
  chunk b := do
    M.emit (.note "k" [b.bytes.size - b.pos])
    pure (b.bytes.extract b.pos b.bytes.size)
  advance b n := do
    M.emit (.note "a" [n.val.toNat])
    pure ((), { b with pos := min (b.pos + n.val.toNat) b.bytes.size })

/-- `fade_case` of `src/stdcoll.rs`: `copy_to_bytes` of all the bytes, the default of
`bytes::Buf`. -/
def ykCase (l : Array U8) : M String := do
  let f : FBuf := ⟨l, 0, ← Sync.Atomic.new (0 : U64)⟩
  let (b, _) ← bytes.buf.buf_impl.Buf.copy_to_bytes f ⟨l.size.toUInt64⟩
  let v ← b.asRef
  let unique ← isUnique b
  RawBytes.Bytes.drop yoDrops b
  pure s!"{b.len},{bytesTok v},{unique}"

/-! ## Panics that format a value

The operation `ug` of `src/stdcoll.rs`: the unwrap family on a value whose `Debug` logs.
-/

/-- `LoudDebug` of `src/stdcoll.rs`: its `Debug` writes `g<v>` to the trace and `L<v>`, and its
drop writes `h<v>`. -/
structure LoudDebug where
  v : Nat

instance : core.fmt.Debug LoudDebug :=
  ⟨fun x f => do M.emit (.note "g" [x.v]); f.write_str s!"L{x.v}"⟩

instance : core.marker.Destruct LoudDebug := ⟨fun x => M.emit (.note "h" [x.v])⟩

/-- `unwrap_case` of `src/stdcoll.rs`. -/
def ugCase (k x : Nat) : M Unit :=
  match k with
  | 0 => discard <| core.result.Result.unwrap (.Err ⟨x⟩ : core.result.Result U8 LoudDebug)
  | 1 => discard <| core.result.Result.expect (.Err ⟨x⟩ : core.result.Result U8 LoudDebug) "m"
  | 2 => discard <| core.result.Result.unwrap_err (.Ok ⟨x⟩ : core.result.Result LoudDebug U8)
  | 3 => discard <| core.result.Result.expect_err (.Ok ⟨x⟩ : core.result.Result LoudDebug U8) "m"
  | _ => do
    let v ← core.result.Result.unwrap (.Ok ⟨x⟩ : core.result.Result LoudDebug U8)
    core.mem.drop_glue v

/-- Run one operation. -/
def step (st : State) (op : String) : Except String (State × String) := do
  match op.splitOn "," with
  | ["i", k, v] =>
    let (o, m) ← ev (BTreeMap.insert st.map (← num k) (← num v))
    pure ({ st with map := m }, opt o)
  | ["r", k] =>
    let (o, m) ← ev (BTreeMap.remove (Q := U64) st.map (← num k))
    pure ({ st with map := m }, opt o)
  | ["g", k] =>
    let o ← ev (BTreeMap.get (Q := U64) st.map (← num k))
    pure (st, opt o)
  | ["l"] => pure (st, toString (← ev (BTreeMap.len st.map)).val.toNat)
  | ["f"] =>
    let o ← ev (do
      let (o, _) ← Iterator.next (← BTreeMap.keys st.map)
      core.option.Option_RefT.copied o)
    pure (st, opt o)
  | ["b"] =>
    let o ← ev (do
      let (o, _) ← DoubleEndedIterator.next_back (← BTreeMap.keys st.map)
      core.option.Option_RefT.copied o)
    pure (st, opt o)
  | ["x"] =>
    let o ← ev (BTreeMap.last_key_value st.map)
    pure (st, o.elim "-" (fun (k, v) => s!"{k}:{v}"))
  | ["e", k, v] =>
    let k ← num k
    let v ← num v
    let (r, m) ← ev (do
      match ← BTreeMap.entry st.map k with
      | .Vacant e =>
        let (val, wb) ← entry.VacantEntry.insert e v
        pure ("vac", ← wb val)
      | .Occupied _ => pure ("occ", st.map))
    pure ({ st with map := m }, r)
  | ["t", n] =>
    let n ← num n
    let ks : Vec ← ev (do
      let c ← Iterator.copied (T := U64)
        (← Iterator.take (← Iterator.rev (← BTreeMap.keys st.map)) ⟨n⟩)
      Iterator.collect (B := Vec) c)
    pure (st, join (ks.toList.map toString))
  | ["a", k] =>
    let k ← num k
    let (b, _) ← ev (do Iterator.any (← BTreeMap.keys st.map) (fun (x : U64) => pure (decide (x > k))))
    pure (st, toString b)
  | ["q"] =>
    let es : alloc.vec.Vec (U64 × U64) alloc.alloc.Global ← ev (do
      let it : IntoIter U64 U64 alloc.alloc.Global ← IntoIterator.into_iter st.map
      Iterator.collect (B := alloc.vec.Vec (U64 × U64) alloc.alloc.Global) it)
    pure (st, join (es.toList.flatMap fun (k, v) => [toString k, toString v]))
  | ["p", x] =>
    let ((), v) ← ev (alloc.vec.Vec.push st.vec (← num x))
    pure ({ st with vec := v }, "ok")
  | ["o"] =>
    let (o, v) ← ev (alloc.vec.Vec.pop st.vec)
    pure ({ st with vec := v }, opt o)
  | ["n"] => pure (st, toString (← ev (alloc.vec.Vec.len st.vec)).val.toNat)
  | ["y"] => pure (st, toString (← ev (alloc.vec.Vec.is_empty st.vec)))
  | ["c"] =>
    let ((), v) ← ev (alloc.vec.Vec.clear st.vec)
    pure ({ st with vec := v }, "ok")
  | ["w", k] =>
    let k ← num k
    let ((), v) ← ev (alloc.vec.Vec.retain st.vec (fun x => pure (x != k)))
    pure ({ st with vec := v }, "ok")
  | ["v"] =>
    let xs : Vec ← ev (do
      let it : alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global ← IntoIterator.into_iter st.vec
      Iterator.collect (B := Vec) it)
    pure (st, join (xs.toList.map toString))
  | ["s", a, b] =>
    let a ← num a
    let b ← num b
    let res : List U64 × Option U64 ← ev (do
      let r : core.ops.range.RangeInclusive U64 ←
        IntoIterator.into_iter (← core.ops.range.RangeInclusive.new a b)
      let (xs, r) ← Commonware.Std.Iter.drain r
      let (after, _) ← Iterator.next r
      pure ((xs : List U64), (after : Option U64)))
    pure (st, join (res.1.map toString) ++ ";" ++ opt res.2)
  | ["z", r, a, b, n] =>
    let a ← num a
    let b ← num b
    let n := (← num n).toNat
    let (taken, m) ← ev (do
      if r == "0" then
        let it ← BTreeMap.extract_if (R := core.ops.range.RangeFull) st.map ⟨⟩ bumpPred
        let (xs, it) ← nexts it n
        pure (xs, ← Commonware.Std.Lends.lends it)
      else
        let it ← BTreeMap.extract_if st.map (← core.ops.range.RangeInclusive.new a b) bumpPred
        let (xs, it) ← nexts it n
        pure (xs, ← Commonware.Std.Lends.lends it))
    pure ({ st with map := m }, flat taken ++ ";" ++ flat m.entries)
  | ["u", k1, v1, k2, v2] =>
    let items : alloc.vec.Vec (U64 × U64) alloc.alloc.Global :=
      #[(← num k1, ← num v1), (← num k2, ← num v2)]
    let ((), m) ← ev (core.iter.traits.collect.Extend.extend (T := U64 × U64) st.map items)
    pure ({ st with map := m }, flat m.entries)
  | ["dn", c] =>
    let c : Usize := ⟨← num c⟩
    match ev (alloc.collections.vec_deque.VecDeque_Global.with_capacity (T := U64) c) with
    | .ok d => pure ({ st with deq := d }, "ok")
    | .error "panic" => pure (st, "panic")
    | .error e => .error e
  | ["db", x] =>
    let ((), d) ← ev (alloc.collections.vec_deque.VecDeque.push_back st.deq (← num x))
    pure ({ st with deq := d }, "ok")
  | ["dp"] =>
    let (o, d) ← ev (alloc.collections.vec_deque.VecDeque.pop_front st.deq)
    pure ({ st with deq := d }, opt o)
  | ["dm", x] =>
    let x ← num x
    let (o, d) ← ev (do
      let (o, wb) ← alloc.collections.vec_deque.VecDeque.front_mut st.deq
      match o with
      | some old => pure (some old, ← wb x)
      | none => pure (none, st.deq))
    let f ← ev (alloc.collections.vec_deque.VecDeque.front d)
    pure ({ st with deq := d }, s!"{opt o}:{opt f}")
  | ["di"] =>
    let (xs, _) ← ev (do
      Commonware.Std.Iter.drain (← alloc.collections.vec_deque.VecDeque.iter st.deq))
    pure (st, join (List.map (fun (x : U64) => toString x) xs))
  | ["dr"] =>
    let (xs, _) ← ev (do
      let it : alloc.collections.vec_deque.iter.Iter U64 ← IntoIterator.Ref.into_iter st.deq
      Commonware.Std.Iter.drain it)
    pure (st, join (List.map (fun (x : U64) => toString x) xs))
  | ["do"] =>
    let xs : Vec ← ev (do
      let it : alloc.collections.vec_deque.into_iter.IntoIter U64 alloc.alloc.Global ←
        IntoIterator.into_iter st.deq
      Iterator.collect (B := Vec) it)
    pure (st, join (xs.toList.map toString))
  | ["ds"] =>
    let s ← ev (do
      let it ← Iterator.map (← alloc.collections.vec_deque.VecDeque.iter st.deq)
        (fun (x : U64) => pure (⟨x⟩ : Usize))
      Iterator.fold it (⟨0⟩ : Usize) core.num.Usize.saturating_add)
    pure (st, toString s.val.toNat)
  | ["dx", i] =>
    let i ← num i
    match ev (do let x : U64 ← core.ops.index.Index.index st.deq (⟨i⟩ : Usize); pure x) with
    | .ok x => pure (st, toString x)
    | .error "panic" => pure (st, "panic")
    | .error e => .error e
  | ["dw", i, x] =>
    let i ← num i
    let x ← num x
    let r := ev (do
      let (_, wb) ← core.ops.index.IndexMut.index_mut st.deq (⟨i⟩ : Usize)
      wb x)
    match r with
    | .ok d => pure ({ st with deq := d }, "ok")
    | .error "panic" => pure (st, "panic")
    | .error e => .error e
  | ["ml", x, s] =>
    let r ← ev (mutexCase (← num x) (← stepsOf s))
    pure (st, r)
  | ["rw", x, s] =>
    let r ← ev (rwlockCase (← num x) (← stepsOf s))
    pure (st, r)
  | ["cr", l] =>
    let b : Array U8 := ((← nums l).map (·.toUInt8)).toArray
    let c ← ev (crc_fast.checksum .Crc32Iscsi b)
    pure (st, toString c.toNat)
  | ["ts", k, l] =>
    let k ← num k
    let l ← nums l
    match core.array.try_from_slice ⟨k⟩ l.toArray with
    | .Ok a => pure (st, join (a.toList.map fun x => toString x.toNat))
    | .Err _ => pure (st, "err")
  | ["at", k, o, p, x, y] =>
    let r ← atomicCase (← num k).toNat (← num o).toNat (← num p).toNat (← num x) (← num y)
    pure (st, r)
  | ["ug", k, x] =>
    pure (st, ← evLogPanic (ugCase (← num k).toNat (← num x).toNat) fun () => "ok")
  | ["yo", v, l, s] =>
    let (r, log) ← evLog (yoCase (← num v).toNat (← byteArr l) (← stepsOf s))
    pure (st, s!"{r};{log}")
  | ["yv", e, l] =>
    let (r, _) ← evLogAt [(← num e).toNat] (yvCase (← byteArr l))
    pure (st, r)
  | ["yf", c, s] =>
    let (r, _) ← evLog (yfCase (← num c).toNat (← listsOf s))
    pure (st, r)
  | ["yk", l] =>
    let (r, log) ← evLog (ykCase (← byteArr l))
    pure (st, s!"{r};{log}")
  | ["le", s, a] =>
    let (s, a) := ((← num s).toNat, (← num a).toNat)
    let (shown, events) ← evLog (match Commonware.Raw.Layout.fromSizeAlign s a with
      | .Ok l => pure s!"{l.size}/{l.align}"
      | .Err e => do
        core.mem.drop_glue e
        pure "err")
    pure (st, s!"{shown};{events}")
  | ["sa", a, b] =>
    let s ← ev (core.num.Usize.saturating_add ⟨← num a⟩ ⟨← num b⟩)
    pure (st, toString s.val.toNat)
  | ["fd", a] =>
    let a ← num a
    let texts := [Commonware.Std.display a.toUInt8, Commonware.Std.display a.toUInt16,
      Commonware.Std.display a.toUInt32, Commonware.Std.display a,
      Commonware.Std.display (⟨a⟩ : Usize)]
    pure (st, "|".intercalate texts)
  | ["de", x, y] =>
    let ((), d) ← ev (core.iter.traits.collect.Extend.extend (T := U64) st.deq
      (#[← num x, ← num y] : Array U64))
    pure ({ st with deq := d }, join (d.items.map toString))
  | ["oi", s, x, n] =>
    let x ← num x
    let n ← num n
    let o : Option U64 := if s = "0" then none else some x
    let (xs, _) ← ev (do
      let it : core.option.IntoIter U64 ← IntoIterator.into_iter o
      nexts it n.toNat)
    pure (st, join (xs.map fun (v : U64) => toString v))
  | ["io", x, y, z] =>
    let b : Array U8 := #[(← num x).toUInt8, (← num y).toUInt8, (← num z).toUInt8]
    let s ← ev (core.io.io_slice.IoSlice.new b)
    pure (st, join (s.bytes.toList.map toString))
  | ["fw", a, b] =>
    let (r, f) ← ev (framed (core.fmt.Formatter.ofString "") (← num a) ⟨← num b⟩)
    match r with
    | .Ok () => pure (st, f.stringOut)
    | .Err _ => .error "fw: an error from a formatter"
  | ["fe", k, a, b, c] =>
    let e := codecError (← num k).toNat (← num a) (← num b).toNat (← num c).toNat
    let (r, f) ← ev (codecDebug e (core.fmt.Formatter.ofString ""))
    match r with
    | .Ok () => pure (st, (Commonware.Std.display e ++ ";" ++ f.stringOut).replace " " "_")
    | .Err _ => .error "fe: an error from a formatter over a string"
  | ["fx", k, a, b, c, m] =>
    let e := codecError (← num k).toNat (← num a) (← num b).toNat (← num c).toNat
    pure (st, (← capped (core.fmt.Display.fmt e) (← num m)) ++ "/" ++
      (← capped (codecDebug e) (← num m)))
  | ["fp", s, n] =>
    let b : Bad := ⟨(← num n).toNat⟩
    let m : M alloc.string.String := if s = "0" then do
        let a ← core.fmt.rt.Argument.new_display b
        -- The template of "<{}>": a literal piece, a default placeholder, a literal piece.
        alloc.fmt.format ⟨#[1, 0x3C, 0xC0, 1, 0x3E, 0], #[a]⟩
      else alloc.string.ToString.to_string b
    match ev m with
    | .ok t => pure (st, if t.isEmpty then "." else t)
    | .error "panic" => pure (st, "panic")
    | .error e => .error e
  | ["bc", n, l] =>
    let b : Array U8 := ((← nums l).map (·.toUInt8)).toArray
    let n : Usize := ⟨← num n⟩
    -- The Bytes lives in raw memory: its bytes are read back as a slice over it.
    let m := do
      let (c, s) ← bytes.buf.buf_impl.Buf.copy_to_bytes b n
      pure (← Commonware.Raw.fromRawParts c.ptr c.len, s)
    match ev m with
    | .ok (c, s) =>
      pure (st, join (c.toList.map toString) ++ ";" ++ join (s.toList.map toString))
    | .error "panic" => pure (st, "panic")
    | .error e => .error e
  | ["hx", l] =>
    let b : Array U8 := ((← nums l).map (·.toUInt8)).toArray
    pure (st, ← evLogPanic (const_hex.encode (HexSrc.mk b)) fun t => if t.isEmpty then "." else t)
  | ["bg", l] =>
    let b : Array U8 := ((← nums l).map (·.toUInt8)).toArray
    pure (st, ← evLogPanic (bytes.buf.buf_impl.Buf.get_u8 (LBuf.mk b 0)) fun (v, _) => toString v)
  | ["sp", room, claim, len] =>
    pure (st, ← evLogPanic (slicePutCase (← num room).toNat (← num claim).toNat
      (← num len).toNat) id)
  | ["bm", k, room, n] =>
    let (k, room, n) := ((← num k).toNat, (← num room).toNat, (← num n).toNat)
    pure (st, ← evLogPanic (putCase k room n) fun () => "ok")
  | ["bv", k, l] =>
    let b : Array U8 := ((← nums l).map (·.toUInt8)).toArray
    let dst : Array core.io.io_slice.IoSlice := Array.replicate (← num k).toNat ⟨#[]⟩
    let (n, dst) ← ev (bytes.buf.buf_impl.Buf.chunks_vectored b dst)
    let slices := dst.toList.map fun s => join (s.bytes.toList.map toString)
    pure (st, toString n.val.toNat ++ ";" ++ "/".intercalate slices)
  | ["fy", a, b, m] =>
    let (a, b) := (← num a, (⟨← num b⟩ : Usize))
    pure (st, ← capped (fun f => framed f a b) (← num m))
  | ["db", k, s, fail, a, x, o, n, t] =>
    let t ← match strs[(← num t).toNat]? with
      | some t => pure t
      | none => .error "db: no such string"
    let fmt := debugValue (← num k).toNat (← num a) (← num x).toUInt8 (← num o).toNat
      (← num n).toNat t
    pure (st, ← logged fmt ((← num s) = 1) (← num fail).toNat)
  | ["dg", s, x, m] =>
    let (s, x) := ((← num s).toNat, ← num x)
    let arg : M core.fmt.rt.Argument := match s with
      | 0 => core.fmt.rt.Argument.new_debug (none : Option U64)
      | 1 => core.fmt.rt.Argument.new_debug (some x)
      | _ => core.fmt.rt.Argument.new_debug x
    pure (st, ← capped (fun f => do (← arg).fmt f) (← num m))
  | ["vg", i] =>
    let o ← ev (core.slice.Slice.get (I := Usize) st.vec ⟨← num i⟩)
    pure (st, opt o)
  | ["vm", i, x] =>
    let i ← num i
    let x ← num x
    let (o, v) ← ev (do
      let (o, wb) ← core.slice.Slice.get_mut (I := Usize) st.vec ⟨i⟩
      match o with
      | some old => pure (some old, ← wb x)
      | none => pure (none, st.vec))
    let now ← ev (core.slice.Slice.get (I := Usize) v ⟨i⟩)
    pure ({ st with vec := v }, opt o ++ ":" ++ opt now)
  | ["vr", k, a, b] =>
    let m ← withRange k ⟨← num a⟩ ⟨← num b⟩ fun r => do
      let o ← core.slice.Slice.get st.vec r
      pure (o.map Commonware.Std.TypeEq.cast)
    let o : Option (Array U64) ← ev m
    pure (st, o.elim "-" fun s => join (s.toList.map toString))
  | ["vd", k, a, b, n] =>
    let n := (← num n).toNat
    let (a, b) : Usize × Usize := (⟨← num a⟩, ⟨← num b⟩)
    let m : M (List U64 × Vec) := match k with
      | "0" => drainNexts st.vec (⟨a, b⟩ : core.ops.range.Range Usize) n
      | "1" => drainNexts st.vec (⟨b⟩ : core.ops.range.RangeTo Usize) n
      | "2" => drainNexts st.vec (⟨a⟩ : core.ops.range.RangeFrom Usize) n
      | "3" => drainNexts st.vec core.ops.range.RangeFull.mk n
      | _ => drainNexts st.vec (⟨a, b, false⟩ : core.ops.range.RangeInclusive Usize) n
    match ev m with
    | .ok (t, v) =>
      pure ({ st with vec := v }, join (t.map toString) ++ "/" ++ join (v.toList.map toString))
    | .error "panic" => pure (st, "panic")
    | .error e => .error e
  | ["vw", k, a, b, x] =>
    let x ← num x
    let m ← withRange k ⟨← num a⟩ ⟨← num b⟩ fun r => do
      let (o, wb) ← core.slice.Slice.get_mut st.vec r
      match o with
      | some s =>
        let n := (Commonware.Std.TypeEq.cast s : Array U64).size
        pure ("ok", ← wb (Commonware.Std.TypeEq.cast (Array.replicate n x)))
      | none => pure ("-", st.vec)
    let (r, v) ← ev m
    pure ({ st with vec := v }, r ++ ";" ++ join (v.toList.map toString))
  | ["pi", k, n] =>
    let nv ← num n
    let n' := nv.toNat
    let xs ← ev (match k with
      | "0" => pinnedTake st.vec n'
      | "1" => pinnedTake st.deq n'
      | "2" => do
        let it : alloc.collections.vec_deque.into_iter.IntoIter U64 alloc.alloc.Global ←
          IntoIterator.into_iter st.deq
        pinnedTake (← Iterator.map it (fun (x : U64) => pure (x ^^^ 1))) n'
      | "3" => do
        let it : alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global ←
          IntoIterator.into_iter st.vec
        let c : core.iter.adapters.chain.Chain
            (alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global)
            (alloc.collections.vec_deque.into_iter.IntoIter U64 alloc.alloc.Global) ←
          Iterator.chain it st.deq
        pinnedTake c n'
      | "4" => pinnedTake (#[nv, 7] : Array U64) n'
      | _ => do
        let it : alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global ←
          IntoIterator.into_iter st.vec
        let f : core.iter.adapters.filter.Filter
            (alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global) (U64 → M Bool) ←
          Iterator.filter it (fun (x : U64) => pure (x % 3 != 0))
        pinnedTake f n')
    pure (st, join (xs.map toString))
  | ["nz", k, x] =>
    match ev (intCase (← num k).toNat (← num x)) with
    | .ok r => pure (st, r)
    | .error e => .error e
  | ["ri", k, a, b, t] =>
    let (value, events) ← evLog (rangeCase (← num k).toNat (← num a) (← num b) (← num t))
    pure (st, s!"{value};{events}")
  | ["on", x, y] =>
    let (value, events) ← evLog (onceCase (← num x) (← num y))
    pure (st, s!"{value};{events}")
  | ["sl", k, l, a, b] =>
    match ev (sliceCase (← num k).toNat (← nums l) (← num a).toNat (← num b)) with
    | .ok r => pure (st, r)
    | .error "panic" => pure (st, "panic")
    | .error e => .error e
  | ["sh", k, n, l, b, t, x, y] =>
    let r ← ev (hintCase (← num k).toNat (← num n).toNat (← nums l) (← nums b)
      (← num t).toNat
      (← num x) (← num y))
    pure (st, r)
  | ["en", n, l] =>
    let (value, events) ← evLog (enumerateCase (← nums l) (← num n).toNat)
    pure (st, s!"{value};{events}")
  | ["tj", l, f, lo, hi, p, d] =>
    let draws := (← nums d).map (·.toNat)
    let hi ← if hi == "-" then pure none else some <$> (num hi).map (·.toNat)
    let (value, events) ← evLogAt draws
      (joinCase (← stepsOf l) (← stepsOf f) (← num lo).toNat hi (← num p).toNat)
    pure (st, s!"{value};{events}")
  | ["fu", l, s, d] =>
    let draws := (← nums d).map (·.toNat)
    let (value, events) ← evLogAt draws (unorderedCase (← stepsOf l) (← stepsOf s))
    pure (st, s!"{value};{events}")
  | parts@(c :: _) =>
    if ["nf", "ne", "nl", "nc", "nx", "nv", "na", "no", "nw", "nq", "nk", "tq", "nd",
        "nr", "br", "nh", "fe", "up", "wc", "nb", "ge", "hd", "tp", "sd"].contains c
    then
      pure (st, ← noisyStep parts)
    else .error s!"unknown op {op}"
  | _ => .error s!"unknown op {op}"

/-- The results of one sequence, or the first failure. -/
def replay (ops : List String) : Except String (List String) := do
  let mut st : State := ⟨⟨[]⟩, #[], ⟨[]⟩⟩
  let mut out := []
  for op in ops do
    let (st', r) ← step st op
    st := st'
    out := out ++ [r]
  pure out

end Commonware.Differential.StdColl
