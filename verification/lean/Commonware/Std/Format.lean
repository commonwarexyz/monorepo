import Commonware.Core.Prelude

/-!
# Templates of `format!` and `Display` texts

`core::fmt::Arguments` holds a template and its arguments. The template is a byte string that
rustc writes (core/src/fmt/mod.rs, the comment on `Arguments` and `fmt::write`, which decodes it):

```text
 byte n, 0 < n < 0x80     a literal piece: the next n bytes (utf-8)
 0x80, len (u16 LE)       a literal piece of len bytes
 0xC0                     "Placeholder for next argument with default options"
 0xC1 .. 0xFF             a placeholder with flags, width, precision or an argument index
 0                        "A single zero byte marks the end of the template"
```

`format!("{}-blobs", p)` is the template `C0 06 2D 62 6C 6F 62 73 00` with one argument.

The model interprets the templates whose placeholders all have default options: `steps`
gives the literal pieces and the arguments in order, which `fmt::write` runs
(Std/Formatter.lean). A template with any other placeholder, or one that does not decode, is
not interpreted: its options change the output in ways this model does not follow.

`render` is the text of a template from the texts of its arguments, and `Display` the text of
a value with default options. `impl Display for str` is `f.pad(self)`, which "writes the
string" when no width or precision is set, and `String` displays as its `str`. An unsigned
integer (`u8`, `u16`, `u32`, `u64`, `usize`) displays as its decimal digits, as std::fmt
shows: `format!("The number is {}", 1)` gives "The number is 1". A type with an instance of the
trait `core.fmt.Display`, such as an extracted `Display` impl, displays as what its `fmt`
writes into a `String` (Std/Formatter.lean). Any other type has an uninterpreted text.
-/

namespace Commonware.Std.Fmt

/-- The characters of utf-8 bytes, with fuel. A byte that starts no sequence gives U+FFFD. -/
def utf8Go : Nat → List U8 → List Char
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, b :: rest =>
    let n := b.toNat
    let cont (k : Nat) (bs : List U8) : Nat := bs.take k |>.foldl (fun a c => a * 64 + c.toNat % 64) 0
    if n < 0x80 then Char.ofNat n :: utf8Go fuel rest
    else if 0xC0 ≤ n ∧ n < 0xE0 then
      Char.ofNat ((n % 32) * 64 + cont 1 rest) :: utf8Go fuel (rest.drop 1)
    else if 0xE0 ≤ n ∧ n < 0xF0 then
      Char.ofNat ((n % 16) * 4096 + cont 2 rest) :: utf8Go fuel (rest.drop 2)
    else if 0xF0 ≤ n ∧ n < 0xF8 then
      Char.ofNat ((n % 8) * 262144 + cont 3 rest) :: utf8Go fuel (rest.drop 3)
    else Char.ofNat 0xFFFD :: utf8Go fuel rest

/-- The string of utf-8 bytes. rustc writes literal pieces of a valid `str`. -/
def utf8 (bs : List U8) : String := String.ofList (utf8Go bs.length bs)

/-- The text of a template that is not interpreted, from the template and the argument texts. -/
opaque uninterpreted : List U8 → List String → String

/-- The pieces of a template with default placeholders, with fuel: `some` of the text from the
argument at `next` on, `none` when the template has another placeholder or does not decode. -/
def renderGo : Nat → List U8 → List String → Nat → Option String
  | 0, _, _, _ => none
  | _ + 1, [], _, _ => none
  | fuel + 1, b :: rest, args, next =>
    let n := b.toNat
    if n = 0 then some ""
    else if n < 0x80 then
      (utf8 (rest.take n) ++ ·) <$> renderGo fuel (rest.drop n) args next
    else if n = 0x80 then
      match rest with
      | lo :: hi :: rest' =>
        let len := lo.toNat + 256 * hi.toNat
        (utf8 (rest'.take len) ++ ·) <$> renderGo fuel (rest'.drop len) args next
      | _ => none
    else if n = 0xC0 then
      match args[next]? with
      | some a => (a ++ ·) <$> renderGo fuel rest args (next + 1)
      | none => none
    else none

/-- `fmt::write` of a template into an empty string, with the texts of the arguments. -/
def render (template : List U8) (args : List String) : String :=
  (renderGo template.length template args 0).getD (uninterpreted template args)

/-- One step of `fmt::write`: a literal piece, or the argument at an index. -/
inductive Step where
  | lit (s : String)
  | arg (i : Nat)

/-- The steps of a template whose placeholders all have default options, for `n` arguments,
with fuel, from the argument at `next` on. `none` when the template has another placeholder,
names an argument past the last, or does not decode. -/
def stepsGo : Nat → List U8 → Nat → Nat → Option (List Step)
  | 0, _, _, _ => none
  | _ + 1, [], _, _ => none
  | fuel + 1, b :: rest, n, next =>
    let k := b.toNat
    if k = 0 then some []
    else if k < 0x80 then
      (.lit (utf8 (rest.take k)) :: ·) <$> stepsGo fuel (rest.drop k) n next
    else if k = 0x80 then
      match rest with
      | lo :: hi :: rest' =>
        let len := lo.toNat + 256 * hi.toNat
        (.lit (utf8 (rest'.take len)) :: ·) <$> stepsGo fuel (rest'.drop len) n next
      | _ => none
    else if k = 0xC0 then
      if next < n then (.arg next :: ·) <$> stepsGo fuel rest n (next + 1) else none
    else none

/-- The steps of a whole template for `n` arguments. -/
def steps (template : List U8) (n : Nat) : Option (List Step) :=
  stepsGo template.length template n 0

/-- The text of a step, given the texts of the arguments. -/
def stepText (args : List String) : Step → String
  | .lit s => s
  | .arg i => args.getD i ""

/-- The strings of a list, joined in order. -/
def concatAll : List String → String
  | [] => ""
  | s :: rest => s ++ concatAll rest

/-- The text of a template is the texts of its steps joined. -/
theorem renderGo_eq_stepsGo (fuel : Nat) : ∀ (t : List U8) (args : List String) (next : Nat),
    renderGo fuel t args next
      = (fun ss => concatAll (ss.map (stepText args))) <$> stepsGo fuel t args.length next := by
  induction fuel with
  | zero => intro t args next; rfl
  | succ fuel ih =>
    intro t args next
    cases t with
    | nil => rfl
    | cons b rest =>
      simp only [renderGo, stepsGo]
      by_cases h0 : b.toNat = 0
      · simp only [h0, ↓reduceIte]; rfl
      by_cases h1 : b.toNat < 0x80
      · simp only [h0, h1, ↓reduceIte, ih]
        cases stepsGo fuel (rest.drop b.toNat) args.length next <;> rfl
      by_cases h2 : b.toNat = 0x80
      · simp only [h2, ↓reduceIte]
        match rest with
        | lo :: hi :: rest' =>
          simp only [ih]
          cases stepsGo fuel (rest'.drop (lo.toNat + 256 * hi.toNat)) args.length next <;> rfl
        | [] => rfl
        | [_] => rfl
      by_cases h3 : b.toNat = 0xC0
      · simp only [h3, ↓reduceIte]
        by_cases hn : next < args.length
        · have ha : args[next]? = some (args.getD next "") := by
            simp [List.getD, List.getElem?_eq_getElem hn]
          simp only [ha, hn, ↓reduceIte, ih]
          cases stepsGo fuel rest args.length (next + 1) <;> rfl
        · have ha : args[next]? = none := List.getElem?_eq_none (by omega)
          simp only [ha, hn, ↓reduceIte]; rfl
      · simp only [h0, h1, h2, h3, ↓reduceIte]; rfl

/-- `render` through `steps`: the texts of the steps joined, or the uninterpreted text. -/
theorem render_eq_steps (template : List U8) (args : List String) :
    render template args = match steps template args.length with
      | some ss => concatAll (ss.map (stepText args))
      | none => uninterpreted template args := by
  unfold render steps
  rw [renderGo_eq_stepsGo]
  cases stepsGo template.length template args.length 0 <;> rfl

/-- The text `Display` writes for a value with default options. -/
class Display (T : Type) where
  text : T → String

/-- The `Display` text of a type the model does not interpret. -/
opaque unknownText {T : Type} : T → String

instance (priority := low) {T : Type} : Display T := ⟨unknownText⟩

/-- A `String` or `&str` displays as itself. -/
instance : Display String := ⟨id⟩

/-- The decimal digits of `n`, most significant first, with no sign and no leading zero. Zero
is "0". This is the `Display` text of an unsigned integer with default options. -/
def decimal (n : Nat) : String := Nat.repr n

/-- `impl Display for u8`: its decimal digits. -/
instance : Display U8 := ⟨fun x => decimal x.toNat⟩
/-- `impl Display for u16`: its decimal digits. -/
instance : Display U16 := ⟨fun x => decimal x.toNat⟩
/-- `impl Display for u32`: its decimal digits. -/
instance : Display U32 := ⟨fun x => decimal x.toNat⟩
/-- `impl Display for u64`: its decimal digits. -/
instance : Display U64 := ⟨fun x => decimal x.toNat⟩
/-- `impl Display for usize`: its decimal digits. -/
instance : Display Usize := ⟨fun x => decimal x.val.toNat⟩

end Commonware.Std.Fmt
