import Commonware.Core.Val
import Commonware.Core.Scalars
import Commonware.Core.Result

/-!
# Typed values in cells

A cell holds a `Val`. A type whose values can live in a cell has a `Cell` instance: an
encoding into `Val` and a decoding that inverts it.

```text
 class Cell T     enc : T -> Val,   dec : Val -> Option T,   dec (enc x) = some x

 type                         encoding
 Unit, Erased                 unit
 Bool                         int 0 | int 1
 Nat, Int                     int n
 U8..U64, Usize, I8.., Isize  int (RInt.toInt x)
 Mutex T, RwLock T, Atomic T  int (the index of the cell), in Core/Sync.lean
 pairs                        pair (enc a) (enc b)
 Option, Sum, Result          Val.ctor tag [fields]
 List, Array                  nested pairs that end in unit
 structure, enum              Val.ctor tag [fields], see Core/CellExample.lean
```

`Val.ctor tag fields` is the pair of the constructor index and the list of the encoded
fields. `Val.unctor` inverts it, so a decoder is one match on the index and the fields.

A type that contains a future or a closure has no instance: a tree of effects is not first
order. A cell that holds a handle of another cell holds its index.
-/

namespace Commonware

/-- A type whose values a cell can hold. -/
class Cell (T : Type) where
  /-- The value as it is stored. -/
  enc : T → Val
  /-- The typed value of a stored one. `none` when it is not an encoding of `T`. -/
  dec : Val → Option T
  /-- Reading back what was stored gives the same value. -/
  dec_enc : ∀ x, dec (enc x) = some x

attribute [simp] Cell.dec_enc

/-- Different values have different encodings. -/
theorem Cell.enc_inj {T : Type} [Cell T] {x y : T} (h : Cell.enc x = Cell.enc y) : x = y := by
  have hd := Cell.dec_enc x
  rw [h, Cell.dec_enc] at hd
  exact (Option.some.inj hd).symm

theorem Cell.enc_eq_iff {T : Type} [Cell T] {x y : T} : Cell.enc x = Cell.enc y ↔ x = y :=
  ⟨Cell.enc_inj, fun h => h ▸ rfl⟩

namespace Val

/-- A list of values: nested pairs that end in `unit`. -/
def list : List Val → Val
  | [] => .unit
  | v :: vs => .pair v (list vs)

/-- The list that `Val.list` encoded. -/
def unlist : Val → Option (List Val)
  | .unit => some []
  | .pair v vs => (unlist vs).map (v :: ·)
  | .int _ => none

@[simp] theorem unlist_list (l : List Val) : (list l).unlist = some l := by
  induction l with
  | nil => rfl
  | cons v vs ih => simp [list, unlist, ih]

/-- A constructor applied to its fields: the constructor index, then the encoded fields. -/
def ctor (tag : Nat) (fields : List Val) : Val := .pair (.int (.ofNat tag)) (list fields)

/-- The constructor index and the fields that `Val.ctor` encoded. -/
def unctor : Val → Option (Nat × List Val)
  | .pair (.int (.ofNat tag)) fields => (unlist fields).map (tag, ·)
  | _ => none

@[simp] theorem unctor_ctor (tag : Nat) (fields : List Val) :
    (ctor tag fields).unctor = some (tag, fields) := by
  simp [ctor, unctor]

end Val

/--
Closes the round trip law of a `Cell` instance that follows the pattern of
`Core/CellExample.lean`: one case per constructor, then the laws of the fields.
-/
macro "cell_dec_enc" : tactic =>
  `(tactic| (intro x; cases x <;> simp [Val.unctor_ctor]))

/-- A `Val` is stored as itself. This is the one instance at `Val`, so every module that
stores one, a raw allocation or a recorded poll path, agrees on its encoding. -/
instance : Cell Val := ⟨id, some, fun _ => rfl⟩

/-! ## Scalars -/

instance : Cell Unit where
  enc _ := .unit
  dec _ := some ()
  dec_enc _ := rfl

instance : Cell Erased where
  enc _ := .unit
  dec _ := some ⟨⟩
  dec_enc _ := rfl

instance : Cell Bool where
  enc b := .int (if b then 1 else 0)
  dec
    | .int 0 => some false
    | .int 1 => some true
    | _ => none
  dec_enc b := by cases b <;> rfl

instance : Cell Int where
  enc i := .int i
  dec
    | .int i => some i
    | _ => none
  dec_enc _ := rfl

instance : Cell Nat where
  enc n := .int n
  dec
    | .int (.ofNat n) => some n
    | _ => none
  dec_enc _ := rfl

/--
The `Cell` instance of a Rust integer type: the cell holds `RInt.toInt`. An integer outside
the range of the type is not an encoding.
-/
@[instance_reducible] def Cell.ofRInt (T : Type) [RInt T] : Cell T where
  enc x := .int (RInt.toInt x)
  dec
    | .int i => if RInt.InRange T i then some (RInt.ofInt i) else none
    | _ => none
  dec_enc x := by simp [RInt.ofInt_toInt, RInt.inRange_toInt]

instance : Cell U8 := Cell.ofRInt U8
instance : Cell U16 := Cell.ofRInt U16
instance : Cell U32 := Cell.ofRInt U32
instance : Cell U64 := Cell.ofRInt U64
instance : Cell Usize := Cell.ofRInt Usize
instance : Cell I8 := Cell.ofRInt I8
instance : Cell I16 := Cell.ofRInt I16
instance : Cell I32 := Cell.ofRInt I32
instance : Cell I64 := Cell.ofRInt I64
instance : Cell Isize := Cell.ofRInt Isize

/--
The cell of an integer type holds `RInt.toInt`. The arithmetic of atomics (`fetch_add`)
computes on that integer inside the cell.
-/
class IntCell (T : Type) [RInt T] [Cell T] : Prop where
  enc_eq : ∀ x : T, Cell.enc x = .int (RInt.toInt x)

instance : IntCell U8 := ⟨fun _ => rfl⟩
instance : IntCell U16 := ⟨fun _ => rfl⟩
instance : IntCell U32 := ⟨fun _ => rfl⟩
instance : IntCell U64 := ⟨fun _ => rfl⟩
instance : IntCell Usize := ⟨fun _ => rfl⟩
instance : IntCell I8 := ⟨fun _ => rfl⟩
instance : IntCell I16 := ⟨fun _ => rfl⟩
instance : IntCell I32 := ⟨fun _ => rfl⟩
instance : IntCell I64 := ⟨fun _ => rfl⟩
instance : IntCell Isize := ⟨fun _ => rfl⟩

/-- The wrap of the cell store is the wrap of the integer types. -/
theorem Val.wrap_eq (signed : Bool) (bits : Nat) (i : Int) :
    Val.wrap signed bits i = RInt.wrap signed bits i := rfl

/-! ## Compound types -/

variable {A B : Type}

instance [Cell A] [Cell B] : Cell (A × B) where
  enc x := .pair (Cell.enc x.1) (Cell.enc x.2)
  dec
    | .pair a b => do
      let x ← Cell.dec a
      let y ← Cell.dec b
      pure (x, y)
    | _ => none
  dec_enc x := by simp

instance [Cell A] : Cell (Option A) where
  enc
    | none => Val.ctor 0 []
    | some a => Val.ctor 1 [Cell.enc a]
  dec v :=
    match v.unctor with
    | some (0, []) => some none
    | some (1, [a]) => do
      let x ← Cell.dec a
      pure (some x)
    | _ => none
  dec_enc := by cell_dec_enc

instance [Cell A] [Cell B] : Cell (A ⊕ B) where
  enc
    | .inl a => Val.ctor 0 [Cell.enc a]
    | .inr b => Val.ctor 1 [Cell.enc b]
  dec v :=
    match v.unctor with
    | some (0, [a]) => do
      let x ← Cell.dec a
      pure (.inl x)
    | some (1, [b]) => do
      let y ← Cell.dec b
      pure (.inr y)
    | _ => none
  dec_enc := by cell_dec_enc

instance [Cell A] [Cell B] : Cell (core.result.Result A B) where
  enc
    | .Ok a => Val.ctor 0 [Cell.enc a]
    | .Err b => Val.ctor 1 [Cell.enc b]
  dec v :=
    match v.unctor with
    | some (0, [a]) => do
      let x ← Cell.dec a
      pure (.Ok x)
    | some (1, [b]) => do
      let y ← Cell.dec b
      pure (.Err y)
    | _ => none
  dec_enc := by cell_dec_enc

/-- A list of typed values: nested pairs of the encodings that end in `unit`. -/
def Cell.encList [Cell A] : List A → Val
  | [] => .unit
  | x :: xs => .pair (Cell.enc x) (encList xs)

/-- The list that `Cell.encList` encoded. -/
def Cell.decList [Cell A] : Val → Option (List A)
  | .unit => some []
  | .pair v vs => do
    let x ← Cell.dec v
    let xs ← decList vs
    pure (x :: xs)
  | .int _ => none

@[simp] theorem Cell.decList_encList [Cell A] (l : List A) :
    Cell.decList (Cell.encList l) = some l := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [encList, decList, ih]

instance [Cell A] : Cell (List A) where
  enc := Cell.encList
  dec := Cell.decList
  dec_enc := Cell.decList_encList

instance [Cell A] : Cell (Array A) where
  enc a := Cell.encList a.toList
  dec v := (Cell.decList v).map List.toArray
  dec_enc a := by simp

end Commonware
