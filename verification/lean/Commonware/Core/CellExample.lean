import Commonware.Core.Cells

/-!
# The `Cell` instance of an extracted type

The extractor emits one instance for every data type listed under `cells` in `targets.toml`
that a lock or an atomic holds. The pattern is the same for a structure and an enum:

```text
 enc   constructor number i with fields f1 .. fn   ->   Val.ctor i [Cell.enc f1, .., Cell.enc fn]
 dec   match v.unctor with
       | some (i, [a1, .., an]) => decode each field in order, then apply constructor i
       | _ => none
 law   dec_enc := by cell_dec_enc
```

- Constructors are numbered from 0 in declaration order. A structure has the one constructor 0.
- Fields are encoded in declaration order, each with the instance of its type. A type
  parameter `T` of the data type becomes an instance argument `[Cell T]`.
- Every field type needs an instance. A field that holds a future or a closure has none, so
  the instance does not elaborate. The extractor reports such a type as a hard error.
- A type that contains itself needs a recursive encoder and decoder, which this pattern does
  not give.

The two types below are stand-ins for extracted ones.
-/

namespace Commonware.CellExample

/-- A structure with three fields, one of them generic. -/
structure Window (T : Type) where
  start : U64
  len : Usize
  items : Array T

instance {T : Type} [Cell T] : Cell (Window T) where
  enc
    | ⟨start, len, items⟩ => Val.ctor 0 [Cell.enc start, Cell.enc len, Cell.enc items]
  dec v :=
    match v.unctor with
    | some (0, [a0, a1, a2]) => do
      let start ← Cell.dec a0
      let len ← Cell.dec a1
      let items ← Cell.dec a2
      pure ⟨start, len, items⟩
    | _ => none
  dec_enc := by cell_dec_enc

/-- An enum with a constant constructor, one with two fields and one with a nested type. -/
inductive Phase where
  | Idle
  | Busy (job : U64) (tries : U8)
  | Done (result : core.result.Result U32 Bool)

instance : Cell Phase where
  enc
    | .Idle => Val.ctor 0 []
    | .Busy job tries => Val.ctor 1 [Cell.enc job, Cell.enc tries]
    | .Done result => Val.ctor 2 [Cell.enc result]
  dec v :=
    match v.unctor with
    | some (0, []) => some .Idle
    | some (1, [a0, a1]) => do
      let job ← Cell.dec a0
      let tries ← Cell.dec a1
      pure (.Busy job tries)
    | some (2, [a0]) => do
      let result ← Cell.dec a0
      pure (.Done result)
    | _ => none
  dec_enc := by cell_dec_enc

/-- A cell can hold a structure that holds an enum: instances compose. -/
example : Cell (Window Phase × Option Phase) := inferInstance

/-- The round trip on a concrete value, by evaluation. -/
example : (Cell.dec (Cell.enc (Phase.Busy 7 2)) : Option Phase).isSome = true := by decide

end Commonware.CellExample
