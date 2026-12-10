import Commonware.Core.Scalars

/-!
# Named integer operations

For every integer type `T` of `Scalars.lean` this file defines

```text
 T.add T.sub T.mul T.div T.rem T.neg   : checked, in M, panic on overflow or zero divisor
 T.shl T.shr                           : checked shift by any integer type, in M
 T.and T.or T.xor T.not                : bitwise, pure
 T.eq T.ne T.lt T.le T.gt T.ge T.cmp   : comparisons, pure
 T.toU8 .. T.toIsize                   : Rust `as` casts, pure and truncating
 Bool.toU8 .. Bool.toIsize             : `bool as T`
```

All of them are reducible wrappers of the generic `Commonware.RInt` operations, so one set of
lemmas serves every type.
-/

open Lean in
/-- The names of the integer types. -/
private def Commonware.intTypeNames : List Name :=
  [`U8, `U16, `U32, `U64, `Usize, `I8, `I16, `I32, `I64, `Isize]

open Lean in
local macro "rint_ops " T:ident : command => do
  let n := T.getId
  let mk (s : String) := mkIdent (n ++ Name.mkSimple s)
  let mut cmds : Array (TSyntax `command) := #[]
  cmds := cmds.push (← `(abbrev $(mk "add") (x y : $T) : M $T := Commonware.RInt.add x y))
  cmds := cmds.push (← `(abbrev $(mk "sub") (x y : $T) : M $T := Commonware.RInt.sub x y))
  cmds := cmds.push (← `(abbrev $(mk "mul") (x y : $T) : M $T := Commonware.RInt.mul x y))
  cmds := cmds.push (← `(abbrev $(mk "div") (x y : $T) : M $T := Commonware.RInt.div x y))
  cmds := cmds.push (← `(abbrev $(mk "rem") (x y : $T) : M $T := Commonware.RInt.rem x y))
  cmds := cmds.push (← `(abbrev $(mk "neg") (x : $T) : M $T := Commonware.RInt.neg x))
  cmds := cmds.push (← `(abbrev $(mk "shl") {S : Type} [Commonware.RInt S] (x : $T) (s : S) :
    M $T := Commonware.RInt.shl x s))
  cmds := cmds.push (← `(abbrev $(mk "shr") {S : Type} [Commonware.RInt S] (x : $T) (s : S) :
    M $T := Commonware.RInt.shr x s))
  cmds := cmds.push (← `(abbrev $(mk "and") (x y : $T) : $T := x &&& y))
  cmds := cmds.push (← `(abbrev $(mk "or") (x y : $T) : $T := x ||| y))
  cmds := cmds.push (← `(abbrev $(mk "xor") (x y : $T) : $T := x ^^^ y))
  cmds := cmds.push (← `(abbrev $(mk "not") (x : $T) : $T := ~~~x))
  cmds := cmds.push (← `(abbrev $(mk "eq") (x y : $T) : Bool := Commonware.RInt.eq x y))
  cmds := cmds.push (← `(abbrev $(mk "ne") (x y : $T) : Bool := Commonware.RInt.ne x y))
  cmds := cmds.push (← `(abbrev $(mk "lt") (x y : $T) : Bool := Commonware.RInt.lt x y))
  cmds := cmds.push (← `(abbrev $(mk "le") (x y : $T) : Bool := Commonware.RInt.le x y))
  cmds := cmds.push (← `(abbrev $(mk "gt") (x y : $T) : Bool := Commonware.RInt.gt x y))
  cmds := cmds.push (← `(abbrev $(mk "ge") (x y : $T) : Bool := Commonware.RInt.ge x y))
  cmds := cmds.push (← `(abbrev $(mk "cmp") (x y : $T) : Ordering := Commonware.RInt.cmp x y))
  for u in Commonware.intTypeNames do
    let U := mkIdent u
    let cast := mkIdent (n ++ Name.mkSimple s!"to{u}")
    cmds := cmds.push (← `(abbrev $cast (x : $T) : $U := Commonware.RInt.cast x))
  let ofBool := mkIdent (`Bool ++ Name.mkSimple s!"to{n}")
  cmds := cmds.push (← `(abbrev $ofBool (b : Bool) : $T :=
    Commonware.RInt.ofInt (if b then 1 else 0)))
  return ⟨mkNullNode cmds⟩

rint_ops U8
rint_ops U16
rint_ops U32
rint_ops U64
rint_ops Usize
rint_ops I8
rint_ops I16
rint_ops I32
rint_ops I64
rint_ops Isize
