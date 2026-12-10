import Commonware.Std.ModelShapes
import Commonware.Std.FnState
import Commonware.Std.CoreOps

/-!
# `#check_model_shapes` refuses the shapes it names

Definitions shaped like hand models, each read by `#check_model_shapes` (Std/ModelShapes.lean):

```text
 definition       shape                                               check
 dropTwoSeq       a destructor that drops two parts one after another  refused
 dropTwoParts     the same parts under M.dropParts                     passes
 dropListAll      a destructor that drops a list with Std.dropAll      refused
 callThenDrop     owns x, calls a function parameter, then drops x     refused
 callUnwinding    the same call under M.unwinding [drop x]             passes
 boundThenDrop    owns a range, reads its start bound, then drops it   refused
 panicOwning      owns x and panics                                    refused
 runBare          owns a callable and runs it outside its drop         refused
 noOwner          owns nothing with a destructor                       not read
 viaHelper        owns x, hands g to a helper that calls it            refused
 dropListLoop     a destructor that drops a list with List.forM        refused
 dropBothHelper   a helper that drops two values one after the other   refused
 letPanic         owns x, a panic bound by let before the drop         refused
 aliasMethod      owns r, calls its bound through a local instance     refused
```
-/

namespace Commonware.Std.ModelShapesTest

/-- A value with two parts. -/
structure Two (A B : Type) where
  a : A
  b : B

/-- Drops the parts one after the other. -/
@[reducible] def dropTwoSeq {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] :
    core.marker.Destruct (Two A B) :=
  ⟨fun t => do core.mem.drop_glue t.a; core.mem.drop_glue t.b⟩

/-- Drops the parts as drop glue does. -/
@[reducible] def dropTwoParts {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] :
    core.marker.Destruct (Two A B) :=
  ⟨fun t => M.dropParts [core.mem.drop_glue t.a, core.mem.drop_glue t.b]⟩

/-- Drops a list with the loop that stops at a panic. -/
@[reducible] def dropListAll {T : Type} [core.marker.Destruct T] :
    core.marker.Destruct (List T) :=
  ⟨fun l => Commonware.Std.dropAll l⟩

/-- Calls a function parameter while it owns `x`. -/
def callThenDrop {T : Type} [core.marker.Destruct T] (x : T) (g : Unit → M Unit) : M Unit := do
  g ()
  core.mem.drop_glue x

/-- The same call under the drop of `x`. -/
def callUnwinding {T : Type} [core.marker.Destruct T] (x : T) (g : Unit → M Unit) : M Unit := do
  M.unwinding [core.mem.drop_glue x] (g ())
  core.mem.drop_glue x

/-- Reads the start bound of a range it owns. -/
def boundThenDrop {R : Type} [core.ops.range.RangeBounds R Usize] [core.marker.Destruct R]
    (r : R) : M (core.ops.range.Bound Usize) := do
  let b ← core.ops.range.RangeBounds.start_bound r
  core.mem.drop_glue r
  pure b

/-- Panics while it owns `x`. -/
def panicOwning {T : Type} [core.marker.Destruct T] (x : T) (stop : Bool) : M Unit :=
  if stop then M.panic else core.mem.drop_glue x

/-- Runs a callable with state outside its drop. -/
def runBare {S : Type} (f : Commonware.Std.FnSt S (S → U32 → M (U32 × S))) : M U32 := do
  let (r, f) ← Commonware.Std.FnSt.run f 1
  f.dropNow
  pure r

/-- Owns nothing with a destructor. -/
def noOwner (g : Unit → M Unit) : M Unit := g ()

/-- Calls its argument, owning nothing. -/
def callIt (g : Unit → M Unit) : M Unit := g ()

/-- Owns `x` and hands `g` to a helper that calls it. -/
def viaHelper {T : Type} [core.marker.Destruct T] (x : T) (g : Unit → M Unit) : M Unit := do
  callIt g
  core.mem.drop_glue x

/-- Drops a list with `List.forM`, which stops at the first panic. -/
@[reducible] def dropListLoop {T : Type} [core.marker.Destruct T] :
    core.marker.Destruct (List T) :=
  ⟨fun l => l.forM core.mem.drop_glue⟩

/-- Drops two values one after the other. -/
def dropBothHelper {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] (a : A)
    (b : B) : M Unit := do
  core.mem.drop_glue a
  core.mem.drop_glue b

/-- Owns `x` and runs a panic bound by `let` before its drop. -/
def letPanic {T : Type} [core.marker.Destruct T] (x : T) (stop : Bool) : M Unit :=
  let p : M Unit := if stop then M.panic else pure ()
  do p; core.mem.drop_glue x

/-- Owns `r` and calls its bound through a local name of the instance. -/
def aliasMethod {R : Type} [i : core.ops.range.RangeBounds R Usize] [core.marker.Destruct R]
    (r : R) : M Unit := do
  let j := i
  let _ ← @core.ops.range.RangeBounds.start_bound R Usize j r
  core.mem.drop_glue r

end Commonware.Std.ModelShapesTest

open Commonware.Std.ModelShapesTest

/-- error: dropTwoSeq drops parts one after the other outside M.dropParts: after the drop of one
part panics, Rust still drops the later parts -/
#guard_msgs (whitespace := lax) in
#check_model_shapes dropTwoSeq

#guard_msgs in
#check_model_shapes dropTwoParts

/-- error: dropListAll drops elements with Commonware.Std.dropAll, which stops at the first panic -/
#guard_msgs (whitespace := lax) in
#check_model_shapes dropListAll

/-- error: callThenDrop owns [x] and runs a call of a function parameter outside M.unwinding: a
panic there skips the drops that Rust runs while the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes callThenDrop

#guard_msgs in
#check_model_shapes callUnwinding

/-- error: boundThenDrop owns [r] and runs a call of the caller's
core.ops.range.RangeBounds.start_bound outside M.unwinding: a panic there skips the drops that
Rust runs while the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes boundThenDrop

/-- error: panicOwning owns [x] and runs a panic outside M.unwinding: a panic there skips the
drops that Rust runs while the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes panicOwning

/-- error: runBare owns [f] and runs a call of a callable (Commonware.Std.FnSt.run) outside
M.unwinding: a panic there skips the drops that Rust runs while the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes runBare

#guard_msgs in
#check_model_shapes noOwner

/-- error: callUnwinding is listed after except, but it breaks no rule -/
#guard_msgs (whitespace := lax) in
#check_model_shapes callUnwinding except callUnwinding

/-- error: viaHelper owns [x] and runs a call of Commonware.Std.ModelShapesTest.callIt that is
handed the caller's code outside M.unwinding: a panic there skips the drops that Rust runs while
the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes viaHelper

/-- error: dropListLoop drops elements in a loop outside M.dropParts, which stops at the first
panic -/
#guard_msgs (whitespace := lax) in
#check_model_shapes dropListLoop

/-- error: dropBothHelper owns [a, b] and runs a drop that another drop follows outside
M.unwinding: a panic there skips the drops that Rust runs while the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes dropBothHelper

/-- error: letPanic owns [x] and runs a panic outside M.unwinding: a panic there skips the drops
that Rust runs while the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes letPanic

/-- error: aliasMethod owns [r] and runs a call of the caller's
core.ops.range.RangeBounds.start_bound outside M.unwinding: a panic there skips the drops that
Rust runs while the panic unwinds -/
#guard_msgs (whitespace := lax) in
#check_model_shapes aliasMethod
