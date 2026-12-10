import Commonware.Std.Adapters
import Commonware.Core.ExtractedGuard

/-!
# The check of the destructors in the hand models

`#check_model_drops` (Core/ExtractedGuard.lean) on definitions shaped like hand models. A model
that drops a value of a type its caller chooses, without taking its destructor as a binder,
gets the fallback destructor from Lean's search, and the check fails on it. Core/LibraryChecks.lean
runs the check on the hand models themselves.
-/

namespace Commonware.Core.ModelDropsTest

open Commonware core.iter.traits.iterator

/-- Drops its argument without taking its destructor. -/
def dropsUnbound {T : Type} (x : T) : M Unit := core.mem.drop_glue x

/--
error: the model dropsUnbound drops a value of T, a type its caller chooses, with the fallback
destructor. Take that destructor as a binder [core.marker.Destruct ..]: the extractor reads it
and binds it at each call
-/
#guard_msgs (whitespace := lax) in
#check_model_drops dropsUnbound

/-- The items of an iterator for `Extend::extend`, as the low instance of `IntoItems` in
Std/Adapters.lean hands them, but without the destructor of the iterator, which
`Iter.forEachStep` drops when it ends. -/
@[instance_reducible] def intoItemsUnbound {I T : Type} [Iterator I]
    [Commonware.Std.TypeEq (Iterator.Item I) T] : Commonware.Std.IntoItems I T where
  items it s f := rustLoop (Commonware.Std.Iter.forEachStep f) (s, it)

/--
error: the model intoItemsUnbound drops a value of I, a type its caller chooses, with the fallback
destructor. Take that destructor as a binder [core.marker.Destruct ..]: the extractor reads it
and binds it at each call
-/
#guard_msgs (whitespace := lax) in
#check_model_drops intoItemsUnbound

/-- Drops its argument with the destructor its caller gives. -/
def dropsBound {T : Type} [core.marker.Destruct T] (x : T) : M Unit := core.mem.drop_glue x

/-- A type without a destructor of its own. -/
structure Fixed where
  n : Nat

/-- Drops a value of a type it fixes. The fallback states that its drop is unknown. -/
def dropsFixed (x : Fixed) : M Unit := core.mem.drop_glue x

/-- Drops its argument with an uninterpreted drop that no call binds. -/
def dropsUnknown {T : Type} (x : T) : M Unit := Commonware.Std.unknown_drop x

/--
error: the model dropsUnknown drops a value of T, a type its caller chooses, with
Commonware.Std.unknown_drop, an uninterpreted drop. Take that destructor as a binder
[core.marker.Destruct ..]: the extractor reads it and binds it at each call
-/
#guard_msgs (whitespace := lax) in
#check_model_drops dropsUnknown

/-- Drops its argument with a destructor that runs nothing. -/
def dropsNone {T : Type} (x : T) : M Unit := @core.mem.drop_glue T core.marker.Destruct.none x

/--
error: the model dropsNone drops a value of T, a type its caller chooses, with
core.marker.Destruct.none, which runs nothing. Take that destructor as a binder
[core.marker.Destruct ..]: the extractor reads it and binds it at each call
-/
#guard_msgs (whitespace := lax) in
#check_model_drops dropsNone

/-- A wrapper whose drop the model does not know. -/
structure Opaque (T : Type) where
  val : T

/-- States that the drop of a wrapper is unknown: a call binds this instance by name. -/
instance instDestructOpaque {T : Type} : core.marker.Destruct (Opaque T) :=
  ⟨Commonware.Std.unknown_drop⟩

#guard_msgs in
#check_model_drops dropsBound dropsFixed instDestructOpaque

-- A gap listed after `except` that the check does not find fails.
/--
error: dropsBound is listed after except, but the check finds no drop in it to excuse
-/
#guard_msgs (whitespace := lax) in
#check_model_drops dropsBound except dropsBound

end Commonware.Core.ModelDropsTest
