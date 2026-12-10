import Commonware.Extracted.commonware_utils.Funs

/-!
# Tests of the positional check

The linter of Core/PositionalCheck.lean runs on this module as on every other one. Each test
below writes a positional application of the generated function `Bounded.Iterator.next`, whose
instance arguments `@` passes by position, and `#guard_msgs` fails the build unless
the linter refuses it with the message shown. The last test names the argument instead, which
the linter accepts. A test is an `example`, which adds no declaration.
-/

namespace Commonware.PositionalCheck.Test

open commonware_utils.futures.try_join_all

-- The full name.
/--
error: positional application of the generated function
commonware_utils.futures.try_join_all.Bounded.Iterator.next: @ passes its implicit and instance
arguments by position. State the instance with letI or name the argument, as in (inst := x)
-/
#guard_msgs (whitespace := lax) in
example (I : Type) [inst : core.iter.traits.iterator.Iterator I]
    [d : core.marker.Destruct (core.iter.traits.iterator.Iterator.Item I)] (s : Bounded I) :=
  @commonware_utils.futures.try_join_all.Bounded.Iterator.next I inst d s

-- A name of one part after open, which a scan of the text cannot resolve.
/--
error: positional application of the generated function
commonware_utils.futures.try_join_all.Bounded.Iterator.next: @ passes its implicit and instance
arguments by position. State the instance with letI or name the argument, as in (inst := x)
-/
#guard_msgs (whitespace := lax) in
example (I : Type) [inst : core.iter.traits.iterator.Iterator I]
    [d : core.marker.Destruct (core.iter.traits.iterator.Iterator.Item I)] (s : Bounded I) :=
  @Bounded.Iterator.next I inst d s

-- Inside a tactic block.
/--
error: positional application of the generated function
commonware_utils.futures.try_join_all.Bounded.Iterator.next: @ passes its implicit and instance
arguments by position. State the instance with letI or name the argument, as in (inst := x)
-/
#guard_msgs (whitespace := lax) in
example (I : Type) [inst : core.iter.traits.iterator.Iterator I]
    [d : core.marker.Destruct (core.iter.traits.iterator.Iterator.Item I)] (s : Bounded I) :
    M (Option (core.iter.traits.iterator.Iterator.Item I) × Bounded I) := by
  exact @Bounded.Iterator.next I inst d s []

-- A macro whose expansion is the positional application: the use is refused, the quotation is
-- not elaborated.
local macro "positional" i:term:max inst:term:max d:term:max s:term:max : term =>
  `(@commonware_utils.futures.try_join_all.Bounded.Iterator.next $i $inst $d $s)

/--
error: positional application of the generated function
commonware_utils.futures.try_join_all.Bounded.Iterator.next: @ passes its implicit and instance
arguments by position. State the instance with letI or name the argument, as in (inst := x)
-/
#guard_msgs (whitespace := lax) in
example (I : Type) [inst : core.iter.traits.iterator.Iterator I]
    [d : core.marker.Destruct (core.iter.traits.iterator.Iterator.Item I)] (s : Bounded I) :=
  positional I inst d s

-- A named argument passes.
#guard_msgs in
example (I : Type) [inst : core.iter.traits.iterator.Iterator I]
    [d : core.marker.Destruct (core.iter.traits.iterator.Iterator.Item I)] (s : Bounded I) :=
  Bounded.Iterator.next (I := I) s

end Commonware.PositionalCheck.Test
