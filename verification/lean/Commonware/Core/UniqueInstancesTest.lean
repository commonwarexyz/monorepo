import Commonware.Core.ExtractedGuard
import Commonware.Core.Cells

/-!
# The check that no two instances of a class of the models meet one goal

`#check_unique_instances` (Core/ExtractedGuard.lean) with two instances of `Commonware.Cell` at
one type. Lean's search would take one of them by the order of the imports, and the check
fails. The instances are local to a section, so no importer sees them. Core/LibraryChecks.lean
runs the check on the whole library.
-/

namespace Commonware.Core.UniqueInstancesTest

/-- A type that a cell holds as the unit value. -/
structure Probe where

section

local instance first : Commonware.Cell Probe := ⟨fun _ => .unit, fun _ => some ⟨⟩, fun _ => rfl⟩

local instance second : Commonware.Cell Probe := ⟨fun _ => .unit, fun _ => some ⟨⟩, fun _ => rfl⟩

/--
error: instances of a class that Lean's search fills in generated files meet one goal, so the
order of the imports would choose between them: [Commonware.Core.UniqueInstancesTest.first and
Commonware.Core.UniqueInstancesTest.second]
-/
#guard_msgs (whitespace := lax) in
#check_unique_instances

end

#guard_msgs (drop info) in
#check_unique_instances

end Commonware.Core.UniqueInstancesTest
