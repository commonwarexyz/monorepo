import Commonware.Core.SorryGuard

/-!
A module with a `sorry`, outside the library (lakefile.toml globs only Commonware/). The guard
of Core/SorryGuard.lean rejects it: `lake env lean tests/SorryGuardNegative.lean` fails with
an error for each of the two declarations below.
-/

namespace Commonware.SorryGuardNegative

theorem middle : 1 = 2 := sorry

def value : Nat := 1

theorem last : 2 = 3 := by sorry

end Commonware.SorryGuardNegative
