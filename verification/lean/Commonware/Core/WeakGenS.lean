import Commonware.Core.WeakGen

/-!
# Generated litmus corpus: shape S

Every program of shape S, over the four modes, agrees under the view rules and RC11.
Core/WeakGen.lean defines the shape and says what `#guard` checks: a test run by the
interpreter at build time, not a proof.
-/

namespace Commonware.Weak.Gen

open Commonware.Weak.Litmus

#guard (modes.map fun m => (shapeS m).length) == [20736, 10000, 10000, 4096]
#guard modes.all fun m => (bad (sm [0, 0]) true (shapeS m)).isEmpty

end Commonware.Weak.Gen
