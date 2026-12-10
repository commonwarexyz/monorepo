import Commonware.Core.WeakGen

/-!
# Generated litmus corpus: shape R

Every program of shape R, over the four modes, agrees under the view rules and RC11.
Core/WeakGen.lean defines the shape and says what `#guard` checks: a test run by the
interpreter at build time, not a proof.
-/

namespace Commonware.Weak.Gen

open Commonware.Weak.Litmus

#guard (modes.map fun m => (shapeR m).length) == [46656, 13520, 13520, 2048]
#guard modes.all fun m => (bad (sm [0, 0]) true (shapeR m)).isEmpty

end Commonware.Weak.Gen
