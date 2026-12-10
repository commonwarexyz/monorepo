import Commonware.Core.WeakGen

/-!
# Generated litmus corpus: shape T

Every program of shape T, over the four modes, agrees under the view rules and RC11.
Core/WeakGen.lean defines the shape and says what `#guard` checks: a test run by the
interpreter at build time, not a proof.
-/

namespace Commonware.Weak.Gen

open Commonware.Weak.Litmus

#guard (modes.map fun m => (shapeT m).length) == [6912, 2250, 2250, 512]
#guard modes.all fun m => (bad (sm [0, 0]) true (shapeT m)).isEmpty

end Commonware.Weak.Gen
