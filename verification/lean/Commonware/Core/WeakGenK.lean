import Commonware.Core.WeakGen

/-!
# Generated litmus corpus: the families checked by the kernel

Families K and W of Core/WeakGen.lean, each a theorem by `decide +kernel`.
-/

namespace Commonware.Weak.Gen

open Commonware.Weak.Litmus Commonware.Weak.RC11

-- Family K, weak mode: the view rules and RC11 agree on all 224 programs.
theorem famK_weak : (famK false).all (agree [some 0]) = true := by decide +kernel
-- Family K, SeqCst mode: all 45 programs.
theorem famK_sc : (famK true).all (agree [some 0]) = true := by decide +kernel
-- Family W: they agree under the SeqCst assumption.
theorem famW_agree : famW.all (agree (sm [0, 0])) = true := by decide +kernel
-- Without it they disagree exactly where task 1's read of y does not synchronize with task 0.
theorem famW_plain : famW.map (agree (sm [0, 0]) · (joint := false)) =
    [false, false, false, false, false, false, true, true] := by decide +kernel

end Commonware.Weak.Gen
