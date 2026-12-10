import Commonware.Core.WeakRC11

/-!
# The RC11 check on the count protocols

The programs of the corpus that model the count of runtime/src/iobuf/owner.rs and its drop
protocol, compared with RC11 as in Core/WeakRC11.lean. A separate module so that the two
halves of the check build in parallel. Evidence for the view rules, not a proof.
-/

namespace Commonware.Weak.RC11

open Commonware.Weak Commonware.Weak.Litmus Instr Commonware.Weak.Ord

theorem agree_drop2 : agree (sm [2]) (drop2 false) 1 = true := by decide +kernel
theorem agree_drop2_fence : agree (sm [2]) (drop2 true) 1 = true := by decide +kernel
set_option maxRecDepth 100000 in
theorem agree_ownerDrop : agree (sm [2]) (ownerDrop acq true) 1 = true := by decide +kernel
theorem agree_ownerDrop_nofence : agree (sm [2]) (ownerDrop acq false) 1 = true := by
  decide +kernel
set_option maxRecDepth 100000 in
theorem agree_ownerDrop_rlx : agree (sm [2]) (ownerDrop rlx true) 1 = true := by decide +kernel
theorem agree_O3 : agree (sm [3])
    [[load 0 acq 0, whenEq 0 1 (write 0)], [read 0, fsub 0 1 rel 0], [read 0, fsub 0 1 rel 0]]
    1 = true := by decide +kernel
theorem agree_O4 : agree (sm [2]) (cloneDrops true) 1 = true := by decide +kernel
theorem agree_O5 : agree (sm [2]) (cloneDrops false) 1 = true := by decide +kernel

end Commonware.Weak.RC11
