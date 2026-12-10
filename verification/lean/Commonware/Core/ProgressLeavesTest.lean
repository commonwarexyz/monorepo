import Commonware.Std.Handle
import Commonware.Core.ProgressLeaves

/-!
# Tests of `#check_progress_leaves`

Over the modules this file imports, the one definition of the models that writes a yield is the
budget check of a tokio receiver (`Handle.coopYield`), and the models that reach it are the
completion of `Handle::ready` (`Handle.readyFut`) and `Handle::ready` itself, two calls away.
The check reads this file too, as a module of Core: a wrapper of `M.yield` written in Core and
the models that reach it at any depth are found. A list without them, and a list that names a
definition that is none, both fail.
-/

namespace Commonware.Core.ProgressLeavesTest

/-- A wrapper of the yield, as a definition of Core could write it. -/
def hiddenYield : M Unit := M.yield

/-- A model that calls the wrapper. -/
def viaHidden : M Unit := hiddenYield

/-- A model that reaches the wrapper two calls away. -/
def viaHidden2 : M Unit := viaHidden

end Commonware.Core.ProgressLeavesTest

/--
error: Commonware.Core.ProgressLeavesTest.hiddenYield writes a yield or is a model that reaches
one, where the run goes on without a wake from outside the task: name it in
#check_progress_leaves, and say on the trust page what wakes the task in Rust
---
error: Commonware.Core.ProgressLeavesTest.viaHidden writes a yield or is a model that reaches
one, where the run goes on without a wake from outside the task: name it in
#check_progress_leaves, and say on the trust page what wakes the task in Rust
---
error: Commonware.Core.ProgressLeavesTest.viaHidden2 writes a yield or is a model that reaches
one, where the run goes on without a wake from outside the task: name it in
#check_progress_leaves, and say on the trust page what wakes the task in Rust
---
error: commonware_runtime.utils.handle.Handle.coopYield writes a yield or is a model that reaches
one, where the run goes on without a wake from outside the task: name it in
#check_progress_leaves, and say on the trust page what wakes the task in Rust
---
error: commonware_runtime.utils.handle.Handle.ready writes a yield or is a model that reaches one,
where the run goes on without a wake from outside the task: name it in #check_progress_leaves,
and say on the trust page what wakes the task in Rust
---
error: commonware_runtime.utils.handle.Handle.readyFut writes a yield or is a model that reaches
one, where the run goes on without a wake from outside the task: name it in
#check_progress_leaves, and say on the trust page what wakes the task in Rust
-/
#guard_msgs (error, drop info, whitespace := lax) in
#check_progress_leaves

/--
error: commonware_runtime.utils.handle.Handle.await is listed in #check_progress_leaves, but it
neither writes a yield nor is a model that reaches one
-/
#guard_msgs (error, drop info, whitespace := lax) in
#check_progress_leaves Commonware.Core.ProgressLeavesTest.hiddenYield
  Commonware.Core.ProgressLeavesTest.viaHidden Commonware.Core.ProgressLeavesTest.viaHidden2
  commonware_runtime.utils.handle.Handle.coopYield commonware_runtime.utils.handle.Handle.ready
  commonware_runtime.utils.handle.Handle.readyFut commonware_runtime.utils.handle.Handle.await
