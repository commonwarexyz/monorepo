import Commonware.Std.HandleDrop
import Commonware.Core.BothLaws

/-!
# Tests: a value with a drop model held across an await is dropped once

The extractor emits `M.onDrop` at the start of an async body that owes a drop, and
`M.withDrop` at each await where the future holds a value whose drop has a model
(extractor/src/drops.rs `owed_at`). `holder` has the shape it emits for an async body that
captures a handle, holds it across one await and drops it at its end (the extractor test
pos_guard_capture checks that shape for a lock guard). The future of the handle owes the event
`ev` until its first poll, so each run of the drop of the handle is one `ev` in the trace.

```text
 holder (owing ev)                         trace          theorem
 runs to its end                           yield, ev      holder_completes
 dropped while it waits at its await       ev             holder_dropped_waiting
 dropped before its first poll             ev             holder_dropped_unpolled
```
-/

namespace Commonware.Std.HandleDropTests

open Commonware commonware_runtime.utils.handle

/-- A handle whose future owes the event `ev` until its first poll. -/
def owing (ev : Event) : Handle Unit := ⟨M.onDrop (M.emit ev) (pure (.Ok ()))⟩

/-- The emitted shape of `async move { pause().await; drop(h) }` with `h` captured. -/
def holder (h : Handle Unit) : Future Unit := do
  M.onDrop (Handle.drop h) (pure ())
  let _ ← M.withDrop (Handle.drop h) (Future.await M.yield)
  Handle.drop h

/-- Run to its end, the future drops the handle once, at its own drop. -/
theorem holder_completes (ev : Event) (n : Nat) :
    (holder (owing ev)).erase.tree n = .op .yield fun _ => .op (.emit ev) fun _ => .ret () :=
  rfl

/-- Dropped while it waits at its await, the future drops the handle once. -/
theorem holder_dropped_waiting (ev : Event) (n : Nat) :
    (M.cancel ((holder (owing ev)).after [⟨.yield, ()⟩])).tree n =
      .op (.emit ev) fun _ => .ret () :=
  rfl

/-- Dropped before its first poll, the future drops what it captured: the handle, once. -/
theorem holder_dropped_unpolled (ev : Event) (n : Nat) :
    (M.cancel (holder (owing ev))).tree n = .op (.emit ev) fun _ => .ret () :=
  rfl

/-- A handle inside a value drops through the same model. -/
theorem drop_glue_handle (h : Handle Unit) : core.mem.drop_glue h = Handle.drop h := rfl

end Commonware.Std.HandleDropTests
