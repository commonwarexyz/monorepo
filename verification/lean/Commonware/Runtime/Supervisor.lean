import Commonware.Core.Prelude
import Commonware.Runtime.Request

/-!
# `Supervisor::child` at the storage handle

`Supervisor::child` (runtime/src/lib.rs) makes a named child context: "This appends `label` to
the current metric prefix and creates a child in the supervision tree." Each runtime builds the
child from the fields of the parent (deterministic.rs, tokio/runtime.rs, iouring/runtime.rs):

```text
 runtime                                    model (Storage.child)
 Tree::child(&self.tree)                    erased: the storage model has no tasks
 name: child_label(&self.name, label)
   validate_label(label)                    a label not [a-zA-Z][a-zA-Z0-9_]*: panic
   assert !name.starts_with("runtime")      a label that starts with "runtime": one oracle
                                            answer, 0 panics, any other returns
 storage: self.storage.clone()              the same handle: storage state is in the world
 attributes, executor, network, execution   erased
```

What the model keeps of the contract. The child acts on the storage of its parent: every
runtime clones the storage of the parent into the child, and the model handle holds no state
of its own. The call issues no request and does not suspend (a synchronous function). A label
that `validate_label` refuses panics, as the runtime's tests `test_metrics_label_*` show
(deterministic.rs).

What it drops. The metric prefix and the attributes, which only metrics read (the extractor
erases metrics), the node of the supervision tree, whose only effect is to abort spawned tasks,
and the spawn configuration, which only a spawn reads.

The reserved prefix. `child_label` panics when the full name starts with `runtime`. A root
context has the empty prefix (`Label::root`, `String::new()`), and there the full name is the
label. Under any other context it is `prefix_label`, with a prefix that passed the same check,
and `runtime` holds no `_`, so it never starts with `runtime`. The handle does not record its
prefix: for a label that starts with `runtime` one oracle answer decides.
-/

namespace Commonware.Runtime

/-- The reserved metric prefix of the runtime (`METRICS_PREFIX`, telemetry/metrics/mod.rs). -/
def metricsPrefix : String := "runtime"

/-- The label starts with the reserved prefix (`name.starts_with(METRICS_PREFIX)` of
`child_label` under a root context, where the name is the label). -/
def reserved (label : String) : Bool := metricsPrefix.toList.isPrefixOf label.toList

/-- `validate_label` (telemetry/metrics/mod.rs) accepts the label: an ASCII letter, then only
ASCII letters, ASCII digits and `_`. -/
def labelOk (label : String) : Bool :=
  match label.toList with
  | c :: cs => c.isAlpha && cs.all fun c => c.isAlphanum || c == '_'
  | [] => false

/--
`Supervisor::child` at the storage handle: the handle itself, after the checks of
`child_label`. A label that `validate_label` refuses panics. A label with the reserved prefix
panics under a root context only, which the handle does not record: one oracle answer decides,
0 panics.
-/
def Storage.child (s : Storage) (label : String) : M Storage :=
  if labelOk label then
    if reserved label then do
      let n ← M.draw
      if n = 0 then M.panic else pure s
    else pure s
  else M.panic

/-- A label that `validate_label` accepts and that does not start with the reserved prefix:
the child is the handle itself, with no effect. A fact about the definition. -/
theorem Storage.child_ok (s : Storage) {label : String} (h : labelOk label = true)
    (hp : reserved label = false) : s.child label = pure s := by
  simp [Storage.child, h, hp]

/-- A label that `validate_label` refuses panics. A fact about the definition. -/
theorem Storage.child_refused (s : Storage) {label : String} (h : labelOk label = false) :
    s.child label = M.panic := by
  simp [Storage.child, h]

end Commonware.Runtime
