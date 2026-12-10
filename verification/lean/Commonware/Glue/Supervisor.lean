import Commonware.Runtime.Supervisor
import Commonware.Std.Opaque
import Commonware.Extracted.commonware_runtime.Decls

/-!
# The runtime model behind the extracted class `Supervisor`

The fixed journal calls `Supervisor::child` on its context: `Inner::init` with the label `meta`,
`Recovery::open` and `Recovery::complete_clear` with `blobs` (fixed.rs). At the model storage
the call is `Runtime.Storage.child`: the handle itself, after the checks of the label.

`name` and `with_attribute` have no model: the storage model keeps no label to report, and no
generated function calls them. Each is an uninterpreted value of its own (`Opaque.pick`).

"`child` returns a context for every label" is false for the runtime: a label that
`validate_label` refuses panics (`childEq_false`).
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

instance : commonware_runtime.Supervisor Storage where
  name := Commonware.Std.Opaque.pick "Supervisor::name is not modelled"
  child s label := s.child label
  with_attribute := Commonware.Std.Opaque.pick "Supervisor::with_attribute is not modelled"

/-- The class method at the model storage is `Runtime.Storage.child`. -/
@[simp, wp_simps] theorem supervisor_child (s : Storage) (label : String) :
    commonware_runtime.Supervisor.child s label = s.child label := rfl

/-- `Supervisor::child` at the model storage, for a label that `validate_label` accepts and
that does not start with the reserved prefix: the handle itself, with no effect. A fact about
the model: no panic, crash or divergence. -/
theorem child_accepted (s : Storage) {label : String} (h : labelOk label = true)
    (hp : reserved label = false) : commonware_runtime.Supervisor.child s label = pure s :=
  Storage.child_ok s h hp

/-- `Supervisor::child` does not return a context for every label: the empty label panics, as
`validate_label` asserts (deterministic.rs, `test_metrics_label_empty`). -/
theorem childEq_false :
    ¬ ∀ (ctx : Storage) (label : String),
        ∃ ctx', commonware_runtime.Supervisor.child ctx label = pure ctx' := by
  intro h
  obtain ⟨ctx', he⟩ := h ⟨⟩ ""
  rw [supervisor_child, Storage.child_refused _ (by decide)] at he
  have := congrArg (fun m : M Storage => m.tree 0) he
  simp at this

end Commonware.Glue
