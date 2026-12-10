import Commonware.Core.SorryGuard
import Commonware.Std.CoreTraits

/-!
# Terms for rustc's builtin impls

rustc proves some trait goals by impls that the compiler provides and no crate writes.
Generated code names the term of each one it uses (extractor/src/builtin.rs):

```text
 builtin impl                                  term          what it does
 Clone for (A, B)                              cloneProd     clones A, then B
 Clone for a closure whose captured values     cloneCopy     returns the value
 are all Copy, a fn item, a fn pointer
```

They are definitions, not instances, so Lean's search never takes one: a closure that is
not Copy has a Lean function type too, and its clone clones what it captures.
-/

namespace Commonware.Core.Builtin

/-- `Clone for (A, B)`: rustc's clone of a pair clones the first part, then the second. -/
@[reducible] def cloneProd {A B : Type} [core.clone.Clone A] [core.clone.Clone B] :
    core.clone.Clone (A × B) :=
  ⟨fun p => do
    let a ← core.clone.Clone.clone p.1
    let b ← core.clone.Clone.clone p.2
    pure (a, b)⟩

/-- `Clone` for a closure whose captured values are all `Copy`, a fn item or a fn pointer:
the value is `Copy`, and rustc's clone of it is a copy. -/
@[reducible] def cloneCopy {F : Type} : core.clone.Clone F := ⟨fun f => pure f⟩

end Commonware.Core.Builtin
