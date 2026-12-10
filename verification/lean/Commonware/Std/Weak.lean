import Commonware.Std.CoreTraits
import Commonware.Std.Alloc

/-!
# `Weak`

`alloc::sync::Weak<T>`: "a version of `Arc` that holds a non-owning reference to the managed
allocation." An `Arc` is its content in the model (Std/WriteBack.lean), so a weak pointer is the
content it was made from, or nothing when `Weak::new` made it.

`Weak::upgrade` "returns `None` if the inner value has since been dropped": its answer is a
function of the strong count (alloc/src/rcs/arc.rs:3435-3460). An `Arc` that is its content
has no count, so this file has no `upgrade`. An upgrade is a use that observes sharing: its
`Arc` must count its references (Std/Arc.lean), and an upgrade of this `Weak` does not build.

```text
 Rust                Lean
 Weak::new           <none>
 Arc::downgrade(&a)  <some a>
 Weak::upgrade(&w)   no model here: the counted Arc.Weak.upgrade of Std/Arc.lean
```

Dropping a weak pointer runs no destructor of its content: the content drops with its last
`Arc`.
-/

/-- `Weak<T, A>`: the content it points to, or none for a weak pointer from `Weak::new`. -/
structure alloc.rcs.arc.Weak (T : Type) (A : Type) where
  target : Option T

namespace alloc.rcs.arc

variable {T A : Type}

/-- `Weak::new`: "Constructs a new `Weak<T>`, without allocating any memory. Calling
`upgrade` on the return value always gives `None`." -/
def Weak_Global.new : M (Weak T alloc.alloc.Global) :=
  pure ⟨none⟩

theorem Weak_Global.new_eq : Weak_Global.new (T := T) = pure ⟨none⟩ := rfl

/-- `Arc::downgrade`: "Creates a new `Weak` pointer to this allocation." -/
def Arc.downgrade (this : T) : M (Weak T A) :=
  pure ⟨some this⟩

theorem Arc.downgrade_eq (this : T) : Arc.downgrade (A := A) this = pure ⟨some this⟩ := rfl

end alloc.rcs.arc

/-- `Default for Weak`: `Weak::new`. -/
instance alloc.rcs.arc.instDefaultWeak {T : Type} : core.default.Default (alloc.rcs.arc.Weak T alloc.alloc.Global) where
  default := alloc.rcs.arc.Weak_Global.new

/-- `Clone for Weak`: "Makes a clone of the `Weak` pointer that points to the same
allocation." -/
instance _root_.instCloneWeak {T A : Type} : core.clone.Clone (alloc.rcs.arc.Weak T A) := ⟨fun w => pure w⟩

/-- Dropping a weak pointer runs no destructor of its content. -/
instance _root_.instDestructWeak {T A : Type} : core.marker.Destruct (alloc.rcs.arc.Weak T A) := ⟨fun _ => pure ()⟩

instance {T A : Type} : Commonware.Std.QuietDrop (alloc.rcs.arc.Weak T A) := ⟨fun _ => rfl⟩

/-- A cell holds a weak pointer as the content it points to, if any. -/
instance {T A : Type} [Commonware.Cell T] : Commonware.Cell (alloc.rcs.arc.Weak T A) where
  enc w := Commonware.Cell.enc w.target
  dec v := (Commonware.Cell.dec (T := Option T) v).map fun t => ⟨t⟩
  dec_enc w := by cases w; simp
