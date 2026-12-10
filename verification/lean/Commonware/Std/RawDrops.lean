import Commonware.Core.RawPtr
import Commonware.Std.CoreOps
import Commonware.Std.Formatter

/-!
# Destructors and Debug of the raw-memory types of core

`core::alloc::LayoutError` (library/core/src/alloc/layout.rs:610-612):

```text
 #[non_exhaustive]
 #[derive(Clone, PartialEq, Eq, Debug)]
 pub struct LayoutError;
```

A unit struct without fields and without a `Drop` impl, so dropping one runs no code. Generated
code drops it as the `Err` payload of `Result::ok` (`Layout::from_size_align(..).ok()`). Its
derived `Debug` writes its name: `Formatter::write_str(f, "LayoutError")`, as rustc expands the
derive of a unit struct. `Result::expect` of a layout error runs it in the panic hook, then
drops the error.
-/

/-- Dropping a `LayoutError` runs no code. -/
instance _root_.instDestructLayoutError : core.marker.Destruct Commonware.Raw.LayoutError := ⟨fun _ => pure ()⟩

theorem Commonware.Raw.LayoutError.drop_glue_eq (e : Commonware.Raw.LayoutError) :
    core.mem.drop_glue e = pure () := rfl

/-- Instance resolution picks the instance above, not the opaque fallback destructor. -/
example : (inferInstance : core.marker.Destruct Commonware.Raw.LayoutError).drop_glue =
    fun _ => pure () := rfl

/-- `Result::ok` of a layout error is `None` with no other effect. -/
theorem Commonware.Raw.LayoutError.ok_err {T : Type} (e : Commonware.Raw.LayoutError) :
    core.result.Result.ok (T := T) (.Err e) = pure none := by
  simp [core.result.Result.ok, Commonware.Raw.LayoutError.drop_glue_eq]

/-- The derived `Debug` of `LayoutError`, a unit struct: one `write_str` of its name. Its laws
are in Std/FormatterLaws.lean. -/
instance core.fmt.instDebugLayoutError : core.fmt.Debug Commonware.Raw.LayoutError :=
  ⟨fun _ f => f.write_str "LayoutError"⟩
