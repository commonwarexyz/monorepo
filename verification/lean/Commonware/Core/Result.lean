import Commonware.Core.SorryGuard
/-!
# `core::result::Result` and `Commonware.Erased`
-/

namespace core.result

/-- Rust `Result<T, E>`. -/
inductive Result (T : Type u) (E : Type v) where
  | Ok (value : T) : Result T E
  | Err (error : E) : Result T E
  deriving DecidableEq, Repr

instance [Inhabited E] : Inhabited (Result T E) := ⟨.Err default⟩

end core.result

/--
The type of every erased value: tracing, metrics, async contexts.

It lives in the `Commonware` namespace because Lean core owns the root name `Erased`.
-/
structure Commonware.Erased where
  deriving DecidableEq, Repr, Inhabited
