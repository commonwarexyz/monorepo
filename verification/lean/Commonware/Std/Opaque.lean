import Commonware.Core.Prelude

/-!
# Uninterpreted values for generated instances

A generated instance of a hand-written class has no behaviour to offer for the methods of
the impl it stands for. Each such field is `Opaque.pick` with a tag of its own, so two
different methods are never provably equal and nothing can be proved about either.
-/

/-- One uninterpreted value per tag and type. -/
opaque Commonware.Std.Opaque.pick {α : Type} [Inhabited α] (tag : String) : α

/-- One uninterpreted type per tag: the default of a class field that holds the hidden result
type of a provided method, beside its default `Opaque.pick`. -/
opaque Commonware.Std.Opaque.Ty (tag : String) : Type
