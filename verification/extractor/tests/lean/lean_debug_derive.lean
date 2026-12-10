-- The texts that format!("{:?}") gives in the Rust program, from the generated derived impls
-- and the formatter's models.

/-- The text a generated function returns, if it returns. -/
def lean_debug_derive.text (m : M alloc.string.String) : Option String :=
  match m.run 100 (World.init []) with
  | .ok s _ => some s
  | _ => none

example : lean_debug_derive.text lean_debug_derive.f = some "Marker" := by rfl
example : lean_debug_derive.text (lean_debug_derive.tup ⟨⟨7⟩, "x\"y"⟩) =
    some "Tup(7, \"x\\\"y\")" := by rfl
example : lean_debug_derive.text (lean_debug_derive.named ⟨⟨12⟩, some ⟨3⟩⟩) =
    some "Named { a: 12, b: Some(3) }" := by rfl
example : lean_debug_derive.text (lean_debug_derive.named ⟨⟨0⟩, none⟩) =
    some "Named { a: 0, b: None }" := by rfl
example : lean_debug_derive.text (lean_debug_derive.e .A) = some "A" := by rfl
example : lean_debug_derive.text (lean_debug_derive.e (.B ⟨5⟩)) = some "B(5)" := by rfl
example : lean_debug_derive.text (lean_debug_derive.e (.C ⟨9⟩)) = some "C { x: 9 }" := by rfl
example : lean_debug_derive.text (lean_debug_derive.e (.D "p" "q\n")) =
    some "D(\"p\", \"q\\n\")" := by rfl
example : lean_debug_derive.text (lean_debug_derive.six ⟨⟨1⟩, ⟨2⟩, ⟨3⟩, ⟨4⟩, ⟨5⟩, ⟨600⟩⟩) =
    some "Six { a: 1, b: 2, c: 3, d: 4, e: 5, f: 600 }" := by rfl
example : lean_debug_derive.text (lean_debug_derive.wrap ⟨some (.B ⟨1⟩)⟩) =
    some "Wrap(Some(B(1)))" := by rfl
example : lean_debug_derive.text (lean_debug_derive.wrap ⟨none⟩) = some "Wrap(None)" := by rfl
example : lean_debug_derive.text (lean_debug_derive.list ⟨#[⟨1⟩, ⟨20⟩, ⟨300⟩], true⟩) =
    some "List([1, 20, 300], true)" := by rfl
