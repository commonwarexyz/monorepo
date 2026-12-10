-- Rust's run of inputs/lean_closure_item_shapes.rs returns 1011: by_field (Some(7), x == 7)
-- adds 1, by_ref (None) is false and adds 10, by_return (Some(3), x > 7) adds nothing, and
-- Caller::run (Some(2), x < 7) adds 1000. Each function item of is_some_and reaches its callable
-- through a struct field, a reference, a returned struct or an impl parameter, and the closures
-- own nothing whose drop runs code, so the extraction accepts them.
open Commonware in
example : (match (lean_closure_item_shapes.f).run 100 (World.init []) with
    | .ok v _ => some v.toNat
    | _ => none) = some 1011 := by rfl
