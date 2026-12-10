
-- Rust: f(0x01020304) = 0x01020304 and f(7) = 7: the closure writes the four bytes into the window
-- of the stack array, and the item decodes them.
set_option maxRecDepth 20000 in
example : (match (lean_decode_shape.f (16909060 : U32)).run 50 (World.init []) with
    | .ok v _ => some v | _ => none) = some (16909060 : U32) := by rfl
set_option maxRecDepth 20000 in
example : (match (lean_decode_shape.f (7 : U32)).run 50 (World.init []) with
    | .ok v _ => some v | _ => none) = some (7 : U32) := by rfl
