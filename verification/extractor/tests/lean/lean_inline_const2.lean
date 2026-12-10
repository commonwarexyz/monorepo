
-- Rust: f() = 1028028096 (get 10, later 28, sum of 0 .. 8 = 28, nested 9, table 6).
example : (match (do
      let fut ← lean_inline_const2.f
      Future.await fut).run 200 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (1028028096 : U64) := by rfl
