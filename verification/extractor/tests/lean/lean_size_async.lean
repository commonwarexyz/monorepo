
-- Rust: f() = 3002004 (3 items, 2 items, make 1 + 1, twice 2).
example : (match (do
      let fut ← lean_size_async.f
      Future.await fut).run 200 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (3002004 : Usize) := by rfl
