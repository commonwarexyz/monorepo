
-- Rust (one thread): f() = 11111 (1, then 11 stored by the awaited callee, then 11 read).
example : (match (do
      let fut ← lean_tl_await.f
      Future.await fut).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (11111 : U64) := by rfl
