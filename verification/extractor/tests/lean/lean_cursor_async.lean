
-- The Rust program writes [1, 1, 101, 2] into a zeroed slice of 4 bytes, starting with v = 1,
-- and returns 4. The cursor of f moves through the slice, and every write lands in the slice
-- the caller passed.

/-- The count f returns and the bytes of the slice after f ran to its end. -/
def lean_cursor_async.run4 : Option (Nat × List Nat) :=
  match (do
      let fut ← lean_cursor_async.f #[0, 0, 0, 0] (1 : U8)
      Future.await fut).run 4 (World.init []) with
  | .ok (n, a) _ => some (n.val.toNat, a.toList.map fun b => b.toNat)
  | _ => none

example : lean_cursor_async.run4 = some (4, [1, 1, 101, 2]) := by decide +kernel
