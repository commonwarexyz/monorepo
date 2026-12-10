
-- The Rust program writes 9 at offsets 0 and 2 of a zeroed slice of 5 bytes and returns 2:
-- the cursor stops when fewer than 2 bytes are left.

/-- The count f returns and the bytes of the slice after f returned. -/
def lean_cursor_local.run5 : Option (Nat × List Nat) :=
  match (lean_cursor_local.f (Array.replicate 5 (0 : U8))).run 10 (World.init []) with
  | .ok (n, a) _ => some (n.val.toNat, a.toList.map fun b => b.toNat)
  | _ => none

example : lean_cursor_local.run5 = some (2, [9, 0, 9, 0, 0]) := by rfl
