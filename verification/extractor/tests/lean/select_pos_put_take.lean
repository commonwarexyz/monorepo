
instance : Commonware.RawBytes.OwnerDrops := ⟨fun _ _ => pure ()⟩

-- f copies len bytes of a Src over [1, 2, 3] at pos: the bytes it returns and the new pos, or
-- none for any outcome but a return. The Rust tests of select/src/pos_put_take.rs check the
-- same inputs.
abbrev copied (pos len : Nat) : Option (Array U8 × Nat) :=
  match (do
      let (b, s) ← select_cases.pos_put_take.f ⟨#[1, 2, 3], ⟨pos.toUInt64⟩⟩ ⟨len.toUInt64⟩
      let v ← Commonware.RawBytes.Bytes.asRef b
      pure (v, s.pos.val.toNat)).run 20 (World.init []) with
  | .ok (v, p) _ => some (v, p)
  | _ => none

-- put appends the two bytes of the Take, and the buffer comes back from the Take at 2.
example : copied 0 2 = some (#[1, 2], 2) := by rfl

example : copied 2 0 = some (#[], 2) := by rfl

-- The Take has one byte left: put stops when it has nothing left.
example : copied 2 2 = some (#[3], 3) := by rfl

-- Src::remaining underflows inside put: a panic.
example : copied 4 1 = none := by rfl
