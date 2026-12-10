
instance : Commonware.RawBytes.OwnerDrops := ⟨fun _ _ => pure ()⟩

-- f copies len bytes of a Src over [1, 2, 3, 4] at pos with capacity cap: the bytes, the new
-- pos and cap, or none for any outcome but a return. The Rust test of
-- select/src/pos_put_recurse.rs checks the same inputs.
abbrev copied (pos cap len : Nat) : Option (Array U8 × Nat × Nat) :=
  match (do
      let (b, s) ← select_cases.pos_put_recurse.f
        ⟨#[1, 2, 3, 4], ⟨pos.toUInt64⟩, ⟨cap.toUInt64⟩⟩ ⟨len.toUInt64⟩
      let v ← Commonware.RawBytes.Bytes.asRef b
      pure (v, s.pos.val.toNat, s.cap.val.toNat)).run 20 (World.init []) with
  | .ok r _ => some r
  | _ => none

-- Capacity 0: put calls copy_to_bytes of the Take, and so f's method again at capacity 2,
-- whose unique buffer becomes the outer BytesMut.
example : copied 1 0 2 = some (#[2, 3], 3, 2) := by rfl

-- Capacity 5: put appends the three bytes.
example : copied 0 5 3 = some (#[1, 2, 3], 3, 3) := by rfl

-- With fuel for one level of nested calls only, the second is cut off: div.
example : (match (select_cases.pos_put_recurse.f ⟨#[1, 2, 3, 4], ⟨1⟩, ⟨0⟩⟩ ⟨2⟩).run 1
    (World.init []) with | .div => true | _ => false) = true := by rfl

-- try_into_mut of a view at offset 4 of a buffer of capacity 16 that the view alone holds: the
-- six bytes, capacity 12, the four bytes before the view. An extend of 7 bytes grows the whole
-- vector of 10 bytes in a buffer of 16 to 32: capacity 28 after the front. The Rust test
-- try_into_mut_keeps_the_front checks the same numbers.
example : (match (do
      let b ← Commonware.RawBytes.Bytes.fromVecCap #[1, 2, 3, 4, 5, 6, 7, 8, 9, 10] 16
      let view ← Commonware.RawBytes.Bytes.slice b 4 none
      Commonware.RawBytes.Bytes.drop (fun _ _ => pure ()) b
      match ← Commonware.RawBytes.Bytes.tryIntoMut view with
      | .Ok m => do
        let ((), grown) ← m.extendFromSlice (Array.replicate 7 0)
        pure (some (m.data, m.cap, m.front, grown.cap))
      | .Err _ => pure none).run 20 (World.init []) with
    | .ok r _ => r | _ => none) =
    some (#[5, 6, 7, 8, 9, 10], 12, #[1, 2, 3, 4], 28) := by rfl

-- A static view is never unique.
example : (match (do
      let b ← Commonware.RawBytes.Bytes.fromStatic #[1, 2, 3]
      match ← Commonware.RawBytes.Bytes.tryIntoMut b with
      | .Ok _ => pure true
      | .Err _ => pure false).run 20 (World.init []) with
    | .ok r _ => some r | _ => none) = some false := by rfl
