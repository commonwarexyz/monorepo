
-- u32::try_from(2^32).expect("m"): the Debug of TryFromIntError(PosOverflow) writes to the
-- message, then the panic. A value that fits is returned.
example : (lean_std_err_debug.u32_expect ⟨4294967296⟩).run 30 (World.init []) = .panic := by rfl
example : (lean_std_err_debug.u32_expect ⟨7⟩).run 30 (World.init []) = .ok 7 (World.init []) := by
  rfl

-- <[u8; 4]>::try_from of three bytes, unwrapped: the Debug of TryFromSliceError(()), then the
-- panic. Four bytes are the array.
example : (lean_std_err_debug.array_unwrap #[1, 2, 3]).run 30 (World.init []) = .panic := by rfl
example : (lean_std_err_debug.array_unwrap #[1, 2, 3, 4]).run 30 (World.init []) =
    .ok #[1, 2, 3, 4] (World.init []) := by rfl
