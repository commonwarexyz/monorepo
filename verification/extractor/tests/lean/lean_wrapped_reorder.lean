/-! A callee puts its two arguments into its result in the other order. Each borrowed place
comes back from the field of the final handle that holds its reference: `x` from `b`, `y` from
`a`. The two places have different types, so a swapped order would not elaborate either. -/
example (x : alloc.vec.Vec U64 alloc.alloc.Global) (y : alloc.vec.Vec U8 alloc.alloc.Global) :
    lean_wrapped_reorder.f x y = (do
      let h ← lean_wrapped_reorder.ext.rev (A := alloc.vec.Vec U64 alloc.alloc.Global)
        (B := alloc.vec.Vec U8 alloc.alloc.Global) x y
      let (_, h) ← lean_wrapped_reorder.ext.fill h
      pure ((), h.b, h.a)) := rfl
