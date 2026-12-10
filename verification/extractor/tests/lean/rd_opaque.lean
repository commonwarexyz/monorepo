/-! ## A future whose body is not generated

`ext.fill` is opaque: nothing about what its future runs is known. Its declaration takes the
drops of its lender as `lent`, as a generated coroutine does, so the lender `mid` hands them
to it (with the write-back of its sub-slice in each entry) instead of pushing them on a stale
slice around the await. -/

example (x : Array (Option rd_opaque.D)) (w : Future Unit)
    (l : List (Array (Option rd_opaque.D) → M Unit)) :
    M (Future (Unit × Array (Option rd_opaque.D))) :=
  rd_opaque.ext.fill x w (lent := l)
