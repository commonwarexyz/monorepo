
instance : lean_overlap_local_binder.Marker U32 where
  mark x := pure x

-- The impl for Vec<T> runs: 1 for an empty vector too, where the impl for &[T] panics.
example :
    (match (lean_overlap_local_binder.call_vec (T := U32) #[] 0).run 10 (World.init []) with
      | .ok v _ => some v | _ => none) = some 1 := by rfl

example :
    (match (lean_overlap_local_binder.call_vec (T := U32) #[10] 0).run 10 (World.init []) with
      | .ok v _ => some v | _ => none) = some 1 := by rfl
