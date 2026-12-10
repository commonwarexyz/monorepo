-- Test model: a provided method of the hand-written Iterator class (IterClass.lean) that a hand
-- model defines as a function of its own over any instance (discards.rs by_value_drops). It takes
-- the destructor of Self and none of the accumulator B. This file is never built.
def core.iter.traits.iterator.Iterator.fold {Self : Type} {B : Type}
    [core.iter.traits.iterator.Iterator Self] [core.marker.Destruct Self] (self : Self)
    (init : B) (f : B → core.iter.traits.iterator.Iterator.Item Self → M B) : M B := pure init
