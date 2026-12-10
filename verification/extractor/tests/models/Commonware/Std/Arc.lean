-- Stands for Std/Arc.lean, the counted Arc, with what it imports. The cases with memory "arc"
-- import it, so the names it declares need no stub. This file is never built.

class core.clone.Clone (Self : Type) where
  clone : Self → M Self

instance Commonware.Std.Arc.instClone {T : Type} : core.clone.Clone (Commonware.Std.Arc T) where

-- The hand model of impl<T: Clone> From<&[T]> for Arc<[T]> (Std/VecClone.lean), which the row
-- of NAMED for that impl names (overlap.rs).
instance (priority := low) Commonware.Std.instFromArcSliceClone {T : Type} [core.clone.Clone T]
    [core.marker.Destruct T] : core.convert.From (Commonware.Std.Arc (Array T)) (Array T) where
