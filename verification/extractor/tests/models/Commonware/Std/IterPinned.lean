import Commonware.Std.IterClass

-- The class of the bound Iterator<Item = T> for every item type T.
class core.iter.traits.iterator.Iterator.Pinned (Self : Type) (Item : outParam Type) where
  next : Self → M (Option Item × Self)
