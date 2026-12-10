import Commonware.Std.IterPinned

-- IntoIterator as a hand-written class with a method, and the class of the bound
-- IntoIterator<Item = T>. The item type is an argument. The open iterator type is a field,
-- with the bound the trait declares on it and its destructor.
class core.iter.traits.collect.IntoIterator (Self : Type) where
  Item : Type
  IntoIter : Type
  into_iter : Self → M IntoIter

class core.iter.traits.collect.IntoIterator.Pinned (Self : Type) (Item : outParam Type) where
  IntoIter : Type
  iter : core.iter.traits.iterator.Iterator.Pinned IntoIter Item
  drop : core.marker.Destruct IntoIter
  into_iter : Self →
      M IntoIter
