-- The iterator class as a hand-written class with a method, for the cases that bind
-- Iterator<Item = T>. A case lists this module under imports in inputs/NAME.imports.
class core.iter.traits.iterator.Iterator (Self : Type) where
  Item : Type
  next : Self → M (Option Item × Self)
