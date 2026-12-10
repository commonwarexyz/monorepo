-- Test model: hand models of the impls of a trait of another crate, for the strict rule at a
-- goal that holds a reference. This file is never built.

class neg_strict_rival.ext.Tr (Self : Type) where
  go : Self → M U8
instance {T : Type} : neg_strict_rival.ext.Tr (neg_strict_rival.ext.Foo T) := ⟨fun _ => pure 1⟩
instance : neg_strict_rival.ext.Tr (neg_strict_rival.ext.Foo neg_strict_rival.ext.L) := ⟨fun _ => pure 2⟩

class neg_strict_sole.ext.Tr (Self : Type) where
  go : Self → M U8
instance {T : Type} : neg_strict_sole.ext.Tr (neg_strict_sole.ext.Foo T) := ⟨fun _ => pure 1⟩
