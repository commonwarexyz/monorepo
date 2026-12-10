-- Test model: hand models of std functions that make values of a type parameter by code of their
-- caller (discards.rs built_drops) and take no destructor of it: to_vec clones with Clone::clone,
-- from_fn'lend calls its callable, and pos_built_drops.ext.make_two calls make twice, without a
-- destructor of T, and pos_built_drops.ext.make_two_drops with one. This file is never built.
def alloc.slice.Slice.to_vec {T : Type} [core.clone.Clone T] (self : Array T) :
    M (alloc.vec.Vec T alloc.alloc.Global) := pure self
def core.array.from_fn'lend {T : Type} {N : Usize} {S : Type}
    (f : Commonware.Std.FnSt S (S → Usize → M (T × S))) :
    M (Array T × Commonware.Std.FnSt S (S → Usize → M (T × S))) := pure (#[], f)
def neg_built_drops_generic.ext.make_two {T : Type} [core.default.Default T] : M (T × T) :=
  pure (default, default)
def pos_built_drops_binder.ext.make_two {T : Type} [core.default.Default T]
    [core.marker.Destruct T] : M (T × T) := pure (default, default)
def pos_built_drops_quiet.ext.make_two {T : Type} [core.default.Default T] : M (T × T) :=
  pure (default, default)
