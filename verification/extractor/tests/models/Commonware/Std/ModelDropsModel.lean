-- Test model: hand models of functions of another crate that own a value of a type parameter
-- (discards.rs by_value_drops). keep takes no destructor of T, keep_drops takes it, and peek
-- takes T where Rust takes &T. This file is never built.
def neg_model_drops.ext.keep {T : Type} (_x : T) : M Unit := pure ()
def neg_model_drops_tuple.ext.keep_pair {T : Type} (_x : T × U8) : M Unit := pure ()
def pos_model_drops_binder.ext.keep_drops {T : Type} [core.marker.Destruct T] (x : T) : M Unit :=
  core.mem.drop_glue x
def pos_model_drops_ref.ext.peek {T : Type} (_x : T) : M Unit := pure ()
def pos_model_drops_quiet.ext.keep {T : Type} (_x : T) : M Unit := pure ()
def neg_model_drops_helper.ext.keep {T : Type} (_x : T) : M Unit := pure ()
def neg_model_drops_assoc.ext.keep {H : Type} [neg_model_drops_assoc.ext.Has H]
    (_x : neg_model_drops_assoc.ext.Has.Inner H) : M Unit := pure ()
def neg_model_drops_assoc_nested.ext.keep {H : Type} [neg_model_drops_assoc_nested.ext.Has H]
    (_x : Option (neg_model_drops_assoc_nested.ext.Has.Inner H)) : M Unit := pure ()
def neg_model_drops_assoc_generic.ext.keep {H : Type} [neg_model_drops_assoc_generic.ext.Has H]
    (_x : neg_model_drops_assoc_generic.ext.Has.Inner H) : M Unit := pure ()
