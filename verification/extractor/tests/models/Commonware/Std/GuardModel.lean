-- Test model: the drop model of the guards of some test inputs and Destruct instances that
-- run it. This file is never built.

def pos_guard_std_model.ext.Guard.drop (g : pos_guard_std_model.ext.Guard) : M Unit := pure ()
instance : core.marker.Destruct pos_guard_std_model.ext.Guard :=
  ⟨pos_guard_std_model.ext.Guard.drop⟩

def pos_guard_model_fields.ext.Guard.drop (g : pos_guard_model_fields.ext.Guard) : M Unit :=
  pure ()
instance : core.marker.Destruct pos_guard_model_fields.ext.Guard :=
  ⟨pos_guard_model_fields.ext.Guard.drop⟩

def neg_guard_model_other.ext.Guard.drop (g : neg_guard_model_other.ext.Guard) : M Unit :=
  pure ()
instance : core.marker.Destruct neg_guard_model_other.ext.Guard :=
  ⟨neg_guard_model_other.ext.Guard.drop⟩

def neg_guard_model_closure.ext.Guard.drop (g : neg_guard_model_closure.ext.Guard) : M Unit :=
  pure ()
instance : core.marker.Destruct neg_guard_model_closure.ext.Guard :=
  ⟨neg_guard_model_closure.ext.Guard.drop⟩

-- The drop glue of a type with a Drop impl that the test crate does not generate.
instance : core.marker.Destruct pos_wired_hand_field.ext.Res :=
  ⟨fun _ => pure ()⟩

-- The std functions the guard tests hand a guard to, under the names and with the binders the
-- hand models of Std give them (Std/Collections.lean, Std/CoreData.lean). The guard check counts
-- a std function as a model that drops what it does not keep only when the models define it
-- (extractor drops.rs, std_model).
def alloc.vec.Vec.push {T : Type} {A : Type} [core.marker.Destruct T] (self : alloc.vec.Vec T A)
    (value : T) : M (Unit × alloc.vec.Vec T A) := pure ((), self)

def core.mem.drop {T : Type} [core.marker.Destruct T] (x : T) : M Unit := pure ()

def core.option.Option.expect {T : Type} (self : Option T) (_msg : String) : M T := M.panic
