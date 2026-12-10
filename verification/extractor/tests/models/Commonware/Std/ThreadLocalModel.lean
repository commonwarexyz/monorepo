-- Test model: the drops of the RefCell guards of Std/ThreadLocal.lean and the Destruct instances
-- that run them, so that a guard of a test input reaches the rule of the guard check for std
-- functions (extractor drops.rs, std_model). This file is never built.

def core.cell.RefMut.drop {T : Type} (g : core.cell.RefMut T) : M Unit := pure ()
instance _root_.instDestructRefMut {T : Type} : core.marker.Destruct (core.cell.RefMut T) :=
  ⟨core.cell.RefMut.drop⟩

def core.cell.Ref.drop {T : Type} (g : core.cell.Ref T) : M Unit := pure ()
instance _root_.instDestructRef {T : Type} : core.marker.Destruct (core.cell.Ref T) :=
  ⟨core.cell.Ref.drop⟩
