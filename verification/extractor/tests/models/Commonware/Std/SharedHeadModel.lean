-- Test model: hand models of std impls whose Lean heads the type translation shares with other
-- impls (Vec<T>, [T; N] and [T] are Array T, a reference is its referent). This file is never
-- built.

class core.default.Default (Self : Type) where
  default : M Self
instance alloc.vec.instDefaultVec {T : Type} : core.default.Default (alloc.vec.Vec T alloc.alloc.Global) :=
  ⟨pure #[]⟩

class core.convert.From (Self : Type) (T : Type) where
  from : T → M Self
instance core.convert.instFromSelf {T : Type} : core.convert.From T T := ⟨fun x => pure x⟩
instance _root_.instFromU64Bool : core.convert.From U64 Bool := ⟨fun b => pure (if b then 1 else 0)⟩
instance alloc.string.String.instFromStr : core.convert.From alloc.string.String String :=
  ⟨fun s => pure s⟩

class core.clone.Clone (Self : Type) where
  clone : Self → M Self
instance alloc.string.instCloneString : core.clone.Clone alloc.string.String := ⟨fun s => pure s⟩

class core.ops.bit.BitOrAssign (Self : Type) (Rhs : Type) where
  bitor_assign : Self → Rhs → M (Unit × Self)
instance _root_.instBitOrAssignU32 : core.ops.bit.BitOrAssign U32 U32 := ⟨fun a b => pure ((), a ||| b)⟩
