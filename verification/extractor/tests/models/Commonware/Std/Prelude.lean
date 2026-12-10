-- Hand models the test inputs may use. The driver reads only the instance heads, to know
-- which handle types say what they leave in the place they borrow (DESIGN.md 4.4). This file
-- is never built.

class Commonware.Std.Lends (H : Type) (S : outParam Type) where
  lends : H → M S

instance {K V A : Type} : Commonware.Std.Lends (alloc.collections.btree.map.entry.Entry K V A)
    (alloc.collections.btree.map.BTreeMap K V A) where
instance {K V R F A : Type} : Commonware.Std.Lends (alloc.collections.btree.map.ExtractIf K V R F A)
    (alloc.collections.btree.map.BTreeMap K V A) where
instance {I F S : Type} [Commonware.Std.Lends I S] :
    Commonware.Std.Lends (core.iter.adapters.map.Map I F) S where
instance {T A : Type} : Commonware.Std.Lends (alloc.vec.drain.Drain T A) (alloc.vec.Vec T A) where
instance {T : Type} : Commonware.Std.Lends (core.slice.iter.IterMut T) (Array T) where
instance {T : Type} : Commonware.Std.LendsItem (core.slice.iter.IterMut T) T where
instance {T A : Type} : Commonware.Std.Lends (alloc.collections.vec_deque.iter_mut.IterMut T)
    (alloc.collections.vec_deque.VecDeque T A) where
instance {T : Type} : Commonware.Std.LendsItem (alloc.collections.vec_deque.iter_mut.IterMut T) T where
instance {S F : Type} : Commonware.Std.Lends (Commonware.Std.FnSt S F) S where
instance : Commonware.Std.Lends pos_tuple_handle.ext.Slot (alloc.vec.Vec U64 alloc.alloc.Global) where
instance : Commonware.Std.Lends neg_tuple_two_handles.ext.Half (Array U64) where
instance _root_.instRefArrayIter {T : Type} : core.iter.traits.collect.IntoIterator.Ref (Array T)
    (core.slice.iter.Iter T) where

class core.convert.AsMut (Self : Type) (T : Type) where
  as_mut : Self → M (T × (T → M Self))

-- Destructors that generated code binds by name (Std/CoreData.lean).
instance _root_.instDestructU8 : core.marker.Destruct U8 := ⟨fun _ => pure ()⟩
instance _root_.instDestructU16 : core.marker.Destruct U16 := ⟨fun _ => pure ()⟩
instance _root_.instDestructU32 : core.marker.Destruct U32 := ⟨fun _ => pure ()⟩
instance _root_.instDestructU64 : core.marker.Destruct U64 := ⟨fun _ => pure ()⟩
instance _root_.instDestructUsize : core.marker.Destruct Usize := ⟨fun _ => pure ()⟩
instance _root_.instDestructI8 : core.marker.Destruct I8 := ⟨fun _ => pure ()⟩
instance _root_.instDestructI16 : core.marker.Destruct I16 := ⟨fun _ => pure ()⟩
instance _root_.instDestructI32 : core.marker.Destruct I32 := ⟨fun _ => pure ()⟩
instance _root_.instDestructI64 : core.marker.Destruct I64 := ⟨fun _ => pure ()⟩
instance _root_.instDestructIsize : core.marker.Destruct Isize := ⟨fun _ => pure ()⟩
instance _root_.instDestructBool : core.marker.Destruct Bool := ⟨fun _ => pure ()⟩
instance _root_.instDestructUnit : core.marker.Destruct Unit := ⟨fun _ => pure ()⟩
instance _root_.instDestructOption {T : Type} [core.marker.Destruct T] : core.marker.Destruct (Option T) where
instance _root_.instDestructResult {T : Type} {E : Type} [core.marker.Destruct T] [core.marker.Destruct E] :
    core.marker.Destruct (core.result.Result T E) where
instance _root_.instDestructProd {A : Type} {B : Type} [core.marker.Destruct A] [core.marker.Destruct B] :
    core.marker.Destruct (A × B) where
instance _root_.instDestructArray {T : Type} [core.marker.Destruct T] : core.marker.Destruct (Array T) where
instance _root_.instDestructString : core.marker.Destruct String := ⟨fun _ => pure ()⟩
instance _root_.instDestructCallable {F : Type} : core.marker.Destruct (Commonware.Std.Callable F) where

-- Option::unwrap_or_else takes its closure as a callable without state and runs its drop at Some
-- (Std/CoreOps.lean): a call hands it one (extractor stubs.rs def_callables).
def core.option.Option.unwrap_or_else {T : Type} (self : Option T)
    (f : Commonware.Std.Callable (Unit → M T)) : M T :=
  f.call ()
instance _root_.instDestructFuture {α : Type} : core.marker.Destruct (Future α) := ⟨M.cancel⟩

-- The hand model of `impl BufMut for Vec<u8>` (Std/VecBufMut.lean), which the row of NAMED for
-- that impl names (overlap.rs).
instance alloc.vec.instBufMutVecU8 :
    bytes.buf.buf_mut.BufMut (alloc.vec.Vec U8 alloc.alloc.Global) where

-- Instance resolution unfolds these abbreviations (overlap.rs).
abbrev alloc.vec.Vec (T : Type) (A : Type) := Array T
abbrev alloc.string.String := _root_.String
