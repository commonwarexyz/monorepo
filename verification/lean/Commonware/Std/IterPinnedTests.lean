import Commonware.Core.Wp
import Commonware.Std.IterPinned
import Commonware.Core.DropList

/-!
# The bound `IntoIterator<Item = T>` at the types bufs.rs passes

A generated definition under the bound takes `[IntoIterator.Pinned Impl0 T]` and drops the
iterator through the class. `first` below has the shape the extractor emits for
`fn first(items: impl IntoIterator<Item = T>) -> Option<T> { items.into_iter().next() }`.
Each test calls it at one argument type and states the trace: the first element comes back,
and the elements not yet yielded are dropped in order, by the destructor of the real iterator
type.
-/

namespace Commonware.Std.IterPinnedTests

open Commonware core.iter.traits.collect

/-- An element whose destructor appends the note `drop [tag]` to the trace. -/
structure Noisy where
  tag : Nat

instance _root_.Commonware.Std.IterPinnedTests.instDestructNoisy : core.marker.Destruct Noisy := ⟨fun x => M.emit (.note "drop" [x.tag])⟩

/-- The note the destructor of a value with this tag writes. -/
def dropped (tag : Nat) : Event := .note "drop" [tag]

/-- The generated shape of `items.into_iter().next()` under the bound. -/
def first {Impl0 : Type} [IntoIterator.Pinned Impl0 Noisy] (items : Impl0) :
    M (Option Noisy) := do
  let t4 : Impl0 := items
  let t3 : (IntoIterator.IntoIter Impl0) ← IntoIterator.into_iter (Self := Impl0) t4
  let (ret, t5) ← core.iter.traits.iterator.Iterator.next
    (Self := (IntoIterator.IntoIter Impl0)) t3
  let t3 : (IntoIterator.IntoIter Impl0) := t5
  let _t6 : Unit ← core.mem.drop_glue t3
  pure ret

variable (w : World) (Q : Post (Option Noisy))

theorem first_array :
    wp (first (#[⟨1⟩, ⟨2⟩, ⟨3⟩] : Array Noisy)) Q w =
      Q.ok (some ⟨1⟩) ((w.emit (dropped 2)).emit (dropped 3)) := by
  simp [first, IntoIterator.into_iter, IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.next, core.iter.traits.iterator.Iterator.Pinned.next,
    Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

theorem first_deque :
    wp (first (⟨[⟨1⟩, ⟨2⟩, ⟨3⟩]⟩ :
        alloc.collections.vec_deque.VecDeque Noisy alloc.alloc.Global)) Q w =
      Q.ok (some ⟨1⟩) ((w.emit (dropped 2)).emit (dropped 3)) := by
  simp [first, IntoIterator.into_iter, IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.next, core.iter.traits.iterator.Iterator.Pinned.next,
    Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

/-- A `Map` over the iterator of a deque: the closure runs on the first element only, and
the `Map` drops the rest of the deque iterator. -/
theorem first_map :
    wp (do
      let m ← core.iter.traits.iterator.Iterator.map
        (⟨[⟨1⟩, ⟨2⟩]⟩ : alloc.collections.vec_deque.into_iter.IntoIter Noisy alloc.alloc.Global)
        (fun (x : Noisy) => pure (⟨x.tag + 10⟩ : Noisy))
      first m) Q w =
      Q.ok (some ⟨11⟩) (w.emit (dropped 2)) := by
  simp [first, IntoIterator.into_iter, IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.map,
    core.iter.traits.iterator.Iterator.next, core.iter.traits.iterator.Iterator.Pinned.next,
    Commonware.Std.TypeEq.cast,
    Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

/-- A `Chain` whose first iterator is empty: the item comes from the second, and the
`Chain` drops the rest of the second. -/
theorem first_chain :
    wp (do
      let c ← core.iter.traits.iterator.Iterator.chain
        (Self := alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global)
        (⟨[]⟩ : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global)
        (⟨[⟨1⟩, ⟨2⟩]⟩ : alloc.vec.into_iter.IntoIter Noisy alloc.alloc.Global)
      first c) Q w =
      Q.ok (some ⟨1⟩) (w.emit (dropped 2)) := by
  simp [first, IntoIterator.into_iter, IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.chain,
    core.iter.traits.iterator.Iterator.next, core.iter.traits.iterator.Iterator.Pinned.next,
    Commonware.Std.TypeEq.cast,
    Commonware.Std.dropAll, Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons,
    core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped,
    Commonware.Std.dropParts_emit_cons, Commonware.Std.dropParts_emit_bind, M.unwinding_bind]

end Commonware.Std.IterPinnedTests
