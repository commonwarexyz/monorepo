import Commonware.Core.Wp
import Commonware.Std.Sets
import Commonware.Std.Deque
import Commonware.Std.AsyncDeps
import Commonware.Core.DropList

/-!
# The models that drop a value run its destructor

One test for each model of `Std` that drops a value it does not keep. The elements below have
a destructor with a visible effect: dropping one appends a note with its tag to the trace. Each
test states the trace a call leaves, so it shows which values are dropped and in what order.
-/

namespace Commonware.Std.DropTests

open Commonware

/-- An element whose destructor appends the note `drop [tag]` to the trace. -/
structure Noisy where
  tag : Nat
  deriving DecidableEq

instance _root_.Commonware.Std.DropTests.instDestructNoisy : core.marker.Destruct Noisy := ⟨fun x => M.emit (.note "drop" [x.tag])⟩

/-- A map key ordered by `k` alone, so two keys can be equal for the map and still differ in
the tag their destructor writes. -/
structure Key where
  k : Nat
  tag : Nat

instance : Ord Key := ⟨fun a b => compare a.k b.k⟩

instance _root_.Commonware.Std.DropTests.instDestructKey : core.marker.Destruct Key := ⟨fun x => M.emit (.note "drop" [x.tag])⟩

/-- The note the destructor of a value with this tag writes. -/
def dropped (tag : Nat) : Event := .note "drop" [tag]

section

variable (w : World)

open alloc.collections.vec_deque in
theorem vecDeque_clear (Q : Post (Unit × VecDeque Noisy Unit)) :
    wp (VecDeque.clear (⟨[⟨1⟩, ⟨2⟩]⟩ : VecDeque Noisy Unit)) Q w =
      Q.ok ((), ⟨[]⟩) ((w.emit (dropped 1)).emit (dropped 2)) := by
  simp [VecDeque.clear, Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons,
      core.mem.drop_glue, core.marker.Destruct.drop_glue,
    dropped]

theorem vec_clear (Q : Post (Unit × alloc.vec.Vec Noisy Unit)) :
    wp (alloc.vec.Vec.clear (#[⟨1⟩, ⟨2⟩] : alloc.vec.Vec Noisy Unit)) Q w =
      Q.ok ((), #[]) ((w.emit (dropped 1)).emit (dropped 2)) := by
  simp [alloc.vec.Vec.clear, Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons,
      core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

theorem vec_truncate (Q : Post (Unit × alloc.vec.Vec Noisy Unit)) :
    wp (alloc.vec.Vec.truncate (#[⟨1⟩, ⟨2⟩, ⟨3⟩] : alloc.vec.Vec Noisy Unit) ⟨1⟩) Q w =
      Q.ok ((), #[⟨1⟩]) ((w.emit (dropped 2)).emit (dropped 3)) := by
  simp [alloc.vec.Vec.truncate, Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons,
      core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

/-- The rejected element is dropped before the predicate sees the next one. -/
theorem vec_retain (Q : Post (Unit × alloc.vec.Vec Noisy Unit)) :
    wp (alloc.vec.Vec.retain (#[⟨1⟩, ⟨2⟩, ⟨3⟩] : alloc.vec.Vec Noisy Unit)
        (fun x => do M.emit (.note "see" [x.tag]); pure (x.tag != 2))) Q w =
      Q.ok ((), #[⟨1⟩, ⟨3⟩])
        ((((w.emit (.note "see" [1])).emit (.note "see" [2])).emit (dropped 2)).emit
          (.note "see" [3])) := by
  simp [alloc.vec.Vec.retain, Commonware.Std.Collections.retainList, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

theorem vec_into_iter_drop :
    wp (core.mem.drop_glue (⟨[⟨1⟩, ⟨2⟩]⟩ : alloc.vec.into_iter.IntoIter Noisy Unit)) Q w =
      Q.ok () ((w.emit (dropped 1)).emit (dropped 2)) := by
  simp [Commonware.Std.dropSlice, Commonware.Std.dropParts_emit_cons, core.mem.drop_glue,
      core.marker.Destruct.drop_glue, dropped]

theorem option_unwrap_or (Q : Post Noisy) :
    wp (core.option.Option.unwrap_or (some ⟨1⟩) ⟨2⟩) Q w = Q.ok ⟨1⟩ (w.emit (dropped 2)) := by
  simp [core.option.Option.unwrap_or, core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped]

theorem option_ok_or (Q : Post (core.result.Result Nat Noisy)) :
    wp (core.option.Option.ok_or (some 5) (⟨2⟩ : Noisy)) Q w =
      Q.ok (.Ok 5) (w.emit (dropped 2)) := by
  simp [core.option.Option.ok_or, core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped]

/-- The default is dropped after `f` returns. -/
theorem option_map_or (Q : Post Noisy) :
    wp (core.option.Option.map_or (some 3) (⟨2⟩ : Noisy)
        (fun x => do M.emit (.note "f" [x]); pure ⟨x⟩)) Q w =
      Q.ok ⟨3⟩ ((w.emit (.note "f" [3])).emit (dropped 2)) := by
  simp [core.option.Option.map_or, core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped,
    M.unwinding_bind]

theorem option_filter (Q : Post (Option Noisy)) :
    wp (core.option.Option.filter (some (⟨1⟩ : Noisy)) (fun _ => pure false)) Q w =
      Q.ok none (w.emit (dropped 1)) := by
  simp [core.option.Option.filter, core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped]

theorem bool_then_some (Q : Post (Option Noisy)) :
    wp (core.bool.Bool.then_some false (⟨1⟩ : Noisy)) Q w = Q.ok none (w.emit (dropped 1)) := by
  simp [core.bool.Bool.then_some, core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped]

/-- The map keeps its key (tag 3) and drops the given one (tag 7). -/
theorem btreeMap_insert
    (Q : Post (Option Nat × alloc.collections.btree.map.BTreeMap Key Nat Unit)) :
    wp (alloc.collections.btree.map.BTreeMap.insert ⟨[(⟨1, 3⟩, 10)]⟩ ⟨1, 7⟩ 20) Q w =
      Q.ok (some 10, ⟨[(⟨1, 3⟩, 20)]⟩) (w.emit (dropped 7)) := by
  simp [alloc.collections.btree.map.BTreeMap.insert, Commonware.Std.Collections.insertEntry,
    core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped, compare, compareOfLessAndEq]

/-- `remove` drops the key the map stored (tag 3). -/
theorem btreeMap_remove
    (Q : Post (Option Nat × alloc.collections.btree.map.BTreeMap Key Nat Unit)) :
    wp (alloc.collections.btree.map.BTreeMap.remove (Q := Key) ⟨[(⟨1, 3⟩, 10)]⟩ ⟨1, 7⟩) Q w =
      Q.ok (some 10, ⟨[]⟩) (w.emit (dropped 3)) := by
  simp [alloc.collections.btree.map.BTreeMap.remove, Commonware.Std.Collections.removeEntry,
    Commonware.Std.Collections.hits, Commonware.Std.Collections.Borrows.view, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped, compare, compareOfLessAndEq]

/-- An occupied entry drops the given key (tag 7). -/
theorem btreeMap_entry (Q : Post (alloc.collections.btree.map.entry.Entry Key Nat Unit)) :
    wp (alloc.collections.btree.map.BTreeMap.entry ⟨[(⟨1, 3⟩, 10)]⟩ ⟨1, 7⟩) Q w =
      Q.ok (.Occupied ⟨⟨[(⟨1, 3⟩, 10)]⟩, ⟨1, 3⟩⟩) (w.emit (dropped 7)) := by
  simp [alloc.collections.btree.map.BTreeMap.entry, Commonware.Std.Collections.hits,
    Commonware.Std.Collections.Borrows.view, core.mem.drop_glue, core.marker.Destruct.drop_glue,
    dropped, compare, compareOfLessAndEq]

/-- `clear` drops each entry in key order, the key before the value. -/
theorem btreeMap_clear
    (Q : Post (Unit × alloc.collections.btree.map.BTreeMap Key Noisy Unit)) :
    wp (alloc.collections.btree.map.BTreeMap.clear ⟨[(⟨1, 3⟩, ⟨4⟩), (⟨2, 5⟩, ⟨6⟩)]⟩) Q w =
      Q.ok ((), ⟨[]⟩)
        ((((w.emit (dropped 3)).emit (dropped 4)).emit (dropped 5)).emit (dropped 6)) := by
  simp [alloc.collections.btree.map.BTreeMap.clear, Commonware.Std.dropSlice,
      Commonware.Std.dropParts_emit_cons, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped, Commonware.Std.dropParts_emit_cons, Commonware.Std.dropParts_emit_bind, M.unwinding_bind]

/-- `retain` drops a rejected entry, key then value, before it calls the predicate again. -/
theorem btreeMap_retain
    (Q : Post (Unit × alloc.collections.btree.map.BTreeMap Key Noisy Unit)) :
    wp (alloc.collections.btree.map.BTreeMap.retain ⟨[(⟨1, 3⟩, ⟨4⟩), (⟨2, 5⟩, ⟨6⟩)]⟩
        (fun k v => do M.emit (.note "see" [k.k]); pure (k.k != 1, v))) Q w =
      Q.ok ((), ⟨[(⟨2, 5⟩, ⟨6⟩)]⟩)
        ((((w.emit (.note "see" [1])).emit (dropped 3)).emit (dropped 4)).emit
          (.note "see" [2])) := by
  simp [alloc.collections.btree.map.BTreeMap.retain, Commonware.Std.Collections.retainEntries,
    core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped]

/-- The set keeps its element (tag 3) and drops the given one (tag 7). -/
theorem btreeSet_insert (Q : Post (Bool × alloc.collections.btree.set.BTreeSet Key Unit)) :
    wp (alloc.collections.btree.set.BTreeSet.insert ⟨[⟨1, 3⟩]⟩ ⟨1, 7⟩) Q w =
      Q.ok (false, ⟨[⟨1, 3⟩]⟩) (w.emit (dropped 7)) := by
  simp [alloc.collections.btree.set.BTreeSet.insert, Commonware.Std.Collections.insertItem,
    core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped, compare, compareOfLessAndEq]

theorem btreeSet_clear (Q : Post (Unit × alloc.collections.btree.set.BTreeSet Key Unit)) :
    wp (alloc.collections.btree.set.BTreeSet.clear ⟨[⟨1, 3⟩, ⟨2, 5⟩]⟩) Q w =
      Q.ok ((), ⟨[]⟩) ((w.emit (dropped 3)).emit (dropped 5)) := by
  simp [alloc.collections.btree.set.BTreeSet.clear, Commonware.Std.dropSlice,
      Commonware.Std.dropParts_emit_cons, core.mem.drop_glue,
    core.marker.Destruct.drop_glue, dropped]

/-- A key equal to a stored one is dropped, and the stored entry gets the new value. -/
theorem hashMap_insert
    (Q : Post (Option Nat × std.collections.hash.map.HashMap Noisy Nat Unit Unit)) :
    wp (std.collections.hash.map.HashMap.insert ⟨[(⟨1⟩, 10)]⟩ ⟨1⟩ 20) Q w =
      Q.ok (some 10, ⟨[(⟨1⟩, 20)]⟩) (w.emit (dropped 1)) := by
  simp [std.collections.hash.map.HashMap.insert, Commonware.Std.Collections.putEntry,
    core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped]

end

/-! ## A closure given by value

`Once::call_once` takes its closure by value. A call that runs it consumes it, and the closure's
body drops what it captured. A call on a done `Once` drops the closure unrun. Rust prints
`first runs`, `drop 1`, `drop 2` for a program that calls it twice with closures that
capture values whose drops print.
-/

/-- The trace of a run that returns, else `none`. -/
private def traceOf {α : Type} (m : M α) : Option (List Event) :=
  match m.run 20 (World.init []) with
  | .ok _ w => some w.trace
  | _ => none

/-- The first closure runs and its body drops its capture (tag 1). The second, given to a done
`Once`, is dropped unrun (tag 2). -/
theorem once_done_drops_closure :
    traceOf (do
      let once ← std.sync.once.Once.new
      std.sync.once.Once.call_once once (fun _ => do
          M.emit (.note "run" [1])
          M.emit (dropped 1))
        (fd := ⟨fun _ => M.emit (dropped 1)⟩)
      std.sync.once.Once.call_once once (fun _ => do
          M.emit (.note "run" [2])
          M.emit (dropped 2))
        (fd := ⟨fun _ => M.emit (dropped 2)⟩)) =
      some [.note "run" [1], dropped 1, dropped 2] := by rfl

end Commonware.Std.DropTests
