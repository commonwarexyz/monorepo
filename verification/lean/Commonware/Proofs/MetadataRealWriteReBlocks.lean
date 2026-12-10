import Commonware.Proofs.MetadataRealWriteReBytes

/-!
# The rewrite path: the blocks after the requests, and the state of the second loop

```text
 bb282   start_sync().await, then bb405                      storage.rs:552
 bb405   version, lengths, data, record_pending              580-585
 bb440   the error exit: the frozen copy and the new lengths
         map drop, return
```

`bb405` does not touch the modified set of the target copy. The rewrite clears it before the
first loop (storage.rs:503), so the lemmas here take the empty set as a premise.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open Commonware.Std (beBytes)
open Commonware.Std.Collections (find replaceEntry)

/-! ## The blocks -/

/-- The error exit of a rewrite drops the frozen copy `y` and the new lengths map, and returns
the handle as it is. -/
theorem bb440_eq (ret : RRes SyncHandle) (L : Lengths) (y : IoBuf) (s2 : InnerS) :
    Piece.bb440 ret L y s2 = (do core.mem.drop_glue y; pure (ret, s2)) := by
  unfold Piece.bb440
  simp only [drop_glue_lengths, pure_bind, bb460_eq]

/-- The end of the rewrite path: `IoBufMut::from` turns the written buffer back into a buffer,
the buffer the target copy held is released, and the new one becomes that of the target copy,
sealed with the new lengths map. -/
theorem bb405_eq (s2 : InnerS) (nv : U64) (t : Usize) (L : Lengths)
    (data : IoBuf) (sy : Option SyncHandle) (ht : t.val.toNat < s2.state.blobs.size)
    (hmod : (wat s2.state.blobs t.val.toNat).modified = ⟨[]⟩) :
    Piece.bb405 nv t L data sy s2 = (do
      let m ← core.convert.From.«from» (Self := IoBufMut) data
      core.mem.drop_glue (wat s2.state.blobs t.val.toNat).data
      pure (.Ok (handleOf sy), sealed s2 nv t.val.toNat L m sy)) := by
  unfold Piece.bb405
  simp only [index_wrap, set_wrap, ht, Array.size_setIfInBounds, wat_set_self, pure_bind,
    drop_glue_lengths, Array.setIfInBounds_setIfInBounds, record_pending_eq, bb460_eq, hmod]
  rfl

/-- The started sync of a pipelined rewrite, then the sealed handle. A drop of the future while
it waits for the start drops the frozen copy and the new lengths map, then runs `lent`, the
drops of the caller, on the handle as it is there. -/
theorem bb282_eq {lent : List (InnerS → M Unit)} (s2 : InnerS) (nv : U64) (t : Usize) (L : Lengths)
    (data : IoBuf) (ht : t.val.toNat < s2.state.blobs.size)
    (hmod : (wat s2.state.blobs t.val.toNat).modified = ⟨[]⟩) :
    Piece.bb282 lent nv t L data s2 = (do
      let h ← M.withDrops ([core.mem.drop_glue data, core.mem.drop_glue L] ++ lent.map fun lent_e => lent_e s2)
        (startSyncFut (wat s2.state.blobs t.val.toNat).blob)
      let m ← core.convert.From.«from» (Self := IoBufMut) data
      core.mem.drop_glue (wat s2.state.blobs t.val.toNat).data
      pure (.Ok (handleOf (some h)), sealed s2 nv t.val.toNat L m (some h))) := by
  unfold Piece.bb282
  simp only [index_wrap ht, sblob_start_sync, pure_bind, bb405_eq _ _ _ _ _ _ ht hmod]

/-! ## Model equations the loop uses -/

/-- Iterating a borrowed map (`IntoIterator for &BTreeMap`) starts with all of its entries. -/
theorem map_into_iter (m : alloc.collections.btree.map.BTreeMap U64 V64 alloc.alloc.Global) :
    (letI : core.iter.traits.collect.IntoIterator
        (alloc.collections.btree.map.BTreeMap U64 V64 alloc.alloc.Global) :=
      core.iter.traits.collect.IntoIterator.ofRef
    core.iter.traits.collect.IntoIterator.into_iter m) =
      (pure ⟨m.entries⟩ : M (alloc.collections.btree.map.Iter U64 V64)) := rfl

/-- The iterator yields its first entry and keeps the others. -/
theorem iter_next (it : alloc.collections.btree.map.Iter U64 V64) :
    core.iter.traits.iterator.Iterator.next it = pure (it.rest.head?, ⟨it.rest.tail⟩) := rfl

/-- `get_mut` finds the value and writes back with `replaceEntry`. -/
theorem get_mut_eq (L : Lengths) (k : U64) :
    L.get_mut k = pure (find k L.entries, fun v => pure ⟨replaceEntry k v L.entries⟩) := rfl

/-! ## The second loop -/

/-- The state of the second loop of the rewrite. -/
abbrev LoopSt :=
  Bool × U64 × Usize × Lengths × Usize × IoBufMut ×
    alloc.collections.btree.map.Iter U64 V64 × InnerS

end Commonware.Proofs.Metadata.Real
