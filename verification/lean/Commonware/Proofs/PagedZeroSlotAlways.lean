import Commonware.Proofs.PagedReadLastAlways
import Commonware.Runtime.Healthy

/-!
# The zeroing of `Recovery::open`, in every visited world

The open of a writer zeroes one slot of its last page with a SYNC write of a new `Vec<u8>`
(`zeroSlot`). The chunk the write makes of the vector is valid where it is frozen
(`Buf.Bufs`): its drops reach no destructor of a foreign owner. So the forms below need no
premise on the owners. `wp_of_always` carries a predicate of every visited world into a `wp`
fact: with `S` a weak counter it replaces the footprint rule `World.wp_weakCounter`.

```text
 call                        every visited world keeps S when S is kept by
 IoBufs::from(vec)           the buffer effects and Stays
 SyncState::write_at (vec)   the effects on the blob and Stays
 zeroSlot                    the effects on the blob and Stays
```
-/

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_runtime.utils.buffer (SyncState)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedSync.Laws Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen
open commonware_runtime.iobuf.bufs (IoBufs)

variable {w : World} {f : File} {nm : BlobName}

/-- A `wp` fact about the worlds where `V` holds is a `wp` fact, when `V` holds in every world
the run passes through. -/
theorem wp_of_always {α : Type} {m : M α} {V : World → Prop} (ha : m.Always V w) {Q : Post α}
    (h : wp m {
      ok := fun a w' => V w' → Q.ok a w'
      panic := Q.panic
      crash := Q.crash
      div := Q.div } w) : wp m Q w := by
  unfold wp at h ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at h; exact h (ha.result_ok hr)
  | _ => rw [hr] at h; exact h

/-- `wp_of_always` for a healthy run. -/
theorem wph_of_always {α : Type} {m : M α} {V : World → Prop} (ha : m.Always V w) {Q : Post α}
    (h : wph m (Q.withOk fun a w' => V w' → Q.ok a w') w) : wph m Q w :=
  fun hH => wp_of_always ha (h hH)

/-- A weak counter is kept by every change `Stays` allows: they write neither the weak memory
nor the views. -/
theorem weakCounter_staysStable {T : Type} [Cell T] (fp : List Nat) (id : Nat) (x : T) :
    StaysStable fp (fun v => v.WeakCounter id x) :=
  fun _ _ h hw => hw.congr h.2.2.2.2.2.2.1 h.2.2.2.2.2.2.2.1

/-- `From<Vec<u8>> for IoBufs`: every world it passes through keeps each predicate kept by the
buffer effects and by `Stays`. -/
theorem bufs_from_vec_always_of {hs : List Handle} (v : alloc.vec.Vec U8 alloc.alloc.Global)
    (hb : Bufs w hs) (hv : v.size < 2 ^ 63) {S : World → Prop}
    (hB : World.Stable BufEff S) (hS : ∀ fp, StaysStable fp S) (hw : S w) :
    (core.convert.From.«from» (Self := IoBufs) v).Always S w := by
  rw [LawProof.from_vec_eq]
  have hM := LawProof.mut_from_vec hb hv
  have haM := (commonware_runtime.iobuf.buf.IoBufMut.From_alloc_vec_Vec.«from».within_buf v).always
    hB hw
  have h1 : (commonware_runtime.iobuf.buf.IoBufMut.From_alloc_vec_Vec.«from» v >>= fun m =>
      commonware_runtime.iobuf.buf.IoBufMut.freeze m).Always S w :=
    M.always_bind.mpr ⟨haM, fun m w₁ hr₁ => always_of_stays
      (freeze_always m (wp_ok_of_result hM hr₁).1) (hS _) (haM.result_ok hr₁)⟩
  refine M.always_bind.mpr ⟨h1, fun y w₂ hr₂ => ?_⟩
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  exact M.always_pure.mpr (h1.result_ok hr₂)

/-- The future of `Blob::write_at` of a held `IoBufs` on the model blob: effects on the blob
only. -/
theorem within_writeAtFut_bufs {b : Blob} (offset : U64) (io : IoBufs)
    (o : commonware_runtime.WriteOptions) :
    (writeAtFut b offset io o).Within (PagedFoot.OwnBlob b.id) :=
  PagedFoot.within_writeAtFut offset io (M.within_pure _) o

/--
`SyncState::write_at` of a new `Vec<u8>` on the model blob: every world it passes through keeps
each predicate kept by the effects on the blob and by `Stays`. The form of `within_into_vec`
and `within_writeAtFut` for one world: the chunk it makes is valid where it is frozen.
Premises: `Held` and `SyncRel` (the invariant of the blob), fewer than `2^63` bytes as every
Rust `Vec<u8>`, and `S` kept by the effects on the blob and by `Stays`, true at the start.
Outcomes: the claim covers every visited world of every outcome and every fuel.
-/
theorem writeAt_vec_always_of {b : Blob} {s : SyncState} (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (v : alloc.vec.Vec U8 alloc.alloc.Global) (hv : v.size < 2 ^ 63)
    (offset : U64) (o : commonware_runtime.WriteOptions) {S : World → Prop}
    (hO : World.Stable (PagedFoot.OwnBlob b.id) S) (hS : ∀ fp, StaysStable fp S) (hw : S w) :
    (writeAt s b offset v o).Always S w := by
  have hB : World.Stable BufEff S := hO.mono fun _ h => PagedFoot.ownBlob_of_bufEff h
  unfold writeAt
  rw [M.always_onDrops]
  refine M.UnwLe.always_bind (waitPending_unwLe_nil _ _) (waitPending_noPanic hh hrel) ?_
  simp only [List.map_nil, M.unwinding_nil]
  -- The await of a stored sync: effects on the blob only.
  refine always_bind_safe ((PagedFoot.within_waitPending_io (id := b.id)
      (PagedFoot.tkOk_of_rel hrel)).always (hO.mono fun _ h => PagedFoot.ownBlob_of_blobIo h) hw)
    (wp_waitPending hh hrel {
        ok := fun x _ => (∃ e, x = (.Err e, s)) ∨ x = (.Ok (), waited s)
        panic := True
        crash := fun _ => True
        div := True }
      (fun _ _ => trivial) (fun e _ _ _ _ => .inl ⟨e, rfl⟩) (fun _ _ _ _ _ => .inr rfl)) ?_
  rintro x w1 hs1 hx
  rcases hx with ⟨e, rfl⟩ | rfl
  · -- The wait failed: the vector is dropped, which does nothing.
    simp only []
    rw [show core.mem.drop_glue v = pure () from
      Commonware.Std.dropSlice_pure (fun _ => rfl) v.toList, pure_bind]
    exact M.always_pure.mpr hs1
  · -- The conversion, then the write and maybe a sync: effects on the blob only.
    simp only []
    have hc := bufs_from_vec_always_of v (Buf.bufs_nil w1) hv hB hS hs1
    refine M.always_bind.mpr ⟨hc, fun io w2 hr2 => ?_⟩
    have hs2 := hc.result_ok hr2
    have hwr : ∀ (o' : commonware_runtime.WriteOptions) (u : World), S u →
        (writeAtFut b offset io o').Always S u :=
      fun o' u hu => (within_writeAtFut_bufs offset io o').always hO hu
    have hwd : ∀ (o' : commonware_runtime.WriteOptions) (u : World), S u →
        (M.withDrops [pure ()] (writeAtFut b offset io o')).Always S u :=
      fun o' u hu => M.always_withDrops.mpr (hwr o' u hu)
    have hwk : ∀ (o' : commonware_runtime.WriteOptions) {β : Type} (k : RRes Unit → M β),
        (∀ r u, S u → (k r).Always S u) →
        (do
          let fut ← commonware_runtime.Blob.write_at b offset io o'
          let r ← M.withDrops [pure ()] fut
          k r).Always S w2 := by
      intro o' β k hk
      simp only [blob_write_at_world, pure_bind]
      exact M.always_bind.mpr ⟨hwd o' w2 hs2,
        fun r w3 hr3 => hk r w3 ((hwd o' w2 hs2).result_ok hr3)⟩
    cases hsb : syncBit o with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      exact hwk o _ fun r u hu => by cases r <;> exact M.always_pure.mpr hu
    | true =>
      simp only [ite_true]
      cases s with
      | Clean => exact hwk o _ fun r u hu => M.always_pure.mpr hu
      | Pending c => exact hwk o _ fun r u hu => M.always_pure.mpr hu
      | Dirty =>
        -- A SYNC write on a Dirty state: a plain write, then a blob sync.
        dsimp only [waited]
        refine hwk _ _ fun r u hu => ?_
        cases r with
        | Err e => exact M.always_pure.mpr hu
        | Ok _ =>
          simp only [blob_sync, pure_bind]
          have hsy := (M.always_withDrops (cs := [pure ()])).mpr
            ((PagedFoot.within_syncFut (b := b)).always hO hu)
          refine M.always_bind.mpr ⟨hsy, fun r2 w4 hr4 => ?_⟩
          cases r2 <;> exact M.always_pure.mpr (hsy.result_ok hr4)

/-- A checked operation on integers, then `k`: the operation returns in the world where it
starts or panics there. -/
theorem always_check_bind {T β : Type} [RInt T] (i : Int) {k : T → M β} {S : World → Prop}
    (hk : ∀ a, (k a).Always S w) (hw : S w) : (RInt.check i >>= k).Always S w := by
  unfold RInt.check
  split
  · rw [pure_bind]; exact hk _
  · rw [M.panic_bind]; exact M.always_panic.mpr hw

/--
The zeroing of a slot of the last page (`zeroSlot`, writer.rs:212-227) on the model blob: every
world it passes through keeps each predicate kept by the effects on the blob and by `Stays`.
Premises: as `writeAt_vec_always_of`. Every page size, page count and checksum: an offset that
overflows is a panic, which visits no other world.
Outcomes: the claim covers every visited world of every outcome and every fuel.
-/
theorem zeroSlot_always_of {cs : List (M Unit)} {st : SyncState} {b : Blob} (ps pages : U64)
    (a : commonware_runtime.utils.buffer.paged.ActiveChecksum) (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w st)
    {S : World → Prop} (hO : World.Stable (PagedFoot.OwnBlob b.id) S)
    (hS : ∀ fp, StaysStable fp S) (hw : S w) :
    (zeroSlot cs st b ps pages a).Always S w := by
  unfold zeroSlot
  simp only [U64.add, U64.mul, U64.sub, RInt.add, RInt.mul, RInt.sub]
  refine always_check_bind _ (fun _ => always_check_bind _ (fun _ => always_check_bind _
    (fun _ => always_check_bind _ (fun off => ?_) hw) hw) hw) hw
  rw [write_at_eq, M.always_withDrops]
  exact writeAt_vec_always_of hh hrel _ (by simp) off ⟨3⟩ hO hS hw

end Commonware.Proofs.PagedAlways
