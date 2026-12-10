import Commonware.Proofs.PagedWriterFootOpsShrink
import Commonware.Proofs.PagedWriterScanLoop

/-!
# `recoverable_prefix_len` works on the blob of the writer

The scan reads whole pages of the blob of the writer in batches and validates their
checksums. It issues read requests on that blob only. Both loops keep
the writer unchanged in their state, which is how each read stays on the same blob.
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open Commonware.Proofs.PagedFoot (OwnBlob)

/-! ## Operations without I/O -/

section leaves

variable {A : Eff → Prop}

theorem within_page_size' (c : cache.CacheRef) : c.page_size'.Within A := M.within_pure _

theorem within_nonzero_get {T : Type} [OfNat T 0] (x : core.num.nonzero.NonZero T) :
    x.get.Within A :=
  M.within_pure _

theorem within_u64_of_u16 (x : U16) : (core.convert.From.from (Self := U64) x).Within A := by
  simp only [core.convert.From.from]; wauto

theorem within_u64_of_bool (x : Bool) : (core.convert.From.from (Self := U64) x).Within A := by
  simp only [core.convert.From.from]; wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_page_size' _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_nonzero_get _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_u64_of_u16 _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_u64_of_bool _)

theorem within_widen_nz_u64 (x : core.num.nonzero.NonZero U16) :
    (commonware_utils.Widen.widen (T := U64) x).Within A := by
  simp only [commonware_utils.Widen.widen]
  unfold commonware_utils.NonZero_U16.Widen_U64.widen; wauto

theorem within_widen_usize_u64 (x : Usize) :
    (commonware_utils.Widen.widen (T := U64) x).Within A := by
  simp only [commonware_utils.Widen.widen]
  unfold commonware_utils.Usize.Widen_U64.widen; wauto

theorem within_is_some {T : Type} (o : Option T) : (core.option.Option.is_some o).Within A := by
  unfold core.option.Option.is_some; wauto

theorem within_u64_div_ceil (a b : U64) : (core.num.U64.div_ceil a b).Within A := by
  unfold core.num.U64.div_ceil; wauto

theorem within_u64_min (a b : U64) : (core.cmp.Ord.min a b).Within A := M.within_pure _

theorem within_usize_of_u64 (x : U64) :
    (core.convert.TryFrom.try_from (Self := Usize) x).Within A := by
  simp only [core.convert.TryFrom.try_from]; wauto

theorem within_scan_err {B Phase : Type} (e : core.num.error.TryFromIntError) :
    (Writer.recoverable_prefix_len_at_most.closure_0.closure_0 (B := B) (Phase := Phase)
      e).Within A := M.within_pure _

theorem within_scan_err' {B Phase : Type} (e : core.num.error.TryFromIntError) :
    (Writer.recoverable_prefix_len_at_most.closure_0.closure_1 (B := B) (Phase := Phase)
      e).Within A := M.within_pure _

theorem within_chunks_exact (a : Array U8) (n : Usize) :
    (core.slice.Slice.chunks_exact a n).Within A := by
  unfold core.slice.Slice.chunks_exact; wauto

theorem within_into_iter_chunks (it : core.slice.iter.ChunksExact U8) :
    (core.iter.traits.collect.IntoIterator.into_iter it).Within A := M.within_pure _

theorem within_next_chunks (it : core.slice.iter.ChunksExact U8) :
    (core.iter.traits.iterator.Iterator.next it).Within A := M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_widen_nz_u64 _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_widen_usize_u64 _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_is_some _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_u64_div_ceil _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_u64_min _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_usize_of_u64 _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_scan_err _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_scan_err' _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_chunks_exact _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_into_iter_chunks _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_next_chunks _)

end leaves

/-! ## The scan -/

section scan

variable {Phase : Type}

/-- The generated `recoverable_prefix_len_at_most` on the model blob only reads the blob of
the writer. No premises: every argument, every reply of the reads, and every outcome,
including each prefix of a run that does not end. -/
theorem within_recoverable_prefix_len_at_most_ro [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (proven maxSize : U64)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize bs o).Within
      (PagedFoot.ReadOwn s.blob.val.id) := by
  unfold Writer.recoverable_prefix_len_at_most.closure_0
  simp only [M.onDrops_pure_bind, ArcBlob.read_at_eq, blob_read_at_world, pure_bind]
  refine M.within_onDrops_nil ?_
  wauto

  -- The batch loop keeps the writer in its state.
  refine within_rustLoop_inv (fun st => st.1 = s) (fun st hs => ?_) rfl
  obtain ⟨s', st⟩ := st
  dsimp only at hs
  subst hs
  refine until_ite _ (fun _ => ?_) (fun _ => by uauto)
  uauto
  all_goals first
    | wleaf
    | (refine M.Within.until ?_; wleaf)
    | skip

  -- The page loop of one batch keeps it too, and hands it back to the batch loop. The cleanups
  -- of the page and the steps under them, split off by the marker rule, are footprint goals.
  all_goals first
    | (refine until_rustLoop (fun t => t.1 = s') (fun t ht => ?_) rfl
       obtain ⟨s'', t⟩ := t
       dsimp only at ht
       subst ht
       uauto
       all_goals wauto)
    | wauto

/-- `within_recoverable_prefix_len_at_most_ro` in the footprint of the blob. -/
theorem within_recoverable_prefix_len_at_most [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (proven maxSize : U64)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize bs o).Within
      (OwnBlob s.blob.val.id) :=
  (within_recoverable_prefix_len_at_most_ro s proven maxSize bs o).mono
    fun _ => PagedFoot.ownBlob_of_readOwn

/-- The generated `recoverable_prefix_len` on the model blob only reads the blob of the
writer. No premises, every outcome. -/
theorem within_recoverable_prefix_len_ro [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (proven : U64)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    (Writer.recoverable_prefix_len.closure_0 s proven bs o).Within
      (PagedFoot.ReadOwn s.blob.val.id) := by
  rw [PagedScan.recoverable_prefix_len_eq]
  exact M.within_onDrops_nil (within_recoverable_prefix_len_at_most_ro s proven _ bs o)

/-- `within_recoverable_prefix_len_ro` in the footprint of the blob. -/
theorem within_recoverable_prefix_len [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (proven : U64)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    (Writer.recoverable_prefix_len.closure_0 s proven bs o).Within (OwnBlob s.blob.val.id) :=
  (within_recoverable_prefix_len_ro s proven bs o).mono fun _ => PagedFoot.ownBlob_of_readOwn

end scan

end Commonware.Proofs.PagedFootOps
