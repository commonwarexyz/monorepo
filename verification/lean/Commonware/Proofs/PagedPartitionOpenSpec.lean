import Commonware.Proofs.FixedJournalR3WriterOpen
import Commonware.Proofs.PagedWriterOpenNew

/-!
# `Partition::open` of the journal's blob partition

`Partition::open` (blobs.rs 63-68) opens a blob as an append writer, creating it when it does
not exist: `Storage::open` of its name, then `Writer::new`. `Writer::new` is
`Recovery::open` followed by the field copy into an append writer (`PagedOpen.new_eq`,
`PagedOpen.from_eq`), and `Partition::open_recovery` is `Storage::open` followed by
`Recovery::open`. The two differ in that last copy only. `new_eq_s` and `open_eq_s` state
both constructors at the blob type of the journal's storage, where the walk of
`open_recovery` (`R3W.open_recovery_m`) runs.

```text
 Partition::open(idx)            Storage::open(name)  ->  Writer::new  = Recovery::open; into
 Partition::open_recovery(idx)   Storage::open(name)  ->  Recovery::open
```
-/

namespace Commonware.Proofs.FixedJournal.R3W

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedOpen (toAppend)

/-- The result of `open_recovery` as `Partition::open` returns it: the writer copied into an
append writer, an error as it is. -/
def appendOf {B E : Type} : core.result.Result (Writer B Recovering) E →
    core.result.Result (Writer B Append) E
  | .Ok s => .Ok (toAppend s)
  | .Err e => .Err e

/-- `Writer::new` at the journal's blob type: `Recovery::open`, then the field copy
(`PagedOpen.new_eq`). No hypotheses. -/
theorem new_eq_s (b : SBlob Storage) (size : U64) (cap : Usize)
    (cr : commonware_runtime.utils.buffer.paged.cache.CacheRef) :
    Writer_Append.new.closure_0 b size cap cr = M.onDrop (core.mem.drop_glue b) (do
      let r ← M.onDrop (core.mem.drop_glue b)
        (Std.Arc.new b >>= fun a => PagedOpen.openM a size cap cr)
      match r with
      | .Ok s => pure (.Ok (toAppend s))
      | .Err e => pure (.Err e)) :=
  PagedOpen.new_eq b size cap cr

/-- `Recovery::open` at the journal's blob type (`PagedOpen.open_eq`). No hypotheses. -/
theorem open_eq_s (b : SBlob Storage) (size : U64) (cap : Usize)
    (cr : commonware_runtime.utils.buffer.paged.cache.CacheRef) :
    Writer_Recovering.«open».closure_0 b size cap cr =
      M.onDrop (core.mem.drop_glue b) (Std.Arc.new b >>= fun a => PagedOpen.openM a size cap cr) :=
  PagedOpen.open_eq b size cap cr

/-- A post of `Partition::open` read on the result of `open_recovery`: the writer copied
into an append writer (`appendOf`), the other outcomes as they are. -/
def appendPost {E : Type} (Q : Post (core.result.Result (Writer (SBlob Storage) Append) E)) :
    Post (core.result.Result (Writer (SBlob Storage) Recovering) E) where
  ok r w := Q.ok (appendOf r) w
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/--
`Partition::open` (blobs.rs 63-68) meets every post that `Partition::open_recovery` meets of
the same blob, read through `appendOf`. Both run `Storage::open` of the blob's name, then
the constructor on the handle: `Writer::new` is `Recovery::open` followed by the field copy
(`new_eq_s`). The `?` exits map an error the same way. No hypotheses.
-/
theorem wp_partition_open (p : commonware_storage.journal.contiguous.blobs.Partition Storage)
    (idx : U64)
    (Q : Post (core.result.Result (Writer (SBlob Storage) Append)
      commonware_storage.journal.Error)) (w : World)
    (h : wp (commonware_storage.journal.contiguous.blobs.Partition.open_recovery.closure_0 p idx)
      (appendPost Q) w) :
    wp (commonware_storage.journal.contiguous.blobs.Partition.«open».closure_0 p idx) Q w := by
  unfold commonware_storage.journal.contiguous.blobs.Partition.«open».closure_0
  unfold commonware_storage.journal.contiguous.blobs.Partition.open_recovery.closure_0 at h
  simp only [M.onDrops_singleton, M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    pure_bind, core.ops.deref.Deref.deref,
    core.num.U64.to_be_bytes] at h ⊢
  rw [wp_bind] at h ⊢
  refine wp_mono h (fun f w1 hf => ?_) id (fun _ x => x) id
  rw [Post.bind_ok] at hf ⊢
  rw [wp_bind] at hf ⊢
  refine wp_mono hf (fun r w2 hr => ?_) id (fun _ x => x) id
  rw [Post.bind_ok] at hr ⊢
  cases r with
  | Err e =>
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
      commonware_storage.journal.Error.From_commonware_runtime_Error.from, wp_pure] at hr ⊢
    exact hr
  | Ok y =>
    simp only [core.ops.try_trait.Try.branch, pure_bind] at hr ⊢
    rw [wp_bind] at hr ⊢
    refine wp_mono hr (fun c w3 hc => ?_) id (fun _ x => x) id
    rw [Post.bind_ok] at hc ⊢
    rw [wp_bind] at hc ⊢
    refine wp_mono hc (fun cr w4 hcr => ?_) id (fun _ x => x) id
    rw [Post.bind_ok] at hcr ⊢
    simp only [Writer_Append.new, Writer_Recovering.«open», pure_bind, wp_bind, wp_await,
      new_eq_s, open_eq_s, wp_onDrop] at hcr ⊢
    refine wp_mono hcr (fun a w5 ha => ?_) id (fun _ x => x) id
    rw [Post.bind_ok] at ha ⊢
    refine wp_mono ha (fun r w6 hr6 => ?_) id (fun _ x => x) id
    rw [Post.bind_ok] at hr6 ⊢
    cases r with
    | Ok s =>
      simp only [wp_pure, Post.bind_ok, pure_bind] at hr6 ⊢
      exact hr6
    | Err e =>
      simp only [wp_pure, Post.bind_ok, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from] at hr6 ⊢
      exact hr6

/-- `P` of `open_recovery` as a post of `Partition::open`: the result is `appendOf` of a
result that `P` accepts. -/
def viaAppend {E : Type} (P : Post (core.result.Result (Writer (SBlob Storage) Recovering) E)) :
    Post (core.result.Result (Writer (SBlob Storage) Append) E) where
  ok r w := ∃ r0, r = appendOf r0 ∧ P.ok r0 w
  panic := P.panic
  crash := P.crash
  div := P.div

/-- Every fact of `Partition::open_recovery` of a blob is a fact of `Partition::open` of it,
for the append writer the copy makes. No hypotheses. -/
theorem wp_partition_open_of (p : commonware_storage.journal.contiguous.blobs.Partition Storage)
    (idx : U64)
    {P : Post (core.result.Result (Writer (SBlob Storage) Recovering)
      commonware_storage.journal.Error)} {w : World}
    (h : wp (commonware_storage.journal.contiguous.blobs.Partition.open_recovery.closure_0 p idx)
      P w) :
    wp (commonware_storage.journal.contiguous.blobs.Partition.«open».closure_0 p idx)
      (viaAppend P) w :=
  wp_partition_open p idx _ w (wp_mono h (fun r _ hr => ⟨r, rfl, hr⟩) id (fun _ x => x) id)

/-- The image `open` leaves of a blob without bytes is empty. -/
theorem openImage_empty (ps : Nat) : PagedOpen.openImage ps #[] = #[] := by
  simp [PagedOpen.openImage, PagedOpen.partScan, PagedOpen.trimmed, PagedOpen.keptPages,
    PagedOpen.lastValid, applyResize]

/--
A writer that `open` attached to a blob that held no byte holds none: its current page is page
0 and its logical size is 0. Premises: `AttachedG`, the durable length of the open
(`syncedLen = sizeOf`), and the visible bytes the image of the empty content.
-/
theorem attached_empty {ps : Nat} {nm : BlobName} {wr : Writer Blob Recovering}
    {g : PagedInv.Ghost} {w : World} {c : Bytes} (hat : AttachedG ps nm wr g w)
    (hsl : PagedInv.syncedLen (PagedInv.psOf wr) g = PagedInv.sizeOf wr)
    (hvis : g.f.visible = PagedOpen.openImage (PagedInv.psOf wr) c) (hc : c.size = 0) :
    PagedInv.sizeOf wr = 0 ∧ PagedInv.cpOf wr = 0 := by
  have hc0 : c = #[] := Array.eq_empty_of_size_eq_zero hc
  subst hc0
  have hv := hat.inv.vis.size
  rw [hvis, openImage_empty] at hv
  have h1 := hat.inv.synced_le
  have h2 := hat.inv.partLen_le
  have hps : 0 < PagedInv.psOf wr + 12 := by omega
  have hz : (PagedInv.cpOf wr + if wr.partial_page_state.isSome = true then 1 else 0) = 0 := by
    rcases Nat.eq_zero_or_pos (PagedInv.cpOf wr +
      if wr.partial_page_state.isSome = true then 1 else 0) with h0 | h0
    · exact h0
    · have := Nat.mul_le_mul_right (PagedInv.psOf wr + 12) h0
      simp only [List.size_toArray, List.length_nil] at hv
      omega
  have hcp : PagedInv.cpOf wr = 0 := by omega
  have hpp : wr.partial_page_state = none := by
    cases hq : wr.partial_page_state with
    | none => rfl
    | some _ => rw [hq] at hz; simp at hz
  have hpl : PagedInv.partLen wr = 0 := by unfold PagedInv.partLen; rw [hpp]
  refine ⟨?_, hcp⟩
  rw [hcp, hpl] at h1
  omega

end Commonware.Proofs.FixedJournal.R3W
