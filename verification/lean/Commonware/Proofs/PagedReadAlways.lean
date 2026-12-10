import Commonware.Proofs.PagedBufsAlways
import Commonware.Proofs.Glue.PagedRead
import Commonware.Proofs.PagedWriterFootOpsShrink

/-!
# The page read of the paged buffer, in every visited world

`get_page_with_checksum_from_blob` reads one physical page of a blob, makes the reply one
buffer and validates its checksum (`Glue.Laws.get_page_spec`). The buffers it drops are the
ones it made, valid in the world where they drop (`Buf.Bufs`): such a drop reaches no
destructor of a foreign owner. So the forms below need no premise on the owners.

```text
 call                             premise                    every visited world
 validate_physical_page           Bufs of the page           each S kept by Stays
 get_page_with_checksum_from_blob an idle fresh world, the    each S kept by Stays and by
                                  blob open                   the reads of the blob
```
-/

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open Commonware.Proofs.Paged Commonware.Proofs.Glue Commonware.Proofs.Glue.Laws
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)

/--
`validate_physical_page` on a valid page: every world it passes through keeps each
predicate that `Stays` keeps.
Premises: the page is valid with the handles `hs` and shows `v`, fewer than `2^64` bytes,
and `S` is kept by every change `Stays` allows and holds at the start.
Outcomes: the claim covers every visited world of every outcome. `wp_validate_physical_page`
says which: ok or `Err(InvalidChecksum)`, never a panic, a crash or divergence.
-/
theorem validate_always {w : World} {page : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut page :: hs)) {v : Array U8} (hv : view w (.mut page) = some v)
    (hsz : v.size < 2 ^ 64) {S : World → Prop} (hS : ∀ fp, StaysStable fp S) (hw : S w) :
    (validate_physical_page page).Always S w := by
  unfold validate_physical_page
  refine always_bind_safe_unw (always_of_stays (as_ref_always page hb) (hS _) hw)
    (Buf.as_ref hb) id fun a w1 hs1 ha => ?_
  obtain ⟨rfl, ha⟩ := ha
  rw [hv, Option.some.injEq] at ha
  subst ha
  simp only [Checksum.validate_page_eq _ hsz, M.unwinding_pure, pure_bind]
  cases hres : pageResult v with
  | none =>
    -- An invalid page is dropped before the error returns.
    have hd := always_of_stays (drop_mut_always page hb) (hS _) hs1
    exact M.always_bind.mpr ⟨hd, fun _ w2 hr => M.always_pure.mpr (hd.result_ok hr)⟩
  | some c =>
    refine always_bind_safe_unw (always_of_stays (freeze_always page hb) (hS _) hs1)
      (Buf.freeze hb) id fun y w2 hs2 hy => ?_
    obtain ⟨hb2, hv2, -, -⟩ := hy
    simp only [usize_from_u16, pure_bind, M.unwinding_pure]
    have hr := core.ops.range.RangeTo.start_bound_eq (T := Usize)
    have he := core.ops.range.RangeTo.end_bound_eq (T := Usize)
    -- The checksum covers a prefix of the page: the slice is in range.
    have hle : (⟨c.len.toUInt64⟩ : Usize).val.toNat ≤ blen y := by
      obtain ⟨a, ha, hsa⟩ := Buf.buf_view hb2
      rw [hv2, hv] at ha
      cases ha
      have := pageResult_len_le hres
      have hn : (c.len.toUInt64).toNat = c.len.toNat := by simp
      show (c.len.toUInt64).toNat ≤ _
      omega
    refine always_bind_safe_unw
      (always_of_stays (slice_always y _ (hr _) (he _) rfl hb2) (hS _) hs2)
      (Buf.slice_to _ hb2) (fun h => h hle) fun z w3 hs3 hz => ?_
    obtain ⟨-, hb3, -, -, -⟩ := hz
    have hb3' : Bufs w3 (.buf y :: .buf z :: hs) := Buf.perm hb3 (List.Perm.swap _ _ _)
    -- The frozen page is dropped: the slice keeps its bytes.
    refine always_bind_safe_unw (always_of_stays (drop_buf_always y hb3') (hS _) hs3)
      (Buf.drop_buf hb3') id fun _ w4 hs4 _ => ?_
    exact M.always_pure.mpr hs4

/--
`get_page_with_checksum_from_blob` on the model blob: every world it passes through keeps each
predicate that the reads of the blob and `Stays` keep. The form of `within_get_page_ro` for
one world.
Premises: nothing in flight, the world is fresh, the blob is open, and `S` is kept by the
effects of a read of the blob and by every change `Stays` allows, and holds at the start.
Outcomes: the claim covers every visited world of every outcome, a crash at the read
included. `Glue.Laws.get_page_spec` says which: never a panic or divergence.
-/
theorem get_page_always {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hne : w.disk.handle? b.id ≠ none) (q ps : U64) (o : commonware_runtime.ReadOptions)
    {S : World → Prop} (hR : World.Stable (PagedFoot.ReadOwn b.id) S)
    (hS : ∀ fp, StaysStable fp S) (hw : S w) :
    (get_page_with_checksum_from_blob.closure_0 b q ps o).Always S w := by
  unfold get_page_with_checksum_from_blob.closure_0
  rw [M.onDrops_pure_bind, M.always_onDrops]
  have hpp : (physical_page q ps).Always S w :=
    (PagedFootOps.within_physical_page (A := fun _ => False) q ps).always
      ⟨fun _ h => h.elim, fun _ h => h.elim⟩ hw
  refine always_bind_safe hpp (physical_page_spec q ps w) fun r w1 hs1 hr => ?_
  obtain ⟨rfl, hr⟩ := hr
  split at hr
  · obtain ⟨off, len, rfl, -, -⟩ := hr
    simp only [core.ops.try_trait.Try.branch, pure_bind, blob_read_at_world]
    -- The read: its reply as a new buffer, valid and of fewer than 2^63 bytes.
    have hrd := PagedFoot.within_readAtFut_ro (b := b) off len
    refine always_bind_safe (hrd.always hR hw)
      (wp_readAtFut (Q := {
          ok := fun r w2 => ∀ y, r = .Ok y →
            Bufs w2 [.muts y] ∧ ∃ v, view w2 (.muts y) = some v ∧ v.size < 2 ^ 63
          crash := fun _ => True })
        hi hf hne off len (Buf.bufs_nil _) (fun _ => trivial)
        (fun _ _ _ _ h => nomatch h)
        (fun _ bytes hrb y w2 hb2 hv2 _ _ _ _ y' hy => by
          cases hy
          exact ⟨hb2, bytes, hv2, completion_read_size_lt hrb⟩))
      fun r w2 hs2 hq => ?_
    cases r with
    | Err e =>
      simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from]
      exact M.always_pure.mpr hs2
    | Ok y =>
      obtain ⟨hb2, v, hv2, hv63⟩ := hq y rfl
      simp only [pure_bind]
      -- The reply as one buffer, then its checksum.
      refine always_bind_safe (always_of_stays (coalesce_always y hb2) (hS _) hs2)
        (Buf.coalesce hb2 fun v' hv' => by rw [hv2] at hv'; cases hv'; exact hv63)
        fun m w3 hs3 hm => ?_
      obtain ⟨hb3, hv3, -, -⟩ := hm
      have hv3' : view w3 (.mut m) = some v := hv3.trans hv2
      have hv64 : v.size < 2 ^ 64 := by omega
      refine always_bind_safe_unw (validate_always hb3 hv3' hv64 hS hs3)
        (wp_validate_physical_page hb3 hv3' hv64) id fun _ w4 hs4 _ => ?_
      exact M.always_pure.mpr hs4
  · subst hr
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact M.always_pure.mpr hs1

end Commonware.Proofs.PagedAlways
