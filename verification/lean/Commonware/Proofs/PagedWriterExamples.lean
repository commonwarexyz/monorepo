import Commonware.Proofs.PagedExamples
import Commonware.Proofs.PagedWriterCrash

/-!
# The premises of the partial-page rewrite theorems are satisfiable

One instance for all premises of `rewrite_crash_bytes_old_new_or_collision` at once, for every
value of the uninterpreted `crc32`. The durable page is `exPage` of `PagedExamples.lean`: one
payload byte, its checksum in the first slot, a zero second slot.

```text
 d        = exPage                               validates to (First, 1, crc32 [1])
 payload  = [1]                                  extends the durable prefix
 img      = pageImage 1 [1] (old in First)       the page the writer submits
 m        = img                                  the crash image in which every byte landed
```

The storage premise `hpre` of `write_page_image_crashSafe` holds in every world whose durable
page is `d0` with nothing logged (`crashSafe_kept_of_settled`). The conversion premise
`hinto` holds for the identity conversion that the flush uses, in the world that the generated
`From<Vec<u8>> for IoBufs` of the image leaves, from any world, with the same disk and
requests (`hinto_satisfiable`).
-/

namespace Commonware.Proofs.Paged

open Commonware
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.PagedImage

theorem exPage_inert : inertB exPage exChecksum = true := by
  rw [inertB_iff exPage exChecksum (by rw [exPage_size]; omega), exPage_footer]
  exact Or.inl rfl

theorem exPayload_extends (i : Nat) (hi : i < exChecksum.len.toNat) :
    (#[1] : Array U8)[i]? = exPage[i]? := by
  have h0 : i = 0 := by
    have : exChecksum.len.toNat = 1 := rfl
    omega
  subst h0
  simp [exPage]

/-- Every premise of `rewrite_crash_bytes_old_new_or_collision` holds for the example, so its
conclusion does. -/
theorem ex_rewrite_bytes (w : World) :
    let m := pageImage 1 #[1] (oldOf exChecksum)
    wp (Checksum.validate_page m)
      { ok := fun res w' => w' = w ∧
          ((res = some exChecksum ∧
              m.extract 0 exChecksum.len.toNat = exPage.extract 0 exChecksum.len.toNat) ∨
            (res = some ⟨otherSlot exChecksum.slot, newLen #[1], Std.crc32 #[1]⟩ ∧
              m.extract 0 (#[1] : Array U8).size = #[1]) ∨
            (res = some ⟨otherSlot exChecksum.slot, newLen #[1], Std.crc32 #[1]⟩ ∧
              m.extract 0 (#[1] : Array U8).size ≠ #[1] ∧
              Std.crc32 (m.extract 0 (#[1] : Array U8).size) = Std.crc32 #[1]) ∨
            (res = some (slotChecksum m (otherSlot exChecksum.slot)) ∧
              SlotCollision m (otherSlot exChecksum.slot)
                (slotOf (footer exPage) (otherSlot exChecksum.slot))
                (newLen #[1], Std.crc32 #[1]))) } w :=
  rewrite_crash_bytes_old_new_or_collision exPage (by rw [exPage_size]; decide) exChecksum
    exPage_validates 1 exPage_size (by decide) #[1] (by decide) exPayload_extends exPage_inert _
    (Mix.right _ _ (by rw [pageImage_size _ _ _ (by decide), exPage_size])) w

/--
The conversion premise `hinto` of `write_page_image_crashSafe` can hold for the identity
conversion of `IoBufs`, which the flush uses. From every world `w`, the generated
`From<Vec<u8>> for IoBufs` of the image returns a chunk list that shows the image, in a world
`w₀` with the disk, the requests and the ticket counter of `w`. In `w₀` the identity
conversion of that list meets `hinto`.

Premise: the image has fewer than `2 ^ 63` bytes, as every Rust `Vec<u8>` does.
Outcomes: the conversion returns in `w₀` with the claim of `hinto`. No panic, UB, crash or
divergence.
-/
theorem hinto_satisfiable (img : Array U8) (hn : img.size < 2 ^ 63) (w : World) :
    ∃ (bufs : commonware_runtime.iobuf.bufs.IoBufs) (w₀ : World),
      w₀.disk = w.disk ∧ w₀.pending = w.pending ∧ w₀.done = w.done ∧ w₀.next = w.next ∧
      wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
        { ok := fun io w₁ => (∃ hs, Buf.Bufs w₁ (.bufs io :: hs))
            ∧ Buf.view w₁ (.bufs io) = some img ∧ w₁.disk = w₀.disk
            ∧ w₁.pending = w₀.pending ∧ w₁.done = w₀.done ∧ w₁.next = w₀.next } w₀ := by
  have h := Buf.wp_and (Buf.bufs_from_vec img (Buf.bufs_nil w) hn)
    (Buf.bufs_from_vec_stays img w (by omega))
  unfold wp at h
  cases hr : (core.convert.From.«from» (Self := commonware_runtime.iobuf.bufs.IoBufs)
      img).result w with
  | ok y w₀ =>
    rw [hr] at h
    obtain ⟨⟨hb, hv, -, -⟩, hs⟩ := h
    refine ⟨y, w₀, hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1, ?_⟩
    show wp (pure y) _ w₀
    rw [wp_pure]
    exact ⟨⟨[], hb⟩, hv, rfl, rfl, rfl, rfl⟩
  | _ => rw [hr] at h; simp [Post.holds] at h

end Commonware.Proofs.Paged
