import Commonware.Proofs.PagedWriterBuild
import Commonware.Proofs.PagedTipLaws

/-!
# The page that the extracted writer builds for a partial page, through the buffer laws

`Writer::to_physical_pages` (`runtime/src/utils/buffer/paged/writer.rs`) for a partial page,
stated and proved from the laws of `Std/BufferLaws*.lean` only. The buffers it allocates are
handles into the memory of the world, so the page is what the returned handle shows.

```text
 IoBufs::len(full_pages) = 0      no full page
 IoBufs::default()                write_buffer, a new handle
 IoBufMut::with_capacity(ps + 12) padded, a new handle
 put_slice(partial), put_bytes(0, ps - partial.len), put_slice(record)
 freeze, IoBufs::append(write_buffer, frozen)
   -> write_buffer shows pageImage ps partial durable
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedBuild

open Commonware Commonware.Buf
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs
open Commonware.Proofs.PagedImage Commonware.Proofs.Paged
open Commonware.Proofs.PagedTip.Laws (Rest wp_seq wp_seq' unmoved_trans unmoved_tail view_empty)

/--
The page of a partial-page flush, as a handle. With an empty list of full pages,
`include_partial_page` set and a dirty partial page that fits the page size,
`to_physical_pages` returns a new handle that shows `PagedImage.pageImage` (the partial
page, zero padding up to the page size, and the record of `build_crc_record`, which keeps
`durable` in its slot), and the new active checksum in the slot `durable` does not use.

Premises: the list of full pages `fp` is valid with the other handles `hs` and shows no
byte, `hlt` (the partial page is shorter than a page, as `Buffer::partial` asserts),
`hdirty` (`partial_page_dirty` is true).
Outcomes. A `wp` fact: the call allocates and writes buffer memory.
- ok: `(io, some a)` with `io` valid with `fp` and `hs`, showing the page image, and `a`
  the new checksum. `fp` and `hs` are spared (`Spared`: their cells but shared counts are
  unchanged) and show the same bytes, and the rest of the world is unchanged. No cell that
  existed changed (`Stays`), and `io` reaches new cells only (`FootFrom`).
- panic, crash, div: none.
-/
theorem to_physical_pages_partial_wp {B Phase : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (self : Writer B Phase) (fp : IoBufs) (partial_page : Array U8)
    (flushed durable : Option ActiveChecksum) (hfp : Bufs w (.bufs fp :: hs))
    (hv : view w (.bufs fp) = some #[])
    (hlt : partial_page.size < (WriterEnv.pageSizeOf self.cache_ref).val.toNat)
    (hdirty : dirtyB 0 (core.slice.raw_len partial_page) flushed = true) :
    wp (Writer.to_physical_pages self fp partial_page true flushed durable)
      { ok := fun r w' =>
          r.2 = some (activeOf (newLen partial_page) (Std.crc32 partial_page) durable)
          ∧ Bufs w' (.bufs r.1 :: .bufs fp :: hs)
          ∧ view w' (.bufs r.1) = some (pageImage (WriterEnv.pageSizeOf self.cache_ref).val.toNat
              partial_page (oldP durable))
          ∧ Spared (.bufs fp :: hs) w w' ∧ Unmoved (.bufs fp :: hs) w w' ∧ Rest w w'
          ∧ Stays (foot w []) w w' ∧ FootFrom (foot w []) w w' [.bufs r.1] }
      w := by
  generalize hx : (WriterEnv.pageSizeOf self.cache_ref).val = x at hlt ⊢
  have hx16 := x.toNat_lt
  have hps : RInt.toInt (⟨x.toUInt64⟩ : Usize) = (x.toNat : Int) := rfl
  have hadd : Usize.add ⟨x.toUInt64⟩ (U64.toUsize 12) = pure ⟨(x.toNat + 12).toUInt64⟩ :=
    usize_add_eq _ _ _ (by rw [toInt_usize_ofNat _ (by omega), hps]; rfl)
  have hsz : partial_page.size < 2 ^ 64 := by omega
  have hlen : RInt.toInt (core.slice.raw_len partial_page) = (partial_page.size : Int) :=
    toInt_usize_ofNat _ hsz
  have hd := hdirty
  simp only [dirtyB, Bool.and_eq_true, bne_iff_ne, ne_eq] at hd
  have hpos : partial_page.size ≠ 0 := by
    intro h0
    apply hd.1
    apply RInt.toInt_inj.mp
    rw [hlen, h0]
    rfl
  have hne : ((⟨x.toUInt64⟩ : Usize) == 0) = false := by
    apply beq_eq_false_iff_ne.mpr
    intro h0
    have := congrArg RInt.toInt h0
    rw [hps] at this
    have h00 : RInt.toInt (0 : Usize) = 0 := rfl
    omega
  have hdiv : Usize.div (⟨(0 : Nat).toUInt64⟩ : Usize) ⟨x.toUInt64⟩ = pure 0 :=
    usize_div_eq _ _ _ (by rw [hps]; omega) (by
      show (0 : Int) = Int.tdiv ((0 : Nat).toUInt64.toNat : Int) _
      simp)
  have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
  unfold Writer.to_physical_pages
  simp only [WriterEnv.page_size, widen_usize_eq, pure_bind, hx, hadd]
  refine wp_seq' (bufs_len hfp) ?_
  rintro n w₀ ⟨hw, a, ha, hna⟩
  subst w₀
  rw [hv, Option.some.injEq] at ha
  subst ha
  rw [hna (by simp)]
  simp only [Array.size_empty, hne, massert, Bool.not_false, ite_true, pure_bind, hdiv]
  refine wp_seq (wp_and (wp_and (bufs_default hfp) (bufs_default_stays w))
    (bufs_default_fresh w)) ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim)
    (fun h => h.1.1.elim)
  rintro wb w₁ ⟨⟨⟨hb₁, hv₁, hk₁, hu₁⟩, hs₁⟩, hf₁⟩
  have hsub : Usize.sub ⟨x.toUInt64⟩ (core.slice.raw_len partial_page) =
      pure ⟨(x.toNat - partial_page.size).toUInt64⟩ :=
    usize_sub_eq _ _ _ (by rw [toInt_usize_ofNat _ (by omega), hps, hlen]; omega)
  have hnl : Usize.toU16 (core.slice.raw_len partial_page) = newLen partial_page := by
    apply RInt.toInt_inj.mp
    have hin : RInt.InRange U16 (RInt.toInt (core.slice.raw_len partial_page)) := by
      rw [hlen]
      simp [RInt.InRange]
      omega
    rw [Usize.toU16, RInt.toInt_cast_of_inRange _ hin, hlen]
    show (partial_page.size : Int) = ((UInt16.ofNat partial_page.size).toNat : Int)
    simp
    omega
  have hzc : ((x.toNat - partial_page.size).toUInt64).toNat = x.toNat - partial_page.size := by
    simp; omega
  have hgt : Usize.gt ⟨(x.toNat - partial_page.size).toUInt64⟩ 0 = true := by
    have h0 : RInt.toInt (0 : Usize) = 0 := rfl
    simp only [Usize.gt, RInt.gt,
      toInt_usize_ofNat _ (show x.toNat - partial_page.size < 2 ^ 64 by omega), h0]
    simp
    omega
  have hlim : (x.toNat + 12).toUInt64.toNat = x.toNat + 12 := by simp; omega
  simp only [hgt0, Bool.false_eq_true, ite_false, core.slice.Slice.len, partial_page_dirty_eq,
    hdirty, ite_true, commonware_cryptography.crc32.Crc32.checksum_eq, beq_self_eq_true,
    build_crc_record_eq, pure_bind, hsub, hgt, hnl, to_bytes_recordOf, bind_assoc,
    M.unwinding_pure]
  -- The padded page: a new allocation of one physical page. No step below panics, so the drops
  -- Rust runs on their unwind edges (the padded page, the write buffer) never run.
  refine wp_seq (M.wp_unwinding _ _ _ _ (by exact fun h => absurd h.1.1 (by simp only [hlim]; omega))
    (wp_and (wp_and (with_capacity _ hb₁) (with_capacity_stays _ w₁))
    (with_capacity_fresh _ w₁))) ?_
    (fun h => absurd h.1.1 (by simp only [hlim]; omega)) (fun _ h => h.1.1.elim)
    (fun h => h.1.1.elim)
  rintro p w₂ ⟨⟨⟨hb₂, hl₂, hc₂, h63, hk₂, hu₂⟩, hs₂⟩, hf₂⟩
  rw [hlim] at hc₂ h63
  -- The partial page, the zero padding and the record.
  rw [Commonware.LawProof.put_slice_lent _ _ [_, _]]
  refine wp_seq (M.wp_unwinding _ _ _ _ (by exact fun h => absurd h.1.1 (by rw [hl₂, hc₂]; omega))
    (wp_and (wp_and (Buf.put_slice partial_page hb₂ (by omega))
    (put_stays _ hb₂ (by omega))) (put_fresh _ hb₂ (by omega)))) ?_
    (fun h => absurd h.1.1 (by rw [hl₂, hc₂]; omega)) (fun _ h => h.1.1.elim)
    (fun h => h.1.1.elim)
  rintro ⟨⟨⟩, p₁⟩ w₃ ⟨⟨⟨hb₃, hv₃, hl₃, hc₃, hk₃, hu₃⟩, hs₃⟩, hf₃⟩
  rw [Commonware.LawProof.put_bytes_lent _ _ _ [_, _]]
  refine wp_seq (M.wp_unwinding _ _ _ _
    (by exact fun h => absurd h.1.1 (by simp only [hzc]; rw [hl₃, hc₃, hl₂, hc₂]; omega))
    (wp_and (wp_and (Buf.put_bytes 0 _ hb₃) (put_bytes_stays _ _ hb₃))
    (put_bytes_fresh _ _ hb₃))) ?_
    (fun h => absurd h.1.1 (by simp only [hzc]; rw [hl₃, hc₃, hl₂, hc₂]; omega))
    (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro ⟨⟨⟩, p₂⟩ w₄ ⟨⟨⟨hb₄, hv₄, hl₄, hc₄, hk₄, hu₄⟩, hs₄⟩, hf₄⟩
  simp only [hzc] at hv₄ hl₄
  have hrec := recordImage_size (oldP durable) (newLen partial_page) (Std.crc32 partial_page)
  rw [Commonware.LawProof.put_slice_lent _ _ [_, _]]
  refine wp_seq (M.wp_unwinding _ _ _ _
    (by exact fun h => absurd h.1.1 (by rw [hrec, hl₄, hc₄, hc₃, hl₃, hl₂, hc₂]; omega))
    (wp_and (wp_and (Buf.put_slice _ hb₄ (by rw [hrec]; omega))
    (put_stays _ hb₄ (by rw [hrec]; omega))) (put_fresh _ hb₄ (by rw [hrec]; omega)))) ?_
    (fun h => absurd h.1.1 (by rw [hrec, hl₄, hc₄, hc₃, hl₃, hl₂, hc₂]; omega))
    (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro ⟨⟨⟩, p₃⟩ w₅ ⟨⟨⟨hb₅, hv₅, -, -, hk₅, hu₅⟩, hs₅⟩, hf₅⟩
  -- Freeze the page and append it to the write buffer.
  refine wp_seq (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.1.elim) (wp_and (wp_and (Buf.freeze hb₅)
    (freeze_stays _ w₅ hb₅)) (freeze_fresh _ w₅ hb₅))) ?_ (fun h => h.1.1.elim)
    (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro y w₆ ⟨⟨⟨hb₆, hv₆, hk₆, hu₆⟩, hs₆⟩, hf₆⟩
  refine wp_seq (wp_and (wp_and (Buf.append (PagedTip.Laws.bufs_swap hb₆))
    (append_stays _ _ w₆ (PagedTip.Laws.bufs_swap hb₆)))
    (append_fresh _ _ w₆ (PagedTip.Laws.bufs_swap hb₆))) ?_
    (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro r w₇ ⟨⟨⟨hb₇, hv₇, hk₇, hu₇⟩, hs₇⟩, hf₇⟩
  rw [wp_pure]
  -- Every handle of the run is new: no cell of `w` changed, and `io` reaches new cells only.
  obtain ⟨hS₂, hP₂⟩ := PagedTip.Laws.frame_step hs₁ (FootFrom.nil _ w w₁) hs₂ hf₂
  obtain ⟨hS₃, hP₃⟩ := PagedTip.Laws.frame_step hS₂ hP₂ hs₃ hf₃
  obtain ⟨hS₄, hP₄⟩ := PagedTip.Laws.frame_step hS₃ hP₃ hs₄ hf₄
  obtain ⟨hS₅, hP₅⟩ := PagedTip.Laws.frame_step hS₄ hP₄ hs₅ hf₅
  obtain ⟨hS₆, hY⟩ := PagedTip.Laws.frame_step hS₅ hP₅ hs₆ hf₆
  have hW := PagedTip.Laws.footFrom_keeps (PagedTip.Laws.footFrom_keeps
    (PagedTip.Laws.footFrom_keeps (PagedTip.Laws.footFrom_keeps (PagedTip.Laws.footFrom_keeps
      hf₁ (by simp) hb₁ hk₂) (by simp) (forget hb₂) hk₃) (by simp) (forget hb₃) hk₄)
    (by simp) (forget hb₄) hk₅) (by simp) (forget hb₅) hk₆
  obtain ⟨hS₇, hR⟩ := PagedTip.Laws.frame_step hS₆ (hW.append hY) hs₇ hf₇
  have hwb : view w₆ (.bufs wb) = some #[] := by
    rw [hu₆ _ (by simp), hu₅ _ (by simp), hu₄ _ (by simp), hu₃ _ (by simp), hu₂ _ (by simp), hv₁]
  refine ⟨rfl, hb₇, ?_, ?_, ?_, ?_, hS₇, hR⟩
  · rw [hv₇, hwb, hv₆, hv₅, hv₄, hv₃, view_empty hb₂ hl₂]
    simp [pageImage]
  · exact (spared_of_keeps (keeps_trans_foot (keeps_trans_foot (keeps_trans_foot
      (keeps_trans_foot (keeps_trans_foot hk₁ (keeps_tail hk₂)) (keeps_tail hk₃))
      (keeps_tail hk₄)) (keeps_tail hk₅)) (keeps_tail hk₆))).trans hk₇
  · exact unmoved_trans (unmoved_trans (unmoved_trans (unmoved_trans (unmoved_trans
      (unmoved_trans hu₁ (unmoved_tail hu₂)) (unmoved_tail hu₃)) (unmoved_tail hu₄))
      (unmoved_tail hu₅)) (unmoved_tail hu₆)) hu₇
  · exact (PagedTip.Laws.Stays.rest hs₁).trans ((PagedTip.Laws.Stays.rest hs₂).trans
      ((PagedTip.Laws.Stays.rest hs₃).trans ((PagedTip.Laws.Stays.rest hs₄).trans
      ((PagedTip.Laws.Stays.rest hs₅).trans ((PagedTip.Laws.Stays.rest hs₆).trans
      (PagedTip.Laws.Stays.rest hs₇))))))

end Commonware.Proofs.PagedBuild
