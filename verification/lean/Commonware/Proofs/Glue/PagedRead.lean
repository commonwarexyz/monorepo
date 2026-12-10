import Commonware.Proofs.AwaitMarks
import Commonware.Glue.Instances
import Commonware.Glue.ReadLaws
import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Proofs.PagedArith
import Commonware.Proofs.PagedValidate

/-!
# End to end: reading one page of a paged blob

`get_page_with_checksum_from_blob` and `validate_physical_page` of
`runtime/src/utils/buffer/paged/mod.rs`, extracted, run against the storage model.

```text
 physical_page page_num page_size      offset = page_num * (page_size + 12), len = page_size + 12
        |  overflow -> Err OffsetOverflow, no request issued
        v
 Blob::read_at(offset, len).await      one request on the model blob
        |  answer 1 -> the process dies with the read in flight
        |  Err e    -> Err (the error of the read)
        v
 validate_physical_page                pageResult of the bytes read
        |  none     -> Err InvalidChecksum
        v
 Ok (the first c.len bytes of the page, c)
```

The statements hold for every idle fresh world: every disk, every oracle. The function never
panics, never diverges, and never changes the disk. The forms of the namespace `Laws` read the
returned buffer in the memory of the world, through `Std/BufferLaws.lean`.
-/

namespace Commonware.Proofs.Glue

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Paged
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)

/-- `usize::from(u16)` is the lossless widening. -/
theorem usize_from_u16 (x : U16) :
    core.convert.From.from (Self := Usize) x = pure (⟨x.toUInt64⟩ : Usize) := rfl

/-- An accepted checksum covers a prefix of the page. -/
theorem pageResult_len_le {view : Array U8} {c : ActiveChecksum} (h : pageResult view = some c) :
    c.len.toNat ≤ view.size := by
  obtain ⟨⟨h12, _, hle, _⟩, hslot⟩ := pageResult_sound view c h
  rw [hslot] at hle
  have hle' : c.len.toNat ≤ view.size - 12 := hle
  omega

/-- The request of one page read: the physical page `page_num` of `page_size` byte pages. -/
def pageRequest (b : Blob) (page_num page_size : U64) : Request :=
  .read b.id (page_num.toNat * (page_size.toNat + 12)) (page_size.toNat + 12)

/-- The physical page position fits a `u64`. Otherwise the call returns `OffsetOverflow`. -/
def PageFits (page_num page_size : U64) : Prop :=
  page_size.toNat + 12 < 2 ^ 64 ∧ page_num.toNat * (page_size.toNat + 12) < 2 ^ 64

/-- The ways a read of `len` bytes at `off` of a blob with visible bytes `v` can fail. -/
def ReadError (v : Bytes) (off len : Nat) (e : Error) : Prop :=
  (∃ c, e = .injected c) ∨
    (e = .offsetOverflow ∧ (u64Max < off + dataOffset + len ∨ bufMax < len)) ∨
    ((e = .blobInsufficientLength ∨ (e = .offsetOverflow ∧ fileMax < off + dataOffset + len)) ∧
      v.size < off + len)

/-! ## The page read in the memory of the world

The forms below read the page buffers through `Std/BufferLaws.lean`: the buffer a read
returns is a handle into the memory of the world.
A caller names the handles it holds (`hs`). The read keeps them valid, keeps their cells and
the bytes they show, and changes no cell that existed before it.

```text
 w        Bufs w hs
 read     w.after req: the reply, the same cells           Glue.wp_readAtFut
 readOut  a new IoBufsMut of the bytes read, new cells     Buf.readOut_spec
 coalesce one IoBufMut of them                             Buf.coalesce
 validate as_ref, validate_page, freeze, slice ..c.len     wp_validate_physical_page
 w'       Bufs w' (pageHandles r ++ hs), every cell of w unchanged
```
-/

namespace Laws

open Commonware.Buf (Handle Bufs Keeps Spared Unmoved Stays FootFrom foot view)

/-- The handle a page read hands to its caller: the logical bytes of an accepted page. -/
def pageHandles : RRes (IoBuf × ActiveChecksum) → List Handle
  | .Ok (buf, _) => [.buf buf]
  | .Err _ => []

@[simp] theorem pageHandles_ok (buf : IoBuf) (c : ActiveChecksum) :
    pageHandles (.Ok (buf, c)) = [.buf buf] := rfl

@[simp] theorem pageHandles_err (e : commonware_runtime.Error) :
    pageHandles (.Err e : RRes (IoBuf × ActiveChecksum)) = [] := rfl

/-- What `validate_physical_page` returns for a page with readable bytes `v`: the logical
bytes the accepted checksum covers, shown by the returned buffer in `w`, or
`InvalidChecksum` when no slot verifies. -/
def PageIn (w : World) (v : Array U8) : RRes (IoBuf × ActiveChecksum) → Prop
  | .Ok (buf, c) => pageResult v = some c ∧ view w (.buf buf) = some (v.extract 0 c.len.toNat)
  | .Err e => e = .InvalidChecksum ∧ pageResult v = none

/-- The first of valid handles is valid on its own. -/
theorem bufs_head {w : World} {h : Handle} : ∀ {hs : List Handle}, Bufs w (h :: hs) → Bufs w [h]
  | [], hb => hb
  | _ :: _, hb => bufs_head (Buf.forget (Buf.perm hb (List.Perm.swap _ _ _)))

/-- Two buffer calls: the first keeps the rest of the world outside `fp` and makes `hs` from the
cells of `fp` and new cells, the second changes only cells `hs` reach. Together they keep the
rest of the world outside `fp`. -/
theorem stays_fresh_trans {fp : List Nat} {w w₁ w₂ : World} {hs : List Handle}
    (h₁ : Stays fp w w₁) (hf : FootFrom fp w w₁ hs) (h₂ : Stays (foot w₁ hs) w₁ w₂) :
    Stays fp w w₂ := by
  obtain ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1, l1, k1⟩ := h₁
  obtain ⟨a2, b2, c2, d2, e2, f2, x2, y2, g2, l2, k2⟩ := h₂
  refine ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    x2.trans x1, y2.trans y1, Nat.le_trans g1 g2, Nat.le_trans l1 l2, fun c hc hfp => ?_⟩
  exact (k2 c (Nat.lt_of_lt_of_le hc l1) (hf.not_mem hfp hc)).trans (k1 c hc hfp)

/-- Handles made from the cells of handles that were made from `fp` and new cells reach only
cells of `fp` and new cells. -/
theorem footFrom_trans {fp : List Nat} {w w₁ w₂ : World} {hs ys : List Handle}
    (h₁ : FootFrom fp w w₁ hs) (h₂ : FootFrom (foot w₁ hs) w₁ w₂ ys)
    (hl : w.cells.length ≤ w₁.cells.length) : FootFrom fp w w₂ ys := by
  intro c hc
  rcases h₂ c hc with h | h
  · exact h₁ c h
  · exact Or.inr (Nat.le_trans hl h)

/--
`validate_physical_page` on a buffer in memory. Premises: the page is valid with the handles
`hs` and shows `v`, less than `2^64` bytes as every Rust slice. Outcomes: ok with
`PageIn` of `v`, the returned buffer valid with `hs`, `hs` keep their cells and bytes,
and only cells the page reaches changed (`Stays`), the returned buffer made of them and new
cells. Never a panic, a crash or divergence.
-/
theorem wp_validate_physical_page {w : World} {page : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut page :: hs)) {v : Array U8} (hv : view w (.mut page) = some v)
    (hsz : v.size < 2 ^ 64) :
    wp (validate_physical_page page)
      { ok := fun r w' => PageIn w' v r ∧ Bufs w' (pageHandles r ++ hs) ∧
          Spared hs w w' ∧ Unmoved hs w w' ∧ Stays (foot w [.mut page]) w w' ∧
          FootFrom (foot w [.mut page]) w w' (pageHandles r) } w := by
  unfold validate_physical_page
  rw [wp_bind]
  refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
  refine wp_mono (Buf.as_ref hb) ?_ False.elim (fun _ => False.elim) False.elim
  rintro a w1 ⟨hw1, ha⟩
  rw [hv] at ha
  cases ha
  rw [hw1, Post.bind_ok]
  simp only [Checksum.validate_page_eq _ hsz, M.unwinding_pure]
  cases hres : pageResult v with
  | none =>
    -- An invalid page is dropped before the error returns.
    simp only [pure_bind]
    rw [wp_bind]
    refine wp_mono (Buf.wp_and (Buf.drop_mut hb) (Buf.drop_mut_stays page w hb))
      (fun _ w' h => ?_) (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
    obtain ⟨⟨hb', hk', hu'⟩, hs'⟩ := h
    rw [Post.bind_ok, wp_pure]
    refine ⟨⟨rfl, hres⟩, hb', Buf.spared_of_keeps hk', hu', hs', fun c hc => ?_⟩
    rw [pageHandles_err, Buf.foot_nil] at hc
    cases hc
  | some c =>
    simp only [pure_bind]
    rw [wp_bind]
    refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
    refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.wp_and (Buf.freeze hb)
      (Buf.freeze_stays page w hb)) (Buf.freeze_fresh page w hb)) (Buf.freeze_lone hb)) ?_
      (fun h => h.1.1.1.elim) (fun _ h => h.1.1.1.elim) (fun h => h.1.1.1.elim)
    rintro y w2 ⟨⟨⟨⟨hb2, hv2, hk2, hu2⟩, hs2⟩, hf2⟩, hl2⟩
    rw [Post.bind_ok]
    simp only [usize_from_u16, pure_bind, M.unwinding_pure]
    rw [wp_bind]
    refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
    have hr := core.ops.range.RangeTo.start_bound_eq (T := Usize)
    have he := core.ops.range.RangeTo.end_bound_eq (T := Usize)
    refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.wp_and (Buf.slice_to _ hb2)
      (Buf.slice_stays y _ w2 (hr _) (he _) rfl hb2))
      (Buf.slice_fresh y _ w2 (hr _) (he _) rfl hb2)) (Buf.slice_foot y _ w2 (hr _) (he _) rfl hb2))
      ?_ (fun h => ?_) (fun _ h => absurd hl2 h.1.1.1.2.1) (fun h => h.1.1.1.elim)
    · rintro z w3 ⟨⟨⟨⟨-, hb3, hv3, hk3, hu3⟩, hs3⟩, hf3⟩, hfy⟩
      -- The frozen page is dropped: the slice keeps its bytes.
      rw [Post.bind_ok, wp_bind]
      have hb3' : Bufs w3 (.buf y :: .buf z :: hs) := Buf.perm hb3 (List.Perm.swap _ _ _)
      refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
      refine wp_mono (Buf.wp_and (Buf.drop_buf hb3') (Buf.drop_buf_stays y w3 hb3'))
        (fun _ w4 h => ?_) (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
      obtain ⟨⟨hb4, hk4, hu4⟩, hs4⟩ := h
      rw [Post.bind_ok, wp_pure]
      have hl3 : w.cells.length ≤ w3.cells.length :=
        Nat.le_trans hs2.2.2.2.2.2.2.2.2.2.1 hs3.2.2.2.2.2.2.2.2.2.1
      have hz : foot w4 [.buf z] = foot w3 [.buf z] :=
        (hk4.mono fun x hx => by simp at hx; simp [hx]).foot (bufs_head hb3)
      have hn : (c.len.toUInt64).toNat = c.len.toNat := by simp
      refine ⟨⟨hres, ?_⟩, hb4, ?_, ?_,
        stays_fresh_trans (stays_fresh_trans hs2 hf2 hs3)
          (footFrom_trans hf2 hfy hs2.2.2.2.2.2.2.2.2.2.1)
          hs4, fun d hd => ?_⟩
      · rw [hu4 _ (List.mem_cons_self ..), hv3, hv2, hv, hn]
        rfl
      · exact ((Buf.spared_of_keeps hk2).trans hk3).trans hk4.tail
      · exact fun x hx => (hu4 x (List.mem_cons_of_mem _ hx)).trans
          ((hu3 x (List.mem_cons_of_mem _ hx)).trans (hu2 x hx))
      · rw [show foot w4 (pageHandles (.Ok (z, c))) = foot w3 [.buf z] from hz] at hd
        exact footFrom_trans hf2 hf3 hs2.2.2.2.2.2.2.2.2.2.1 d hd
    · obtain ⟨a, ha, hsa⟩ := Buf.buf_view hb2
      rw [hv2, hv] at ha
      cases ha
      have hle := pageResult_len_le hres
      have hp := h.1.1
      have hn : (c.len.toUInt64).toNat = c.len.toNat := by simp
      rw [hn] at hp
      omega

/--
What a page read returns, its buffer read in `w`, in terms of the visible bytes `v` of the
blob. `page` is the physical page: `page_size + 12` bytes at `page_num * (page_size + 12)`.
Either the page is inside the blob and the result is `PageIn` of it, or the read failed with
the error of the read.
-/
def PageOutcome (w : World) (v : Bytes) (page_num page_size : U64)
    (r : RRes (IoBuf × ActiveChecksum)) : Prop :=
  let off := page_num.toNat * (page_size.toNat + 12)
  let len := page_size.toNat + 12
  (off + len ≤ v.size ∧ PageIn w (v.extract off (off + len)) r) ∨
    ∃ me, r = .Err (ofModel me) ∧ ReadError v off len me

/-- Every cell of `w` is unchanged in `w'` and none disappeared. -/
theorem keeps_all_of_stays {w w₁ w' : World} (hc : w₁.cells = w.cells) (h : Stays [] w₁ w') :
    Keeps (List.range w.cells.length) w w' := by
  obtain ⟨-, -, -, -, -, -, -, -, -, hl, hk⟩ := h
  rw [hc] at hl hk
  exact ⟨hl, fun i hi => hk i (List.mem_range.mp hi) (fun h => nomatch h)⟩

/--
End to end, for every idle fresh world and every handle of the run: a page read returns a
`PageOutcome` of the visible bytes of the blob, its buffer a new handle in memory.

Premises: nothing in flight, the world is fresh, `b` is a handle of the run on the file `f`,
and the handles `hs` the caller holds are valid.

Outcomes.
- ok: `PageOutcome` of `f.visible` in `w'`. The disk is as in `w`, nothing is pending and
  `w'` is fresh. The returned buffer is valid with `hs` and reaches new cells only
  (`FootFrom`), `hs` keep their cells and bytes, and no cell of `w` changed. A page
  position that does not fit a `u64` gives `Err(OffsetOverflow)` with `w' = w`.
- crash: at the read, with the read in flight and the disk unchanged.
- panic, divergence: never.
-/
theorem get_page_spec {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    {f : File} (hh : w.disk.handle? b.id = some f) (page_num page_size : U64)
    (options : commonware_runtime.ReadOptions) {hs : List Handle} (hb : Bufs w hs) :
    wp (do
      let fut ← get_page_with_checksum_from_blob b page_num page_size options
      Future.await fut)
      { ok := fun r w' => PageOutcome w' f.visible page_num page_size r ∧ w'.disk = w.disk ∧
          w'.pending = [] ∧ w'.Fresh ∧ Bufs w' (pageHandles r ++ hs) ∧
          Keeps (foot w hs) w w' ∧ Unmoved hs w w' ∧ Keeps (List.range w.cells.length) w w' ∧
          (¬PageFits page_num page_size → r = .Err .OffsetOverflow ∧ w' = w) ∧
          FootFrom [] w w' (pageHandles r)
        crash := fun w' => PageFits page_num page_size ∧
          w' = w.cutAt (pageRequest b page_num page_size) } w := by
  have hne : w.disk.handle? b.id ≠ none := by rw [hh]; exact fun h => nomatch h
  unfold get_page_with_checksum_from_blob
  simp only [pure_bind]
  unfold get_page_with_checksum_from_blob.closure_0
  rw [M.onDrops_pure_bind, wp_await, wp_onDrops, wp_bind]
  refine wp_mono (physical_page_spec page_num page_size w) ?_ False.elim (fun _ => False.elim)
    False.elim
  intro r w' hpost
  obtain ⟨hw, hr⟩ := hpost
  rw [hw]
  by_cases hfit : PageFits page_num page_size
  · have hr : ∃ off len, r = .Ok (off, len) ∧
        off.toNat = page_num.toNat * (page_size.toNat + 12) ∧
        len.val.toNat = page_size.toNat + 12 := by
      have hfit' := hfit
      unfold PageFits at hfit'
      simpa only [hfit', and_self, ite_true] using hr
    obtain ⟨off, len, rfl, hoff, hlen⟩ := hr
    have hreq : (Request.read b.id off.toNat len.val.toNat) =
        pageRequest b page_num page_size := by
      unfold pageRequest; rw [hoff, hlen]
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, blob_read_at_world,
      wp_bind, wp_await]
    have hk1 : Keeps (foot w hs) w (w.after (pageRequest b page_num page_size)) :=
      Buf.keeps_of_cells rfl
    have hfr1 := Buf.frame hb hk1
    apply wp_readAtFut hi hf hne off len hb
    · intro _
      rw [Post.bind_crash, hreq]
      exact ⟨hfit, rfl⟩
    · intro _ e he
      rw [Post.bind_ok]
      simp only [pure_bind, wp_pure, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from]
      rw [hreq] at he ⊢
      refine ⟨Or.inr ⟨e, rfl, ?_⟩, completion_read_disk _ _ _ _, hi, hf.after _,
        hfr1.1, hk1, hfr1.2, Buf.keeps_of_cells rfl, fun h => absurd hfit h,
        fun _ hc => by simp [pageHandles, Buf.foot_nil] at hc⟩
      unfold pageRequest at he
      rcases completion_read_err hh he with ⟨c, -, rfl⟩ | h | h
      · exact Or.inl ⟨c, rfl⟩
      · exact Or.inr (Or.inl h)
      · exact Or.inr (Or.inr h)
    · intro _ bytes hrb y w2 hb2 hv2 hs2 hf2 hk2 hu2
      rw [hreq] at hrb hs2 hf2 hk2 hu2
      rw [Post.bind_ok]
      simp only [pure_bind]
      rw [wp_bind]
      have hn : ∀ v, Buf.view w2 (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
        rw [hv2] at hv; cases hv; unfold pageRequest at hrb; exact completion_read_size_lt hrb
      refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.coalesce hb2 hn)
        (Buf.coalesce_stays y w2 hb2)) (Buf.coalesce_fresh y w2 hb2)) ?_ (fun h => h.1.1.elim)
        (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
      rintro m w3 ⟨⟨⟨hb3, hv3, hk3, hu3⟩, hs3⟩, hf3⟩
      unfold pageRequest at hrb
      have hsize : bytes.size = page_size.toNat + 12 := completion_read_size hh hrb
      rw [Post.bind_ok, wp_bind]
      refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
      refine wp_mono (wp_validate_physical_page hb3 (hv3.trans hv2)
          (by rw [hsize]; exact hfit.1)) ?_ False.elim (fun _ => False.elim) False.elim
      rintro res w4 ⟨hpi, hb4, hk4, hu4, hs4, hf4⟩
      rw [Post.bind_ok, wp_pure]
      have hs13 := stays_fresh_trans hs2 hf2 hs3
      have hs14 := stays_fresh_trans hs13 (footFrom_trans hf2 hf3 hs2.2.2.2.2.2.2.2.2.2.1) hs4
      obtain ⟨hd, hp, hdn, hnx, -, -, -, -, -, -, -⟩ := id hs14
      obtain ⟨rfl, hrange⟩ := completion_read_ok hh hrb
      have hin : page_num.toNat * (page_size.toNat + 12) + (page_size.toNat + 12) ≤
          f.visible.size := by omega
      refine ⟨Or.inl ⟨hin, hpi⟩, ?_, by rw [hp]; exact hi, ?_, hb4, ?_, ?_,
        keeps_all_of_stays (w := w) (w₁ := w.after (pageRequest b page_num page_size)) rfl
          hs14, fun h => absurd hfit h, ?_⟩
      · rw [hd, World.after_disk]
        exact completion_read_disk _ _ _ _
      · have hf1 := hf.after (pageRequest b page_num page_size)
        exact ⟨by rw [hdn, hnx]; exact hf1.done, by rw [hp, hnx]; exact hf1.pending⟩
      · exact Buf.keeps_mono (keeps_all_of_stays (w := w)
          (w₁ := w.after (pageRequest b page_num page_size)) rfl hs14)
          fun c hc => List.mem_range.mpr (Buf.foot_lt hb c hc)
      · exact fun x hx => (hu4 x hx).trans ((hu3 x hx).trans ((hu2 x hx).trans (hfr1.2 x hx)))
      · -- The page buffer was read into new cells.
        have h4 := footFrom_trans (footFrom_trans hf2 hf3 hs2.2.2.2.2.2.2.2.2.2.1) hf4
          hs13.2.2.2.2.2.2.2.2.2.1
        intro c hc
        rcases h4 c hc with h | h
        · simp [Buf.foot_nil] at h
        · exact Or.inr h
  · have hr : r = .Err .OffsetOverflow := by
      have hfit' := hfit
      unfold PageFits at hfit'
      simpa only [hfit', ite_false] using hr
    subst hr
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    rw [wp_pure]
    refine ⟨Or.inr ⟨.offsetOverflow, rfl, Or.inr (Or.inl ⟨rfl, Or.inl ?_⟩)⟩, rfl, hi, hf, hb,
      Buf.keeps_refl _ _, fun _ _ => rfl, Buf.keeps_refl _ _, fun _ => ⟨rfl, rfl⟩,
      fun _ hc => by simp [pageHandles, Buf.foot_nil] at hc⟩
    unfold PageFits at hfit
    unfold u64Max dataOffset
    omega

end Laws

/--
Crash closure of a page read, for every invariant `I` on disks: if every crash state of the
world satisfies `I` before the call, the same holds wherever the call stops, at its return
and at a crash. The read mutates nothing, so the disk is the same.
-/
theorem get_page_crashSafe {w : World} (hi : w.pending = []) (hf : w.Fresh)
    {b : Blob} {f : File} (hh : w.disk.handle? b.id = some f) (page_num page_size : U64)
    (options : commonware_runtime.ReadOptions) (I : Disk → Prop) (hs : CrashSafe I w) :
    wp (do
      let fut ← get_page_with_checksum_from_blob b page_num page_size options
      Future.await fut)
      (crashSafePost I fun _ w' => w'.disk = w.disk) w := by
  refine wp_mono (Laws.get_page_spec hi hf hh page_num page_size options (Buf.bufs_nil w))
    (fun _ w' h => ?_) False.elim (fun w' h => ?_) False.elim
  · obtain ⟨-, hd, hi', -⟩ := h
    refine ⟨?_, hd⟩
    intro d hd'
    apply hs d
    unfold crashStates inflight at hd' ⊢
    rw [hd, hi'] at hd'
    rw [hi]
    exact hd'
  · rw [h.2]
    exact Commonware.Glue.CrashSafe.cutAt hs hi rfl

end Commonware.Proofs.Glue
