import Commonware.Proofs.PagedPageLone

/-!
# A page read touches no cell that existed before it

`get_page_with_checksum_from_blob` reads a physical page into a new buffer, coalesces it,
freezes it, slices the logical bytes and drops the frozen buffer. Each of these calls changes
only cells of the buffer it takes, and each buffer it makes reaches only new cells:

```text
 step                       cells of w it may change     cells the result reaches
 Blob::read_at              none                         new
 coalesce, freeze           those of the read buffer     those of the read buffer, new
 slice(..n), drop           those of the frozen buffer   those of the frozen buffer, new
 the whole page read        none                         new
```

So every cell that existed before the read keeps its slot (`CellsOut []`), and a handle that
was the only one of its allocation stays so (`LawProof.lone_cellsOut`): `Lone` reads the
owner cell, the record and the count, which exist.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- A cell that exists keeps its value where every cell that existed keeps its slot. -/
theorem cellAs_cellsOut {T : Type} [Cell T] {w w' : World} (h : CellsOut [] w w') {c : Nat}
    {x : T} (hx : cellAs (T := T) w c = some x) : cellAs (T := T) w' c = some x := by
  unfold cellAs at hx ⊢
  cases hw : w.cells[c]? with
  | none => rw [hw] at hx; exact nomatch hx
  | some s =>
    rw [hw] at hx
    rw [h.slot List.not_mem_nil hw]
    exact hx

/-- The record a word names is the same where every cell that existed keeps its slot. -/
theorem recordAt_cellsOut {D' : Decoders} {w w' : World} (h : CellsOut [] w w') {word : Ptr}
    {p : Nat × RecordV} (hp : recordAt D' w word = some p) : recordAt D' w' word = some p := by
  unfold recordAt at hp ⊢
  split at hp
  · rename_i r bb s
    unfold allocOf at hp ⊢
    cases ha : cellAs (T := Alloc) w r with
    | none => rw [ha] at hp; exact nomatch hp
    | some x =>
      rw [ha] at hp
      rw [cellAs_cellsOut h ha]
      exact hp
  · exact nomatch hp

/-- A handle that is the only one of its allocation stays so where every cell that existed
keeps its slot: `Lone` reads the owner cell, the record and its count, which exist. -/
theorem lone_cellsOut {w w' : World} {b : IoBuf} (hl : Lone w b) (h : CellsOut [] w w') :
    Lone w' b := by
  unfold Lone at hl ⊢
  cases hw : cellAs (T := Ptr) w b.owner._0.id with
  | none => rw [hw] at hl; exact hl.elim
  | some word =>
    rw [hw] at hl
    rw [cellAs_cellsOut h hw]
    cases word with
    | addr d => exact hl
    | into r bb s o =>
      obtain ⟨r', rec, hrec, hcnt⟩ := hl
      refine ⟨r', rec, recordAt_cellsOut h hrec, ?_⟩
      unfold countAt at hcnt ⊢
      cases hc : cellAs (T := Usize) w rec.refs.id with
      | none => rw [hc] at hcnt; exact nomatch hcnt
      | some u =>
        rw [hc] at hcnt
        rw [cellAs_cellsOut h hc]
        exact hcnt

/-- `IoBuf::slice(..n)` of a range inside `b`, then the drop of `b`, under the cleanups of a
generated caller: of the cells of `w`, only those of `b` change, and the slice reaches the
cells of `b` and new ones. The post admits every other outcome: `slice_drop_lone_u` and
`Buf.slice_to` state them. -/
theorem slice_drop_cells_u {α : Type} {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) (n : Usize) (hn : n.val.toNat ≤ blen b)
    (cs1 cs2 : List (M Unit)) (k : IoBuf → α) :
    wp (do
        let c ← M.unwinding cs1 (IoBuf.slice b (core.ops.range.RangeTo.mk n))
        let _ ← M.unwinding cs2 (core.marker.Destruct.drop_glue b)
        pure (k c))
      { ok := fun r w' => CellsOut (foot w [.buf b]) w w' ∧
          ∃ c, r = k c ∧ FootFrom (foot w [.buf b]) w w' [.buf c]
        panic := True, crash := fun _ => True, div := True } w := by
  have hs1 := Buf.slice_to n hb
  rw [wp_bind]
  refine (wp_unwinding_iff (noPanic_of_wp hs1 (fun h => h hn))).mpr ?_
  refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.wp_and hs1
      (Buf.slice_stays (s := .Unbounded) (e := .Excluded n) b (core.ops.range.RangeTo.mk n) w
        rfl rfl rfl hb))
      (Buf.slice_fresh (s := .Unbounded) (e := .Excluded n) b (core.ops.range.RangeTo.mk n) w
        rfl rfl rfl hb))
      (Buf.slice_foot (s := .Unbounded) (e := .Excluded n) b (core.ops.range.RangeTo.mk n) w
        rfl rfl rfl hb)) ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro c w1 ⟨⟨⟨⟨-, hb1, -, -, -⟩, hst1⟩, hfr1⟩, hft1⟩
  simp only [Buf.staysPost, Buf.freshPost] at hst1 hfr1 hft1
  rw [Post.bind_ok, wp_bind]
  have hb1' : Bufs w1 (.buf b :: .buf c :: hs) := Buf.perm hb1 (List.Perm.swap _ _ _)
  refine (wp_unwinding_iff (noPanic_of_wp (Buf.drop_buf hb1') id)).mpr ?_
  refine wp_mono (Buf.wp_and (Buf.drop_buf hb1') (Buf.drop_buf_stays b w1 hb1')) ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro _ w2 ⟨⟨-, hsp2, -⟩, hst2⟩
  simp only [Buf.staysPost] at hst2
  rw [Post.bind_ok, wp_pure]
  have hfoot : foot w2 [.buf c] = foot w1 [.buf c] :=
    Buf.Spared.foot (Buf.Spared.mono hsp2 (fun x hx => by
      rw [List.mem_singleton] at hx; rw [hx]; exact List.mem_cons_self ..))
      (bufs_first hb1)
  refine ⟨(CellsOut.of_stays hst1).step hft1 (CellsOut.of_stays hst2), c, rfl, ?_⟩
  intro x hx
  rw [hfoot] at hx
  exact hfr1 x hx

/-- A valid handle that a step spares reaches the same cells afterwards, so a handle made from
`fp` and new cells stays one. -/
theorem FootFrom.spared {fp : List Nat} {w w₁ w₂ : World} {h : Handle} {hs : List Handle}
    (hf : FootFrom fp w w₁ [h]) (hsp : Spared (h :: hs) w₁ w₂) (hb : Bufs w₁ (h :: hs)) :
    FootFrom fp w w₂ [h] := by
  have hfoot : foot w₂ [h] = foot w₁ [h] :=
    Buf.Spared.foot (Buf.Spared.mono hsp (fun x hx => by
      rw [List.mem_singleton] at hx; rw [hx]; exact List.mem_cons_self ..)) (bufs_first hb)
  intro c hc
  rw [hfoot] at hc
  exact hf c hc

/-- A handle made from `fp` and cells new since `w₁` is one made from `fp` and cells new since
an earlier world `w` with no more cells. -/
theorem FootFrom.earlier {fp : List Nat} {w w₁ w₂ : World} {hs : List Handle}
    (hf : FootFrom fp w₁ w₂ hs) (hl : w.cells.length ≤ w₁.cells.length) : FootFrom fp w w₂ hs :=
  fun c hc => (hf c hc).imp id (Nat.le_trans hl)

end Commonware.LawProof


namespace Commonware.Proofs.Glue.Laws

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Paged
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open Commonware.Buf (Handle Bufs view foot FootFrom CellsOut)

/-- `validate_physical_page` on a buffer in memory: of the cells of `w`, only those of the page
change, and the buffer it returns reaches the cells of the page and new ones. Premises: those of
`wp_validate_physical_page`. The post admits every other outcome: `wp_validate_physical_page`
states them. -/
theorem validate_cells {w : World} {page : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut page :: hs)) {v : Array U8} (hv : view w (.mut page) = some v)
    (hsz : v.size < 2 ^ 64) :
    wp (validate_physical_page page)
      { ok := fun r w' => CellsOut (foot w [.mut page]) w w' ∧
          ∀ buf c, r = .Ok (buf, c) → FootFrom (foot w [.mut page]) w w' [.buf buf]
        panic := True, crash := fun _ => True, div := True } w := by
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
    simp only [pure_bind]
    rw [wp_bind]
    refine wp_mono (Buf.drop_mut_stays page w hb) (fun _ w' h => ?_) (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    simp only [Buf.staysPost] at h
    rw [Post.bind_ok, wp_pure]
    exact ⟨Buf.CellsOut.of_stays h, fun buf c h => by cases h⟩
  | some c =>
    simp only [pure_bind]
    rw [wp_bind]
    refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
    refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.freeze hb) (Buf.freeze_stays page w hb))
        (Buf.freeze_fresh page w hb)) ?_ (fun h => h.1.1.elim)
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro y w2 ⟨⟨⟨hb2, hv2, -⟩, hst2⟩, hfr2⟩
    simp only [Buf.staysPost, Buf.freshPost] at hst2 hfr2
    rw [Post.bind_ok]
    simp only [usize_from_u16, pure_bind, M.unwinding_pure]
    refine wp_mono (LawProof.slice_drop_cells_u hb2 _ (by
        obtain ⟨a, ha, hsa⟩ := Buf.buf_view hb2
        rw [hv2, hv] at ha
        cases ha
        have hle := pageResult_len_le hres
        show (c.len.toUInt64).toNat ≤ _
        simp only [UInt16.toNat_toUInt64]
        omega) _ _
      (fun z => (.Ok (z, c) : RRes (IoBuf × ActiveChecksum)))) ?_
      (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
    rintro r w3 ⟨hco3, z, rfl, hz⟩
    refine ⟨(Buf.CellsOut.of_stays hst2).step hfr2 hco3, fun buf c' h => ?_⟩
    cases h
    exact hfr2.trans (Buf.CellsOut.of_stays hst2).1 hz

/-- A page read, its buffer read in memory: every cell that existed keeps its slot, and the
buffer it returns reaches only new cells. Premises: those of `get_page_spec`. The post admits
every other outcome: `get_page_spec` states them. -/
theorem get_page_cells {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    {f : File} (hh : w.disk.handle? b.id = some f) (page_num page_size : U64)
    (options : commonware_runtime.ReadOptions) :
    wp (do
      let fut ← get_page_with_checksum_from_blob b page_num page_size options
      Future.await fut)
      { ok := fun r w' => CellsOut [] w w' ∧
          ∀ buf c, r = .Ok (buf, c) → FootFrom [] w w' [.buf buf]
        panic := True, crash := fun _ => True, div := True } w := by
  have hne : w.disk.handle? b.id ≠ none := by rw [hh]; exact fun h => nomatch h
  unfold get_page_with_checksum_from_blob
  simp only [pure_bind]
  unfold get_page_with_checksum_from_blob.closure_0
  rw [M.onDrops_pure_bind, wp_await, wp_onDrops, wp_bind]
  refine wp_mono (physical_page_spec page_num page_size w) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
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
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, blob_read_at_world,
      wp_bind, wp_await]
    apply wp_readAtFut hi hf hne off len (Buf.bufs_nil w)
    · intro _
      rw [Post.bind_crash]
      trivial
    · intro _ e _
      rw [Post.bind_ok]
      simp only [pure_bind, wp_pure, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from]
      exact ⟨Buf.CellsOut.of_cells rfl, fun buf c h => by cases h⟩
    · intro _ bytes hrb y w2 hb2 hv2 hst2 hfr2 _ _
      rw [Post.bind_ok]
      simp only [pure_bind]
      rw [wp_bind]
      have hn : ∀ v, Buf.view w2 (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
        rw [hv2] at hv; cases hv; exact completion_read_size_lt hrb
      refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.coalesce hb2 hn) (Buf.coalesce_stays y w2 hb2))
          (Buf.coalesce_fresh y w2 hb2)) ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim)
        (fun h => h.1.1.elim)
      rintro m w3 ⟨⟨⟨hb3, hv3, -, -⟩, hst3⟩, hfr3⟩
      simp only [Buf.staysPost, Buf.freshPost] at hst3 hfr3
      have hsize : bytes.size = page_size.toNat + 12 := by
        rw [← hlen]; exact completion_read_size hh hrb
      rw [Post.bind_ok, wp_bind]
      simp only [core.mem.drop_glue_if, Bool.false_eq_true, ite_false, M.unwinding_cons_pure,
        M.unwinding_nil]
      -- so far no cell of w changed, and the coalesced buffer reaches new cells only
      have hco0 : CellsOut [] w (w.after (.read b.id off.toNat len.val.toNat)) :=
        Buf.CellsOut.of_cells rfl
      have hco2 : CellsOut [] w w2 := hco0.trans (Buf.CellsOut.of_stays hst2) (fun _ _ h => h)
      have hfr2' : FootFrom [] w w2 [.muts y] := hfr2
      have hco3 : CellsOut [] w w3 := hco2.step hfr2' (Buf.CellsOut.of_stays hst3)
      have hfr3' : FootFrom [] w w3 [.mut m] := hfr2'.trans hco2.1 hfr3
      refine wp_mono (validate_cells hb3 (hv3.trans hv2) (by rw [hsize]; exact hfit.1)) ?_
        (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      rintro res w4 ⟨hco4, hft4⟩
      rw [Post.bind_ok, wp_pure]
      exact ⟨hco3.step hfr3' hco4, fun buf c h => hfr3'.trans hco3.1 (hft4 buf c h)⟩
  · have hr : r = .Err .OffsetOverflow := by
      have hfit' := hfit
      unfold PageFits at hfit'
      simpa only [hfit', ite_false] using hr
    subst hr
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    rw [wp_pure]
    exact ⟨Buf.CellsOut.refl _ _, fun buf c h => by cases h⟩

end Commonware.Proofs.Glue.Laws
