import Commonware.Proofs.FixedJournalR3PubBusy

/-!
# Drops of the sealed blobs of `Writable::recover` with requests in flight

The error exits of `Writable::recover` (blobs.rs 220-279) drop the sealed blobs that the loop
made so far. Each `seal` may leave a sync of its blob in flight, so these drops run in a tame
world (`Runtime/BusyCloseLaws.lean`), not in a world at rest. The drop laws of a sealed blob
in `Glue/JournalModelDrop.lean` are stated for a world at rest. Here they are stated for every
world predicate that the close of a blob, a step on a cell and a buffer call keep, and then
for `Tame`.
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real
open Commonware.Proofs.Journal Commonware.Proofs.Journal.Model
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.metadata (Config)

variable {home : Config Unit} {Bk : Disk → U64 → Prop}

section rest

variable {Rest : World → Prop}

/--
The drop of a sealed blob from a world where `Rest` holds, for every `Rest` that the close of
a blob handle (`hb`), a step on a cell (`hrc`) and a buffer call (`hst`) keep.

Premises: both count cells hold a reference and are two cells, and the partial page is valid
and reaches neither count cell.

- Ok: a quiet step into a world where `Rest` holds that changed, of the cells of the start,
  only the two count cells and the cells the partial page reaches.
- Crash: inside the close of the blob, a quiet step.
- No panic, no divergence.
-/
theorem wp_drop_sealed_on
    (hb : ∀ x : SBlob Storage, QuietDrop home Bk Rest (core.mem.drop_glue x))
    (hrc : ∀ w i s, Rest w → Rest (w.setCell i s))
    (hst : ∀ (fp : List Nat) w w', Rest w → Buf.Stays fp w w' → Rest w')
    (x : Sealed (SBlob Storage)) (hne : x.inner.strong.id ≠ x.inner.val.blob.strong.id)
    {w : World} (hr : Rest w) (ha : x.inner.Alive w) (hbl : x.inner.val.blob.Alive w)
    (hpb : Buf.Bufs w (pageOf x)) (hpi : x.inner.strong.id ∉ Buf.foot w (pageOf x))
    (hpo : x.inner.val.blob.strong.id ∉ Buf.foot w (pageOf x)) :
    wp (core.mem.drop_glue x)
      (stepPost2 (fun w w' => AtRest Rest (QuietStep home Bk) w w' ∧
          Buf.CellsOut (x.inner.strong.id :: x.inner.val.blob.strong.id ::
            Buf.foot w (pageOf x)) w w')
        (QuietStep home Bk) w fun _ _ => True) w := by
  show wp (core.mem.drop_glue x.inner) _ w
  rw [Std.Arc.drop_glue_eq]
  refine Std.Arc.wp_drop_alive x.inner ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · have hc₁ := cellsOut_setCell w x.inner.strong.id ⟨Cell.enc (Std.Count.down n), l⟩
    have hq₁ := quietStep_setCell (home := home) Bk w x.inner.strong.id
      ⟨Cell.enc (Std.Count.down n), l⟩
    have hb₁ := PagedInv.alive_of_cellsOut hbl hc₁ (by
      rw [List.mem_singleton]; exact fun h => hne h.symm)
    show wp (M.dropParts [core.mem.drop_glue x.inner.val.blob,
      core.mem.drop_glue x.inner.val.partial_page]) _ _
    refine M.wp_dropParts_pair ?_
    rw [wp_bind]
    refine wp_mono (quiet_arc hb hrc x.inner.val.blob _ (hrc _ _ _ hr) hb₁)
      (fun _ w₂ h => ?_) False.elim (fun w' h => hq₁.trans h) False.elim
    obtain ⟨⟨⟨hq₂, hr₂⟩, hc₂⟩, -⟩ := h
    have hc := cellsOut_append hc₁ hc₂
    -- The steps on the two count cells keep the cells of the page.
    have hk : Buf.Keeps (Buf.foot w (pageOf x)) w w₂ :=
      ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hpb c hm) fun h' => by
        rcases List.mem_append.mp h' with h' | h' <;> rw [List.mem_singleton] at h' <;> subst h'
        · exact hpi hm
        · exact hpo hm⟩
    have hfe := Buf.foot_keeps hpb hk
    refine wp_mono (wp_drop_page x (Buf.frame hpb hk).1) (fun _ w₃ h₃ => ?_) False.elim
      (fun _ => False.elim) False.elim
    rw [hfe] at h₃
    refine ⟨⟨⟨hq₁.trans (hq₂.trans (quietStep_stays Bk h₃)), hst _ _ _ hr₂ h₃⟩,
      (cellsOut_append hc (Buf.CellsOut.of_stays h₃)).mono fun c hm => ?_⟩, trivial⟩
    simpa using hm
  · exact ⟨⟨⟨quietStep_setCell Bk w _ _, hrc _ _ _ hr⟩,
      (cellsOut_setCell w _ _).mono fun _ h => by simp_all⟩, trivial⟩

end rest

section rest2

variable {Rest : World → Prop}

/--
The drops of the sealed blobs `ss`, first to last, each as `wp_drop_sealed_on`, from a world
where `Rest` holds, for every `Rest` that the close of a blob handle (`hb`), a step on a cell
(`hrc`) and a buffer call (`hst`) keep.

Premises: the sealed blobs can drop one after another (`SealedHeld`).

- Ok: a quiet step into a world where `Rest` holds that changed, of the cells of the start,
  only their count cells and the cells their pages reach.
- Crash: inside the close of a blob, a quiet step.
- No panic, no divergence.
-/
theorem wp_drop_sealedAll_on
    (hb : ∀ x : SBlob Storage, QuietDrop home Bk Rest (core.mem.drop_glue x))
    (hrc : ∀ w i s, Rest w → Rest (w.setCell i s))
    (hst : ∀ (fp : List Nat) w w', Rest w → Buf.Stays fp w w' → Rest w')
    (ss : List (Sealed (SBlob Storage))) {w : World} (hr : Rest w) (hh : SealedHeld ss w) :
    wp (Std.dropAll ss)
      (stepPost2 (fun w w' => AtRest Rest (QuietStep home Bk) w w' ∧
          Buf.CellsOut (sealedCells ss ++ pageCells ss w) w w')
        (QuietStep home Bk) w fun _ _ => True) w := by
  induction ss generalizing w with
  | nil =>
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨⟨QuietStep.refl home Bk w, hr⟩, Buf.CellsOut.refl _ w⟩, trivial⟩
  | cons x rest ih =>
    show wp (core.mem.drop_glue x >>= fun _ => Std.dropAll rest) _ w
    rw [wp_bind]
    have hnd := hh.nodup
    rw [sealedCells_cons, List.nodup_cons, List.mem_cons, not_or, List.nodup_cons] at hnd
    have hx : x ∈ x :: rest := List.mem_cons_self
    have hm : ∀ y ∈ rest, y ∈ x :: rest := fun y hy => List.mem_cons_of_mem _ hy
    have hxc := mem_sealedCells hx
    refine wp_mono (wp_drop_sealed_on hb hrc hst x hnd.1.1 hr (hh.alive x hx).1
      (hh.alive x hx).2 (hh.pages x hx) (hh.out x hx _ hxc.1) (hh.out x hx _ hxc.2))
      (fun _ w₁ h₁ => ?_) False.elim (fun _ h => h) False.elim
    obtain ⟨⟨⟨hq₁, hr₁⟩, hc₁⟩, -⟩ := h₁
    -- The drop of the first changed no cell of the others.
    have hsub : ∀ c ∈ sealedCells rest, c ∈ sealedCells (x :: rest) := fun c hc => by
      rw [sealedCells_cons]; exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hc)
    have hne : ∀ y ∈ rest, x.inner.strong.id ≠ y.inner.strong.id := fun y hy he =>
      hnd.1.2 (he ▸ (mem_sealedCells hy).1)
    have hpx : ∀ y ∈ rest, ∀ c ∈ Buf.foot w (pageOf y),
        c ∉ x.inner.strong.id :: x.inner.val.blob.strong.id :: Buf.foot w (pageOf x) :=
      fun y hy c hcy hc' => by
        rcases List.mem_cons.mp hc' with he | hc'
        · exact hh.out y (hm y hy) _ hxc.1 (he ▸ hcy)
        rcases List.mem_cons.mp hc' with he | hc'
        · exact hh.out y (hm y hy) _ hxc.2 (he ▸ hcy)
        · exact hh.disj x hx y (hm y hy) (hne y hy) c hc' hcy
    have hcx : ∀ c ∈ sealedCells rest,
        c ∉ x.inner.strong.id :: x.inner.val.blob.strong.id :: Buf.foot w (pageOf x) :=
      fun c hc hc' => by
        rcases List.mem_cons.mp hc' with he | hc'
        · exact hnd.1.2 (he ▸ hc)
        rcases List.mem_cons.mp hc' with he | hc'
        · exact hnd.2.1 (he ▸ hc)
        · exact hh.out x hx c (hsub c hc) hc'
    have hrest : SealedHeld rest w :=
      ⟨fun y hy => hh.alive y (hm y hy), hnd.2.2, fun y hy => hh.pages y (hm y hy),
        fun y hy c hc => hh.out y (hm y hy) c (hsub c hc),
        fun y hy z hz => hh.disj y (hm y hy) z (hm z hz)⟩
    obtain ⟨hh₁, hfe⟩ := hrest.keep hc₁
      (fun c hc => by
        obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc
        exact hpx y hy c hcy)
      fun y hy => ⟨PagedInv.alive_of_cellsOut (hh.alive y (hm y hy)).1 hc₁
          (hcx _ (mem_sealedCells hy).1),
        PagedInv.alive_of_cellsOut (hh.alive y (hm y hy)).2 hc₁ (hcx _ (mem_sealedCells hy).2)⟩
    refine wp_mono (ih hr₁ hh₁) (fun _ w₂ h₂ => ?_) False.elim (fun _ h => hq₁.trans h)
      False.elim
    obtain ⟨⟨⟨hq₂, hr₂⟩, hc₂⟩, -⟩ := h₂
    rw [pageCells_congr hfe] at hc₂
    refine ⟨⟨⟨hq₁.trans hq₂, hr₂⟩, (cellsOut_append hc₁ hc₂).mono fun c hc => ?_⟩, trivial⟩
    simp only [sealedCells_cons, pageCells, List.flatMap_cons, List.mem_append, List.mem_cons]
      at hc ⊢
    rcases hc with (h | h | h) | (h | h)
    · exact Or.inl (Or.inl h)
    · exact Or.inl (Or.inr (Or.inl h))
    · exact Or.inr (Or.inl h)
    · exact Or.inl (Or.inr (Or.inr h))
    · exact Or.inr (Or.inr h)

end rest2

/-! ## In a tame world -/

/-- A step on a cell keeps a world tame: it keeps the disk and the requests. -/
theorem tame_setCell (w : World) (i : Nat) (s : CellSlot) (h : Tame w) : Tame (w.setCell i s) :=
  Tame.congr (w := w) (w' := w.setCell i s) rfl rfl h

/--
The drops of sealed blobs in a tame world, whatever is in flight: `wp_drop_sealedAll_on` with
the close of a blob in a tame world (`quiet_blob_tame`) as the leaf law. As a step: from a tame
world where the sealed blobs can drop one after another (`SealedHeld`) and `cs` holds their
count cells and the cells their pages reach, a quiet step into a tame world that changed, of
the cells of the start, only cells of `cs`. A crash inside a close is a quiet step. Panic,
divergence: never.
-/
theorem sealedAll_tame (ss : List (Sealed (SBlob Storage))) (cs : List Nat) :
    StepsOn (fun w => SealedHeld ss w ∧ ∀ c ∈ sealedCells ss ++ pageCells ss w, c ∈ cs) cs Tame
      (QuietStep home Bk) (QuietStep home Bk) (Std.dropAll ss) := by
  rintro w hr ⟨hh, hcs⟩
  exact wp_mono (wp_drop_sealedAll_on quiet_blob_tame (fun w i s h => tame_setCell w i s h)
      tame_stays ss hr hh)
    (fun _ _ h => ⟨⟨h.1.1, h.1.2.mono hcs⟩, trivial⟩) False.elim (fun _ h => h) False.elim

/-- `sealedAll_tame` for the drop of a `Vec` of sealed blobs: first to last, each its own stack
entry. No drop panics, so it runs as the loop (`Std.wp_dropSlice_of_dropAll`). -/
theorem sealedVec_tame (a : Array (Sealed (SBlob Storage))) (cs : List Nat) :
    StepsOn (fun w => SealedHeld a.toList w ∧ ∀ c ∈ sealedCells a.toList ++ pageCells a.toList w,
      c ∈ cs) cs Tame (QuietStep home Bk) (QuietStep home Bk) (core.mem.drop_glue a) :=
  fun w hr hp => Std.wp_dropSlice_of_dropAll (sealedAll_tame a.toList cs w hr hp)

end Commonware.Proofs.FixedJournal.R3Pub

