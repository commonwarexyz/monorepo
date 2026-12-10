import Commonware.Proofs.Glue.JournalModelDrop
import Commonware.Proofs.MetadataRealFrame
import Commonware.Proofs.PagedWriterAlways

/-!
# Destructors of the fixed journal in every visited world, from valid buffers

The drops on the error exits of the journal methods release buffers: the tip of the tail
writer, the partial pages of the sealed blobs and the buffers of the two copies of the
checkpoint store. A release keeps every crash invariant in every world it passes through when
the buffer is valid (`Buf.drop_buf_always`, `Buf.drop_mut_always`): the counting layer holds
only buffers the runtime made. So these laws take the facts of the world that
`Glue/JournalModelDrop.lean` states for the same drops (valid buffers that reach no count
cell, a world at rest), and no premise on the destructors of the owner types of a caller.

```text
 law                  drop                             premises at the start
 page_always          the partial page of a sealed     the page is valid
                      blob
 sealed_always        a sealed blob: its count, at     the page is valid and reaches neither
                      the last release the count of    count cell, the count of the blob
                      the blob handle, then the page   handle holds a reference, the world idle
 sealedAll_always     the sealed blobs, in order       a world at rest, SealedHeld
 history_always       the sealed blobs, then their     a world at rest, HistoryHeld
                      snapshot
 checkpoint_always    the two wrappers of the store    the buffers of the two copies are valid
 writable_always      a blob set: the tail writer,     a world at rest, WritableHeld
                      then its history
 exit_always          the exit of a journal method:    a world at rest, WritableHeld when the
                      the blob set, the checkpoint     blob set drops, Apart.out when both
                                                       drop, valid copies when the store drops
```

Each law has a form `_gen` for every world predicate that code issuing nothing, changes of
buffer cells and the close of a blob keep: the exits of a sync keep the pin of its exception at
the world (`JournalRealPin.exit_blobs_held`).
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open commonware_storage.metadata (Config)
open commonware_storage.journal.contiguous.blobs (Writable)

/-- The drop of the partial page of a sealed blob, when the page is valid: a buffer release,
which keeps in every world it passes through every world predicate that changes of buffer cells
keep (`hkst`). -/
theorem page_always_gen {V : World → Prop} (hkst : ∀ fp, Buf.StaysStable fp V)
    (x : Sealed (SBlob Storage)) {w : World} (hb : Buf.Bufs w (pageOf x)) (hs : V w) :
    (core.mem.drop_glue x.inner.val.partial_page).Always V w := by
  unfold pageOf at hb
  generalize x.inner.val.partial_page = pp at hb ⊢
  cases pp with
  | none => exact M.always_pure.mpr hs
  | some p =>
    show (core.mem.drop_glue p).Always V w
    exact (Buf.drop_buf_always p hb).mono fun v hst => hkst _ w v hst hs

/-- `page_always_gen` for crash safety. -/
theorem page_always (x : Sealed (SBlob Storage)) {I : Disk → Prop} {w : World}
    (hb : Buf.Bufs w (pageOf x)) (hs : SafeAt I w) :
    (core.mem.drop_glue x.inner.val.partial_page).Always (SafeAt I) w :=
  page_always_gen (fun fp => Buf.safeAt_staysStable fp I) x hb hs

/-- The drop of a checkpoint whose store has two copies with valid buffers: two closes and two
buffer releases, which keep every crash invariant in every world they pass through. -/
theorem checkpoint_always_gen {V : World → Prop} (hkst : ∀ fp, Buf.StaysStable fp V)
    (hcl : ∀ (b : Blob) (w' : World), V w' → b.close.Always V w') (cp : Checkpoint Storage)
    (h2 : cp.metadata._0.state.blobs.size = 2) {w : World}
    (hb : Buf.Bufs w (bufsOf cp.metadata._0 ++ [])) (hs : V w) :
    (core.mem.drop_glue cp).Always V w := by
  show (core.mem.drop_glue cp.metadata).Always V w
  rw [drop_glue_store_wraps]
  refine M.always_erase.mpr (dropWraps_keeps (fun _ _ => hkst _) _
    (fun wr _ _ hv => hcl wr.blob _ hv) ?_ hs)
  rw [dataOf_blobs h2]
  simpa only [List.append_nil] using hb

/-- `checkpoint_always_gen` for crash safety. -/
theorem checkpoint_always (cp : Checkpoint Storage) (h2 : cp.metadata._0.state.blobs.size = 2)
    {I : Disk → Prop} {w : World} (hb : Buf.Bufs w (bufsOf cp.metadata._0 ++ []))
    (hs : SafeAt I w) : (core.mem.drop_glue cp).Always (SafeAt I) w :=
  checkpoint_always_gen (fun fp => Buf.safeAt_staysStable fp I)
    (fun b _ hv => Blob.always_close b hv) cp h2 hb hs

/-- The release of a count changes its cell only. -/
theorem release_stays (c : Sync.Atomic Usize) (w : World) :
    (Std.Count.release c).Always (Buf.Stays [c.id] w) w :=
  (Std.Arc.within_release c (A := LawProof.BufIn [c.id]) fun u x hx => by
    simp only [LawProof.cellTarget, Option.some.injEq] at hx
    subst hx
    exact List.mem_singleton_self _).always (LawProof.stable_bufIn _ w) (Buf.stays_refl _ w)

/--
The drop of a sealed blob gives back one reference of its `Arc`. At the release of the last
reference its content drops: one reference of the `Arc` of the blob handle, whose last release
closes the blob, then the partial page. Every world it passes through keeps every world
predicate that code issuing nothing (`hq`), changes of buffer cells (`hkst`) and the close
of a blob (`hcl`) keep.

Premises: an idle fresh well formed world, the count of the blob handle holds a reference, the
two count cells are two cells, and the partial page is valid and reaches neither of them.
Outcomes: the claim covers every visited world of every outcome (ok, panic, crash, divergence).
-/
theorem sealed_always_gen {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V)
    (hcl : ∀ (b : Blob) (w' : World), V w' → b.close.Always V w')
    (x : Sealed (SBlob Storage)) (hne : x.inner.strong.id ≠ x.inner.val.blob.strong.id)
    {w : World} (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed)
    (hb : x.inner.val.blob.Alive w)
    (hpb : Buf.Bufs w (pageOf x)) (hpi : x.inner.strong.id ∉ Buf.foot w (pageOf x))
    (hpo : x.inner.val.blob.strong.id ∉ Buf.foot w (pageOf x)) (hs : V w) :
    (core.mem.drop_glue x).Always V w := by
  show (core.mem.drop_glue x.inner).Always V w
  rw [Std.Arc.drop_glue_eq]
  have hR := release_stays x.inner.strong w
  refine M.always_bind.mpr ⟨hR.mono fun v hst => hkst _ w v hst hs, fun b w₁ hr => ?_⟩
  have hst₁ := hR.result_ok hr
  have hs₁ : V w₁ := hkst _ w w₁ hst₁ hs
  cases b
  · exact M.always_pure.mpr hs₁
  -- The content: the count of the blob handle, then the page, which the release kept valid.
  have hc₁ : Buf.CellsOut [x.inner.strong.id] w w₁ := Buf.CellsOut.of_stays hst₁
  have hk₁ : Buf.Keeps (Buf.foot w (pageOf x)) w w₁ :=
    ⟨hc₁.1, fun c hm => hc₁.2 c (Buf.foot_lt hpb c hm) fun h => by
      rw [List.mem_singleton] at h
      exact hpi (h ▸ hm)⟩
  have hpb₁ := (Buf.frame hpb hk₁).1
  have hfe₁ := Buf.foot_keeps hpb hk₁
  have hb₁ := PagedInv.alive_of_cellsOut hb hc₁ (by
    rw [List.mem_singleton]; exact fun h => hne h.symm)
  have hi₁ : w₁.pending = [] := by rw [hst₁.2.1]; exact hi
  have hf₁ : w₁.Fresh := Real.fresh_stays hf hst₁
  have hwf₁ : w₁.disk.WellFormed := by rw [hst₁.1]; exact hwf
  show (M.dropParts [core.mem.drop_glue x.inner.val.blob,
    core.mem.drop_glue x.inner.val.partial_page]).Always V w₁
  have hset : ∀ s : CellSlot, Buf.CellsOut [x.inner.val.blob.strong.id] w₁
      (w₁.setCell x.inner.val.blob.strong.id s) :=
    fun s => ⟨by simp [World.setCell], fun _ _ hj =>
      List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩
  have hwA : wp (core.mem.drop_glue x.inner.val.blob)
      { ok := fun _ w₂ => Buf.CellsOut [x.inner.val.blob.strong.id] w₁ w₂, panic := False,
        crash := fun _ => True, div := True } w₁ := by
    rw [Std.Arc.drop_glue_eq]
    refine Std.Arc.wp_drop_alive x.inner.val.blob hb₁ _ (fun n l _ _ => ?_)
      (fun n l _ _ => hset _)
    exact wp_mono (PagedInv.blobDropSafe_close x.inner.val.blob.val _ (fun _ => True)
      (by simpa using hi₁) (ArcBlob.fresh_setCell hf₁ _ _) (by simpa using hwf₁)
      (fun _ _ => trivial))
      (fun _ w' h => (hset _).trans (Buf.CellsOut.of_cells (fp := []) h.2) fun _ _ hm => by
        cases hm) False.elim (fun _ _ => trivial) False.elim
  have hA := PagedAlways.arc_drop_always_gen hq x.inner.val.blob
    (fun w' h => hcl x.inner.val.blob.val w' h) hs₁
  have hnp : (core.mem.drop_glue x.inner.val.blob).result w₁ ≠ .panic := fun he => by
    have h := hwA
    unfold wp at h
    rw [he] at h
    exact h
  refine M.always_dropParts_cons hA hnp fun w₂ hr₂ => ?_
  have hc₂ := wp_ok_of_result hwA hr₂
  have hk₂ : Buf.Keeps (Buf.foot w₁ (pageOf x)) w₁ w₂ :=
    ⟨hc₂.1, fun c hm => hc₂.2 c (Buf.foot_lt hpb₁ c hm) fun h => by
      rw [List.mem_singleton] at h
      rw [hfe₁] at hm
      exact hpo (h ▸ hm)⟩
  rw [M.dropParts_single, M.always_erase]
  exact page_always_gen hkst x (Buf.frame hpb₁ hk₂).1 (hA.result_ok hr₂)

/-- `sealed_always_gen` for crash safety. -/
theorem sealed_always (x : Sealed (SBlob Storage))
    (hne : x.inner.strong.id ≠ x.inner.val.blob.strong.id) {I : Disk → Prop} {w : World}
    (hi : w.pending = []) (hf : w.Fresh) (hb : x.inner.val.blob.Alive w)
    (hpb : Buf.Bufs w (pageOf x)) (hpi : x.inner.strong.id ∉ Buf.foot w (pageOf x))
    (hpo : x.inner.val.blob.strong.id ∉ Buf.foot w (pageOf x)) (hs : SafeAt I w) :
    (core.mem.drop_glue x).Always (SafeAt I) w :=
  sealed_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I)
    (fun b _ hv => Blob.always_close b hv) x hne hi hf hs.tame.disk hb hpb hpi hpo hs

/-- The loop of drops of sealed blobs that can drop one after another does not panic
(`wp_drop_sealedAll`). -/
theorem sealedAll_ne_panic {home : Config Unit} (ss : List (Sealed (SBlob Storage))) {w : World}
    (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w) (hh : SealedHeld ss w) :
    (Std.dropAll ss).result w ≠ .panic := fun he => by
  have h := wp_drop_sealedAll (home := home) (Backed := fun _ _ => True) ss hr hh
  unfold wp at h
  rw [he] at h
  exact h

/--
The drops of the sealed blobs `ss`, first to last, each as `sealed_always_gen`: every world
they pass through keeps every world predicate that `sealed_always_gen` keeps. Premises: a world
at rest where the sealed blobs can drop one after another (`SealedHeld`). The facts of each
world between two drops come from `wp_drop_sealed`: a world at rest that changed only the
cells of the blob dropped.
-/
theorem sealedAll_always_gen {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V)
    (hcl : ∀ (b : Blob) (w' : World), V w' → b.close.Always V w')
    {home : Config Unit} (ss : List (Sealed (SBlob Storage))) {w : World}
    (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w) (hh : SealedHeld ss w) (hs : V w) :
    (Std.dropAll ss).Always V w := by
  induction ss generalizing w with
  | nil => exact M.always_pure.mpr hs
  | cons x rest ih =>
    show (core.mem.drop_glue x >>= fun _ => Std.dropAll rest).Always V w
    have hnd := hh.nodup
    rw [sealedCells_cons, List.nodup_cons, List.mem_cons, not_or, List.nodup_cons] at hnd
    have hx : x ∈ x :: rest := List.mem_cons_self
    have hm : ∀ y ∈ rest, y ∈ x :: rest := fun y hy => List.mem_cons_of_mem _ hy
    have hxc := mem_sealedCells hx
    have hA := sealed_always_gen hq hkst hcl x hnd.1.1 hr.rest.idle hr.rest.fresh hr.wf
      (hh.alive x hx).2 (hh.pages x hx) (hh.out x hx _ hxc.1) (hh.out x hx _ hxc.2) hs
    have hW := wp_drop_sealed (home := home) (Backed := fun _ _ => True) x hnd.1.1 hr
      (hh.alive x hx).1 (hh.alive x hx).2 (hh.pages x hx) (hh.out x hx _ hxc.1)
      (hh.out x hx _ hxc.2)
    refine M.always_bind.mpr ⟨hA, fun _ w₁ hr₁ => ?_⟩
    obtain ⟨⟨⟨-, hrest₁⟩, hc₁⟩, -⟩ := wp_ok_of_result hW hr₁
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
    obtain ⟨hh₁, -⟩ := hrest.keep hc₁
      (fun c hc => by
        obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc
        exact hpx y hy c hcy)
      fun y hy => ⟨PagedInv.alive_of_cellsOut (hh.alive y (hm y hy)).1 hc₁
          (hcx _ (mem_sealedCells hy).1),
        PagedInv.alive_of_cellsOut (hh.alive y (hm y hy)).2 hc₁ (hcx _ (mem_sealedCells hy).2)⟩
    exact ih hrest₁ hh₁ (hA.result_ok hr₁)

/-- `sealedAll_always_gen` for crash safety. -/
theorem sealedAll_always {home : Config Unit} (ss : List (Sealed (SBlob Storage)))
    {I : Disk → Prop} {w : World} (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w)
    (hh : SealedHeld ss w) (hs : SafeAt I w) : (Std.dropAll ss).Always (SafeAt I) w :=
  sealedAll_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I)
    (fun b _ hv => Blob.always_close b hv) ss hr hh hs

/--
The drops of the history of a `Writable`, as its generated glue runs them: the sealed blobs, then
their snapshot. With a snapshot each sealed blob first gives back one of the two references of
its `Arc` (`sealedAll_more`), and the contents drop only at the release of the last reference
of the snapshot. Every world they pass through keeps every world predicate that
`sealed_always_gen` keeps. Premises: a world at rest where the history holds its counts and can
drop (`HistoryHeld`).
-/
theorem history_always_gen {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V)
    (hcl : ∀ (b : Blob) (w' : World), V w' → b.close.Always V w')
    {home : Config Unit} (b : Writable Storage) {w : World}
    (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w) (hh : HistoryHeld b w) (hs : V w) :
    (core.mem.drop_glue b.sealed >>= fun _ => core.mem.drop_glue b.sealed_snapshot).Always V w := by
  have hnd := hh.nodup
  rw [historyCells, List.nodup_append] at hnd
  obtain ⟨-, hcn, hdis⟩ := hnd
  have hsub : ∀ c ∈ sealedCells b.sealed.toList, c ∈ historyCells b :=
    fun c hc => List.mem_append_right _ hc
  have hnp := sealedAll_ne_panic b.sealed.toList hr hh.toSealed
  have hA : (core.mem.drop_glue b.sealed).Always V w :=
    Std.always_dropSlice_of_noPanic
      (sealedAll_always_gen hq hkst hcl b.sealed.toList hr hh.toSealed hs) hnp
  refine M.always_bind.mpr ⟨hA, fun _ w₂ hr₂ => ?_⟩
  have hs₂ := hA.result_ok hr₂
  cases hsn : b.sealed_snapshot with
  | none => exact M.always_pure.mpr hs₂
  | some a =>
    obtain ⟨ha, hval, h2⟩ := hh.snap a hsn
    have hsn' : a.strong.id ∉ sealedCells b.sealed.toList := by
      rw [hsn] at hdis
      exact fun hm => hdis a.strong.id (by simp) a.strong.id hm rfl
    have hah : a.strong.id ∈ historyCells b := by rw [historyCells, hsn]; simp
    -- The first pass gave back one reference of each sealed blob and changed only their counts.
    have hW := sealedAll_more (home := home) (Backed := fun _ _ => True) b.sealed.toList
      (nodup_inner hcn) hr h2
      { ok := fun _ w' => FixedJournal.RealOps.RestJ (fun _ => False) home w' ∧
          Buf.CellsOut (b.sealed.toList.map (·.inner.strong.id)) w w' ∧
          ∀ x ∈ b.sealed.toList, x.inner.Alive w'
        panic := False, crash := fun _ => True, div := True }
      fun w' hr' _ hc hal => ⟨hr', hc, hal⟩
    obtain ⟨hrest₂, hc₂, hal₂⟩ :=
      wp_ok_of_result hW ((Std.result_dropSlice_of_dropAll hnp).symm.trans hr₂)
    show (core.mem.drop_glue a).Always V w₂
    rw [Std.Arc.drop_glue_eq]
    have hR := release_stays a.strong w₂
    refine M.always_bind.mpr ⟨hR.mono fun v hst => hkst _ w₂ v hst hs₂,
      fun c w₃ hr₃ => ?_⟩
    have hst₃ := hR.result_ok hr₃
    have hs₃ := hkst _ w₂ w₃ hst₃ hs₂
    cases c
    · exact M.always_pure.mpr hs₃
    show (Std.dropSlice a.val.toList).Always V w₃
    rw [hval]
    have hc₃ : Buf.CellsOut [a.strong.id] w₂ w₃ := Buf.CellsOut.of_stays hst₃
    have hc₂₃ := cellsOut_append hc₂ hc₃
    -- The steps on the count cells keep the pages.
    have hpg : ∀ c ∈ pageCells b.sealed.toList w,
        c ∉ b.sealed.toList.map (·.inner.strong.id) ++ [a.strong.id] := fun c hc hm => by
      obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
      rcases List.mem_append.mp hm with h | h
      · exact hh.out x hx c (hsub c (inner_mem_sealedCells h)) hcx
      · rw [List.mem_singleton] at h; subst h; exact hh.out x hx _ hah hcx
    have hal₃ : ∀ x ∈ b.sealed.toList, x.inner.Alive w₃ ∧ x.inner.val.blob.Alive w₃ :=
      fun x hx => by
        obtain ⟨hi, hbc⟩ := mem_sealedCells hx
        have hbi : x.inner.val.blob.strong.id ∉ b.sealed.toList.map (·.inner.strong.id) := by
          intro hm
          obtain ⟨y, hy, hyx⟩ := List.mem_map.mp hm
          exact inner_ne_blob hcn hx hy hyx
        refine ⟨PagedInv.alive_of_cellsOut (hal₂ x hx) hc₃ ?_, ?_⟩
        · exact fun hm => hsn' (List.mem_singleton.mp hm ▸ hi)
        · refine PagedInv.alive_of_cellsOut (PagedInv.alive_of_cellsOut
            (hh.sealed x hx).2 hc₂ hbi) hc₃ ?_
          exact fun hm => hsn' (List.mem_singleton.mp hm ▸ hbc)
    obtain ⟨hheld, -⟩ := hh.toSealed.keep hc₂₃ hpg hal₃
    exact Std.always_dropSlice_of_noPanic
      (sealedAll_always_gen hq hkst hcl b.sealed.toList (hrest₂.stays hst₃) hheld hs₃)
      (sealedAll_ne_panic b.sealed.toList (hrest₂.stays hst₃) hheld)

/-- `history_always_gen` for crash safety. -/
theorem history_always {home : Config Unit} (b : Writable Storage) {I : Disk → Prop}
    {w : World} (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w) (hh : HistoryHeld b w)
    (hs : SafeAt I w) :
    (core.mem.drop_glue b.sealed >>= fun _ => core.mem.drop_glue b.sealed_snapshot).Always
      (SafeAt I) w :=
  history_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I)
    (fun b _ hv => Blob.always_close b hv) b hr hh hs

/--
The generated destructor of a `Writable`: the partition drops without effect, the tail writer
gives back one reference of the `Arc` of its blob handle and releases its tip
(`PagedAlways.drop_writer_always_bufs`), then the sealed blobs and their snapshot drop
(`history_always_gen`). Every world it passes through keeps every world predicate that
`sealed_always_gen` keeps. Premises: a world at rest where the `Writable` holds its counts
and can drop (`WritableHeld`).
-/
theorem writable_always_gen {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V)
    (hcl : ∀ (b : Blob) (w' : World), V w' → b.close.Always V w')
    {home : Config Unit} (b : Writable Storage) {w : World}
    (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w) (hh : WritableHeld b w) (hs : V w) :
    (core.mem.drop_glue b).Always V w := by
  show (M.dropParts [core.mem.drop_glue b.partition, core.mem.drop_glue b.tail,
    core.mem.drop_glue b.sealed, core.mem.drop_glue b.sealed_snapshot]).Always V w
  rw [partition_glue, M.dropParts_pure_cons]
  have hA : (core.mem.drop_glue b.tail).Always V w :=
    PagedAlways.drop_writer_always_gen hq hkst PagedInv.blobDropSafe_close b.tail
      (fun w' h => hcl _ w' h) hr.rest.idle hr.rest.fresh hr.wf hh.tail (hs := [])
      (by simpa only [List.append_nil] using hh.tip)
      (by simpa only [List.append_nil] using hh.tipOut) hs
  have hW := wp_drop_wr (home := home) (Backed := fun _ _ => True) quiet_blob
    (fun _ _ _ hr hs => hr.stays hs) b.tail hr hh.tail hh.tip hh.tipOut
  have hnp : (core.mem.drop_glue b.tail).result w ≠ .panic := fun he => by
    have h := hW
    unfold wp at h
    rw [he] at h
    exact h
  refine M.always_dropParts_cons hA hnp fun w₁ hr₁ => ?_
  obtain ⟨⟨⟨-, hrest₁⟩, hc₁⟩, -⟩ := wp_ok_of_result hW hr₁
  -- The drop of the tail changed no cell of the history.
  have hout : ∀ c ∈ historyCells b,
      c ∉ b.tail.blob.strong.id :: Buf.foot w (PagedInv.handles b.tail) := fun c hc hm => by
    rcases List.mem_cons.mp hm with he | hm
    · exact hh.out (he ▸ hc)
    · exact hh.apart.hist c hc hm
  have hpg : ∀ c ∈ pageCells b.sealed.toList w,
      c ∉ b.tail.blob.strong.id :: Buf.foot w (PagedInv.handles b.tail) := fun c hc hm => by
    obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
    rcases List.mem_cons.mp hm with he | hm
    · exact (hh.apart.pages x hx).1 (he ▸ hcx)
    · exact (hh.apart.pages x hx).2 c hm hcx
  obtain ⟨hh₁, -⟩ := hh.history.keep hc₁ hout hpg
  have hH := history_always_gen hq hkst hcl b hrest₁ hh₁ (hA.result_ok hr₁)
  have hnp₂ : (core.mem.drop_glue b.sealed).result w₁ ≠ .panic := by
    have hnpA := sealedAll_ne_panic b.sealed.toList hrest₁ hh₁.toSealed
    change (Std.dropSlice b.sealed.toList).result w₁ ≠ .panic
    rw [Std.result_dropSlice_of_dropAll hnpA]
    exact hnpA
  refine M.always_dropParts_cons (M.always_bind.mp hH).1 hnp₂ fun w₂ hr₂ => ?_
  rw [M.dropParts_single, M.always_erase]
  exact (M.always_bind.mp hH).2 () w₂ hr₂

/-- `writable_always_gen` for crash safety. -/
theorem writable_always {home : Config Unit} (b : Writable Storage) {I : Disk → Prop}
    {w : World} (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w) (hh : WritableHeld b w)
    (hs : SafeAt I w) : (core.mem.drop_glue b).Always (SafeAt I) w :=
  writable_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I)
    (fun b _ hv => Blob.always_close b hv) b hr hh hs

/--
The exits of a journal method: the blob set drops when `f1`, the checkpoint when `f2`, then the
value returns. Every world they pass through keeps every world predicate that
`sealed_always_gen` keeps. Premises: a world at
rest; when the blob set drops it holds its counts and can drop (`WritableHeld`) and, when the
checkpoint drops after it, its drop changes no cell the buffers of the store reach
(`Apart.out`); when the checkpoint drops, the store has two copies whose buffers are valid.
-/
theorem exit_always_gen {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V)
    (hcl : ∀ (b : Blob) (w' : World), V w' → b.close.Always V w')
    {α : Type} {home : Config Unit} (blobs : Writable Storage)
    (cp : Checkpoint Storage) (ret : α) (f1 f2 : Bool) {w : World}
    (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w)
    (hb : f1 = true → WritableHeld blobs w ∧ (f2 = true →
      ∀ c ∈ writableCells blobs ++ dropFoot blobs w, c ∉ Buf.foot w (bufsOf cp.metadata._0)))
    (h2 : f2 = true → cp.metadata._0.state.blobs.size = 2)
    (hcp : f2 = true → Buf.Bufs w (bufsOf cp.metadata._0 ++ [])) (hs : V w) :
    (do
      let _ ← core.mem.drop_glue_if f1 blobs
      let _ ← core.mem.drop_glue_if f2 cp
      pure ret).Always V w := by
  -- The checkpoint, then the return.
  have hcpA : ∀ v, V v → (f2 = true → Buf.Bufs v (bufsOf cp.metadata._0 ++ [])) →
      (do
        let _ ← core.mem.drop_glue_if f2 cp
        pure ret).Always V v := by
    intro v hv hb2
    cases f2 with
    | false => exact M.always_bind.mpr ⟨M.always_pure.mpr hv, fun _ _ hr₁ => by
        rw [show (core.mem.drop_glue_if false cp) = pure () from rfl, M.result_pure] at hr₁
        cases hr₁
        exact M.always_pure.mpr hv⟩
    | true =>
      have hc := checkpoint_always_gen hkst hcl cp (h2 rfl) (hb2 rfl) hv
      exact M.always_bind.mpr ⟨hc, fun _ _ hr₁ => M.always_pure.mpr (hc.result_ok hr₁)⟩
  cases f1 with
  | false =>
    refine M.always_bind.mpr ⟨M.always_pure.mpr hs, fun _ w₁ hr₁ => ?_⟩
    rw [show (core.mem.drop_glue_if false blobs) = pure () from rfl, M.result_pure] at hr₁
    cases hr₁
    exact hcpA w hs hcp
  | true =>
    obtain ⟨hh, hout⟩ := hb rfl
    have hA := writable_always_gen hq hkst hcl blobs hr hh hs
    have hW := drop_writable (home := home) (Backed := fun _ _ => True) blobs (dropFoot blobs w)
      w hr ⟨hh, fun _ h => h⟩
    refine M.always_bind.mpr
      ⟨hA, fun _ w₁ hr₁ => hcpA w₁ (hA.result_ok hr₁) fun h => ?_⟩
    obtain ⟨⟨-, hc₁⟩, -⟩ := wp_ok_of_result hW hr₁
    have hcpb := hcp h
    have hk : Buf.Keeps (Buf.foot w (bufsOf cp.metadata._0 ++ [])) w w₁ :=
      ⟨hc₁.1, fun c hm => hc₁.2 c (Buf.foot_lt hcpb c hm) fun h' => hout h c h' (by
        simpa only [List.append_nil] using hm)⟩
    exact (Buf.frame hcpb hk).1

/-- `exit_always_gen` for crash safety. -/
theorem exit_always {α : Type} {home : Config Unit} (blobs : Writable Storage)
    (cp : Checkpoint Storage) (ret : α) (f1 f2 : Bool) {I : Disk → Prop} {w : World}
    (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w)
    (hb : f1 = true → WritableHeld blobs w ∧ (f2 = true →
      ∀ c ∈ writableCells blobs ++ dropFoot blobs w, c ∉ Buf.foot w (bufsOf cp.metadata._0)))
    (h2 : f2 = true → cp.metadata._0.state.blobs.size = 2)
    (hcp : f2 = true → Buf.Bufs w (bufsOf cp.metadata._0 ++ [])) (hs : SafeAt I w) :
    (do
      let _ ← core.mem.drop_glue_if f1 blobs
      let _ ← core.mem.drop_glue_if f2 cp
      pure ret).Always (SafeAt I) w :=
  exit_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I)
    (fun b _ hv => Blob.always_close b hv) blobs cp ret f1 f2 hr hb h2 hcp hs

end Commonware.Proofs.Journal.Model
