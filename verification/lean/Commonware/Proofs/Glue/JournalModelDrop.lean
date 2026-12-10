import Commonware.Proofs.FixedJournalLawsRealOpsSum
import Commonware.Proofs.FixedJournalSteps
import Commonware.Proofs.PagedWriterInv

/-!
# Destructors of the fixed journal at the model storage

The generated drop glue of `Writable` and of `Checkpoint`, run on the model storage with its
destructors: a drop of the storage handle does nothing and a drop of a blob handle is
`Blob.close`.

```text
 value        leaves of its glue                         what the drop does
 Checkpoint   the context, the two wrappers of the       closes both blobs and releases
              store                                      both buffers
 Writable     the context, the page cache handle, the    gives back one reference of each
              Arcs of the tail, of the sealed blobs      Arc, a blob closes at the release
              and of their snapshot                      of its last reference
```

A close adds no crash state (`LawsW.close_quiet`), and neither does a step on a count cell or
the release of a buffer. So each destructor is a quiet step from a world at rest (`RestJ` with
no tracked handle: nothing pending, fresh tickets, a well formed disk): every crash state after
it, or at a crash inside it, shows checkpoint entries that a crash state before showed, and no
backing is lost, for every backing predicate. The world it returns in is at rest.

The release of a buffer needs the buffer valid (`Buf.drop_mut`), so the drop of a checkpoint
is a step from a world at rest where the buffers of the two copies of its store are valid, and
it changes, of the cells of the start, only theirs (`drop_checkpoint`).

A `Writable` holds its blob handles in counted `Arc`s (Std/Arc.lean), the sealed ones twice
nested:

```text
 tail.blob            Arc<B>
 sealed[i].inner      Arc<SealedInner>, whose content holds blob : Arc<B>
 sealed_snapshot      Arc<[Sealed]>: a clone of sealed, so each inner Arc counts both copies
```

From a count of 0 a release is undefined behaviour, so no destructor law of a `Writable` or a
sealed blob holds in every world at rest (`drop_writable_needs_live`, `quiet_sealed_needs_live`).
The drops also release buffers: the tip of the tail writer, and the partial page of a sealed
blob at the release of its last reference. A release needs the buffer valid. So the drops are
steps from a world at rest where the counts are held and the buffers are valid and apart
(`WritableHeld`, `SealedHeld`), and they change those count cells and the cells of those
buffers only (`QuietOn`).

```text
 drop of a Writable   count of tail.blob, then the tip, then each sealed blob, then the snapshot
 drop of a sealed     count of inner, at its last release: count of blob, then the partial page
 apart                no buffer reaches a count cell, and no two of them reach a common cell
```

The generated drop of a page cache handle runs nothing.
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open commonware_storage.journal.contiguous.blobs (Writable Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.metadata (Config)

variable {home : Config Unit} {Backed : Disk → U64 → Prop}

/-- A destructor that writes nothing, at the model storage: a quiet step from a world at
rest into a world at rest, and a quiet step at a crash inside it. -/
abbrev Quiet (home : Config Unit) (Backed : Disk → U64 → Prop) (m : M Unit) : Prop :=
  QuietDrop home Backed (RestJ (fun _ => False) home) m

/-- The drop of the storage handle does nothing. -/
theorem quiet_ctx (x : Storage) : Quiet home Backed (core.mem.drop_glue x) :=
  Steps.quiet (N := 0) fun w hr => drop_ctx_la Backed x w hr

/-- The drop of a blob handle is a close, which adds no crash state. -/
theorem quiet_blob (x : SBlob Storage) : Quiet home Backed (core.mem.drop_glue x) :=
  fun w hr => drop_blob_la Backed x w hr

/-- A buffer call keeps a world at rest: `RestJ` reads the requests, the tickets and the
disk, never a cell. -/
theorem _root_.Commonware.Proofs.FixedJournal.RealOps.RestJ.stays {J : Nat → Prop}
    {fp : List Nat} {w w' : World} (h : RestJ J home w) (hs : Buf.Stays fp w w') :
    RestJ J home w' :=
  ⟨⟨by rw [hs.2.1]; exact h.rest.idle, Real.fresh_stays h.rest.fresh hs,
    by rw [hs.1]; exact h.rest.links⟩, by rw [hs.1]; exact h.wf, by rw [hs.1]; exact h.out⟩

/-- A destructor at the model storage that writes nothing, from a world at rest where `P`
holds: a quiet step into a world at rest that changed, of the cells of the start, only those
of `cs`, and a quiet step at a crash inside it. -/
abbrev QuietOn (home : Config Unit) (Backed : Disk → U64 → Prop) (P : World → Prop)
    (cs : List Nat) (m : M Unit) : Prop :=
  StepsOn P cs (RestJ (fun _ => False) home) (QuietStep home Backed) (QuietStep home Backed) m

/--
The generated destructor of a `Checkpoint` at the model storage: the context and the entries
drop without effect, then each of the two blob wrappers of the store closes its blob and
releases its buffer (`FixedJournal.quiet_dropWraps`).

Premises: the store has two copies, and in the world of the start the buffers of the copies
are valid together and reach the cells `cs`.

- Ok: a quiet step into a world at rest that changed, of the cells of the start, only `cs`.
- Crash: inside a close, a quiet step.
- No panic, no divergence.
-/
theorem drop_checkpoint (cp : Checkpoint Storage) (h2 : cp.metadata._0.state.blobs.size = 2)
    (cs : List Nat) :
    QuietOn home Backed (fun w => Buf.Bufs w (bufsOf cp.metadata._0) ∧
      Buf.foot w (bufsOf cp.metadata._0) = cs) cs (core.mem.drop_glue cp) := by
  show StepsOn _ cs _ _ _ (core.mem.drop_glue cp.metadata)
  rw [drop_glue_store_wraps, ← dataOf_blobs h2]
  exact quiet_dropWraps (fun x => quiet_blob x) (fun _ _ _ hr hs => hr.stays hs) _ cs

section writable

/-- The generated drop of a page cache handle runs nothing. -/
theorem quiet_cache (c : Cache) : Quiet home Backed (core.mem.drop_glue c) := by
  rw [show core.mem.drop_glue c = pure () from rfl]
  exact Steps.pure quietSeq

/-- The count cell of `a` holds at least `k` references. -/
def AtLeast {T : Type} (a : Std.Arc T) (k : Nat) (w : World) : Prop :=
  ∃ (n : Usize) (l : LockState), w.Holds a.strong.id n l ∧ k ≤ n.val.toNat

/-- A step that keeps the count cell keeps the count. -/
theorem AtLeast.keep {T : Type} {a : Std.Arc T} {k : Nat} {fp : List Nat} {w w' : World}
    (h : AtLeast a k w) (hc : Buf.CellsOut fp w w') (hn : a.strong.id ∉ fp) :
    AtLeast a k w' := by
  obtain ⟨n, l, hh, hk⟩ := h
  have hh' : w.cells[a.strong.id]? = some ⟨Cell.enc n, l⟩ := hh
  exact ⟨n, l, hc.slot hn hh', hk⟩

/-- A cell that holds a value holds what a step on it stores. -/
theorem holds_setCell {T : Type} [Cell T] {w : World} {i : Nat} {x : T} {l : LockState}
    (h : w.Holds i x l) (y : T) : (w.setCell i ⟨Cell.enc y, l⟩).Holds i y l := by
  have hlt := PagedInv.lt_of_holds h
  show (w.cells.set i _)[i]? = _
  rw [List.getElem?_set_self hlt]

/-- The generated drop of a blob partition drops its context and its page cache handle: both
run nothing. -/
theorem partition_glue (p : Partition Storage) : core.mem.drop_glue p = pure () := by
  show (core.mem.drop_glue p.context >>= fun _ => core.mem.drop_glue p.page_cache) = pure ()
  rw [show core.mem.drop_glue p.context = pure () from rfl, pure_bind]
  rfl

/-- The drop of a counted `Arc` of a blob handle: one step on its count cell, then at the
release of the last reference the close of the blob, which writes nothing. Premise: the count
cell holds a reference. -/
theorem quiet_arcBlob (a : Std.Arc (SBlob Storage)) :
    QuietOn home Backed a.Alive [a.strong.id] (core.mem.drop_glue a) :=
  quiet_arc quiet_blob (fun _ _ _ hr => RestJ.setCell hr _ _) a

/-- The drops of the recovered writers at the model storage, in key order. Nothing is written.
Premises: the writers can drop one after another (`DropW`), and `cs` holds the cells their
drops change. -/
theorem quiet_pending (m : FixedRecovery.Pending Storage) (cs : List Nat) :
    QuietOn home Backed (fun w => DropW (m.entries.map (·.2)) w ∧
      ∀ c ∈ dropCells (m.entries.map (·.2)) w, c ∈ cs) cs (core.mem.drop_glue m) :=
  quiet_writers quiet_blob (fun _ _ _ hr hs => hr.stays hs) m cs

/-- The partial page of a sealed blob, as a list of buffer handles. -/
def pageOf (x : Sealed (SBlob Storage)) : List Buf.Handle :=
  x.inner.val.partial_page.toList.map .buf

/-- The cells the partial pages of the sealed blobs `ss` reach in `w`. -/
def pageCells (ss : List (Sealed (SBlob Storage))) (w : World) : List Nat :=
  ss.flatMap fun x => Buf.foot w (pageOf x)

/-- Sealed blobs whose pages reach in `w'` the cells they reached in `w` reach the same cells. -/
theorem pageCells_congr {ss : List (Sealed (SBlob Storage))} {w w' : World}
    (h : ∀ x ∈ ss, Buf.foot w' (pageOf x) = Buf.foot w (pageOf x)) :
    pageCells ss w' = pageCells ss w := by
  unfold pageCells
  induction ss with
  | nil => rfl
  | cons x rest ih =>
    rw [List.flatMap_cons, List.flatMap_cons, h x List.mem_cons_self,
      ih fun y hy => h y (List.mem_cons_of_mem _ hy)]

/-- The drop of the partial page of a sealed blob, when it has one, is a buffer call on the
cells the page reaches. Premise: the page is valid. -/
theorem wp_drop_page (x : Sealed (SBlob Storage)) {w : World} (hb : Buf.Bufs w (pageOf x)) :
    wp (core.mem.drop_glue x.inner.val.partial_page)
      { ok := fun _ w' => Buf.Stays (Buf.foot w (pageOf x)) w w' } w := by
  unfold pageOf at hb ⊢
  generalize x.inner.val.partial_page = pp at hb ⊢
  cases pp with
  | none =>
    show wp (pure ()) _ w
    rw [wp_pure]
    exact Buf.stays_refl _ _
  | some p =>
    show wp (core.mem.drop_glue p) _ w
    exact wp_mono (Buf.wp_and (Buf.drop_buf hb) (Buf.drop_buf_stays p w hb))
      (fun _ _ h => h.2) (fun h => h.1) (fun _ h => h.1) (fun h => h.1)

/--
The drop of a sealed blob gives back one reference of its `Arc`. At the release of the last
reference its content drops: one reference of the `Arc` of the blob handle, whose last release
closes the blob, then the partial page. Nothing is written.

Premises: a world at rest, both count cells hold a reference and are two cells, and the
partial page is valid and reaches neither count cell.

- Ok: a quiet step into a world at rest that changed, of the cells of the start, only the two
  count cells and the cells the partial page reaches.
- Crash: inside the close of the blob, a quiet step.
- No panic, no divergence.
-/
theorem wp_drop_sealed (x : Sealed (SBlob Storage))
    (hne : x.inner.strong.id ≠ x.inner.val.blob.strong.id) {w : World}
    (hr : RestJ (fun _ => False) home w) (ha : x.inner.Alive w) (hb : x.inner.val.blob.Alive w)
    (hpb : Buf.Bufs w (pageOf x)) (hpi : x.inner.strong.id ∉ Buf.foot w (pageOf x))
    (hpo : x.inner.val.blob.strong.id ∉ Buf.foot w (pageOf x)) :
    wp (core.mem.drop_glue x)
      (stepPost2 (fun w w' => AtRest (RestJ (fun _ => False) home) (QuietStep home Backed) w w' ∧
          Buf.CellsOut (x.inner.strong.id :: x.inner.val.blob.strong.id ::
            Buf.foot w (pageOf x)) w w')
        (QuietStep home Backed) w fun _ _ => True) w := by
  show wp (core.mem.drop_glue x.inner) _ w
  rw [Std.Arc.drop_glue_eq]
  refine Std.Arc.wp_drop_alive x.inner ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · have hc₁ := cellsOut_setCell w x.inner.strong.id ⟨Cell.enc (Std.Count.down n), l⟩
    have hq₁ := quietStep_setCell (home := home) Backed w x.inner.strong.id
      ⟨Cell.enc (Std.Count.down n), l⟩
    have hb₁ := PagedInv.alive_of_cellsOut hb hc₁ (by
      rw [List.mem_singleton]; exact fun h => hne h.symm)
    show wp (M.dropParts [core.mem.drop_glue x.inner.val.blob,
      core.mem.drop_glue x.inner.val.partial_page]) _ _
    refine M.wp_dropParts_pair ?_
    rw [wp_bind]
    refine wp_mono (quiet_arcBlob x.inner.val.blob _ (RestJ.setCell hr _ _) hb₁)
      (fun _ w₂ h => ?_) False.elim (fun w' h => hq₁.trans h) False.elim
    obtain ⟨⟨⟨hq₂, hr₂⟩, hc₂⟩, -⟩ := h
    have hc := cellsOut_append hc₁ hc₂
    -- The step on the two count cells keeps the cells of the page.
    have hk : Buf.Keeps (Buf.foot w (pageOf x)) w w₂ :=
      ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hpb c hm) fun h' => by
        rcases List.mem_append.mp h' with h' | h' <;> rw [List.mem_singleton] at h' <;> subst h'
        · exact hpi hm
        · exact hpo hm⟩
    have hfe := Buf.foot_keeps hpb hk
    refine wp_mono (wp_drop_page x (Buf.frame hpb hk).1) (fun _ w₃ h₃ => ?_) False.elim
      (fun _ => False.elim) False.elim
    rw [hfe] at h₃
    refine ⟨⟨⟨hq₁.trans (hq₂.trans (quietStep_stays Backed h₃)), hr₂.stays h₃⟩,
      (cellsOut_append hc (Buf.CellsOut.of_stays h₃)).mono fun c hm => ?_⟩, trivial⟩
    simpa using hm
  · exact ⟨⟨⟨quietStep_setCell Backed w _ _, RestJ.setCell hr _ _⟩,
      (cellsOut_setCell w _ _).mono fun _ h => by simp_all⟩, trivial⟩

/-- The count cells of the sealed blobs `ss`: of each, the cell of its `Arc` and the cell of
the `Arc` of its blob handle. -/
def sealedCells (ss : List (Sealed (SBlob Storage))) : List Nat :=
  ss.flatMap fun x => [x.inner.strong.id, x.inner.val.blob.strong.id]

/-- The sealed blobs `ss` can drop one after another in `w`: both count cells of each hold a
reference and no two of these cells are one, the partial page of each is valid and reaches no
count cell, and the pages of two sealed blobs reach no common cell. Rust gives the pages:
each is a copy made when its blob was sealed. -/
structure SealedHeld (ss : List (Sealed (SBlob Storage))) (w : World) : Prop where
  alive : ∀ x ∈ ss, x.inner.Alive w ∧ x.inner.val.blob.Alive w
  nodup : (sealedCells ss).Nodup
  pages : ∀ x ∈ ss, Buf.Bufs w (pageOf x)
  out : ∀ x ∈ ss, ∀ c ∈ sealedCells ss, c ∉ Buf.foot w (pageOf x)
  disj : ∀ x ∈ ss, ∀ y ∈ ss, x.inner.strong.id ≠ y.inner.strong.id →
    ∀ c ∈ Buf.foot w (pageOf x), c ∉ Buf.foot w (pageOf y)

theorem sealedCells_cons (x : Sealed (SBlob Storage)) (rest : List (Sealed (SBlob Storage))) :
    sealedCells (x :: rest) =
      x.inner.strong.id :: x.inner.val.blob.strong.id :: sealedCells rest :=
  rfl

theorem mem_sealedCells {ss : List (Sealed (SBlob Storage))} {x : Sealed (SBlob Storage)}
    (hx : x ∈ ss) :
    x.inner.strong.id ∈ sealedCells ss ∧ x.inner.val.blob.strong.id ∈ sealedCells ss :=
  ⟨List.mem_flatMap.mpr ⟨x, hx, by simp⟩, List.mem_flatMap.mpr ⟨x, hx, by simp⟩⟩

/-- A step that changes no cell the pages reach keeps sealed blobs held, when their count
cells still hold a reference after it, and keeps the cells the pages reach. -/
theorem SealedHeld.keep {ss : List (Sealed (SBlob Storage))} {fp : List Nat} {w w' : World}
    (h : SealedHeld ss w) (hc : Buf.CellsOut fp w w') (hp : ∀ c ∈ pageCells ss w, c ∉ fp)
    (ha : ∀ x ∈ ss, x.inner.Alive w' ∧ x.inner.val.blob.Alive w') :
    SealedHeld ss w' ∧ ∀ x ∈ ss, Buf.foot w' (pageOf x) = Buf.foot w (pageOf x) := by
  have hk : ∀ x ∈ ss, Buf.Keeps (Buf.foot w (pageOf x)) w w' := fun x hx =>
    ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt (h.pages x hx) c hm)
      (hp c (List.mem_flatMap.mpr ⟨x, hx, hm⟩))⟩
  have hfe : ∀ x ∈ ss, Buf.foot w' (pageOf x) = Buf.foot w (pageOf x) :=
    fun x hx => Buf.foot_keeps (h.pages x hx) (hk x hx)
  refine ⟨⟨ha, h.nodup, fun x hx => (Buf.frame (h.pages x hx) (hk x hx)).1,
    fun x hx c hc' => by rw [hfe x hx]; exact h.out x hx c hc',
    fun x hx y hy hxy c hcx => by
      rw [hfe x hx] at hcx
      rw [hfe y hy]
      exact h.disj x hx y hy hxy c hcx⟩, hfe⟩

/--
The drops of the sealed blobs `ss`, first to last, each as `wp_drop_sealed`.

Premises: a world at rest where the sealed blobs can drop one after another (`SealedHeld`).

- Ok: a quiet step into a world at rest that changed, of the cells of the start, only their
  count cells and the cells their pages reach.
- Crash: inside the close of a blob, a quiet step.
- No panic, no divergence.
-/
theorem wp_drop_sealedAll (ss : List (Sealed (SBlob Storage))) {w : World}
    (hr : RestJ (fun _ => False) home w) (hh : SealedHeld ss w) :
    wp (Std.dropAll ss)
      (stepPost2 (fun w w' => AtRest (RestJ (fun _ => False) home) (QuietStep home Backed) w w' ∧
          Buf.CellsOut (sealedCells ss ++ pageCells ss w) w w')
        (QuietStep home Backed) w fun _ _ => True) w := by
  induction ss generalizing w with
  | nil =>
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨⟨QuietStep.refl home Backed w, hr⟩, Buf.CellsOut.refl _ w⟩, trivial⟩
  | cons x rest ih =>
    show wp (core.mem.drop_glue x >>= fun _ => Std.dropAll rest) _ w
    rw [wp_bind]
    have hnd := hh.nodup
    rw [sealedCells_cons, List.nodup_cons, List.mem_cons, not_or, List.nodup_cons] at hnd
    have hx : x ∈ x :: rest := List.mem_cons_self
    have hm : ∀ y ∈ rest, y ∈ x :: rest := fun y hy => List.mem_cons_of_mem _ hy
    have hxc := mem_sealedCells hx
    refine wp_mono (wp_drop_sealed x hnd.1.1 hr (hh.alive x hx).1 (hh.alive x hx).2
      (hh.pages x hx) (hh.out x hx _ hxc.1) (hh.out x hx _ hxc.2)) (fun _ w₁ h₁ => ?_)
      False.elim (fun _ h => h) False.elim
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

/-- The drops of sealed blobs whose `Arc`s each hold one more reference than the drop gives
back: each takes one reference from its count cell, and no content drops. It returns in a world
at rest, after a quiet step that changed only those count cells, where each still holds a
reference. Premises: the count cells are distinct and hold at least two references. -/
theorem sealedAll_more (ss : List (Sealed (SBlob Storage)))
    (hnd : (ss.map (·.inner.strong.id)).Nodup) {w : World}
    (hr : RestJ (fun _ => False) home w) (h2 : ∀ x ∈ ss, AtLeast x.inner 2 w) (Q : Post Unit)
    (hok : ∀ w', RestJ (fun _ => False) home w' → QuietStep home Backed w w' →
      Buf.CellsOut (ss.map (·.inner.strong.id)) w w' → (∀ x ∈ ss, x.inner.Alive w') →
      Q.ok () w') :
    wp (Std.dropAll ss) Q w := by
  induction ss generalizing w with
  | nil =>
    show wp (pure ()) Q w
    rw [wp_pure]
    exact hok w hr (QuietStep.refl home Backed w) (Buf.CellsOut.refl _ w)
      fun _ h => absurd h List.not_mem_nil
  | cons x rest ih =>
    show wp (core.mem.drop_glue x.inner >>= fun _ => Std.dropAll rest) Q w
    obtain ⟨n, l, hh, hn⟩ := h2 x List.mem_cons_self
    rw [wp_bind, Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds x.inner hh]
    simp only [show n.val.toNat ≠ 0 by omega, show n.val.toNat ≠ 1 by omega, ↓reduceIte,
      Post.bind_ok]
    rw [List.map_cons, List.nodup_cons] at hnd
    have hc₁ := cellsOut_setCell w x.inner.strong.id ⟨Cell.enc (Std.Count.down n), l⟩
    have hx : ∀ y ∈ rest, y.inner.strong.id ∉ [x.inner.strong.id] := fun y hy hm => by
      rw [List.mem_singleton] at hm
      exact hnd.1 (hm ▸ List.mem_map_of_mem hy)
    refine ih hnd.2 (RestJ.setCell hr _ _)
      (fun y hy => (h2 y (List.mem_cons_of_mem _ hy)).keep hc₁ (hx y hy))
      fun w' hr' hq hc ha => hok w' hr' ((quietStep_setCell Backed w _ _).trans hq)
        (cellsOut_append hc₁ hc) fun y hy => ?_
    rcases List.mem_cons.mp hy with rfl | hy'
    · have h1 : (w.setCell y.inner.strong.id ⟨Cell.enc (Std.Count.down n), l⟩).Holds
          y.inner.strong.id (Std.Count.down n) l := holds_setCell hh _
      exact PagedInv.alive_of_cellsOut ⟨_, l, h1, by rw [Std.Count.down_toNat (by omega)]; omega⟩
        hc hnd.1
    · exact ha y hy'

/-- The count cells of the history of a `Writable`: the `Arc` of the snapshot of its sealed
blobs, and the cells of its sealed blobs. -/
def historyCells (b : Writable Storage) : List Nat :=
  b.sealed_snapshot.toList.map (·.strong.id) ++ sealedCells b.sealed.toList

/-- The count cells a `Writable` holds: the `Arc` of the blob handle of its tail, then the cells
of its history. -/
def writableCells (b : Writable Storage) : List Nat :=
  b.tail.blob.strong.id :: historyCells b

/--
The history of a `Writable` holds its counts and can drop. Both count cells of each sealed blob
hold a reference. The snapshot, when there is one, holds a reference, holds the sealed blobs,
and every sealed `Arc` counts both copies. No two of these cells are one. The partial page of
each sealed blob is valid and reaches none of these cells, and two pages reach no common cell.
Rust keeps all of it: the snapshot is a clone of the sealed blobs, every change of the sealed
blobs drops it, and each page is a copy made when its blob was sealed.
-/
structure HistoryHeld (b : Writable Storage) (w : World) : Prop where
  sealed : ∀ x ∈ b.sealed.toList, x.inner.Alive w ∧ x.inner.val.blob.Alive w
  snap : ∀ a, b.sealed_snapshot = some a →
    a.Alive w ∧ a.val.toList = b.sealed.toList ∧ ∀ x ∈ b.sealed.toList, AtLeast x.inner 2 w
  nodup : (historyCells b).Nodup
  pages : ∀ x ∈ b.sealed.toList, Buf.Bufs w (pageOf x)
  out : ∀ x ∈ b.sealed.toList, ∀ c ∈ historyCells b, c ∉ Buf.foot w (pageOf x)
  disj : ∀ x ∈ b.sealed.toList, ∀ y ∈ b.sealed.toList, x.inner.strong.id ≠ y.inner.strong.id →
    ∀ c ∈ Buf.foot w (pageOf x), c ∉ Buf.foot w (pageOf y)

/-- The tip of the tail of a `Writable` and its history are apart in `w`: the tip reaches no
count cell of the history and no cell a partial page reaches, and no page reaches the count
cell of the tail. Rust gives it: the tip and each page are allocations of their own, and a
count cell is new when its `Arc` is made. -/
structure TipApart (b : Writable Storage) (w : World) : Prop where
  hist : ∀ c ∈ historyCells b, c ∉ Buf.foot w (PagedInv.handles b.tail)
  pages : ∀ x ∈ b.sealed.toList, b.tail.blob.strong.id ∉ Buf.foot w (pageOf x) ∧
    ∀ c ∈ Buf.foot w (PagedInv.handles b.tail), c ∉ Buf.foot w (pageOf x)

/-- A `Writable` holds its counts and can drop: the count cell of the blob handle of its tail
holds a reference, its history holds its counts and can drop, the tail's cell is none of the
history's, the handles of the tip are valid and do not reach the tail's cell, and the tip and
the history are apart. -/
structure WritableHeld (b : Writable Storage) (w : World) : Prop where
  tail : b.tail.blob.Alive w
  history : HistoryHeld b w
  out : b.tail.blob.strong.id ∉ historyCells b
  tip : Buf.Bufs w (PagedInv.handles b.tail)
  tipOut : b.tail.blob.strong.id ∉ Buf.foot w (PagedInv.handles b.tail)
  apart : TipApart b w

/-- The cells the drop of a `Writable` changes besides its count cells: those the tip reaches,
then those the partial pages reach. -/
def dropFoot (b : Writable Storage) (w : World) : List Nat :=
  Buf.foot w (PagedInv.handles b.tail) ++ pageCells b.sealed.toList w

/-- A step that changes no cell the tip or a page reaches keeps the cells they reach. Premise:
the tip and the pages are valid. -/
theorem feet_keep {b : Writable Storage} {fp : List Nat} {w w' : World}
    (ht : Buf.Bufs w (PagedInv.handles b.tail))
    (hp : ∀ x ∈ b.sealed.toList, Buf.Bufs w (pageOf x)) (hc : Buf.CellsOut fp w w')
    (hout : ∀ c ∈ dropFoot b w, c ∉ fp) :
    Buf.foot w' (PagedInv.handles b.tail) = Buf.foot w (PagedInv.handles b.tail) ∧
      pageCells b.sealed.toList w' = pageCells b.sealed.toList w := by
  refine ⟨Buf.foot_keeps ht ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt ht c hm)
    (hout c (List.mem_append_left _ hm))⟩, pageCells_congr fun x hx => Buf.foot_keeps (hp x hx)
    ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt (hp x hx) c hm)
      (hout c (List.mem_append_right _ (List.mem_flatMap.mpr ⟨x, hx, hm⟩)))⟩⟩

/-- The cells the tip and the pages reach exist. -/
theorem dropFoot_lt {b : Writable Storage} {w : World} (ht : Buf.Bufs w (PagedInv.handles b.tail))
    (hp : ∀ x ∈ b.sealed.toList, Buf.Bufs w (pageOf x)) :
    ∀ c ∈ dropFoot b w, c < w.cells.length := fun c hc => by
  rcases List.mem_append.mp hc with h | h
  · exact Buf.foot_lt ht c h
  · obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp h
    exact Buf.foot_lt (hp x hx) c hcx

/-- A step that changes no cell the tip or a page reaches keeps the tip and the history apart,
for a blob set with the same tip and history. Premise: the tip and the pages are valid. -/
theorem TipApart.keep {b b' : Writable Storage} {fp : List Nat} {w w' : World}
    (h : TipApart b w) (ht : Buf.Bufs w (PagedInv.handles b.tail))
    (hp : ∀ x ∈ b.sealed.toList, Buf.Bufs w (pageOf x)) (hc : Buf.CellsOut fp w w')
    (hout : ∀ c ∈ dropFoot b w, c ∉ fp)
    (hh : PagedInv.handles b'.tail = PagedInv.handles b.tail) (hb : b'.tail.blob = b.tail.blob)
    (hs : b'.sealed = b.sealed) (hn : b'.sealed_snapshot = b.sealed_snapshot) :
    TipApart b' w' := by
  have hpk : ∀ x ∈ b.sealed.toList, Buf.foot w' (pageOf x) = Buf.foot w (pageOf x) :=
    fun x hx => Buf.foot_keeps (hp x hx) ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt (hp x hx) c hm)
      (hout c (List.mem_append_right _ (List.mem_flatMap.mpr ⟨x, hx, hm⟩)))⟩
  have hft := (feet_keep ht hp hc hout).1
  have hhc : historyCells b' = historyCells b := by simp only [historyCells, hs, hn]
  refine ⟨fun c hc' => ?_, fun x hx => ?_⟩
  · rw [hh, hft]; rw [hhc] at hc'; exact h.hist c hc'
  · rw [hs] at hx
    rw [hh, hft, hb, hpk x hx]
    exact h.pages x hx

/-- The cells of a sealed `Arc` are among the sealed cells. -/
theorem inner_mem_sealedCells {ss : List (Sealed (SBlob Storage))} {c : Nat}
    (h : c ∈ ss.map (·.inner.strong.id)) : c ∈ sealedCells ss := by
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp h
  exact (mem_sealedCells hx).1

/-- The cells of the inner `Arc`s of distinct sealed cells are distinct. -/
theorem nodup_inner {ss : List (Sealed (SBlob Storage))} (h : (sealedCells ss).Nodup) :
    (ss.map (·.inner.strong.id)).Nodup := by
  induction ss with
  | nil => exact List.nodup_nil
  | cons x rest ih =>
    rw [sealedCells_cons, List.nodup_cons, List.mem_cons, not_or, List.nodup_cons] at h
    rw [List.map_cons, List.nodup_cons]
    exact ⟨fun hm => h.1.2 (inner_mem_sealedCells hm), ih h.2.2⟩

/-- In distinct sealed cells, no `Arc` of a sealed blob shares its cell with the `Arc` of a
blob handle. -/
theorem inner_ne_blob {ss : List (Sealed (SBlob Storage))} (h : (sealedCells ss).Nodup)
    {x y : Sealed (SBlob Storage)} (hx : x ∈ ss) (hy : y ∈ ss) :
    y.inner.strong.id ≠ x.inner.val.blob.strong.id := by
  induction ss with
  | nil => exact absurd hx List.not_mem_nil
  | cons z rest ih =>
    rw [sealedCells_cons, List.nodup_cons, List.mem_cons, not_or, List.nodup_cons] at h
    rcases List.mem_cons.mp hx with rfl | hx' <;> rcases List.mem_cons.mp hy with rfl | hy'
    · exact h.1.1
    · exact fun he => h.2.1 (he ▸ (mem_sealedCells hy').1)
    · exact fun he => h.1.2 (he ▸ (mem_sealedCells hx').2)
    · exact ih h.2.2 hx' hy'

/-- A history that can drop has sealed blobs that can drop. -/
theorem HistoryHeld.toSealed {b : Writable Storage} {w : World} (h : HistoryHeld b w) :
    SealedHeld b.sealed.toList w :=
  ⟨h.sealed, (List.nodup_append.mp h.nodup).2.1, h.pages,
    fun x hx c hc => h.out x hx c (List.mem_append_right _ hc), h.disj⟩

/-- A step that keeps the cells of the history and the cells its pages reach keeps it held,
and its pages reach the cells they reached. -/
theorem HistoryHeld.keep {b : Writable Storage} {fp : List Nat} {w w' : World}
    (h : HistoryHeld b w) (hc : Buf.CellsOut fp w w') (hout : ∀ c ∈ historyCells b, c ∉ fp)
    (hp : ∀ c ∈ pageCells b.sealed.toList w, c ∉ fp) :
    HistoryHeld b w' ∧ pageCells b.sealed.toList w' = pageCells b.sealed.toList w := by
  have hs : ∀ c ∈ sealedCells b.sealed.toList, c ∉ fp :=
    fun c hc' => hout c (List.mem_append_right _ hc')
  have ha : ∀ x ∈ b.sealed.toList, x.inner.Alive w' ∧ x.inner.val.blob.Alive w' := fun x hx => by
    obtain ⟨hi, hb⟩ := mem_sealedCells hx
    exact ⟨PagedInv.alive_of_cellsOut (h.sealed x hx).1 hc (hs _ hi),
      PagedInv.alive_of_cellsOut (h.sealed x hx).2 hc (hs _ hb)⟩
  obtain ⟨hsh, hfe⟩ := h.toSealed.keep hc hp ha
  refine ⟨⟨ha, fun a ha' => ?_, h.nodup, hsh.pages,
    fun x hx c hc' => by rw [hfe x hx]; exact h.out x hx c hc', hsh.disj⟩, pageCells_congr hfe⟩
  obtain ⟨hal, hv, h2⟩ := h.snap a ha'
  exact ⟨PagedInv.alive_of_cellsOut hal hc (hout _ (List.mem_append_left _ (by simp [ha']))),
    hv, fun x hx => (h2 x hx).keep hc (hs _ (mem_sealedCells hx).1)⟩

/-- The history of a `Writable` is its sealed blobs and their snapshot only. -/
theorem HistoryHeld.congr {b b' : Writable Storage} {w : World} (h : HistoryHeld b w)
    (hs : b'.sealed = b.sealed) (hn : b'.sealed_snapshot = b.sealed_snapshot) :
    HistoryHeld b' w := by
  have hc : historyCells b' = historyCells b := by simp only [historyCells, hs, hn]
  exact ⟨by rw [hs]; exact h.sealed, by rw [hn, hs]; exact h.snap, by rw [hc]; exact h.nodup,
    by rw [hs]; exact h.pages, by rw [hs, hc]; exact h.out, by rw [hs]; exact h.disj⟩

/-- The count cells of a held `Writable` exist. -/
theorem WritableHeld.lt {b : Writable Storage} {w : World} (h : WritableHeld b w) :
    ∀ c ∈ writableCells b, c < w.cells.length := by
  have alt : ∀ {T : Type} (a : Std.Arc T), a.Alive w → a.strong.id < w.cells.length :=
    fun _ ha => by obtain ⟨_, _, hh, _⟩ := ha; exact PagedInv.lt_of_holds hh
  intro c hc
  rcases List.mem_cons.mp hc with rfl | hc
  · exact alt _ h.tail
  rcases List.mem_append.mp hc with hc | hc
  · cases hs : b.sealed_snapshot with
    | none => rw [hs] at hc; exact absurd hc (by simp)
    | some a =>
      rw [hs] at hc
      have hca : c = a.strong.id := by simpa using hc
      rw [hca]
      exact alt _ (h.history.snap a hs).1
  · obtain ⟨x, hx, hm⟩ := List.mem_flatMap.mp hc
    rcases List.mem_cons.mp hm with rfl | hm
    · exact alt _ (h.history.sealed x hx).1
    · rw [List.mem_singleton] at hm
      rw [hm]
      exact alt _ (h.history.sealed x hx).2

/-- A step that changed no cell keeps the history held. -/
theorem HistoryHeld.of_cells {b : Writable Storage} {w w' : World} (h : HistoryHeld b w)
    (hc : w'.cells = w.cells) : HistoryHeld b w' :=
  (h.keep (Buf.CellsOut.of_cells (fp := []) hc) (fun _ _ hm => nomatch hm)
    fun _ _ hm => nomatch hm).1

/-- A step that changed no cell keeps the tip and the history apart. -/
theorem TipApart.of_cells {b : Writable Storage} {w w' : World} (h : TipApart b w)
    (hc : w'.cells = w.cells) : TipApart b w' := by
  have hf : ∀ hs, Buf.foot w' hs = Buf.foot w hs := fun _ => Buf.foot_of_cells hc
  exact ⟨fun c hc' => by rw [hf]; exact h.hist c hc', fun x hx => by
    rw [hf, hf]; exact h.pages x hx⟩

/-- A step that changed no cell keeps a `Writable` held. -/
theorem WritableHeld.of_cells {b : Writable Storage} {w w' : World} (h : WritableHeld b w)
    (hc : w'.cells = w.cells) : WritableHeld b w' := by
  have hf : ∀ hs, Buf.foot w' hs = Buf.foot w hs := fun _ => Buf.foot_of_cells hc
  refine ⟨PagedInv.alive_of_cells h.tail hc, h.history.of_cells hc, h.out,
    (Buf.frame h.tip (Buf.keeps_of_cells hc)).1, by rw [hf]; exact h.tipOut,
    h.apart.of_cells hc⟩

/--
The drops of the history of a `Writable`, as its generated glue runs them: the sealed blobs,
then their snapshot. With a snapshot each sealed blob gives back one of the two references of
its `Arc`, and the contents drop only at the release of the snapshot's last reference. Nothing
is written, it returns in a world at rest, and only the cells of `historyCells` and of `cs`
change. Premises: the history holds its counts and can drop (`HistoryHeld`), and `cs` holds
the cells the partial pages reach.
-/
theorem drop_history (b : Writable Storage) (cs : List Nat) :
    QuietOn home Backed (fun w => HistoryHeld b w ∧ ∀ c ∈ pageCells b.sealed.toList w, c ∈ cs)
      (historyCells b ++ cs)
      (core.mem.drop_glue b.sealed >>= fun _ => core.mem.drop_glue b.sealed_snapshot) := by
  rintro w hr ⟨hh, hcs⟩
  have hnd := hh.nodup
  rw [historyCells, List.nodup_append] at hnd
  obtain ⟨-, hcn, hdis⟩ := hnd
  have hsub : ∀ c ∈ sealedCells b.sealed.toList, c ∈ historyCells b :=
    fun c hc => List.mem_append_right _ hc
  have hfin : ∀ c ∈ sealedCells b.sealed.toList ++ pageCells b.sealed.toList w,
      c ∈ historyCells b ++ cs := fun c hc => by
    rcases List.mem_append.mp hc with h | h
    · exact List.mem_append_left _ (hsub c h)
    · exact List.mem_append_right _ (hcs c h)
  rw [wp_bind]
  cases hs : b.sealed_snapshot with
  | none =>
    show wp (Std.dropSlice b.sealed.toList) _ w
    refine Std.wp_dropSlice_of_dropAll ?_
    refine wp_mono (wp_drop_sealedAll b.sealed.toList hr hh.toSealed) (fun _ w₂ h₂ => ?_)
      False.elim (fun _ h => h) False.elim
    obtain ⟨⟨⟨hq₂, hr₂⟩, hc₂⟩, -⟩ := h₂
    show wp (pure ()) _ w₂
    rw [wp_pure]
    exact ⟨⟨⟨hq₂, hr₂⟩, hc₂.mono hfin⟩, trivial⟩
  | some a =>
    obtain ⟨ha, hval, h2⟩ := hh.snap a hs
    have hsn' : a.strong.id ∉ sealedCells b.sealed.toList := by
      rw [hs] at hdis
      exact fun hm => hdis a.strong.id (by simp) a.strong.id hm rfl
    have hah : a.strong.id ∈ historyCells b := by rw [historyCells, hs]; simp
    have hcnt : ∀ c ∈ b.sealed.toList.map (·.inner.strong.id) ++ [a.strong.id],
        c ∈ historyCells b ++ cs := fun c hc => by
      rcases List.mem_append.mp hc with h | h
      · exact List.mem_append_left _ (hsub _ (inner_mem_sealedCells h))
      · rw [List.mem_singleton.mp h]; exact List.mem_append_left _ hah
    show wp (Std.dropSlice b.sealed.toList) _ w
    refine Std.wp_dropSlice_of_dropAll ?_
    refine sealedAll_more (Backed := Backed) b.sealed.toList (nodup_inner hcn) hr h2 _
      fun w₂ hr₂ hq₂ hc₂ hal₂ => ?_
    show wp (core.mem.drop_glue a) _ w₂
    have ha₂ : a.Alive w₂ :=
      PagedInv.alive_of_cellsOut ha hc₂ fun hm => hsn' (inner_mem_sealedCells hm)
    rw [Std.Arc.drop_glue_eq]
    refine Std.Arc.wp_drop_alive a ha₂ _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
    · have hc₃ := cellsOut_setCell w₂ a.strong.id ⟨Cell.enc (Std.Count.down n), l⟩
      have hq₃ := quietStep_setCell (home := home) Backed w₂ a.strong.id
        ⟨Cell.enc (Std.Count.down n), l⟩
      have hc₂₃ := cellsOut_append hc₂ hc₃
      -- The steps on the count cells keep the pages.
      have hpg : ∀ c ∈ pageCells b.sealed.toList w,
          c ∉ b.sealed.toList.map (·.inner.strong.id) ++ [a.strong.id] := fun c hc hm => by
        obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
        rcases List.mem_append.mp hm with h | h
        · exact hh.out x hx c (hsub c (inner_mem_sealedCells h)) hcx
        · rw [List.mem_singleton] at h; subst h; exact hh.out x hx _ hah hcx
      have hal₃ : ∀ x ∈ b.sealed.toList,
          x.inner.Alive (w₂.setCell a.strong.id ⟨Cell.enc (Std.Count.down n), l⟩) ∧
          x.inner.val.blob.Alive (w₂.setCell a.strong.id ⟨Cell.enc (Std.Count.down n), l⟩) :=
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
      obtain ⟨hheld, hfe⟩ := hh.toSealed.keep hc₂₃ hpg hal₃
      show wp (Std.dropSlice a.val.toList) _ _
      rw [hval]
      refine Std.wp_dropSlice_of_dropAll ?_
      refine wp_mono (wp_drop_sealedAll b.sealed.toList (RestJ.setCell hr₂ _ _) hheld)
        (fun _ w₄ h₄ => ?_) False.elim (fun _ h => hq₂.trans (hq₃.trans h)) False.elim
      obtain ⟨⟨⟨hq₄, hr₄⟩, hc₄⟩, -⟩ := h₄
      rw [pageCells_congr hfe] at hc₄
      refine ⟨⟨⟨hq₂.trans (hq₃.trans hq₄), hr₄⟩, ?_⟩, trivial⟩
      refine (cellsOut_append hc₂₃ hc₄).mono fun c hc => ?_
      rcases List.mem_append.mp hc with h | h
      · exact hcnt c h
      · exact hfin c h
    · exact ⟨⟨⟨hq₂.trans (quietStep_setCell Backed w₂ _ _), RestJ.setCell hr₂ _ _⟩,
        (cellsOut_append hc₂ (cellsOut_setCell w₂ _ _)).mono hcnt⟩, trivial⟩

/--
The generated destructor of a `Writable` at the model storage: the partition (context and page
cache handle) drops without effect, the tail writer gives back one reference of the `Arc` of
its blob handle and releases its tip (`wp_drop_wr`), then the history drops (`drop_history`).
A blob closes at the release of its last reference. Nothing is written, it returns in a world
at rest, and only the count cells of `writableCells` and cells of `cs` change. Premises: the
`Writable` holds its counts and can drop (`WritableHeld`), and `cs` holds the cells its tip
and its partial pages reach (`dropFoot`).
-/
theorem drop_writable (b : Writable Storage) (cs : List Nat) :
    QuietOn home Backed (fun w => WritableHeld b w ∧ ∀ c ∈ dropFoot b w, c ∈ cs)
      (writableCells b ++ cs) (core.mem.drop_glue b) := by
  rintro w hr ⟨hh, hcs⟩
  show wp (M.dropParts [core.mem.drop_glue b.partition, core.mem.drop_glue b.tail,
    core.mem.drop_glue b.sealed, core.mem.drop_glue b.sealed_snapshot]) _ w
  rw [partition_glue, M.dropParts_pure_cons]
  refine M.wp_dropParts_cons (wp_mono (wp_drop_wr quiet_blob (fun _ _ _ hr hs => hr.stays hs)
    b.tail hr hh.tail hh.tip hh.tipOut) (fun _ w₁ h₁ => ?_) False.elim (fun _ h => h) False.elim)
  obtain ⟨⟨⟨hq₁, hr₁⟩, hc₁⟩, -⟩ := h₁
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
  obtain ⟨hh₁, hpe⟩ := hh.history.keep hc₁ hout hpg
  refine M.wp_dropParts_pair (wp_mono (drop_history b cs w₁ hr₁ ⟨hh₁, fun c hc => hcs c
      (List.mem_append_right _ (by rw [hpe] at hc; exact hc))⟩) (fun _ w₂ h₂ => ?_) False.elim
    (fun _ h => hq₁.trans h) False.elim)
  obtain ⟨⟨⟨hq₂, hr₂⟩, hc₂⟩, -⟩ := h₂
  refine ⟨⟨⟨hq₁.trans hq₂, hr₂⟩, (cellsOut_append hc₁ hc₂).mono fun c hc => ?_⟩, trivial⟩
  rcases List.mem_append.mp hc with h | h
  · rcases List.mem_cons.mp h with h | h
    · rw [h]; exact List.mem_append_left _ List.mem_cons_self
    · exact List.mem_append_right _ (hcs c (List.mem_append_left _ h))
  · rcases List.mem_append.mp h with h | h
    · exact List.mem_append_left _ (List.mem_cons_of_mem _ h)
    · exact List.mem_append_right _ h

/-- A destructor that is a quiet step from a world where `Pd` holds, in front of a continuation.
A world predicate `P` that steps of `L` keep holds when the continuation starts, in a world at
rest where only the cells of `cs` changed, and at a crash inside the destructor. -/
theorem drop_then_on {Rest : World → Prop} {L : World → World → Prop} {Pd : World → Prop}
    {cs : List Nat} {m : M Unit} (hm : StepsOn Pd cs Rest L L m) {α : Type} (k : Unit → M α)
    (Q : Post α) (P : World → Prop) (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃) {w : World}
    (hr : Rest w) (hd : Pd w) (hw : P w) (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ w', Rest w' → P w' → Buf.CellsOut cs w w' → wp (k ()) Q w') :
    wp (m >>= k) Q w := by
  rw [wp_bind]
  refine wp_mono (hm w hr hd) (fun _ w' h => ?_) False.elim
    (fun w' h => hcrash w' (hP _ _ hw h)) False.elim
  obtain ⟨⟨⟨hl, hr'⟩, hc⟩, -⟩ := h
  exact hk w' hr' (hP _ _ hw hl) hc

/-- A conditional destructor in front of a continuation: `drop_then_on` when it runs. -/
theorem drop_if_then_on {Rest : World → Prop} {L : World → World → Prop} {Pd : World → Prop}
    {cs : List Nat} {T : Type} [core.marker.Destruct T] {x : T}
    (hm : StepsOn Pd cs Rest L L (core.mem.drop_glue x)) (flag : Bool) {α : Type}
    (k : Unit → M α) (Q : Post α) (P : World → Prop) (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃)
    {w : World} (hr : Rest w) (hd : flag = true → Pd w) (hw : P w)
    (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ w', Rest w' → P w' → Buf.CellsOut cs w w' → wp (k ()) Q w') :
    wp (core.mem.drop_glue_if flag x >>= k) Q w := by
  cases flag
  · simp only [core.mem.drop_glue_if, Bool.false_eq_true, ite_false, pure_bind]
    exact hk w hr hw (Buf.CellsOut.refl _ w)
  · simp only [core.mem.drop_glue_if, ite_true]
    exact drop_then_on hm k Q P hP hr (hd rfl) hw hcrash hk

/-- No destructor law of a sealed blob holds in every world at rest: from one whose count cell
of the sealed `Arc` holds 0, its drop is undefined behaviour. -/
theorem quiet_sealed_needs_live (x : Sealed (SBlob Storage)) {w : World}
    (hr : RestJ (fun _ => False) home w) {l : LockState}
    (h0 : w.Holds x.inner.strong.id (⟨0⟩ : Usize) l) :
    ¬ Quiet home Backed (core.mem.drop_glue x) := fun h => by
  have h' : wp (core.mem.drop_glue x.inner) _ w := h w hr
  rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds x.inner h0] at h'
  simp at h'

/-- No destructor law of a `Writable` holds in every world at rest: from one whose count cell
of the `Arc` of the blob handle of its tail holds 0, its drop is undefined behaviour. -/
theorem drop_writable_needs_live (b : Writable Storage) {w : World}
    (hr : RestJ (fun _ => False) home w) {l : LockState}
    (h0 : w.Holds b.tail.blob.strong.id (⟨0⟩ : Usize) l) :
    ¬ Quiet home Backed (core.mem.drop_glue b) := fun h => by
  have h' : wp (M.dropParts [core.mem.drop_glue b.partition, core.mem.drop_glue b.tail,
      core.mem.drop_glue b.sealed, core.mem.drop_glue b.sealed_snapshot]) _ w := h w hr
  rw [partition_glue, M.dropParts_pure_cons] at h'
  -- The release of a reference that is not held is undefined behaviour, and so is every drop
  -- of parts that starts with it.
  have hall : ¬ wp (core.mem.drop_glue b.tail.blob)
      { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True } w := by
    rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds b.tail.blob h0]
    simp
  have harc : (core.mem.drop_glue b.tail.blob).result w = .ub := by
    rw [wp_def] at hall
    cases hres : (core.mem.drop_glue b.tail.blob).result w <;> simp_all [Post.holds]
  have htail : (core.mem.drop_glue b.tail).result w = .ub := by
    rw [PagedInv.drop_writer_eq]
    exact M.result_dropParts_ub harc
  rw [wp_def, M.result_dropParts_ub htail] at h'
  exact h'

end writable

end Commonware.Proofs.Journal.Model
