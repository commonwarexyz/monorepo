import Commonware.Proofs.JournalFields
import Commonware.Proofs.Glue.JournalModelExample
import Commonware.Proofs.FixedJournalR3PubRecoverCheck
import Commonware.Proofs.PagedWriterImage
import Commonware.Proofs.PagedSealedReplay

/-!
# A journal ready for `Inner::sync` with a sealed blob that holds a partial page

`SyncReady` (`Glue/JournalModelSync.lean`) asks of the sealed blobs of the blob set that their
partial pages are valid, reach no count cell and no common cell (`HistoryHeld`), that the tip
of the tail reaches none of their cells (`TipApart`), and that the pages reach no buffer cell
of the checkpoint store (`Apart`). `syncReady_example` has no sealed blob, so those clauses
hold there with nothing to check. Here they hold for a blob set with one sealed blob whose
partial page holds a byte, in a world that generated code and the laws of the buffers build.

```text
 store      Wrapper::empty twice: the two copies of an empty checkpoint store   "metadata"
 handles    2: blob 0 of the journal, its file the image of a page with one byte "blobs"
            3: blob 1, the tail, an empty file
 counts     Arc::new of handle 2, then of handle 3: one reference each
 page       IoBuf::copy_from_slice of the one byte                              new cells
 sealed     Sealed::new over the Arc of handle 2 with that page                 new cell
 tip        Buffer::from with no seed for the writer of blob 1                  new cells
 journal    one item, in blob 0, bounds 0..1, the tail empty, nothing synced
```

The witness shows that the premises can hold together with a partial page. It does not show
that a run reaches this world: `Writer::seal` of blob 0 would. `SyncCrc`, the CRC proviso of
the commit, is not exhibited.
-/

namespace Commonware.Proofs.Journal.Model.SealedExample

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_runtime.utils.buffer.paged.cache (CacheRef)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Wrapper)

/-- The one byte key of blob `b`. -/
def key (b : Nat) : Array U8 := #[UInt8.ofNat b]

/-- The layout of the example: page size `ps`, one byte per item, one item per blob. -/
def geom (ps : Nat) : Geom := { ps := ps, item := 1, perBlob := 1, part := bpart, key := key }

/-- The one byte of the item in blob 0. -/
def pageData : Array U8 := #[7]

/-- Blob 0: linked under its name, the image of a page that holds the one byte, durable. -/
def sealedFile (ps : Nat) : File :=
  { name := some ⟨bpart, key 0⟩, version := some 0,
    durable := Commonware.Proofs.PagedImage.pageImage ps pageData none, log := [], base := 1,
    link := .settled, tentative := false, lease := .held }

/-- Blob 1, the tail: linked under its name, empty. -/
def tailFile : File :=
  { name := some ⟨bpart, key 1⟩, version := some 0, durable := #[], log := [], base := 0,
    link := .settled, tentative := false, lease := .held }

/-- The disk of the example: the two blobs of the store (handles 0 and 1), then blob 0 and
blob 1 of the journal (handles 2 and 3). No cell, nothing pending, the oracle answers 0. -/
def world (ps : Nat) : World :=
  { World.init with disk := ⟨[file0 0, file0 1, sealedFile ps, tailFile], [part0, bpart]⟩ }

theorem four_files {f0 f1 f2 f3 g : File} {i : Nat} (h : [f0, f1, f2, f3][i]? = some g) :
    (i = 0 ∧ g = f0) ∨ (i = 1 ∧ g = f1) ∨ (i = 2 ∧ g = f2) ∨ (i = 3 ∧ g = f3) := by
  match i, h with
  | 0, h => exact .inl ⟨rfl, (Option.some.inj h).symm⟩
  | 1, h => exact .inr (.inl ⟨rfl, (Option.some.inj h).symm⟩)
  | 2, h => exact .inr (.inr (.inl ⟨rfl, (Option.some.inj h).symm⟩))
  | 3, h => exact .inr (.inr (.inr ⟨rfl, (Option.some.inj h).symm⟩))
  | n + 4, h => simp at h

theorem links_world (ps : Nat) : (world ps).disk.linksAgree := by
  intro id f k hf hl
  rcases four_files hf with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
    simp [file0, sealedFile, tailFile] at hl

/-- The disk of the example is well formed. -/
theorem wf_world (ps : Nat) : (world ps).disk.WellFormed := by
  refine ⟨?_, links_world ps, ?_⟩
  · intro i j f g n hf hg hfn hgn
    have he := hfn.trans hgn.symm
    rcases four_files hf with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      rcases four_files hg with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      first | rfl | (simp [file0, sealedFile, tailFile, key, part0, bpart, nameOf] at he)
  · intro i f hf hv
    rcases four_files hf with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      simp [file0, sealedFile, tailFile] at hv

/-- Copy `i` of the store is held by the file of the store in the example disk. -/
theorem holdsCopy_world (ps : Nat) (i : Nat) (hi : i < 2) (wr : Wrap) (hid : wr.blob.id = i) :
    HoldsCopy (world ps).disk part0 i wr #[] (file0 i) := by
  refine ⟨by rw [hid]; match i, hi with | 0, _ => rfl | 1, _ => rfl, rfl, rfl, rfl, rfl, ?_, rfl,
    fun _ h => absurd h List.not_mem_nil, .inl rfl⟩
  intro j g hj hg
  rcases four_files hg with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · match i, hi with
    | 0, _ => exact absurd hid.symm hj
    | 1, _ => exact ⟨by simp [file0, nameOf], by simp [file0]⟩
  · match i, hi with
    | 0, _ => exact ⟨by simp [file0, nameOf], by simp [file0]⟩
    | 1, _ => exact absurd hid.symm hj
  · exact ⟨by simp [sealedFile, bpart, part0], by simp [sealedFile]⟩
  · exact ⟨by simp [tailFile, bpart, part0], by simp [tailFile]⟩


/-- Two new cells keep every footprint of the cells before. -/
theorem keeps_add2 {fp : List Nat} {w : World} (hlt : ∀ i ∈ fp, i < w.cells.length)
    (c c' : CellSlot) : Buf.Keeps fp w ((w.addCell c).addCell c') := by
  have h1 := Commonware.Proofs.PagedSealed.keeps_addCell hlt c
  have h2 := Commonware.Proofs.PagedSealed.keeps_addCell (w := w.addCell c)
    (fun i hi => Nat.lt_of_lt_of_le (hlt i hi) h1.1) c'
  exact ⟨Nat.le_trans h1.1 h2.1, fun i hi => (h2.2 i hi).trans (h1.2 i hi)⟩

/-- A step that changed no cell keeps every footprint of the cells before. -/
theorem keeps_of_stays {fp : List Nat} {w w' : World} (h : Buf.Stays [] w w')
    (hlt : ∀ i ∈ fp, i < w.cells.length) : Buf.Keeps fp w w' :=
  ⟨h.2.2.2.2.2.2.2.2.2.1, fun i hi => h.2.2.2.2.2.2.2.2.2.2 i (hlt i hi) List.not_mem_nil⟩

/-- Two steps that keep the cells of a footprint keep them. -/
theorem keeps_trans {fp : List Nat} {w₁ w₂ w₃ : World} (h₁ : Buf.Keeps fp w₁ w₂)
    (h₂ : Buf.Keeps fp w₂ w₃) : Buf.Keeps fp w₁ w₃ :=
  ⟨Nat.le_trans h₁.1 h₂.1, fun i hi => (h₂.2 i hi).trans (h₁.2 i hi)⟩

/-- A count cell that holds a reference keeps it across a step that keeps its cell. -/
theorem alive_keeps {T : Type} {a : Std.Arc T} {w w' : World} (h : a.Alive w)
    (hk : Buf.Keeps [a.strong.id] w w') : a.Alive w' := by
  obtain ⟨n, l, hn, h1⟩ := h
  refine ⟨n, l, ?_, h1⟩
  unfold World.Holds at hn ⊢
  rw [hk.2 _ List.mem_cons_self]
  exact hn

/-- The cells a handle reaches lie below the cells of the world it is valid in. -/
theorem not_mem_foot_of_le {w : World} {hs : List Buf.Handle} (hb : Buf.Bufs w hs) {c : Nat}
    (hc : w.cells.length ≤ c) : c ∉ Buf.foot w hs :=
  fun hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (Buf.foot_lt hb c hm) hc)

/--
`SyncReady` can hold for a blob set with a sealed blob that holds a partial page: there are a
geometry, a store configuration, a journal and a world in which the journal is ready for
`Inner::sync`, the journal has one sealed blob, and its partial page shows one byte.

Premises: a page cache handle whose page size is not zero, which every handle has
(`CacheRef::new` takes a `NonZeroU16`). A statement about values, no outcomes.

The world comes from generated code and the laws of its dependencies: `Wrapper::empty` builds
the two copies of the checkpoint store, `Arc::new` the counts of the two blob handles,
`IoBuf::copy_from_slice` the partial page, `Sealed::new` the sealed handle and
`Buffer::from` the tip of the tail writer. Each object reaches cells of its own, so the clauses
about pages are not vacuous here: the page is valid, reaches no count cell and no cell of the
tip, and no buffer of the store reaches it. It does not exhibit `SyncCrc` or a run that reaches
this world.
-/
theorem syncReady_sealed_example (cr : CacheRef)
    (hps0 : 0 < (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat) :
    ∃ (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage Unit) (k : U64)
      (w : World), SyncReady G lo home j k w ∧
      ∃ x ∈ j.blobs.sealed.toList, ∃ p, x.inner.val.partial_page = some p ∧
        Buf.view w (.buf p) = some pageData := by
  let ps := (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat
  have hps16 : ps < 2 ^ 16 := UInt16.toNat_lt _
  let w0 := world ps

  -- The two copies of the store that Wrapper::empty builds.
  obtain ⟨⟨bA, wA⟩, -, hbufA, hviewA, -, hstA⟩ := wrapper_empty_runs w0 (Buf.bufs_nil w0) 0
  obtain ⟨⟨bB, wB⟩, -, hbufB, hviewB, hunmB, hstB⟩ := wrapper_empty_runs wA hbufA 1
  have hstAB : Buf.Stays [] w0 wB := hstA.trans hstB
  let st : Store :=
    ⟨commonware_storage.metadata.storage.Inner.make (context := ⟨⟩) (map := ⟨[]⟩)
      (partition := part0)
       (state := { cursor := 0, next_version := 1, key_order_changed := 1,
                   blobs := #[wrapOf 0 bA, wrapOf 1 bB], pending := none })
       (sync_overwrites := ⟨⟩) (sync_rewrites := ⟨⟩) (keys := ⟨⟩)⟩
  have hbufSt : Buf.Bufs wB (bufsOf st._0) := by
    have hperm : [Buf.Handle.mut bB, Buf.Handle.mut bA].Perm (bufsOf st._0) := by
      show [Buf.Handle.mut bB, Buf.Handle.mut bA].Perm [Buf.Handle.mut bA, Buf.Handle.mut bB]
      exact List.Perm.swap _ _ []
    exact Buf.perm hbufB hperm

  -- The counts of the two journal blob handles, as Arc::new makes them (Std.Arc.wp_new).
  let one : CellSlot := ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
  let wC := wB.addCell one
  let wD := wC.addCell one
  let aS : Std.Arc Blob := ⟨⟨2⟩, ⟨wB.cells.length⟩⟩
  let aT : Std.Arc Blob := ⟨⟨3⟩, ⟨wC.cells.length⟩⟩
  have hlenC : wC.cells.length = wB.cells.length + 1 := by simp [wC, World.addCell]
  have hlenD : wD.cells.length = wB.cells.length + 2 := by simp [wD, wC, World.addCell]
  have hkBD : ∀ fp : List Nat, (∀ i ∈ fp, i < wB.cells.length) → Buf.Keeps fp wB wD :=
    fun fp h => keeps_add2 h one one
  have hbufStD : Buf.Bufs wD (bufsOf st._0) :=
    (Buf.frame hbufSt (hkBD _ (Buf.foot_lt hbufSt))).1
  have haSD : aS.Alive wD := by
    obtain ⟨n, l, hn, h1⟩ := Std.Arc.alive_new (⟨2⟩ : Blob) wB
    exact ⟨n, l, hn.addCell one, h1⟩
  have haTD : aT.Alive wD := Std.Arc.alive_new (⟨3⟩ : Blob) wC

  -- The partial page: IoBuf::copy_from_slice of the one byte, next to the store.
  have hpgWp := Buf.wp_and (Buf.wp_and (Buf.copy_from_slice pageData hbufStD (by decide))
      (Buf.copy_from_slice_fresh pageData hbufStD (by decide)))
    (Buf.copy_from_slice_stays pageData hbufStD (by decide))
  obtain ⟨pp, wE, -, ⟨⟨hbE, hvE, -, huE⟩, hfE⟩, hsE⟩ := exists_result_of_wp
    (wp_mono hpgWp (fun _ _ x => x) (fun h => h.1.1) (fun _ h => h.1.1) (fun h => h.1.1))
  rw [Buf.foot_nil] at hsE hfE
  have hlenE : wD.cells.length ≤ wE.cells.length := hsE.2.2.2.2.2.2.2.2.2.1
  have haSE : aS.Alive wE := alive_keeps haSD (keeps_of_stays hsE fun i hi => by
    rw [List.mem_singleton] at hi; subst hi; show wB.cells.length < wD.cells.length; omega)
  have hkBE : ∀ fp : List Nat, (∀ i ∈ fp, i < wB.cells.length) → Buf.Keeps fp wB wE :=
    fun fp h => keeps_trans (hkBD fp h) (keeps_of_stays hsE fun i hi => by
      have := h i hi; omega)
  have hpgE : ∀ c ∈ Buf.foot wE [.buf pp], wD.cells.length ≤ c := fun c hc =>
    (hfE c hc).resolve_left List.not_mem_nil

  -- The sealed handle: Sealed::new over the Arc of handle 2 with that page.
  have hbE' : Buf.Bufs wE ((some pp).toList.map Buf.Handle.buf ++ bufsOf st._0) := hbE
  have hoE : aS.strong.id ∉ Buf.foot wE ((some pp).toList.map Buf.Handle.buf ++ bufsOf st._0) := by
    intro hm
    change aS.strong.id ∈ Buf.foot wE (.buf pp :: bufsOf st._0) at hm
    rcases Buf.foot_cons _ hm with h | h
    · have := hpgE _ h
      show False
      have h2 : aS.strong.id = wB.cells.length := rfl
      omega
    · rw [Buf.foot_keeps hbufSt (hkBE _ (Buf.foot_lt hbufSt))] at h
      exact Nat.lt_irrefl _ (Buf.foot_lt hbufSt _ h)
  -- The sealed handle: Sealed::new over the Arc of handle 2 with that page (PagedSealed.wp_new).
  let s : Sealed Blob := ⟨⟨⟨aS, 1, some pp, cr, 0⟩, ⟨wE.cells.length⟩⟩⟩
  let wF := wE.addCell one
  have hready : Commonware.Proofs.PagedSealed.Ready s (bufsOf st._0) wF := by
    have h := Commonware.Proofs.PagedSealed.wp_new_ready aS 1 (some pp) cr 0
      (hs := bufsOf st._0) hbE' haSE hoE
    rw [Commonware.Proofs.PagedSealed.wp_new] at h
    exact h.2
  have hlenF : wF.cells.length = wE.cells.length + 1 := by simp [wF, World.addCell]
  have hbF : Buf.Bufs wF (.buf pp :: bufsOf st._0) := by
    have := hready.bufs
    rwa [Commonware.Proofs.PagedSealed.partialHandles_eq] at this

  -- The tip of the tail writer: Buffer::from with no seed at offset 0, next to the others.
  let psUz : Usize := Commonware.Proofs.PagedTip.uz ps
  let capUz : Usize := Commonware.Proofs.PagedTip.uz (2 * ps)
  have hpsUz : Commonware.Proofs.PagedTip.un psUz = ps :=
    Commonware.Proofs.PagedTip.un_uz ps (by omega)
  have hcapUz : Commonware.Proofs.PagedTip.un capUz = 2 * ps :=
    Commonware.Proofs.PagedTip.un_uz (2 * ps) (by omega)
  have hfromWp := Commonware.Proofs.PagedTip.Laws.from_spec (0 : U64) #[] capUz psUz hbF
    (by decide) (by rw [hpsUz, hcapUz]; omega)
  have hokTip : 0 < Commonware.Proofs.PagedTip.un psUz ∧
      Commonware.Proofs.PagedTip.un capUz % Commonware.Proofs.PagedTip.un psUz = 0 ∧
      Commonware.Proofs.PagedTip.SeedOk #[] psUz := by
    refine ⟨by omega, ?_, by simp [Commonware.Proofs.PagedTip.SeedOk, hpsUz]; omega⟩
    rw [hcapUz, hpsUz, show 2 * ps = ps * 2 by omega, Nat.mul_mod_right]
  obtain ⟨tipB, wG, -, htipInv, -, htipOff, -, htipPs, htipLen, -,
    hunmG, -, hstG, hfootG⟩ := exists_result_of_wp
    (wp_mono hfromWp (fun _ _ x => x) (fun hp => (hp hokTip).elim) (fun _ h => h) (fun h => h))
  rw [Buf.foot_nil] at hstG hfootG
  -- The world after: the disk and the requests of `world ps`, cells only added or kept.
  have hdiskG : wG.disk = w0.disk := by rw [hstG.1]; exact hsE.1.trans hstAB.1
  have hpendG : wG.pending = [] := by rw [hstG.2.1]; exact hsE.2.1.trans hstAB.2.1
  have hdoneG : wG.done = w0.done := by rw [hstG.2.2.1]; exact hsE.2.2.1.trans hstAB.2.2.1
  have hnextG : wG.next = w0.next := by
    rw [hstG.2.2.2.1]; exact hsE.2.2.2.1.trans hstAB.2.2.2.1
  have hfreshG : wG.Fresh := by
    refine ⟨?_, ?_⟩
    · rw [hdoneG, hnextG]; exact (World.fresh_init []).done
    · rw [hpendG, hnextG]; exact (World.fresh_init []).pending
  have hlinksG : wG.disk.linksAgree := by rw [hdiskG]; exact links_world ps
  have hwfG : wG.disk.WellFormed := by rw [hdiskG]; exact wf_world ps
  have hlenG : wF.cells.length ≤ wG.cells.length := hstG.2.2.2.2.2.2.2.2.2.1
  have hkEG : ∀ fp : List Nat, (∀ i ∈ fp, i < wE.cells.length) → Buf.Keeps fp wE wG :=
    fun fp h => keeps_trans (Commonware.Proofs.PagedSealed.keeps_addCell h one)
      (keeps_of_stays hstG fun i hi =>
        Nat.lt_of_lt_of_le (h i hi) (by simp [World.addCell]))
  have hkBG : ∀ fp : List Nat, (∀ i ∈ fp, i < wB.cells.length) → Buf.Keeps fp wB wG :=
    fun fp h => keeps_trans (hkBE fp h) (hkEG fp fun i hi => by have := h i hi; omega)

  -- Where each object reaches cells: the store below the counts, the page after them, the
  -- inner count of the sealed handle after the page, the tip after all.
  have hbE1 : Buf.Bufs wE [.buf pp] := Commonware.Proofs.PagedTip.Laws.bufs_sub hbE
    (List.Sublist.cons_cons _ (List.nil_sublist _))
  have hstLo : ∀ c ∈ Buf.foot wG (bufsOf st._0), c < wB.cells.length := fun c hc => by
    rw [Buf.foot_keeps hbufSt (hkBG _ (Buf.foot_lt hbufSt))] at hc
    exact Buf.foot_lt hbufSt c hc
  have hpgLo : ∀ c ∈ Buf.foot wG [.buf pp], wD.cells.length ≤ c ∧ c < wE.cells.length :=
    fun c hc => by
      rw [Buf.foot_keeps hbE1 (hkEG _ (Buf.foot_lt hbE1))] at hc
      exact ⟨hpgE c hc, Buf.foot_lt hbE1 c hc⟩
  have htipLo : ∀ c ∈ Buf.foot wG [.bufs tipB.«prefix», .mut tipB.tail],
      wF.cells.length ≤ c := fun c hc => (hfootG c hc).resolve_left List.not_mem_nil
  have hidS : aS.strong.id = wB.cells.length := rfl
  have hidT : aT.strong.id = wB.cells.length + 1 := hlenC
  have hidI : s.inner.strong.id = wE.cells.length := rfl
  -- The store: its copies show no byte in wG, it is valid, and it is live.
  have hbufStE : Buf.Bufs wE (bufsOf st._0) := Buf.forget hbE
  have hunmBG : Buf.Unmoved (bufsOf st._0) wB wG := fun h hm => by
    have h1 := (Buf.frame hbufSt (hkBD _ (Buf.foot_lt hbufSt))).2 h hm
    have h2 := huE h hm
    have h3 := (Buf.frame hbufStE (Commonware.Proofs.PagedSealed.keeps_addCell
      (Buf.foot_lt hbufStE) one)).2 h hm
    have h4 := hunmG h (List.mem_cons_of_mem _ hm)
    rw [h4, h3, h2, h1]
  have hviewSt : ∀ i (hi : i < 2), Buf.view wG (.mut (copy st._0 i).data) = some #[] := by
    intro i hi
    have hmem : Buf.Handle.mut (copy st._0 i).data ∈ bufsOf st._0 := by
      match i, hi with
      | 0, _ => exact List.mem_cons_self
      | 1, _ => exact List.mem_cons_of_mem _ List.mem_cons_self
    rw [hunmBG _ hmem]
    match i, hi with
    | 0, _ => exact (hunmB _ List.mem_cons_self).trans hviewA
    | 1, _ => exact hviewB
  have hcopiesSt : ∀ i (hi : i < 2), copiesOf wG st._0 i = #[] := by
    intro i hi; simp only [copiesOf, hviewSt i hi, Option.getD_some]
  have hvalidSt : Valid wG st._0 := by
    refine ValidAt.congr (cb := fun _ => #[]) ?_ hcopiesSt
    exact {
      two := rfl, cursor := by show (0 : Nat) < 2; decide
      sorted := List.Pairwise.nil, next := rfl
      wins := by show (if (0 : Nat) = 0 then (0 : U64) ≤ 0 else (0 : U64) < 0); decide
      step := .inr (by show (0 : U64) < 1; decide)
      koc := by show (1 : U64) ≤ 1; decide
      sub := fun _ h => absurd h List.not_mem_nil
      size := fun _ _ => by show 0 < 2 ^ 63; decide
      ver := fun i hi => by
        match i, hi with
        | 0, _ => exact congrArg Prod.fst copyOf_empty
        | 1, _ => exact congrArg Prod.fst copyOf_empty
      fresh := fun i hi => by
        match i, hi with
        | 0, _ => exact fun h => absurd h (by show ¬ ((1 : U64) ≤ 0); decide)
        | 1, _ => exact fun h => absurd h (by show ¬ ((1 : U64) ≤ 0); decide)
      loads := fun _ _ => ⟨0, [], image_empty⟩ }
  have hbufStG : Buf.Bufs wG (bufsOf st._0 ++ []) := by
    rw [List.append_nil]
    exact Commonware.Proofs.PagedTip.Laws.bufs_sub htipInv.bufs
      (List.Sublist.cons _ (List.Sublist.cons _ (List.Sublist.cons _ (List.Sublist.refl _))))
  have hliveSt : (storeContract 0).Live st wG := by
    refine (storeContract_live_iff 0 st wG).2 ⟨.inl ?_, hlinksG⟩
    refine ⟨hvalidSt, hpendG, hfreshG, rfl, fun i hi => ⟨file0 i, ?_⟩,
      bufShows_of_bufs hbufStG⟩
    rw [hdiskG, hcopiesSt i hi]
    exact holdsCopy_world ps i hi _ (by match i, hi with | 0, _ => rfl | 1, _ => rfl)
  -- The tail writer over handle 3: no page, the empty tip, state Clean.
  let nmT : BlobName := ⟨bpart, key 1⟩
  let wr : Writer Blob Append :=
    Writer.make (phase := ⟨⟩) (blob := aT) (current_page := 0) (partial_page_state := none)
      (durable_page_state := none) (sync_state := .Clean) (id := 0) (cache_ref := cr)
      (buffer := tipB)
  have hwrPs : psOf wr = ps := rfl
  have hwrTip : Commonware.Proofs.PagedTip.Laws.Inv wG [] tipB :=
    { htipInv with
      bufs := Commonware.Proofs.PagedTip.Laws.bufs_sub htipInv.bufs
        (List.Sublist.cons_cons _ (List.Sublist.cons_cons _ (List.nil_sublist _))) }
  have hwrShape : Shape wr wG :=
    { ps_pos := hps0
      tip := hwrTip
      tip_ps := by rw [hwrPs, htipPs, hpsUz]
      tip_off := by
        show tipB.offset.toNat = (0 : U64).toNat * psOf wr
        rw [htipOff]; simp
      ds_none := fun _ => rfl }
  have hwrHeld : Held 3 tailFile nmT wG :=
    ⟨hfreshG, hwfG, ⟨by rw [hdiskG]; rfl, rfl, rfl, rfl, rfl⟩⟩
  have hwrRel : SyncRel 3 tailFile wG .Clean := .clean hpendG (fun _ h => by cases h)
  have hwrVis : Vis wr (tipOf wG wr) tailFile.visible :=
    { size := by
        show (#[] : Bytes).size = ((0 : U64).toNat + 0) * (psOf wr + 12)
        simp
      part := fun _ h => by cases h }
  have haTG : aT.Alive wG := by
    refine alive_keeps haTD
      (keeps_trans (keeps_of_stays hsE fun i hi => ?_) (hkEG _ fun i hi => ?_))
    · rw [List.mem_singleton] at hi; subst hi; rw [hidT, hlenD]; omega
    · rw [List.mem_singleton] at hi; subst hi; rw [hidT]; omega
  have hwrOut : aT.strong.id ∉ Buf.foot wG (handles wr) := fun h => by
    have := htipLo _ h
    omega
  have hwrInv : Inv wr wG (cleanGhost wr tailFile nmT) :=
    Inv.of_clean hwrHeld hwrRel rfl hwrShape hwrVis haTG hwrOut
  -- The blob set: the tail writer and the sealed handle. The journal: one item, in blob 0.
  let blobs : Writable Storage :=
    { partition :=
        { context := ⟨⟩, name := bpart, page_cache := cr, write_buffer := ⟨1, by decide⟩ },
      metrics := ⟨⟨⟩, ⟨⟩, ⟨⟩⟩, tail := wr, oldest_blob_index := 0, sealed := #[s],
      sealed_snapshot := none, tail_predecessor_sync := none }
  let j : Inner Storage Unit :=
    Inner.make blobs ⟨st⟩ ⟨0, 1⟩ 1 (by decide) ⟨0, none⟩
  have hmemS : ∀ x ∈ blobs.sealed.toList, x = s := fun x hx => by simpa [blobs] using hx
  have hhist : historyCells blobs = [s.inner.strong.id, aS.strong.id] := rfl
  have hbPg : Buf.Bufs wG [.buf pp] := Commonware.Proofs.PagedTip.Laws.bufs_sub htipInv.bufs
    (List.Sublist.cons _ (List.Sublist.cons _ (List.Sublist.cons_cons _ (List.nil_sublist _))))

  -- The history: the counts live and apart, the page valid and reaching none of them.
  have hHist : HistoryHeld blobs wG := by
    refine ⟨fun x hx => ?_, (fun a ha => nomatch ha), ?_, fun x hx => ?_, fun x hx c hc => ?_,
      fun x hx y hy hxy => ?_⟩
    · rw [hmemS x hx]
      refine ⟨alive_keeps hready.own (keeps_of_stays hstG fun i hi => ?_),
        alive_keeps haSE (hkEG _ fun i hi => ?_)⟩
      · rw [List.mem_singleton] at hi; subst hi; rw [hidI, hlenF]; omega
      · rw [List.mem_singleton] at hi; subst hi; show wB.cells.length < wE.cells.length; omega
    · rw [hhist, List.nodup_cons, List.mem_singleton, hidI, hidS]
      exact ⟨by omega, List.nodup_cons.mpr ⟨List.not_mem_nil, List.nodup_nil⟩⟩
    · rw [hmemS x hx]; exact hbPg
    · rw [hmemS x hx]
      intro hm
      have hp := hpgLo c hm
      rw [hhist, List.mem_cons, List.mem_singleton, hidI, hidS] at hc
      omega
    · rw [hmemS x hx, hmemS y hy] at hxy; exact absurd rfl hxy

  -- The tip and the history: the tip's cells are newer than every other.
  have hTip : TipApart blobs wG := by
    refine ⟨fun c hc hm => ?_, fun x hx => ?_⟩
    · have := htipLo c hm
      rw [hhist, List.mem_cons, List.mem_singleton, hidI, hidS] at hc
      omega
    · rw [hmemS x hx]
      refine ⟨fun hm => ?_, fun c hc hm => ?_⟩
      · have := hpgLo _ hm
        rw [hidT] at this
        omega
      · have h1 := htipLo c hc
        have h2 := hpgLo c hm
        omega

  -- Holds at position 1 and durability 1: blob 1 holds no byte, blob 0 the one item.
  have hHolds : Holds (geom ps) 1 blobs 1 1 wG := by
    refine ⟨rfl, ?_, ?_, hHist, ?_, hTip, _, ⟨hwrInv, fun i hi => ?_, rfl, rfl, ?_,
      by show (1 : U64).toNat ≤ (1 + 1) * 1; decide⟩,
      by show (1 : U64).toNat ≤ (1 + 1) * 1; decide, Or.inl ?_⟩
    · show Fits wr
      have hcp : cpOf wr = 0 := rfl
      unfold Fits fileMax dataOffset
      rw [htipLen, hcp, hwrPs]
      simp only [Array.size_empty, Nat.zero_div, Nat.zero_add, Nat.one_mul]
      omega
    · show SmallTip wr
      unfold SmallTip
      rw [htipLen, hwrPs]
      simpa using hps0
    · rw [hhist, List.mem_cons, List.mem_singleton, hidI, hidS, hidT]
      omega
    · exact absurd hi (by simp [cpOf, wr, blobs])
    · show PagedInv.sizeOf wr = _
      unfold PagedInv.sizeOf
      rw [htipLen]
      simp [cpOf, wr, geom, Geom.bytesBelow]
    · show (geom ps).bytesBelow 1 (1 : U64).toNat ≤ _
      simp [geom, Geom.bytesBelow]

  -- The store and the blob set: valid together, and no buffer of the store reaches a cell of
  -- the blob set.
  have hApart : Apart st blobs wG := by
    refine ⟨?_, fun c hc hm => ?_, fun c hc hm => ?_⟩
    · have h1 : Buf.Bufs wG (.bufs tipB.«prefix» :: .mut tipB.tail :: bufsOf st._0) :=
        Commonware.Proofs.PagedTip.Laws.bufs_sub htipInv.bufs
          (List.Sublist.cons_cons _ (List.Sublist.cons_cons _ (List.Sublist.cons _
            (List.Sublist.refl _))))
      exact Buf.perm h1 (List.perm_append_comm
        (l₁ := [Buf.Handle.bufs tipB.«prefix», Buf.Handle.mut tipB.tail]))
    · have := hstLo c hm
      have hc' : c = aT.strong.id ∨ c = s.inner.strong.id ∨ c = aS.strong.id := by
        simpa [writableCells, hhist] using hc
      rw [hidT, hidI, hidS] at hc'
      omega
    · have := hstLo c hm
      rcases List.mem_append.mp hc with h | h
      · have := htipLo c h
        omega
      · have h' : c ∈ Buf.foot wG (pageOf s) := by simpa [pageCells, blobs] using h
        have := hpgLo c h'
        omega

  refine ⟨geom ps, 1, ((storeContract 0).abs st).home, j, 1, wG,
    ⟨RestJ.empty ⟨hpendG, hfreshG, hlinksG⟩ hwfG, by show bpart ≠ part0; decide, hliveSt, rfl,
      by show 0 < 2 ^ 64 - 1 - (1 : U64).toNat; decide, fun k hk => absurd rfl hk, hHolds,
      hApart⟩, s, by simp [j, blobs], pp, rfl, ?_⟩
  rw [hunmG (.buf pp) List.mem_cons_self]
  rw [(Buf.frame hbE1 (Commonware.Proofs.PagedSealed.keeps_addCell (Buf.foot_lt hbE1) one)).2
    (.buf pp) List.mem_cons_self]
  exact hvE

end Commonware.Proofs.Journal.Model.SealedExample
