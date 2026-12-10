import Commonware.Proofs.JournalFields
import Commonware.Proofs.Glue.JournalModelSync
import Commonware.Proofs.MetadataRealExamples
import Commonware.Proofs.MetadataRealDestroyCopy

/-!
# The premises of `Model.sync_safe` can hold together

A theorem under premises that nothing satisfies says nothing. This file gives a witness for
the premises of `Model.sync_safe` (`Glue/JournalModelSync.lean`) other than the CRC proviso. Every
buffer in it is made by generated code and known through the buffer laws only.

```text
 liveWorld   the two copies of the example store as the generated Wrapper::empty makes them
             (MetadataRealExamples), on the disk of world0
 world1      liveWorld with one more blob on its disk and one more cell:
               handle 2    an empty blob, held and settled, partition "blobs"
               cell cnt    the count of the Arc of handle 2: 1, cnt = liveWorld.cells.length
 world2      world1 after Buffer::from(0, [], 2 pages, page size) made the tail's tip

 liveStore   live and idle in world2, room for a commit, no entry        liveIdle2
 tailW       writer over handle 2 with that tip: no page, Clean           tailW_inv
 journal1    blob set with that tail, checkpoint over liveStore,
             bounds 0..0                                                  holds1
 crash       every crash state shows no checkpoint entry                  world2_durable
```

The witness shows that the premises are consistent. It does not show that a run reaches
this world: `init` of the store and of the journal on an empty disk is the way to reach it.
`SyncCrc`, the CRC proviso of the commit, is not exhibited.
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_runtime.utils.buffer.paged.cache (CacheRef)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.metadata (Config)

/-! ## The world -/

/-- The partition of the example blobs. -/
def bpart : String := "blobs"

/-- The name of the example tail blob. -/
def tailName : BlobName := ⟨bpart, #[]⟩

/-- The tail blob: open in this run, linked under its name, empty, nothing logged. -/
def tailFile : File :=
  { name := some tailName, version := some 0, durable := #[], log := [], base := 0,
    link := .settled, tentative := false, lease := .held }

/-- The disk of the example: the two blobs of the example store, then the tail blob. -/
def disk1 : Disk := ⟨[file0 0, file0 1, tailFile], [part0, bpart]⟩

/-- The count cell of the `Arc` of the tail blob handle: one reference. -/
def tailCount : CellSlot := ⟨Cell.enc (⟨1⟩ : Usize), .free⟩

/-- The cell of that count: the first cell after those of `liveWorld`. -/
noncomputable def cnt : Nat := liveWorld.cells.length

/-- `liveWorld` with the tail blob on its disk and the count cell of its `Arc`. -/
noncomputable def world1 : World :=
  { liveWorld with disk := disk1, cells := liveWorld.cells ++ [tailCount] }

theorem three_files {f0 f1 f2 g : File} {i : Nat} (h : [f0, f1, f2][i]? = some g) :
    (i = 0 ∧ g = f0) ∨ (i = 1 ∧ g = f1) ∨ (i = 2 ∧ g = f2) := by
  match i, h with
  | 0, h => exact .inl ⟨rfl, (Option.some.inj h).symm⟩
  | 1, h => exact .inr (.inl ⟨rfl, (Option.some.inj h).symm⟩)
  | 2, h => exact .inr (.inr ⟨rfl, (Option.some.inj h).symm⟩)
  | n + 3, h => simp at h

theorem world1_fresh : world1.Fresh := ⟨liveStore_idle.fresh.1, liveStore_idle.fresh.2⟩

/-- The disk of the example world is well formed. -/
theorem disk1_wf : disk1.WellFormed := by
  refine ⟨?_, ?_, ?_⟩
  · intro i j f g n hf hg hfn hgn
    have he := hfn.trans hgn.symm
    rcases three_files hf with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      rcases three_files hg with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      first | rfl | (simp [file0, tailFile, tailName, part0, bpart, nameOf] at he)
  · intro id f k hf hl
    rcases three_files hf with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      simp [file0, tailFile] at hl
  · intro i f hf hv
    rcases three_files hf with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      simp [file0, tailFile] at hv

/-- The example disk has the objects of the store partition of `world0`. -/
theorem disk1_sameOn : world0.disk.SameOn part0 disk1 := by
  refine ⟨fun i f hf _ => ?_, fun i f hf hin => ?_, by decide⟩
  · match i, hf with
    | 0, hf => exact hf
    | 1, hf => exact hf
    | n + 2, hf => simp [world0] at hf
  · rcases three_files hf with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
    · rfl
    · rfl
    · exfalso
      rcases hin with ⟨m, hm, hp⟩ | ⟨m, hl, -⟩
      · simp [tailFile, tailName] at hm
        subst hm
        simp [bpart, part0] at hp
      · simp [tailFile] at hl

/-- Adding the count cell keeps every cell of `liveWorld`. -/
theorem world1_keeps {fp : List Nat} (hfp : ∀ c ∈ fp, c < liveWorld.cells.length) :
    Buf.Keeps fp liveWorld world1 := by
  refine ⟨by simp [world1], fun c hc => ?_⟩
  show (liveWorld.cells ++ [tailCount])[c]? = liveWorld.cells[c]?
  exact List.getElem?_append_left (hfp c hc)

/-- A step that keeps the cells of the buffers of an idle live store, its disk objects of the
store partition, and leaves nothing pending with fresh tickets keeps the store live and idle. -/
theorem liveIdle_frame {s : Store} {w w' : World} (h : LiveIdle s w)
    (hk : Buf.Keeps (Buf.foot w (bufsOf s._0 ++ [])) w w')
    (hs : w.disk.SameOn s._0.partition w'.disk) (hi : w'.pending = []) (hf : w'.Fresh) :
    LiveIdle s w' := by
  obtain ⟨hv, hb, he⟩ := h.valid.frame h.shows hk
  refine ⟨hv, hi, hf, h.quiet, fun i hi2 => ?_, hb⟩
  obtain ⟨f, hc⟩ := h.copies i hi2
  exact ⟨f, by rw [he i hi2]; exact LawsW.holdsCopy_of_sameOn hs hc⟩

/-- The example store is live and idle in `world1`. -/
theorem liveIdle1 : LiveIdle liveStore world1 :=
  liveIdle_frame liveStore_idle (world1_keeps (Buf.foot_lt liveStore_idle.shows.bufs))
    (by rw [liveWorld_stays.1]; exact disk1_sameOn) liveStore_idle.idle world1_fresh

/-- The buffers of the example store are valid in `world1`. -/
theorem world1_bufs : Buf.Bufs world1 (bufsOf liveStore._0 ++ []) := liveIdle1.shows.bufs

/-- The cells of the store's buffers in `world1` are cells of `liveWorld`. -/
theorem world1_foot : ∀ c ∈ Buf.foot world1 (bufsOf liveStore._0 ++ []), c < cnt := by
  have hb := liveStore_idle.shows.bufs
  rw [Buf.foot_keeps hb (world1_keeps (Buf.foot_lt hb))]
  exact Buf.foot_lt liveStore_idle.shows.bufs

/-! ## The tail writer -/

section tail

variable (cr : CacheRef)

/-- The page size of the cache, as the tip buffer keeps it. -/
def ps1 : Usize := ⟨(PagedBuild.WriterEnv.pageSizeOf cr).val.toUInt64⟩

theorem un_ps1 : PagedTip.un (ps1 cr) = cr.page_size.val.toNat := by
  simp [ps1, PagedTip.un, PagedBuild.WriterEnv.pageSizeOf]

/-- The flush threshold of the tip: two pages, the floor `Writer::new` gives. -/
def cap1 : Usize := ⟨(PagedBuild.WriterEnv.pageSizeOf cr).val.toUInt64 * 2⟩

theorem un_cap1 : PagedTip.un (cap1 cr) = cr.page_size.val.toNat * 2 := by
  have h := cr.page_size.val.toNat_lt
  simp [cap1, PagedTip.un, PagedBuild.WriterEnv.pageSizeOf, UInt64.toNat_mul]
  omega

/-- The geometry of the example: the page size of the cache, one byte per item, one item per
blob, every blob named like the tail blob. -/
def geom1 : Geom :=
  { ps := cr.page_size.val.toNat, item := 1, perBlob := 1, part := bpart, key := fun _ => #[] }

variable (hps : 0 < cr.page_size.val.toNat)

/-- The empty tip that `Buffer::from(0, [], 2 pages, page size)` makes in `world1`, and the world
after:
the run of the generated constructor (`tip_empty_runs`). -/
noncomputable def tip1 : commonware_runtime.utils.buffer.paged.tip.Buffer × World :=
  Classical.choose (tip_empty_runs world1 world1_bufs (cap1 cr) (ps1 cr)
    (by rw [un_ps1]; exact hps) (by rw [un_cap1, un_ps1]; exact Nat.mul_mod_right _ _)
    (by rw [un_cap1, un_ps1]; omega))

theorem tip1_spec :
    (commonware_runtime.utils.buffer.paged.tip.Buffer.«from» 0 #[] (cap1 cr) (ps1 cr)).result
      world1 =
        .ok (tip1 cr hps).1 (tip1 cr hps).2
      ∧ PagedTip.Laws.Inv (tip1 cr hps).2 (bufsOf liveStore._0 ++ []) (tip1 cr hps).1
      ∧ PagedTip.Laws.content (tip1 cr hps).2 (tip1 cr hps).1 = #[]
      ∧ (tip1 cr hps).1.offset = 0 ∧ (tip1 cr hps).1.capacity = cap1 cr
      ∧ (tip1 cr hps).1.page_size = ps1 cr ∧ PagedTip.un (tip1 cr hps).1.len = 0
      ∧ Buf.Unmoved (bufsOf liveStore._0 ++ []) world1 (tip1 cr hps).2
      ∧ Buf.Stays (Buf.foot world1 []) world1 (tip1 cr hps).2
      ∧ Buf.FootFrom (Buf.foot world1 []) world1 (tip1 cr hps).2
          [.bufs (tip1 cr hps).1.«prefix», .mut (tip1 cr hps).1.tail] :=
  Classical.choose_spec (tip_empty_runs world1 world1_bufs (cap1 cr) (ps1 cr)
    (by rw [un_ps1]; exact hps) (by rw [un_cap1, un_ps1]; exact Nat.mul_mod_right _ _)
    (by rw [un_cap1, un_ps1]; omega))

/-- The world after the tip was made. -/
noncomputable def world2 : World := (tip1 cr hps).2

/-- A writer over the empty tail blob: no page, the tip `Buffer::from` made, state `Clean`. Its
blob handle counts its references in cell `cnt`. -/
noncomputable def tailW : Writer Blob Append :=
  Writer.make (phase := ⟨⟩) (blob := ⟨⟨2⟩, ⟨cnt⟩⟩) (current_page := 0)
    (partial_page_state := none) (durable_page_state := none) (sync_state := .Clean) (id := 0)
    (cache_ref := cr) (buffer := (tip1 cr hps).1)

theorem cnt_lt : cnt < world1.cells.length := by simp [world1, cnt]

/-- Making the tip changed no cell of `world1`, and nothing else but cells and the oracle
position. -/
theorem world2_stays : Buf.Stays [] world1 (world2 cr hps) := by
  have h := (tip1_spec cr hps).2.2.2.2.2.2.2.2.1
  rwa [Buf.foot_nil] at h

theorem world2_keeps {fp : List Nat} (hfp : ∀ c ∈ fp, c < world1.cells.length) :
    Buf.Keeps fp world1 (world2 cr hps) :=
  ⟨(world2_stays cr hps).2.2.2.2.2.2.2.2.2.1,
    fun c hc => (world2_stays cr hps).2.2.2.2.2.2.2.2.2.2 c (hfp c hc) List.not_mem_nil⟩

theorem world2_keeps_store :
    Buf.Keeps (Buf.foot world1 (bufsOf liveStore._0 ++ [])) world1 (world2 cr hps) :=
  world2_keeps cr hps fun c hc => Nat.lt_trans (world1_foot c hc) cnt_lt

theorem world2_wf : (world2 cr hps).disk.WellFormed := by
  rw [(world2_stays cr hps).1]
  exact disk1_wf

/-- The example store is live and idle in `world2`. -/
theorem liveIdle2 : LiveIdle liveStore (world2 cr hps) :=
  liveIdle_frame liveIdle1 (world2_keeps_store cr hps)
    (by rw [(world2_stays cr hps).1]; exact Disk.SameOn.refl _ _)
    ((world2_stays cr hps).2.1.trans liveIdle1.idle)
    (Real.fresh_stays world1_fresh (world2_stays cr hps))

/-- The cells of the store's buffers in `world2` are cells of `liveWorld`. -/
theorem world2_foot : ∀ c ∈ Buf.foot (world2 cr hps) (bufsOf liveStore._0 ++ []), c < cnt := by
  rw [Buf.foot_keeps world1_bufs (world2_keeps_store cr hps)]
  exact world1_foot

/-- The copies of the example store show no byte in `world2`. -/
theorem world2_copies (i : Nat) (hi : i < 2) : copiesOf (world2 cr hps) liveStore._0 i = #[] := by
  have h1 := (liveStore_idle.valid.frame liveStore_idle.shows
    (world1_keeps (Buf.foot_lt liveStore_idle.shows.bufs))).2.2 i hi
  have h2 := (liveIdle1.valid.frame liveIdle1.shows (world2_keeps_store cr hps)).2.2 i hi
  rw [h2, h1, liveStore_copies i hi]

theorem tailW_content : PagedTip.Laws.content (world2 cr hps) (tailW cr hps).buffer = #[] :=
  (tip1_spec cr hps).2.2.1

theorem tailW_ps : PagedTip.un (tailW cr hps).buffer.page_size = psOf (tailW cr hps) := by
  show PagedTip.un (tip1 cr hps).1.page_size = _
  rw [(tip1_spec cr hps).2.2.2.2.2.1, un_ps1]
  rfl

theorem tailW_held : Held (tailW cr hps).blob.val.id tailFile tailName (world2 cr hps) := by
  refine ⟨Real.fresh_stays world1_fresh (world2_stays cr hps), world2_wf cr hps, ?_⟩
  rw [(world2_stays cr hps).1]
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- The count cell of the tail blob's `Arc` holds one reference in `world2`. -/
theorem tailW_alive : (tailW cr hps).blob.Alive (world2 cr hps) := by
  refine ⟨⟨1⟩, .free, ?_, by decide⟩
  show (world2 cr hps).cells[cnt]? = some ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
  rw [(world2_stays cr hps).2.2.2.2.2.2.2.2.2.2 cnt cnt_lt List.not_mem_nil]
  simp [world1, cnt, tailCount]

/-- The count cell is no cell of the tip: the tip's cells are new or cells the tip had. -/
theorem tailW_cnt :
    (tailW cr hps).blob.strong.id ∉ Buf.foot (world2 cr hps) (handles (tailW cr hps)) := by
  have hff := (tip1_spec cr hps).2.2.2.2.2.2.2.2.2
  rw [Buf.foot_nil] at hff
  exact hff.not_mem List.not_mem_nil cnt_lt

/-- The example writer meets the invariant of the paged writer, for a cache with a page size
that is not zero. -/
theorem tailW_inv :
    Inv (tailW cr hps) (world2 cr hps) (cleanGhost (tailW cr hps) tailFile tailName) := by
  have hpos : 0 < psOf (tailW cr hps) := hps
  refine Inv.of_clean (tailW_held cr hps) (.clean (liveIdle2 cr hps).idle (by simp [tailFile])) rfl
    ⟨hpos, (tip1_spec cr hps).2.1.forget, tailW_ps cr hps, ?_, fun _ => rfl⟩ ?_
    (tailW_alive cr hps) (tailW_cnt cr hps)
  · show (tip1 cr hps).1.offset.toNat = 0 * _
    rw [(tip1_spec cr hps).2.2.2.1]
    simp
  · refine ⟨?_, fun a h => nomatch h⟩
    show (#[] : Bytes).size = _
    simp [tailW, cpOf]

/-- The blob set of the example: the tail writer, no sealed blob, no predecessor sync. -/
noncomputable def blobs1 : Writable Storage :=
  { partition :=
      { context := ⟨⟩, name := bpart, page_cache := cr, write_buffer := ⟨1, by decide⟩ },
    metrics := ⟨⟨⟩, ⟨⟩, ⟨⟩⟩, tail := tailW cr hps, oldest_blob_index := 0, sealed := #[],
    sealed_snapshot := none, tail_predecessor_sync := none }

/-- The example blob set holds no item and knows nothing durable: `Holds` at 0 and 0. -/
theorem holds1 : Holds (geom1 cr) 0 (blobs1 cr hps) 0 0 (world2 cr hps) := by
  have hl : PagedTip.un (tailW cr hps).buffer.len = 0 := (tip1_spec cr hps).2.2.2.2.2.2.1
  have hlt := psOf_lt (tailW cr hps)
  refine ⟨rfl, ?_, ?_, ⟨fun x hx => by simp [blobs1] at hx, fun a ha => by simp [blobs1] at ha,
    by simp [historyCells, sealedCells, blobs1], fun x hx => by simp [blobs1] at hx,
    fun x hx => by simp [blobs1] at hx, fun x hx => by simp [blobs1] at hx⟩,
    by simp [historyCells, sealedCells, blobs1],
    ⟨fun c hc => by simp [historyCells, sealedCells, blobs1] at hc,
      fun x hx => by simp [blobs1] at hx⟩, _,
    ⟨tailW_inv cr hps, fun i hi => ?_, rfl, rfl, ?_, Nat.zero_le _⟩, Nat.zero_le _, Or.inl ?_⟩
  · show Fits (tailW cr hps)
    have hcp : cpOf (tailW cr hps) = 0 := rfl
    unfold Fits fileMax dataOffset
    rw [hl, hcp]
    simp only [Nat.zero_div, Nat.zero_add, Nat.one_mul]
    omega
  · show SmallTip (tailW cr hps)
    unfold SmallTip
    rw [hl]
    exact hps
  · exact absurd hi (by simp [cpOf, tailW, blobs1])
  · show PagedInv.sizeOf (tailW cr hps) = _
    unfold PagedInv.sizeOf
    rw [hl]
    simp [cpOf, tailW, geom1, Geom.bytesBelow]
  · show (geom1 cr).bytesBelow 0 (0 : U64).toNat ≤ _
    simp [geom1, Geom.bytesBelow]

end tail

/-! ## The journal -/

section journal

variable (cr : CacheRef)

/-- The example journal: the example blob set, a checkpoint over the example store, no
item. -/
noncomputable def journal1 (hps : 0 < cr.page_size.val.toNat) : Inner Storage Unit :=
  Inner.make (blobs1 cr hps) ⟨liveStore⟩ ⟨0, 0⟩ 1 (by decide) ⟨0, none⟩

/-- The configuration the example store was opened with. -/
noncomputable def home1
    : Config Unit := ((storeContract 0).abs liveStore).home

/-- Every crash state of the example world shows no checkpoint entry. -/
theorem world2_durable
    (hps : 0 < cr.page_size.val.toNat) {d : Disk}
    (hd : crashStates (world2 cr hps) d) : (storeContract 0).durable home1 d = noEntries := by
  have hc : (world2 cr hps).disk.crashed d := (crashStates_idle (liveIdle2 cr hps).idle d).mp hd
  have hb : ∀ i, i < 2 → copyBytes d part0 i = #[] := by
    intro i hi
    obtain ⟨f, hn, hp, hv, -⟩ := (liveIdle2 cr hps).named i hi
    have h : copyBytes d part0 i = f.visible := hn.crashed_pinned hp hc
    rw [h, hv, world2_copies cr hps i hi]
  exact durable_empty (hb 0 (by decide)) (hb 1 (by decide))

/--
The premises of `Model.sync_safe` other than the CRC proviso hold together. For every page
cache handle with a page size that is not zero there are a geometry, a store configuration,
a journal and a world in which the journal is ready for `Inner::sync` (`SyncReady`) and no
crash state shows a watermark above the durable position. The witness is the example store
of `MetadataRealExamples.lean` with an empty tail blob in another partition, and a journal
without an item. Its buffers are made by the generated `Wrapper::empty` and `Buffer::from`.

It assumes a page size that is not zero, which every page cache handle has: `CacheRef::new`
takes a `NonZeroU16`. It does not exhibit `SyncCrc`.
-/
theorem syncReady_example
    (hps : 0 < cr.page_size.val.toNat) :
    ∃ (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage Unit) (k : U64)
      (w : World), SyncReady G lo home j k w ∧
        CrashSafe (fun d => WmLe ((storeContract 0).durable home d) k) w := by
  have hli := liveIdle2 cr hps
  have hbs : Buf.Bufs (world2 cr hps) (bufsOf liveStore._0 ++ handles (tailW cr hps)) := by
    have h := Buf.perm (tip1_spec cr hps).2.1.bufs
      (List.perm_append_comm (l₁ := [Buf.Handle.bufs (tip1 cr hps).1.«prefix»,
        Buf.Handle.mut (tip1 cr hps).1.tail]) (l₂ := bufsOf liveStore._0 ++ []))
    simp only [List.append_nil] at h
    exact h
  have hfoot : ∀ c, cnt ≤ c → c ∉ Buf.foot (world2 cr hps) (bufsOf liveStore._0) := by
    intro c hc hm
    have := world2_foot cr hps c (by simpa only [List.append_nil] using hm)
    omega
  refine ⟨geom1 cr, 0, home1, journal1 cr hps, 0, world2 cr hps,
    ⟨RestJ.empty ⟨hli.idle, hli.fresh, (world2_wf cr hps).links⟩ (world2_wf cr hps), ?_,
      ⟨.inl hli, (world2_wf cr hps).links⟩, rfl, liveStore_live.2.1, ?_, holds1 cr hps,
      ⟨hbs, fun c hc => hfoot c ?_, fun c hc => hfoot c ?_⟩⟩,
    fun d hd n hn => ?_⟩
  · show bpart ≠ part0
    decide
  · intro k hk
    exact absurd rfl hk
  · simp [journal1, blobs1, tailW, writableCells, historyCells, sealedCells] at hc
    omega
  · simp only [dropFoot, journal1, blobs1, List.mem_append] at hc
    rcases hc with hc | hc
    · have hff := (tip1_spec cr hps).2.2.2.2.2.2.2.2.2
      rw [Buf.foot_nil] at hff
      rcases hff c hc with h | h
      · cases h
      · exact Nat.le_of_lt (Nat.lt_of_lt_of_le cnt_lt h)
    · simp [pageCells] at hc
  · rw [world2_durable cr hps hd] at hn
    cases hn

end journal

end Commonware.Proofs.Journal.Model
