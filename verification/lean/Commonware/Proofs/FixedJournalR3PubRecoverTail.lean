import Commonware.Proofs.FixedJournalR3PubRecoverCheck
import Commonware.Proofs.PagedExamples

/-!
# The law of `Writable::recover` without `TailExact` is false

`RecoverLawTailed` is the statement of `Writable::recover` before `RecoverLaw` gained
`TailExact` and `CountsOut`. Its premise `Tailed` bounds the size of a writer only from
below (`G.bytesBelow b size <= sizeOf`), and only for a blob that holds an item below `size`.
Its conclusion asks the tail writer to hold exactly the bytes of the items below `size`
(`TailAt.size` inside `Holds`). A tail writer with more bytes meets every premise, and
`recover` returns it as it is. `TailExact` excludes that world (`not_tailExact_of_size`).

```text
 world        blob 0 of the layout holds one valid full page, durable; the store of the
              home partition is the one Wrapper::empty builds; the id counter exists
 writer       the writer of blob 0: current_page 1, an empty tip, sizeOf = ps
 call         recover(part, {0: writer}, tail = 0), size = 0
 premises     Tailed (nothing below 0 to hold), Live, Rest, WApart, OpenTail: all hold
 run          the map is contiguous, blob 0 is the tail, no seal, no open, Ok
 conclusion   TailAt.size asks sizeOf tail = bytesBelow 0 0 = 0, but it is ps > 0
```

The two `Vec::with_capacity(1)` calls of the run take the element sizes rustc gives
(`Sealed` 8 bytes, `Handle<()>` 40), so neither can panic.

```text
 recoverLawTailed_false           the statement without TailExact is false for every valid
                                  layout and every home whose partition is not the blob
                                  partition, also with OpenTail.empty
 recoverLawTailed_false_of_...    every layout that R3Open.OpenBytes admits is valid
 not_tailExact_of_size            the world of the witness meets no TailExact: RecoverLaw
                                  does not apply there
 not_inv_of_pending               while the sync of one sealed blob is pending, no writer of
                                  another blob meets the writer invariant: a proof of the law
                                  cannot use the writer theorems at the second seal
```
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model (Rest)
open Commonware.Proofs.Paged
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Wrapper)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_runtime.utils.buffer.paged (Checksum)
open commonware_runtime.utils.buffer.paged.writer (Writer Recovering Append)

namespace TailSize

/-- The checksum record of a full page of `ps` zero bytes, in its first slot. -/
def fullRecord (ps : Nat) : Checksum :=
  ⟨UInt16.ofNat ps, Std.crc32 (Array.replicate ps 0), 0, 0⟩

/-- A full page of `ps` zero bytes with its checksum record. -/
def fullPage (ps : Nat) : Array U8 :=
  Array.replicate ps 0 ++ recordBytes (fullRecord ps)

theorem fullPage_size (ps : Nat) : (fullPage ps).size = ps + 12 := by
  simp [fullPage]

theorem fullPage_footer (ps : Nat) : footer (fullPage ps) = fullRecord ps := by
  unfold footer fullPage
  have hsz : (Array.replicate ps (0 : U8) ++ recordBytes (fullRecord ps)).size = ps + 12 := by simp
  rw [hsz, show ps + 12 - 12 = ps by omega, Array.extract_append]
  simp [Array.extract_eq_empty_of_le, Array.extract_eq_self_of_le, decodeRecord_recordBytes]

theorem fullPage_prefix (ps : Nat) : (fullPage ps).extract 0 ps = Array.replicate ps 0 := by
  unfold fullPage
  rw [Array.extract_append]
  simp [Array.extract_eq_empty_of_le, Array.extract_eq_self_of_le]

/-- The page is a valid full page for every page size in `(0, 2^16)`. -/
theorem fullPage_valid (ps : Nat) (hps0 : 0 < ps) (hps16 : ps < 2 ^ 16) :
    Commonware.Proofs.PagedInv.FullPage ps (fullPage ps) := by
  have hmod : (UInt16.ofNat ps).toNat = ps := Nat.mod_eq_of_lt hps16
  refine ⟨⟨.First, UInt16.ofNat ps, Std.crc32 (Array.replicate ps 0)⟩, ?_, hmod⟩
  unfold pageResult
  rw [fullPage_size, ite_eq_right_iff.mpr (fun h => absurd h (by omega)),
    show ps + 12 - 12 = ps by omega, fullPage_footer]
  have hauth : authSlot (fullRecord ps) = .First := by
    unfold authSlot fullRecord; simp
  rw [hauth]
  unfold checkSlot slotOf fullRecord
  simp only [hmod, show ps ≠ 0 by omega, Nat.lt_irrefl, fullPage_prefix, ite_false, ite_true]

/-- Blob 0 of the layout: open in this run as object 2, linked, one durable full page. -/
def blob0File (G : Geom) : File :=
  { name := some ⟨G.part, G.key 0⟩, version := some 0, durable := fullPage G.ps, log := [],
    base := G.ps + 12, link := .settled, tentative := false, lease := .held }

/-- The two blobs of a store of partition `q`, then blob 0 of the layout. The cell 0 holds the
count 1 of the `Arc` of the handle of blob 0. -/
def world (G : Geom) (q : String) : World :=
  { World.init with
    disk := ⟨[NoCounter.fileAt q 0, NoCounter.fileAt q 1, blob0File G], [q, G.part]⟩
    cells := [⟨Cell.enc (⟨1⟩ : Usize), .free⟩] }

theorem linksAgree_world (G : Geom) (q : String) : (world G q).disk.linksAgree := by
  intro id f k hf hl
  have hmem : f = NoCounter.fileAt q 0 ∨ f = NoCounter.fileAt q 1 ∨ f = blob0File G := by
    have := List.mem_of_getElem? hf; simpa [world] using this
  rcases hmem with rfl | rfl | rfl <;> simp [NoCounter.fileAt, blob0File] at hl

theorem wf_world (G : Geom) (q : String) (hne : G.part ≠ q) : (world G q).disk.WellFormed where
  names := by
    intro i j f g nm hi hj hfn hgn
    rcases i with _ | _ | _ | i <;> rcases j with _ | _ | _ | j <;>
      simp [world, NoCounter.fileAt, blob0File, nameOf] at hi hj
    all_goals try rfl
    all_goals subst hi; subst hj; simp only [Option.some.injEq] at hfn hgn
    all_goals rw [← hfn] at hgn
    · cases hgn
    · exact absurd (BlobName.mk.inj hgn).1 hne
    · cases hgn
    · exact absurd (BlobName.mk.inj hgn).1 hne
    · exact absurd (BlobName.mk.inj hgn).1 hne.symm
    · exact absurd (BlobName.mk.inj hgn).1 hne.symm
  links := linksAgree_world G q
  unfinished := by
    intro i f hf hv
    rcases i with _ | _ | _ | i <;> simp [world, NoCounter.fileAt, blob0File] at hf
    all_goals subst hf; simp at hv

/-- The store copy `i` is held by the file of the store in `world G q`. -/
theorem holdsCopy_world (G : Geom) (q : String) (hne : G.part ≠ q) (i : Nat) (hi : i < 2)
    (wr : Wrap) (hid : wr.blob.id = i) :
    HoldsCopy (world G q).disk q i wr #[] (NoCounter.fileAt q i) := by
  match i, hi with
  | 0, _ =>
    refine ⟨by rw [hid]; rfl, rfl, rfl, rfl, rfl, ?_, rfl, fun _ h => absurd h List.not_mem_nil,
      .inl rfl⟩
    intro j g hj hg
    rcases j with _ | _ | _ | j
    · exact absurd hid.symm hj
    · simp only [world, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg; exact ⟨by simp [NoCounter.fileAt, nameOf], by simp [NoCounter.fileAt]⟩
    · simp only [world, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg
      refine ⟨?_, by simp [blob0File]⟩
      intro h; simp [blob0File] at h; exact hne h.1
    · simp [world] at hg
  | 1, _ =>
    refine ⟨by rw [hid]; rfl, rfl, rfl, rfl, rfl, ?_, rfl, fun _ h => absurd h List.not_mem_nil,
      .inl rfl⟩
    intro j g hj hg
    rcases j with _ | _ | _ | j
    · simp only [world, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg; exact ⟨by simp [NoCounter.fileAt, nameOf], by simp [NoCounter.fileAt]⟩
    · exact absurd hid.symm hj
    · simp only [world, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg
      refine ⟨?_, by simp [blob0File]⟩
      intro h; simp [blob0File] at h; exact hne h.1
    · simp [world] at hg

end TailSize

open TailSize

/--
The statement of `Writable::recover` without `TailExact` and `CountsOut`: the premises of
`RecoverLaw` but those two, and `recoverPost`, without the apartness of the store and the
blob set. False for every valid layout (`recoverLawTailed_false`).
-/
def RecoverLawTailed
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) : Prop :=
  ∀ (part : Partition Storage) (p : FixedRecovery.Pending Storage) (tail size : U64)
    (ctx : Storage) (cfg : JCfg) (cp : Checkpoint Storage) (w : World), Rest home w →
    G.part ≠ home.partition → Tailed G lo part p tail size w →
    (storeContract n).Live cp.metadata w → ((storeContract n).abs cp.metadata).home = home →
    R3R.WApart p.entries w → R3R.OpenTail G part p tail w →
    (∀ x : U64, G.key x.toNat = blobKey x) → (p.entries.map Prod.fst).Pairwise (· < ·) →
    wp (recoverThen part p tail ctx cfg cp) (recoverPost n G lo home cp tail size w) w

/-- `TailExact` excludes a single writer at the tail blob 0 with bytes, for a repair to
position 0: the world of `recoverLawTailed_false`, whose writer holds `ps` bytes. A statement
about values, no outcomes. -/
theorem not_tailExact_of_size (G : Geom) (wr : FixedRecovery.Wr Storage)
    (h : Commonware.Proofs.PagedInv.sizeOf wr ≠ 0) : ¬ TailExact G ⟨[(0, wr)]⟩ 0 0 := by
  rintro ⟨hs, -⟩
  rcases hs with ⟨x, hx, -, hsz⟩ | ⟨hno, -⟩
  · simp only [List.mem_singleton] at hx
    subst hx
    simp [Geom.bytesBelow] at hsz
    exact h hsz
  · exact hno (0, wr) List.mem_cons_self rfl

open commonware_runtime.utils.buffer.paged.writer.Writer_Append in
/--
`RecoverLawTailed` is false: a tail writer with more bytes than the items below `size` meets
every premise, and `Writable::recover` returns it as its tail.

Premises: a layout whose blob partition is not the partition of the store, with a nonzero
number of items per blob, a page size in `(0, 2^16)` and the layout that names blob `x` by its
eight byte name.

The world: blob 0 holds one durable valid full page and the writer of blob 0 holds it
(`current_page = 1`, an empty tip), the store of `home` is the one `Wrapper::empty` builds,
the id counter of the page cache exists. With `tail = size = 0` the premises hold: `Tailed`
asks nothing of blob 0 (no item lies below position 0), the writer can drop (`WApart`), and
`OpenTail` holds. The run: the map is contiguous and its only blob is the tail, so nothing is
sealed or opened and the call returns Ok with that writer. `recoverPost` then asks
`sizeOf tail = G.bytesBelow 0 0 = 0`, but the tail holds `ps` bytes.
-/
theorem recoverLawTailed_false
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (hne : G.part ≠ home.partition) (hpb : 0 < G.perBlob) (hps0 : 0 < G.ps)
    (hps16 : G.ps < 2 ^ 16) (hkey : ∀ x : U64, G.key x.toNat = blobKey x) :
    ¬ RecoverLawTailed n G lo home := by
  intro hRec
  let q := home.partition

  -- The two store copies that Wrapper::empty builds, then the id counter of the page cache.
  obtain ⟨⟨bA, wA⟩, -, hbufA, hviewA, -, hstA⟩ :=
    wrapper_empty_runs (world G q) (Buf.bufs_nil (world G q)) 0
  obtain ⟨⟨bB, wB⟩, -, hbufB, hviewB, hunmB, hstB⟩ :=
    wrapper_empty_runs wA hbufA 1
  have hstAB : Buf.Stays [] (world G q) wB := hstA.trans hstB
  let st : Store :=
    ⟨commonware_storage.metadata.storage.Inner.make (context := ⟨⟩) (map := ⟨[]⟩)
      (partition := q)
       (state := { cursor := 0, next_version := 1, key_order_changed := 1,
                   blobs := #[wrapOf 0 bA, wrapOf 1 bB], pending := none })
       (sync_overwrites := ⟨⟩) (sync_rewrites := ⟨⟩) (keys := ⟨⟩)⟩
  have hbufSt : Buf.Bufs wB (bufsOf st._0) := by
    have hperm : [Buf.Handle.mut bB, Buf.Handle.mut bA].Perm (bufsOf st._0) := by
      show [Buf.Handle.mut bB, Buf.Handle.mut bA].Perm [Buf.Handle.mut bA, Buf.Handle.mut bB]
      exact List.Perm.swap _ _ []
    exact Buf.perm hbufB hperm
  have hcntWp : wp (Commonware.Sync.Weak.new (0 : U64))
      { ok := fun a w' => w'.WeakCounter a.id (0 : U64) ∧ World.WeakStep a.id wB w' } wB :=
    Commonware.Sync.Weak.wp_new_weakCounter (0 : U64) fun _ hc hs => ⟨hc, hs⟩
  obtain ⟨ctr, wC, -, hctr, ⟨mC, vsC, hwC⟩, -, -⟩ := exists_result_of_wp hcntWp
  have hbufStC : Buf.Bufs wC (bufsOf st._0) := by
    have hk : Buf.Keeps (Buf.foot wB (bufsOf st._0)) wB wC := by
      refine ⟨by rw [hwC]; exact Nat.le_refl _, fun i _ => by rw [hwC]⟩
    exact (Buf.frame hbufSt hk).1

  -- The tip of the writer: Buffer::from with an empty seed at offset ps.
  let psUz : Usize := Commonware.Proofs.PagedTip.uz G.ps
  let capUz : Usize := Commonware.Proofs.PagedTip.uz (2 * G.ps)
  have hpsUz : Commonware.Proofs.PagedTip.un psUz = G.ps :=
    Commonware.Proofs.PagedTip.un_uz G.ps (by omega)
  have hcapUz : Commonware.Proofs.PagedTip.un capUz = 2 * G.ps :=
    Commonware.Proofs.PagedTip.un_uz (2 * G.ps) (by omega)
  have hfromWp := Commonware.Proofs.PagedTip.Laws.from_spec (UInt64.ofNat G.ps) #[] capUz psUz
    hbufStC (by decide) (by rw [hpsUz, hcapUz]; omega)
  have hokTip : 0 < Commonware.Proofs.PagedTip.un psUz ∧
      Commonware.Proofs.PagedTip.un capUz % Commonware.Proofs.PagedTip.un psUz = 0 ∧
      Commonware.Proofs.PagedTip.SeedOk #[] psUz := by
    refine ⟨by omega, ?_, by simp [Commonware.Proofs.PagedTip.SeedOk, hpsUz]; omega⟩
    rw [hcapUz, hpsUz, show 2 * G.ps = G.ps * 2 by omega, Nat.mul_mod_right]
  obtain ⟨tipB, wD, -, htipInv, -, htipOff, -, htipPs, htipLen, -,
    hunmD, -, hstD, hfootD⟩ := exists_result_of_wp
    (wp_mono hfromWp (fun _ _ x => x) (fun hp => (hp hokTip).elim) (fun _ h => h) (fun h => h))

  -- The world after: the disk and the cells of `world G q`, nothing pending, fresh tickets.
  have hdiskD : wD.disk = (world G q).disk := by rw [hstD.1, hwC, hstAB.1]
  have hpendD : wD.pending = [] := by rw [hstD.2.1, hwC, hstAB.2.1]; rfl
  have hfreshD : wD.Fresh := by
    refine ⟨?_, ?_⟩
    · rw [hstD.2.2.1, hstD.2.2.2.1, hwC, hstAB.2.2.1, hstAB.2.2.2.1]
      exact (World.fresh_init []).done
    · rw [hstD.2.1, hstD.2.2.2.1, hwC, hstAB.2.1, hstAB.2.2.2.1]
      exact (World.fresh_init []).pending
  have hlinksD : wD.disk.linksAgree := by rw [hdiskD]; exact linksAgree_world G q
  have hwfD : wD.disk.WellFormed := by rw [hdiskD]; exact wf_world G q hne
  have hrestHome : Rest home wD := RealOps.RestJ.empty ⟨hpendD, hfreshD, hlinksD⟩ hwfD
  have hctrD : wD.WeakCounter ctr.id (0 : U64) :=
    hctr.congr hstD.2.2.2.2.2.2.1 hstD.2.2.2.2.2.2.2.1
  have hlenB : (world G q).cells.length ≤ wB.cells.length := hstAB.2.2.2.2.2.2.2.2.2.1
  have hlenW : (world G q).cells.length = 1 := rfl
  have hcell0B : wB.cells[0]? = some ⟨Cell.enc (⟨1⟩ : Usize), .free⟩ := by
    have := hstAB.2.2.2.2.2.2.2.2.2.2 0 (by rw [hlenW]; omega) List.not_mem_nil
    simpa [world] using this
  have hcell0C : wC.cells[0]? = some ⟨Cell.enc (⟨1⟩ : Usize), .free⟩ := by
    rw [hwC]; exact hcell0B
  have hltC : 0 < wC.cells.length := by
    have hcellsC : wC.cells = wB.cells := by rw [hwC]
    rw [hcellsC]; omega
  have hnotFootNil : 0 ∉ Buf.foot wC [] := by
    intro h; exact List.not_mem_nil (Buf.foot_nil wC ▸ h)
  have hcell0D : wD.cells[0]? = some ⟨Cell.enc (⟨1⟩ : Usize), .free⟩ := by
    have := hstD.2.2.2.2.2.2.2.2.2.2 0 hltC hnotFootNil
    rw [this, hcell0C]
  have hout0D : 0 ∉ Buf.foot wD [.bufs tipB.«prefix», .mut tipB.tail] := by
    intro hmem
    rcases hfootD 0 hmem with h1 | h2
    · exact hnotFootNil h1
    · omega

  -- The writer of blob 0 and the partition handle.
  have hps16nz : UInt16.ofNat G.ps ≠ 0 := fun h => by
    have : (UInt16.ofNat G.ps).toNat = G.ps := Nat.mod_eq_of_lt hps16
    rw [h] at this
    exact absurd this (by simp; omega)
  let cr : commonware_runtime.utils.buffer.paged.cache.CacheRef :=
    ⟨⟨UInt16.ofNat G.ps, hps16nz⟩, ctr, default⟩
  let part : Partition Storage := ⟨⟨⟩, G.part, cr, ⟨1, by decide⟩⟩
  let wr : Writer Blob Recovering :=
    ⟨.mk, ⟨⟨2⟩, ⟨0⟩⟩, 1, none, none, .Clean, 0, cr, tipB⟩
  have hpsEq : (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf cr).val.toNat = G.ps := by
    show (UInt16.ofNat G.ps).toNat = G.ps; exact Nat.mod_eq_of_lt hps16
  have hwrPs : Commonware.Proofs.PagedInv.psOf wr = G.ps := hpsEq
  have hwrTipInv : Commonware.Proofs.PagedTip.Laws.Inv wD [] tipB :=
    { htipInv with
      bufs := Commonware.Proofs.PagedTip.Laws.bufs_sub htipInv.bufs
        (List.Sublist.cons_cons _ (List.Sublist.cons_cons _ (List.nil_sublist _))) }
  have hwrShape : Commonware.Proofs.PagedInv.Shape wr wD :=
    { ps_pos := by rw [hwrPs]; exact hps0
      tip := hwrTipInv
      tip_ps := by rw [hwrPs, htipPs, hpsUz]
      tip_off := by
        show tipB.offset.toNat = (1 : U64).toNat * Commonware.Proofs.PagedInv.psOf wr
        rw [htipOff, hwrPs, show (1 : U64).toNat = 1 from rfl, Nat.one_mul]
        exact Nat.mod_eq_of_lt (by omega)
      ds_none := fun _ => rfl }
  have hwrHeld : Commonware.Proofs.PagedSync.Held 2 (blob0File G) ⟨G.part, G.key 0⟩ wD :=
    ⟨hfreshD, hwfD, ⟨by rw [hdiskD]; rfl, rfl, rfl, rfl, rfl⟩⟩
  have hwrRel : Commonware.Proofs.PagedSync.SyncRel 2 (blob0File G) wD .Clean :=
    .clean hpendD (fun _ h => by cases h)
  have hwrVis : Commonware.Proofs.PagedInv.Vis wr
      (Commonware.Proofs.PagedInv.tipOf wD wr) (blob0File G).visible :=
    { size := by
        show (fullPage G.ps).size =
          ((1 : U64).toNat + 0) * (Commonware.Proofs.PagedInv.psOf wr + 12)
        rw [fullPage_size, hwrPs]; simp
      part := fun _ h => by cases h }
  have hwrAlive : wr.blob.Alive wD := ⟨⟨1⟩, .free, hcell0D, by decide⟩
  have hwrInv : Commonware.Proofs.PagedInv.Inv wr wD
      (Commonware.Proofs.PagedInv.cleanGhost wr (blob0File G) ⟨G.part, G.key 0⟩) :=
    Commonware.Proofs.PagedInv.Inv.of_clean hwrHeld hwrRel rfl hwrShape hwrVis hwrAlive hout0D
  have hwrFull : Commonware.Proofs.PagedInv.AllFull wr (blob0File G).visible := by
    intro i hi
    have hi0 : i = 0 := by
      have hcp : Commonware.Proofs.PagedInv.cpOf wr = 1 := rfl
      rw [hcp] at hi; omega
    subst hi0
    have hpg : Commonware.Proofs.PagedInv.pageAt (Commonware.Proofs.PagedInv.psOf wr)
        (blob0File G).visible 0 = fullPage G.ps := by
      simp only [Commonware.Proofs.PagedInv.pageAt, hwrPs, blob0File, File.visible,
        Nat.zero_mul, Nat.zero_add, Nat.one_mul]
      rw [← fullPage_size G.ps]
      exact Array.extract_eq_self_of_le (Nat.le_refl _)
    rw [hpg, hwrPs]
    exact fullPage_valid G.ps hps0 hps16
  have hwrSize : Commonware.Proofs.PagedInv.sizeOf wr = G.ps := by
    show (1 : U64).toNat * Commonware.Proofs.PagedInv.psOf wr +
      Commonware.Proofs.PagedTip.un tipB.len = G.ps
    rw [hwrPs, htipLen, show (1 : U64).toNat = 1 from rfl]; simp
  have hwrSyncLen : Commonware.Proofs.PagedInv.syncedLen (Commonware.Proofs.PagedInv.psOf wr)
      (Commonware.Proofs.PagedInv.cleanGhost wr (blob0File G) ⟨G.part, G.key 0⟩) = G.ps := by
    rw [Commonware.Proofs.PagedInv.syncedLen_cleanGhost, hwrPs]
    show (1 : U64).toNat * G.ps + 0 = G.ps
    rw [show (1 : U64).toNat = 1 from rfl]; simp
  have hwrOf : WrOf G 0 wr (Commonware.Proofs.PagedInv.sizeOf wr) wD := by
    refine ⟨⟨_, hwrInv, hwrFull, rfl, by rw [hwrSize, hwrSyncLen]; exact Nat.le_refl _⟩,
      hwrPs, ?_, ?_⟩
    · unfold Commonware.Proofs.PagedInv.Fits
      rw [hwrPs, htipLen]
      show ((1 : U64).toNat + 0 / G.ps + 1) * (G.ps + 12) + dataOffset ≤ fileMax
      simp only [show (1 : U64).toNat = 1 from rfl, Nat.zero_div, dataOffset, fileMax]; omega
    · unfold Commonware.Proofs.PagedInv.SmallTip
      rw [hwrPs, htipLen]; simpa using hps0


  -- The store of `home`: valid, live, its buffers apart from the tip.
  have hbufStD : Buf.Bufs wD (bufsOf st._0 ++ []) := by
    rw [List.append_nil]
    exact Commonware.Proofs.PagedTip.Laws.bufs_sub htipInv.bufs
      (List.Sublist.cons _ (List.Sublist.cons _ (List.Sublist.refl _)))
  have hviewStD : ∀ i (hi : i < 2), Buf.view wD (.mut (copy st._0 i).data) = some #[] := by
    intro i hi
    have hmem : Buf.Handle.mut (copy st._0 i).data ∈ bufsOf st._0 := by
      match i, hi with
      | 0, _ => exact List.mem_cons_self
      | 1, _ => exact List.mem_cons_of_mem _ List.mem_cons_self
    have hvC : Buf.view wC (.mut (copy st._0 i).data) = some #[] := by
      have hk : Buf.Keeps (Buf.foot wB (bufsOf st._0)) wB wC :=
        ⟨by rw [hwC]; exact Nat.le_refl _, fun j _ => by rw [hwC]⟩
      have hunmC := (Buf.frame hbufSt hk).2 _ hmem
      rw [hunmC]
      match i, hi with
      | 0, _ => exact (hunmB _ List.mem_cons_self).trans hviewA
      | 1, _ => exact hviewB
    exact (hunmD _ hmem).trans hvC
  have hcopiesStD : ∀ i (hi : i < 2), copiesOf wD st._0 i = #[] := by
    intro i hi; simp only [copiesOf, hviewStD i hi, Option.getD_some]
  have hvalidStD : Valid wD st._0 := by
    refine ValidAt.congr (cb := fun _ => #[]) ?_ hcopiesStD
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
  have hliveStD : (storeContract n).Live st wD := by
    refine (storeContract_live_iff n st wD).2 ⟨.inl ?_, hlinksD⟩
    refine ⟨hvalidStD, hpendD, hfreshD, rfl, fun i hi => ⟨NoCounter.fileAt q i, ?_⟩,
      bufShows_of_bufs hbufStD⟩
    rw [hdiskD, hcopiesStD i hi]
    match i, hi with
    | 0, _ => exact holdsCopy_world G q hne 0 (by decide) _ rfl
    | 1, _ => exact holdsCopy_world G q hne 1 (by decide) _ rfl
  have hhomeSt : ((storeContract n).abs st).home = home := by
    cases home with | mk p c => cases c; rfl

  -- The premises of the law: Tailed (nothing lies below position 0), WApart, OpenTail.
  have hTailed : Tailed G lo part ⟨[(0, wr)]⟩ 0 0 wD :=
    { backed := fun _ _ _ _ hlt => by simp at hlt
      name := rfl
      page := hpsEq
      key := hkey 0
      per_blob := hpb
      tail_eq := by simp [Nat.zero_div]
      writers := fun x hx => by simp only [List.mem_singleton] at hx; subst hx; exact hwrOf
      sealable := fun x hx => by
        simp only [List.mem_singleton] at hx
        subst hx
        exact ⟨.inl rfl, R3R.flushed_of_synced hwrInv
          (by rw [hwrSize, hwrSyncLen]; exact Nat.le_refl _)⟩
      holds := fun _ _ hlt => by simp at hlt }
  have hWApart : R3R.WApart ([(0, wr)] : List (U64 × Writer Blob Recovering)) wD := by
    refine ⟨⟨fun y hy => ?_, by simp⟩, fun x hx => ?_, fun x hx y hy => ?_,
      fun x hx y hy hxy => ?_⟩
    · simp only [List.map_cons, List.map_nil, List.mem_singleton] at hy; subst hy; exact hwrAlive
    · simp only [List.map_cons, List.map_nil, List.mem_singleton] at hx; subst hx
      exact hwrTipInv.bufs
    · simp only [List.map_cons, List.map_nil, List.mem_singleton] at hx hy; subst hx; subst hy
      exact hout0D
    · simp only [List.map_cons, List.map_nil, List.mem_singleton] at hx hy; subst hx; subst hy
      exact absurd rfl hxy
  have hOpenTail : R3R.OpenTail G part ⟨[(0, wr)]⟩ 0 wD := by
    refine ⟨?_, ?_, fun hno => absurd rfl (hno (0, wr) List.mem_cons_self),
      fun hno => absurd rfl (hno (0, wr) List.mem_cons_self), ⟨0, hctrD⟩⟩
    · show UInt16.ofNat G.ps ≠ 0
      have hps : (UInt16.ofNat G.ps).toNat = G.ps := hpsEq
      intro h; rw [h] at hps; simp at hps; omega
    · show Commonware.Proofs.PagedTip.nextMul
        (Commonware.Proofs.PagedTip.un (1 : Usize)) G.ps < 2 ^ 64
      unfold Commonware.Proofs.PagedTip.nextMul
      have h1 : Commonware.Proofs.PagedTip.un (1 : Usize) = 1 := rfl
      rw [h1]; split <;> omega

  -- The law applies. The run up to the two capacities: no newer blob than the tail.
  have hwp := hRec part ⟨[(0, wr)]⟩ 0 0 ⟨⟩ NoCounter.dummyCfg ⟨st⟩ wD
    hrestHome hne hTailed hliveStD hhomeSt hWApart hOpenTail hkey (List.pairwise_singleton _ _)
  unfold recoverThen at hwp
  rw [wp_bind] at hwp
  unfold Writable.recover.closure_0 at hwp
  rw [M.onDrops_bind, wp_onDrops] at hwp
  have h1lt : ((0 + 1 : Nat).toUInt64.toNat * 8 < 2 ^ 63) = True := by decide
  have h1lt2 : ((0 + 1 : Nat).toUInt64.toNat * 40 < 2 ^ 63) = True := by decide

  -- The loop: blob 0 is expected and is the tail, so it becomes the tail without a seal. The
  -- old tail is none and the iterator ends empty: both drops do nothing.
  have hnone : core.mem.drop_glue (none : Option
      (Writer (commonware_runtime.Storage.Blob Storage) Append)) = (pure () : M Unit) := rfl
  have hiter : core.mem.drop_glue ({ rest := [] } : alloc.collections.btree.map.IntoIter U64
      (Writer (commonware_runtime.Storage.Blob Storage) Recovering) alloc.alloc.Global) =
      (pure () : M Unit) := rfl
  simp only [pure_bind,
    core.iter.traits.double_ended.DoubleEndedIterator.next_back,
    alloc.collections.btree.map.BTreeMap.keys, core.iter.traits.iterator.Iterator.next,
    core.option.Option_RefT.copied, alloc.collections.btree.map.BTreeMap.len,
    alloc.vec.Vec_Global.with_capacity, core.iter.traits.collect.IntoIterator.into_iter,
    List.map_cons, List.map_nil, List.getLast?, List.getLast_singleton,
    List.length_cons, List.length_nil, show (U64.gt 0 0) = false from rfl, Bool.false_eq_true,
    h1lt, h1lt2, ↓reduceIte] at hwp
  rw [wp_rustLoop_unfold] at hwp
  simp only [List.head?_cons, List.tail_cons, pure_bind,
    core.convert.Into.into, core.convert.From.«from»,
    From_commonware_runtime_utils_buffer_paged_writer_Writer.«from»,
    show core.cmp.PartialEq.eq (0 : U64) (0 : U64) = pure true from rfl,
    core.cmp.PartialEq.ne, beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    core.num.U64.checked_add, show (0 : U64).toNat + (1 : U64).toNat < 2 ^ 64 by decide,
    hnone] at hwp

  -- The loop ends, the join of no sync is Ok, the tail is the writer, oldest index 0.
  rw [wp_rustLoop_unfold] at hwp
  simp only [wp_withDrops, List.head?_nil, List.tail_nil, hiter,
    Commonware.Proofs.TryJoinAll.wp_try_join_all_nil, Commonware.Proofs.TryJoinAll.wp_joinNil,
    Future.await, ↓reduceIte, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrop,
    Post.bind_ok, alloc.vec.Vec.len, alloc.vec.Vec.is_empty,
    core.num.U64.checked_sub, core.option.Option.filter, M.unwinding_pure,
    core.option.Option.ok_or_else,
    commonware_storage.journal.contiguous.blobs.Writable.recover.closure_0.closure_0,
    commonware_storage.journal.contiguous.blobs.Metrics.new,
    Usize.toU64, Usize.add, core.slice.raw_len,
    show RInt.cast ({ val := Nat.toUInt64 0 } : Usize) = (0 : U64) from rfl,
    show ((0 : U64) ≤ (0 : U64)) by decide,
    show (0 : U64) - (0 : U64) = (0 : U64) from rfl,
    Array.size_empty, beq_self_eq_true] at hwp
  have hadd01 : RInt.add ({ val := Nat.toUInt64 0 } : Usize) (1 : Usize) = pure (1 : Usize) := by
    unfold RInt.add RInt.check
    have hr : RInt.InRange Usize
        (RInt.toInt ({ val := Nat.toUInt64 0 } : Usize) + RInt.toInt (1 : Usize)) := by decide
    simp only [hr, ↓reduceIte]; rfl
  rw [hadd01] at hwp
  simp only [Post.bind_ok, wp_pure] at hwp

  -- The returned tail holds ps bytes, and recoverPost asks bytesBelow 0 0 = 0 of it.
  obtain ⟨-, -, hok⟩ := hwp
  obtain ⟨-, -, -, -, -, -, -, -, g, htail, -⟩ := hok _ rfl
  have hsz := htail.size
  have htailSize : Commonware.Proofs.PagedInv.sizeOf
      (⟨.mk, wr.blob, wr.current_page, wr.partial_page_state, wr.durable_page_state,
        wr.sync_state, wr.id, wr.cache_ref, wr.buffer⟩ : Writer Blob Append) = G.ps := by
    show (1 : U64).toNat * Commonware.Proofs.PagedInv.psOf wr +
      Commonware.Proofs.PagedTip.un tipB.len = G.ps
    rw [hwrPs, htipLen, show (1 : U64).toNat = 1 from rfl]; simp
  rw [htailSize] at hsz
  have hzero : G.bytesBelow (0 : U64).toNat (0 : U64).toNat = 0 := by
    unfold Geom.bytesBelow; simp
  rw [hzero] at hsz
  omega

/--
Every layout that `R3Open.OpenBytes` admits refutes `RecoverLawTailed`: the statement of
`Writable::recover` without `TailExact` could not have been a premise of
`R3Main.journal_recovery` together with its premise `hbytes`.

Premises: `OpenBytes` of some world for the configuration `cfg`, with the home partition
of `cfg`. It gives the blob partition `{p}-blobs`, which is not the partition of the store,
a nonzero number of items per blob, a nonzero page size of 16 bits and the keys of the blobs.
A statement about values, no outcomes.
-/
theorem recoverLawTailed_false_of_openBytes
    [commonware_codec.codec.FixedSize A] {n : Nat}
    {G : Geom} {lo : Nat} {cfg : JCfg} {e : CpEntries} {w : World}
    (hb : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg e w) :
    ¬ RecoverLawTailed n G lo (homeOf cfg.partition) := by
  have hne : G.part ≠ (homeOf cfg.partition).partition := by
    rw [hb.part]; exact (R3Open.partNames_holds cfg.partition).1
  have hps : (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat
      = G.ps := hb.page
  have hps0 : 0 < G.ps := by
    rw [← hps]
    have h := hb.page_pos
    have h' : (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat ≠ 0 :=
      fun h0 => h (UInt16.toNat_inj.mp (by rw [h0]; rfl))
    omega
  have hps16 : G.ps < 2 ^ 16 := by
    rw [← hps]; exact UInt16.toNat_lt _
  exact recoverLawTailed_false n G lo _ hne hb.per_blob_pos hps0 hps16 hb.key

/-! ## Where a proof of the law stops: the second seal

`Writable::recover` seals the recovered blobs below the tail one after another, and each
`Writer::seal` returns with the sync it started still in flight (blobs.rs 248, writer.rs 720).
Every theorem about a paged writer starts from its invariant `PagedInv.Inv`, whose `SyncRel`
admits no pending request but the one sync of the writer's own blob. So no writer theorem
applies to the second seal, which runs while the sync of the first blob is pending.
-/

/-- Every pending request of a world where `SyncRel` holds for handle `id` is a sync of
`id`. A statement about values, no outcomes. -/
theorem syncRel_pending_own {id : Nat} {f : File} {w : World}
    {st : commonware_runtime.utils.buffer.SyncState}
    (h : Commonware.Proofs.PagedSync.SyncRel id f w st) :
    ∀ q ∈ w.pending, q.req = .sync id := by
  intro q hq
  cases h with
  | clean hi _ => rw [hi] at hq; cases hq
  | dirty hi => rw [hi] at hq; cases hq
  | busy t hb _ => rw [hb, List.mem_singleton] at hq; subst hq; rfl
  | done _ _ hi _ _ _ => rw [hi] at hq; cases hq

/-- A paged writer meets its invariant only in a world where every pending request is a sync of
its own blob. A statement about values, no outcomes. -/
theorem inv_pending_own {Phase : Type} {s : Writer Blob Phase} {w : World}
    {g : Commonware.Proofs.PagedInv.Ghost} (h : Commonware.Proofs.PagedInv.Inv s w g) :
    ∀ q ∈ w.pending, q.req = .sync s.blob.val.id :=
  syncRel_pending_own h.rel

/-- While a request other than a sync of its own blob is pending, a paged writer does not meet
its invariant: with the sync of one sealed blob in flight, no writer of another blob does.
A statement about values, no outcomes. -/
theorem not_inv_of_pending {Phase : Type} {s : Writer Blob Phase} {w : World}
    {g : Commonware.Proofs.PagedInv.Ghost} {q : Commonware.Pending} (hq : q ∈ w.pending)
    (hne : q.req ≠ .sync s.blob.val.id) : ¬ Commonware.Proofs.PagedInv.Inv s w g :=
  fun h => hne (inv_pending_own h q hq)

end Commonware.Proofs.FixedJournal.R3Pub

