import Commonware.Proofs.FixedJournalR3OpenBlobs
import Commonware.Proofs.FixedJournalOpen
import Commonware.Proofs.FixedJournalR3OpenVals
import Commonware.Proofs.FixedJournalR3PubInit
import Commonware.Proofs.PagedWriterLocal
import Commonware.Proofs.PagedWriterFootOpsScan

/-!
# `Recovery::open` at the model storage: the walk of the recovery path

`Recovery::open` of `storage/src/journal/contiguous/fixed.rs` without a size bound, the call
`Inner::init` makes, on the generated `Recovery.open.closure_0` at the model storage
`Storage` with the checkpoint store of `storeContract n`, when the checkpoint stages no clear.
This file states what the walk needs (`OpenReadyM`) and gives (`openPostM`, `OpenedM`), the
invariants of its two loops (`Inv1M`, `Inv2M`), the lemmas their steps use, and proves the walk
(`open_walk`). The steps:

```text
 Partition::select          select_m: the legacy partition is empty, {p}-blobs is chosen
 Partition::indices         indices_m
 recover_pruning_boundary   pure
 loop 1: open_recovery      R3W.open_recovery_m, one writer per listed blob
 loop 2: the two newest     scan_tracked_m, then R3W.truncate_tracked when the scan is short
 recover_bounds             open_selection_sound, recover_bounds_sound_on
```

Every crash state shows the staged checkpoint entries and backs every item below the
watermark `wm0` the checkpoint held (`CI`). Per blob the backing moves from the object the
disk held (`cuts_of_crashSafe`) to the writer that opened it (`WrO`), and a truncation never
cuts below the backed bytes because the scan returns at least every valid prefix.

`LawsW.Backed` counts the bytes of a blob from its first position. A scan of the blob of the
watermark trusts the bytes from the first item the blob holds, which is that position when
the start is not inside that blob, or when the watermark is zero (`OpenReadyM.lo_wm`).
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W Commonware.Proofs.FixedJournal.R3R
open Commonware.Std.Collections Commonware.Std.CollectionsLaws Commonware.Std.BTreeMapModel
open Commonware.Std.IterLaws (rev_eq take_eq wp_collect_vec pureNext_copied pureNext_take
  pureNext_rev)
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed NamedHas)
open Commonware.Proofs.FixedJournal.Recover (Names Idx nameIndex blobKey)
open Commonware.Proofs.PagedSync (FileIn Cuts)
open Commonware.Proofs.PagedJournal (ValidPrefix)
open Commonware.Proofs.PagedOpen (PrefixFull openImage)
open Commonware.Proofs.PagedInv (AllFull syncedLen)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {H : Nat → Prop}
  {K : U64}

/-! ## What the walk keeps -/

/-- The partitions the walk may open and scan in: every partition but the one of the store. -/
abbrev Bo (home : Config Unit) : String → Prop := (· ≠ home.partition)

/-- The bytes every crash state backs in blob `k` for the items below `wm`, from blob `lo`. -/
def bk (G : Geom) (lo : Nat) (wm k : U64) : Nat :=
  if lo ≤ k.toNat ∧ k.toNat * G.perBlob < wm.toNat then G.bytesBelow k.toNat wm.toNat else 0

/-- In world `w`, `wr` is the writer of blob `k` on a handle that is no handle of the store.
It is tracked to the backed bytes `bk`, all its bytes are durable, when `V` what it shows
holds the backed bytes as a valid prefix, and when `C` every page below its current page is a
valid full page. -/
def WrO (G : Geom) (H : Nat → Prop) (lo : Nat) (wm : U64) (V C : Prop) (w : World)
    (wr : Wr Storage) (k : U64) : Prop :=
  ¬ H wr.blob.val.id ∧ ∃ g, TrackedG G.ps (nmOf G k) (bk G lo wm k) (bk G lo wm k) wr g w ∧
    syncedLen G.ps g = PagedInv.sizeOf wr ∧ (V → ValidPrefix G.ps g.f.visible (bk G lo wm k)) ∧
    (C → AllFull wr g.f.visible)

theorem WrO.weaken {V C V' C' : Prop} {w : World} {wr : Wr Storage} {k wm : U64}
    (h : WrO G H lo wm V C w wr k) (hV : V' → V) (hC : C' → C) : WrO G H lo wm V' C' w wr k := by
  obtain ⟨hid, g, ht, hs, hv, hc⟩ := h
  exact ⟨hid, g, ht, hs, fun h => hv (hV h), fun h => hc (hC h)⟩

/-- A step that keeps the object behind the handle, the cells of the writer's tip and the count
of the writer's `Arc` keeps the writer. -/
theorem WrO.kept {V C : Prop} {BP : String → Prop} {X : Nat → Prop} {w w' : World}
    {wr : Wr Storage} {k wm : U64} (h : WrO G H lo wm V C w wr k) (hX : ¬ X wr.blob.val.id)
    (hk : Kept n H BP home X w w') (hkt : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w')
    (hcnt : PagedInv.CountKept wr w w') : WrO G H lo wm V C w' wr k := by
  obtain ⟨hid, g, ht, hs, hv, hc⟩ := h
  exact ⟨hid, g, ht.kept_step hX hk hkt hcnt, hs, hv, hc⟩

theorem WrO.bufs {V C : Prop} {w : World} {wr : Wr Storage} {k wm : U64}
    (h : WrO G H lo wm V C w wr k) : Buf.Bufs w (PagedInv.handles wr) := by
  obtain ⟨-, g, ht, -⟩ := h
  exact ht.att.inv.shape.tip.bufs

/-- A step on other objects that changed only cells outside the writer keeps the writer. -/
theorem WrO.kept_cells {V C : Prop} {BP : String → Prop} {X : Nat → Prop} {w w' : World}
    {wr : Wr Storage} {k wm : U64} {F : List Nat} (h : WrO G H lo wm V C w wr k)
    (hX : ¬ X wr.blob.val.id) (hk : Kept n H BP home X w w') (hc : Buf.CellsOut F w w')
    (hF : wr.blob.strong.id ∉ F ∧ ∀ c ∈ Buf.foot w (PagedInv.handles wr), c ∉ F) :
    WrO G H lo wm V C w' wr k :=
  h.kept hX hk (keeps_of_cellsOut hc h.bufs hF.2) (countKept_of_cellsOut hc h.bufs hF.1 hF.2)

/-- A step on other objects that changed no cell keeps the writer. -/
theorem WrO.kept_nil {V C : Prop} {BP : String → Prop} {X : Nat → Prop} {w w' : World}
    {wr : Wr Storage} {k wm : U64} (h : WrO G H lo wm V C w wr k) (hX : ¬ X wr.blob.val.id)
    (hk : Kept n H BP home X w w') (hc : Buf.CellsOut [] w w') : WrO G H lo wm V C w' wr k :=
  h.kept_cells hX hk hc ⟨List.not_mem_nil, fun _ _ => List.not_mem_nil⟩

theorem WrO.backed {V C : Prop} {w : World} {wr : Wr Storage} {k wm : U64}
    (h : WrO G H lo wm V C w wr k) : CrashSafe (BlobBacked G.ps (nmOf G k) (bk G lo wm k)) w := by
  obtain ⟨-, g, ht, -⟩ := h
  exact ht.backed

theorem WrO.backed_crash {V C : Prop} {X : Nat → Prop} {w w' : World} {wr : Wr Storage}
    {k wm : U64} (h : WrO G H lo wm V C w wr k) (hX : ¬ X wr.blob.val.id)
    (hk : KeptCrash n home X w w') : CrashSafe (BlobBacked G.ps (nmOf G k) (bk G lo wm k)) w' := by
  obtain ⟨-, g, ht, -⟩ := h
  exact ht.backed_crash hX hk

/-! ## Names and indices -/

theorem nameIndex_blobKey (k : U64) : nameIndex (blobKey k) = k := by
  unfold nameIndex blobKey
  rw [Commonware.Proofs.Metadata.Real.beValue_beBytes_mod]
  have := k.toNat_lt
  have h8 : UInt64.toNat k % 256 ^ 8 = UInt64.toNat k := Nat.mod_eq_of_lt (by omega)
  rw [h8]
  exact UInt64.ofNat_toNat

theorem blobKey_size (k : U64) : (blobKey k).size = 8 := by
  unfold blobKey Commonware.Std.beBytes
  rw [Array.size_map, Array.size_range]

theorem blobKey_nameIndex {nm : Array U8} (h : nm.size = 8) : blobKey (nameIndex nm) = nm :=
  nameIndex_inj (blobKey_size _) h (nameIndex_blobKey _)

/-- A name the disk lists in a partition is the name of an object in it. -/
theorem mem_names {d : Disk} {p : String} {nm : Bytes} (h : nm ∈ d.names p) :
    ∃ (j : Nat) (f : File), d.files[j]? = some f ∧ f.name = some ⟨p, nm⟩ := by
  unfold Disk.names at h
  obtain ⟨f, hf, he⟩ := List.mem_filterMap.mp h
  obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hf
  refine ⟨j, d.files[j], List.getElem?_eq_getElem hj, ?_⟩
  split at he
  · rename_i n hn
    split at he
    · rename_i hp
      cases he
      rw [hn]
      have hp' : n.partition = p := by simpa using hp
      subst hp'
      rfl
    · cases he
  · cases he

/-- The name of an object the disk holds is listed in its partition. -/
theorem name_mem_names {d : Disk} {j : Nat} {f : File} {p : String} {nm : Bytes}
    (hf : d.files[j]? = some f) (hn : f.name = some ⟨p, nm⟩) : nm ∈ d.names p := by
  unfold Disk.names
  refine List.mem_filterMap.mpr ⟨f, List.mem_of_getElem? hf, ?_⟩
  simp [hn]

/-- An open of one name does not touch an object under another name. -/
theorem not_touched_open_named {d : Disk} {j : Nat} {f : File} {nm : BlobName} {p : String}
    {k : Bytes} {vlo vhi : Nat} (hf : d.files[j]? = some f) (hn : f.name = some nm)
    (hne : nm ≠ ⟨p, k⟩) : ¬ (Request.open p k vlo vhi).touches d j := by
  rintro (h | ⟨g, hg, hnone, -⟩)
  · unfold Disk.openIndex at h
    split at h
    · rename_i id g hfind
      obtain ⟨hg, hgn, -⟩ := Disk.find_some hfind
      subst h
      rw [hf] at hg
      cases hg
      rw [hn] at hgn
      exact hne (Option.some.inj hgn)
    · have := (List.getElem?_eq_some_iff.mp hf).1
      omega
  · rw [hf] at hg
    cases hg
    rw [hn] at hnone
    cases hnone

/-- An object that does not move keeps the files of a step that touches only others. -/
theorem not_touched_open_linked {d : Disk} {j : Nat} {f : File} {nm : BlobName} {p : String}
    {k : Bytes} {vlo vhi : Nat} (hl : Linked d j f nm) (hne : nm ≠ ⟨p, k⟩) :
    ¬ (Request.open p k vlo vhi).touches d j :=
  not_touched_open_named hl.file hl.name hne

/-! ## The statement -/

/-- The entries the checkpoint stages. -/
noncomputable abbrev st0
    (n : Nat) (cp : Checkpoint Storage) : CpEntries :=
  ((storeContract n).abs cp.metadata).staged

/-- The watermark the checkpoint stages, zero when it stages none. -/
noncomputable abbrev wm0
    (n : Nat) (cp : Checkpoint Storage) : U64 := (wmOf (st0 n cp)).getD 0

/-- Every crash state shows the staged entries of `cp` and backs every item below `wm0`. -/
def CI
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (K : U64) (cp : Checkpoint Storage)
    (w : World) : Prop :=
  CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w ∧
    CrashSafe (fun d => Backed G lo d K) w

theorem CI.quiet
    {cp : Checkpoint Storage} {w w' : World} (h : CI n G lo home K cp w)
    (hq : QuietStep home (Backed G lo) w w') : CI n G lo home K cp w' :=
  ⟨durable_kept h.1 hq.1, hq.2 _ h.2⟩

/--
What `Recovery::open` without a size bound needs at the model storage, on its recovery path.

The checkpoint is usable, stored under `home`, stages no clear, and every crash state shows
what it stages. The world is at rest for the store with ids `H`. The blobs are in
`{p}-blobs`, the layout `G`, and the legacy partition `p` links no name. The blob partition
links fewer than `2^56` names, and its objects are settled and committed. There is room for
one more page under every blob name (`Room`) and the id counter of the page cache exists.
Every crash state backs the items below the staged watermark `wm0`, every blob that backs
bytes is present, and the start of the counted blobs is not above a nonzero watermark. The
objects of the blobs in `PF` hold only crash contents whose pages below the last valid one are
valid full pages.
-/
structure OpenReadyM
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (H : Nat → Prop) (PF : U64 → Prop) (K : U64)
    (cfg : commonware_storage.journal.contiguous.fixed.Config)
    (cp : Checkpoint Storage) (w : World) : Prop where
  live : (storeContract n).Live cp.metadata w
  valid : (storeContract n).Valid cp.metadata
  home_eq : ((storeContract n).abs cp.metadata).home = home
  no_clear : clearOf (st0 n cp) = none
  settled : CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w
  rest : RestH H (Bo home) home w
  part : G.part = blobsName cfg.partition
  hpart : G.part ≠ home.partition
  legacy : cfg.partition ≠ home.partition
  legacy_empty : w.disk.names cfg.partition = []
  key : ∀ x : U64, G.key x.toNat = blobKey x
  per_blob : G.perBlob = cfg.items_per_blob.val.toNat
  per_blob_pos : 0 < G.perBlob
  item : G.item = (chunk A).toNat
  item_pos : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0
  page : (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat = G.ps
  page_pos : (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val ≠ 0
  cap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val) G.ps < 2 ^ 64
  room : ∀ k : U64, Room G.ps (nmOf G k) w
  cnt : ∃ x : U64, w.WeakCounter (PagedOpen.OpenEnv.counter cfg.page_cache).id x
  names : (w.disk.names G.part).length < 2 ^ 56
  clean : ∀ (j : Nat) (f : File) (nm : BlobName), w.disk.files[j]? = some f →
    f.name = some nm → nm.partition = G.part →
    f.link = .settled ∧ f.tentative = false
  wm_le : (wm0 n cp).toNat ≤ K.toNat
  backed : CrashSafe (fun d => Backed G lo d K) w
  present : ∀ k : U64, 0 < bk G lo K k → ∃ j f, Linked w.disk j f (nmOf G k)
  lo_wm : (wm0 n cp).toNat = 0 ∨ lo * G.perBlob ≤ (wm0 n cp).toNat
  pf : ∀ k, PF k → ∀ j f, Linked w.disk j f (nmOf G k) → ∀ c, Cuts f c → PrefixFull G.ps c
  store_bufs : Buf.Bufs w ((storeContract n).handles cp.metadata)

/-- The size `Writer::size` returns for a recovering writer: its logical size. -/
def szM (wr : Wr Storage) : U64 := (PagedInv.sizeOf wr).toUInt64

/-- The two newest blobs of a map of writers, the suspects of the second loop. -/
def susOf (p : FixedRecovery.Pending Storage) : List U64 :=
  (Commonware.Std.BTreeMapModel.keyList p).reverse.take 2

/--
What `Recovery::open` without a size bound returns on its recovery path, for a checkpoint
`cp` with staged watermark `wm0`: the configuration and checkpoint passed in, no bound and no
discarded blob, the blobs in `G.part` with the page cache of the configuration, a usable
checkpoint, ascending keys, and a writer per key (`WrO`) whose pages are all valid when its
blob is in `PF` or is one of the two newest at or above the blob of `wm0`. The start is what
`recover_pruning_boundary` picks and the end is the size `recover_bounds` walks to, at least
a staged watermark, which is the watermark of the result. Every key names a blob that
the disk `d0` the walk started from links, and every blob `d0` links is a key. The partition
handle has the write buffer of the configuration, there is room for one more page under the
name of every blob without a writer and no byte in any object under it (`Empty`), and the id
counter of the page cache exists: an open of such a blob can run and finds an empty blob.
-/
structure OpenedM
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (H : Nat → Prop) (PF : U64 → Prop) (K : U64) (d0 : Disk)
    (cfg : commonware_storage.journal.contiguous.fixed.Config) (cp : Checkpoint Storage)
    (r : Recovery Storage A) (w : World) : Prop where
  cfg_eq : r.cfg = cfg
  checkpoint : r.checkpoint = cp
  bounded : r.bounded = false
  discarded : r.discarded = #[]
  partition : r.partition.name = G.part
  cache : r.partition.page_cache = cfg.page_cache
  live : (storeContract n).Live cp.metadata w
  sorted : (r.pending.entries.map Prod.fst).Pairwise (· < ·)
  writers : ∀ x ∈ r.pending.entries, WrO G H lo K False
    (PF x.1 ∨ (x.1 ∈ susOf r.pending ∧
      (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ x.1.toNat)) w x.2 x.1
  boundary : BoundarySpec (hintOf (st0 n cp)) (oldestOf r.pending) cfg.items_per_blob.val
    (.Ok r.bounds.start)
  walk : ∃ gap, WalkSpec (lenOf A r.pending szM) r.bounds.start cfg.items_per_blob.val
    (oldestOf r.pending) (newestOf r.pending) (.Ok (r.bounds.«end», gap))
  start_le : RInt.toInt r.bounds.start ≤ RInt.toInt r.bounds.«end»
  wm_le : RInt.toInt r.watermark ≤ RInt.toInt r.bounds.«end»
  wm_eq : ∀ x, wmOf (st0 n cp) = some x → r.watermark = x
  listed : ∀ x ∈ r.pending.entries, ∃ j f, Linked d0 j f (nmOf G x.1)
  complete : ∀ k j f, Linked d0 j f (nmOf G k) → ∃ x ∈ r.pending.entries, x.1 = k
  counts : WApart r.pending.entries w
  store_bufs : Buf.Bufs w ((storeContract n).handles cp.metadata)
  store_apart : OutsideW (Buf.foot w ((storeContract n).handles cp.metadata)) r.pending.entries w
  wbuf : r.partition.write_buffer = cfg.write_buffer
  room : ∀ k : U64, (∀ x ∈ r.pending.entries, x.1 ≠ k) → Room G.ps (nmOf G k) w
  empty : ∀ k : U64, (∀ x ∈ r.pending.entries, x.1 ≠ k) → Empty (nmOf G k) w
  cnt : ∃ x : U64, w.WeakCounter (PagedOpen.OpenEnv.counter r.partition.page_cache).id x

/-- The postcondition of the walk. Wherever it stops every crash state shows the staged
entries and backs the items below the staged watermark (`CI`). A return is at rest, and an Ok
result is `OpenedM` for the disk `d0` of the start. -/
def openPostM
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (H : Nat → Prop) (PF : U64 → Prop) (K : U64) (d0 : Disk)
    (cfg : commonware_storage.journal.contiguous.fixed.Config) (cp : Checkpoint Storage) :
    Post (core.result.Result (Recovery Storage A) JError) where
  ok res w' := RestH H (Bo home) home w' ∧ CI n G lo home K cp w' ∧
    ∀ r, res = .Ok r → OpenedM n G lo home H PF K d0 cfg cp r w'
  crash w' := CI n G lo home K cp w'

/-! ## Backing per blob -/

section backing

variable [commonware_codec.codec.FixedSize A] {PF : U64 → Prop}
  {cfg : commonware_storage.journal.contiguous.fixed.Config} {cp : Checkpoint Storage}
  {w : World}

theorem bk_pos {wm k : U64} (h : 0 < bk G lo wm k) :
    lo ≤ k.toNat ∧ k.toNat * G.perBlob < wm.toNat ∧
      bk G lo wm k = G.bytesBelow k.toNat wm.toNat := by
  unfold bk at h ⊢
  split at h
  · rename_i hc
    simp only [hc, and_self, ↓reduceIte]
  · omega

/-- The crash invariant from the staged entries and the backing of every blob that backs
bytes. -/
theorem ci_of_blobs
    (hp : 0 < G.perBlob) (hi : 0 < G.item) {w' : World}
    (hd : CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w')
    (hb : ∀ k : U64, 0 < bk G lo K k →
      CrashSafe (BlobBacked G.ps (nmOf G k) (bk G lo K k)) w') :
    CI n G lo home K cp w' := by
  refine ⟨hd, fun d hd' b hlo hlt => ?_⟩
  have hb64 : b < 2 ^ 64 := by
    have := K.toNat_lt
    have : b ≤ b * G.perBlob := Nat.le_mul_of_pos_right _ hp
    omega
  have hk : (UInt64.ofNat b).toNat = b := by simp [Nat.mod_eq_of_lt hb64]
  have hpos : 0 < bk G lo K (UInt64.ofNat b) := by
    unfold bk
    rw [hk]
    simp only [hlo, hlt, and_self, ↓reduceIte]
    unfold LawsW.Geom.bytesBelow
    exact Nat.mul_pos (Nat.lt_min.mpr ⟨hp, by omega⟩) hi
  have h := hb _ hpos d hd'
  rw [(bk_pos hpos).2.2, hk] at h
  unfold nmOf at h
  rw [hk] at h
  exact h

/-- An object of the disk the walk starts from, untouched, backs what every crash state
backed under its name in every crash state that shows one of its crash contents. -/
theorem plain_backed
    (hr : OpenReadyM (A := A) n G lo home H PF K cfg cp w) {k : U64} {j : Nat}
    {f : File} (hl : Linked w.disk j f (nmOf G k)) (hpos : 0 < bk G lo K k)
    {w' : World} (hw' : CrashSafe (FileIn j (nmOf G k) (Cuts f)) w') :
    CrashSafe (BlobBacked G.ps (nmOf G k) (bk G lo K k)) w' := by
  obtain ⟨hlo, hlt, he⟩ := bk_pos hpos
  have hb : CrashSafe (NamedHas (nmOf G k) fun c => ValidPrefix G.ps c (bk G lo K k))
      w := fun d hd => by rw [he]; exact hr.backed d hd k.toNat hlo hlt
  have hc := cuts_of_crashSafe hr.rest.rest.idle hr.rest.wf hl hb
  exact fun d hd => BlobBacked.of_fileIn ((hw' d hd).mono hc)

end backing

/-- A disk with one object per name lists every name of a partition once. -/
theorem names_nodup {d : Disk} (hd : d.namesDistinct) (p : String) : (d.names p).Nodup := by
  unfold Disk.names
  suffices h : ∀ (l : List File), (∀ (i j : Nat) (f g : File) (nm : BlobName), l[i]? = some f →
      l[j]? = some g → f.name = some nm → g.name = some nm → i = j) →
      (l.filterMap fun f => match f.name with
        | some n => if n.partition == p then some n.name else none
        | none => none).Nodup from h d.files fun i j f g nm hf hg hn hm => hd i j f g nm hf hg hn hm
  intro l
  induction l with
  | nil => intro _; exact List.nodup_nil
  | cons f t ih =>
    intro hl
    have ht := ih fun i j f' g nm hf hg hn hm => by
      have := hl (i + 1) (j + 1) f' g nm (by simpa using hf) (by simpa using hg) hn hm
      omega
    rw [List.filterMap_cons]
    split
    · exact ht
    · rename_i x hx
      refine List.nodup_cons.mpr ⟨fun hmem => ?_, ht⟩
      obtain ⟨g, hg, hgx⟩ := List.mem_filterMap.mp hmem
      obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hg
      split at hx
      · rename_i nf hnf
        split at hx
        · rename_i hpf
          cases hx
          split at hgx
          · rename_i ng hng
            split at hgx
            · rename_i hpg
              have hgx' := Option.some.inj hgx
              have hnm : ng = nf := by
                cases ng; cases nf
                simp only [beq_iff_eq] at hpf hpg
                simp_all
              have := hl 0 (j + 1) f t[j] nf rfl (by simp) hnf (hnm ▸ hng)
              omega
            · cases hgx
          · cases hgx
        · cases hx
      · cases hx

/-- The indices of names the disk lists once each, as `Partition::indices` sorts them, ascend
strictly. -/
theorem indices_sorted {names : Names} {idx : Idx} (hnd : names.toList.Nodup)
    (h8 : ∀ nm ∈ names, nm.size = 8) (hperm : idx.toList.Perm (names.toList.map nameIndex))
    (hsort : idx.toList.Pairwise (fun x y => compare x y != .gt)) :
    idx.toList.Pairwise (· < ·) := by
  have hmap : ∀ l : List (Array U8), (∀ nm ∈ l, nm.size = 8) → l.Nodup →
      (l.map nameIndex).Nodup := by
    intro l
    induction l with
    | nil => intro _ _; exact List.nodup_nil
    | cons a t ih =>
      intro h8' hn
      obtain ⟨ha, ht⟩ := List.nodup_cons.mp hn
      refine List.nodup_cons.mpr
        ⟨fun hm => ?_, ih (fun nm h => h8' nm (List.mem_cons_of_mem _ h)) ht⟩
      obtain ⟨b, hb, he⟩ := List.mem_map.mp hm
      exact ha (nameIndex_inj (h8' b (List.mem_cons_of_mem _ hb)) (h8' a List.mem_cons_self) he
        ▸ hb)
  have hnd' : idx.toList.Nodup :=
    hperm.nodup_iff.mpr (hmap _ (fun nm h => h8 nm (Array.mem_def.mpr h)) hnd)
  refine (hsort.and hnd').imp fun {a b} ⟨h1, h2⟩ => ?_
  have h3 : ¬ b < a := by
    intro hlt
    have : compare a b = Ordering.gt := Std.compare_eq_gt.mpr hlt
    simp [this] at h1
  have h4 : a ≤ b := UInt64.not_lt.mp h3
  exact UInt64.lt_of_le_of_ne h4 h2

theorem prefixFull_empty (ps : Nat) : PrefixFull ps #[] := by
  intro i hi
  have h := Commonware.Proofs.PagedOpen.keptPages_mul_le ps #[]
  simp only [Array.size_empty, Nat.le_zero, Nat.mul_eq_zero] at h
  omega

theorem validPrefix_zero (ps : Nat) (c : Bytes) : ValidPrefix ps c 0 :=
  ⟨fun i hi => absurd hi (by simp), fun h => absurd (Nat.zero_mod _) h⟩

/-- A writer that `open_recovery_m` returns for blob `k`, as the first loop keeps it. -/
theorem wrO_opened {PF : U64 → Prop} {wm k : U64} {w' : World} {wr : Wr Storage}
    {g : PagedInv.Ghost} {f : File} (hid : ¬ H wr.blob.val.id)
    (hat : AttachedG G.ps (nmOf G k) wr g w') (hsl : syncedLen (PagedInv.psOf wr) g =
      PagedInv.sizeOf wr) (hvis : g.f.visible = openImage (PagedInv.psOf wr) f.durable)
    (hall : AllFull wr g.f.visible ↔ PrefixFull (PagedInv.psOf wr) f.durable)
    (hvp : 0 < bk G lo wm k → ValidPrefix G.ps f.durable (bk G lo wm k))
    (hpf : PF k → PrefixFull G.ps f.durable) : WrO G H lo wm True (PF k) w' wr k := by
  have hpw : PagedInv.psOf wr = G.ps := hat.ps_eq
  rw [hpw] at hsl hvis hall
  have hv : ValidPrefix G.ps g.f.visible (bk G lo wm k) := by
    rcases Nat.eq_zero_or_pos (bk G lo wm k) with h0 | hpos
    · rw [h0]; exact validPrefix_zero _ _
    · rw [hvis]
      exact Commonware.Proofs.PagedScan.validPrefix_openImage (hvp hpos)
  exact ⟨hid, g, hat.tracked_valid hsl hv, hsl, fun _ => hv, fun h => hall.mpr (hpf h)⟩

/-- The acknowledged prefix the scan of the blob of the watermark starts from (fixed.rs:515-524)
is at most what every crash state backs in that blob, when the start of the counted blobs is
not above a nonzero watermark. -/
theorem ack_le_bk {wm pb ipb k fst ack c : U64} (hpb : G.perBlob = ipb.toNat)
    (hpos : 0 < G.perBlob) (hitem : G.item = c.toNat) (hk : k = blobOf wm ipb)
    (hlw : wm.toNat = 0 ∨ lo * G.perBlob ≤ wm.toNat) (hf : firstIn pb k ipb = .Ok fst)
    (ha : firstPos (ssub wm fst) c = .Ok ack) : ack.toNat ≤ bk G lo wm k := by
  have hkv : RInt.toInt k = RInt.toInt wm / RInt.toInt ipb := by rw [hk, toInt_blobOf]
  have hkn : k.toNat = wm.toNat / ipb.toNat := by
    simp only [toInt_eq_toNat] at hkv
    exact_mod_cast hkv
  unfold firstIn at hf
  cases hs : firstPos k ipb with
  | Err e => rw [hs] at hf; cases hf
  | Ok s =>
    rw [hs] at hf
    have hfst : umax pb s = fst := core.result.Result.Ok.inj hf
    have hsv : RInt.toInt s = RInt.toInt k * RInt.toInt ipb := by
      unfold firstPos at hs
      split at hs
      · rename_i hfit
        rw [← core.result.Result.Ok.inj hs]
        exact toInt_ofInt_u64 (Int.mul_nonneg (toInt_nonneg _) (toInt_nonneg _)) hfit
      · cases hs
    have hav : RInt.toInt ack = RInt.toInt (ssub wm fst) * RInt.toInt c := by
      unfold firstPos at ha
      split at ha
      · rename_i hfit
        rw [← core.result.Result.Ok.inj ha]
        exact toInt_ofInt_u64 (Int.mul_nonneg (toInt_nonneg _) (toInt_nonneg _)) hfit
      · cases ha
    have hsub := toInt_ssub wm fst
    have hmx := toInt_umax pb s
    rw [hfst] at hmx
    simp only [toInt_eq_toNat] at hsv hav hsub hmx
    generalize hT : k.toNat * ipb.toNat = T at hsv
    have hT' : ipb.toNat * k.toNat = T := by rw [Nat.mul_comm]; exact hT
    have hdm := Nat.div_add_mod wm.toNat ipb.toNat
    have hml := Nat.mod_lt wm.toNat (show 0 < ipb.toNat by omega)
    rw [← hkn, hT'] at hdm
    generalize hS : (ssub wm fst).toNat = S at hsub hav
    have hav' : ack.toNat = S * c.toNat := by exact_mod_cast hav
    have hTv : (T : Int) = (k.toNat : Int) * ipb.toNat := by rw [← hT]; push_cast; rfl
    unfold bk LawsW.Geom.bytesBelow
    rw [hpb, hitem, hT]
    split
    · rename_i hc
      rw [Nat.min_eq_right (by omega), hav']
      exact Nat.mul_le_mul_right _ (by omega)
    · rename_i hc
      have hS0 : S = 0 := by
        rcases hlw with h0 | h0
        · omega
        · have hlo : lo ≤ k.toNat := by
            rw [hkn, ← hpb]
            exact (Nat.le_div_iff_mul_le hpos).mpr h0
          have : ¬ T < wm.toNat := fun h => hc ⟨hlo, h⟩
          omega
      rw [hav', hS0, Nat.zero_mul]
      exact Nat.zero_le _

theorem lookup_mem {V : Type} {k : U64} {v : V} :
    ∀ {l : List (U64 × V)}, l.lookup k = some v → (k, v) ∈ l
  | [], h => by cases h
  | (a, b) :: t, h => by
    simp only [List.lookup] at h
    split at h
    · rename_i he
      cases h
      have : k = a := by simpa using he
      subst this
      exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (lookup_mem h)

/-- A writer tracked to a valid prefix `D` of what it shows, with all its bytes durable, is
tracked to the length a prefix scan up to its size returns, keeping `D` durable. -/
theorem tracked_scanned {ps D P : Nat} {nm : BlobName} {wr : Wr Storage} {g : PagedInv.Ghost}
    {w : World} (ht : TrackedG ps nm D D wr g w) (hsl : syncedLen ps g = PagedInv.sizeOf wr)
    (hv : ValidPrefix ps g.f.visible D)
    (hprov : Commonware.Proofs.PagedShrink.FullBelow (PagedInv.psOf wr) g.f.visible P) :
    TrackedG ps nm (Commonware.Proofs.PagedScan.scanOf wr g.f.visible P (PagedInv.sizeOf wr))
      D wr g w := by
  have hpe := ht.att.ps_eq
  subst hpe
  have hinv := ht.att.inv
  have hd := ht.dur
  rw [hsl] at hd
  have hge := Commonware.Proofs.PagedScan.scanOf_ge_of_valid hinv hv P (PagedInv.sizeOf wr)
  have hpr := Commonware.Proofs.PagedScan.scanOf_premises hinv hprov
    (Nat.min_le_left (Commonware.Proofs.PagedScan.scanOf wr g.f.visible P (PagedInv.sizeOf wr))
      (PagedInv.sizeOf wr))
  refine ⟨ht.att, hpr.1, hpr.2, ?_⟩
  rw [hsl]
  omega

/-- The invariant of the loop that opens the blobs (fixed.rs:476-484), for the walk that
started in `w0`. The frame is unchanged and nothing is discarded. The world is at rest, the
checkpoint usable, every crash state shows the staged entries, the id counter is a weak
counter, and there is room for one more page under the name of every blob without a writer.
The keys ascend and each has its writer (`WrO`). Every object of `w0` under the name of a blob
without a writer is untouched. Every index still to visit has an object in `w0`, ascends, and
is above every key. Every key names a blob `w0` links. The indices `idx0` to visit are the
keys and those still to visit, and every object under the name of a blob that is no index is
empty. -/
def Inv1M
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (H : Nat → Prop)
    (PF : U64 → Prop) (K : U64) (w0 : World) (ctx : Storage)
    (cfg : commonware_storage.journal.contiguous.fixed.Config) (cp : Checkpoint Storage)
    (pt : Partition Storage) (pb : U64) (idx0 : List U64) (s : Recover.S1 Storage)
    (w' : World) : Prop :=
  match s with
  | (c, cf, ck, mx, cl, nn, p, b, pend, disc, it, _, _, _) =>
    ctx = c ∧ cfg = cf ∧ cp = ck ∧ none = mx ∧ 18446744073709551615 = cl ∧
      cfg.items_per_blob.val = nn ∧ pt = p ∧ pb = b ∧ #[] = disc ∧
      RestH H (Bo home) home w' ∧ (storeContract n).Live cp.metadata w' ∧
      CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w' ∧
      (∃ x : U64, w'.WeakCounter (PagedOpen.OpenEnv.counter pt.page_cache).id x) ∧
      (∀ k, k ∉ keyList pend → Room G.ps (nmOf G k) w') ∧
      WF pend ∧ (∀ x ∈ pend.entries, WrO G H lo K True (PF x.1) w' x.2 x.1) ∧
      (∀ k, k ∉ keyList pend → ∀ j f, Linked w0.disk j f (nmOf G k) →
        w'.disk.files[j]? = some f) ∧
      (∀ k ∈ it.rest, (∃ j f, Linked w0.disk j f (nmOf G k)) ∧ ∀ q ∈ keyList pend, q < k) ∧
      (∀ k ∈ keyList pend, ∃ j f, Linked w0.disk j f (nmOf G k)) ∧
      (∀ k, k ∈ idx0 ↔ k ∈ keyList pend ∨ k ∈ it.rest) ∧
      it.rest.Pairwise (· < ·) ∧ CellsW n cp w0 pend.entries w' ∧
      (∀ k, k ∉ idx0 → Empty (nmOf G k) w')

/-- The invariant of the loop over the two newest blobs (fixed.rs:499-568), for the walk that
started in `w0`, the keys `keys` of the map and the suspects `sus`. The frame is unchanged.
The world is at rest, the checkpoint usable, every crash state shows the staged entries, the id
counter is a weak counter, there is room for one more page under the name of every blob
without a writer, the keys are `keys`, the suspects not yet visited are the rest of `sus`, and
each key has its writer: what it shows holds the backed bytes while it is still to visit, and
its pages are all valid when it is in `PF` or a visited suspect at or above the blob of `wm0`.
Every object of `w0` under the name of a blob without a writer is untouched, and every object
under such a name is empty. -/
def Inv2M
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (H : Nat → Prop)
    (PF : U64 → Prop) (K : U64) (w0 : World) (ctx : Storage)
    (cfg : commonware_storage.journal.contiguous.fixed.Config) (cp : Checkpoint Storage)
    (pt : Partition Storage) (pb : U64) (keys sus : List U64) (s : Recover.S2 Storage)
    (w' : World) : Prop :=
  match s with
  | (c, cf, ck, mx, cl, nn, p, b, pend, dc, fl, fbl, it, _, _, _) =>
    ctx = c ∧ cfg = cf ∧ cp = ck ∧ none = mx ∧ 18446744073709551615 = cl ∧
      cfg.items_per_blob.val = nn ∧ pt = p ∧ pb = b ∧ #[] = dc ∧ wm0 n cp = fl ∧
      blobOf (wm0 n cp) cfg.items_per_blob.val = fbl ∧
      RestH H (Bo home) home w' ∧ (storeContract n).Live cp.metadata w' ∧
      CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w' ∧
      (∃ x : U64, w'.WeakCounter (PagedOpen.OpenEnv.counter pt.page_cache).id x) ∧
      (∀ k, k ∉ keys → Room G.ps (nmOf G k) w') ∧
      WF pend ∧ keyList pend = keys ∧ (∃ done, done ++ it.rest = sus) ∧
      (∀ x ∈ pend.entries, WrO G H lo K (x.1 ∈ it.rest)
        (PF x.1 ∨ (x.1 ∈ sus ∧ x.1 ∉ it.rest ∧
          (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ x.1.toNat)) w' x.2 x.1) ∧
      (∀ k, k ∉ keys → ∀ j f, Linked w0.disk j f (nmOf G k) → w'.disk.files[j]? = some f) ∧
      CellsW n cp w0 pend.entries w' ∧ (∀ k, k ∉ keys → Empty (nmOf G k) w')

/-! ## Steps of the second loop -/

section steps

variable [commonware_codec.codec.FixedSize A] {PF : U64 → Prop}
  {cfg : commonware_storage.journal.contiguous.fixed.Config}
  {cp : Checkpoint Storage} {w : World}

theorem OpenReadyM.item_lt
    (hr : OpenReadyM (A := A) n G lo home H PF K cfg cp w) :
    0 < G.item := by
  rw [hr.item]
  have := chunk_ne_zero hr.item_pos
  rw [toInt_eq_toNat] at this
  omega

/-- `CI` in a world at rest whose writers of `l` back their blobs, when every object of the
start world under the name of a blob without a writer is still there. -/
theorem ci_of_keys
    (hr : OpenReadyM (A := A) n G lo home H PF K cfg cp w) {w' : World}
    (l : List (U64 × Wr Storage)) (hr' : RestH H (Bo home) home w')
    (hd : CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w')
    (hw : ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (bk G lo K x.1)) w')
    (hu : ∀ k, k ∉ l.map Prod.fst → ∀ j f, Linked w.disk j f (nmOf G k) →
      w'.disk.files[j]? = some f) : CI n G lo home K cp w' := by
  refine ci_of_blobs hr.per_blob_pos hr.item_lt hd fun k hpos => ?_
  by_cases hk : k ∈ l.map Prod.fst
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hk
    exact hw x hx
  · obtain ⟨j, f, hl⟩ := hr.present k hpos
    exact plain_backed hr hl hpos (Linked.crashSafe hr'.rest.idle
      ⟨hu k hk j f hl, hl.name, hl.settled, hl.committed⟩)

/-- `CI` in a crash state of a step that keeps every object outside `X`, when the writers of
`l` back their blobs there and every object of the start world under the name of a blob
without a writer was still there before the step and is outside `X`. -/
theorem ci_of_crash
    (hr : OpenReadyM (A := A) n G lo home H PF K cfg cp w) {X : Nat → Prop}
    {w₁ w' : World} (l : List (U64 × Wr Storage)) (hk : KeptCrash n home X w₁ w')
    (hd : CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w₁)
    (hw : ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (bk G lo K x.1)) w')
    (hu : ∀ k, k ∉ l.map Prod.fst → ∀ j f, Linked w.disk j f (nmOf G k) →
      w₁.disk.files[j]? = some f ∧ ¬ X j) : CI n G lo home K cp w' := by
  refine ci_of_blobs hr.per_blob_pos hr.item_lt (durable_kept hd hk.old) fun k hpos => ?_
  by_cases hkl : k ∈ l.map Prod.fst
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hkl
    exact hw x hx
  · obtain ⟨j, f, hl⟩ := hr.present k hpos
    obtain ⟨hf, hX⟩ := hu k hkl j f hl
    exact plain_backed hr hl hpos (hk.others j f _ hX ⟨hf, hl.name, hl.settled, hl.committed⟩)

end steps

theorem WrO.wrT {V C : Prop} {w : World} {wr : Wr Storage} {k wm : U64}
    (h : WrO G H lo wm V C w wr k) : WrT G H w wr k (bk G lo wm k) := by
  obtain ⟨hid, g, ht, -⟩ := h
  exact ⟨hid, g, ht⟩

/-- An object under the name of another blob is not the object of a guarded writer. -/
theorem plain_apart (hkey : ∀ x : U64, G.key x.toNat = blobKey x) {w : World} {wr : Wr Storage}
    {k q : U64} {b j : Nat} {f : File} (h : WrT G H w wr k b) (hf : w.disk.files[j]? = some f)
    (hl : f.name = some (nmOf G q)) (hne : q ≠ k) : j ≠ wr.blob.val.id := by
  intro he
  obtain ⟨f', hp⟩ := h.plain
  rw [he, hp.file] at hf
  cases hf
  have hnm : nmOf G k = nmOf G q := Option.some.inj (hp.name.symm.trans hl)
  have hk : G.key k.toNat = G.key q.toNat := congrArg BlobName.name hnm
  rw [hkey, hkey] at hk
  exact hne (blobKey_inj hk).symm

/-- `Partition::open_recovery` (blobs.rs) of blob `idx` opens no blob but its own. -/
theorem within_open_recovery [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (p : Partition Storage) (idx : U64) :
    (Partition.open_recovery.closure_0 p idx).Within
      (NoOpenEff (· ≠ ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩)) := by
  unfold Partition.open_recovery.closure_0
  simp only [M.onDrops_pure_bind, M.onDrop_pure_bind, core.ops.deref.Deref.deref,
    core.num.U64.to_be_bytes, pure_bind,
    storage_open, openFut, Runtime.Storage.open, Runtime.Storage.open_versioned, Future.await,
    commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open,
    core.num.nonzero.NonZero.get]
  refine M.within_onDrops_nil ?_
  wauto
  all_goals first
    | exact M.within_issue (fun h => h rfl)
    | exact within_awaitOpened trivial
    | exact M.within_pure _
    | exact (Commonware.Proofs.PagedFootOps.within_open_close _ _ _ _).mono fun _ h => h.elim
        (fun h => NoOpenEff.mono (fun _ _ => trivial) (R3R.quietEff_of_ownBlob h).1)
        (fun ⟨_, hk⟩ => by subst hk; trivial)

/-- `scan_tracked_m` for the call and await the walk makes. -/
theorem scan_await_m [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {BP : String → Prop} {ps T D : Nat} {nm : BlobName} {wr : Wr Storage}
    {g : PagedInv.Ghost} {w : World} (hr : RestH H BP home w) (ht : TrackedG ps nm T D wr g w)
    (proven maxSize : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (do
        let f ← commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most
          wr proven maxSize buf o
        Future.await f)
      { ok := fun r w' => Kept n H BP home (fun _ => False) w w' ∧ (∀ v, r = .Ok v →
          v.toNat = Commonware.Proofs.PagedScan.scanOf wr g.f.visible proven.toNat
            maxSize.toNat) ∧ Buf.CellsOut [] w w' ∧ R3R.StepQuiet w w'
        panic := False
        crash := fun w' => Commonware.Proofs.PagedOpen.NoNewCrash w w'
        div := False } w := by
  have he : (do
      let f ← commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most
        wr proven maxSize buf o
      Future.await f) =
      commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most.closure_0
        wr proven maxSize buf o := by
    simp only [commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most,
      pure_bind, Future.await]
  rw [he]
  have hw := (Commonware.Proofs.PagedFootOps.within_recoverable_prefix_len_at_most_ro wr proven
    maxSize buf o).mono fun _ h =>
      R3R.quietEff_of_ownBlob (Commonware.Proofs.PagedFoot.ownBlob_of_readOwn h)
  exact wp_mono (R3R.wp_stepQuiet hw hr.rest.idle (scan_tracked_m hr ht proven maxSize buf o))
    (fun _ _ h => ⟨h.1.1, h.1.2.1, h.1.2.2, h.2⟩) id (fun _ h => h.1) id

/-- `truncate_tracked` for the call and await the walk makes, with the paged writer footprint
proved (`PagedLocal.pagedLocal`). A return is also quiet (`R3R.StepQuiet`): the truncation
opens no blob and has no weak effect. -/
theorem trunc_await_m [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {BP : String → Prop} {ps T D : Nat} {nm : BlobName} {wr : Wr Storage}
    {g : PagedInv.Ghost} {w : World} (hr : RestH H BP home w) (hid : ¬ H wr.blob.val.id)
    (ht : TrackedG ps nm T D wr g w) (bytes : U64) (hb : bytes.toNat ≤ T) :
    wp (do
        let f ← commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate wr bytes
        Future.await f)
      { ok := fun r w' => (truncTrackedPost n H BP home ps nm D wr bytes w).ok r w' ∧
          R3R.StepQuiet w w'
        panic := (truncTrackedPost n H BP home ps nm D wr bytes w).panic
        crash := (truncTrackedPost n H BP home ps nm D wr bytes w).crash
        div := (truncTrackedPost n H BP home ps nm D wr bytes w).div } w := by
  have he : (do
      let f ← commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate wr bytes
      Future.await f) =
      commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate.closure_0 wr
        bytes := by
    simp only [commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate, pure_bind,
      Future.await]
  rw [he]
  have hw : (commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate.closure_0 wr
      bytes).Within R3R.QuietEff :=
    (Commonware.Proofs.PagedFootOps.within_truncate_close wr ht.att.inv.shape ht.att.small
      ht.att.fits (Commonware.Proofs.PagedFootOps.tkOk_of_quiet ht.att.quiet) bytes).mono
      fun _ h => R3R.quietEff_of_ownBlob h
  exact wp_mono (R3R.wp_stepQuiet hw hr.rest.idle (truncate_tracked (n := n)
    Commonware.Proofs.PagedLocal.pagedLocal hr hid ht bytes hb)) (fun _ _ h => h) id
    (fun _ h => h.1) id

/-! ## Maps and arithmetic of the second loop -/

/-- Two ascending lists with the same members start with the same element. -/
theorem head_eq_of_mem_iff {l₁ l₂ : List U64} (h₁ : l₁.Pairwise (· < ·))
    (h₂ : l₂.Pairwise (· < ·)) (h : ∀ k, k ∈ l₁ ↔ k ∈ l₂) : l₁.head? = l₂.head? := by
  cases l₁ with
  | nil =>
    cases l₂ with
    | nil => rfl
    | cons b u => exact absurd ((h b).mpr List.mem_cons_self) List.not_mem_nil
  | cons a t =>
    cases l₂ with
    | nil => exact absurd ((h a).mp List.mem_cons_self) List.not_mem_nil
    | cons b u =>
      have ha := (h a).mp List.mem_cons_self
      have hb := (h b).mpr List.mem_cons_self
      simp only [List.head?_cons, Option.some.injEq]
      rcases List.mem_cons.mp ha with e | ha'
      · exact e
      · rcases List.mem_cons.mp hb with e | hb'
        · exact e.symm
        · have x := List.rel_of_pairwise_cons h₂ ha'
          have y := List.rel_of_pairwise_cons h₁ hb'
          exact absurd (UInt64.lt_trans x y) (UInt64.lt_irrefl b)

theorem lookup_of_mem_sorted {V : Type} :
    ∀ {l : List (U64 × V)}, (l.map Prod.fst).Pairwise (· < ·) → ∀ {x : U64 × V}, x ∈ l →
      l.lookup x.1 = some x.2
  | [], _, _, h => absurd h List.not_mem_nil
  | (a, b) :: t, hs, x, h => by
    have hs' := List.pairwise_cons.mp hs
    rcases List.mem_cons.mp h with rfl | h
    · simp [List.lookup]
    · have hlt : a < x.1 := hs'.1 x.1 (List.mem_map_of_mem h)
      have hne : (x.1 == a) = false := by
        simp only [beq_eq_false_iff_ne, ne_eq]
        intro he
        rw [he] at hlt
        exact UInt64.lt_irrefl a hlt
      simp only [List.lookup, hne]
      exact lookup_of_mem_sorted hs'.2 h

/-- After the entry of key `k` is removed from a map with ascending keys, no entry has key
`k`. -/
theorem not_mem_removeEntry {V : Type} {l : List (U64 × V)} (hs : (l.map Prod.fst).Pairwise (· < ·))
    (k : U64) {x : U64 × V} (hx : x ∈ (removeEntry k l).2) : x.1 ≠ k := by
  intro he
  have h1 := lookup_of_mem_sorted (sorted_remove k hs) hx
  rw [lookup_remove k x.1 hs] at h1
  simp [he] at h1

/-- The item aligned prefix of `r` bytes in natural numbers. -/
theorem validOf_toNat [commonware_codec.codec.FixedSize A]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) (r : U64) :
    (Recover.validOf A r).toNat = r.toNat / (chunk A).toNat * (chunk A).toNat := by
  have h := (Recover.validOf_spec hA r).2.1
  rw [Recover.itemsOf, toInt_blobOf] at h
  simp only [toInt_eq_toNat] at h
  exact_mod_cast h

/-- The bytes backed for the items below a position grow with the position. -/
theorem bk_mono {wm K k : U64} (h : wm.toNat ≤ K.toNat) : bk G lo wm k ≤ bk G lo K k := by
  unfold bk
  by_cases h1 : lo ≤ k.toNat ∧ k.toNat * G.perBlob < wm.toNat
  · have h2 : lo ≤ k.toNat ∧ k.toNat * G.perBlob < K.toNat := ⟨h1.1, by omega⟩
    simp only [h1, h2, and_self, ↓reduceIte]
    exact LawsW.Geom.bytesBelow_mono G _ h
  · simp only [h1, ↓reduceIte]
    exact Nat.zero_le _

/-- The bytes backed in a blob are whole items. -/
theorem item_dvd_bk (wm k : U64) : G.item ∣ bk G lo wm k := by
  unfold bk LawsW.Geom.bytesBelow
  split
  · exact Nat.dvd_mul_left _ _
  · exact Nat.dvd_zero _

theorem umin_max (x : U64) : umin x 18446744073709551615 = x := by
  apply u64_ext
  rw [toInt_umin]
  have h1 := x.toNat_lt
  have h2 : (18446744073709551615 : U64).toNat = 18446744073709551615 := rfl
  simp only [toInt_eq_toNat, h2]
  omega

/-- A writer the second loop does not visit now keeps what it had for the next visit. -/
theorem wrO_next {PF : U64 → Prop} {w' : World} {x : U64 × Wr Storage} {k wm fb : U64}
    {rest sus : List U64} (hxk : x.1 ≠ k)
    (h : WrO G H lo wm (x.1 ∈ k :: rest)
      (PF x.1 ∨ (x.1 ∈ sus ∧ x.1 ∉ k :: rest ∧ fb.toNat ≤ x.1.toNat)) w' x.2 x.1) :
    WrO G H lo wm (x.1 ∈ rest) (PF x.1 ∨ (x.1 ∈ sus ∧ x.1 ∉ rest ∧ fb.toNat ≤ x.1.toNat))
      w' x.2 x.1 := by
  refine h.weaken (fun h => List.mem_cons_of_mem _ h) ?_
  rintro (h | ⟨h1, h2, h3⟩)
  · exact .inl h
  · exact .inr ⟨h1, fun h => (List.mem_cons.mp h).elim hxk h2, h3⟩

/-! ## The walk -/

section walk

variable [commonware_codec.codec.FixedSize A]

set_option maxRecDepth 100000 in
set_option maxHeartbeats 1600000 in
/--
`Recovery::open` without a size bound, on its recovery path, keeps every item below the staged
watermark backed in every crash state and returns the writers and bounds of the blobs.

Premises: `OpenReadyM`: bytes on the disk of `w`, in particular every crash state
backs the items below the staged watermark from blob `lo` (`LawsW.Backed`, counted from the first
position of a blob, so the start is blob aligned or below a nonzero watermark), the legacy
partition is empty, and the checkpoint stages no clear. The paged writer footprints are
`PagedLocal.pagedLocal`.

Outcomes. Every crash state of every visited world shows the staged checkpoint entries and backs
every item below the staged watermark (`CI`). Ok: at rest, `CI`, and `OpenedM`: one writer per
blob, tracked to its backed bytes, whose pages are all valid when it is one of the two newest
blobs at or above the blob of the watermark or in `PF`; bounds from `recover_pruning_boundary` to
the size `recover_bounds` walks to. Err: at rest and `CI`. Panic: never. Crash: `CI`.
Divergence: never.
-/
theorem open_walk [LawProof.OwnerDropsRun RawBytes.callerOwners] {PF : U64 → Prop} (ctx : Storage)
    (cfg : commonware_storage.journal.contiguous.fixed.Config) (cp : Checkpoint Storage)
    {w : World} (hr : OpenReadyM (A := A) n G lo home H PF K cfg cp w) :
    wp (Recovery.«open».closure_0 (A := A) ctx cfg cp none)
      (openPostM n G lo home H PF K w.disk cfg cp) w := by
  have hu : ∀ (o : Option U64) (d : U64), core.option.Option.unwrap_or o d = pure (o.getD d) :=
    fun o d => core.option.Option.unwrap_or_eq o d
  have hfirst : ∀ a : Array U64, core.slice.Slice.first a = pure a[0]? :=
    fun a => core.slice.Slice.first_eq a
  have hp := hr.per_blob_pos
  have hi : 0 < G.item := by
    rw [hr.item]
    have := chunk_ne_zero hr.item_pos
    rw [toInt_eq_toNat] at this
    omega
  have hci0 : CI n G lo home K cp w := ⟨hr.settled, hr.backed⟩
  have h2cp : cp.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  unfold Recovery.«open».closure_0
  extract_lets bb535 bb531 c3 ttrue c4 c5 ms t8 t11 t136 tfalse t137 bb526 jp3 t169 t177 t182
    t181 bb518 t207 t208 bb511 jp8 phantom smsg smsg2 l21 l20 l19 l18 l17 l16 l15 l14 l13 l12
    l11 l10 l9 l8 l7 tmpl tmpl2 bb326 bb281 bb256 zero bb187 jp43
  simp only [hu, t8, ms, clear_target_eq (storeContract n) _ hr.valid, t11, c5, hr.no_clear,
    pure_bind]
  have h531 : ∀ (P' : World → Prop),
      (∀ w₂ w₃, P' w₂ → QuietStep home (Backed G lo) w₂ w₃ → P' w₃) →
      ∀ ret c cf ck f1 f2 f3 (Q : Post (core.result.Result (Recovery Storage A) JError)) w₁,
        RestH H (Bo home) home w₁ → P' w₁ →
        (f3 = true → ck.metadata._0.state.blobs.size = 2 ∧
          Buf.Bufs w₁ ((storeContract n).handles ck.metadata)) →
        (∀ w', RestH H (Bo home) home w' → P' w' → Q.ok ret w') →
        (∀ w', P' w' → Q.crash w') → wp (bb531 ret c cf ck f1 f2 f3) Q w₁ := by
    intro P' hP' ret c cf ck f1 f2 f3 Q w₁ hr₁ hw₁ hck hok hcr
    simp only [bb531, bb535]
    refine checkpoint_if_then ck f3 _ Q P' hP' hr₁ hck hw₁ hcr fun w₂ hr₂ h₂ => ?_
    refine drop_if_then (home_cfg (n := n) cf).quiet f2 _ Q P' hP' hr₂ h₂ hcr fun w₃ hr₃ h₃ => ?_
    refine drop_if_then (home_ctx (n := n) c).quiet f1 _ Q P' hP' hr₃ h₃ hcr fun w₄ hr₄ h₄ => ?_
    rw [wp_pure]
    exact hok w₄ hr₄ h₄
  have h518 : ∀ (P' : World → Prop),
      (∀ w₂ w₃, P' w₂ → QuietStep home (Backed G lo) w₂ w₃ → P' w₃) →
      ∀ ret c cf ck pt f1 f2 f3 (Q : Post (core.result.Result (Recovery Storage A) JError)) w₁,
        RestH H (Bo home) home w₁ → P' w₁ →
        (f3 = true → ck.metadata._0.state.blobs.size = 2 ∧
          Buf.Bufs w₁ ((storeContract n).handles ck.metadata)) →
        (∀ w', RestH H (Bo home) home w' → P' w' → Q.ok ret w') →
        (∀ w', P' w' → Q.crash w') → wp (bb518 ret c cf ck pt f1 f2 f3) Q w₁ := by
    intro P' hP' ret c cf ck pt f1 f2 f3 Q w₁ hr₁ hw₁ hck hok hcr
    simp only [bb518]
    rw [Model.partition_glue, pure_bind]
    exact h531 P' hP' ret c cf ck f1 f2 f3 Q w₁ hr₁ hw₁ hck hok hcr
  have h511 : ∀ (P' : World → Prop),
      (∀ w₂ w₃, P' w₂ → QuietStep home (Backed G lo) w₂ w₃ → P' w₃) →
      ∀ ret c cf ck pt pend f1 f2 f3 (Q : Post (core.result.Result (Recovery Storage A) JError))
        w₁, RestH H (Bo home) home w₁ → P' w₁ → WApart pend.entries w₁ →
        (f3 = true → ck.metadata._0.state.blobs.size = 2 ∧
          Buf.Bufs w₁ ((storeContract n).handles ck.metadata) ∧ CountsOut n ck pend.entries w₁) →
        (∀ w', RestH H (Bo home) home w' → P' w' → Q.ok ret w') →
        (∀ w', P' w' → Q.crash w') → wp (bb511 ret c cf ck pt pend f1 f2 f3) Q w₁ := by
    intro P' hP' ret c cf ck pt pend f1 f2 f3 Q w₁ hr₁ hw₁ hh₁ hck hok hcr
    simp only [bb511]
    refine Model.drop_then_on (quiet_pending pend (dropCells (pend.entries.map (·.2)) w₁)) _ Q P'
      hP' hr₁ ⟨hh₁, fun _ h => h⟩ hw₁ hcr fun w₂ hr₂ h₂ hc₂ => ?_
    refine h518 P' hP' ret c cf ck pt f1 f2 f3 Q w₂ hr₂ h₂ (fun h3 => ?_) hok hcr
    obtain ⟨h2, hb, ho⟩ := hck h3
    exact ⟨h2, ho.bufs_of_counts hb hc₂ fun _ h => h⟩
  have hCI : ∀ w₂ w₃, CI n G lo home K cp w₂ → QuietStep home (Backed G lo) w₂ w₃ →
      CI n G lo home K cp w₃ := fun _ _ h hq => h.quiet hq

  have hc := chunk_ne_zero hr.item_pos
  have h326 : ∀ (ctx' : Storage) (pt : Partition Storage) (pb : U64) (keys sus : List U64)
      (pend : FixedRecovery.Pending Storage) (rest₂ : List U64) (k ack valid : U64)
      (wr : Wr Storage) (g1 g2 g3 : Bool)
      (QL : Post (Recover.S2 Storage ⊕ core.result.Result (Recovery Storage A) JError))
      (w₁ : World) (g : PagedInv.Ghost) (T : Nat),
      Inv2M n G lo home H PF K w ctx' cfg cp pt pb keys sus
        (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb, pend, #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨k :: rest₂⟩, g1, g2, g3) w₁ →
      pend.entries.lookup k = some wr → k ∉ rest₂ →
      TrackedG G.ps (nmOf G k) T (bk G lo K k) wr g w₁ →
      syncedLen G.ps g = PagedInv.sizeOf wr → valid.toNat ≤ T →
      bk G lo K k ≤ valid.toNat →
      (∀ w', CI n G lo home K cp w' → QL.crash w') →
      (∀ e w', RestH H (Bo home) home w' → CI n G lo home K cp w' → QL.ok (.inr (.Err e)) w') →
      (∀ pend' w', Inv2M n G lo home H PF K w ctx' cfg cp pt pb keys sus
          (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb, pend', #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨rest₂⟩, g1, g2, g3) w' →
        QL.ok (.inl (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb,
          pend', #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨rest₂⟩, g1, g2, g3)) w') →
      wp (bb326 ctx' cfg cp none 18446744073709551615 cfg.items_per_blob.val pt pb pend #[]
        (wm0 n cp) (blobOf (wm0 n cp) cfg.items_per_blob.val) ⟨rest₂⟩ k ack wr valid g1 g2 g3)
        QL w₁ := by
    intro ctx' pt pb keys sus pend rest₂ k ack valid wr g1 g2 g3 QL w₁ g T hinv hlook hkr ht hsl
      hvT hbkv hcr herr hcont
    obtain ⟨-, -, -, -, -, -, -, -, -, -, -, hr₁, hlv₁, hd₁, hcnt₁, hroom₁, hwf, hkeys,
      ⟨done, hdone⟩, hwr, hun, hcw₁, hem₁⟩ := hinv
    simp only at hdone hwr
    have hmem : (k, wr) ∈ pend.entries := lookup_mem hlook
    have hwk := hwr (k, wr) hmem
    have hkm : k ∈ pend.entries.map Prod.fst := List.mem_map_of_mem (f := Prod.fst) hmem
    have hun' : ∀ q, q ∉ pend.entries.map Prod.fst → ∀ j f, Linked w.disk j f (nmOf G q) →
        w₁.disk.files[j]? = some f := fun q hq => hun q (by rw [← hkeys]; exact hq)
    have hci₁ : CI n G lo home K cp w₁ :=
      ci_of_keys hr pend.entries hr₁ hd₁ (fun x hx => (hwr x hx).backed) hun'
    have hoth : ∀ x ∈ pend.entries, x.1 ≠ k → ¬ x.2.blob.val.id = wr.blob.val.id :=
      fun x hx hne => WrT.apart hr.key (hwr x hx).wrT hwk.wrT hne
    have hplain : ∀ q, q ∉ pend.entries.map Prod.fst → ∀ j f, Linked w.disk j f (nmOf G q) →
        w₁.disk.files[j]? = some f ∧ ¬ j = wr.blob.val.id := fun q hq j f hl =>
      ⟨hun' q hq j f hl, plain_apart hr.key hwk.wrT (hun' q hq j f hl) hl.name
        fun he => hq (he ▸ hkm)⟩
    obtain ⟨v, hsz, -⟩ := size_m (G := G) hwk.wrT
    simp only [bb326]
    by_cases hlt : valid.lt ack = true
    · simp (disch := decide) only [hlt, ↓reduceIte, hsz, Commonware.Std.Fmt.new_display_u64,
        core.fmt.Arguments.new, Commonware.Std.Fmt.format_text1_of,
        Commonware.Std.Fmt.format_text2_of, Commonware.Std.Fmt.format_text3_of, core.hint.must_use,
        pure_bind]
      rw [wp_bind]
      exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₁ hr₁ hci₁ hcw₁.2.1.1
        (fun _ => ⟨h2cp, hcw₁.2.2.1, hcw₁.counts hr.store_bufs⟩)
        (fun w' hr' h => by simp only [Post.bind_ok, wp_pure]; exact herr _ w' hr' h) hcr
    · have hrm : (removeEntry k pend.entries).1 = some wr := by
        rw [remove_returns]
        exact hlook
      have hcwp := hcw₁.perm (removeEntry_perm hrm)
      have hout : ∀ x ∈ pend.entries, x.1 ≠ k → x ∈ (removeEntry k pend.entries).2 :=
        fun x hx hxk => mem_removeEntry_of_ne hx hxk
      simp only [hlt, Bool.false_eq_true, ↓reduceIte,
        alloc.collections.btree.map.BTreeMap.remove_eq, pure_bind, hrm, core.option.Option.expect]
      rw [wp_bind_withDrops, wp_call_await]
      refine wp_mono (trunc_await_m (n := n) hr₁ hwk.1 ht valid hvT) ?_ False.elim ?_ False.elim
      · rintro r w₂ ⟨⟨hk2, hbk2, hok2, hcells⟩, hq2⟩
        rw [Nat.min_eq_right hbkv] at hbk2
        have hd₂ := durable_kept hd₁ hk2.home.2
        simp only [Post.bind_ok]
        cases r with
        | Err e =>
          simp only [FixedRecovery.branch_err, pure_bind,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            commonware_storage.journal.Error.From_commonware_runtime_Error.from]
          have hc₂ : Buf.CellsOut (wr.blob.strong.id :: Buf.foot w₁ (PagedInv.handles wr)) w₁ w₂ :=
            hcells
          have hci₂ : CI n G lo home K cp w₂ := by
            refine ci_of_keys hr pend.entries hk2.rest hd₂ (fun x hx => ?_)
              fun q hq j f hl => hk2.others j f (hplain q hq j f hl).2 (hplain q hq j f hl).1
            by_cases hxk : x.1 = k
            · rw [hxk]
              exact hbk2
            · exact ((hwr x hx).kept_cells (hoth x hx hxk) hk2 hc₂
                (hcwp.2.1.1.outside_drop x (hout x hx hxk))).backed
          rw [wp_bind]
          have hco := hcwp.counts hr.store_bufs
          exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₂ hk2.rest hci₂ (hcwp.2.1.1.drop_head hc₂)
            (fun _ => ⟨h2cp, hco.bufs_of_counts hcwp.2.2.1 hc₂ fun c hc =>
              List.mem_flatMap.mpr ⟨wr, List.mem_cons_self, hc⟩,
              hco.drop_head hcwp.2.2.1 hcwp.2.1.1 hc₂⟩)
            (fun w' hr' h => by simp only [Post.bind_ok, wp_pure]; exact herr _ w' hr' h) hcr
        | Ok wr' =>
          obtain ⟨hc₂, hff₂⟩ := hcells
          obtain ⟨hbl, -, hsz', g', hsyn', hall', htr'⟩ := hok2 wr' rfl
          have hnone : (insertEntry k wr' (removeEntry k pend.entries).2).1 = none :=
            insertEntry_none fun x hx he => not_mem_removeEntry hwf k hx he
          simp only [FixedRecovery.branch_ok, pure_bind,
            alloc.collections.btree.map.BTreeMap.insert_eq, hnone]
          show wp (pure () >>= _) _ w₂
          rw [pure_bind, wp_pure]
          have hlv₂ := hk2.live hr₁ hlv₁ hr.home_eq hc₂ fun c hc hm =>
            OutsideW.drops (hcwp.counts hr.store_bufs) c
              (List.mem_flatMap.mpr ⟨wr, List.mem_cons_self, List.mem_cons_of_mem _ hc⟩) hm
          refine hcont _ w₂ ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hk2.rest,
            hlv₂, hd₂, (let ⟨x, hx⟩ := hcnt₁; ⟨x, hq2.cnt hx⟩),
            (fun q hq => hq2.room (hroom₁ q hq) fun j f hf hn => hk2.others j f
              (plain_apart hr.key hwk.wrT hf hn fun he => hq (by
                rw [← hkeys]; unfold keyList; rw [he]; exact hkm)) hf),
            sorted_insert _ _ (sorted_remove _ hwf),
            (Recover.keys_reinsert hwf k wr' hkm).trans hkeys, ⟨done ++ [k], by simp [← hdone]⟩,
            fun x hx => ?_, fun q hq j f hl => ?_,
            (hcwp.step_head hr.store_bufs hc₂ hff₂ hbl (htr' 0).att.inv.shape.tip.bufs).perm
              (R3Pub.insertEntry_perm k wr' _ hnone).symm,
            fun q hq => hq2.empty (hem₁ q hq) fun j f hf hn => hk2.others j f
              (plain_apart hr.key hwk.wrT hf hn fun he => hq (by
                rw [← hkeys]; unfold keyList; rw [he]; exact hkm)) hf⟩
          · rcases mem_insertEntry k wr' hx with hx | rfl
            · have hxk := not_mem_removeEntry hwf k hx
              have hx' := mem_removeEntry k hx
              exact wrO_next hxk ((hwr x hx').kept_cells (hoth x hx' hxk) hk2 hc₂
                (hcwp.2.1.1.outside_tip x hx))
            · have hdur := ht.dur
              rw [hsl] at hdur
              have hb' : bk G lo K k ≤ PagedInv.sizeOf wr' := by
                rw [hsz']
                exact Nat.le_min.mpr ⟨hbkv, Nat.le_trans hdur (Nat.min_le_right _ _)⟩
              have h2 := htr' (bk G lo K k)
              rw [Nat.min_eq_left hb'] at h2
              exact ⟨by rw [hbl]; exact hwk.1, g', h2, hsyn', fun h => absurd h hkr, fun _ => hall'⟩
          · have hq' : q ∉ pend.entries.map Prod.fst := by rw [← hkeys] at hq; exact hq
            exact hk2.others j f (hplain q hq' j f hl).2 (hplain q hq' j f hl).1
      · rintro w₂ ⟨hkc, hbkc⟩
        rw [Nat.min_eq_right hbkv] at hbkc
        refine hcr w₂ (ci_of_crash hr pend.entries hkc hd₁ (fun x hx => ?_) hplain)
        by_cases hxk : x.1 = k
        · rw [hxk]
          exact hbkc
        · exact (hwr x hx).backed_crash (hoth x hx hxk) hkc

  have h281 : ∀ (ctx' : Storage) (pt : Partition Storage) (pb : U64) (keys sus : List U64)
      (pend : FixedRecovery.Pending Storage) (rest₂ : List U64) (k ack required limit : U64)
      (wr : Wr Storage) (g1 g2 g3 : Bool)
      (QL : Post (Recover.S2 Storage ⊕ core.result.Result (Recovery Storage A) JError))
      (w₁ : World),
      Inv2M n G lo home H PF K w ctx' cfg cp pt pb keys sus
        (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb, pend, #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨k :: rest₂⟩, g1, g2, g3) w₁ →
      pend.entries.lookup k = some wr → k ∉ rest₂ →
      (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ k.toNat →
      ack.toNat ≤ bk G lo K k →
      commonware_runtime.utils.buffer.paged.writer.Writer.size wr = pure limit →
      limit.toNat = PagedInv.sizeOf wr →
      (∀ w', CI n G lo home K cp w' → QL.crash w') →
      (∀ e w', RestH H (Bo home) home w' → CI n G lo home K cp w' → QL.ok (.inr (.Err e)) w') →
      (∀ pend' w', Inv2M n G lo home H PF K w ctx' cfg cp pt pb keys sus
          (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb, pend', #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨rest₂⟩, g1, g2, g3) w' →
        QL.ok (.inl (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb,
          pend', #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨rest₂⟩, g1, g2, g3)) w') →
      wp (bb281 ctx' cfg cp none 18446744073709551615 cfg.items_per_blob.val pt pb pend #[]
        (wm0 n cp) (blobOf (wm0 n cp) cfg.items_per_blob.val) ⟨rest₂⟩ k ack wr required limit
        g1 g2 g3) QL w₁ := by
    intro ctx' pt pb keys sus pend rest₂ k ack required limit wr g1 g2 g3 QL w₁ hinv hlook hkr
      hfb hack hsz hvs hcr herr hcont
    have h := hinv
    obtain ⟨-, -, -, -, -, -, -, -, -, -, -, hr₁, hlv₁, hd₁, hcnt₁, hroom₁, hwf, hkeys,
      ⟨done, hdone⟩, hwr, hun, hcw₁, hem₁⟩ := h
    simp only at hdone hwr
    have hmem : (k, wr) ∈ pend.entries := lookup_mem hlook
    obtain ⟨hid, g, ht, hsl, hvp, -⟩ := hwr (k, wr) hmem
    have hv : ValidPrefix G.ps g.f.visible (bk G lo K k) := hvp List.mem_cons_self
    have hpw : PagedInv.psOf wr = G.ps := ht.att.ps_eq
    have hprov : Commonware.Proofs.PagedShrink.FullBelow (PagedInv.psOf wr) g.f.visible
        ack.toNat := by
      rw [hpw]
      exact fullBelow_mono (Commonware.Proofs.PagedScan.premises_of_validPrefix hv 0).1 hack
    have hts := tracked_scanned ht hsl hv hprov
    rw [← hvs] at hts
    have hci₁ : CI n G lo home K cp w₁ := ci_of_keys hr pend.entries hr₁ hd₁
      (fun x hx => (hwr x hx).backed) fun q hq => hun q (by rw [← hkeys]; exact hq)
    have hdef : core.default.Default.default (Self := commonware_runtime.ReadOptions) =
        pure ⟨0⟩ := by
      simp only [core.default.Default.default, commonware_runtime.ReadOptions.Default.default,
        pure_bind]
    simp only [bb281, hdef, pure_bind]
    rw [wp_bind_withDrops, wp_call_await]
    refine wp_mono (scan_await_m (n := n) hr₁ ht ack limit cfg.replay_buffer ⟨0⟩) ?_ False.elim
      (fun w' hn => hcr w' ⟨hn.crashSafe hci₁.1, hn.crashSafe hci₁.2⟩) False.elim
    rintro r₁ w₂ ⟨hk2, hr₂, hcs₂, hq2⟩
    have hd₂ := durable_kept hd₁ hk2.home.2
    have hcnt₂ : ∃ x : U64, w₂.WeakCounter (PagedOpen.OpenEnv.counter pt.page_cache).id x :=
      let ⟨x, hx⟩ := hcnt₁; ⟨x, hq2.cnt hx⟩
    have hroom₂ : ∀ q, q ∉ keys → Room G.ps (nmOf G q) w₂ := fun q hq =>
      hq2.room (hroom₁ q hq) fun j f hf _ => hk2.others j f (fun h => h) hf
    have hem₂ : ∀ q, q ∉ keys → Empty (nmOf G q) w₂ := fun q hq =>
      hq2.empty (hem₁ q hq) fun j f hf _ => hk2.others j f (fun h => h) hf
    have hcw₂ := hcw₁.of_cellsOut_nil hcs₂
    have hcnt : PagedInv.CountKept wr w₁ w₂ := countKept_of_cellsOut hcs₂ (hwr (k, wr) hmem).bufs
      List.not_mem_nil fun _ _ => List.not_mem_nil
    have hkt : Buf.Keeps (Buf.foot w₁ (PagedInv.handles wr)) w₁ w₂ :=
      keeps_of_cellsOut hcs₂ (hwr (k, wr) hmem).bufs fun _ _ => List.not_mem_nil
    have hwr₂ : ∀ x ∈ pend.entries, WrO G H lo K (x.1 ∈ k :: rest₂)
        (PF x.1 ∨ (x.1 ∈ sus ∧ x.1 ∉ k :: rest₂ ∧
          (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ x.1.toNat)) w₂ x.2 x.1 :=
      fun x hx => (hwr x hx).kept_nil (fun h => h) hk2 hcs₂
    have hun₂ : ∀ q, q ∉ keys → ∀ j f, Linked w.disk j f (nmOf G q) →
        w₂.disk.files[j]? = some f := fun q hq j f hl =>
      hk2.others j f (fun h => h) (hun q hq j f hl)
    have hci₂ : CI n G lo home K cp w₂ := ci_of_keys hr pend.entries hk2.rest hd₂
      (fun x hx => (hwr₂ x hx).backed) fun q hq => hun₂ q (by rw [← hkeys]; exact hq)
    simp only [Post.bind_ok]
    cases r₁ with
    | Err e =>
      simp only [FixedRecovery.branch_err, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      rw [wp_bind]
      exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₂ hk2.rest hci₂ hcw₂.2.1.1
        (fun _ => ⟨h2cp, hcw₂.2.2.1, hcw₂.counts hr.store_bufs⟩)
        (fun w' hr' h => by simp only [Post.bind_ok, wp_pure]; exact herr _ w' hr' h) hcr
    | Ok rc =>
      have hrc := hr₂ rc rfl
      have hv' : firstPos (blobOf rc (chunk A)) (chunk A) = .Ok (Recover.validOf A rc) :=
        (Recover.validOf_spec hr.item_pos rc).1
      have hvle : (Recover.validOf A rc).toNat ≤ rc.toNat := by
        rw [validOf_toNat hr.item_pos]
        exact Nat.div_mul_le_self _ _
      simp only [FixedRecovery.branch_ok, pure_bind, chunk_size_u64_eq (E := Storage) hr.item_pos,
        beq_zero_false hc, Bool.not_false, massert, ite_true, Recover.u64_div_eq _ _ hc,
        items_to_bytes_eq hr.item_pos, hv', hsz]
      have hinv₂ : Inv2M n G lo home H PF K w ctx' cfg cp pt pb keys sus
          (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb, pend, #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨k :: rest₂⟩, g1, g2, g3) w₂ :=
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hk2.rest,
          hk2.live hr₁ hlv₁ hr.home_eq hcs₂ (fun _ h => nomatch h), hd₂, hcnt₂, hroom₂, hwf, hkeys, ⟨done, hdone⟩, hwr₂,
          hun₂, hcw₂, hem₂⟩
      by_cases heq : Recover.validOf A rc = limit
      · simp only [heq, beq_self_eq_true, ↓reduceIte, wp_pure]
        have hcp : PagedInv.cpOf wr * PagedInv.psOf wr ≤ PagedInv.sizeOf wr := by
          unfold PagedInv.sizeOf
          exact Nat.le_add_right _ _
        have hfull : AllFull wr g.f.visible := by
          refine Commonware.Proofs.PagedScan.scanOf_allFull (maxSize := limit.toNat) ht.att.inv
            hprov ?_
          calc PagedInv.cpOf wr * PagedInv.psOf wr ≤ PagedInv.sizeOf wr := hcp
            _ = limit.toNat := hvs.symm
            _ ≤ rc.toNat := by rw [← heq]; exact hvle
            _ = _ := hrc
        refine hcont pend w₂ ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hk2.rest,
          hk2.live hr₁ hlv₁ hr.home_eq hcs₂ (fun _ h => nomatch h), hd₂, hcnt₂, hroom₂, hwf, hkeys,
          ⟨done ++ [k], by simp [← hdone]⟩, fun x hx => ?_, hun₂, hcw₂, hem₂⟩
        by_cases hxk : x.1 = k
        · have hx2 : x.2 = wr := by
            have h1 := lookup_of_mem_sorted hwf hx
            rw [hxk, hlook] at h1
            exact (Option.some.inj h1).symm
          obtain ⟨x1, x2⟩ := x
          simp only at hxk hx2
          subst hxk hx2
          exact ⟨hid, g, ht.kept_step (fun h => h) hk2 hkt hcnt, hsl, fun h => absurd h hkr,
            fun _ => hfull⟩
        · exact wrO_next hxk (hwr₂ x hx)
      · have hne : (Recover.validOf A rc == limit) = false := by simpa using heq
        simp only [hne, Bool.false_eq_true, ↓reduceIte, core.option.Option.is_some,
          Option.isSome_none]
        have hge := Commonware.Proofs.PagedScan.scanOf_ge_of_valid ht.att.inv (hpw ▸ hv) ack.toNat
          limit.toNat
        have hdur := ht.dur
        rw [hsl, ← hvs] at hdur
        have hbk : bk G lo K k ≤ rc.toNat := by
          rw [hrc]
          exact Nat.le_trans (Nat.le_min.mpr ⟨Nat.le_refl _, Nat.le_trans hdur
            (Nat.min_le_right _ _)⟩) hge
        have hbkv : bk G lo K k ≤ (Recover.validOf A rc).toNat := by
          rw [validOf_toNat hr.item_pos]
          have hdv : (chunk A).toNat ∣ bk G lo K k := hr.item ▸ item_dvd_bk _ _
          have hc0 : 0 < (chunk A).toNat := hr.item ▸ hr.item_lt
          exact aligned_le hc0 hdv hbk
        exact h326 ctx' pt pb keys sus pend rest₂ k ack (Recover.validOf A rc) wr g1 g2 g3 QL w₂ g
          _ hinv₂ hlook hkr (hts.kept_step (fun h => h) hk2 hkt hcnt) hsl
          (by rw [hrc] at hvle; exact hvle) hbkv
          hcr herr hcont

  have h256 : ∀ (ctx' : Storage) (pt : Partition Storage) (pb : U64) (keys sus : List U64)
      (pend : FixedRecovery.Pending Storage) (rest₂ : List U64) (k ack : U64)
      (wr : Wr Storage) (g1 g2 g3 : Bool)
      (QL : Post (Recover.S2 Storage ⊕ core.result.Result (Recovery Storage A) JError))
      (w₁ : World),
      Inv2M n G lo home H PF K w ctx' cfg cp pt pb keys sus
        (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb, pend, #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨k :: rest₂⟩, g1, g2, g3) w₁ →
      pend.entries.lookup k = some wr → k ∉ rest₂ →
      (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ k.toNat →
      ack.toNat ≤ bk G lo K k →
      (∀ w', CI n G lo home K cp w' → QL.crash w') →
      (∀ e w', RestH H (Bo home) home w' → CI n G lo home K cp w' → QL.ok (.inr (.Err e)) w') →
      (∀ pend' w', Inv2M n G lo home H PF K w ctx' cfg cp pt pb keys sus
          (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb, pend', #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨rest₂⟩, g1, g2, g3) w' →
        QL.ok (.inl (ctx', cfg, cp, none, 18446744073709551615, cfg.items_per_blob.val, pt, pb,
          pend', #[],
          wm0 n cp, blobOf (wm0 n cp) cfg.items_per_blob.val, ⟨rest₂⟩, g1, g2, g3)) w') →
      wp (bb256 ctx' cfg cp none 18446744073709551615 cfg.items_per_blob.val pt pb pend #[]
        (wm0 n cp) (blobOf (wm0 n cp) cfg.items_per_blob.val) ⟨rest₂⟩ k ack g1 g2 g3) QL w₁ := by
    intro ctx' pt pb keys sus pend rest₂ k ack wr g1 g2 g3 QL w₁ hinv hlook hkr hfb hack hcr herr
      hcont
    have h := hinv
    obtain ⟨-, -, -, -, -, -, -, -, -, -, -, hr₁, -, hd₁, -, -, -, hkeys, -, hwr, hun, hcw₁, -⟩ :=
      h
    have hmem : (k, wr) ∈ pend.entries := lookup_mem hlook
    obtain ⟨v, hsz, hvs⟩ := size_m (G := G) (hwr (k, wr) hmem).wrT
    have hci₁ : CI n G lo home K cp w₁ := ci_of_keys hr pend.entries hr₁ hd₁
      (fun x hx => (hwr x hx).backed) fun q hq => hun q (by rw [← hkeys]; exact hq)
    simp only [bb256, alloc.collections.btree.map.BTreeMap.get, lookup_u64, hlook,
      core.option.Option.expect, pure_bind, first_in_blob_eq]
    cases hfi : firstIn pb k cfg.items_per_blob.val with
    | Err e =>
      simp only [FixedRecovery.branch_err, pure_bind, FixedRecovery.from_residual_err]
      rw [wp_bind]
      exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₁ hr₁ hci₁ hcw₁.2.1.1
        (fun _ => ⟨h2cp, hcw₁.2.2.1, hcw₁.counts hr.store_bufs⟩)
        (fun w' hr' h => by simp only [Post.bind_ok, wp_pure]; exact herr _ w' hr' h) hcr
    | Ok fst =>
      simp only [FixedRecovery.branch_ok, pure_bind, saturating_sub_eq, ord_min_eq,
        core.option.Option.is_some, Option.isSome_none, Bool.false_eq_true, ↓reduceIte, hsz]
      exact h281 ctx' pt pb keys sus pend rest₂ k ack _ v wr g1 g2 g3 QL w₁ hinv hlook hkr hfb
        hack hsz hvs hcr herr hcont
  simp only [M.onDrops_pure_bind, wp_onDrops, wp_withDrops_bind, M.onDrop_pure_bind, wp_onDrop,
    wp_withDrop_bind, core.num.nonzero.NonZero.get, t169,
    c4, t181, t182, t177, t136, c3, core.ops.deref.Deref.deref, Partition.select, pure_bind]
  rw [wp_bind]
  refine wp_mono (select_m n (Backed G lo) (fun h => h rfl) ctx cfg.partition hr.rest hr.legacy
    (hr.part ▸ hr.hpart) hr.legacy_empty) ?_ False.elim (fun w' hq => hci0.quiet hq) False.elim
  rintro r₁ w₁ ⟨hr₁, hs₁, hd₁, hc₁, hn₁⟩
  have hci₁ : CI n G lo home K cp w₁ := hci0.quiet hs₁.quiet
  have hck₁ : cp.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w₁ ((storeContract n).handles cp.metadata) :=
    ⟨h2cp, live_bufs (hs₁.1.liveRest hr.live hr.home_eq hr.rest.rest hr₁.rest
      (Buf.keeps_of_cells hc₁.1)).1⟩
  simp only [Post.bind_ok]
  cases r₁ with
  | Err e =>
    simp only [FixedRecovery.branch_err, pure_bind, jp43, FixedRecovery.from_residual_err]
    exact h531 _ hCI _ _ _ _ _ _ _ _ w₁ hr₁ hci₁ (fun _ => hck₁)
      (fun w' hr' h => ⟨hr', h, fun r he => nomatch he⟩) fun w' h => h
  | Ok sel =>
    obtain ⟨part, names⟩ := sel
    obtain ⟨hpart, hnames⟩ := hn₁ part names rfl
    subst hpart
    have hpartG : blobsName cfg.partition = G.part := hr.part.symm
    have hnsz : names.size < 2 ^ 59 := by
      rw [← Array.length_toList, hnames.length_eq, hpartG]
      exact Nat.lt_trans hr.names (by decide)
    obtain ⟨ctx', hctx'⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "blobs" = pure ctx' :=
      ⟨ctx, R3Pub.child_blobs ctx⟩
    have hcache' : core.clone.Clone.clone cfg.page_cache = pure cfg.page_cache := rfl
    simp only [FixedRecovery.branch_ok, pure_bind, hctx', t207, c4, hcache', Partition.new, t208]
    rw [wp_bind]
    refine wp_mono (indices_m names hnsz w₁) ?_ False.elim (fun _ => False.elim) False.elim
    rintro ri w₂ ⟨hw₂, hri⟩
    subst w₂
    simp only [Post.bind_ok]
    cases ri with
    | Err e =>
      simp only [FixedRecovery.branch_err, pure_bind, FixedRecovery.from_residual_err]
      exact h518 _ hCI _ _ _ _ _ _ _ _ _ w₁ hr₁ hci₁ (fun _ => hck₁)
        (fun w' hr' h => ⟨hr', h, fun r he => nomatch he⟩) fun w' h => h
    | Ok idx =>
      have hidx := hri idx rfl
      have hidx_of_linked : names.toList.Perm (w.disk.names (blobsName cfg.partition)) →
          ∀ {k : U64} {j : Nat} {f : File}, Linked w.disk j f (nmOf G k) → k ∈ idx.toList := by
        intro h k j f hl
        have hnm : blobKey k ∈ w.disk.names G.part := by
          have hn := hl.name
          rw [nmOf, hr.key] at hn
          exact name_mem_names hl.file hn
        rw [← hpartG] at hnm
        exact hidx.2.1.mem_iff.mpr
          (List.mem_map.mpr ⟨blobKey k, h.mem_iff.mpr hnm, nameIndex_blobKey k⟩)
      have hsorted : idx.toList.Pairwise (· < ·) :=
        indices_sorted (hnames.nodup_iff.mpr (names_nodup hr.rest.wf.names _)) hidx.1 hidx.2.1
          hidx.2.2
      have hipb : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
        rw [toInt_eq_toNat, ← hr.per_blob]
        omega
      obtain ⟨rpb, hrpb, hspec⟩ := recover_pruning_boundary_spec (E := Storage) (A := A)
        (hintOf (st0 n cp)) idx[0]? cfg.items_per_blob.val hipb
      simp only [FixedRecovery.branch_ok, pure_bind, boundary_hint_eq (storeContract n) _ hr.valid,
        hfirst, option_copied_eq, hrpb]
      cases rpb with
      | Err e =>
        simp only [FixedRecovery.branch_err, pure_bind, FixedRecovery.from_residual_err]
        exact h518 _ hCI _ _ _ _ _ _ _ _ _ w₁ hr₁ hci₁ (fun _ => hck₁)
          (fun w' hr' h => ⟨hr', h, fun r he => nomatch he⟩) fun w' h => h
      | Ok pb =>
        simp only [FixedRecovery.branch_ok, pure_bind]
        generalize hpt : Partition.mk ctx' (blobsName cfg.partition) cfg.page_cache
          cfg.write_buffer = pt
        have hname : pt.name = G.part := by rw [← hpt, hpartG]
        have hnlt : ¬ ((none : Option U64).getD 18446744073709551615).lt pb = true := by
          intro h
          have := (RInt.lt_iff _ _).mp h
          have h2 := pb.toNat_lt
          have h3 : (18446744073709551615 : U64).toNat = 18446744073709551615 := rfl
          simp only [Option.getD_none, toInt_eq_toNat, h3] at this
          omega
        simp only [hnlt, Bool.false_eq_true, ↓reduceIte, new_eq, alloc.vec.Vec_Global.new,
          vec_into_iter, pure_bind]
        have hptc : pt.page_cache = cfg.page_cache := by rw [← hpt]
        have hptw : pt.write_buffer = cfg.write_buffer := by rw [← hpt]
        have hps : (PagedBuild.WriterEnv.pageSizeOf pt.page_cache).val.toNat = G.ps := by
          rw [hptc]; exact hr.page
        have hnmk : ∀ k : U64, (⟨pt.name, Commonware.Std.beBytes 8 k.toNat⟩ : BlobName) =
            nmOf G k := by
          intro k
          rw [hname, nmOf, hr.key]
          rfl
        have hplain_rest : ∀ (w' : World) (k : U64) (j : Nat) (f : File),
            RestH H (Bo home) home w' → Linked w.disk j f (nmOf G k) →
            w'.disk.files[j]? = some f → 0 < bk G lo K k →
            CrashSafe (BlobBacked G.ps (nmOf G k) (bk G lo K k)) w' :=
          fun w' k j f hr' hl hf hpos => plain_backed hr hl hpos
            (Linked.crashSafe hr'.rest.idle ⟨hf, hl.name, hl.settled, hl.committed⟩)
        have hplain_crash : ∀ (w₁ w₂ : World) (X : Nat → Prop) (k : U64) (j : Nat) (f : File),
            Linked w.disk j f (nmOf G k) → w₁.disk.files[j]? = some f → ¬ X j →
            KeptCrash n home X w₁ w₂ → 0 < bk G lo K k →
            CrashSafe (BlobBacked G.ps (nmOf G k) (bk G lo K k)) w₂ :=
          fun w₁ w₂ X k j f hl hf hX hk hpos => plain_backed hr hl hpos
            (hk.others j f _ hX ⟨hf, hl.name, hl.settled, hl.committed⟩)
        have hci_of : ∀ (w' : World) (l : List (U64 × Wr Storage)) (V C : U64 → Prop),
            RestH H (Bo home) home w' →
            CrashSafe (fun d => R3Pub.dur n home d = st0 n cp ∧ Opens home.partition d) w' →
            (∀ x ∈ l, WrO G H lo K (V x.1) (C x.1) w' x.2 x.1) →
            (∀ k, k ∉ l.map Prod.fst → ∀ j f, Linked w.disk j f (nmOf G k) →
              w'.disk.files[j]? = some f) → CI n G lo home K cp w' := by
          intro w' l V C hr' hd' hw hu
          refine ci_of_blobs hp hi hd' fun k hpos => ?_
          by_cases hk : k ∈ l.map Prod.fst
          · obtain ⟨x, hx, hxk⟩ := List.mem_map.mp hk
            subst hxk
            exact (hw x hx).backed
          · obtain ⟨j, f, hl⟩ := hr.present k hpos
            exact hplain_rest w' k j f hr' hl (hu k hk j f hl) hpos
        refine wp_rustLoop_variant
          (Inv := Inv1M n G lo home H PF K w ctx' cfg cp pt pb idx.toList)
          (measure := fun s _ => s.2.2.2.2.2.2.2.2.2.2.1.rest.length) ?_ ?_
        · rintro ⟨c, cf, ck, mx, cl, nn, p, b, pend, disc, it, f1, f2, f3⟩ w₂ hinv
          obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hr₂, hlv₂, hd₂, hcnt₂, hroom₂, hwf,
            hwr, hun, hrest, hlist, hcomp, hsort, hcw₂, hem₂⟩ := hinv
          obtain ⟨rest⟩ := it
          simp only at hrest hsort hcomp
          have hci₂ : CI n G lo home K cp w₂ :=
            hci_of w₂ pend.entries (fun _ => True) PF hr₂ hd₂ hwr hun
          cases rest with
          | nil =>
            simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind,
              watermark_eq (storeContract n) _ hr.valid, ord_min_eq,
              position_to_blob_eq _ _ hipb, keys_eq, rev_eq, take_eq,
              Commonware.Std.IterLaws.copied_eq]
            rw [wp_bind]
            refine wp_collect_vec
              (pureNext_copied (pureNext_take (pureNext_rev pureNextBack_keys))) _ ?_
            simp only [Post.bind_ok]
            rw [wp_bind]
            generalize hQ₂ : Post.bind _ _ = Q₂
            have hcr₂ : ∀ w', CI n G lo home K cp w' → Q₂.crash w' := by
              subst hQ₂
              exact fun w' h => h
            have herr₂ : ∀ e w', RestH H (Bo home) home w' → CI n G lo home K cp w' →
                Q₂.ok (.Err e) w' := by
              subst hQ₂
              intro e w' hr' h
              simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
              exact ⟨hr', h, fun r he => nomatch he⟩
            have hok₂ : ∀ rec w', RestH H (Bo home) home w' → CI n G lo home K cp w' →
                OpenedM n G lo home H PF K w.disk cfg cp rec w' → Q₂.ok (.Ok rec) w' := by
              subst hQ₂
              intro rec w' hr' h ho
              simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
              exact ⟨hr', h, fun r he => by cases he; exact ho⟩
            clear hQ₂
            have hfl : umin ((wmOf (st0 n cp)).getD 0) 18446744073709551615 = wm0 n cp := by
              show umin (wm0 n cp) _ = _
              apply u64_ext
              rw [toInt_umin]
              have h1 := (wm0 n cp).toNat_lt
              have h2 : (18446744073709551615 : U64).toNat = 18446744073709551615 := rfl
              simp only [toInt_eq_toNat, h2]
              omega
            simp only [hfl]
            refine wp_rustLoop_variant
              (Inv := Inv2M n G lo home H PF K w ctx' cfg cp pt pb (keyList pend)
                ((keyList pend).reverse.take 2))
              (measure := fun s _ => s.2.2.2.2.2.2.2.2.2.2.2.2.1.rest.length) ?_ ?_
            · rintro ⟨c, cf, ck, mx, cl, nn, p, b, pend₂, dc, fl, fbl, it, g1, g2, g3⟩ w₃ hinv
              have hinv0 := hinv
              obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hr₃, hlv₃, hd₃,
                hcnt₃, hroom₃, hwf₂, hkeys, ⟨done, hdone⟩, hwr₃, hun₃, hcw₃, hem₃⟩ := hinv
              obtain ⟨rest₂⟩ := it
              simp only at hdone hwr₃
              have hun₃' : ∀ k, k ∉ pend₂.entries.map Prod.fst → ∀ j f,
                  Linked w.disk j f (nmOf G k) → w₃.disk.files[j]? = some f :=
                fun k hk => hun₃ k (by rw [← hkeys]; exact hk)
              have hci₃ := hci_of w₃ pend₂.entries (· ∈ rest₂)
                (fun q => PF q ∨ (q ∈ (keyList pend).reverse.take 2 ∧ q ∉ rest₂ ∧
                  (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ q.toNat)) hr₃ hd₃ hwr₃ hun₃'
              cases rest₂ with
              | nil =>
                have hsz : SizedIn pend₂ szM := fun b wr hl => by
                  obtain ⟨v, hv, hvs⟩ := size_m (G := G) (hwr₃ _ (lookup_mem hl)).wrT
                  rw [hv]
                  congr 1
                  unfold szM
                  rw [← hvs]
                  simp
                simp only [watermark_eq (storeContract n) _ hr.valid, Recover.opt_map_min,
                  pure_bind]
                rw [wp_bind]
                have hcap : RInt.toInt pb ≤ RInt.toInt (18446744073709551615 : U64) := by
                  have h1 := pb.toNat_lt
                  have h2 : (18446744073709551615 : U64).toNat = 18446744073709551615 := rfl
                  simp only [toInt_eq_toNat, h2]
                  omega
                refine wp_mono (wp_and
                  (open_selection_sound hr.item_pos pend₂ hsz cfg.items_per_blob.val pb _ hipb
                    hcap (wmOf (st0 n cp)) w₃)
                  (recover_bounds_sound_on hr.item_pos pend₂ hsz cfg.items_per_blob.val pb hipb
                    ((wmOf (st0 n cp)).map fun x => umin x 18446744073709551615) w₃)) ?_
                  (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
                rintro rb w₄ ⟨⟨rfl, hsel⟩, -, hsound⟩
                simp only [Post.bind_ok]
                cases rb with
                | Err e =>
                  simp only [FixedRecovery.branch_err, pure_bind, FixedRecovery.from_residual_err,
                    jp8]
                  rw [wp_bind]
                  exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₄ hr₃ hci₃ hcw₃.2.1.1
                    (fun _ => ⟨h2cp, hcw₃.2.2.1, hcw₃.counts hr.store_bufs⟩)
                    (fun w' hr' h => by
                      simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
                      exact herr₂ _ w' hr' h) hcr₂
                | Ok bnd =>
                  obtain ⟨h1, -, h3, h4⟩ := hsel bnd rfl
                  obtain ⟨-, -, gap, hwalk⟩ := hsound bnd rfl
                  have hold : idx[0]? = oldestOf pend₂ := by
                    have h0 : idx[0]? = idx.toList.head? := by
                      rcases idx with ⟨l⟩
                      cases l <;> rfl
                    rw [h0]
                    refine head_eq_of_mem_iff hsorted hwf₂ fun k => ?_
                    rw [hcomp k, hkeys]
                    exact ⟨fun h => h.elim id (fun h => absurd h List.not_mem_nil), .inl⟩
                  simp only [umin_max] at h1 h3 h4
                  simp only [FixedRecovery.branch_ok, pure_bind, core.option.Option.is_some,
                    Option.isSome_none, bb535, jp8, wp_pure, Post.loop_ok_inr, umin_max]
                  refine hok₂ _ w₄ hr₃ hci₃ ?_
                  refine ⟨rfl, rfl, rfl, rfl, hname, hptc, hlv₃, hwf₂,
                    fun x hx => (hwr₃ x hx).weaken False.elim ?_, hold ▸ hspec, ⟨gap, hwalk⟩, h1,
                    h3, fun x hx => (h4 x hx).1, fun x hx => hlist x.1 ?_, ?_, hcw₃.2.1.1,
                    hcw₃.2.2.1, hcw₃.outside hr.store_bufs, hptw, fun q hq => hroom₃ q fun hqk => by
                      rw [← hkeys] at hqk
                      obtain ⟨x, hx, hxq⟩ := List.mem_map.mp hqk
                      exact hq x hx hxq, fun q hq => hem₃ q fun hqk => by
                      rw [← hkeys] at hqk
                      obtain ⟨x, hx, hxq⟩ := List.mem_map.mp hqk
                      exact hq x hx hxq, hcnt₃⟩
                  rotate_left
                  · rw [← hkeys]
                    exact List.mem_map_of_mem hx
                  · intro k j f hl
                    rcases (hcomp k).mp (hidx_of_linked hnames hl) with h | h
                    · rw [← hkeys] at h
                      obtain ⟨x, hx, hxk⟩ := List.mem_map.mp h
                      exact ⟨x, hx, hxk⟩
                    · cases h
                  rintro (h | ⟨h1, h2⟩)
                  · exact .inl h
                  · refine .inr ⟨?_, List.not_mem_nil, h2⟩
                    rw [susOf, hkeys] at h1
                    exact h1
              | cons k rest₂ =>
                have hnd0 : (keyList pend).Nodup :=
                  hwf.imp fun {a b} (h : a < b) (he : a = b) => by
                    subst he
                    exact UInt64.lt_irrefl a h
                have hnd : (done ++ k :: rest₂).Nodup := by
                  rw [hdone]
                  exact ((List.reverse_perm _).nodup_iff.mpr hnd0).sublist (List.take_sublist _ _)
                have hkr : k ∉ rest₂ := (List.nodup_cons.mp (List.nodup_append.mp hnd).2.1).1
                have hksus : k ∈ (keyList pend).reverse.take 2 := by
                  rw [← hdone]
                  exact List.mem_append_right _ List.mem_cons_self
                have hkmem : k ∈ keyList pend₂ := by
                  rw [hkeys]
                  exact List.mem_reverse.mp (List.mem_of_mem_take hksus)
                obtain ⟨wr, hlook⟩ := Option.isSome_iff_exists.mp
                  ((lookup_isSome_iff pend₂ k).mpr hkmem)
                simp only
                by_cases hlt : k.lt (blobOf (wm0 n cp) cfg.items_per_blob.val) = true
                · simp only [hlt, ↓reduceIte, wp_pure, Post.loop_ok_inl]
                  have hlt' : k.toNat < (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat := by
                    have := (RInt.lt_iff _ _).mp hlt
                    simpa [toInt_eq_toNat] using this
                  refine ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hr₃, hlv₃, hd₃,
                    hcnt₃, hroom₃, hwf₂, hkeys, ⟨done ++ [k], by simp [← hdone]⟩,
                    fun x hx => (hwr₃ x hx).weaken (fun h => List.mem_cons_of_mem _ h) ?_, hun₃,
                    hcw₃, hem₃⟩, by simp⟩
                  rintro (h | ⟨h1, h2, h3⟩)
                  · exact .inl h
                  · by_cases hxk : x.1 = k
                    · rw [hxk] at h3
                      omega
                    · exact .inr ⟨h1, fun h => (List.mem_cons.mp h).elim hxk h2, h3⟩
                · have hfb : (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ k.toNat := by
                    refine Nat.le_of_not_lt fun h => hlt ((RInt.lt_iff _ _).mpr ?_)
                    simp only [toInt_eq_toNat]
                    exact_mod_cast h
                  by_cases heq : (k == blobOf (wm0 n cp) cfg.items_per_blob.val) = true
                  · have hkf : k = blobOf (wm0 n cp) cfg.items_per_blob.val := by simpa using heq
                    simp only [hlt, heq, Bool.false_eq_true, ↓reduceIte, first_in_blob_eq]
                    cases hfi : firstIn pb k cfg.items_per_blob.val with
                    | Err e =>
                      simp only [FixedRecovery.branch_err, pure_bind,
                        FixedRecovery.from_residual_err]
                      rw [wp_bind]
                      exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₃ hr₃ hci₃ hcw₃.2.1.1
                        (fun _ => ⟨h2cp, hcw₃.2.2.1, hcw₃.counts hr.store_bufs⟩)
                        (fun w' hr' h => by
                          simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
                          exact herr₂ _ w' hr' h) hcr₂
                    | Ok fst =>
                      simp only [FixedRecovery.branch_ok, pure_bind, saturating_sub_eq,
                        items_to_bytes_eq hr.item_pos]
                      cases hack : firstPos (ssub (wm0 n cp) fst) (chunk A) with
                      | Err e =>
                        simp only [FixedRecovery.branch_err, pure_bind,
                          FixedRecovery.from_residual_err]
                        rw [wp_bind]
                        exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₃ hr₃ hci₃ hcw₃.2.1.1
                          (fun _ => ⟨h2cp, hcw₃.2.2.1, hcw₃.counts hr.store_bufs⟩)
                          (fun w' hr' h => by
                            simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
                            exact herr₂ _ w' hr' h) hcr₂
                      | Ok ack =>
                        simp only [FixedRecovery.branch_ok, pure_bind]
                        exact h256 ctx' pt pb _ _ pend₂ rest₂ k ack wr g1 g2 g3 _ w₃ hinv0 hlook hkr
                          hfb (Nat.le_trans (ack_le_bk hr.per_blob hp hr.item hkf hr.lo_wm hfi hack)
                            (bk_mono hr.wm_le)) hcr₂
                          (fun e w' hr' h => by
                            simp only [Post.loop_ok_inr]
                            exact herr₂ e w' hr' h)
                          fun pend' w' h => by
                            simp only [Post.loop_ok_inl]
                            exact ⟨h, by simp⟩
                  · simp only [hlt, heq, Bool.false_eq_true, ↓reduceIte]
                    exact h256 ctx' pt pb _ _ pend₂ rest₂ k 0 wr g1 g2 g3 _ w₃ hinv0 hlook hkr hfb
                      (by simp) hcr₂
                      (fun e w' hr' h => by
                        simp only [Post.loop_ok_inr]
                        exact herr₂ e w' hr' h)
                      fun pend' w' h => by
                        simp only [Post.loop_ok_inl]
                        exact ⟨h, by simp⟩
            · refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hr₂, hlv₂, hd₂, hcnt₂,
                hroom₂, hwf, rfl, ⟨[], rfl⟩, fun x hx => (hwr x hx).weaken (fun _ => trivial) ?_,
                ?_, hcw₂, fun q hq => hem₂ q fun hqi => by
                  rcases (hcomp q).mp hqi with h | h
                  · exact hq h
                  · cases h⟩
              · rintro (h | ⟨h1, h2, -⟩)
                · exact h
                · exact absurd h1 h2
              · intro k hk j f hl
                exact hun k hk j f hl
          | cons k rest =>
            obtain ⟨⟨j0, f0, hl0⟩, hlt0⟩ := hrest k List.mem_cons_self
            have hk0 : k ∉ keyList pend := fun h => by
              have := hlt0 k h
              exact absurd this (UInt64.lt_irrefl k)
            simp only [core.iter.traits.iterator.Iterator.next, List.head?, List.tail,
              pure_bind, first_in_blob_eq]
            cases hfi : firstIn pb k cfg.items_per_blob.val with
            | Err e =>
              simp only [FixedRecovery.branch_err, pure_bind, FixedRecovery.from_residual_err]
              rw [wp_bind]
              exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₂ hr₂ hci₂ hcw₂.2.1.1
                (fun _ => ⟨h2cp, hcw₂.2.2.1, hcw₂.counts hr.store_bufs⟩)
                (fun w' hr' h => by
                  simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
                  exact ⟨hr', h, fun r he => nomatch he⟩) fun w' h => h
            | Ok first =>
              simp only [FixedRecovery.branch_ok, pure_bind, core.option.Option.is_some,
                Option.isSome_none, Bool.false_eq_true, ↓reduceIte, bb187,
                Partition.open_recovery]
              obtain ⟨x0, hcnt⟩ := hcnt₂
              have hf0 := hun k hk0 j0 f0 hl0
              have hroom : Room (PagedBuild.WriterEnv.pageSizeOf pt.page_cache).val.toNat
                  ⟨pt.name, Commonware.Std.beBytes 8 k.toNat⟩ w₂ := by
                rw [hps, hnmk]
                refine ⟨(hr.room k).1, fun j f hf hn c hc => ?_⟩
                have hj := hr₂.wf.names j j0 f f0 _ hf hf0 hn hl0.name
                subst hj
                rw [hf0] at hf
                cases hf
                exact (hr.room k).2 j f0 hl0.file hl0.name c hc
              have hbk_k : 0 < bk G lo K k → CrashSafe (BlobBacked
                  (PagedBuild.WriterEnv.pageSizeOf pt.page_cache).val.toNat
                  ⟨pt.name, Commonware.Std.beBytes 8 k.toNat⟩ (bk G lo K k)) w₂ := by
                intro hpos
                rw [hps, hnmk]
                exact hplain_rest w₂ k j0 f0 hr₂ hl0 hf0 hpos
              have huntw : ∀ x ∈ pend.entries, ¬ (Request.open pt.name
                  (Commonware.Std.beBytes 8 k.toNat) 0 0).touches w₂.disk x.2.blob.val.id := by
                intro x hx
                obtain ⟨hid, g, ht, -⟩ := hwr x hx
                rw [hname]
                exact WrT.untouched_open hr.key ⟨hid, g, ht⟩
                  (fun h => hk0 (by unfold keyList; rw [← h]; exact List.mem_map_of_mem hx)) 0 0
              have huntp : ∀ q, q ∉ keyList pend → q ≠ k → ∀ j f, Linked w.disk j f (nmOf G q) →
                  ¬ (Request.open pt.name (Commonware.Std.beBytes 8 k.toNat) 0 0).touches
                    w₂.disk j := by
                intro q hq hqk j f hl
                refine not_touched_open_linked ⟨hun q hq j f hl, hl.name, hl.settled,
                  hl.committed⟩ fun he => hqk ?_
                rw [hnmk] at he
                exact blobKey_inj (by
                  have := congrArg BlobName.name he
                  simp only [hr.key] at this
                  exact this)
              have hbk_q : ∀ q, q ≠ k → 0 < bk G lo K q → ∀ w₃,
                  ((∀ x ∈ pend.entries, WrO G H lo K True (PF x.1) w₃ x.2 x.1) ∧
                    (∀ q, q ∉ keyList pend → q ≠ k → ∀ j f, Linked w.disk j f (nmOf G q) →
                      w₃.disk.files[j]? = some f) ∧ RestH H (Bo home) home w₃) ∨
                  KeptCrash n home ((Request.open pt.name (Commonware.Std.beBytes 8 k.toNat) 0
                    0).touches w₂.disk) w₂ w₃ →
                  CrashSafe (BlobBacked G.ps (nmOf G q) (bk G lo K q)) w₃ := by
                intro q hqk hpos w₃ hc
                by_cases hq : q ∈ keyList pend
                · obtain ⟨x, hx, hxq⟩ := List.mem_map.mp hq
                  subst hxq
                  rcases hc with ⟨hw₃, -, -⟩ | hc
                  · exact (hw₃ x hx).backed
                  · exact (hwr x hx).backed_crash (huntw x hx) hc
                · obtain ⟨j, f, hl⟩ := hr.present q hpos
                  rcases hc with ⟨-, hu₃, hr₃⟩ | hc
                  · exact hplain_rest w₃ q j f hr₃ hl (hu₃ q hq hqk j f hl) hpos
                  · exact hplain_crash w₂ w₃ _ q j f hl (hun q hq j f hl)
                      (huntp q hq hqk j f hl) hc hpos
              rw [wp_withDrops_bind, wp_bind]
              refine wp_mono (wp_noNewName (within_open_recovery pt k)
                (noOpen_of_idle hr₂.rest.idle) (open_recovery_m (n := n) (fun h => h rfl) pt
                (by rw [hname]; exact hr.hpart) k hr₂ (by rw [hptc]; exact hr.page_pos)
                (by rw [hptw, hps]; exact hr.cap) hroom hcnt)) ?_ False.elim ?_ False.elim
              · rintro r w₃ ⟨⟨hk3, hbk3, hok3, hcells⟩, hnn3⟩
                have hd₃ := durable_kept hd₂ hk3.home.2
                have hw₃ : ∀ x ∈ pend.entries, WrO G H lo K True (PF x.1) w₃ x.2 x.1 :=
                  fun x hx => (hwr x hx).kept_nil (huntw x hx) hk3 hcells.1
                have hu₃ : ∀ q, q ∉ keyList pend → q ≠ k → ∀ j f, Linked w.disk j f (nmOf G q) →
                    w₃.disk.files[j]? = some f :=
                  fun q hq hqk j f hl => hk3.others j f (huntp q hq hqk j f hl) (hun q hq j f hl)
                have hbkk₃ : 0 < bk G lo K k →
                    CrashSafe (BlobBacked G.ps (nmOf G k) (bk G lo K k)) w₃ := by
                  intro hpos
                  have h := hbk3 _ hpos (hbk_k hpos)
                  rw [hps, hnmk] at h
                  exact h
                simp only [Post.bind_ok]
                cases r with
                | Err e =>
                  simp only [FixedRecovery.branch_err, pure_bind,
                    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
                  have hci₃ : CI n G lo home K cp w₃ := ci_of_blobs hp hi hd₃ fun q hpos => by
                    by_cases hqk : q = k
                    · subst hqk; exact hbkk₃ hpos
                    · exact hbk_q q hqk hpos w₃ (.inl ⟨hw₃, hu₃, hk3.rest⟩)
                  have hcw₃ := hcw₂.of_cellsOut_nil hcells.1
                  rw [wp_bind]
                  exact h511 _ hCI _ _ _ _ _ _ _ _ _ _ w₃ hk3.rest hci₃ hcw₃.2.1.1
                    (fun _ => ⟨h2cp, hcw₃.2.2.1, hcw₃.counts hr.store_bufs⟩)
                    (fun w' hr' h => by
                      simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
                      exact ⟨hr', h, fun r he => nomatch he⟩) fun w' h => h
                | Ok wr =>
                  obtain ⟨hid, -, hcnt', g, fd, hat, hsl, hvis, hall, hdur, hvp⟩ := hok3 wr rfl
                  have hat' : AttachedG G.ps (nmOf G k) wr g w₃ := by
                    rw [← hps, ← hnmk]
                    exact hat
                  obtain ⟨hlt₃, hff₃⟩ := hcells.2 wr rfl
                  have hcw₃ := hcw₂.cons_open (q := k) hcells.1 hlt₃ hff₃ hat'.inv.alive
                    hat'.inv.shape.tip.bufs hat'.inv.out
                  have hnew : WrO G H lo K True (PF k) w₃ wr k := by
                    refine wrO_opened hid hat' hsl hvis hall (fun hpos => ?_) (fun hpf => ?_)
                    · rw [← hat'.ps_eq]
                      exact hvp _ hpos (hbk_k hpos)
                    · rcases hdur with h | ⟨j', f', hf', hn', hc'⟩
                      · rw [h]
                        exact prefixFull_empty _
                      · rw [hnmk] at hn'
                        have hj := hr₂.wf.names j' j0 f' f0 _ hf' hf0 hn' hl0.name
                        subst hj
                        rw [hf0] at hf'
                        cases hf'
                        exact hr.pf k hpf j' f0 hl0 fd.durable hc'
                  have hnone := insertEntry_none (k := k) (v := wr) (l := pend.entries)
                    fun x hx he => hk0 (by unfold keyList; rw [← he]; exact List.mem_map_of_mem hx)
                  simp only [FixedRecovery.branch_ok, pure_bind,
                    alloc.collections.btree.map.BTreeMap.insert_eq, hnone]
                  show wp (pure () >>= _) _ w₃
                  rw [pure_bind, wp_pure, Post.loop_ok_inl]
                  have hmem : ∀ x ∈ (insertEntry k wr pend.entries).2, x ∈ pend.entries ∨
                      x = (k, wr) := fun x hx => mem_insertEntry k wr hx
                  have hkeys : ∀ q, q ∈ keyList (⟨(insertEntry k wr pend.entries).2⟩ :
                      FixedRecovery.Pending Storage) → q ∈ keyList pend ∨ q = k := by
                    intro q hq
                    obtain ⟨x, hx, hxq⟩ := List.mem_map.mp hq
                    rcases hmem x hx with h | h
                    · exact .inl (hxq ▸ List.mem_map_of_mem h)
                    · exact .inr (by rw [← hxq, h])
                  have hsort' := List.pairwise_cons.mp hsort
                  refine ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hk3.rest,
                    hk3.live hr₂ hlv₂ hr.home_eq hcells.1 (fun _ h => nomatch h), hd₃, ⟨_, hcnt'⟩, fun q hq => ?_,
                    sorted_insert k wr hwf,
                    fun x hx => ?_, fun q hq j f hl => ?_, fun k' hk' => ?_, fun q hq => ?_,
                    ?_, hsort'.2, hcw₃.perm (R3Pub.insertEntry_perm k wr _ hnone).symm,
                    fun q hq => ?_⟩, by simp⟩
                  · have hqk : q ≠ k := fun he => hq (by
                      unfold keyList
                      rw [he]
                      exact List.mem_map_of_mem (mem_insertEntry_self k wr pend.entries))
                    have hq' : q ∉ keyList pend := fun h => hq (by
                      obtain ⟨x, hx, hxq⟩ := List.mem_map.mp h
                      unfold keyList
                      rw [← hxq]
                      exact List.mem_map_of_mem (mem_insertEntry_of_ne hx (by rw [hxq]; exact hqk)))
                    have hne : nmOf G q ≠ ⟨pt.name, Commonware.Std.beBytes 8 k.toNat⟩ := by
                      rw [hnmk]
                      intro he
                      exact hqk (blobKey_inj (by
                        have := congrArg BlobName.name he
                        simp only [hr.key] at this
                        exact this))
                    exact R3R.Room.keep (hroom₂ q hq') hnn3 hne fun j f hf hn =>
                      hk3.others j f (not_touched_open_named hf hn hne) hf
                  · rcases hmem x hx with h | h
                    · exact hw₃ x h
                    · subst h
                      exact hnew
                  · have hqk : q ≠ k := fun he => hq (by
                      unfold keyList
                      rw [he]
                      exact List.mem_map_of_mem (mem_insertEntry_self k wr pend.entries))
                    have hq' : q ∉ keyList pend := fun h => hq (by
                      obtain ⟨x, hx, hxq⟩ := List.mem_map.mp h
                      unfold keyList
                      rw [← hxq]
                      exact List.mem_map_of_mem (mem_insertEntry_of_ne hx (by rw [hxq]; exact hqk)))
                    exact hu₃ q hq' hqk j f hl
                  · refine ⟨(hrest k' (List.mem_cons_of_mem _ hk')).1, fun q hq => ?_⟩
                    rcases hkeys q hq with h | h
                    · exact (hrest k' (List.mem_cons_of_mem _ hk')).2 q h
                    · rw [h]
                      exact hsort'.1 k' hk'
                  · rcases hkeys q hq with h | h
                    · exact hlist q h
                    · rw [h]
                      exact ⟨j0, f0, hl0⟩
                  · have hins : ∀ q, q ∈ keyList pend ∨ q = k → q ∈ keyList
                        (⟨(insertEntry k wr pend.entries).2⟩ : FixedRecovery.Pending Storage) := by
                      rintro q (h | rfl)
                      · obtain ⟨x, hx, hxq⟩ := List.mem_map.mp h
                        unfold keyList
                        rw [← hxq]
                        exact List.mem_map_of_mem (mem_insertEntry_of_ne hx fun he => hk0 (by
                          rw [← he]; exact List.mem_map_of_mem hx))
                      · unfold keyList
                        exact List.mem_map_of_mem (mem_insertEntry_self q wr pend.entries)
                    intro q
                    rw [hcomp q]
                    constructor
                    · rintro (h | h)
                      · exact .inl (hins q (.inl h))
                      · rcases List.mem_cons.mp h with h | h
                        · exact .inl (hins q (.inr h))
                        · exact .inr h
                    · rintro (h | h)
                      · rcases hkeys q h with h | h
                        · exact .inl h
                        · exact .inr (h ▸ List.mem_cons_self)
                      · exact .inr (List.mem_cons_of_mem _ h)
                  · -- a name that is no index gets no object: the open is of index k
                    have hki : k ∈ idx.toList := (hcomp k).mpr (.inr List.mem_cons_self)
                    have hqk : q ≠ k := fun he => hq (he ▸ hki)
                    have hne : nmOf G q ≠ ⟨pt.name, Commonware.Std.beBytes 8 k.toNat⟩ := by
                      rw [hnmk]
                      intro he
                      exact hqk (blobKey_inj (by
                        have := congrArg BlobName.name he
                        simp only [hr.key] at this
                        exact this))
                    exact R3R.Empty.keep (hem₂ q hq) hnn3 hne fun j f hf hn =>
                      hk3.others j f (not_touched_open_named hf hn hne) hf
              · rintro w₃ ⟨⟨hkc, hbkc⟩, -⟩
                refine ci_of_blobs hp hi (durable_kept hd₂ hkc.old) fun q hpos => ?_
                by_cases hqk : q = k
                · subst hqk
                  have h := hbkc _ hpos (hbk_k hpos)
                  rw [hps, hnmk] at h
                  exact h
                · exact hbk_q q hqk hpos w₃ (.inr hkc)
        · obtain ⟨x0, hcnt0⟩ := hr.cnt
          have hnd : names.toList.Nodup := hnames.nodup_iff.mpr (names_nodup hr.rest.wf.names _)
          refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hr₁,
            (hs₁.1.liveRest hr.live hr.home_eq hr.rest.rest hr₁.rest
              (Buf.keeps_of_cells hc₁.1)).1, hci₁.1, ⟨x0, ?_⟩,
            fun k _ => ⟨(hr.room k).1, fun j f hf => (hr.room k).2 j f (hd₁ ▸ hf)⟩, wf_empty,
            ?_, ?_, ?_,
            fun k hk => absurd hk List.not_mem_nil, ?_, indices_sorted hnd hidx.1 hidx.2.1 hidx.2.2,
            (CellsW.init hr.store_bufs).of_cellsOut_nil (Buf.CellsOut.of_cells hc₁.1),
            fun k hk => ?_⟩
          · rw [hptc]
            exact hcnt0.congr hc₁.2.1 hc₁.2.2
          · intro x hx
            exact absurd hx List.not_mem_nil
          · intro k _ j f hl
            rw [hd₁]
            exact hl.file
          · intro k hk
            refine ⟨?_, fun q hq => absurd hq List.not_mem_nil⟩
            obtain ⟨nm, hnm, hk'⟩ := List.mem_map.mp (hidx.2.1.mem_iff.mp hk)
            have h8 := hidx.1 nm (Array.mem_def.mpr hnm)
            have hdn : nm ∈ w.disk.names G.part := by
              rw [← hpartG]
              exact hnames.mem_iff.mp hnm
            obtain ⟨j, f, hf, hn⟩ := mem_names hdn
            obtain ⟨hs, ht⟩ := hr.clean j f _ hf hn rfl
            have he : nmOf G k = ⟨G.part, nm⟩ := by
              rw [nmOf, hr.key, ← hk', blobKey_nameIndex h8]
            exact ⟨j, f, ⟨hf, he ▸ hn, hs, ht⟩⟩
          · exact fun k => ⟨fun h => .inr h, fun h => h.elim (fun h => absurd h List.not_mem_nil) id⟩
          · -- a name that is no index has no object: the indices are the names of the partition
            intro j f hf hn c hc
            exfalso
            refine hk (hidx.2.1.mem_iff.mpr (List.mem_map.mpr ⟨blobKey k, ?_,
              nameIndex_blobKey k⟩))
            have hnm : blobKey k ∈ w.disk.names G.part := by
              rw [nmOf, hr.key] at hn
              exact name_mem_names (hd₁ ▸ hf) hn
            rw [← hpartG] at hnm
            exact hnames.mem_iff.mpr hnm

end walk

end Commonware.Proofs.FixedJournal.R3Open
