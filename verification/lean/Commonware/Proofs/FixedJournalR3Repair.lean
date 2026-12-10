import Commonware.Proofs.FixedJournalCopyPin

/-!
# `Recovery::repair_to` at the model storage: the walk

`Recovery::repair_to` of `storage/src/journal/contiguous/fixed.rs`, the generated
`Recovery.repair_to.closure_0`, walked at the model storage `Storage` with the checkpoint
store of `storeContract n`.

```text
 size = min(bounds.end, max_size), tail = blob of size, bytes = bytes of the tail below size
 watermark = min(watermark, size)
 checkpoint.persist(.., watermark)      commit, skipped when both entries are already staged
 if size == bounds.start and a blob above the tail exists:
   open_recovery(tail), sync            anchor blob for an empty prefix
 while discarded.pop(): remove(blob)    newest first
 while newest pending > tail: remove    newest first, then drop its writer
 tail: truncate(bytes) or sync
 bounds.end = size
```

Before the commit returns, every crash state shows the old or the new checkpoint entries and
no backing is lost. After it, every crash state shows the new entries, whose watermark is at
most `size`, and every crash state backs every item below `size`: the writers of the blobs
below `size` are tracked, and each step either leaves their files alone or is a step of the
writer itself that keeps what it knew durable. A remove touches only the file of its blob,
which holds no item below `size`.

A torn image of the commit can arise only while the commit runs: before it every crash state
shows the copies the store holds, and after it every crash state shows the copies the commit
left (`NoRepTorn`, carried through the removal phase with the entries, `DurP`). So in every world
the call passes through, a crash state that shows that image holds a copy torn in that world
(`repair_spec`, `CopyPin`).

The start of the journal must not be inside the tail blob (`RepairReadyM.aligned`): with a
start inside the tail blob the cut is below the bytes the backing predicate counts
(`R3Reboot.backed_midblob`).
-/

namespace Commonware.Proofs.FixedJournal.R3R

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Interface.Journal.Real (CopyPin copyPin_congr copyPin_close
  stable_quietClose exit_within persist_pinS not_tornAt_of_agree)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {H : Nat → Prop}

/-- The blob partition of the layout is the one partition the walk removes and opens in. -/
abbrev BP (G : Geom) : String → Prop := (· = G.part)

/-- What `RInv.dur` says of one crash state, with the copies `Pc`: it shows the entries `new`,
reopens the store, and shows copies of the store that meet `Pc`. -/
abbrev DurP (n : Nat) (home : Config Unit) (new : CpEntries) (Pc : Bytes × Bytes → Prop)
    (d : Disk) : Prop :=
  R3Pub.dur n home d = new ∧ Opens home.partition d ∧ Pc (copiesView home.partition d)

/-- `Weak`, and every crash state shows copies of the store that meet `Pc`. -/
def WeakP (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (Pc : Bytes × Bytes → Prop)
    (size b : U64) (w : World) : Prop :=
  Weak n G lo home size b w ∧ CrashSafe (fun d => Pc (copiesView home.partition d)) w

/-- A step that writes nothing keeps `WeakP`: it shows copies of crash states of its start. -/
theorem WeakP.quiet {Pc : Bytes × Bytes → Prop} {size b : U64} {w w' : World}
    (h : WeakP n G lo home Pc size b w) (hq : QuietStep home (Backed G lo) w w') :
    WeakP n G lo home Pc size b w' := by
  refine ⟨h.1.quiet hq, fun d' hd' => ?_⟩
  obtain ⟨d, hd, he⟩ := hq.1 d' hd'
  rw [he]
  exact h.2 d hd

/-- `durable_kept` with the copies `Pc`: a step that shows copies of crash states of its start
keeps all three facts. -/
theorem durable_keptP {new : CpEntries} {Pc : Bytes × Bytes → Prop} {w w' : World}
    (hd : CrashSafe (DurP n home new Pc) w) (ho : Old (copiesView home.partition) w w') :
    CrashSafe (DurP n home new Pc) w' := by
  intro d' hd'
  have h := durable_kept (fun d hd₀ => ⟨(hd d hd₀).1, (hd d hd₀).2.1⟩) ho d' hd'
  obtain ⟨d, hd₀, he⟩ := ho d' hd'
  exact ⟨h.1, h.2, by rw [he]; exact (hd d hd₀).2.2⟩

/-- The facts of a repair to `size` that no step changes: the layout names the blobs of the
partition handle of `r₁` with its page size, the tail blob holds position `size` and `c` is
the bytes of the items of the tail below `size`, the new entries have a watermark of at most
`size`, and the checkpoint of `r₁` is stored under `home`. -/
structure Geo
    (n : Nat) (G : Geom) (home : Config Unit) (size tail : U64) (c : Nat)
    (new : CpEntries) (r₁ : Recovery Storage A) : Prop where
  hpart : G.part ≠ home.partition
  name : r₁.partition.name = G.part
  page : (PagedBuild.WriterEnv.pageSizeOf r₁.partition.page_cache).val.toNat = G.ps
  key : ∀ x : U64, G.key x.toNat = blobKey x
  per_blob : 0 < G.perBlob
  tail_eq : tail.toNat = size.toNat / G.perBlob
  cut : c = G.bytesBelow tail.toNat size.toNat
  wm : WmLe new size
  home_eq : ((storeContract n).abs r₁.checkpoint.metadata).home = home

/-- What holds of the recovery `s` during the removal phase that started from `r₁`: the frame
of `r₁`, a world at rest in which the checkpoint of `r₁` is usable and every crash state shows
the new entries and reopens the store, the writers keep what the walk needs, keys ascend, the
writers cover every item below `size`, every discarded blob is above `size` and has no
writer, the writers are apart (`WApart`), when `T₀` holds the open of the tail blob has
what it needs (`OpenTail`), and the count cells of the writers and the cells their handles
reach are no cells of the buffers of the checkpoint store (`CountsOut`). When an item below
`size` lies in the tail blob, a writer of the tail holds at least its bytes (`tail_cov`), and
the map has at most `2^56` entries. -/
structure RInv
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (H : Nat → Prop)
    (T₀ : Prop) (Pc : Bytes × Bytes → Prop) (size tail : U64) (c : Nat) (new : CpEntries)
    (r₁ s : Recovery Storage A) (w : World) : Prop where
  frame : frameOf s = frameOf r₁
  rest : RestH H (BP G) home w
  live : (storeContract n).Live r₁.checkpoint.metadata w
  dur : CrashSafe (DurP n home new Pc) w
  writers : Writers G H tail c s.pending.entries w
  sorted : (s.pending.entries.map Prod.fst).Pairwise (· < ·)
  cover : Cover G lo size s.pending.entries
  disc : ∀ b ∈ s.discarded, size.toNat ≤ b.toNat * G.perBlob
  apart : ∀ b ∈ s.discarded, ∀ x ∈ s.pending.entries, x.1 ≠ b
  counts : WApart s.pending.entries w
  tail_ok : T₀ → OpenTail G r₁.partition s.pending tail w
  store_out : CountsOut n r₁.checkpoint s.pending.entries w
  tail_cov : tail.toNat * G.perBlob < size.toNat →
    ∃ x ∈ s.pending.entries, x.1 = tail ∧ c ≤ PagedInv.sizeOf x.2
  len : s.pending.entries.length ≤ 2 ^ 56

/-- The postcondition of the removal phase. Wherever it stops `Weak` holds with `size`. A
return is at rest. On Ok the frame is the one of `r₁` with `size` as end, the checkpoint is
usable, every crash state shows the new entries and reopens the store, and every writer holds
all its bytes as valid durable pages, the writers cover every item below `size` and are
apart, and when `T₀` holds the open of the tail blob `tail` has what it needs
(`OpenTail`). The writer of the tail blob holds exactly the bytes of its items below `size`,
or there is none and the tail blob holds no such item (`TailSz`). The map has at most `2^56`
entries, its writers are outside the buffers of the checkpoint store (`CountsOut`), and its
keys ascend. -/
def suffixPost
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (H : Nat → Prop)
    (T₀ : Prop) (Pc : Bytes × Bytes → Prop) (size tail : U64) (new : CpEntries)
    (r₁ : Recovery Storage A) :
    Post (core.result.Result (Recovery Storage A) JError) where
  ok res w' := RestH H (BP G) home w' ∧ WeakP n G lo home Pc size size w' ∧ ∀ r', res = .Ok r' →
    frameOf r' = (r₁.context, r₁.cfg, r₁.checkpoint, r₁.partition,
      (⟨r₁.bounds.start, size⟩ : core.ops.range.Range U64), r₁.watermark, r₁.bounded) ∧
    (storeContract n).Live r₁.checkpoint.metadata w' ∧
    CrashSafe (DurP n home new Pc) w' ∧
    (∀ x ∈ r'.pending.entries, WrT G H w' x.2 x.1 (PagedInv.sizeOf x.2)) ∧
    Cover G lo size r'.pending.entries ∧ WApart r'.pending.entries w' ∧
    (T₀ → OpenTail G r₁.partition r'.pending tail w') ∧
    TailSz G tail size r'.pending.entries ∧ r'.pending.entries.length ≤ 2 ^ 56 ∧
    CountsOut n r₁.checkpoint r'.pending.entries w' ∧
    (r'.pending.entries.map Prod.fst).Pairwise (· < ·)
  crash w' := WeakP n G lo home Pc size size w'

variable {T₀ : Prop} {Pc : Bytes × Bytes → Prop} {size tail : U64} {c : Nat} {new : CpEntries}
  {r₁ s : Recovery Storage A}
  {w w' : World}

/-- `WeakP` from the backing of each covering writer, the new entries and the copies. -/
theorem Geo.weak
    (hg : Geo n G home size tail c new r₁) {l : List (U64 × Wr Storage)}
    (hc : Cover G lo size l)
    (hb : ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (need tail c x.1 x.2)) w)
    (hd : CrashSafe (DurP n home new Pc) w) :
    WeakP n G lo home Pc size size w :=
  ⟨weak_of (backed_of_cover hc hg.tail_eq hg.per_blob hg.cut hb)
    (fun d h => ⟨(hd d h).1, (hd d h).2.1⟩) hg.wm, fun d h => (hd d h).2.2⟩

/-- The removal invariant gives `WeakP`. -/
theorem RInv.weak
    (hi : RInv n G lo home H T₀ Pc size tail c new r₁ s w)
    (hg : Geo n G home size tail c new r₁) : WeakP n G lo home Pc size size w :=
  hg.weak hi.cover hi.writers.backed hi.dur

/-- After a step on objects the writers do not use, the removal invariant gives `WeakP` at a
crash. -/
theorem RInv.weak_crash
    {X : Nat → Prop} (hi : RInv n G lo home H T₀ Pc size tail c new r₁ s w)
    (hg : Geo n G home size tail c new r₁) (hX : ∀ x ∈ s.pending.entries, ¬ X x.2.blob.val.id)
    (hk : KeptCrash n home X w w') : WeakP n G lo home Pc size size w' :=
  hg.weak hi.cover (hi.writers.backed_crash hX hk) (durable_keptP hi.dur hk.old)

/-- A quiet step on objects the writers do not use keeps the removal invariant when it returns,
when it changed only cells outside the writers and the store's buffers and kept room in the
tail blob and its objects empty. -/
theorem RInv.kept
    {X : Nat → Prop} {F : List Nat} (hi : RInv n G lo home H T₀ Pc size tail c new r₁ s w)
    (hg : Geo n G home size tail c new r₁) (hX : ∀ x ∈ s.pending.entries, ¬ X x.2.blob.val.id)
    (hk : Kept n H (BP G) home X w w') (hc : Buf.CellsOut F w w')
    (hF : OutsideW F s.pending.entries w)
    (hFs : ∀ c ∈ F, c ∉ Buf.foot w ((storeContract n).handles r₁.checkpoint.metadata))
    (hroom : Room G.ps (nmOf G tail) w → Room G.ps (nmOf G tail) w')
    (hempty : Empty (nmOf G tail) w → Empty (nmOf G tail) w') (hq : StepQuiet w w') :
    RInv n G lo home H T₀ Pc size tail c new r₁ s w' :=
  ⟨hi.frame, hk.rest, hk.live hi.rest hi.live hg.home_eq hc hFs,
    durable_keptP hi.dur hk.home.2,
    hi.writers.kept_cells hX hk hc hF, hi.sorted, hi.cover, hi.disc, hi.apart,
    hi.counts.of_cellsOut hc hF, fun h0 => (hi.tail_ok h0).step hroom hempty hq,
    hi.store_out.of_cellsOut (live_bufs hi.live) hi.counts hc hF hFs, hi.tail_cov, hi.len⟩

/-- The checkpoint of the recovery is the one of `r₁`. -/
theorem RInv.cp
    (hi : RInv n G lo home H T₀ Pc size tail c new r₁ s w) :
    s.checkpoint = r₁.checkpoint := by
  have h := hi.frame
  simp only [frameOf, Prod.mk.injEq] at h
  exact h.2.2.1

/-- The removal invariant does not read the oracle. -/
theorem RInv.withTape (τ : Nat → Nat) (hi : RInv n G lo home H T₀ Pc size tail c new r₁ s w) :
    RInv n G lo home H T₀ Pc size tail c new r₁ s (w.withTape τ) := by
  have hrest := hi.rest
  refine { hi with
    rest := ⟨⟨hrest.rest.idle, ⟨hrest.rest.fresh.done, hrest.rest.fresh.pending⟩,
      hrest.rest.links⟩, hrest.wf, hrest.homeIn, hrest.outOf⟩
    live := R3MainAlways.storeLive_withTape τ hi.live hrest.rest.fresh
    dur := fun d hd => hi.dur d ((crashStates_congr rfl rfl d).mp hd)
    writers := fun x hx => ?_
    counts := R3MainAlways.wApart_withTape τ hi.counts
    tail_ok := fun h0 => ?_
    store_out := fun x hx => ?_ }
  · obtain ⟨hH, g, ht⟩ := hi.writers x hx
    exact ⟨hH, g, ⟨R3MainAlways.inv_withTape τ ht.att.inv, ht.att.nm_eq, ht.att.ps_eq,
      ht.att.small, ht.att.fits, ht.att.quiet⟩, ht.full, ht.last, ht.dur⟩
  · have ht := hi.tail_ok h0
    exact ⟨ht.page_pos, ht.cap, ht.room, ht.empty, ht.cnt⟩
  · simp only [Buf.foot_of_cells (w := w) (w' := w.withTape τ) rfl]
    exact hi.store_out x hx

/-- A covered blob is at or below the tail blob. -/
theorem Geo.covered_le
    (hg : Geo n G home size tail c new r₁) {b : Nat}
    (hlt : b * G.perBlob < size.toNat) : b ≤ tail.toNat := by
  rw [hg.tail_eq]
  exact (Nat.le_div_iff_mul_le hg.per_blob).mpr (Nat.le_of_lt hlt)

/-- Removing a key above the tail keeps the cover. -/
theorem Cover.remove_above
    (hg : Geo n G home size tail c new r₁)
    {l : List (U64 × Wr Storage)} (hc : Cover G lo size l) {q : U64}
    (hq : tail.toNat < q.toNat) :
    Cover G lo size (Commonware.Std.Collections.removeEntry q l).2 := by
  intro b hb hlt
  obtain ⟨x, hx, hxb, hxs⟩ := hc b hb hlt
  have hle := hg.covered_le hlt
  refine ⟨x, mem_removeEntry_of_ne hx fun he => ?_, hxb, hxs⟩
  rw [← hxb, he] at hle
  omega

/-- What a caller of `repair_to` must hold at the model storage, for the layout `G` of the
blobs from `lo` and the ids `H` of the objects of the checkpoint store. The checkpoint is
usable, stored under `home`, has room for one commit, every crash state shows what it
stages, and the commit fits (`Fits`). The world is at rest. The layout names the
blobs of the partition handle by their eight byte names, with the items per blob and the
item size of the journal. The start is not inside the tail blob (`aligned`). The writers
keep what the walk needs (`Writers`), keys ascend, the writers cover every item below the
retained size, and every discarded blob is above the retained size and has no writer. When
nothing is retained, the tail blob has no writer, and a blob is discarded or a writer is above
the tail, the anchor open has what it needs (`AnchorEnv`). The writers the caller holds are
apart (`WApart`: they can drop one after another, their tips valid and reaching no common
cell), the buffers of the checkpoint store are valid, and the count cells of the writers and
the cells their handles reach are no cells of the store's buffers. Without `counts` two
writers could share one count cell held at 1, and the drop of the recovered writers would be
undefined behaviour (`R3Pub.pending_drop_needs_counts`). The error exits of `repair_to` drop
the writers, and each drop releases a tip. The writers also cover every item below the
retained size from the blob of the start on (`cover_start`), which can lie below `lo`, and
the map has fewer than `2^56` entries. -/
structure RepairReadyM
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (H : Nat → Prop) (r : Recovery Storage A) (max_size : U64)
    (w : World) : Prop where
  live : (storeContract n).Live r.checkpoint.metadata w
  home_eq : ((storeContract n).abs r.checkpoint.metadata).home = home
  room : 0 < ((storeContract n).abs r.checkpoint.metadata).headroom
  settled : CrashSafe (fun d => (storeContract n).durable home d =
    ((storeContract n).abs r.checkpoint.metadata).staged) w
  fits : (storeContract n).Fits (persistS (storeContract n) r.checkpoint
    r.cfg.items_per_blob.val r.bounds.start (loweredWm r max_size)).metadata
  rest : RestH H (BP G) home w
  hpart : G.part ≠ home.partition
  part : r.partition.name = G.part
  key : ∀ x : U64, G.key x.toNat = blobKey x
  per_blob : G.perBlob = r.cfg.items_per_blob.val.toNat
  per_blob_pos : 0 < G.perBlob
  item : G.item = (chunk A).toNat
  page : (PagedBuild.WriterEnv.pageSizeOf r.partition.page_cache).val.toNat = G.ps
  aligned : r.bounds.start.toNat ≤ (repairTail r max_size).toNat * G.perBlob
  sorted : (r.pending.entries.map Prod.fst).Pairwise (· < ·)
  writers : Writers G H (repairTail r max_size)
    (G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat) r.pending.entries w
  cover : Cover G lo (retained r max_size) r.pending.entries
  disc : ∀ b ∈ r.discarded, (retained r max_size).toNat ≤ b.toNat * G.perBlob
  apart : ∀ b ∈ r.discarded, ∀ x ∈ r.pending.entries, x.1 ≠ b
  anchor : retained r max_size = r.bounds.start →
    (∀ x ∈ r.pending.entries, x.1 ≠ repairTail r max_size) →
    (r.discarded ≠ #[] ∨ ∃ x ∈ r.pending.entries, repairTail r max_size < x.1) →
    AnchorEnv G r.partition (repairTail r max_size) w
  counts : WApart r.pending.entries w
  store_bufs : Buf.Bufs w ((storeContract n).handles r.checkpoint.metadata)
  store_apart : OutsideW (Buf.foot w ((storeContract n).handles r.checkpoint.metadata))
    r.pending.entries w
  cover_start : Cover G (r.bounds.start.toNat / G.perBlob) (retained r max_size)
    r.pending.entries
  len : r.pending.entries.length < 2 ^ 56

/-- The copies of a torn image that verifies of the one commit of `repair_to`: `persist` of the
start and the lowered watermark on the checkpoint of `r`, over the copies it keeps in `w`. -/
def repairTorn
    (n : Nat) (r : Recovery Storage A) (max_size : U64) (w : World) :
    Bytes × Bytes → Prop :=
  R3Pub.TornView (persistS (storeContract n) r.checkpoint r.cfg.items_per_blob.val
    r.bounds.start (loweredWm r max_size)).metadata w

/-- Copies of the store that show no torn image of the commit of `repair_to` (`repairTorn`). -/
def NoRepTorn (n : Nat) (r : Recovery Storage A) (max_size : U64) (w : World) :
    Bytes × Bytes → Prop :=
  fun c => ¬ repairTorn n r max_size w c

/-- The postcondition of `repair_to` at the model storage. Wherever the call stops some `b`
bounds every durable watermark, except one a torn image of its commit shows (`repairTorn`),
and every crash state backs every item below `b` and below the retained size (`WeakT`). A return is at rest. On Ok the result is `Repaired`, every crash
state shows the entries of the repair, every writer holds all its bytes as valid durable
pages, the writers cover every item below the retained size and are apart, and when the open
of the tail blob had what it needs at the start (`OpenTail`), it still has. The writer of the
tail blob holds exactly the bytes of its items below the retained size, or there is none and
the tail holds no such item (`TailSz`), the map has fewer than `2^57` entries, its writers
are outside the buffers of the returned checkpoint (`CountsOut`), and its keys ascend. -/
def repairPostM
    [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (H : Nat → Prop) (r : Recovery Storage A) (max_size : U64)
    (w : World) : Post (core.result.Result (Recovery Storage A) JError) where
  ok res w' := RestH H (BP G) home w' ∧
    (∃ b, WeakT n G lo home (retained r max_size) b (repairTorn n r max_size w) w') ∧
    ∀ r', res = .Ok r' → Repaired n home r max_size r' w' ∧
      CrashSafe (fun d => R3Pub.dur n home d = repairEntries n r max_size ∧
        Opens home.partition d) w' ∧
      (∀ x ∈ r'.pending.entries, WrT G H w' x.2 x.1 (PagedInv.sizeOf x.2)) ∧
      Cover G lo (retained r max_size) r'.pending.entries ∧ WApart r'.pending.entries w' ∧
      (OpenTail G r.partition r.pending (repairTail r max_size) w →
        OpenTail G r'.partition r'.pending (repairTail r max_size) w') ∧
      TailSz G (repairTail r max_size) (retained r max_size) r'.pending.entries ∧
      r'.pending.entries.length < 2 ^ 57 ∧ CountsOut n r'.checkpoint r'.pending.entries w' ∧
      (r'.pending.entries.map Prod.fst).Pairwise (· < ·)
  crash w' := ∃ b, WeakT n G lo home (retained r max_size) b (repairTorn n r max_size w) w'

/-- The bytes of the tail blob below the retained size, as `repair_to` computes them, are the
bytes the layout counts there, when the start is not inside the tail blob. -/
theorem bytes_eq [commonware_codec.codec.FixedSize A] {ipb size start first bytes : U64}
    (hpb : G.perBlob = ipb.toNat) (hpos : 0 < G.perBlob) (hitem : G.item = (chunk A).toNat)
    (hal : start.toNat ≤ (blobOf size ipb).toNat * G.perBlob)
    (hfv : RInt.toInt first =
      max (RInt.toInt start) (RInt.toInt (blobOf size ipb) * RInt.toInt ipb))
    (hbv : RInt.toInt bytes = (RInt.toInt size - RInt.toInt first) * RInt.toInt (chunk A)) :
    bytes.toNat = G.bytesBelow (blobOf size ipb).toNat size.toNat ∧
      (blobOf size ipb).toNat = size.toNat / G.perBlob := by
  have htail : (blobOf size ipb).toNat = size.toNat / G.perBlob := by
    have h := toInt_blobOf size ipb
    rw [toInt_eq_toNat, toInt_eq_toNat, toInt_eq_toNat] at h
    rw [hpb]
    exact_mod_cast h
  refine ⟨?_, htail⟩
  have hdm := Nat.div_add_mod size.toNat G.perBlob
  have hml := Nat.mod_lt size.toNat hpos
  rw [← htail] at hdm
  simp only [toInt_eq_toNat] at hfv hbv
  rw [← hpb] at hfv
  generalize hT : (blobOf size ipb).toNat * G.perBlob = T at hal hfv
  have hT' : G.perBlob * (blobOf size ipb).toNat = T := by rw [Nat.mul_comm]; exact hT
  rw [hT'] at hdm
  have hf : (first.toNat : Int) = (T : Int) := by
    rw [hfv]
    push_cast
    omega
  rw [hf, ← hitem] at hbv
  unfold Geom.bytesBelow
  rw [hT, Nat.min_eq_right (by omega)]
  have h2 : ((size.toNat - T : Nat) : Int) = (size.toNat : Int) - (T : Int) := by omega
  rw [← h2] at hbv
  exact_mod_cast hbv

set_option maxRecDepth 100000 in
/--
`Recovery::repair_to`, the generated `Recovery.repair_to.closure_0`, at the model storage: the
checkpoint stays a safe under-estimate of the bytes on disk wherever the call stops.

Premises: an item size that is not zero,
`RepairReadyM` (with a start that is not inside the tail blob), and a position `b0` that
bounds every durable watermark and whose items every crash state backs.

Outcomes. Ok or Err: a world at rest and `Weak` for some `b`: every crash state shows a
watermark of at most `b` and backs every item below `b` and below the retained size. Ok: the
recovery is `Repaired`, every crash state shows the entries of the repair, every writer holds
all its bytes as valid durable pages, the writers cover every item below the retained size,
and when the open of the tail blob had what it needs at the start (`OpenTail`), it still has.
Panic: never. Crash: `Weak` for some `b`. Divergence: never.
Every visited world, also between two waits: a crash state that shows a torn image of the commit
(`repairTorn`) holds a copy of the store that passes the check of a reopen and that no whole crash
of that world leaves (`CopyPin`). Before the commit no crash state shows the image, during it
the pin is that of the store (`persist_pinS`), an exit closes blobs at rest
(`exit_within`), and after it every crash state shows the copies the commit left
(`NoRepTorn`, by the runs of every oracle tape).
-/
theorem repair_spec [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [commonware_codec.codec.FixedSize A]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) (max_size : U64) {w : World}
    (hr : RepairReadyM n G lo home H r max_size w) {b0 : U64}
    (hs0 : CrashSafe (fun d => WmLe (R3Pub.dur n home d) b0 ∧ Backed G lo d b0 ∧
      Opens home.partition d) w) :
    wpv (CopyPin (fun d => repairTorn n r max_size w (copiesView home.partition d))
        home.partition)
      (Recovery.repair_to.closure_0 r max_size) (repairPostM n G lo home H r max_size w) w := by
  unfold Recovery.repair_to.closure_0
  extract_lets bb302 bb300 ttrue self3 msz t6 t7 t11 t16 bb265 bb257 bb200 bb136 bb129 bb72 bb64
    tfalse tg1 tg2 bb34 t43 jp jp2
  rw [M.onDrops_pure_bind]
  simp only [wpv_onDrops]
  have h300 : ∀ (P : World → Prop),
      (∀ w₂ w₃, P w₂ → QuietStep home (Backed G lo) w₂ w₃ → P w₃) →
      ∀ ret self f3 (Q : Post _) w₁, RestH H (BP G) home w₁ → P w₁ →
        (true = true → WApart self.pending.entries w₁) →
        (f3 = true → (storeContract n).Live self.checkpoint.metadata w₁ ∧
          CountsOut n self.checkpoint self.pending.entries w₁) →
        (∀ w', RestH H (BP G) home w' → P w' → Q.ok ret w') →
        (∀ w', P w' → Q.crash w') → wp (bb300 ret self f3) Q w₁ := by
    intro P hP ret self f3 Q w₁ hr₁ hw hpend hcp hok hcrash
    refine exit_m (H := H) ret self true true f3 true true P hP hr₁ hw hpend (fun h3 => ?_) Q hok hcrash
    obtain ⟨hl, hc⟩ := hcp h3
    obtain ⟨h2, hb, ho⟩ := hc.exit hl
    exact ⟨h2, hb, fun _ => ho⟩
  have hsuffix : ∀ (T₀ : Prop) (Pc : Bytes × Bytes → Prop) (r₁ : Recovery Storage A)
      (size tail bytes : U64) (c : Nat) (new : CpEntries), Geo n G home size tail c new r₁ →
      bytes.toNat = c →
      ∀ (self : Recovery Storage A) f3 w₁,
        RInv n G lo home H T₀ Pc size tail c new r₁ self w₁ →
        (size = r₁.bounds.start → c = 0 ∧ ((∀ x ∈ self.pending.entries, x.1 ≠ tail) →
          (self.discarded ≠ #[] ∨ ∃ x ∈ self.pending.entries, tail < x.1) →
          AnchorEnv G r₁.partition tail w₁)) →
        self.pending.entries.length < 2 ^ 56 →
        wp (bb64 self size tail bytes f3)
          (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ := by
    intro T₀ Pc r₁ size tail bytes c new hg hbytes
    have hexit : ∀ (e : JError) self f3 w₁, RestH H (BP G) home w₁ →
        WeakP n G lo home Pc size size w₁ →
        (true = true → WApart self.pending.entries w₁) →
        (f3 = true → self.checkpoint = r₁.checkpoint ∧
          (storeContract n).Live r₁.checkpoint.metadata w₁ ∧
          CountsOut n r₁.checkpoint self.pending.entries w₁) →
        wp (bb300 (.Err e) self f3) (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ :=
      fun e self f3 w₁ hr₁ hw hp hcp => h300 _ (fun _ _ h h' => h.quiet h') _ self
        f3 _ w₁ hr₁ hw hp
        (fun h3 => by obtain ⟨he, hl, hc⟩ := hcp h3; rw [he]; exact ⟨hl, hc⟩)
        (fun w' hr' h => ⟨hr', h, fun r' he => nomatch he⟩) (fun w' h => h)
    have h265 : ∀ self w₁, frameOf self = frameOf r₁ → RestH H (BP G) home w₁ →
        (storeContract n).Live r₁.checkpoint.metadata w₁ →
        CrashSafe (DurP n home new Pc) w₁ →
        (∀ x ∈ self.pending.entries, WrT G H w₁ x.2 x.1 (PagedInv.sizeOf x.2)) →
        Cover G lo size self.pending.entries → WApart self.pending.entries w₁ →
        (T₀ → OpenTail G r₁.partition self.pending tail w₁) →
        TailSz G tail size self.pending.entries → self.pending.entries.length ≤ 2 ^ 56 →
        CountsOut n r₁.checkpoint self.pending.entries w₁ →
        (self.pending.entries.map Prod.fst).Pairwise (· < ·) →
        wp (bb265 self size) (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ := by
      intro self w₁ hfr hr₁ hl₁ hd₁ hw₁ hc₁ hap₁ hot₁ hts₁ hlen₁ hso₁ hsrt₁
      simp only [bb265, bb302, wp_pure]
      refine ⟨hr₁, ⟨weak_of (backed_of_full hc₁ fun x hx => (hw₁ x hx).backed)
        (fun d h => ⟨(hd₁ d h).1, (hd₁ d h).2.1⟩) hg.wm, fun d h => (hd₁ d h).2.2⟩,
        fun r' he => ?_⟩
      cases he
      refine ⟨?_, hl₁, hd₁, hw₁, hc₁, hap₁, hot₁, hts₁, hlen₁, hso₁, hsrt₁⟩
      simp only [frameOf, Prod.mk.injEq] at hfr ⊢
      obtain ⟨h1, h2, h3, h4, h5, h6, h7⟩ := hfr
      exact ⟨h1, h2, h3, h4, by rw [h5], h6, h7⟩
    have h257 : ∀ self wr w₁, frameOf self = frameOf r₁ → RestH H (BP G) home w₁ →
        (storeContract n).Live r₁.checkpoint.metadata w₁ →
        CrashSafe (DurP n home new Pc) w₁ →
        (∀ x ∈ self.pending.entries, x.1 ≠ tail ∧ WrT G H w₁ x.2 x.1 (PagedInv.sizeOf x.2)) →
        WrT G H w₁ wr tail (PagedInv.sizeOf wr) →
        Cover G lo size (Commonware.Std.Collections.insertEntry tail wr self.pending.entries).2 →
        WApart ((tail, wr) :: self.pending.entries) w₁ →
        (T₀ → (PagedBuild.WriterEnv.pageSizeOf r₁.partition.page_cache).val ≠ 0 ∧
          PagedTip.nextMul (PagedTip.un r₁.partition.write_buffer.val) G.ps < 2 ^ 64 ∧
          ∃ x : U64, w₁.WeakCounter (PagedOpen.OpenEnv.counter r₁.partition.page_cache).id x) →
        PagedInv.sizeOf wr = c → self.pending.entries.length + 1 ≤ 2 ^ 56 →
        CountsOut n r₁.checkpoint ((tail, wr) :: self.pending.entries) w₁ →
        (self.pending.entries.map Prod.fst).Pairwise (· < ·) →
        wp (bb257 self size tail wr) (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ := by
      intro self wr w₁ hfr hr₁ hl₁ hd₁ hw₁ hwr hc₁ hap₁ hpc₁ hex₁ hlen₁ hso₁ hsrt₁
      have hnone := insertEntry_none (k := tail) (v := wr) fun x hx => (hw₁ x hx).1
      have hperm := R3Pub.insertEntry_perm tail wr self.pending.entries hnone
      simp only [bb257, alloc.collections.btree.map.BTreeMap.insert_eq, pure_bind, hnone]
      show wp (pure () >>= _) _ w₁
      rw [pure_bind]
      refine h265 _ w₁ hfr hr₁ hl₁ hd₁ (fun x hx => ?_) hc₁
        (hap₁.perm hperm.symm)
        (fun h0 => let ⟨hp, hc, hx⟩ := hpc₁ h0
          ⟨hp, hc, fun hno => absurd rfl (hno _ (mem_insertEntry_self tail wr _)),
            fun hno => absurd rfl (hno _ (mem_insertEntry_self tail wr _)), hx⟩)
        (.inl ⟨(tail, wr), mem_insertEntry_self tail wr _, rfl, by rw [hex₁, hg.cut]⟩)
        (by rw [hperm.length_eq]; simpa using hlen₁) (hso₁.perm hperm.symm)
        (Commonware.Std.CollectionsLaws.sorted_insert tail wr hsrt₁)
      rcases mem_insertEntry tail wr hx with h | h
      · exact (hw₁ x h).2
      · subst h
        exact hwr
    have h200 : ∀ self f3 w₁, RInv n G lo home H T₀ Pc size tail c new r₁ self w₁ →
        (∀ x ∈ self.pending.entries, x.1.toNat ≤ tail.toNat) →
        wp (bb200 self size tail bytes f3)
          (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ := by
      intro self f3 w₁ hi hle
      have hfull : ∀ x ∈ self.pending.entries, x.1 ≠ tail → ∀ w₂ k,
          WrT G H w₂ x.2 x.1 (need tail c x.1 x.2) →
          (WrT G H w₂ x.2 x.1 (PagedInv.sizeOf x.2) → k) → k := by
        intro x hx hne w₂ k hw hk
        have hlt : x.1.toNat < tail.toNat :=
          Nat.lt_of_le_of_ne (hle x hx) fun h => hne (UInt64.toNat_inj.mp h)
        unfold need at hw
        simp only [hlt, ↓reduceIte] at hw
        exact hk hw
      simp only [bb200, alloc.collections.btree.map.BTreeMap.remove_eq, pure_bind]
      cases hrm : (Commonware.Std.Collections.removeEntry tail self.pending.entries).1 with
      | none =>
        have hno : ∀ x ∈ self.pending.entries, x.1 ≠ tail := by
          intro x hx he
          have h := removeEntry_of_mem (q := tail) (v := x.2) (by rw [← he]; exact hx)
          rw [hrm] at h
          cases h
        refine h265 _ w₁ hi.frame hi.rest hi.live hi.dur (fun x hx => ?_) (fun b hb hlt => ?_)
          (hi.counts.sub (removeEntry_sublist tail _))
          (fun h0 => (hi.tail_ok h0).sub fun _ => hno)
          (.inr ⟨fun x hx => hno x (mem_removeEntry tail hx), ?_⟩)
          (Nat.le_trans (removeEntry_sublist tail _).length_le hi.len)
          (hi.store_out.sub (removeEntry_sublist tail _))
          (Commonware.Std.CollectionsLaws.sorted_remove tail hi.sorted)
        · have hx' := mem_removeEntry tail hx
          exact hfull x hx' (hno x hx') w₁ _ (hi.writers x hx') id
        · obtain ⟨x, hx, hxb, hxs⟩ := hi.cover b hb hlt
          exact ⟨x, mem_removeEntry_of_ne hx (hno x hx), hxb, hxs⟩
        · have hnl : ¬ tail.toNat * G.perBlob < size.toNat := fun hlt => by
            obtain ⟨x, hx, hxt, -⟩ := hi.tail_cov hlt
            exact hno x hx hxt
          unfold Geom.bytesBelow
          rw [Nat.sub_eq_zero_of_le (Nat.le_of_not_lt hnl)]
          simp
      | some wr =>
        have hmem : (tail, wr) ∈ self.pending.entries := removeEntry_some tail hrm
        have hwr : WrT G H w₁ wr tail c := by
          have h := hi.writers _ hmem
          unfold need at h
          simp only [Nat.lt_irrefl, ite_false, ite_true] at h
          exact h
        obtain ⟨v, hv, hvs⟩ := size_m hwr
        simp only [hv, pure_bind]
        have hothers : ∀ x ∈ (Commonware.Std.Collections.removeEntry tail
            self.pending.entries).2, x.1 ≠ tail ∧ x ∈ self.pending.entries :=
          fun x hx => ⟨key_ne_removeEntry hi.sorted hx, mem_removeEntry tail hx⟩
        have hapart : ∀ x ∈ (Commonware.Std.Collections.removeEntry tail
            self.pending.entries).2, ¬ (· = wr.blob.val.id) x.2.blob.val.id :=
          fun x hx => WrT.apart hg.key (hi.writers x (hothers x hx).2) hwr (hothers x hx).1
        -- the backing of every entry: the tail from the step, the others from their writers
        have hback : ∀ w₂, CrashSafe (BlobBacked G.ps (nmOf G tail) c) w₂ →
            (∀ x ∈ (Commonware.Std.Collections.removeEntry tail self.pending.entries).2,
              CrashSafe (BlobBacked G.ps (nmOf G x.1) (need tail c x.1 x.2)) w₂) →
            ∀ x ∈ self.pending.entries,
              CrashSafe (BlobBacked G.ps (nmOf G x.1) (need tail c x.1 x.2)) w₂ := by
          intro w₂ ht ho x hx
          by_cases hxt : x.1 = tail
          · obtain ⟨k, v'⟩ := x
            simp only at hxt
            subst hxt
            have hv' := value_unique hi.sorted hmem hx
            subst hv'
            unfold need
            simp only [Nat.lt_irrefl, ite_false, ite_true]
            exact ht
          · exact ho x (mem_removeEntry_of_ne hx hxt)
        -- the cover after the tail is back in the map
        have hcov : ∀ wr', (lo ≤ tail.toNat → tail.toNat * G.perBlob < size.toNat →
            c ≤ PagedInv.sizeOf wr') →
            Cover G lo size (Commonware.Std.Collections.insertEntry tail wr'
              (Commonware.Std.Collections.removeEntry tail self.pending.entries).2).2 := by
          intro wr' hc' b hb hlt
          obtain ⟨x, hx, hxb, hxs⟩ := hi.cover b hb hlt
          by_cases hxt : x.1 = tail
          · refine ⟨(tail, wr'), mem_insertEntry_self _ _ _, by rw [← hxb, hxt], ?_⟩
            rw [← hxb, hxt, ← hg.cut]
            rw [← hxb, hxt] at hlt hb
            exact hc' hb hlt
          · exact ⟨x, mem_insertEntry_of_ne (mem_removeEntry_of_ne hx hxt) hxt, hxb, hxs⟩
        have hap1 : WApart ((tail, wr) :: (Commonware.Std.Collections.removeEntry tail
            self.pending.entries).2) w₁ := hi.counts.perm (removeEntry_perm hrm)
        have hlen1 : (Commonware.Std.Collections.removeEntry tail
            self.pending.entries).2.length + 1 ≤ 2 ^ 56 := by
          have h := (removeEntry_perm hrm).length_eq
          simp only [List.length_cons] at h
          have := hi.len
          omega
        have hso1 : CountsOut n r₁.checkpoint ((tail, wr) :: (Commonware.Std.Collections.removeEntry
            tail self.pending.entries).2) w₁ := hi.store_out.perm (removeEntry_perm hrm)
        -- a writer of the tail holds at least the bytes of the tail below `size`
        have hcge : c ≤ PagedInv.sizeOf wr := by
          by_cases hlt' : tail.toNat * G.perBlob < size.toNat
          · obtain ⟨x, hx, hxt, hxs⟩ := hi.tail_cov hlt'
            obtain ⟨k, v'⟩ := x
            simp only at hxt hxs
            subst hxt
            have hv' := value_unique hi.sorted hmem hx
            subst hv'
            exact hxs
          · have : c = 0 := by
              rw [hg.cut]
              unfold Geom.bytesBelow
              rw [Nat.sub_eq_zero_of_le (Nat.le_of_not_lt hlt')]
              simp
            omega
        have hkeep : ∀ {w₂ : World} {F : List Nat},
            Kept n H (BP G) home (· = wr.blob.val.id) w₁ w₂ → Buf.CellsOut F w₁ w₂ →
            OutsideW F (Commonware.Std.Collections.removeEntry tail self.pending.entries).2 w₁ →
            ∀ x ∈ (Commonware.Std.Collections.removeEntry tail self.pending.entries).2,
              WrT G H w₂ x.2 x.1 (need tail c x.1 x.2) :=
          fun hk hc hF x hx => (hi.writers x (hothers x hx).2).kept (hapart x hx) hk
            (keeps_of_cellsOut hc (hi.writers x (hothers x hx).2).bufs (hF x hx).2)
            (countKept_of_cellsOut hc (hi.writers x (hothers x hx).2).bufs (hF x hx).1
              (hF x hx).2)
        by_cases hlt : U64.lt bytes v = true
        · have hcs : c < PagedInv.sizeOf wr := by
            have := (RInt.lt_iff bytes v).mp hlt
            rw [toInt_eq_toNat, toInt_eq_toNat] at this
            omega
          simp only [hlt, ite_true]
          rw [wp_bind_withDrops, wp_call_await]
          refine wp_mono (truncate_m (n := n) hi.rest hwr bytes hbytes) ?_ False.elim ?_
            False.elim
          · rintro r₂ w₂ ⟨hk, hbk, hok, hcells, hq⟩
            cases r₂ with
            | Ok wr' =>
              obtain ⟨hc₂, hff₂⟩ := hcells
              have hw₂ := hkeep hk hc₂ hap1.outside_tip
              simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind]
              obtain ⟨hbl, hs', hwr'⟩ := hok wr' rfl
              have hs'' : PagedInv.sizeOf wr' = c := by rw [hs']; omega
              refine h257 _ wr' w₂ hi.frame hk.rest ((hi.store_out.perm (removeEntry_perm hrm)).live_tip hk hi.rest hi.live
                  hg.home_eq hc₂)
                (durable_keptP hi.dur hk.home.2) (fun x hx => ⟨(hothers x hx).1,
                  hfull x (hothers x hx).2 (hothers x hx).1 w₂ _ (hw₂ x hx) id⟩) hwr'
                (hcov wr' fun _ _ => by omega) (hap1.step_head hc₂ hff₂ hbl hwr'.bufs)
                (fun h0 => ⟨(hi.tail_ok h0).page_pos, (hi.tail_ok h0).cap,
                  let ⟨x, hx⟩ := (hi.tail_ok h0).cnt; ⟨x, hq.cnt hx⟩⟩) hs'' hlen1
                (hso1.step_head (live_bufs hi.live) hap1 hc₂ hff₂ hbl)
                (Commonware.Std.CollectionsLaws.sorted_remove tail hi.sorted)
            | Err e =>
              have hc₂ : Buf.CellsOut (wr.blob.strong.id :: Buf.foot w₁ (PagedInv.handles wr))
                  w₁ w₂ := hcells
              have hw₂ := hkeep hk hc₂ hap1.outside_drop
              simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
                core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                commonware_storage.journal.Error.From_commonware_runtime_Error.from]
              exact hexit _ _ _ w₂ hk.rest (hg.weak hi.cover
                (hback w₂ hbk fun x hx => (hw₂ x hx).backed) (durable_keptP hi.dur hk.home.2))
                (fun _ => hap1.drop_head hc₂) fun _ => ⟨hi.cp, (hi.store_out.perm (removeEntry_perm hrm)).live_head hk hi.rest
                  hi.live hg.home_eq hc₂,
                  (hi.store_out.perm (removeEntry_perm hrm)).drop_head (live_bufs hi.live) hap1
                    hc₂⟩
          · rintro w₂ ⟨hk, hbk⟩
            exact hg.weak hi.cover (hback w₂ hbk fun x hx =>
              (hi.writers x (hothers x hx).2).backed_crash (hapart x hx) hk)
              (durable_keptP hi.dur hk.old)
        · have hcs : PagedInv.sizeOf wr ≤ c := by
            have : ¬ RInt.toInt bytes < RInt.toInt v := fun h => hlt ((RInt.lt_iff _ _).mpr h)
            rw [toInt_eq_toNat, toInt_eq_toNat] at this
            omega
          simp only [hlt, Bool.false_eq_true, ite_false]
          rw [wp_bind_withDrops, wp_call_await]
          refine wp_mono (sync_m (n := n) hi.rest hwr) ?_ False.elim ?_ False.elim
          · rintro r₂ w₂ ⟨hk, hbk, hok, hcells, hq⟩
            cases r₂ with
            | Ok wr' =>
              obtain ⟨hc₂, hff₂⟩ := hcells
              have hw₂ := hkeep hk hc₂ hap1.outside_tip
              simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind]
              obtain ⟨hbl, hs', hwr0, hwr'⟩ := hok wr' rfl
              have hex' : PagedInv.sizeOf wr' = c := by rw [hs']; omega
              refine h257 _ wr' w₂ hi.frame hk.rest ((hi.store_out.perm (removeEntry_perm hrm)).live_tip hk hi.rest hi.live
                  hg.home_eq hc₂)
                (durable_keptP hi.dur hk.home.2) (fun x hx => ⟨(hothers x hx).1,
                  hfull x (hothers x hx).2 (hothers x hx).1 w₂ _ (hw₂ x hx) id⟩) (hwr' hcs)
                (hcov wr' fun hlo hcv => ?_) (hap1.step_head hc₂ hff₂ hbl hwr0.bufs)
                (fun h0 => ⟨(hi.tail_ok h0).page_pos, (hi.tail_ok h0).cap,
                  let ⟨x, hx⟩ := (hi.tail_ok h0).cnt; ⟨x, hq.cnt hx⟩⟩) hex' hlen1
                (hso1.step_head (live_bufs hi.live) hap1 hc₂ hff₂ hbl)
                (Commonware.Std.CollectionsLaws.sorted_remove tail hi.sorted)
              obtain ⟨x, hx, hxb, hxs⟩ := hi.cover tail.toNat hlo hcv
              have hxt : x.1 = tail := UInt64.toNat_inj.mp hxb
              obtain ⟨k, v'⟩ := x
              simp only at hxt hxs
              subst hxt
              have hv' := value_unique hi.sorted hmem hx
              subst hv'
              rw [hs', hg.cut]
              exact hxs
            | Err e =>
              have hc₂ : Buf.CellsOut (wr.blob.strong.id :: Buf.foot w₁ (PagedInv.handles wr))
                  w₁ w₂ := hcells
              have hw₂ := hkeep hk hc₂ hap1.outside_drop
              simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
                core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                commonware_storage.journal.Error.From_commonware_runtime_Error.from]
              exact hexit _ _ _ w₂ hk.rest (hg.weak hi.cover
                (hback w₂ hbk fun x hx => (hw₂ x hx).backed) (durable_keptP hi.dur hk.home.2))
                (fun _ => hap1.drop_head hc₂) fun _ => ⟨hi.cp, (hi.store_out.perm (removeEntry_perm hrm)).live_head hk hi.rest
                  hi.live hg.home_eq hc₂,
                  (hi.store_out.perm (removeEntry_perm hrm)).drop_head (live_bufs hi.live) hap1
                    hc₂⟩
          · rintro w₂ ⟨hk, hbk⟩
            exact hg.weak hi.cover (hback w₂ hbk fun x hx =>
              (hi.writers x (hothers x hx).2).backed_crash (hapart x hx) hk)
              (durable_keptP hi.dur hk.old)
    have h136 : ∀ self f3 w₁, RInv n G lo home H T₀ Pc size tail c new r₁ self w₁ →
        wp (bb136 self size tail bytes f3)
          (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ := by
      intro self f3 w₁ hi
      simp only [bb136]
      refine wp_rustLoop_variant
        (Inv := fun s w' => s.2.1 = size ∧ s.2.2.1 = tail ∧ s.2.2.2.1 = bytes ∧
          RInv n G lo home H T₀ Pc size tail c new r₁ s.1 w')
        (measure := fun s _ => s.1.discarded.size) ?_ ⟨rfl, rfl, rfl, hi⟩
      rintro ⟨self, size', tail', bytes', g3⟩ w₂ ⟨hs, ht, hb, hi₂⟩
      simp only at hs ht hb
      subst hs ht hb
      simp only [alloc.vec.Vec.pop, pure_bind]
      have hpop : ∀ b ∈ Array.pop self.discarded, b ∈ self.discarded := fun b hb =>
        Array.mem_def.mpr ((List.dropLast_sublist _).subset (by simpa using Array.mem_def.mp hb))
      have hpn : r₁.partition.name = G.part := hg.name
      have hsp : self.partition = r₁.partition := by
        have := hi₂.frame
        simp only [frameOf, Prod.mk.injEq] at this
        exact this.2.2.2.1
      cases hbk : Array.back? self.discarded with
      | some blob =>
        have hdb : blob ∈ self.discarded := Array.mem_of_back? hbk
        have hX : ∀ x ∈ self.pending.entries, ¬ (Request.remove self.partition.name
            (some (blobKey blob))).touches w₂.disk x.2.blob.val.id := by
          intro x hx
          rw [hsp, hpn]
          exact (hi₂.writers x hx).untouched_remove hg.key (hi₂.apart blob hdb x hx)
        simp only [pure_bind, Partition.remove, wp_bind, wp_withDrop, wp_withDrops, wp_await]
        refine wp_mono (remove_m (n := n) (BP := BP G) (fun h => hg.hpart h.symm)
          self.partition blob
          (show self.partition.name = G.part by rw [hsp, hpn]) hi₂.rest) ?_ False.elim ?_
          False.elim
        · intro r₂ w₃ hk
          have hi₃ := hi₂.kept hg hX hk.1 hk.2.1 (outsideW_nil _ _) (fun _ h => nomatch h)
            (fun h => by rw [hk.2.2.2]; exact room_after_remove _ _ h)
            (fun h => by rw [hk.2.2.2]; exact empty_after_remove _ _ h) hk.2.2.1
          cases r₂ with
          | Ok u =>
            simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind, wp_pure,
              Post.loop_ok_inl]
            refine ⟨⟨trivial, trivial, trivial, ⟨hi₃.frame, hi₃.rest, hi₃.live, hi₃.dur,
              hi₃.writers, hi₃.sorted, hi₃.cover, fun b hb => hi₃.disc b (hpop b hb),
              fun b hb => hi₃.apart b (hpop b hb), hi₃.counts, hi₃.tail_ok, hi₃.store_out,
              hi₃.tail_cov, hi₃.len⟩⟩, ?_⟩
            have hne : self.discarded.size ≠ 0 := by
              intro h0
              rw [Array.eq_empty_of_size_eq_zero h0] at hbk
              cases hbk
            simp only [Array.size_pop]
            omega
          | Err e =>
            simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind, from_residual_err,
              wp_bind]
            refine wp_mono (hexit e _ g3 w₃ hi₃.rest (hi₃.weak hg)
              (fun _ => hi₃.counts) fun _ => ⟨hi₃.cp, hi₃.live, hi₃.store_out⟩) ?_ False.elim ?_
              False.elim
            · intro r₃ w₄ h₄
              simp only [Post.bind_ok, wp_pure]
              exact h₄
            · intro w₄ h₄
              exact h₄
        · intro w₃ hk
          exact hi₂.weak_crash hg hX hk
      | none =>
        simp only [wp_bind]
        refine wp_mono (Q := suffixPost n G lo home H T₀ Pc size' tail' new r₁) (wp_rustLoop_variant
          (Inv := fun s w' => s.2.1 = size' ∧ s.2.2.1 = tail' ∧ s.2.2.2.1 = bytes' ∧
            RInv n G lo home H T₀ Pc size' tail' c new r₁ s.1 w')
          (measure := fun s _ => s.1.pending.entries.length) ?_
          ⟨rfl, rfl, rfl, ⟨hi₂.frame, hi₂.rest, hi₂.live, hi₂.dur, hi₂.writers, hi₂.sorted,
            hi₂.cover, fun b hb => hi₂.disc b (hpop b hb),
            fun b hb => hi₂.apart b (hpop b hb), hi₂.counts, hi₂.tail_ok, hi₂.store_out,
            hi₂.tail_cov, hi₂.len⟩⟩) ?_
            False.elim ?_
          False.elim
        · rintro ⟨self₂, size₂, tail₂, bytes₂, k3⟩ w₃ ⟨hs, ht, hb, hi₃⟩
          simp only at hs ht hb
          subst hs ht hb
          have hpn : r₁.partition.name = G.part := hg.name
          have hsp : self₂.partition = r₁.partition := by
            have := hi₃.frame
            simp only [frameOf, Prod.mk.injEq] at this
            exact this.2.2.2.1
          have hdone : (∀ x ∈ self₂.pending.entries, x.1.toNat ≤ tail₂.toNat) →
              wp (bb200 self₂ size₂ tail₂ bytes₂ k3 >>= fun r12 => pure (Sum.inr r12))
              ((suffixPost n G lo home H T₀ Pc size₂ tail₂ new r₁).loop fun
                (s' : Recovery Storage A × U64 × U64 × U64 × Bool) w' =>
                (s'.2.1 = size₂ ∧ s'.2.2.1 = tail₂ ∧ s'.2.2.2.1 = bytes₂ ∧
                  RInv n G lo home H T₀ Pc size₂ tail₂ c new r₁ s'.1 w') ∧
                s'.1.pending.entries.length < self₂.pending.entries.length) w₃ := by
            intro hle
            rw [wp_bind]
            refine wp_mono (h200 self₂ k3 w₃ hi₃ hle) ?_ False.elim ?_ False.elim
            · intro r w' h
              simp only [Post.bind_ok, wp_pure]
              exact h
            · intro w' h
              exact h
          simp only [alloc.collections.btree.map.BTreeMap.last_key_value, pure_bind]
          cases hlast : self₂.pending.entries.getLast? with
          | none =>
            refine hdone fun x hx => ?_
            rw [List.getLast?_eq_none_iff.mp hlast] at hx
            cases hx
          | some kv =>
            obtain ⟨blob, wv⟩ := kv
            have hmem : (blob, wv) ∈ self₂.pending.entries := List.mem_of_getLast? hlast
            have hbelow : ∀ x ∈ self₂.pending.entries, x.1.toNat ≤ blob.toNat := by
              intro x hx
              obtain ⟨l', hl'⟩ := List.getLast?_eq_some_iff.mp hlast
              have hs := hi₃.sorted
              rw [hl'] at hs hx
              simp only [List.map_append, List.map_cons, List.map_nil, List.pairwise_append,
                List.pairwise_cons, List.mem_singleton] at hs
              rcases List.mem_append.mp hx with h | h
              · have := hs.2.2 x.1 (List.mem_map_of_mem h) blob rfl
                exact Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp this)
              · rw [List.mem_singleton.mp h]
                exact Nat.le_refl _
            by_cases hle : U64.le blob tail₂ = true
            · simp only [hle, ite_true]
              refine hdone fun x hx => Nat.le_trans (hbelow x hx) ?_
              have := (RInt.le_iff _ _).mp hle
              rw [toInt_eq_toNat, toInt_eq_toNat] at this
              omega
            · have hgt : tail₂.toNat < blob.toNat := by
                have : ¬ RInt.toInt blob ≤ RInt.toInt tail₂ :=
                  fun h => hle ((RInt.le_iff _ _).mpr h)
                rw [toInt_eq_toNat, toInt_eq_toNat] at this
                omega
              have hsome := removeEntry_of_mem hmem
              cases hrm2 : (Commonware.Std.Collections.removeEntry blob
                  self₂.pending.entries).1 with
              | none => rw [hrm2] at hsome; cases hsome
              | some wv' =>
              have hmem' : (blob, wv') ∈ self₂.pending.entries := removeEntry_some blob hrm2
              have hwv := hi₃.writers _ hmem'
              have hrest : ∀ x ∈ (Commonware.Std.Collections.removeEntry blob
                  self₂.pending.entries).2, x.1 ≠ blob ∧ x ∈ self₂.pending.entries :=
                fun x hx => ⟨key_ne_removeEntry hi₃.sorted hx, mem_removeEntry blob hx⟩
              have hi₄ : RInv n G lo home H T₀ Pc size₂ tail₂ c new r₁
                  { self₂ with pending := ⟨(Commonware.Std.Collections.removeEntry blob
                    self₂.pending.entries).2⟩ } w₃ :=
                ⟨hi₃.frame, hi₃.rest, hi₃.live, hi₃.dur,
                  fun x hx => hi₃.writers x (hrest x hx).2,
                  Commonware.Std.CollectionsLaws.sorted_remove blob hi₃.sorted,
                  Cover.remove_above hg hi₃.cover hgt, hi₃.disc,
                  fun b hb x hx => hi₃.apart b hb x (hrest x hx).2,
                  hi₃.counts.sub (removeEntry_sublist blob _),
                  (fun h0 => (hi₃.tail_ok h0).sub fun hno x hx => by
                    by_cases hxb : x.1 = blob
                    · rw [hxb]
                      intro he
                      rw [he] at hgt
                      omega
                    · exact hno x (mem_removeEntry_of_ne hx hxb)),
                  hi₃.store_out.sub (removeEntry_sublist blob _),
                  fun hlt => by
                    obtain ⟨x, hx, hxt, hxs⟩ := hi₃.tail_cov hlt
                    refine ⟨x, mem_removeEntry_of_ne hx fun he => ?_, hxt, hxs⟩
                    rw [he] at hxt
                    rw [hxt] at hgt
                    omega,
                  Nat.le_trans (removeEntry_sublist blob _).length_le hi₃.len⟩
              have hX : ∀ x ∈ (Commonware.Std.Collections.removeEntry blob
                  self₂.pending.entries).2, ¬ (Request.remove self₂.partition.name
                    (some (blobKey blob))).touches w₃.disk x.2.blob.val.id := by
                intro x hx
                rw [hsp, hpn]
                exact (hi₃.writers x (hrest x hx).2).untouched_remove hg.key (hrest x hx).1
              have hY : ∀ x ∈ (Commonware.Std.Collections.removeEntry blob
                  self₂.pending.entries).2, ¬ (· = wv'.blob.val.id) x.2.blob.val.id :=
                fun x hx => WrT.apart hg.key (hi₃.writers x (hrest x hx).2) hwv (hrest x hx).1
              simp only [hle, Bool.false_eq_true, ite_false,
                alloc.collections.btree.map.BTreeMap.remove_eq, pure_bind, hrm2, Partition.remove,
                wp_bind, wp_withDrop, wp_withDrops, wp_await]
              refine wp_mono (remove_m (n := n) (BP := BP G) (fun h => hg.hpart h.symm)
                self₂.partition blob (show self₂.partition.name = G.part by rw [hsp, hpn])
                hi₃.rest) ?_ False.elim ?_ False.elim
              · intro r₄ w₄ hk
                have hi₅ := hi₄.kept hg hX hk.1 hk.2.1 (outsideW_nil _ _) (fun _ h => nomatch h)
                  (fun h => by rw [hk.2.2.2]; exact room_after_remove _ _ h)
                  (fun h => by rw [hk.2.2.2]; exact empty_after_remove _ _ h) hk.2.2.1
                have hso₄ : CountsOut n r₁.checkpoint [(blob, wv')] w₄ :=
                  (hi₃.store_out.sub (List.singleton_sublist.mpr hmem')).of_cellsOut
                    (live_bufs hi₃.live) (hi₃.counts.sub (List.singleton_sublist.mpr hmem'))
                    hk.2.1 (outsideW_nil _ _) fun _ h => nomatch h
                have hFs₄ : ∀ c ∈ wv'.blob.strong.id :: Buf.foot w₄ (PagedInv.handles wv'),
                    c ∉ Buf.foot w₄ ((storeContract n).handles r₁.checkpoint.metadata) :=
                  fun c hc => by
                    rcases List.mem_cons.mp hc with rfl | hc
                    · exact (hso₄ _ List.mem_cons_self).1
                    · exact (hso₄ _ List.mem_cons_self).2 c hc
                have hfull₄ := (hi₃.counts.perm (removeEntry_perm hrm2)).of_cellsOut hk.2.1
                  (outsideW_nil _ _)
                have hroom₅ : ∀ {w₅ : World}, Kept n H (BP G) home (· = wv'.blob.val.id) w₄ w₅ →
                    StepQuiet w₄ w₅ → Room G.ps (nmOf G tail₂) w₄ → Room G.ps (nmOf G tail₂) w₅ :=
                  fun hk₅ hq₅ h => hq₅.room h fun j f hf hn => hk₅.others j f (fun he => by
                    obtain ⟨f0, hf0, hn0⟩ := hk.2.2.1.names.old j f _ hf hn trivial
                    exact WrT.ne_named hg.key hwv hf0 hn0 (fun h => by
                      have h' : tail₂ = blob := h
                      rw [h'] at hgt
                      omega) he) hf
                have hempty₅ : ∀ {w₅ : World}, Kept n H (BP G) home (· = wv'.blob.val.id) w₄ w₅ →
                    StepQuiet w₄ w₅ → Empty (nmOf G tail₂) w₄ → Empty (nmOf G tail₂) w₅ :=
                  fun hk₅ hq₅ h => hq₅.empty h fun j f hf hn => hk₅.others j f (fun he => by
                    obtain ⟨f0, hf0, hn0⟩ := hk.2.2.1.names.old j f _ hf hn trivial
                    exact WrT.ne_named hg.key hwv hf0 hn0 (fun h => by
                      have h' : tail₂ = blob := h
                      rw [h'] at hgt
                      omega) he) hf
                have ha₄ : wv'.blob.Alive w₄ :=
                  hfull₄.1.1 wv' (List.mem_map.mpr ⟨(blob, wv'), List.mem_cons_self, rfl⟩)
                cases r₄ with
                | Ok u =>
                  simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind]
                  rw [wp_bind]
                  refine wp_mono (drop_writer_m (n := n) hi₅.rest hwv.1 ha₄
                    (hfull₄.valid _ List.mem_cons_self) hfull₄.head_out) ?_ False.elim ?_
                    False.elim
                  · intro _ w₅ hk₅
                    have hi₆ := hi₅.kept hg hY hk₅.1 hk₅.2.1 hfull₄.outside_drop hFs₄
                      (hroom₅ hk₅.1 hk₅.2.2) (hempty₅ hk₅.1 hk₅.2.2) hk₅.2.2
                    simp only [Post.bind_ok, wp_pure]
                    exact ⟨⟨rfl, rfl, rfl, hi₆⟩, removeEntry_length blob hsome⟩
                  · intro w₅ hk₅
                    exact hi₅.weak_crash hg hY hk₅
                | Err e =>
                  simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind, from_residual_err]
                  rw [wp_bind]
                  refine wp_mono (drop_writer_m (n := n) hi₅.rest hwv.1 ha₄
                    (hfull₄.valid _ List.mem_cons_self) hfull₄.head_out) ?_ False.elim ?_
                    False.elim
                  · intro _ w₅ hk₅
                    have hi₆ := hi₅.kept hg hY hk₅.1 hk₅.2.1 hfull₄.outside_drop hFs₄
                      (hroom₅ hk₅.1 hk₅.2.2) (hempty₅ hk₅.1 hk₅.2.2) hk₅.2.2
                    simp only [Post.bind_ok]
                    rw [wp_bind]
                    refine wp_mono (hexit e _ k3 w₅ hi₆.rest (hi₆.weak hg)
                      (fun _ => hi₆.counts) fun _ => ⟨hi₆.cp, hi₆.live, hi₆.store_out⟩) ?_
                      False.elim ?_ False.elim
                    · intro r₃ w₆ h₆
                      simp only [Post.bind_ok, wp_pure]
                      exact h₆
                    · intro w₆ h₆
                      exact h₆
                  · intro w₅ hk₅
                    exact hi₅.weak_crash hg hY hk₅
              · intro w₄ hk
                exact hi₄.weak_crash hg hX hk
        · intro r w' h
          simp only [Post.bind_ok, wp_pure]
          exact h
        · intro w' h
          exact h
    have h129 : ∀ self f3 w₁, frameOf self = frameOf r₁ → RestH H (BP G) home w₁ →
        (storeContract n).Live r₁.checkpoint.metadata w₁ →
        CrashSafe (DurP n home new Pc) w₁ →
        Writers G H tail c self.pending.entries w₁ →
        (self.pending.entries.map Prod.fst).Pairwise (· < ·) →
        Cover G lo size self.pending.entries →
        (∀ b ∈ self.discarded, size.toNat ≤ b.toNat * G.perBlob) →
        (∀ b ∈ self.discarded, b ≠ tail → ∀ x ∈ self.pending.entries, x.1 ≠ b) →
        WApart self.pending.entries w₁ →
        (T₀ → OpenTail G r₁.partition self.pending tail w₁) →
        CountsOut n r₁.checkpoint self.pending.entries w₁ →
        (tail.toNat * G.perBlob < size.toNat →
          ∃ x ∈ self.pending.entries, x.1 = tail ∧ c ≤ PagedInv.sizeOf x.2) →
        self.pending.entries.length ≤ 2 ^ 56 →
        wp (bb129 self size tail bytes f3)
          (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ := by
      intro self f3 w₁ hfr hr₁ hl₁ hd₁ hw₁ hs₁ hc₁ hdisc happ hap₁ hot₁ hso₁ htc₁
        hlen₁
      have hret := Commonware.Std.CollectionsLaws.retain_eq self.discarded (fun b => b != tail)
        (Recovery.repair_to.closure_0.closure_1 (E := Storage) (A := A) tail) (fun x => rfl)
      simp only [bb129, hret]
      refine h136 _ f3 w₁ ⟨hfr, hr₁, hl₁, hd₁, hw₁, hs₁, hc₁,
        fun b hb => hdisc b (Array.mem_of_mem_filter hb), fun b hb => ?_, hap₁, hot₁, hso₁, htc₁,
        hlen₁⟩
      have h := Array.mem_filter.mp hb
      exact happ b h.1 (by simpa using h.2)
    have h72 : ∀ self f3 w₁, RInv n G lo home H T₀ Pc size tail c new r₁ self w₁ →
        self.pending.entries.length < 2 ^ 56 →
        c = 0 → ((∀ x ∈ self.pending.entries, x.1 ≠ tail) → AnchorEnv G r₁.partition tail w₁) →
        wp (bb72 self size tail bytes f3)
          (suffixPost n G lo home H T₀ Pc size tail new r₁) w₁ := by
      intro self f3 w₁ hi hl56 hc0 hA
      have hsp : self.partition = r₁.partition := by
        have := hi.frame
        simp only [frameOf, Prod.mk.injEq] at this
        exact this.2.2.2.1
      simp only [bb72, alloc.collections.btree.map.BTreeMap.entry_eq, pure_bind,
        alloc.collections.btree.map.entry.Entry.lends_eq]
      cases hfind : self.pending.entries.find?
          (fun e => Commonware.Std.Collections.hits tail e.1) with
      | some e =>
        simp only [entryMap]
        exact h129 _ f3 w₁ hi.frame hi.rest hi.live hi.dur hi.writers hi.sorted
          hi.cover hi.disc (fun b hb _ => hi.apart b hb) hi.counts hi.tail_ok hi.store_out
          hi.tail_cov hi.len
      | none =>
        have hno : ∀ x ∈ self.pending.entries, x.1 ≠ tail := by
          intro x hx he
          have h := List.find?_eq_none.mp hfind x hx
          rw [Commonware.Std.CollectionsLaws.hits_u64, he] at h
          exact h (beq_self_eq_true _)
        simp only [entryMap, Partition.open_recovery, pure_bind, wp_bind, wp_withDrop, wp_withDrops,
          wp_await]
        refine wp_mono (anchor_open (n := n) hg.key hg.hpart self.partition
          (by rw [hsp]; exact hg.name) (by rw [hsp]; exact hg.page) tail hi.rest hi.writers hno
          (hsp ▸ hA hno)) ?_ False.elim ?_ False.elim
        · rintro r₂ w₂ ⟨hr₂, hk₂, hw₂, hwa, hcells, hcnt₂⟩
          have hd₂ := durable_keptP hi.dur hk₂.2
          have hl₂ := (hk₂.liveRest hi.live hg.home_eq hi.rest.rest hr₂.rest ⟨hcells.1.1,
            fun c hm => hcells.1.2 c (Buf.foot_lt (live_bufs hi.live) c hm) List.not_mem_nil⟩).1
          have hap₂ := hi.counts.of_cellsOut hcells.1 (outsideW_nil _ _)
          cases r₂ with
          | Err e =>
            simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind, from_residual_err]
            exact hexit e _ _ w₂ hr₂ (hg.weak hi.cover hw₂.backed hd₂) (fun _ => hap₂)
              fun _ => ⟨hi.cp, hl₂, hi.store_out.of_cellsOut (live_bufs hi.live) hi.counts
                hcells.1 (outsideW_nil _ _) fun _ h => nomatch h⟩
          | Ok wa =>
            have hwa₂ := hwa wa rfl
            obtain ⟨hnew, hffa⟩ := hcells.2 wa rfl
            have hapa : WApart ((tail, wa) :: self.pending.entries) w₂ :=
              hi.counts.cons_open hcells.1 hnew hffa hwa₂.alive hwa₂.bufs hwa₂.out
            have hso₂ : CountsOut n r₁.checkpoint ((tail, wa) :: self.pending.entries) w₂ :=
              hi.store_out.cons_open (live_bufs hi.live) hi.counts hcells.1 hnew hffa
            have hY : ∀ x ∈ self.pending.entries, ¬ (· = wa.blob.val.id) x.2.blob.val.id :=
              fun x hx => WrT.apart hg.key (hw₂ x hx) hwa₂ (hno x hx)
            simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind]
            rw [wp_bind_withDrops, wp_call_await]
            refine wp_mono (sync_m (n := n) hr₂ hwa₂) ?_ False.elim ?_ False.elim
            · rintro r₃ w₃ ⟨hk₃, -, hok₃, hcells₃, hq₃⟩
              have hd₃ := durable_keptP hd₂ hk₃.home.2
              have hl₃ := hso₂.live_head hk₃ hr₂ hl₂ hg.home_eq hcells₃.cellsOut
              cases r₃ with
              | Err e =>
                have hc₃ : Buf.CellsOut (wa.blob.strong.id :: Buf.foot w₂ (PagedInv.handles wa))
                    w₂ w₃ := hcells₃
                have hw₃ := hw₂.kept_cells hY hk₃ hc₃ hapa.outside_drop
                simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
                  core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                  commonware_storage.journal.Error.From_commonware_runtime_Error.from]
                exact hexit _ _ _ w₃ hk₃.rest (hg.weak hi.cover hw₃.backed hd₃)
                  (fun _ => hapa.drop_head hc₃) fun _ =>
                    ⟨hi.cp, hl₃, hso₂.drop_head (live_bufs hl₂) hapa hc₃⟩
              | Ok wa' =>
                obtain ⟨hc₃, hff₃⟩ := hcells₃
                have hw₃ := hw₂.kept_cells hY hk₃ hc₃ hapa.outside_tip
                obtain ⟨hbl, -, hwa', -⟩ := hok₃ wa' rfl
                have hnone := insertEntry_none (k := tail) (v := wa') hno
                simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind,
                  alloc.collections.btree.map.entry.VacantEntry.insert]
                refine h129 _ f3 w₃ hi.frame hk₃.rest hl₃ hd₃ (fun x hx => ?_)
                  (Commonware.Std.CollectionsLaws.sorted_insert tail wa' hi.sorted)
                  (fun b hb hlt => ?_) hi.disc (fun b hb hbt x hx => ?_)
                  ((hapa.step_head hc₃ hff₃ hbl hwa'.bufs).perm
                    (R3Pub.insertEntry_perm tail wa' _ hnone).symm)
                  (fun h0 => ⟨(hi.tail_ok h0).page_pos, (hi.tail_ok h0).cap,
                    fun hno' => absurd rfl (hno' _ (mem_insertEntry_self tail wa' _)),
                    fun hno' => absurd rfl (hno' _ (mem_insertEntry_self tail wa' _)),
                    let ⟨x, hx⟩ := hcnt₂ wa rfl; ⟨x, hq₃.cnt (hsp ▸ hx)⟩⟩)
                  ((hso₂.step_head (live_bufs hl₂) hapa hc₃ hff₃ hbl).perm
                    (R3Pub.insertEntry_perm tail wa' _ hnone).symm)
                  (fun _ => ⟨(tail, wa'), mem_insertEntry_self tail wa' _, rfl,
                    by rw [hc0]; exact Nat.zero_le _⟩)
                  (by rw [(R3Pub.insertEntry_perm tail wa' _ hnone).length_eq]; exact hl56)
                · rcases mem_insertEntry tail wa' hx with h | h
                  · exact hw₃ x h
                  · subst h
                    unfold need
                    simp only [Nat.lt_irrefl, ite_false, ite_true, hc0]
                    exact hwa'
                · obtain ⟨x, hx, hxb, hxs⟩ := hi.cover b hb hlt
                  exact ⟨x, mem_insertEntry_of_ne hx (hno x hx), hxb, hxs⟩
                · rcases mem_insertEntry tail wa' hx with h | h
                  · exact hi.apart b hb x h
                  · subst h
                    exact fun he => hbt he.symm
            · rintro w₃ ⟨hk₃, -⟩
              exact hg.weak hi.cover (hw₂.backed_crash hY hk₃) (durable_keptP hd₂ hk₃.old)
        · rintro w₂ ⟨hold, hb₂⟩
          exact hg.weak hi.cover hb₂ (durable_keptP hi.dur hold)
    intro self f3 w₁ hi hanch hl56
    simp only [bb64]
    by_cases heq : (size == self.bounds.start) = true
    · have hst : size = r₁.bounds.start := by
        have h1 : size = self.bounds.start := by simpa using heq
        have := hi.frame
        simp only [frameOf, Prod.mk.injEq] at this
        rw [h1, this.2.2.2.2.1]
      obtain ⟨hc0, hA⟩ := hanch hst
      simp only [heq, ite_true, alloc.vec.Vec.is_empty, pure_bind]
      by_cases hemp : (self.discarded.size == 0) = true
      · simp only [hemp, ite_true, Commonware.Std.CollectionsLaws.keys_eq, pure_bind]
        rw [wp_bind]
        refine Commonware.Std.IterLaws.wp_any Commonware.Std.CollectionsLaws.pureNext_keys
          (fun b => U64.gt b tail) _ (fun x => rfl) _ (fun it' => ?_)
        simp only [Post.bind_ok]
        split
        next hany =>
          refine h72 self f3 w₁ hi hl56 hc0 fun hno => hA hno (.inr ?_)
          obtain ⟨b, hb, hgt⟩ := List.any_eq_true.mp hany
          obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hb
          refine ⟨x, hx, (lt_iff_toInt _ _).mpr ?_⟩
          unfold U64.gt RInt.gt at hgt
          exact of_decide_eq_true hgt
        · exact h136 self f3 w₁ hi
      · simp only [hemp, Bool.false_eq_true, ite_false]
        exact h72 self f3 w₁ hi hl56 hc0 fun hno =>
          hA hno (.inl fun he => hemp (by rw [he]; rfl))
    · simp only [heq, Bool.false_eq_true, ite_false]
      exact h136 self f3 w₁ hi
  -- The facts of the call.
  have hpb0 : RInt.toInt r.cfg.items_per_blob.val ≠ 0 := by
    rw [toInt_eq_toNat, ← hr.per_blob]
    have := hr.per_blob_pos
    omega
  have htail_r : (repairTail r max_size).toNat = (retained r max_size).toNat / G.perBlob := by
    have h := toInt_blobOf (retained r max_size) r.cfg.items_per_blob.val
    simp only [toInt_eq_toNat] at h
    unfold repairTail
    rw [hr.per_blob]
    exact_mod_cast h
  have hc0 : retained r max_size = r.bounds.start →
      G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat = 0 := by
    intro hst
    have hal := hr.aligned
    rw [← hst] at hal
    have hle : (repairTail r max_size).toNat * G.perBlob ≤ (retained r max_size).toNat := by
      rw [htail_r]
      exact Nat.div_mul_le_self _ _
    unfold Geom.bytesBelow
    rw [show (retained r max_size).toNat - (repairTail r max_size).toNat * G.perBlob = 0 by
      omega]
    simp
  have hwm : WmLe (repairEntries n r max_size) (retained r max_size) := by
    intro x hx
    unfold repairEntries at hx
    rw [wmOf_persisted] at hx
    cases hx
    unfold loweredWm
    rw [toInt_umin]
    omega
  have hbb : CrashSafe (fun d => Backed G lo d (retained r max_size)) w :=
    backed_of_cover hr.cover htail_r hr.per_blob_pos rfl hr.writers.backed
  have hweak0 : Weak n G lo home (retained r max_size) (umax b0 (retained r max_size)) w := by
    intro d hd
    obtain ⟨h1, h2, h4⟩ := hs0 d hd
    have h3 := hbb d hd
    refine ⟨h1.mono (by rw [toInt_umax]; omega), ?_, h3, h4⟩
    unfold umax
    split <;> assumption
  have hweak_oon : ∀ w₁, BackedKept (Backed G lo) w w₁ →
      OldOrNewOr ((storeContract n).durable home) w w₁ (repairEntries n r max_size)
        (fun d => repairTorn n r max_size w (copiesView home.partition d)) →
      CrashSafe (fun d => Opens home.partition d ∨
        repairTorn n r max_size w (copiesView home.partition d)) w₁ →
      WeakT n G lo home (retained r max_size) (umax b0 (retained r max_size))
        (repairTorn n r max_size w) w₁ := by
    intro w₁ hbk hoon hop₁ d hd
    have hb1 := hbk _ (fun d hd => (hweak0 d hd).2.1) d hd
    have hb2 := hbk _ (fun d hd => (hweak0 d hd).2.2.1) d hd
    rcases hoon d hd with ⟨d0, hd0, he⟩ | hnew | ht
    · refine ⟨.inl ?_, hb1, hb2, hop₁ d hd⟩
      unfold R3Pub.dur
      rw [he]
      exact (hweak0 d0 hd0).1
    · refine ⟨.inl ?_, hb1, hb2, hop₁ d hd⟩
      unfold R3Pub.dur
      rw [hnew]
      exact hwm.mono (by rw [toInt_umax]; omega)
    · exact ⟨.inr ht, hb1, hb2, hop₁ d hd⟩
  have hexit₀ : ∀ (e : JError) self f3 w₁ (b : U64), RestH H (BP G) home w₁ →
      WeakT n G lo home (retained r max_size) b (repairTorn n r max_size w) w₁ →
      (true = true → WApart self.pending.entries w₁) →
      (f3 = true → self.checkpoint = r.checkpoint ∧
        (storeContract n).Live r.checkpoint.metadata w₁ ∧
        CountsOut n r.checkpoint self.pending.entries w₁) →
      wp (bb300 (.Err e) self f3) (repairPostM n G lo home H r max_size w) w₁ :=
    fun e self f3 w₁ b hr₁ hw hp hcp => h300 _ (fun _ _ h h' => h.quiet h') _ self
      f3 _ w₁ hr₁ hw hp
      (fun h3 => by obtain ⟨he, hl, hc⟩ := hcp h3; rw [he]; exact ⟨hl, hc⟩)
      (fun w' hr' h => ⟨hr', ⟨b, h⟩, fun r' he => nomatch he⟩) (fun w' h => ⟨b, h⟩)
  -- After the commit: the removal phase.
  have hfinish : ∀ (cp₁ : Checkpoint Storage) (bytes : U64) w₁,
      bytes.toNat = G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat →
      RestH H (BP G) home w₁ → (storeContract n).Live cp₁.metadata w₁ →
      ((storeContract n).abs cp₁.metadata).home = home →
      ((storeContract n).abs cp₁.metadata).staged = repairEntries n r max_size →
      ((storeContract n).abs r.checkpoint.metadata).headroom ≤
        ((storeContract n).abs cp₁.metadata).headroom + 1 →
      CrashSafe (DurP n home (repairEntries n r max_size) (NoRepTorn n r max_size w)) w₁ →
      Writers G H (repairTail r max_size)
        (G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat)
        r.pending.entries w₁ →
      (retained r max_size = r.bounds.start →
        (∀ x ∈ r.pending.entries, x.1 ≠ repairTail r max_size) →
        (r.discarded ≠ #[] ∨ ∃ x ∈ r.pending.entries, repairTail r max_size < x.1) →
        AnchorEnv G r.partition (repairTail r max_size) w₁) →
      (OpenTail G r.partition r.pending (repairTail r max_size) w →
        OpenTail G r.partition r.pending (repairTail r max_size) w₁) →
      WApart r.pending.entries w₁ → CountsOut n cp₁ r.pending.entries w₁ →
      ∀ f3,
        wp (bb64 { r with watermark := loweredWm r max_size, checkpoint := cp₁ }
          (retained r max_size) (repairTail r max_size) bytes f3)
          (repairPostM n G lo home H r max_size w) w₁ := by
    intro cp₁ bytes w₁ hbytes hr₁ hl₁ hh₁ hst₁ hroom₁ hd₁ hw₁ hA₁ hT₁ hap₁ hso₁ f3
    have hg : Geo n G home (retained r max_size) (repairTail r max_size)
        (G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat)
        (repairEntries n r max_size)
        { r with watermark := loweredWm r max_size, checkpoint := cp₁ } :=
      ⟨hr.hpart, hr.part, hr.page, hr.key, hr.per_blob_pos, htail_r, rfl, hwm, hh₁⟩
    have htc : (repairTail r max_size).toNat * G.perBlob < (retained r max_size).toNat →
        ∃ x ∈ r.pending.entries, x.1 = repairTail r max_size ∧
          G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat ≤
            PagedInv.sizeOf x.2 := fun hlt => by
      obtain ⟨x, hx, hxb, hxs⟩ := hr.cover_start _
        (Nat.div_le_of_le_mul (by rw [Nat.mul_comm]; exact hr.aligned)) hlt
      exact ⟨x, hx, UInt64.toNat_inj.mp hxb, hxs⟩
    refine wp_mono (hsuffix (OpenTail G r.partition r.pending (repairTail r max_size) w)
      (NoRepTorn n r max_size w) _ _ _ bytes _ _ hg hbytes _ f3 w₁
      ⟨rfl, hr₁, hl₁, hd₁, hw₁, hr.sorted, hr.cover, hr.disc, hr.apart, hap₁, hT₁, hso₁, htc,
        Nat.le_of_lt hr.len⟩
      (fun hst => ⟨hc0 hst, hA₁ hst⟩) hr.len) ?_ False.elim ?_ False.elim
    · rintro res w' ⟨hr', hw', hfrm⟩
      refine ⟨hr', ⟨_, hw'.1.weakT _⟩, fun r' he => ?_⟩
      obtain ⟨hfr, hl', hd', hwr', hc', hap', hot', hts', hlen', hso', hsrt'⟩ := hfrm r' he
      simp only [frameOf, Prod.mk.injEq] at hfr
      obtain ⟨h1, h2, h3, h4, h5, h6, h7⟩ := hfr
      exact ⟨⟨h5, h6, h2, h7, h4, rfl, h3 ▸ hl', h3 ▸ hh₁, h3 ▸ hst₁, h3 ▸ hroom₁⟩,
        fun d h => ⟨(hd' d h).1, (hd' d h).2.1⟩, hwr',
        hc', hap', fun h0 => by rw [h4]; exact hot' h0, hts',
        Nat.lt_of_le_of_lt hlen' (by decide), h3 ▸ hso', hsrt'⟩
    · intro w' h
      exact ⟨_, h.1.weakT _⟩
  -- The pin of the commit in every world the call passes through. Before the commit no crash
  -- state shows its torn image, an exit closes blobs at rest, and after the commit every crash
  -- state of the removal phase shows the copies the commit left (`NoRepTorn`, by the runs of
  -- every oracle tape).
  have hps := R3Pub.home_staged (staged_persistS (storeContract n) r.checkpoint
    r.cfg.items_per_blob.val r.bounds.start (loweredWm r max_size))
    ((storeContract n).valid_of_live _ _ hr.live) hr.home_eq
  have hV : ∀ v, CrashSafe (fun d => NoRepTorn n r max_size w (copiesView home.partition d)) v →
      CopyPin (fun d => repairTorn n r max_size w (copiesView home.partition d))
        home.partition v :=
    fun v h d hd ht => absurd ht (h d hd)
  have hnt0 : CrashSafe (fun d => NoRepTorn n r max_size w (copiesView home.partition d)) w :=
    fun d hd ht => ((staged_persistS (storeContract n) r.checkpoint r.cfg.items_per_blob.val
      r.bounds.start (loweredWm r max_size)).2.1 w hr.live).1.not_collision hd
      ((tornAt_iff _ w d).mp ((R3Pub.tornView_iff (n := n) hps).mp ht))
  have hexitA : ∀ ret self f3 w₁, w₁.pending = [] →
      CopyPin (fun d => repairTorn n r max_size w (copiesView home.partition d))
        home.partition w₁ →
      (bb300 ret self f3).Always
        (CopyPin (fun d => repairTorn n r max_size w (copiesView home.partition d))
          home.partition) w₁ :=
    fun ret self f3 w₁ hi hv => (M.Within.always (stable_quietClose (copyPin_congr _ _)
      (copyPin_close _ _)) (exit_within ret self true true f3 true true) ⟨hv, hi⟩).mono
      fun _ h => h.1
  have hKA : ∀ (cp₁ : Checkpoint Storage) (bytes : U64) w₁ f3,
      bytes.toNat = G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat →
      RestH H (BP G) home w₁ → (storeContract n).Live cp₁.metadata w₁ →
      ((storeContract n).abs cp₁.metadata).home = home →
      CrashSafe (DurP n home (repairEntries n r max_size) (NoRepTorn n r max_size w)) w₁ →
      Writers G H (repairTail r max_size)
        (G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat)
        r.pending.entries w₁ →
      (retained r max_size = r.bounds.start →
        (∀ x ∈ r.pending.entries, x.1 ≠ repairTail r max_size) →
        (r.discarded ≠ #[] ∨ ∃ x ∈ r.pending.entries, repairTail r max_size < x.1) →
        AnchorEnv G r.partition (repairTail r max_size) w₁) →
      WApart r.pending.entries w₁ → CountsOut n cp₁ r.pending.entries w₁ →
      (bb64 { r with watermark := loweredWm r max_size, checkpoint := cp₁ }
          (retained r max_size) (repairTail r max_size) bytes f3).Always
        (CopyPin (fun d => repairTorn n r max_size w (copiesView home.partition d))
          home.partition) w₁ := by
    intro cp₁ bytes w₁ f3 hbytes hr₁ hl₁ hh₁ hd₁ hw₁ hA₁ hap₁ hso₁
    have hg : Geo n G home (retained r max_size) (repairTail r max_size)
        (G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat)
        (repairEntries n r max_size)
        { r with watermark := loweredWm r max_size, checkpoint := cp₁ } :=
      ⟨hr.hpart, hr.part, hr.page, hr.key, hr.per_blob_pos, htail_r, rfl, hwm, hh₁⟩
    have htc : (repairTail r max_size).toNat * G.perBlob < (retained r max_size).toNat →
        ∃ x ∈ r.pending.entries, x.1 = repairTail r max_size ∧
          G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat ≤
            PagedInv.sizeOf x.2 := fun hlt => by
      obtain ⟨x, hx, hxb, hxs⟩ := hr.cover_start _
        (Nat.div_le_of_le_mul (by rw [Nat.mul_comm]; exact hr.aligned)) hlt
      exact ⟨x, hx, UInt64.toNat_inj.mp hxb, hxs⟩
    have hi : RInv n G lo home H False (NoRepTorn n r max_size w) (retained r max_size)
        (repairTail r max_size)
        (G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat)
        (repairEntries n r max_size)
        { r with watermark := loweredWm r max_size, checkpoint := cp₁ }
        { r with watermark := loweredWm r max_size, checkpoint := cp₁ } w₁ :=
      ⟨rfl, hr₁, hl₁, hd₁, hw₁, hr.sorted, hr.cover, hr.disc, hr.apart, hap₁, False.elim, hso₁,
        htc, Nat.le_of_lt hr.len⟩
    refine (R3Pub.always_of_tapes (R := fun _ v => CrashSafe (fun d =>
      NoRepTorn n r max_size w (copiesView home.partition d)) v) (fun τ => ?_)
      (fun _ _ h => h) hr₁.wf).mono hV
    refine wp_mono (hsuffix False (NoRepTorn n r max_size w) _ _ _ bytes _ _ hg hbytes _ f3 _
      (hi.withTape τ) (fun hst => ⟨hc0 hst, fun hno hdi => ?_⟩) hr.len) (fun _ _ h => h.2.1.2)
      id (fun _ h => h.2) id
    have ha := hA₁ hst hno hdi
    exact ⟨ha.ps0, ha.cap, ha.room, ha.cnt⟩
  -- The code before the commit.
  simp only [self3, ttrue, msz, t6, t7, t11, t16, t43, ord_min_eq, pure_bind]
  by_cases hlt : U64.lt (umin r.bounds.«end» max_size) r.bounds.start = true
  · simp only [hlt, ite_true]
    exact ⟨hexit₀ _ _ _ w _ hr.rest (hweak0.weakT _) (fun _ => hr.counts)
      fun _ => ⟨rfl, hr.live, hr.store_apart⟩, hexitA _ _ _ w hr.rest.rest.idle (hV w hnt0)⟩
  · have hge : RInt.toInt r.bounds.start ≤ RInt.toInt (umin r.bounds.«end» max_size) :=
      Int.not_lt.mp fun h => hlt ((RInt.lt_iff _ _).mpr h)
    obtain ⟨first, hfirst, hfv, hfle⟩ := firstIn_blobOf r.bounds.start
      (umin r.bounds.«end» max_size) r.cfg.items_per_blob.val hpb0
    have hsub : U64.sub (umin r.bounds.«end» max_size) first = pure (RInt.ofInt
        (RInt.toInt (umin r.bounds.«end» max_size) - RInt.toInt first)) := by
      have := hfle hge
      have := toInt_le_max (umin r.bounds.«end» max_size)
      have := toInt_nonneg first
      exact check_eq_pure (by omega) (by omega)
    simp only [hlt, Bool.false_eq_true, ite_false, core.num.nonzero.NonZero.get,
      position_to_blob_eq _ _ hpb0, first_in_blob_eq, pure_bind, hfirst, FixedRecovery.branch_ok,
      hsub, items_to_bytes_eq hA]
    cases hbytes : firstPos (RInt.ofInt
        (RInt.toInt (umin r.bounds.«end» max_size) - RInt.toInt first)) (chunk A) with
    | Err e =>
      simp only [FixedRecovery.branch_err, pure_bind, jp, self3, ttrue, from_residual_err]
      exact ⟨hexit₀ _ _ _ w _ hr.rest (hweak0.weakT _) (fun _ => hr.counts)
        fun _ => ⟨rfl, hr.live, hr.store_apart⟩, hexitA _ _ _ w hr.rest.rest.idle (hV w hnt0)⟩
    | Ok bytes =>
      have hbv : RInt.toInt bytes =
          (RInt.toInt (retained r max_size) - RInt.toInt first) * RInt.toInt (chunk A) := by
        have h0 : 0 ≤ RInt.toInt (umin r.bounds.«end» max_size) - RInt.toInt first := by
          have := hfle hge
          omega
        have h1 := toInt_le_max (umin r.bounds.«end» max_size)
        have h2 := toInt_nonneg first
        unfold firstPos at hbytes
        split at hbytes
        · rename_i hfit
          cases hbytes
          rw [toInt_ofInt_u64 h0 (by omega)] at hfit
          rw [toInt_ofInt_u64 (by
            rw [toInt_ofInt_u64 h0 (by omega)]
            exact Int.mul_nonneg h0 (toInt_nonneg _)) (by
            rw [toInt_ofInt_u64 h0 (by omega)]
            exact hfit), toInt_ofInt_u64 h0 (by omega)]
          rfl
        · cases hbytes
      have hbn := (bytes_eq (A := A) hr.per_blob hr.per_blob_pos hr.item hr.aligned hfv hbv).1
      simp only [FixedRecovery.branch_ok, pure_bind, is_multiple_eq,
        core.bool.Bool.then_some_eq,
        watermark_eq (storeContract n) _ ((storeContract n).valid_of_live _ _ hr.live), optNe_eq,
        boundary_hint_eq (storeContract n) _ ((storeContract n).valid_of_live _ _ hr.live)]
      have h34 : wpv (CopyPin (fun d => repairTorn n r max_size w (copiesView home.partition d))
          home.partition)
          (bb34 { r with watermark := umin r.watermark (umin r.bounds.«end» max_size) }
          (umin r.bounds.«end» max_size) r.cfg.items_per_blob.val
          (blobOf (umin r.bounds.«end» max_size) r.cfg.items_per_blob.val) bytes) (repairPostM n G lo home H r max_size w) w := by
        simp only [bb34, tfalse, ttrue, persist_call, pure_bind, wpv_bind, wpv_withDrop,
          wpv_withDrops, Future.await]
        have hboth := persist_both (N := n) (home := home) (Backed := Backed G lo)
          (Rest := RestH H (BP G) home)
          (syncFrame_la home hr.hpart (Journal.Model.backed_localTo G lo))
          (commitRest_h H (BP G) home) r.checkpoint r.cfg.items_per_blob.val r.bounds.start
          (loweredWm r max_size) hr.live hr.home_eq hr.room hr.fits hr.rest
        have hfiles := persist_files (n := n) hr.hpart r.checkpoint r.cfg.items_per_blob.val
          r.bounds.start (loweredWm r max_size) hr.live hr.home_eq hr.room hr.fits
        have hanc' : wp (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val
              r.bounds.start (loweredWm r max_size))
            { ok := fun _ w' => retained r max_size = r.bounds.start →
                (∀ x ∈ r.pending.entries, x.1 ≠ repairTail r max_size) →
                (r.discarded ≠ #[] ∨ ∃ x ∈ r.pending.entries, repairTail r max_size < x.1) →
                AnchorEnv G r.partition (repairTail r max_size) w', panic := True,
              crash := fun _ => True, div := True } w := by
          by_cases hst : retained r max_size = r.bounds.start ∧
              (∀ x ∈ r.pending.entries, x.1 ≠ repairTail r max_size) ∧
              (r.discarded ≠ #[] ∨ ∃ x ∈ r.pending.entries, repairTail r max_size < x.1)
          · exact wp_mono (persist_anchor (n := n) hr.hpart r.checkpoint _ _ _ hr.live hr.home_eq
              hr.room hr.fits (hr.anchor hst.1 hst.2.1 hst.2.2)) (fun _ _ h _ _ _ => h) id
              (fun _ h => h) id
          · refine wp_any hfiles _ ?_ ?_ ?_ ?_
            · intro _ _ h1 h2 h3
              exact absurd ⟨h1, h2, h3⟩ hst
            all_goals intros; trivial
        have hT' : wp (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val
              r.bounds.start (loweredWm r max_size))
            { ok := fun _ w' => OpenTail G r.partition r.pending (repairTail r max_size) w →
                OpenTail G r.partition r.pending (repairTail r max_size) w', panic := True,
              crash := fun _ => True, div := True } w := by
          by_cases h0 : OpenTail G r.partition r.pending (repairTail r max_size) w
          · exact wp_mono (persist_openTail (n := n) hr.hpart r.checkpoint _ _ _ hr.live
              hr.home_eq hr.room hr.fits h0) (fun _ _ h _ => h) id (fun _ h => h) id
          · refine wp_any hfiles _ ?_ ?_ ?_ ?_
            · intro _ _ h
              exact absurd h h0
            all_goals intros; trivial
        have hsafe := persist_safe (storeContract n) r.checkpoint r.cfg.items_per_blob.val
          r.bounds.start (loweredWm r max_size) hr.live hr.room hr.fits
        have hps := R3Pub.home_staged (staged_persistS (storeContract n) r.checkpoint
          r.cfg.items_per_blob.val r.bounds.start (loweredWm r max_size))
          ((storeContract n).valid_of_live _ _ hr.live) hr.home_eq
        have hoor : ∀ w₁, OldOrNewOr (durableOf (storeContract n) r.checkpoint) w w₁
            (persisted ((storeContract n).abs r.checkpoint.metadata).staged
              r.cfg.items_per_blob.val r.bounds.start (loweredWm r max_size))
            ((storeContract n).Torn (persistS (storeContract n) r.checkpoint
              r.cfg.items_per_blob.val r.bounds.start (loweredWm r max_size)).metadata w) →
            OldOrNewOr ((storeContract n).durable home) w w₁ (repairEntries n r max_size)
              (fun d => repairTorn n r max_size w (copiesView home.partition d)) := by
          intro w₁ h
          rw [durableOf_home hr.home_eq] at h
          exact h.mono fun _ ht => R3Pub.tornView_of ht hps
        have hopens := opens_persist (n := n) r.checkpoint r.cfg.items_per_blob.val
          r.bounds.start (loweredWm r max_size) hr.live hr.room hr.fits hr.home_eq
          fun d hd => (hs0 d hd).2.2
        have hcells := persist_foot (n := n) r.checkpoint r.cfg.items_per_blob.val
          r.bounds.start (loweredWm r max_size) hr.live hr.room hr.fits hr.store_bufs
        have hbs : ∀ x ∈ r.pending.entries, Buf.Bufs w (PagedInv.handles x.2) :=
          fun x hx => (hr.writers x hx).bufs
        -- The commit in every world it passes through (`persist_pinS`).
        have hps0 : (persistS (storeContract 0) r.checkpoint r.cfg.items_per_blob.val
            r.bounds.start (loweredWm r max_size)).metadata._0.partition = home.partition := hps
        have hApin : (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val
            r.bounds.start (loweredWm r max_size)).Always
            (CopyPin (fun d => repairTorn n r max_size w (copiesView home.partition d))
              home.partition) w := by
          have h := persist_pinS r.checkpoint r.cfg.items_per_blob.val r.bounds.start
            (loweredWm r max_size) hr.live hr.room hr.fits
            (Tame.of_pending_nil hr.rest.wf hr.rest.rest.idle)
          rw [hps0] at h
          exact h.mono fun v hv d hd ht => hv d hd ((R3Pub.tornView_iff (n := n) hps).mp ht)
        refine wpv_mono ⟨wp_result (wp_and (wp_and (wp_and (wp_and (wp_and (wp_and hboth hfiles)
            hanc') hT') hsafe) hopens) hcells), hApin⟩ ?_
          (fun h => h.1.1.1.1.1.1.1.1.elim) ?_ (fun h => h.1.1.1.1.1.1.1.1.elim) (fun _ h => h)
        · rintro r₁ w₁ ⟨⟨⟨⟨⟨⟨⟨⟨⟨hcm, hfr⟩, hr₁⟩, hf₁⟩, hA₁⟩, hT₁⟩, hs₁⟩, hop₁⟩, hcw₁, hff₁⟩,
            hres₁⟩
          have hap₁ := hr.counts.of_cellsOut hcw₁ hr.store_apart
          cases r₁ with
          | Err e =>
            simp only [Post.bindV_ok, FixedRecovery.branch_err, pure_bind, from_residual_err]
            exact ⟨hexit₀ _ _ _ w₁ _ hr₁ (hweak_oon w₁ hfr (hoor w₁ hs₁)
              fun d hd => R3Pub.opensOr_tornView_self (hop₁ d hd) hps) (fun _ => hap₁)
              (fun h => by cases h), hexitA _ _ _ w₁ hr₁.rest.idle (hApin.result_ok hres₁)⟩
          | Ok cp₁ =>
            obtain ⟨hl₁, hst₁, hh₁, hinf₁, hroom₁, hdur₁⟩ := hcm
            rw [durableOf_home hr.home_eq] at hdur₁
            have hso₁ : CountsOut n cp₁ r.pending.entries w₁ := fun x hx => by
              have hv := hbs x hx
              refine ⟨(hff₁ cp₁ rfl).not_mem (hr.store_apart x hx).1 (hr.counts.lt x hx),
                fun c hc => ?_⟩
              rw [Buf.foot_keeps hv ⟨hcw₁.1, fun c' hm => hcw₁.2 c' (Buf.foot_lt hv c' hm)
                ((hr.store_apart x hx).2 c' hm)⟩] at hc
              exact (hff₁ cp₁ rfl).not_mem ((hr.store_apart x hx).2 c hc) (Buf.foot_lt hv c hc)
            simp only [Post.bindV_ok, FixedRecovery.branch_ok, pure_bind]
            -- The commit landed: every crash state shows the copies of the idle store, and
            -- one of them is a whole crash, so no crash state shows its torn image.
            have hnt₁ : CrashSafe (fun d => NoRepTorn n r max_size w
                (copiesView home.partition d)) w₁ := by
              have hpin := hApin.result_ok hres₁
              have hpart : cp₁.metadata._0.partition = home.partition := by
                rw [← hh₁.trans hr.home_eq]; rfl
              have hq : cp₁.metadata._0.state.pending = none := by
                have h : inflightIn cp₁.metadata w₁ = none := hinf₁
                simp only [inflightIn, inflightAt, ite_eq_right_iff, reduceCtorEq,
                  imp_false] at h
                simpa using h
              have hidle : LiveIdle cp₁.metadata w₁ := Live.idle_of_none hl₁.1 hq
              intro d₁ hd₁ ht
              obtain ⟨nm, hnm, -, htorn⟩ := hpin d₁ hd₁ ht
              refine not_tornAt_of_agree hr₁.rest.idle (fun e he => ?_) htorn
              have hc : ∀ i, i < 2 → copyBytes e home.partition i = copyBytes d₁ home.partition i :=
                fun i hi => by
                  rw [← hpart]
                  exact (hidle.copyBytes_crash he hi).trans (hidle.copyBytes_crash hd₁ hi).symm
              simp only [Interface.Metadata.blobNames, List.mem_cons, List.not_mem_nil,
                or_false] at hnm
              rcases hnm with rfl | rfl
              · exact congrArg (fun b => [b]) (hc 0 (by decide))
              · exact congrArg (fun b => [b]) (hc 1 (by decide))
            have hw₁ : Writers G H (repairTail r max_size)
                (G.bytesBelow (repairTail r max_size).toNat (retained r max_size).toNat)
                r.pending.entries w₁ :=
              fun x hx => (hr.writers x hx).kept_files hf₁.kept hr₁
                (keeps_of_cellsOut hcw₁ (hbs x hx) (hr.store_apart x hx).2)
                (countKept_of_cellsOut hcw₁ (hbs x hx) (hr.store_apart x hx).1
                  (hr.store_apart x hx).2)
            exact ⟨hfinish cp₁ bytes w₁ hbn hr₁ hl₁ (hh₁.trans hr.home_eq) hst₁ hroom₁
              (fun d hd => ⟨hdur₁ d hd, hop₁ d hd, hnt₁ d hd⟩) hw₁ hA₁ hT₁ hap₁ hso₁ _,
              hKA cp₁ bytes w₁ _ hbn hr₁ hl₁ (hh₁.trans hr.home_eq)
                (fun d hd => ⟨hdur₁ d hd, hop₁ d hd, hnt₁ d hd⟩) hw₁ hA₁ hap₁ hso₁⟩
        · rintro w₁ ⟨⟨⟨⟨⟨⟨⟨⟨-, hfr⟩, -⟩, -⟩, -⟩, -⟩, hs₁⟩, hop₁⟩, -⟩
          exact ⟨_, hweak_oon w₁ hfr (hoor w₁ hs₁) fun d hd =>
            R3Pub.opensOr_tornView_self (hop₁ d hd) hps⟩
      have hhint : (hintFor r.cfg.items_per_blob.val r.bounds.start).map (·._0) =
          (if (!isMultiple r.bounds.start r.cfg.items_per_blob.val) = true
            then some r.bounds.start else none) := by
        unfold hintFor
        cases isMultiple r.bounds.start r.cfg.items_per_blob.val <;> rfl
      by_cases hne : wmOf ((storeContract n).abs r.checkpoint.metadata).staged =
          some (umin r.watermark (umin r.bounds.«end» max_size))
      · have hc : decide (wmOf ((storeContract n).abs r.checkpoint.metadata).staged ≠
            some (umin r.watermark (umin r.bounds.«end» max_size))) = false := by simp [hne]
        simp only [hc, Bool.false_eq_true, ite_false]
        by_cases hne2 : hintOf ((storeContract n).abs r.checkpoint.metadata).staged =
            (hintFor r.cfg.items_per_blob.val r.bounds.start).map (·._0)
        · have hc2 : decide (hintOf ((storeContract n).abs r.checkpoint.metadata).staged ≠
              (if (!isMultiple r.bounds.start r.cfg.items_per_blob.val) = true
                then some r.bounds.start else none)) = false := by
            rw [← hhint]
            simp [hne2]
          simp only [hc2, Bool.false_eq_true, ite_false]
          have hsame : repairEntries n r max_size = ((storeContract n).abs
            r.checkpoint.metadata).staged :=
            persisted_of_same hne2 hne
          have hd : CrashSafe (fun d => R3Pub.dur n home d = repairEntries n r max_size ∧
              Opens home.partition d) w := by
            rw [hsame]
            exact fun d h => ⟨hr.settled d h, (hs0 d h).2.2⟩
          exact ⟨hfinish r.checkpoint bytes w hbn hr.rest hr.live hr.home_eq hsame.symm
            (Nat.le_succ _) (fun d h => ⟨(hd d h).1, (hd d h).2, hnt0 d h⟩) hr.writers hr.anchor id
            hr.counts hr.store_apart _,
            hKA r.checkpoint bytes w _ hbn hr.rest hr.live hr.home_eq
              (fun d h => ⟨(hd d h).1, (hd d h).2, hnt0 d h⟩) hr.writers hr.anchor hr.counts
              hr.store_apart⟩
        · have hc2 : decide (hintOf ((storeContract n).abs r.checkpoint.metadata).staged ≠
              (if (!isMultiple r.bounds.start r.cfg.items_per_blob.val) = true
                then some r.bounds.start else none)) = true := by
            rw [← hhint]
            exact decide_eq_true hne2
          simp only [hc2, ite_true]
          exact h34
      · have hc : decide (wmOf ((storeContract n).abs r.checkpoint.metadata).staged ≠
            some (umin r.watermark (umin r.bounds.«end» max_size))) = true := decide_eq_true hne
        simp only [hc, ite_true]
        exact h34

end Commonware.Proofs.FixedJournal.R3R
