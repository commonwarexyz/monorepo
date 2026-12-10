import Commonware.Proofs.FixedJournalR3OpenLaw

/-!
# `Recovery::open` at the model storage: its precondition from bytes and cells

`OpenReadyJ` speaks about the world after `Checkpoint::open`. `openReadyJ_of_bytes` derives it
from `OpenBytes`, a statement about the bytes of the disk recovery starts from and the weak
counter the caller created, carried across `Checkpoint::open` by the frame of `Metadata::init`:
every other partition keeps its objects (`Framed`), and the weak memory and the views are kept.

```text
 OpenReadyJ field          from
 store facts               CpOpened, what Checkpoint::open returns
 backed                    Start, the reboot predicate carried across the open
 blob bytes and names      OpenBytes on the disk before, Framed G.part and Framed p
 id counter                OpenBytes.cnt, the weak counter the caller created, kept by the open
```
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W Commonware.Proofs.FixedJournal.R3R
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open Commonware.Proofs.FixedJournal.Recover (blobKey)
open Commonware.Proofs.PagedSync (Cuts)
open Commonware.Proofs.PagedOpen (PrefixFull)
open Commonware.Proofs.Journal.Model (Rest)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## Objects of a partition that a frame keeps -/

theorem linked_sameOn {d d' : Disk} {j : Nat} {f : File} {nm : BlobName}
    (h : d.SameOn nm.partition d') (hl : Linked d j f nm) : Linked d' j f nm :=
  ⟨h.left j f hl.file (.inl ⟨nm, hl.name, rfl⟩), hl.name, hl.settled, hl.committed⟩

theorem room_sameOn {ps : Nat} {nm : BlobName} {w w' : World}
    (h : w.disk.SameOn nm.partition w'.disk) (hr : Room ps nm w) : Room ps nm w' :=
  ⟨hr.1, fun j f hf hn c hc => hr.2 j f (h.right j f hf (.inl ⟨nm, hn, rfl⟩)) hn c hc⟩

theorem oldBlob_sameOn {d d' : Disk} (h : d.SameOn G.part d') {wmb : Nat} {k : U64}
    (ho : OldBlob G d' wmb k) : OldBlob G d wmb k := by
  rcases ho with h1 | ⟨a, b, hab, hb, ⟨j, f, hl⟩, ⟨j', f', hl'⟩⟩
  · exact .inl h1
  · exact .inr ⟨a, b, hab, hb, ⟨j, f, linked_sameOn h.symm hl⟩,
      ⟨j', f', linked_sameOn h.symm hl'⟩⟩

/-! ## The names of the partitions -/

/--
The partitions a journal with prefix `p` names are distinct: `{p}-blobs` (`blobsName`,
blobs.rs 172) is not `{p}-metadata` (`R3Pub.homeOf`, checkpoint.rs 57), and the legacy
partition `p` is not `{p}-metadata`. Premises: none. The three names differ in length. The
generated `format!` builds the two texts (`Commonware.Std.Fmt.format_blobs`,
`Commonware.Std.Fmt.format_metadata`).
-/
theorem partNames_holds (p : String) :
    blobsName p ≠ (R3Pub.homeOf p).partition ∧ p ≠ (R3Pub.homeOf p).partition := by
  have h6 : "-blobs".length = 6 := by decide
  have h9 : "-metadata".length = 9 := by decide
  constructor
  · intro h
    have := congrArg String.length h
    simp only [blobsName, R3Pub.homeOf, String.length_append, h6, h9] at this
    omega
  · intro h
    have := congrArg String.length h
    simp only [R3Pub.homeOf, String.length_append, h9] at this
    omega

/-! ## The precondition on bytes -/

/--
What recovery needs of the world `w` it starts from, with durable checkpoint entries `e`.
Configuration: the blobs are in `{p}-blobs` with the layout `G`. Bytes: the legacy partition `p`
links no name, the blob partition links fewer than `2^56` names and its objects are settled and
committed, there is room for one more page under every blob name, every blob from `lo` that
holds an item below the watermark is linked, and the blobs the open trusts without a scan
(`OldBlob`) hold crash contents whose pages below the last valid one are valid full pages.
Cells: the id counter of the page cache exists, which the caller creates with the page cache.
Entries: they use the keys 1, 2 and 3 and a clear target bounds the watermark. Restrictions of
the blob-aligned start of `LawsW.Backed`: the watermark is zero or at least the first item of
blob `lo`, a recorded boundary is blob aligned, a clear target is blob aligned and at most the
first item of blob `lo`, and some blob at or below `lo` is linked whenever any blob is.
-/
structure OpenBytes [commonware_codec.codec.FixedSize A] (n : Nat) (G : Geom) (lo : Nat)
    (home : Config Unit) (cfg : R3Pub.JCfg) (e : CpEntries) (w : World) : Prop where
  part : G.part = blobsName cfg.partition
  key : ∀ x : U64, G.key x.toNat = blobKey x
  per_blob : G.perBlob = cfg.items_per_blob.val.toNat
  per_blob_pos : 0 < G.perBlob
  item : G.item = (chunk A).toNat
  item_pos : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0
  page : (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat = G.ps
  page_pos : (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val ≠ 0
  cap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val) G.ps < 2 ^ 64
  legacy_empty : w.disk.names cfg.partition = []
  names : (w.disk.names G.part).length < 2 ^ 56
  clean : ∀ (j : Nat) (f : File) (nm : BlobName), w.disk.files[j]? = some f →
    f.name = some nm → nm.partition = G.part → f.link = .settled ∧ f.tentative = false
  room : ∀ k : U64, Room G.ps (nmOf G k) w
  present : ∀ k : U64, 0 < bk G lo ((wmOf e).getD 0) k → ∃ j f, Linked w.disk j f (nmOf G k)
  pf : ∀ k, OldBlob G w.disk (blobOf ((wmOf e).getD 0) cfg.items_per_blob.val).toNat k →
    ∀ j f, Linked w.disk j f (nmOf G k) → ∀ c, Cuts f c → PrefixFull G.ps c
  cnt : ∃ x : U64, w.WeakCounter (PagedOpen.OpenEnv.counter cfg.page_cache).id x
  keys : CpKeys e
  clear_wm : ∀ t, clearOf e = some t → WmLe e t
  lo_wm : ((wmOf e).getD 0).toNat = 0 ∨ lo * G.perBlob ≤ ((wmOf e).getD 0).toNat
  hint_al : ∀ h : U64, hintOf e = some h → h.toNat % G.perBlob = 0
  clear_al : ∀ t : U64, clearOf e = some t → t.toNat ≤ lo * G.perBlob ∧ t.toNat % G.perBlob = 0
  lo_linked : ∀ k j f, Linked w.disk j f (nmOf G k) →
    ∃ k' : U64, k'.toNat ≤ lo ∧ ∃ j' f', Linked w.disk j' f' (nmOf G k')

/--
The precondition of `Recovery::open` holds after `Checkpoint::open`, from what recovery
started with. A statement about values, no outcomes.

Premises: `OpenBytes` of the world `w` before the open, for the entries `e` that the returned
checkpoint stages (`CpOpened`), `Start` and a world at rest after the open, and the frame of
the open: every partition but the one of the store keeps its objects, and the weak memory and
the views are as before. The buffers of the returned checkpoint are valid.
Neither the blob partition nor the legacy partition is the partition of the store.
-/
theorem openReadyJ_of_bytes
    [commonware_codec.codec.FixedSize A] {cfg : R3Pub.JCfg}
    {e : CpEntries} {w : World} (hb : OpenBytes (A := A) n G lo home cfg e w) (ctx : Storage)
    {cp : Checkpoint Storage} {w₁ : World} (hcp : R3Pub.CpOpened n home cp w₁)
    (he : st0 n cp = e) (hst : R3Pub.Start n G lo home w₁) (hrest : Rest home w₁)
    (hfr : ∀ q, q ≠ home.partition → Framed q (w.disk.partIdx q) w.disk w₁)
    (hweak : w₁.weak = w.weak ∧ w₁.views = w.views)
    (hbufs : Buf.Bufs w₁ ((storeContract n).handles cp.metadata))
    (hpart : G.part ≠ home.partition) (hlegacy : cfg.partition ≠ home.partition) :
    OpenReadyJ (A := A) n G lo home ctx cfg cp w₁ := by
  have hsG : w.disk.SameOn G.part w₁.disk := (hfr _ hpart).sameOn
  have hrH : RestH (w₁.disk.partIdx home.partition) (Bo home) home w₁ :=
    RestH.init hrest.rest hrest.wf (fun h => h rfl)
  have hcnt : ∃ x : U64, w₁.WeakCounter (PagedOpen.OpenEnv.counter cfg.page_cache).id x := by
    obtain ⟨x, h⟩ := hb.cnt
    exact ⟨x, h.congr hweak.1 hweak.2⟩
  have hwm0 : wm0 n cp = (wmOf e).getD 0 := by
    unfold wm0
    rw [he]
  cases hcl : clearOf (st0 n cp) with
  | none =>
    left
    refine ⟨w₁.disk.partIdx home.partition,
      { live := hcp.live
        valid := (storeContract n).valid_of_live _ _ hcp.live
        home_eq := hcp.home_eq
        no_clear := hcl
        settled := fun d hd => ⟨hcp.settled d hd, hst.opens d hd⟩
        rest := hrH
        part := hb.part
        hpart := hpart
        legacy := hlegacy
        legacy_empty := by rw [(hfr _ hlegacy).names]; exact hb.legacy_empty
        key := hb.key
        per_blob := hb.per_blob
        per_blob_pos := hb.per_blob_pos
        item := hb.item
        item_pos := hb.item_pos
        page := hb.page
        page_pos := hb.page_pos
        cap := hb.cap
        room := fun k => room_sameOn hsG (hb.room k)
        cnt := hcnt
        names := by rw [(hfr _ hpart).names]; exact hb.names
        clean := fun j f nm hf hn hp =>
          hb.clean j f nm (hsG.right j f hf (.inl ⟨nm, hn, hp⟩)) hn hp
        backed := ?_
        present := fun k hk => ?_
        lo_wm := by rw [hwm0]; exact hb.lo_wm
        wm_le := Nat.le_refl _
        pf := fun k hk j f hl c hc => hb.pf k ?_ j f (linked_sameOn hsG.symm hl) c hc
        store_bufs := hbufs },
      fun h hh => hb.hint_al h (by rw [← he]; exact hh), fun k j f hl => ?_,
      by have := hcp.room; omega, by rw [he]; exact hb.keys⟩
    · intro d hd
      rcases hst with ⟨⟨b, hwm, hbk⟩, -⟩ | ⟨⟨t, ht⟩, -⟩
      · cases hw : wmOf (st0 n cp) with
        | none =>
          intro b' _ hlt
          simp only [wm0, hw, Option.getD_none] at hlt
          exact absurd hlt (Nat.not_lt_zero _)
        | some x =>
          have hx := hwm d hd x (by rw [hcp.settled d hd]; exact hw)
          refine (hbk d hd).mono ?_
          simp only [wm0, hw, Option.getD_some]
          rw [toInt_eq_toNat, toInt_eq_toNat] at hx
          exact_mod_cast hx
      · have h := (ht d hd).1
        rw [hcp.settled d hd, hcl] at h
        cases h
    · rw [hwm0] at hk
      obtain ⟨j, f, hl⟩ := hb.present k hk
      exact ⟨j, f, linked_sameOn hsG hl⟩
    · unfold wmBlob at hk
      rw [hwm0] at hk
      exact oldBlob_sameOn hsG hk
    · obtain ⟨k', hk', j', f', hl'⟩ := hb.lo_linked k j f (linked_sameOn hsG.symm hl)
      exact ⟨k', hk', j', f', linked_sameOn hsG hl'⟩
  | some t =>
    right
    have hcl' : clearOf e = some t := by rw [← he]; exact hcl
    obtain ⟨hbelow, hal⟩ := hb.clear_al t hcl'
    exact ⟨w₁.disk.partIdx home.partition, t,
      { live := hcp.live
        home_eq := hcp.home_eq
        clear := hcl
        clear_wm := by rw [he]; exact hb.clear_wm t hcl'
        settled := fun d hd => ⟨hcp.settled d hd, hst.opens d hd⟩
        room2 := hcp.room
        keys := by rw [he]; exact hb.keys
        rest := hrH
        part := hb.part
        hpart := hpart
        legacy := hlegacy
        key := hb.key
        per_blob := hb.per_blob
        per_blob_pos := hb.per_blob_pos
        item := hb.item
        page := hb.page
        page_pos := hb.page_pos
        cap := hb.cap
        room := room_sameOn hsG (hb.room _)
        cnt := hcnt
        below := hbelow
        aligned := hal
        store_bufs := hbufs }⟩

/-- The blob partition of `OpenBytes` is not the partition of the store. -/
theorem blobs_ne_home {cfg : R3Pub.JCfg} {G : Geom} (hp : G.part = blobsName cfg.partition) :
    G.part ≠ (R3Pub.homeOf cfg.partition).partition := hp ▸ (partNames_holds cfg.partition).1

/-- A reboot has an empty weak memory, so it never meets `OpenBytes`: the id counter of the
page cache that `Recovery::open` needs exists only once the caller has built the page cache,
before `Inner::init`. Recovery starts from a reboot plus the counter the caller created. -/
theorem openBytes_reboot [commonware_codec.codec.FixedSize A] (cfg : R3Pub.JCfg)
    (e : CpEntries) (d : Disk) (tape : Nat → Nat) :
    ¬ OpenBytes (A := A) n G lo home cfg e (reboot d tape) := fun h => by
  obtain ⟨x, l, hx, -⟩ := h.cnt
  simp [reboot, Commonware.Weak.Mem.loc, Commonware.Weak.Mem.empty] at hx

end Commonware.Proofs.FixedJournal.R3Open
