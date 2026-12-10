import Commonware.Proofs.FixedJournalR3WriterStore
import Commonware.Proofs.FixedJournalR3Open
import Commonware.Proofs.PagedWriterSessionBytes
import Commonware.Proofs.PagedWriterLocal

namespace Commonware.Proofs.FixedJournal.R3W

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedBuild (WriterEnv)
open Commonware.Proofs.PagedTip (un nextMul)
open Commonware.Proofs.PagedOpen
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open Commonware.Proofs.FixedJournal.RealOps
open commonware_storage.metadata (Config)

variable {n : Nat} {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit} {w : World}

/-- What an open of a writer leaves of the cells of `w`: no cell of `w` changed, and a writer
it returns has a count cell that `w` did not have and a tip that reaches new cells only. -/
def OpenCells {E : Type} (w : World) (r : core.result.Result (Writer Blob Recovering) E)
    (w' : World) : Prop :=
  Buf.CellsOut [] w w' ∧ ∀ wr, r = .Ok wr →
    w.cells.length ≤ wr.blob.strong.id ∧ Buf.FootFrom [] w w' (PagedInv.handles wr)

/-- `OpenCells` from a world with the same cells. -/
theorem OpenCells.of_cells {E : Type} {v w w' : World}
    {r : core.result.Result (Writer Blob Recovering) E} (hv : v.cells = w.cells)
    (h : OpenCells v r w') : OpenCells w r w' :=
  ⟨(Buf.CellsOut.of_cells hv).trans h.1 fun _ _ h => h, fun wr he => by
    obtain ⟨hlt, hff⟩ := h.2 wr he
    refine ⟨by rw [← hv]; exact hlt, fun c hm => ?_⟩
    have := hff c hm
    rwa [hv] at this⟩

/-- `OpenCells` of an `Ok` does not depend on the error type. -/
theorem OpenCells.ok {E E' : Type} {w w' : World} {wr : Writer Blob Recovering}
    (h : OpenCells w (.Ok wr : core.result.Result (Writer Blob Recovering) E) w') :
    OpenCells w (.Ok wr : core.result.Result (Writer Blob Recovering) E') w' :=
  ⟨h.1, fun wr' he => by cases he; exact h.2 wr rfl⟩

/--
`Recovery::open` of the paged writer on a fresh plain handle, next to an open store.

Premises: a world at rest for an open store, a
handle that is no handle of the store and is the plain handle of the blob named `nm` with
an empty log, the reported size, a page size that is not zero, a capacity that fits, the
file limit of the model with room for one more page, and the id counter of the page cache.

Outcomes. Ok or Err: `KeptF`. Ok: the writer owns the handle and the cache, the counter
moved by one, and the writer is attached with its whole size durable. Its pages are all
valid exactly when the pages of the durable bytes below the last valid page were. Err: every
crash state shows under the name bytes that `OpenSafe` allows. Ok or Err: the cells change as
`OpenCells` says. Panic: never. Crash: `KeptCrash`, and the bytes under the name as for Err.
Divergence: never.
-/
theorem open_attachedF [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hr : RestH H BlobPart home w) {b : Blob}
    (hid : ¬ H b.id) {f : File} {nm : BlobName} (hh : Held b.id f nm w) (hlog : f.log = [])
    (size : U64) (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + ((WriterEnv.pageSizeOf cr).val.toNat + 12) + dataOffset ≤ fileMax)
    {x : U64} (hcnt : w.WeakCounter (OpenEnv.counter cr).id x) :
    wp (Writer_Recovering.«open».closure_0 b size cap cr)
      { ok := fun r w' => KeptF H BlobPart home (· = b.id) w w' ∧
          (∀ e, r = .Err e → CrashSafe
            (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable)) w') ∧
          (∀ wr, r = .Ok wr → wr.blob.val = b ∧ wr.cache_ref = cr ∧
            w'.WeakCounter (OpenEnv.counter cr).id (Commonware.Sync.Atomic.wrapAdd x 1) ∧
            ∃ g, AttachedG (WriterEnv.pageSizeOf cr).val.toNat nm wr g w' ∧
              syncedLen (psOf wr) g = PagedInv.sizeOf wr ∧
              g.f.visible = openImage (psOf wr) f.durable ∧
              (AllFull wr g.f.visible ↔ PrefixFull (psOf wr) f.durable)) ∧
          OpenCells w r w'
        panic := False
        crash := fun w' => KeptCrash n home (· = b.id) w w' ∧
          CrashSafe (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable)) w'
        div := False } w := by
  have hspec := open_cells_spec blobDropSafe_close hr.rest.idle hh hlog size hsize cap cr hps0
    hcap (by omega) hcnt
  refine wp_mono (wp_localF (n := n) (Commonware.Proofs.PagedLocal.pagedLocal.2.2 b size cap cr)
    hr hid hspec) ?_ id ?_ id
  · rintro r w' ⟨⟨hq, hcells⟩, hk⟩
    refine ⟨hk, fun e he => by subst he; exact hq, fun wr he => ?_, ?_⟩
    rotate_left
    · cases r with
      | Ok s =>
        obtain ⟨hc, hlt, hff⟩ := hcells
        exact ⟨hc, fun wr he => by cases he; exact ⟨hlt, hff⟩⟩
      | Err e => exact ⟨hcells, fun wr he => nomatch he⟩
    subst he
    obtain ⟨hop, -, hcnt'⟩ := hq
    obtain ⟨g, hinv, hnm, hvis, -, hsl, hall⟩ := hop.inv
    have hps : psOf wr = (WriterEnv.pageSizeOf cr).val.toNat := by unfold psOf; rw [hop.cache]
    have hsmall : SmallTip wr := by
      unfold SmallTip
      rw [← hinv.shape.tip_size, hop.tip]
      exact openTip_size_lt hinv.shape.ps_pos
    have hfits : Fits wr := by
      refine fits_of_small hsmall ?_
      have h1 := hinv.vis.size
      rw [hvis, openImage_size] at h1
      have h2 := keptPages_mul_le (psOf wr) f.durable
      have h3 : cpOf wr * (psOf wr + 12) ≤
          (cpOf wr + if wr.partial_page_state.isSome then 1 else 0) * (psOf wr + 12) :=
        Nat.mul_le_mul_right _ (Nat.le_add_right _ _)
      rw [← hps] at hfit
      rw [Nat.succ_mul]
      omega
    exact ⟨hop.blob, hop.cache, hcnt', g, ⟨hinv, hnm, hps, hsmall, hfits, hop.state⟩, hsl,
      hvis, hall⟩
  · rintro w' ⟨hc, hk⟩
    exact ⟨hk, hc⟩

/--
`Recovery::open` of the paged writer on a fresh plain handle, next to an open store.

Premises: a world at rest for an open store, a
handle that is no handle of the store and is the plain handle of the blob named `nm` with
an empty log, the reported size, a page size that is not zero, a capacity that fits, the
file limit of the model with room for one more page, and the id counter of the page cache.

Outcomes. Ok or Err: `Kept`. Ok: the writer owns the handle and the cache, the counter
moved by one, and the writer is attached with its whole size durable. Its pages are all
valid exactly when the pages of the durable bytes below the last valid page were. Err: every
crash state shows under the name bytes that `OpenSafe` allows. Ok or Err: the cells change as
`OpenCells` says. Panic: never. Crash: `KeptCrash`, and the bytes under the name as for Err.
Divergence: never.
-/
theorem open_attached [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hr : RestH H BlobPart home w) {b : Blob}
    (hid : ¬ H b.id) {f : File} {nm : BlobName} (hh : Held b.id f nm w) (hlog : f.log = [])
    (size : U64) (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + ((WriterEnv.pageSizeOf cr).val.toNat + 12) + dataOffset ≤ fileMax)
    {x : U64} (hcnt : w.WeakCounter (OpenEnv.counter cr).id x) :
    wp (Writer_Recovering.«open».closure_0 b size cap cr)
      { ok := fun r w' => Kept n H BlobPart home (· = b.id) w w' ∧
          (∀ e, r = .Err e → CrashSafe
            (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable)) w') ∧
          (∀ wr, r = .Ok wr → wr.blob.val = b ∧ wr.cache_ref = cr ∧
            w'.WeakCounter (OpenEnv.counter cr).id (Commonware.Sync.Atomic.wrapAdd x 1) ∧
            ∃ g, AttachedG (WriterEnv.pageSizeOf cr).val.toNat nm wr g w' ∧
              syncedLen (psOf wr) g = PagedInv.sizeOf wr ∧
              g.f.visible = openImage (psOf wr) f.durable ∧
              (AllFull wr g.f.visible ↔ PrefixFull (psOf wr) f.durable)) ∧
          OpenCells w r w'
        panic := False
        crash := fun w' => KeptCrash n home (· = b.id) w w' ∧
          CrashSafe (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable)) w'
        div := False } w := by
  refine wp_mono (open_attachedF (n := n) hr hid hh hlog size hsize cap cr hps0 hcap hfit hcnt) ?_
    (fun h => h) (fun _ h => h) (fun h => h)
  rintro r w' ⟨hk, he, hok, hc⟩
  exact ⟨hk.kept hr, he, hok, hc⟩


/-! ## The open of a blob of a blob partition -/

/-- Two steps keep what the first keeps, when the second touches only objects of the first. -/
theorem Kept.trans {X Y : Nat → Prop} {w₁ w₂ w₃ : World} (h₁ : Kept n H BlobPart home X w₁ w₂)
    (h₂ : Kept n H BlobPart home Y w₂ w₃) (hXY : ∀ j, Y j → X j) :
    Kept n H BlobPart home X w₁ w₃ :=
  ⟨h₂.rest, h₁.home.trans h₂.home, fun j f hj hf =>
    h₂.others j f (fun hy => hj (hXY j hy)) (h₁.others j f hj hf)⟩

/-- A crash in a second step on objects of the first is a crash of the two steps. -/
theorem KeptCrash.after_kept {X Y : Nat → Prop} {w₁ w₂ w₃ : World}
    (h₁ : Kept n H BlobPart home X w₁ w₂) (h₂ : KeptCrash n home Y w₂ w₃)
    (hXY : ∀ j, Y j → X j) : KeptCrash n home X w₁ w₃ := by
  exact ⟨Journal.Old.trans h₁.home.2 h₂.old, fun j f nm hj hp => h₂.others j f nm
    (fun hy => hj (hXY j hy)) ⟨h₁.others j f hj hp.file, hp.name, hp.settled, hp.committed⟩⟩

/-- An Ok open returns the object the name resolves to before, or a new object. That object
is empty, or holds a crash content of the object linked under the name before. -/
theorem open_ok_file {d d' : Disk} {p : String} {k : Bytes} {vlo vhi mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} {b : Blob}
    {size v : Nat}
    (h : d.complete (.open p k vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), d', used)) :
    b.id = d.openIndex ⟨p, k⟩ ∧ ∃ f, d'.files[b.id]? = some f ∧
      (f.durable = #[] ∨ ∃ f0, d.files[b.id]? = some f0 ∧ f0.name = some ⟨p, k⟩ ∧
        crashContents f0.durable f0.log f.durable) := by
  simp only [Disk.complete, Disk.completeOpen] at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · unfold Disk.openIndex
      split at h
      · rename_i hfind
        split at h
        · simp at h
        · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
          obtain ⟨⟨rfl, rfl, rfl⟩, rfl, -⟩ := h
          rw [hfind]
          refine ⟨rfl,
            .fresh ⟨p, k⟩ (some (vlo + choice 0 % (vhi - vlo + 1))) .settled false .held,
            ?_, .inl rfl⟩
          simp [Disk.addFile, Disk.storage_addPart_files, ← Disk.storage_claim_length d ⟨p, k⟩]
      · rename_i id f hfind
        have hlt : id < d.files.length :=
          (List.getElem?_eq_some_iff.mp (Disk.find_some hfind).1).1
        rw [hfind]
        split at h
        · split at h
          · simp at h
          · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
            obtain ⟨⟨rfl, rfl, rfl⟩, rfl, -⟩ := h
            refine ⟨rfl,
              .fresh ⟨p, k⟩ (some (vlo + choice 0 % (vhi - vlo + 1))) .settled false .held,
              ?_, .inl rfl⟩
            simp [Disk.setFile, Disk.storage_addPart_files, Disk.storage_claim_length, hlt]
        · split at h
          · simp at h
          · split at h
            · simp at h
            · split at h
              · simp at h
              · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
                obtain ⟨⟨rfl, rfl, rfl⟩, rfl, -⟩ := h
                refine ⟨rfl, f.reopen (choiceCuts choice 0), ?_,
                  .inr ⟨f, (Disk.find_some hfind).1, (Disk.find_some hfind).2.1, _, rfl⟩⟩
                simp [Disk.setFile, Disk.storage_claim_length, hlt]


/-! ## Crash contents of settled objects -/

/-- In a world with nothing pending, a fact that every crash state shows under the name of a
settled object holds of every crash content of that object. -/
theorem cuts_of_crashSafe {w : World} (hi : w.pending = []) (hwf : w.disk.WellFormed)
    {j : Nat} {f : File} {nm : BlobName} (hl : Linked w.disk j f nm) {P : Bytes → Prop}
    (h : CrashSafe (LawsW.NamedHas nm P) w) : ∀ c, Cuts f c → P c := by
  intro c hc
  obtain ⟨d2, hcr, hf2⟩ :=
    (Disk.crashed_settled_file_iff hl.file hl.name hl.settled hl.committed c).mpr hc
  have hd2 : crashStates w d2 := (crashStates_idle hi d2).mpr hcr
  obtain ⟨id, g, hg, hn, hp⟩ := h d2 hd2
  have hid := (Disk.WellFormed.crashStates hwf hd2).names id j g _ nm hg hf2 hn rfl
  subst hid
  rw [hf2] at hg
  cases hg
  exact hp

/-- In a world with nothing pending every crash state shows a settled object under its name
with one of its crash contents. -/
theorem Linked.crashSafe {w : World} (hi : w.pending = []) {j : Nat} {f : File}
    {nm : BlobName} (hl : Linked w.disk j f nm) : CrashSafe (FileIn j nm (Cuts f)) w :=
  (Beside.init (id := j + 1) hi).crashSafe (by omega) hl.file hl.name hl.settled hl.committed

/-- An attached writer with its whole size durable is tracked to every valid prefix of what
it shows. -/
theorem AttachedG.tracked_valid {ps : Nat} {nm : BlobName} {wr : Writer Blob Recovering}
    {g : Ghost} (h : AttachedG ps nm wr g w) (hs : syncedLen ps g = PagedInv.sizeOf wr)
    {L : Nat} (hv : Commonware.Proofs.PagedJournal.ValidPrefix ps g.f.visible L) :
    TrackedG ps nm L L wr g w := by
  have hpe := h.ps_eq
  subst hpe
  have hle : L ≤ PagedInv.sizeOf wr := by
    have h1 := Commonware.Proofs.PagedScan.scanOf_ge_of_valid h.inv hv 0 L
    have h2 := Commonware.Proofs.PagedScan.scanOf_le_size h.inv 0 L
    omega
  have hp := Commonware.Proofs.PagedScan.premises_of_validPrefix hv (cpOf wr)
  exact ⟨h, by rw [Nat.min_eq_left hle]; exact hp.1, by rw [Nat.min_eq_left hle]; exact hp.2,
    by rw [hs, Nat.min_eq_left hle]; exact Nat.le_refl _⟩

/-- A content `OpenSafe` allows keeps every valid prefix of the content `open` started
from. -/
theorem validPrefix_of_openSafe {ps : Nat} (hps : 0 < ps) {c0 c : Bytes} {L : Nat}
    (h : OpenSafe ps c0 c) (hv : Commonware.Proofs.PagedJournal.ValidPrefix ps c0 L) :
    Commonware.Proofs.PagedJournal.ValidPrefix ps c L := by
  have hh := (Commonware.Proofs.PagedSession.keeps_of_openSafe h).held hps
    (Commonware.Proofs.PagedSession.logical_held hps hv)
  have h1 := hh.1
  rw [Commonware.Proofs.PagedSession.logical_size hps hv] at h1
  exact h1

/-- The backing of a positive number of bytes under a name survives a step whose crash
states show under every name the bytes of a crash state before. -/
theorem blobBacked_old {w w' : World} (hwf : w.disk.WellFormed) (hwf' : w'.disk.WellFormed)
    (ho : Old bytesAt w w') {ps L : Nat} {nm : BlobName} (hL : 0 < L)
    (h : CrashSafe (LawsW.BlobBacked ps nm L) w) : CrashSafe (LawsW.BlobBacked ps nm L) w' := by
  intro d' hd'
  obtain ⟨d, hd, he⟩ := ho d' hd'
  exact R3Open.blobBacked_of_bytes (R3Open.settled_of_crashState hwf hd)
    (R3Open.settled_of_crashState hwf' hd') (congrFun he nm) hL (h d hd)

/-- Room for one more page of size `ps` in the blob named `nm`: in a created blob, and in
every crash content of an object linked under the name. -/
def Room (ps : Nat) (nm : BlobName) (w : World) : Prop :=
  ps + 12 + dataOffset ≤ fileMax ∧
    ∀ (j : Nat) (f : File), w.disk.files[j]? = some f → f.name = some nm →
      ∀ c, crashContents f.durable f.log c → c.size + (ps + 12) + dataOffset ≤ fileMax

/-- Every crash content of every object under the name `nm` is empty. An open of the name then
creates a blob or finds one whose size is zero. -/
def Empty (nm : BlobName) (w : World) : Prop :=
  ∀ (j : Nat) (f : File), w.disk.files[j]? = some f → f.name = some nm →
    ∀ c, crashContents f.durable f.log c → c.size = 0

/--
`Partition::open_recovery` (blobs.rs) of blob `idx`, next to an open store: `Storage::open` of
its name, then `Writer::<Recovering>::open` on the handle.

Premises: a world at rest for an open store whose
partition is no blob partition, a blob partition, a page size that is not zero, a capacity
that fits, room for one more page under the name (`Room`), and the id counter of the page
cache.

Outcomes. Ok or Err: `KeptF` for the objects the open touches, and every positive number
of bytes every crash state backed under the name before is still backed. Ok: the writer is no
store handle, owns the cache, the counter moved by one, and the writer is attached to the blob
with its whole size durable. It shows `openImage` of the bytes the open found, which are
empty or a crash content of the object linked under the name before, and which hold every
positive number of bytes every crash state backed under the name before as a valid prefix.
Ok or Err: the cells change as `OpenCells` says. Panic: never. Crash: `KeptCrash` for the
objects the open touches, and the backing as for a return. Divergence: never.
-/
theorem open_recovery_f [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hhome : ¬ BlobPart home.partition)
    (p : commonware_storage.journal.contiguous.blobs.Partition Storage) (hb : BlobPart p.name)
    (idx : U64) (hr : RestH H BlobPart home w)
    (hps0 : (WriterEnv.pageSizeOf p.page_cache).val ≠ 0)
    (hcap : nextMul (un p.write_buffer.val) (WriterEnv.pageSizeOf p.page_cache).val.toNat <
      2 ^ 64)
    (hroom : Room (WriterEnv.pageSizeOf p.page_cache).val.toNat
      ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ w)
    {x : U64} (hcnt : w.WeakCounter (OpenEnv.counter p.page_cache).id x) :
    wp (commonware_storage.journal.contiguous.blobs.Partition.open_recovery.closure_0 p idx)
      { ok := fun r w' => KeptF H BlobPart home
            ((Request.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0).touches w.disk) w w' ∧
          (∀ L, 0 < L → CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
            CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w') ∧
          (∀ wr, r = .Ok wr → ¬ H wr.blob.val.id ∧ wr.cache_ref = p.page_cache ∧
            w'.WeakCounter (OpenEnv.counter p.page_cache).id
              (Commonware.Sync.Atomic.wrapAdd x 1) ∧
            ∃ (g : Ghost) (f : File), AttachedG (WriterEnv.pageSizeOf p.page_cache).val.toNat
                ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ wr g w' ∧
              syncedLen (psOf wr) g = PagedInv.sizeOf wr ∧
              g.f.visible = openImage (psOf wr) f.durable ∧
              (AllFull wr g.f.visible ↔ PrefixFull (psOf wr) f.durable) ∧
              (f.durable = #[] ∨ ∃ (j : Nat) (f0 : File), w.disk.files[j]? = some f0 ∧
                f0.name = some ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ ∧
                crashContents f0.durable f0.log f.durable) ∧
              ∀ L, 0 < L → CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
                ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
                Commonware.Proofs.PagedJournal.ValidPrefix (psOf wr) f.durable L) ∧
          OpenCells w r w'
        panic := False
        crash := fun w' => KeptCrash n home
            ((Request.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0).touches w.disk) w w' ∧
          ∀ L, 0 < L → CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
            CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w'
        div := False } w := by
  unfold commonware_storage.journal.contiguous.blobs.Partition.open_recovery.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops,
    core.ops.deref.Deref.deref,
    core.num.U64.to_be_bytes, pure_bind]
  rw [wp_call_await]
  have hex : wp (do
        let f ← commonware_runtime.Storage.«open» p.context p.name
          (Commonware.Std.beBytes 8 idx.toNat)
        Future.await f)
      (LawsW.exactPost w (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0) fun r =>
        ∃ r0, (w.completion (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0)).1 =
          .opened r0 ∧ r = LawsW.openedAs r0) w := by
    simp only [storage_open, pure_bind]
    exact LawsW.open_exact hr.rest _ _ _
  have hps : 0 < (WriterEnv.pageSizeOf p.page_cache).val.toNat :=
    Nat.pos_of_ne_zero fun h0 => hps0 (UInt16.toNat_inj.mp h0)
  have hold := old_bytes_open (R3Open.ready_of_rest hr) p.name
    (Commonware.Std.beBytes 8 idx.toNat) 0 0
  refine wp_mono (wp_and (open_keptF (n := n) hhome p.context p.name _ hr hb) hex) ?_
    (fun h => h.1) ?_ (fun h => h.1)
  · rintro r w' ⟨⟨hk, hw', -⟩, -, r0, h0, hr0⟩
    subst hw'
    subst hr0
    have hbk1 : ∀ L, 0 < L → CrashSafe (LawsW.BlobBacked
        (WriterEnv.pageSizeOf p.page_cache).val.toNat
        ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
        CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
          ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L)
          (w.after (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0)) :=
      fun L hL h => blobBacked_old hr.wf hk.rest.wf hold hL h
    cases r0 with
    | Err e =>
      simp only [Post.bind_ok, LawsW.openedAs, openResult, resOf_err, FixedRecovery.branch_err,
        pure_bind, core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from, wp_pure]
      exact ⟨hk, hbk1, (fun wr he => nomatch he), Buf.CellsOut.of_cells rfl,
        fun wr he => nomatch he⟩
    | Ok y =>
      obtain ⟨b, size, v⟩ := y
      have hc : w.disk.complete (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0)
          (w.disk.mark (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0))
          (World.fateOf (w.tape w.pos)) [] (fun j => w.tape (w.pos + 1 + j)) =
          (.opened (.Ok (b, size, v)),
            (w.completion (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0)).2.1,
            (w.completion (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0)).2.2) := by
        rw [← h0]
        rfl
      obtain ⟨-, -, f, hf, hn, hlog, hsz, -, -, -, hlink, htent, hlease⟩ := complete_open_ok hc
      obtain ⟨hidx, f', hf', hdur⟩ := open_ok_file hc
      rw [hf] at hf'
      cases hf'
      have hr₁ := hk.rest
      have hplain : Plain (w.after (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0)).disk
          b.id f ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ := by
        refine ⟨?_, hn, hlink, htent, hlease⟩
        unfold Disk.handle?
        rw [World.after_disk, hf]
        simp [hlease]
      have hid : ¬ H b.id := by
        intro hH
        obtain ⟨g, hg, hout⟩ := hr₁.outOf b.id hH
        rw [World.after_disk, hf] at hg
        cases hg
        exact hout p.name hb (.inl ⟨_, hn, rfl⟩)
      have hfit : f.durable.size + ((WriterEnv.pageSizeOf p.page_cache).val.toNat + 12) +
          dataOffset ≤ fileMax := by
        rcases hdur with h | ⟨f0, hf0, hn0, hc0⟩
        · rw [h]
          have := hroom.1
          simp only [Array.size_empty]
          omega
        · exact hroom.2 _ f0 hf0 hn0 _ hc0
      have hlt : size < 2 ^ 64 := by
        have : fileMax < 2 ^ 64 := by unfold fileMax; omega
        omega
      have hY : ∀ j, (· = b.id) j →
          (Request.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0).touches w.disk j := by
        intro j hj
        exact .inl (hj.trans hidx)
      have hvp : ∀ L, 0 < L → CrashSafe (LawsW.BlobBacked
          (WriterEnv.pageSizeOf p.page_cache).val.toNat
          ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
          Commonware.Proofs.PagedJournal.ValidPrefix
            (WriterEnv.pageSizeOf p.page_cache).val.toNat f.durable L :=
        fun L hL h => cuts_of_crashSafe hr₁.rest.idle hr₁.wf (.of_plain hplain) (hbk1 L hL h)
          f.durable ((cuts_of_log_nil hlog _).mpr rfl)
      have hfin : ∀ L, 0 < L → ∀ w₂, CrashSafe (FileIn b.id
          ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩
          (OpenSafe (WriterEnv.pageSizeOf p.page_cache).val.toNat f.durable)) w₂ →
          CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
            ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
          CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
            ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w₂ :=
        fun L hL w₂ hc hb d hd => LawsW.BlobBacked.of_fileIn
          ((hc d hd).mono fun c h => validPrefix_of_openSafe hps h (hvp L hL hb))
      have hcl : core.clone.Clone.clone p.page_cache = pure p.page_cache := rfl
      simp only [Post.bind_ok, LawsW.openedAs, openResult, resOf_ok, FixedRecovery.branch_ok,
        pure_bind, core.num.nonzero.NonZero.get, hcl]
      rw [wp_call_await]
      have hop := open_attachedF (n := n) hr₁ hid ⟨hr₁.rest.fresh, hr₁.wf, hplain⟩ hlog
        size.toUInt64 (by rw [← hsz]; simp; omega) p.write_buffer.val p.page_cache hps0 hcap hfit
        hcnt
      simp only [Writer_Recovering.«open», pure_bind, Future.await]
      refine wp_mono hop ?_ False.elim ?_ False.elim
      · rintro r w₂ ⟨hk₂, herr, hok, hcells⟩
        have hcw := OpenCells.of_cells (w := w) rfl hcells
        cases r with
        | Ok wr =>
          simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind, wp_pure]
          obtain ⟨hbl, hcr, hcnt', g, hat, hsl, hvis, hall⟩ := hok wr rfl
          have hpw : psOf wr = (WriterEnv.pageSizeOf p.page_cache).val.toNat := hat.ps_eq
          have htr : ∀ L, 0 < L → CrashSafe (LawsW.BlobBacked
              (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
              TrackedG (WriterEnv.pageSizeOf p.page_cache).val.toNat
                ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L L wr g w₂ := by
            intro L hL hb
            refine hat.tracked_valid (by rw [← hpw]; exact hsl) ?_
            rw [hvis, hpw]
            exact Commonware.Proofs.PagedScan.validPrefix_openImage (hvp L hL hb)
          refine ⟨hk.trans hk₂ hY, fun L hL hb => (htr L hL hb).backed, fun wr' he => ?_,
            OpenCells.ok hcw⟩
          cases he
          refine ⟨by rw [hbl]; exact hid, hcr, hcnt', g, f, hat, hsl, hvis, hall, ?_,
            fun L hL hb => by rw [hpw]; exact hvp L hL hb⟩
          rcases hdur with h | ⟨f0, hf0, hn0, hc0⟩
          · exact .inl h
          · exact .inr ⟨_, f0, hf0, hn0, hc0⟩
        | Err e =>
          simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            commonware_storage.journal.Error.From_commonware_runtime_Error.from, wp_pure]
          exact ⟨hk.trans hk₂ hY, fun L hL hb => hfin L hL w₂ (herr e rfl) hb,
            (fun wr' he => nomatch he), hcw.1, fun wr' he => nomatch he⟩
      · intro w₂ hc₂
        exact ⟨KeptCrash.after_keptF hr.rest hk hc₂.1 hY, fun L hL hb => hfin L hL w₂ hc₂.2 hb⟩
  · rintro w' ⟨hk, hw'⟩
    have hw'' : w' = w.cutAt (.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0) := hw'
    subst hw''
    exact ⟨hk, fun L hL hb => blobBacked_old (w' := w.cutAt _) hr.wf hr.wf
      (old_bytes_cut_open (R3Open.ready_of_rest hr) p.name
        (Commonware.Std.beBytes 8 idx.toNat) 0 0) hL hb⟩

/--
`Partition::open_recovery` (blobs.rs) of blob `idx`, next to an open store: `Storage::open` of
its name, then `Writer::<Recovering>::open` on the handle.

Premises: a world at rest for an open store whose
partition is no blob partition, a blob partition, a page size that is not zero, a capacity
that fits, room for one more page under the name (`Room`), and the id counter of the page
cache.

Outcomes. Ok or Err: `Kept` for the objects the open touches, and every positive number
of bytes every crash state backed under the name before is still backed. Ok: the writer is no
store handle, owns the cache, the counter moved by one, and the writer is attached to the blob
with its whole size durable. It shows `openImage` of the bytes the open found, which are
empty or a crash content of the object linked under the name before, and which hold every
positive number of bytes every crash state backed under the name before as a valid prefix.
Ok or Err: the cells change as `OpenCells` says. Panic: never. Crash: `KeptCrash` for the
objects the open touches, and the backing as for a return. Divergence: never.
-/
theorem open_recovery_m [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hhome : ¬ BlobPart home.partition)
    (p : commonware_storage.journal.contiguous.blobs.Partition Storage) (hb : BlobPart p.name)
    (idx : U64) (hr : RestH H BlobPart home w)
    (hps0 : (WriterEnv.pageSizeOf p.page_cache).val ≠ 0)
    (hcap : nextMul (un p.write_buffer.val) (WriterEnv.pageSizeOf p.page_cache).val.toNat <
      2 ^ 64)
    (hroom : Room (WriterEnv.pageSizeOf p.page_cache).val.toNat
      ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ w)
    {x : U64} (hcnt : w.WeakCounter (OpenEnv.counter p.page_cache).id x) :
    wp (commonware_storage.journal.contiguous.blobs.Partition.open_recovery.closure_0 p idx)
      { ok := fun r w' => Kept n H BlobPart home
            ((Request.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0).touches w.disk) w w' ∧
          (∀ L, 0 < L → CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
            CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w') ∧
          (∀ wr, r = .Ok wr → ¬ H wr.blob.val.id ∧ wr.cache_ref = p.page_cache ∧
            w'.WeakCounter (OpenEnv.counter p.page_cache).id
              (Commonware.Sync.Atomic.wrapAdd x 1) ∧
            ∃ (g : Ghost) (f : File), AttachedG (WriterEnv.pageSizeOf p.page_cache).val.toNat
                ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ wr g w' ∧
              syncedLen (psOf wr) g = PagedInv.sizeOf wr ∧
              g.f.visible = openImage (psOf wr) f.durable ∧
              (AllFull wr g.f.visible ↔ PrefixFull (psOf wr) f.durable) ∧
              (f.durable = #[] ∨ ∃ (j : Nat) (f0 : File), w.disk.files[j]? = some f0 ∧
                f0.name = some ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ ∧
                crashContents f0.durable f0.log f.durable) ∧
              ∀ L, 0 < L → CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
                ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
                Commonware.Proofs.PagedJournal.ValidPrefix (psOf wr) f.durable L) ∧
          OpenCells w r w'
        panic := False
        crash := fun w' => KeptCrash n home
            ((Request.open p.name (Commonware.Std.beBytes 8 idx.toNat) 0 0).touches w.disk) w w' ∧
          ∀ L, 0 < L → CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w →
            CrashSafe (LawsW.BlobBacked (WriterEnv.pageSizeOf p.page_cache).val.toNat
              ⟨p.name, Commonware.Std.beBytes 8 idx.toNat⟩ L) w'
        div := False } w := by
  refine wp_mono (open_recovery_f (n := n) hhome p hb idx hr hps0 hcap hroom hcnt) ?_
    (fun h => h) (fun _ h => h) (fun h => h)
  rintro r w' ⟨hk, hbk, hok, hc⟩
  exact ⟨hk.kept hr, hbk, hok, hc⟩

end Commonware.Proofs.FixedJournal.R3W
