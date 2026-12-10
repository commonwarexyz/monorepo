import Commonware.Proofs.FixedJournalLawsRealOpsSum
import Commonware.Proofs.FixedJournalLawsWriterSync
import Commonware.Proofs.FixedJournalSteps
import Commonware.Proofs.PagedWriterPath
import Commonware.Proofs.PagedWriterFootOpsFrame
import Commonware.Proofs.PagedFrameAlways
import Commonware.Proofs.Glue.JournalModelDrop

/-!
# The blob set of a fixed journal at the model storage: `Writable::start_sync`

`Writable::start_sync` of `storage/src/journal/contiguous/blobs.rs`, extracted, and the await
of the handle it returns, at the model storage with the destructors of `Glue`.

```text
 w0 at rest, Holds blobs n k        the tail blob holds the items below n, knows k durable
   tail.wait_for_sync().await?      a sync started earlier completes, the ghost catches up
   tail.start_sync().await?         flush of the partial page, then a blob sync is issued
   handle of the tail sync          SyncOf blobs' h: Holds blobs' n k, every byte flushed
 w  one sync may be pending
   handle.await                     Ok: every crash state backs n, Holds blobs' n n
 w' at rest again

 every stop (return, error, crash)  every crash state backs k and shows old checkpoint copies
 error exit                         the tail was dropped by the writer, the rest drops here
```

The checkpoint store lives in another partition than the blobs. Every request of the two
writer calls goes through the handle of the tail blob, so the frame rule keeps the objects
of the store partition (`FrameOf`). The drops on the error exits close blob handles, which
adds no crash state.

The statements take no class hypothesis.
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_runtime.iobuf.bufs (IoBufs)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.metadata (Config)

/-- The world is at rest. -/
abbrev Rest (home : Config Unit) (w : World) : Prop := RestJ (fun _ => False) home w

/-- The backing of the tail blob. -/
abbrev Backed (G : Geom) (lo : Nat) : Disk → U64 → Prop := LawsW.Backed G lo

/-! ## The frame of the checkpoint store -/

/--
What a run that issues no request inside the partition of `home` keeps of the world `w0` it
started in: the objects of that partition (`Framed`, with the objects of `w0` as the fence)
and every stored reply.
-/
def FrameOf (home : Config Unit) (w₀ w : World) : Prop :=
  Framed home.partition (w₀.disk.partIdx home.partition) w₀.disk w ∧
    ∀ t x, w₀.reply? t = some x → w.reply? t = some x

section frame

variable {home : Config Unit} {w₀ w : World}

/-- A world at rest is framed by itself. -/
theorem FrameOf.refl (hr : Rest home w) : FrameOf home w w :=
  ⟨hr.rest.framed home.partition, fun _ _ h => h⟩

/-- Every effect outside the fence keeps `FrameOf`, also at a crash. -/
theorem frameOf_stable (home : Config Unit) (w₀ : World) :
    World.Stable (Outside home.partition (w₀.disk.partIdx home.partition))
      (FrameOf home w₀) where
  next e he w r w' hw hx :=
    ⟨(framed_stable _ _ _).next e he w r w' hw.1 hx,
      fun t x h => (World.reply_stable t x).next e trivial w r w' (hw.2 t x h) hx⟩
  crash e he w w' hw hx :=
    ⟨(framed_stable _ _ _).crash e he w w' hw.1 hx,
      fun t x h => (World.reply_stable t x).crash e trivial w w' (hw.2 t x h) hx⟩

/-- A proof about a computation outside the fence may use `FrameOf` wherever it stops. -/
theorem wp_use_frame {α : Type} {m : M α} {Q : Post α}
    (hm : m.Within (Outside home.partition (w₀.disk.partIdx home.partition)))
    (hf : FrameOf home w₀ w)
    (hq : wp m { ok := fun a w' => FrameOf home w₀ w' → Q.ok a w', panic := Q.panic,
                 crash := fun w' => FrameOf home w₀ w' → Q.crash w', div := Q.div } w) :
    wp m Q w :=
  wp_mono (wp_and_within (frameOf_stable home w₀) hm hf hq) (fun _ _ h => h.1 h.2) id
    (fun _ h => h.1 h.2) id

/-- The frame looks at the disk, the pending requests and the replies only: at no cell. -/
theorem frameOf_cellBlind (home : Config Unit) (w₀ : World) : Buf.CellBlind (FrameOf home w₀) :=
  fun _ _ hd hp hdone _ _ _ h => ⟨h.1.congr hd hp, fun t x hx => by
    have h2 := h.2 t x hx
    unfold World.reply? at h2 ⊢
    rw [hdone]
    exact h2⟩

/-- A proof about a computation that keeps the frame in every world it passes through may use
`FrameOf` wherever it stops: the form of `wp_use_frame` for one world. -/
theorem wp_use_frame_always {α : Type} {m : M α} {Q : Post α} (hm : m.Always (FrameOf home w₀) w)
    (hq : wp m { ok := fun a w' => FrameOf home w₀ w' → Q.ok a w', panic := Q.panic,
                 crash := fun w' => FrameOf home w₀ w' → Q.crash w', div := Q.div } w) :
    wp m Q w := by
  unfold Commonware.wp at hq ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at hq; exact hq (hm.result_ok hr)
  | panic => rw [hr] at hq; exact hq
  | ub => rw [hr] at hq; exact hq
  | crash w' => rw [hr] at hq; exact hq (hm.result_crash hr)
  | div => rw [hr] at hq; exact hq

/-- Every crash state of a framed world shows the checkpoint copies that a crash state of the
world at rest showed. -/
theorem FrameOf.old (hr : Rest home w₀) (hf : FrameOf home w₀ w) :
    Old (copiesView home.partition) w₀ w :=
  LawsW.old_of_framed (hr.rest.framed home.partition) hf.1

/-- A framed world keeps what a home step keeps: the objects of the partition of `home`, the
stored replies, and old checkpoint copies in every crash state. -/
theorem FrameOf.homeKept (hr : Rest home w₀) (hf : FrameOf home w₀ w) : HomeKept 0 home w₀ w :=
  ⟨⟨hf.1.sameOn, hf.2⟩, hf.old hr⟩

/-- In an idle framed world that keeps the cells the buffers of the store `cp` read, `cp`,
opened with `home` and live in the world at rest, is live again. The buffer laws carry its
buffers (`LawsW.live_of_keeps`). -/
theorem FrameOf.live
    {n : Nat} (hr : Rest home w₀) (hf : FrameOf home w₀ w)
    (hi : w.pending = []) (hfr : w.Fresh) (hl : w.disk.linksAgree)
    {cp : commonware_storage.journal.contiguous.checkpoint.Checkpoint Storage}
    (hlive : (storeContract n).Live cp.metadata w₀)
    (hh : ((storeContract n).abs cp.metadata).home = home)
    (hk : Buf.Keeps (Buf.foot w₀ ((storeContract n).handles cp.metadata)) w₀ w) :
    (storeContract n).Live cp.metadata w := by
  refine ⟨?_, hl⟩
  subst hh
  exact (LawsW.live_of_keeps hlive.1 hr.rest.idle (by rw [List.append_nil]; exact hk)
    hf.1.sameOn hi hfr hf.2).1

end frame

/-! ## Footprints -/

section footprint

variable {P : String} {X : Nat → Prop}

/-- The completion a sync state stores, if any, is the completion of a ticket. -/
def TicketState : SyncState → Prop
  | .Pending c => ∃ t, c = PagedSync.completionOf t
  | _ => True

theorem ticketState_of_rel {id : Nat} {f : File} {w : World} {s : SyncState}
    (h : SyncRel id f w s) : TicketState s := by
  cases h <;> first | trivial | exact ⟨_, rfl⟩

/-- The await of the completion of a ticket reads the ticket and issues nothing. -/
theorem outside_completionOf (t : Nat) : (PagedSync.completionOf t)._0.fut.Within (Outside P X) :=
  within_outside_of_ticketOnly (syncHandle_ticketOnly t)

/-- `wait_for_pending` in front of a continuation is outside the fence when the
continuation is, for the two results the wait can return. -/
theorem outside_waitPending_bind {β : Type} {st : SyncState}
    {k : RRes Unit × SyncState → M β} (hst : TicketState st)
    (herr : ∀ e, (k (.Err e, st)).Within (Outside P X))
    (hok : (k (.Ok (), waited st)).Within (Outside P X)) :
    (waitPending st >>= k).Within (Outside P X) := by
  unfold waitPending
  simp only [List.map_nil, M.unwinding_nil]
  rw [M.onDrops_bind]
  refine M.within_onDrops_nil ?_
  cases st with
  | Clean => exact hok
  | Dirty => exact hok
  | Pending c =>
    obtain ⟨t, rfl⟩ := hst
    rw [bind_assoc]
    refine (M.within_onDrops_nil (outside_completionOf t)).bind fun r => ?_
    cases r with
    | Ok u => exact hok
    | Err e => exact herr e

theorem outside_waitPending {st : SyncState} (hst : TicketState st) :
    (waitPending st).Within (Outside P X) := by
  have h := outside_waitPending_bind (P := P) (X := X) (k := pure) hst
    (fun _ => M.within_pure _) (M.within_pure _)
  rwa [bind_pure] at h

/-- `SyncState::start_sync` through a handle outside the fence. -/
theorem outside_startSyncSt {b : Blob} (hb : ¬ X b.id) (st : SyncState) :
    (startSyncSt st b).Within (Outside P X) := by
  unfold startSyncSt
  simp only [List.map_nil, M.unwinding_nil]
  refine M.within_onDrops_nil ?_
  cases st with
  | Clean => exact M.within_pure _
  | Pending c => exact M.within_pure _
  | Dirty =>
    show (commonware_runtime.Blob.start_sync b >>= fun fut => fut >>= fun h => pure _).Within _
    rw [blob_start_sync, pure_bind]
    exact ((outside_start_sync hb).bind fun _ => M.within_pure _).bind fun _ => M.within_pure _

variable {Phase : Type}

end footprint

/-! ## The tail blob -/

section tail

variable {G : Geom} {lo : Nat}

/-- A position inside blob `lo` is backed when blob `lo` backs its bytes: no later blob
holds an item below it. -/
theorem backed_of_blob {d : Disk} {m : U64} {L : Nat} (hm : m.toNat ≤ (lo + 1) * G.perBlob)
    (hL : G.bytesBelow lo m.toNat ≤ L) (h : BlobBacked G.ps ⟨G.part, G.key lo⟩ L d) :
    Backed G lo d m := by
  intro b hb hlt
  have hlo : b = lo := by
    have h2 : b < lo + 1 := Nat.lt_of_mul_lt_mul_right (Nat.lt_of_lt_of_le hlt hm)
    omega
  subst hlo
  exact h.mono hL


/--
The tail writer `s` of a fixed journal in world `w`, with ghost `g`. It holds every item
below position `n` of blob `lo`.

- `inv`: the invariant of the paged writer. Every writer theorem starts from it.
- `full`: the pages below the current page are valid. `Inv` does not say it and the
  backing needs it (`LawsW.inv_backed`).
- `name`, `ps`: the blob is blob `lo` of the geometry, with its page size. `Backed`
  speaks about the blob by name.
- `size`: the logical length is the bytes of the items below `n`. After a completed sync
  the whole length is durable.
- `n_le`: position `n` ends inside blob `lo`, so no later blob is asked to back anything.
-/
structure TailAt (G : Geom) (lo : Nat) (s : Writer Blob Append) (g : Ghost) (n : U64)
    (w : World) : Prop where
  inv : Inv s w g
  full : AllFull s g.f.visible
  name : g.nm = ⟨G.part, G.key lo⟩
  ps : psOf s = G.ps
  size : PagedInv.sizeOf s = G.bytesBelow lo n.toNat
  n_le : n.toNat ≤ (lo + 1) * G.perBlob

/-- The last completed sync of the writer covers the bytes of the items below `k`. -/
def Synced (G : Geom) (lo : Nat) (s : Writer Blob Append) (g : Ghost) (k : U64) : Prop :=
  G.bytesBelow lo k.toNat ≤ syncedLen (psOf s) g

/--
Nothing is pending, the log of the file is empty and the sync state is not `Dirty`, so every
byte that reached the blob is durable, and those bytes cover the items below `k`. This is
the tail after the await of a started sync returned Ok: the writer has not looked at the
completion yet, so its ghost still trails.
-/
def Quiesced (G : Geom) (lo : Nat) (s : Writer Blob Append) (g : Ghost) (k : U64)
    (w : World) : Prop :=
  w.pending = [] ∧ g.f.log = [] ∧ cleanB (waited s.sync_state) = true ∧
    G.bytesBelow lo k.toNat ≤ cpOf s * psOf s + partLen s

/-- The items below `k` are known durable: `k` ends inside blob `lo`, and the last completed
sync covers them (`Synced`) or everything that reached the blob is durable (`Quiesced`). -/
def Knows (G : Geom) (lo : Nat) (s : Writer Blob Append) (g : Ghost) (k : U64)
    (w : World) : Prop :=
  k.toNat ≤ (lo + 1) * G.perBlob ∧ (Synced G lo s g k ∨ Quiesced G lo s g k w)

variable {s : Writer Blob Append} {g : Ghost} {n k : U64} {w w' : World}

/-- Wherever a method of the tail writer stopped, every crash state backs what the last
completed sync covered. -/
theorem TailAt.backed_crashOk (t : TailAt G lo s g n w) (hk : k.toNat ≤ (lo + 1) * G.perBlob)
    (hs : Synced G lo s g k) (hc : crashOk s g w') :
    CrashSafe (fun d => Backed G lo d k) w' := by
  intro d hd
  have h := LawsW.crashOk_backed t.inv t.full hc d hd
  unfold Synced at hs
  rw [t.ps, t.name] at h
  rw [t.ps] at hs
  exact backed_of_blob hk hs h

/-- The tail of a quiesced world with a `Clean` state in place of its own: the invariant
holds for the ghost of the visible file, which covers every byte that reached the blob. -/
theorem TailAt.caught_up (t : TailAt G lo s g n w) (hq : Quiesced G lo s g k w) :
    TailAt G lo { s with sync_state := .Clean }
        (cleanGhost { s with sync_state := .Clean } g.f g.nm) n w ∧
      Synced G lo { s with sync_state := .Clean }
        (cleanGhost { s with sync_state := .Clean } g.f g.nm) k := by
  obtain ⟨hi, hlog, -, hle⟩ := hq
  have hinv : Inv ({ s with sync_state := .Clean } : Writer Blob Append) w
      (cleanGhost { s with sync_state := .Clean } g.f g.nm) :=
    Inv.of_clean t.inv.held (.clean hi (by simp [hlog])) rfl
      ⟨t.inv.shape.ps_pos, t.inv.shape.tip, t.inv.shape.tip_ps, t.inv.shape.tip_off,
        t.inv.shape.ds_none⟩ ⟨t.inv.vis.size, t.inv.vis.part⟩ t.inv.alive t.inv.out
  refine ⟨⟨hinv, t.full, t.name, t.ps, t.size, t.n_le⟩, ?_⟩
  unfold Synced
  rw [syncedLen_cleanGhost]
  exact hle

/-- A crash that shows a crash content of the file of the tail blob backs `k`. -/
theorem TailAt.backed_cuts (t : TailAt G lo s g n w) (hk : Knows G lo s g k w)
    (hc : CrashSafe (FileIn s.blob.val.id g.nm (Cuts g.f)) w') :
    CrashSafe (fun d => Backed G lo d k) w' := by
  obtain ⟨hle, hs | hq⟩ := hk
  · exact t.backed_crashOk hle hs
      (CrashSafe.file_mono (fun c hc' => Or.inl (t.inv.dur c hc')) hc)
  · obtain ⟨t1, hs1⟩ := t.caught_up hq
    exact t1.backed_crashOk hle hs1
      (CrashSafe.file_mono (fun c hc' => Or.inl (t1.inv.dur c hc')) hc)

/-- Every crash state backs `k`. -/
theorem TailAt.backed (t : TailAt G lo s g n w) (hk : Knows G lo s g k w) :
    CrashSafe (fun d => Backed G lo d k) w :=
  t.backed_cuts hk ((t.inv.rel.crashSafe_iff t.inv.held.plain).mpr fun _ h => h)

/-- In a `Clean` state with every buffered byte flushed, the last sync covers `n`. -/
theorem TailAt.synced_all (t : TailAt G lo s g n w) (hc : cleanB s.sync_state = true)
    (hfl : Flushed s) : Synced G lo s g n := by
  unfold Synced
  rw [LawsW.syncedLen_flushed t.inv hc hfl, t.size]
  exact Nat.le_refl _

/-- With every buffered byte flushed, the bytes that reached the blob cover `n`. -/
theorem TailAt.flushed_le (t : TailAt G lo s g n w) (hfl : Flushed s) :
    G.bytesBelow lo n.toNat ≤ cpOf s * psOf s + partLen s := by
  rw [← t.size, t.inv.shape.sizeOf_eq]
  by_cases h0 : (tipOf w s).size = 0
  · omega
  · obtain ⟨a, ha, hlen⟩ := t.inv.shape.flushed_tip hfl h0
    simp only [partLen, ha]
    omega

/-- The bytes that reached the blob cover what is known durable. -/
theorem TailAt.knows_le (t : TailAt G lo s g n w) (hk : Knows G lo s g k w) :
    G.bytesBelow lo k.toNat ≤ cpOf s * psOf s + partLen s := by
  rcases hk.2 with hs | hq
  · exact Nat.le_trans hs t.inv.synced_le
  · exact hq.2.2.2

/-- The world of the tail writer is at rest once nothing is pending. -/
theorem TailAt.rest (t : TailAt G lo s g n w) (home : Config Unit) (hi : w.pending = []) :
    Rest home w :=
  RestJ.empty ⟨hi, t.inv.held.fresh, t.inv.held.wf.links⟩ t.inv.held.wf

/-- The handle of the tail blob is outside the fence of every other partition. -/
theorem TailAt.outside (t : TailAt G lo s g n w) {P : String} (hP : G.part ≠ P) :
    ¬ w.disk.partIdx P s.blob.val.id := by
  rintro ⟨f, hf, hin⟩
  have hp := t.inv.held.plain
  rw [hp.file] at hf
  cases hf
  rcases hin with ⟨m, hm, hpm⟩ | ⟨m, hlm, -⟩
  · rw [hp.name, t.name] at hm
    cases hm
    exact hP hpm
  · rw [hp.settled] at hlm
    cases hlm

/-- The tail after an Ok `wait_for_pending`, from a ghost that covers `k`. -/
theorem TailAt.after_wait_synced (t : TailAt G lo s g n w) (hs : Synced G lo s g k) {f1 : File}
    (hh1 : Held s.blob.val.id f1 g.nm w')
    (hrel1 : SyncRel s.blob.val.id f1 w' (waited s.sync_state))
    (hset : Settled g.f f1) (hcl : w'.cells = w.cells) :
    ∃ g1, TailAt G lo { s with sync_state := waited s.sync_state } g1 n w' ∧
      Synced G lo { s with sync_state := waited s.sync_state } g1 k := by
  obtain ⟨g1, hinv1, hnm, hvis, -, hsl⟩ := t.inv.after_wait hh1 hrel1 hset hcl
  refine ⟨g1, ⟨hinv1, ?_, hnm.trans t.name, t.ps, t.size, t.n_le⟩, Nat.le_trans hs hsl⟩
  show AllFull _ g1.f.visible
  rw [hvis]
  exact fun i hi => t.full i hi

/-- The tail after an Ok `wait_for_pending`: the ghost of the waited state covers `k`. -/
theorem TailAt.after_wait (t : TailAt G lo s g n w) (hk : Knows G lo s g k w) {f1 : File}
    (hh1 : Held s.blob.val.id f1 g.nm w')
    (hrel1 : SyncRel s.blob.val.id f1 w' (waited s.sync_state))
    (hset : Settled g.f f1) (hcl : w'.cells = w.cells) :
    ∃ g1, TailAt G lo { s with sync_state := waited s.sync_state } g1 n w' ∧
      Synced G lo { s with sync_state := waited s.sync_state } g1 k := by
  obtain ⟨-, hs | hq⟩ := hk
  · exact t.after_wait_synced hs hh1 hrel1 hset hcl
  · obtain ⟨t1, hs1⟩ := t.caught_up hq
    have hw : waited s.sync_state = .Clean := cleanB_eq hq.2.2.1
    rw [hw] at hrel1 ⊢
    exact t1.after_wait_synced hs1 hh1 hrel1 hset hcl

end tail

/-! ## The contract -/

section contract


/--
The blob set holds every item below position `n` in its tail blob, blob `lo`, and knows
every item below `k` durable.

- No sync of a predecessor blob is kept. With one, `start_sync` joins its completion with
  the one of the tail, and the join has no rule here.
- `Fits`, `SmallTip`: the premises of the flush of the paged writer (the file limit of the
  model, less than one page buffered).
- `HistoryHeld`, the tail's count cell is none of the history's, and `TipApart`: the sealed
  blobs and their snapshot hold their counts, their pages and the tip are valid and apart, so
  the blob set can drop (`Holds.held`).
- `TailAt`: the tail writer meets its invariant on blob `lo` and holds the items below `n`.
- `Knows`: the items below `k` are durable. The backing of `k` at every stop rests on it.
-/
def Holds (G : Geom) (lo : Nat) (blobs : Writable Storage) (n k : U64) (w : World) : Prop :=
  blobs.tail_predecessor_sync = none ∧ Fits blobs.tail ∧ SmallTip blobs.tail ∧
    HistoryHeld blobs w ∧ blobs.tail.blob.strong.id ∉ historyCells blobs ∧ TipApart blobs w ∧
    ∃ g, TailAt G lo blobs.tail g n w ∧ Knows G lo blobs.tail g k w

/--
The checkpoint store `s` and the blob set `blobs` are apart in `w`: the buffers of the store and
of the tail are valid together, and no count cell of the blob set and no cell its tip or its
pages reach is a cell of the store's buffers. A count cell is no buffer's: it is new when its
`Arc` is made, and buffers take new cells or the cells of their owner. The tip and the pages
are allocations of the blob set.
-/
structure Apart
    (s : Store) (blobs : Writable Storage) (w : World) : Prop where
  bufs : Buf.Bufs w ((storeContract 0).handles s ++ handles blobs.tail)
  cells : ∀ c ∈ writableCells blobs, c ∉ Buf.foot w ((storeContract 0).handles s)
  feet : ∀ c ∈ dropFoot blobs w, c ∉ Buf.foot w ((storeContract 0).handles s)

/-- A step that changed no cell of `w` keeps the store apart from a blob set with the same
tail buffers, sealed blobs and count cells. Premise: the pages of the sealed blobs are valid. -/
theorem Apart.keep
    {s : Store} {blobs blobs' : Writable Storage} {w w' : World}
    (h : Apart s blobs w) (hc : Buf.CellsOut [] w w')
    (hh : handles blobs'.tail = handles blobs.tail) (hs : blobs'.sealed = blobs.sealed)
    (hcells : writableCells blobs' = writableCells blobs)
    (hp : ∀ x ∈ blobs.sealed.toList, Buf.Bufs w (pageOf x)) : Apart s blobs' w' := by
  have hk : ∀ {hs : List Buf.Handle}, Buf.Bufs w hs → Buf.Keeps (Buf.foot w hs) w w' :=
    fun hb => ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hb c hm) List.not_mem_nil⟩
  have hbs := PagedTip.Laws.bufs_sub h.bufs (List.sublist_append_left _ _)
  have hbt := PagedTip.Laws.bufs_sub h.bufs (List.sublist_append_right _ _)
  have hfe := feet_keep hbt hp hc fun _ _ hm => nomatch hm
  have hdf : dropFoot blobs' w' = dropFoot blobs w := by
    unfold dropFoot
    rw [hh, hs, hfe.1, hfe.2]
  refine ⟨by rw [hh]; exact (Buf.frame h.bufs (hk h.bufs)).1, fun c hm => ?_, fun c hm => ?_⟩
  · rw [Buf.foot_keeps hbs (hk hbs)]
    exact h.cells c (hcells ▸ hm)
  · rw [Buf.foot_keeps hbs (hk hbs)]
    rw [hdf] at hm
    exact h.feet c hm

/-- No cell the drop of the blob set changes is a cell of the store's buffers. -/
theorem Apart.out
    {s : Store} {blobs : Writable Storage} {w : World} (h : Apart s blobs w) :
    ∀ c ∈ writableCells blobs ++ dropFoot blobs w,
      c ∉ Buf.foot w ((storeContract 0).handles s) := fun c hc =>
  (List.mem_append.mp hc).elim (h.cells c) (h.feet c)

/-- Only the store's buffers matter. -/
theorem Apart.congr
    {s s' : Store} {blobs : Writable Storage} {w : World} (h : Apart s blobs w)
    (hs : (storeContract 0).handles s' = (storeContract 0).handles s) : Apart s' blobs w :=
  ⟨by rw [hs]; exact h.bufs, fun c hc => by rw [hs]; exact h.cells c hc,
    fun c hc => by rw [hs]; exact h.feet c hc⟩

/--
`h` is the handle `Writable::start_sync` returned in `w`, together with the blob set
`blobs`, for a start in the world at rest `w0`. The run from `w0` to `w` issued no request
inside the partition of `home` (`FrameOf`). The returned blob set meets `Holds` in `w`,
every buffered byte of its tail reached the blob, the future of `h` is the future of the
handle of the sync state of the tail in the scope of an async block that owns nothing, and
the store `st` and the blob set are apart. The run kept the cells the buffers of `st` read
in `w0`.
-/
def SyncOf
    (G : Geom) (lo : Nat) (home : Config Unit) (st : Store) (blobs : Writable Storage)
    (h : Handle Unit) (n k : U64) (w₀ w : World) : Prop :=
  Rest home w₀ ∧ FrameOf home w₀ w ∧
    Buf.Keeps (Buf.foot w₀ ((storeContract 0).handles st)) w₀ w ∧
    Holds G lo blobs n k w ∧ Flushed blobs.tail ∧
    (∃ hd, HandleOf hd blobs.tail.sync_state ∧ h = ⟨M.onDrop (pure ()) hd.fut⟩) ∧
    Apart st blobs w

/-- The handle `Writable::start_sync` returned drops without effect: its async block owes
nothing. -/
theorem SyncOf.drop
    {G : Geom} {lo : Nat} {home : Config Unit} {st : Store}
    {blobs : Writable Storage} {h : Handle Unit} {n k : U64} {w₀ w : World}
    (hs : SyncOf G lo home st blobs h n k w₀ w) :
    commonware_runtime.utils.handle.Handle.drop h = pure () := by
  obtain ⟨-, -, -, -, -, ⟨hd, -, rfl⟩, -⟩ := hs
  exact commonware_runtime.utils.handle.Handle.drop_onDrop_pure _

/-- A step that changed no cell keeps what an earlier run kept of the cells of `w0`. -/
theorem keeps_of_cells_eq {F : List Nat} {w₀ w w' : World} (h : Buf.Keeps F w₀ w)
    (hc : w'.cells = w.cells) : Buf.Keeps F w₀ w' :=
  ⟨by rw [hc]; exact h.1, fun i hi => by rw [hc]; exact h.2 i hi⟩

variable {G : Geom} {lo : Nat} {home : Config Unit}

/-- A blob set that knows `k` durable: every crash state backs `k`. It assumes `Holds`. -/
theorem holds_backed {blobs : Writable Storage} {n k : U64} {w : World}
    (h : Holds G lo blobs n k w) : CrashSafe (fun d => Backed G lo d k) w := by
  obtain ⟨-, -, -, -, -, -, g, t, hk⟩ := h
  exact t.backed hk

/-- A blob set that meets `Holds` holds its counts and can drop: the tail's `Arc` is live and
its tip valid by the writer's invariant. -/
theorem Holds.held {blobs : Writable Storage} {n k : U64} {w : World}
    (h : Holds G lo blobs n k w) : WritableHeld blobs w := by
  obtain ⟨-, -, -, hh, ho, hta, g, t, -⟩ := h
  exact ⟨t.inv.alive, hh, ho, t.inv.shape.tip.bufs, t.inv.out, hta⟩

/-- A blob set that knows `k` durable knows every earlier position durable. -/
theorem Holds.mono {blobs : Writable Storage} {n k k' : U64} {w : World}
    (h : Holds G lo blobs n k w) (hk : k'.toNat ≤ k.toNat) : Holds G lo blobs n k' w := by
  obtain ⟨hp, hfit, hsm, hh, ho, hta, g, t, hle, hkn⟩ := h
  have hb := G.bytesBelow_mono lo hk
  refine ⟨hp, hfit, hsm, hh, ho, hta, g, t, Nat.le_trans hk hle, ?_⟩
  rcases hkn with hs | ⟨h1, h2, h3, h4⟩
  · exact Or.inl (Nat.le_trans hb hs)
  · exact Or.inr ⟨h1, h2, h3, Nat.le_trans hb h4⟩

/-- What `Writable::start_sync` leaves at the model storage. -/
def startPost
    (G : Geom) (lo : Nat) (home : Config Unit) (st : Store) (n k : U64) (w : World) :
    Post (core.result.Result (Writable Storage × Handle Unit) JError) where
  ok r w' := CrashSafe (fun d => Backed G lo d k) w' ∧
    match r with
    | .Ok x => SyncOf G lo home st x.1 x.2 n k w w'
    | .Err _ => Old (copiesView home.partition) w w' ∧ Rest home w' ∧
        Buf.Bufs w' ((storeContract 0).handles st)
  crash w' := Old (copiesView home.partition) w w' ∧ CrashSafe (fun d => Backed G lo d k) w'

/-- What the await of the handle of a started sync leaves at the model storage, from the world
`w0` the sync started in: a home step that kept the cells the buffers of the store `st` read
in `w0`. -/
def awaitPost
    (G : Geom) (lo : Nat) (home : Config Unit) (st : Store) (blobs : Writable Storage)
    (n k : U64) (w₀ : World) : Post (core.result.Result Unit commonware_runtime.Error) where
  ok r w' := HomeKept 0 home w₀ w' ∧
    Buf.Keeps (Buf.foot w₀ ((storeContract 0).handles st)) w₀ w' ∧ Rest home w' ∧
    CrashSafe (fun d => Backed G lo d k) w' ∧
    (r = .Ok () → CrashSafe (fun d => Backed G lo d n) w') ∧
    (r = .Ok () → Holds G lo blobs n n w') ∧ WritableHeld blobs w' ∧ Apart st blobs w'
  crash w' := Old (copiesView home.partition) w₀ w' ∧ CrashSafe (fun d => Backed G lo d k) w'

/-! ## The error exits -/

/-- What every stop of `Writable::start_sync` keeps of the world `w0` it started in: old
checkpoint entries and the backing of `k`. -/
def Stopped (G : Geom) (lo : Nat) (home : Config Unit) (k : U64) (w₀ w : World) : Prop :=
  Old (copiesView home.partition) w₀ w ∧ CrashSafe (fun d => Backed G lo d k) w

variable {k : U64} {w₀ w w' : World}

/-- A step that writes nothing keeps `Stopped`. -/
theorem Stopped.quiet (h : Stopped G lo home k w₀ w)
    (hq : QuietStep home (Backed G lo) w w') : Stopped G lo home k w₀ w' :=
  ⟨Old.trans h.1 hq.1, hq.2 _ h.2⟩

/-- The drop of a paged writer gives back one reference of the `Arc` of its blob handle, the
blob closing at the release of the last one, then releases its tip (`wp_drop_wr`). Premises:
the count cell holds a reference, and the handles of the tip are valid, do not reach the count
cell and reach cells of `cs` only. Without the reference the drop is undefined behaviour
(`quiet_wr_needs_live`). -/
theorem quiet_writer {Backed : Disk → U64 → Prop} (x : Writer Blob Append) (cs : List Nat) :
    QuietOn home Backed (fun w => x.blob.Alive w ∧ Buf.Bufs w (handles x) ∧
        x.blob.strong.id ∉ Buf.foot w (handles x) ∧ ∀ c ∈ Buf.foot w (handles x), c ∈ cs)
      (x.blob.strong.id :: cs) (core.mem.drop_glue x) :=
  quiet_drop_wr quiet_blob (fun _ _ _ hr hs => hr.stays hs) x cs

/--
The error exit of a method of the paged writer: the writer drops, then the error returns.
From a world at rest it returns in a world at rest where only the writer's count cell and the
cells of its tip changed, and `Stopped` holds wherever it stops. Premises: the count cell holds
a reference, and the handles of the tip are valid and do not reach it.
-/
theorem writer_exit {α : Type} (x : Writer Blob Append) (e : commonware_runtime.Error)
    (hr : Rest home w) (ha : x.blob.Alive w) (hbs : Buf.Bufs w (handles x))
    (hout : x.blob.strong.id ∉ Buf.foot w (handles x)) (h : Stopped G lo home k w₀ w)
    (Q : Post (RRes α)) (hcrash : ∀ w', Stopped G lo home k w₀ w' → Q.crash w')
    (herr : ∀ w', Rest home w' → Stopped G lo home k w₀ w' →
      Buf.CellsOut (x.blob.strong.id :: Buf.foot w (handles x)) w w' → Q.ok (.Err e) w') :
    wp (core.mem.drop_glue x >>= fun _ => pure (core.result.Result.Err e)) Q w :=
  drop_then_on (quiet_writer x (Buf.foot w (handles x))) _ Q (Stopped G lo home k w₀)
    (fun _ _ h hq => h.quiet hq) hr ⟨ha, hbs, hout, fun _ h => h⟩ h hcrash fun w' hr' h' hc => by
      rw [wp_pure]
      exact herr w' hr' h' hc

/--
The error exit of `Writable::start_sync`: the partition, the sealed blobs and their snapshot
drop, then the error returns. The tail was moved out and dropped by the writer method that
failed. From a world at rest it returns in a world at rest, and `Stopped` holds wherever it
stops, and of the cells of the start only those of `historyCells` and those the pages reach
changed. Premise: the history holds its counts and can drop (`HistoryHeld`).
-/
theorem blobs_exit (blobs : Writable Storage)
    (ret : core.result.Result (Writable Storage × Handle Unit) JError) (hr : Rest home w)
    (hh : HistoryHeld blobs w) (h : Stopped G lo home k w₀ w)
    (Q : Post (core.result.Result (Writable Storage × Handle Unit) JError))
    (hcrash : ∀ w', Stopped G lo home k w₀ w' → Q.crash w')
    (hret : ∀ w', Rest home w' → Stopped G lo home k w₀ w' →
      Buf.CellsOut (historyCells blobs ++ pageCells blobs.sealed.toList w) w w' → Q.ok ret w') :
    wp (do
      core.mem.drop_glue blobs.partition
      core.mem.drop_glue blobs.sealed
      core.mem.drop_glue blobs.sealed_snapshot
      pure ret) Q w := by
  rw [partition_glue, pure_bind, ← bind_assoc]
  refine drop_then_on (drop_history blobs (pageCells blobs.sealed.toList w)) _ Q _
    (fun _ _ h hq => h.quiet hq) hr ⟨hh, fun _ h => h⟩ h hcrash fun w' hr' h' hc => ?_
  rw [wp_pure]
  exact hret w' hr' h' hc

/-! ## The two calls on the tail writer -/

variable {s : Writer Blob Append} {g : Ghost} {n : U64}

/--
`Writer::wait_for_sync` on the tail, for a run that started at rest in `w0`. Ok: the tail
with the waited sync state meets `TailAt` again, its ghost covers `k` and the frame is kept.
Error: the writer was dropped and the world is at rest. Wherever it stops `Stopped` holds.
It does not panic and does not diverge. It assumes `TailAt`, `Knows` and the frame so far.
-/
theorem wait_tail (hr : Rest home w₀) (t : TailAt G lo s g n w) (hk : Knows G lo s g k w)
    (hF : FrameOf home w₀ w) (Q : Post (RRes (Writer Blob Append)))
    (hcrash : ∀ w', Stopped G lo home k w₀ w' → Q.crash w')
    (herr : ∀ e w', Rest home w' → Stopped G lo home k w₀ w' →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w' → Q.ok (.Err e) w')
    (hok : ∀ w' g', TailAt G lo { s with sync_state := waited s.sync_state } g' n w' →
      Synced G lo { s with sync_state := waited s.sync_state } g' k → FrameOf home w₀ w' →
      w'.cells = w.cells → Q.ok (.Ok { s with sync_state := waited s.sync_state }) w') :
    wp (Writer.wait_for_sync.closure_0 s) Q w := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  rw [wp_onDrop, wp_bind,
    (waitPending_unwLe_nil _ _).wp_eq (waitPending_noPanic t.inv.held t.inv.rel)]
  refine wp_use_frame (outside_waitPending (ticketState_of_rel t.inv.rel)) hF ?_
  refine PagedFoot.wp_cells (PagedFoot.within_waitPending_io (id := s.blob.val.id)
    (PagedFoot.tkOk_of_rel t.inv.rel)) (wp_waitPending t.inv.held t.inv.rel _
    (fun w' hc _ hF' => ?_) (fun e w' hi' hh' hrel' hcl hF' => ?_)
    (fun w1 f1 hh1 hrel1 hset hcl hF' => ?_))
  · exact hcrash w' ⟨hF'.old hr, t.backed_cuts hk hc⟩
  · rw [Post.bind_ok]
    have hfe : Buf.foot w' (handles s) = Buf.foot w (handles s) := Buf.foot_of_cells hcl
    exact writer_exit _ e (RestJ.empty ⟨hi', hh'.fresh, hh'.wf.links⟩ hh'.wf)
      (alive_of_cells t.inv.alive hcl) (Buf.frame t.inv.shape.tip.bufs (Buf.keeps_of_cells hcl)).1
      (by rw [hfe]; exact t.inv.out)
      ⟨hF'.old hr, t.backed_cuts hk ((hrel'.crashSafe_iff hh'.plain).mpr fun _ h => h)⟩ Q
      hcrash fun w'' hr'' h'' hc'' => herr e w'' hr'' h''
        ((Buf.CellsOut.of_cells hcl).trans (by rw [hfe] at hc''; exact hc'') fun _ _ h => h)
  · obtain ⟨g1, t1, hs1⟩ := t.after_wait hk hh1 hrel1 hset hcl
    rw [Post.bind_ok]
    show wp (pure (core.result.Result.Ok { s with sync_state := waited s.sync_state })) Q w1
    rw [wp_pure]
    exact hok w1 g1 t1 hs1 hF' hcl

/--
`Writer::start_sync` on the tail, for a run that started at rest in `w0`. Ok: the returned
writer meets `TailAt` with a ghost that covers `k` and every buffered byte on the blob, the
handle is the one of its sync state, `Fits` and `SmallTip` are kept, and the frame is kept.
Error: the writer was dropped and the world is at rest. Wherever it stops `Stopped` holds.
It does not panic and does not diverge. It assumes `TailAt`, `Synced`, `Fits`, `SmallTip`,
the frame so far and that the handle of the tail blob is outside the fence.
-/
theorem start_tail
    (hr : Rest home w₀) (t : TailAt G lo s g n w)
    (hb : ¬ w₀.disk.partIdx home.partition s.blob.val.id)
    (hkle : k.toNat ≤ (lo + 1) * G.perBlob) (hs : Synced G lo s g k)
    (hfit : Fits s) (hsm : SmallTip s) (hF : FrameOf home w₀ w)
    (Q : Post (RRes (Writer Blob Append × Handle Unit)))
    (hcrash : ∀ w', Stopped G lo home k w₀ w' → Q.crash w')
    (herr : ∀ e w', Rest home w' → Stopped G lo home k w₀ w' →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w' → Q.ok (.Err e) w')
    (hok : ∀ s' h w' g', TailAt G lo s' g' n w' → Synced G lo s' g' k → Flushed s' →
      HandleOf h s'.sync_state → Fits s' → SmallTip s' → FrameOf home w₀ w' →
      s'.blob = s.blob → s'.buffer = s.buffer → Buf.CellsOut [] w w' →
      Q.ok (.Ok (s', h)) w') :
    wp (Writer.start_sync.closure_0 s) Q w := by
  rw [start_sync_writer_eq]
  unfold startSyncW
  rw [wp_onDrop, wp_bind]
  refine wp_use_frame_always (PagedAlways.flush_always_outside (frameOf_stable home w₀)
    (frameOf_cellBlind home w₀) hb t.inv hsm hfit true false hF) ?_
  refine wp_stable2 t.inv.held.fresh t.inv.held.wf ?_
  refine wp_mono (flush_partial_keeps s w g t.inv hsm hfit true false)
    (fun x w' hx hf' hwf' hF' => ?_) False.elim
    (fun w' hc hF' => hcrash w' ⟨hF'.old hr, t.backed_crashOk hkle hs hc⟩) False.elim
  obtain ⟨r, s1⟩ := x
  obtain ⟨hx, hblob1, hbuf1, hbw1, hkr⟩ := hx
  have hc1 : Buf.CellsOut [] w w' := ⟨hkr.1, fun c hc _ => hkr.2 c (List.mem_range.mpr hc)⟩
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    obtain ⟨hc, hi, ha⟩ := hx
    have hblob1' : s1.blob = s.blob := hblob1
    have hbuf1' : s1.buffer = s.buffer := hbuf1
    have hh1 : handles s1 = handles s := by simp only [handles, hbuf1']
    have hfe : Buf.foot w' (handles s1) = Buf.foot w (handles s) := by
      rw [hh1]
      exact Buf.foot_keeps t.inv.shape.tip.bufs
        ⟨hc1.1, fun c hm => hc1.2 c (Buf.foot_lt t.inv.shape.tip.bufs c hm) List.not_mem_nil⟩
    exact writer_exit s1 e (RestJ.empty ⟨hi, hf', hwf'.links⟩ hwf') ha hbw1
      (by rw [hfe, hblob1']; exact t.inv.out)
      ⟨hF'.old hr, t.backed_crashOk hkle hs hc⟩ Q hcrash fun w'' hr'' h'' hc'' =>
        herr e w'' hr'' h'' ((hc1.mono fun _ h => absurd h List.not_mem_nil).trans
          (by rwa [hfe, hblob1'] at hc'') fun _ _ h => h)
  | Ok b =>
    obtain ⟨⟨g', hinv', hnm, -, hsl, hfull', -⟩, hblob, hcache, hbuf, hcp, hfl, -, -⟩ := hx
    have hblob' : s1.blob = s.blob := hblob
    have hcache' : s1.cache_ref = s.cache_ref := hcache
    have hbuf' : s1.buffer = s.buffer := hbuf
    have hcp' : s1.current_page = s.current_page := hcp
    have hps : psOf s1 = psOf s := by unfold psOf; rw [hcache']
    have hsize : PagedInv.sizeOf s1 = PagedInv.sizeOf s := sizeOf_congr hcp' hcache' hbuf'
    have hfit1 : Fits s1 := by
      unfold Fits cpOf at hfit ⊢
      rw [hps, hcp', hbuf']
      exact hfit
    have hsm1 : SmallTip s1 := by
      unfold SmallTip at hsm ⊢
      rw [hps, hbuf']
      exact hsm
    show wp (startSyncSt s1.sync_state s1.blob _ >>= _) _ w'
    have hp : (startSyncSt s1.sync_state s1.blob).result w' ≠ .panic :=
      startSyncSt_noPanic hinv'.held hinv'.rel
    rw [wp_bind, (startSyncSt_unwLe _ _ _).wp_eq hp]
    refine wp_use_frame (outside_startSyncSt (by rw [hblob']; exact hb) _) hF' ?_
    refine PagedFoot.wp_cells (PagedFoot.within_startSyncSt_io _)
      (wp_startSyncSt hinv'.held hinv'.rel _ (fun w'' h st' hh'' hrel'' hho hmono hcl hF'' => ?_))
    rw [Post.bind_ok, wp_pure]
    obtain ⟨g2, hinv2, hnm2, hf2, hsl2⟩ := hinv'.with_state hh'' hrel'' hmono hcl
    refine hok { s1 with sync_state := st' } h w'' g2
      ⟨hinv2, ?_, hnm2.trans (hnm.trans t.name), hps.trans t.ps, hsize.trans t.size, t.n_le⟩
      (Nat.le_trans hs (Nat.le_trans hsl hsl2)) (hfl rfl) hho hfit1 hsm1 hF'' hblob' hbuf'
      (hc1.trans (Buf.CellsOut.of_cells hcl) fun _ _ h => h)
    have h1 := hfull' t.full
    show AllFull _ g2.f.visible
    rw [hf2]
    exact fun i hi => h1 i hi

/-! ## `Writable::start_sync` and the await of its handle -/

/-- With no sync of a predecessor blob the future of the returned handle awaits the handle
of the tail. The async block owes the drop of that handle until its first poll and drops it
after its await. When the future of that handle owes nothing where it stands, as the handle
of a tail's sync state does (a ready handle, or the handle of the ticket of the started sync),
the future is the future of that handle in the scope of an async block that owes nothing. -/
theorem handle_eq (hd : Handle Unit) (hq : M.cancel hd.fut = pure ()) :
    (⟨Writable.start_sync.closure_0.closure_0 (E := Storage) none hd⟩ : Handle Unit) =
      ⟨M.onDrop (pure ()) hd.fut⟩ := by
  have hq' : commonware_runtime.utils.handle.Handle.drop hd = pure () := hq
  unfold Writable.start_sync.closure_0.closure_0
  simp only [hq', M.onDrop_pure_bind, pure_bind, bind_pure]
  rfl

/--
`Writable::start_sync` at the model storage: `Writer::wait_for_sync` and
`Writer::start_sync` on the tail, then the handle. Wherever the call stops, every crash
state backs `k` and shows checkpoint entries that a crash state before the call showed. Ok
gives `SyncOf` of the returned blob set and handle. An error returns in a world at rest.
The call does not panic and does not diverge.

It assumes that the blob partition is not the partition of the checkpoint store, a world at
rest and `Holds`.
-/
theorem start_sync_spec
    (hpart : G.part ≠ home.partition) (blobs : Writable Storage)
    (n k : U64) {w : World} (hr : Rest home w) (hh : Holds G lo blobs n k w) (st : Store)
    (hap : Apart st blobs w) :
    wp (Writable.start_sync.closure_0 blobs) (startPost G lo home st n k w) w := by
  obtain ⟨hpred, hfit, hsm, hhist, hout, hta, g, t, hk⟩ := hh
  have hb := t.outside hpart
  -- The drop of the tail by a failing writer method leaves the history able to drop.
  have hkeep : ∀ {w' : World},
      Buf.CellsOut (blobs.tail.blob.strong.id :: Buf.foot w (handles blobs.tail)) w w' →
      HistoryHeld blobs w' ∧ pageCells blobs.sealed.toList w' = pageCells blobs.sealed.toList w :=
    fun hc => hhist.keep hc (fun c hc' hm => by
        rcases List.mem_cons.mp hm with he | hm
        · exact hout (he ▸ hc')
        · exact hta.hist c hc' hm)
      fun c hc' hm => by
        obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc'
        rcases List.mem_cons.mp hm with he | hm
        · exact (hta.pages x hx).1 (he ▸ hcx)
        · exact (hta.pages x hx).2 c hm hcx
  have hbs : Buf.Bufs w ((storeContract 0).handles st) :=
    PagedTip.Laws.bufs_sub hap.bufs (List.sublist_append_left _ _)
  have hbst : ∀ {w' : World}, Buf.CellsOut (writableCells blobs ++ dropFoot blobs w) w w' →
      Buf.Bufs w' ((storeContract 0).handles st) := fun hc =>
    (Buf.frame hbs ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hbs c hm) fun hw => by
      rcases List.mem_append.mp hw with hw | hw
      · exact hap.cells c hw hm
      · exact hap.feet c hw hm⟩).1
  -- The cells the two error exits change are cells of the blob set.
  have hexit : ∀ {w' w'' : World},
      Buf.CellsOut (blobs.tail.blob.strong.id :: Buf.foot w (handles blobs.tail)) w w' →
      Buf.CellsOut (historyCells blobs ++ pageCells blobs.sealed.toList w') w' w'' →
      Buf.Bufs w'' ((storeContract 0).handles st) := fun hc hc' => by
    rw [(hkeep hc).2] at hc'
    refine hbst ((cellsOut_append hc hc').mono fun c hm => ?_)
    simp only [writableCells, dropFoot, List.mem_append, List.mem_cons] at hm ⊢
    rcases hm with (h | h) | (h | h)
    · exact Or.inl (Or.inl h)
    · exact Or.inr (Or.inl h)
    · exact Or.inl (Or.inr h)
    · exact Or.inr (Or.inr h)
  unfold Writable.start_sync.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, wp_onDrop, Writer.wait_for_sync,
    Writer.start_sync, pure_bind,
    Future.await]
  rw [wp_withDrops_bind, wp_bind]
  refine wait_tail hr t hk (FrameOf.refl hr) _ (fun w' h => ?_) (fun e w' hr' h' hc' => ?_)
    (fun w1 g1 t1 hs1 hF1 hcl1 => ?_)
  · exact h
  · simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
      commonware_storage.journal.Error.From_commonware_runtime_Error.from]
    exact blobs_exit blobs _ hr' (hkeep hc').1 h' _ (fun w' h => h)
      (fun w' hr'' h'' hc'' => ⟨h''.2, h''.1, hr'', hexit hc' hc''⟩)
  · simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind]
    rw [wp_withDrops_bind, wp_bind]
    refine start_tail hr t1 hb hk.1 hs1 hfit hsm hF1 _ (fun w' h => ?_)
      (fun e w' hr' h' hc' => ?_)
      (fun s2 hd w2 g2 t2 hs2 hfl hho hfit2 hsm2 hF2 hb2 hbuf2 hc2 => ?_)
    · exact h
    · simp only [Post.bind_ok, pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      have hfe1 : Buf.foot w1 (handles blobs.tail) = Buf.foot w (handles blobs.tail) :=
        Buf.foot_of_cells hcl1
      have hc' : Buf.CellsOut (blobs.tail.blob.strong.id :: Buf.foot w1 (handles blobs.tail))
          w1 w' := hc'
      rw [hfe1] at hc'
      have hc1 : Buf.CellsOut (blobs.tail.blob.strong.id :: Buf.foot w (handles blobs.tail)) w w' :=
        (Buf.CellsOut.of_cells hcl1).trans hc' fun _ _ h => h
      exact blobs_exit blobs _ hr' (hkeep hc1).1 h' _ (fun w' h => h)
        (fun w' hr'' h'' hc'' => ⟨h''.2, h''.1, hr'', hexit hc1 hc''⟩)
    · -- The tail's handle is a ready handle or the handle of the started sync's ticket.
      have hdq : M.cancel hd.fut = pure () := by
        have ht := ticketState_of_rel t2.inv.rel
        generalize s2.sync_state = st at hho ht
        cases st with
        | Clean =>
          rw [show hd = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ from hho]
          exact commonware_runtime.utils.handle.Handle.drop_ready_quiet _
        | Dirty => exact hho.elim
        | Pending c =>
          obtain ⟨tk, rfl⟩ := ht
          rw [show hd = ⟨(PagedSync.completionOf tk)._0.fut⟩ from hho]
          exact M.ext fun _ => rfl
      simp only [Post.bind_ok, pure_bind, hpred, core.clone.Clone.clone,
        commonware_runtime.utils.handle.Handle.from_future_eq, wp_pure, handle_eq hd hdq]
      have hout2 : s2.blob.strong.id ∉ historyCells blobs := by rw [hb2]; exact hout
      have hcw : Buf.CellsOut [] w w2 := (Buf.CellsOut.of_cells hcl1).trans hc2 fun _ _ h => h
      have hhd : handles s2 = handles blobs.tail := by simp only [handles, hbuf2]
      have hwc : s2.blob.strong.id :: historyCells blobs = writableCells blobs := by
        rw [hb2]; rfl
      exact ⟨t2.backed ⟨hk.1, Or.inl hs2⟩, hr, hF2,
        ⟨hcw.1, fun c hm => hcw.2 c (Buf.foot_lt hbs c hm) List.not_mem_nil⟩,
        ⟨rfl, hfit2, hsm2, (hhist.keep (fp := []) hcw (fun _ _ h => nomatch h)
          (fun _ _ h => nomatch h)).1.congr rfl rfl, hout2,
          hta.keep t.inv.shape.tip.bufs hhist.pages hcw (fun _ _ h => nomatch h) hhd hb2 rfl rfl,
          g2, t2, hk.1, Or.inl hs2⟩, hfl, ⟨hd, hho, rfl⟩,
        hap.keep hcw hhd rfl hwc hhist.pages⟩

/--
The await of the handle of a started sync at the model storage. Ok or error: from the start
of `Writable::start_sync` the objects of the partition of `home`, the stored replies and the
cells the buffers of the store `st` read are kept, so a handle of `st` live there is live
again (`HomeKept.live`), the world is at rest, and every crash state backs `k`. After Ok every crash state
backs `n` and the returned blob set knows `n` durable (`Holds` with `n` for `k`). A crash:
every crash state backs `k` and shows old checkpoint copies. The await does not panic and
does not diverge.

It assumes `SyncOf`.
-/
theorem await_spec
    {st : Store} {blobs : Writable Storage} {h : Handle Unit} {n k : U64}
    {w₀ w : World} (hs : SyncOf G lo home st blobs h n k w₀ w) :
    wp (commonware_runtime.utils.handle.Handle.await h)
      (awaitPost G lo home st blobs n k w₀) w := by
  obtain ⟨hr, hF, hkp, ⟨hpred, hfit, hsm, hhist, hout, hta, g, t, hk⟩, hfl, ⟨h, hh, rfl⟩, hap⟩ :=
    hs
  rw [commonware_runtime.utils.handle.Handle.await_mk, wp_onDrop]
  show wp (commonware_runtime.utils.handle.Handle.await h) _ w
  have hheld : WritableHeld blobs w :=
    ⟨t.inv.alive, hhist, hout, t.inv.shape.tip.bufs, t.inv.out, hta⟩
  have hta' : ∀ {w' : World}, w'.cells = w.cells → TipApart blobs w' := fun hcl =>
    hta.keep t.inv.shape.tip.bufs hhist.pages (Buf.CellsOut.of_cells (fp := []) hcl)
      (fun _ _ h => nomatch h) rfl rfl rfl rfl
  have hrel := t.inv.rel
  cases hst : blobs.tail.sync_state with
  | Dirty =>
    rw [hst] at hh
    exact hh.elim
  | Clean =>
    rw [hst] at hh hrel
    have hh' : h = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ := hh
    subst hh'
    have hi : w.pending = [] := by
      cases hrel with
      | clean hi _ => exact hi
    have hc : cleanB blobs.tail.sync_state = true := by rw [hst]; rfl
    have hsn := t.synced_all hc hfl
    refine commonware_runtime.utils.handle.Handle.wp_await_ready_stable (frameOf_stable home w₀)
      trivial hF (fun j hF' => ?_) (fun _ hF' => ⟨hF'.old hr, t.backed hk⟩)
    have t' : TailAt G lo blobs.tail g n (w.skip j) :=
      ⟨t.inv.skip j, t.full, t.name, t.ps, t.size, t.n_le⟩
    exact ⟨hF'.homeKept hr, keeps_of_cells_eq hkp rfl, t'.rest home hi,
      t'.backed hk, fun _ => t'.backed ⟨t.n_le, Or.inl hsn⟩,
      fun _ => ⟨hpred, hfit, hsm, hhist.of_cells rfl, hout, hta' rfl, g, t', t.n_le, Or.inl hsn⟩,
      hheld.of_cells rfl, hap.keep (Buf.CellsOut.of_cells rfl) rfl rfl rfl hhist.pages⟩
  | Pending c =>
    rw [hst] at hh hrel
    have hh' : h = ⟨c._0.fut⟩ := hh
    subst hh'
    obtain ⟨tk, rfl⟩ := ticketState_of_rel hrel
    rw [commonware_runtime.utils.handle.Handle.await_mk]
    refine wp_use_frame (outside_completionOf tk) hF ?_
    refine PagedFoot.wp_cells (PagedFoot.within_completion_io (id := blobs.tail.blob.val.id) tk)
      (wp_completion t.inv.held hrel _ (fun w' hc _ hF' => ?_)
      (fun e w' hi' hh' hrel' hcl hF' => ?_) (fun w' f' hi' hh' hrel' hl hd hcl hF' => ?_))
    · exact ⟨hF'.old hr, t.backed_cuts hk hc⟩
    · exact ⟨hF'.homeKept hr, keeps_of_cells_eq hkp hcl,
        RestJ.empty ⟨hi', hh'.fresh, hh'.wf.links⟩ hh'.wf,
        t.backed_cuts hk ((hrel'.crashSafe_iff hh'.plain).mpr fun _ h => h),
        (fun he => nomatch he), (fun he => nomatch he), hheld.of_cells hcl,
        hap.keep (Buf.CellsOut.of_cells hcl) rfl rfl rfl hhist.pages⟩
    · have hset : Settled g.f f' := by
        refine ⟨?_, fun c hc => ?_⟩
        · rw [File.visible, hl, ← hd]
          rfl
        · rw [(cuts_of_log_nil hl c).mp hc, hd]
          exact Cuts.visible g.f
      have hrel0 : SyncRel blobs.tail.blob.val.id f' w' blobs.tail.sync_state := by
        rw [hst]
        exact hrel'
      have t' : TailAt G lo blobs.tail { g with f := f' } n w' := by
        refine ⟨t.inv.settled hh' hrel0 hset hcl, ?_, t.name, t.ps, t.size, t.n_le⟩
        show AllFull _ f'.visible
        rw [hset.1]
        exact t.full
      have hkn : Knows G lo blobs.tail { g with f := f' } n w' :=
        ⟨t.n_le, Or.inr ⟨hi', hl, by rw [hst]; rfl, t.flushed_le hfl⟩⟩
      exact ⟨hF'.homeKept hr, keeps_of_cells_eq hkp hcl, t'.rest home hi',
        t'.backed ⟨hk.1, Or.inr ⟨hi', hl, by rw [hst]; rfl, t.knows_le hk⟩⟩,
        fun _ => t'.backed hkn,
        fun _ => ⟨hpred, hfit, hsm, hhist.of_cells hcl, hout, hta' hcl, _, t', hkn⟩,
        hheld.of_cells hcl, hap.keep (Buf.CellsOut.of_cells hcl) rfl rfl rfl hhist.pages⟩

/-- `TailAt` does not look at the oracle position. -/
theorem TailAt.skip {s : Writer Blob Append} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo s g n w) (j : Nat) : TailAt G lo s g n (w.skip j) :=
  ⟨t.inv.skip j, t.full, t.name, t.ps, t.size, t.n_le⟩

/--
The post of an await does not look at the oracle position. What held where the await returned
holds after more oracle answers, and a crash there keeps the old checkpoint entries and the
backing of `k`. A later yield, such as the budget check of a ready handle, keeps the post.
-/
theorem awaitPost_skip
    {st : Store} {blobs : Writable Storage} {n k : U64} {w₀ w : World}
    {r : core.result.Result Unit commonware_runtime.Error}
    (h : (awaitPost G lo home st blobs n k w₀).ok r w) (j : Nat) :
    (awaitPost G lo home st blobs n k w₀).ok r (w.skip j) ∧
      (awaitPost G lo home st blobs n k w₀).crash (w.skip j) := by
  obtain ⟨hk, hkp, hr, hb, hbn, hh, hw, ha⟩ := h
  have hfr : (w.skip j).Fresh := ⟨hr.rest.fresh.1, hr.rest.fresh.2⟩
  refine ⟨⟨hk, keeps_of_cells_eq hkp rfl, ⟨⟨hr.rest.idle, hfr, hr.rest.links⟩, hr.wf, hr.out⟩,
    hb, hbn, fun hok => ?_, hw.of_cells rfl,
    ha.keep (Buf.CellsOut.of_cells rfl) rfl rfl rfl hw.history.pages⟩, hk.2, hb⟩
  · obtain ⟨h1, h2, h3, hhist, hout, hta, g, t, hkn⟩ := hh hok
    exact ⟨h1, h2, h3, hhist.of_cells rfl, hout, hta.of_cells rfl, g, t.skip j, hkn⟩

end contract

end Commonware.Proofs.Journal.Model
