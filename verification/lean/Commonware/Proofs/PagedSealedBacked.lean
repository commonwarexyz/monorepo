import Commonware.Proofs.PagedRealClauses
import Commonware.Proofs.PagedSealedReplay
import Commonware.Proofs.PagedSealedFields

/-!
# The blob under a sealed handle of a live writer

A sealed handle reads the bytes below its partial page from its blob (`Sealed::replay`). The
blob of a live writer already holds those pages, so a handle that `Writer::try_snapshot`,
`snapshot` or `seal` builds of a live writer has a blob that holds them (`BlobHolds`):

```text
 Live s w nm A S, ghost g, v = g.f.visible
   AllFull s v              pages 0 .. cp-1 of v validate in full      Backed
   dataOf w s g.f = A       their payload is A[0, cp * ps)             pages v 0 cp
   Held, SyncRel            the open of the blob is alive, nothing in  held, syncs, TicketsOk
                            flight but a sync of it, tickets in order
```

A blob that holds the bytes is `Steady` (`BlobHolds.steady`), the premise of the read laws.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedSealed

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.PagedRead
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open Commonware.Proofs.PagedInv (payload pageAt psOf cpOf dataOf)

/-! ## The pages of a blob are their payload -/

/-- Stored page `n` of a blob that holds it is the payload of that page. -/
theorem page_payload (g : Geom) (v : Bytes) {n : Nat} (h : (n + 1) * g.pps ≤ v.size) :
    g.page v n = ((pageAt g.ps v n).extract 0 g.ps).toList := by
  have hm : (n + 1) * g.pps = n * g.pps + g.pps := Nat.succ_mul _ _
  have hs : n * g.pps + g.ps ≤ v.size := by unfold Geom.pps at hm h ⊢; omega
  have e1 : (pageAt g.ps v n).extract 0 g.ps = v.extract (n * g.pps) (n * g.pps + g.ps) := by
    unfold pageAt
    rw [Array.extract_extract, Nat.add_zero]
    congr 1
    unfold Geom.pps at hm ⊢
    rw [hm]
    exact Nat.min_eq_left (by omega)
  rw [g.page_eq_slice v hs, e1, Array.toList_extract, List.extract_eq_take_drop]
  unfold slice
  rw [Nat.add_sub_cancel_left]

/-- The logical bytes of the first `n` stored pages of a blob that holds them are their
payload. -/
theorem pages_payload (g : Geom) (v : Bytes) (n : Nat) (hn : n * g.pps ≤ v.size) :
    g.pages v 0 n = (payload g.ps v n).toList := by
  induction n with
  | zero => simp [Geom.pages, payload]
  | succ n ih =>
    have hle : n * g.pps ≤ v.size :=
      Nat.le_trans (Nat.mul_le_mul_right _ (Nat.le_succ n)) hn
    rw [g.pages_append v 0 n 1, ih hle, PagedInv.payload_succ, Array.toList_append,
      Nat.zero_add, g.pages_succ v n 0, page_payload g v hn]
    simp [Geom.pages]

/-! ## Nothing in flight but a sync of the blob of a writer -/

/-- What a sync state relates to has nothing in flight but a sync of the blob, with no reply. -/
theorem syncRel_pending {id : Nat} {f : File} {w : World} {st : SyncState}
    (h : PagedSync.SyncRel id f w st) :
    w.pending = [] ∨ ∃ t n, w.pending = [⟨t, .sync id, n⟩] ∧ w.reply? t = none := by
  cases h with
  | clean hp _ => exact Or.inl hp
  | dirty hp => exact Or.inl hp
  | busy t hp hr => exact Or.inr ⟨t, _, hp, hr⟩
  | done t r hp _ _ _ => exact Or.inl hp

/-- In the invariant of a writer every request in flight is a sync of its blob, and tickets are
in order. -/
theorem inv_syncs {Phase : Type} {s : Writer Blob Phase} {w : World} {g : PagedInv.Ghost}
    (hi : PagedInv.Inv s w g) :
    (∀ p ∈ w.pending, p.req = .sync s.blob.val.id) ∧ w.TicketsOk := by
  have hpend := syncRel_pending hi.rel
  refine ⟨fun p hp => ?_, ?_⟩
  · rcases hpend with h0 | ⟨t, n, h1, -⟩
    · rw [h0] at hp; cases hp
    · rw [h1, List.mem_singleton] at hp
      subst hp
      rfl
  · obtain ⟨hd, hpe⟩ := hi.held.fresh
    refine ⟨hd, hpe, ?_, ?_⟩
    · rcases hpend with h0 | ⟨t, n, h1, -⟩
      · rw [h0]; exact List.nodup_nil
      · rw [h1]; exact List.nodup_cons.mpr ⟨by simp, List.nodup_nil⟩
    · intro p hp
      rcases hpend with h0 | ⟨t, n, h1, hr⟩
      · rw [h0] at hp; cases hp
      · rw [h1, List.mem_singleton] at hp
        subst hp
        exact hr

/-- Tickets stay in order in a world with the same requests in flight and done. -/
theorem ticketsOk_rest {w w' : World} (h : w.TicketsOk) (hr : PagedTip.Laws.Rest w w') :
    w'.TicketsOk := by
  obtain ⟨-, hp, hdone, hnext, -, -, -⟩ := hr
  obtain ⟨t1, t2, t3, t4⟩ := h
  have hrep : ∀ t, w'.reply? t = w.reply? t := fun t => by unfold World.reply?; rw [hdone]
  refine ⟨fun e he => ?_, fun q hq => ?_, ?_, fun q hq => ?_⟩
  · rw [hnext]; exact t1 e (hdone ▸ he)
  · rw [hnext]; exact t2 q (hp ▸ hq)
  · rw [hp]; exact t3
  · rw [hrep]; exact t4 q (hp ▸ hq)

/-! ## The blob under a sealed handle -/

/-- The blob of the sealed handle `x` holds the bytes of `A` below its partial page in `w`.
The disk has the shape of every reachable disk, every request in flight is a sync of the blob,
tickets are in order, and the blob's open is alive (lease `held`) and shows bytes whose full
pages each validate in full (`Backed`) and hold the bytes of `A` before its last whole page. -/
def BlobHolds (x : Sealed Blob) (A : Bytes) (w : World) : Prop :=
  w.disk.unfinishedEmpty ∧ (∀ p ∈ w.pending, p.req = .sync x.blobId) ∧ w.TicketsOk ∧
    ∃ f, w.disk.files[x.blobId]? = some f ∧ f.lease = .held ∧ Backed w x f.visible ∧
      (geomOf w x).pages f.visible 0 (fullPages x) =
        (A.extract 0 (fullPages x * pageSize x)).toList

/-- What the blob holds reads the disk, the requests and the tickets only. -/
theorem BlobHolds.rest {x : Sealed Blob} {A : Bytes} {w w' : World} (h : BlobHolds x A w)
    (hr : PagedTip.Laws.Rest w w') : BlobHolds x A w' := by
  obtain ⟨hu, hp, ht, f, hf, hl, hb, hpg⟩ := h
  refine ⟨hr.1 ▸ hu, fun q hq => hp q (hr.2.1 ▸ hq), ticketsOk_rest ht hr, f, ?_, hl, hb, hpg⟩
  rw [hr.1]
  exact hf

/-- What the blob holds does not read the oracle. -/
theorem BlobHolds.withTape {x : Sealed Blob} {A : Bytes} {w : World} (h : BlobHolds x A w)
    (τ : Nat → Nat) : BlobHolds x A (w.withTape τ) := by
  obtain ⟨hu, hp, ⟨t1, t2, t3, t4⟩, f, hf, hl, hb, hpg⟩ := h
  exact ⟨hu, hp, ⟨t1, t2, t3, t4⟩, f, hf, hl, hb, hpg⟩

/-- A step that changes nothing outside cells keeps what the blob holds. -/
theorem BlobHolds.of_stays {x : Sealed Blob} {A : Bytes} {w w' : World} {fp : List Nat}
    (h : BlobHolds x A w) (hst : Buf.Stays fp w w') : BlobHolds x A w' := by
  obtain ⟨hd, hp, hdn, hnx, htp, htr, -, -, hpos, -, -⟩ := hst
  exact h.rest ⟨hd, hp, hdn, hnx, htp, htr, hpos⟩

/-- A blob that holds the bytes is `Steady` at the bytes it shows: its open is alive and every
request in flight is a sync of it, which neither writes, resizes nor closes it. -/
theorem BlobHolds.steady {x : Sealed Blob} {A : Bytes} {w : World} (h : BlobHolds x A w) :
    ∃ f, w.disk.files[x.blobId]? = some f ∧ Steady x.blobId f.visible w := by
  obtain ⟨hu, hp, -, f, hf, hl, -, -⟩ := h
  refine ⟨f, hf, hu, ⟨f, hf, hl, rfl⟩, fun q hq => ?_⟩
  rw [hp q hq]
  exact Request.spares_sync _ _

/--
A sealed handle that reads a live writer's blob, with the writer's page size and as many full
pages as the writer, has a blob that holds the writer's bytes, in every world that keeps the
world of the writer outside buffer memory.

Premises: `Live s w nm A S`, `Rest w w'`, and the handle `x` reads the writer's blob with its
page size and has `cpOf s` full pages.
-/
theorem live_blobHolds {s : Writer Blob Append} {w w' : World} {nm : BlobName} {A S : Bytes}
    (h : PagedClient.Live s w nm A S) (hr : PagedTip.Laws.Rest w w') {x : Sealed Blob}
    (hblob : x.blobArc = s.blob) (hpage : pageSize x = psOf s) (hfp : fullPages x = cpOf s) :
    BlobHolds x A w' := by
  obtain ⟨g, hi, -, hall, hA, -⟩ := h.inv
  obtain ⟨hsy, htk⟩ := inv_syncs hi
  have hid : x.blobId = s.blob.val.id := by
    show x.blobArc.val.id = _
    rw [hblob]
  have hvs := PagedJournal.Inv.vis_size hi
  have hps : (geomOf w x).ps = psOf s := hpage
  have hpl : (payload (psOf s) g.f.visible (cpOf s)).size = cpOf s * psOf s :=
    PagedJournal.payload_size hvs
  refine BlobHolds.rest ⟨hi.held.wf.unfinished, fun p hp => hid ▸ hsy p hp, htk, g.f,
    hid ▸ hi.held.plain.file, hi.held.plain.held, ?_, ?_⟩ hr
  · intro p hp
    rw [hfp] at hp
    have hf := hall p hp
    unfold PagedInv.FullPage pageAt at hf
    unfold PageFull Geom.pps
    rw [hps]
    exact hf
  · have hvs' : cpOf s * (geomOf w x).pps ≤ g.f.visible.size := by
      unfold Geom.pps
      rw [hps]
      exact hvs
    rw [hfp, pages_payload _ _ _ hvs', hps, hpage]
    congr 1
    rw [← hA]
    unfold dataOf
    exact (Metadata.Real.extract_left _ _ hpl.symm).symm

/-! ## The counts of a sealed handle that a replay asks for -/

/-- The premises of `wp_replay` about the handle alone: its partial page valid, and the count
of its blob's `Arc` live and reached by no handle of the page. -/
def ReplayReady (x : Sealed Blob) (w : World) : Prop :=
  Buf.Bufs w (Laws.partialHandles x ++ []) ∧ x.blobArc.Alive w ∧
    x.blobArc.strong.id ∉ Buf.foot w (Laws.partialHandles x ++ [])

/-- A ready handle beside other handles is ready alone. -/
theorem replayReady_of_ready {x : Sealed Blob} {hs : List Buf.Handle} {w : World}
    (h : Ready x hs w) : ReplayReady x w := by
  refine ⟨?_, h.blob, fun hm => h.blob_out (Buf.foot_mono (fun y hy => ?_) _ hm)⟩
  · rw [List.append_nil]
    exact bufs_front h.bufs
  · rw [List.append_nil] at hy
    exact List.mem_append_left _ hy

/-- A step that changed, of the cells of `w`, none keeps a handle ready. -/
theorem ReplayReady.of_cellsOut {x : Sealed Blob} {w w' : World} (h : ReplayReady x w)
    (hc : Buf.CellsOut [] w w') : ReplayReady x w' := by
  obtain ⟨hb, ha, ho⟩ := h
  have hk : Buf.Keeps (Buf.foot w (Laws.partialHandles x ++ [])) w w' :=
    ⟨hc.1, fun c hcf => hc.2 c (Buf.foot_lt hb c hcf) (List.not_mem_nil)⟩
  refine ⟨(Buf.frame hb hk).1, PagedInv.alive_of_cellsOut ha hc List.not_mem_nil, ?_⟩
  rw [Buf.foot_keeps hb hk]
  exact ho

/-- A step that spares the partial page, after which the page is valid and the count of the
blob's `Arc` is live, keeps a handle ready: the page reaches the same cells. -/
theorem ReplayReady.of_spared {x : Sealed Blob} {w w' : World} (h : ReplayReady x w)
    (hb : Buf.Bufs w' (Laws.partialHandles x ++ [])) (ha : x.blobArc.Alive w')
    (hsp : Buf.Spared (Laws.partialHandles x) w w') : ReplayReady x w' := by
  obtain ⟨hb0, -, ho⟩ := h
  rw [List.append_nil] at hb0 ho
  refine ⟨hb, ha, ?_⟩
  rw [List.append_nil, hsp.foot hb0]
  exact ho

/-- A step that changes no cell that existed keeps a handle ready. -/
theorem ReplayReady.of_stays {x : Sealed Blob} {w w' : World} (h : ReplayReady x w)
    (hst : Buf.Stays [] w w') : ReplayReady x w' := by
  obtain ⟨-, -, -, -, -, -, -, -, -, hlen, hcells⟩ := hst
  exact h.of_cellsOut ⟨hlen, hcells⟩

/-- A handle stays ready on another oracle. -/
theorem ReplayReady.withTape {x : Sealed Blob} {w : World} (h : ReplayReady x w)
    (τ : Nat → Nat) : ReplayReady x (w.withTape τ) :=
  h.of_cellsOut ⟨Nat.le_refl _, fun _ _ _ => rfl⟩

/-- The full pages of a well formed handle of `A.size` bytes with page size `ps`. -/
theorem fullPages_of {x : Sealed Blob} {A : Bytes} {ps : Nat} (hwf : Laws.Wf x)
    (hsize : x.logicalSize.toNat = A.size) (hpage : pageSize x = ps) :
    fullPages x = A.size / ps := by
  rw [Laws.Wf.fullPages_eq hwf, ← hpage]
  exact congrArg (· / pageSize x) hsize

end Commonware.Proofs.PagedSealed
