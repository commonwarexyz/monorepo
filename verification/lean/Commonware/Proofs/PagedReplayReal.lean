import Commonware.Proofs.PagedSnapshot
import Commonware.Proofs.PagedSealedReplay
import Commonware.Proofs.PagedReadFillBufs

/-!
# The replay of a sealed handle at the generated functions

The clauses of the replay (`Interface/PagedSpec.lean`) at `Sealed::replay` and the methods of
`Replay`, from the laws of the replay (`PagedReadReplay.lean`, `PagedReadFill.lean`,
`PagedSealedReplay.lean`).

```text
 RealRRep q r w     the replay r stands for q: it is at q.pos of the content its blob stands for
                    (ReplayAt), that content is q.bytes, it buffers q.buffered bytes, its
                    exhausted flag is q.exhausted, its handles are valid, at most 3 batches are
                    in flight, each a started read of its pages, the world is tame, its tickets
                    in order, and its blob held and showing the same bytes (Steady)
 sealedReplay       Sealed::replay of a handle that stands for A: a replay of A at 0 (wp_replay)
 replaySeek         Replay::seek_to: the replay at the offset, exhausted at the end (wp_seek)
 replayEnsure       Replay::ensure: buffers n bytes or all that is left (wp_ensure)
 blob_size, is_exhausted, remaining, chunk, advance
                    read the replay, or move its position (wp_replay_chunk, wp_replay_advance)
```

The blob of a sealed handle is `Steady` (`BlobHolds.steady`): the open that returned it is
alive and only a sync of it is in flight. Every method of the replay only reads it, so it
stays `Steady` and the content the replay stands for stays the bytes of the handle.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (Replay)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.PagedRead (Geom ReplayAt replayHandles BatchOk Img)

/-- The replay `r` in world `w` stands for `q`: it is at position `q.pos` of the content its
blob stands for when it shows `v`, that content is `q.bytes`, the position lies in it, it
buffers `q.buffered` bytes and is exhausted as `q.exhausted` says. Its handles are valid, at
most three batches are in flight, each a started read of its pages, the world is tame with its
tickets in order, and the blob is `Steady` at `v`: what `Replay::ensure` asks
(`PagedRead.wp_ensure`). -/
def RealRRep (q : ReplayView) (r : Replay Blob) (w : World) : Prop :=
  ∃ (g : Geom) (v : Bytes), ReplayAt (Buf.bytesIn w) g v r q.pos ∧ g.content v = q.bytes.toList ∧
    q.pos ≤ q.bytes.size ∧ r.bufferedN = q.buffered ∧ r.done = q.exhausted ∧
    Buf.Bufs w (replayHandles r) ∧ (PagedRead.items r.queue).length ≤ 3 ∧ Tame w ∧
    w.TicketsOk ∧ Steady r.blobId v w ∧ ∀ x ∈ PagedRead.items r.queue, BatchOk g r.blobId v w x

/-! ## The relation -/

/-- The content of the replay of a handle that holds `A` is `A`, at the bytes its blob shows. -/
theorem content_of_sealedOf {x : Sealed Blob} {ps : Nat} {A : Bytes} {w : World}
    (h : PagedSnapshot.SealedOf x ps A w) {f : File} (hf : w.disk.files[x.blobId]? = some f) :
    (PagedSealed.geomOf w x).content f.visible = A.toList := by
  obtain ⟨-, -, -, f', hf', -, -, hpg⟩ := h.holds
  rw [hf] at hf'
  cases hf'
  have hfull := PagedSealed.fullPages_of h.wf h.size h.page
  show (PagedSealed.geomOf w x).pages f.visible 0 (PagedSealed.fullPages x) ++
    (PagedSealed.Laws.partialBytes w x).toList = A.toList
  rw [hpg, h.bytes, hfull, h.page, ← Array.toList_append, Array.extract_append_extract,
    Nat.zero_min, Nat.max_eq_right (Nat.div_mul_le_self _ _)]
  simp

/-- A replay that stands for its view is inside it: what `rrep_safe` says. -/
theorem rrep_clause (q : ReplayView) (r : Replay Blob) (w : World) (h : RealRRep q r w) :
    q.pos + q.buffered ≤ q.bytes.size ∧
      (q.exhausted = true → q.pos + q.buffered = q.bytes.size) := by
  obtain ⟨g, v, hat, hc, hpos, hn, hx, -⟩ := h
  have htot : g.total = q.bytes.size := by
    rw [← g.content_length v, hc, Array.length_toList]
  have hle := hat.remaining_le
  simp only [Replay.bufferedN] at hn
  refine ⟨by omega, fun he => ?_⟩
  have := hat.exhausted_all (hx.trans he)
  omega

/-! ## Sealed::replay -/

/-- The pages a handle stores, one per `ps` bytes and one for a partial page. -/
theorem logicalPages_eq_div (lbs ps : Nat) (hps : 0 < ps) :
    PagedRead.logicalPages lbs ps = (lbs + ps - 1) / ps := by
  unfold PagedRead.logicalPages
  split
  · rename_i h0
    subst h0
    exact (Nat.div_eq_of_lt (by omega)).symm
  · rw [show lbs + ps - 1 = lbs - 1 + ps by omega, Nat.add_div_right _ hps]

/-- `Sealed::replay` of a handle that stands for its bytes. -/
theorem sealedReplay_clause (v : SealedView) (x : Sealed Blob) (w : World)
    (bs : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (h : RealSRep v x w) (hwf : w.disk.WellFormed) :
    wp (realOps.sealedReplay x bs o)
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧
          ((v.ps + 12) * ((v.bytes.size + v.ps - 1) / v.ps) < 2 ^ 64 →
            ∃ y, r = .Ok y ∧ RealRRep ⟨v.bytes, 0, 0, false⟩ y w') ∧
          (2 ^ 64 ≤ (v.ps + 12) * ((v.bytes.size + v.ps - 1) / v.ps) →
            r = .Err .OffsetOverflow)
        crash := fun w' => w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  show wp (sealed.Sealed.replay x bs o) _ w
  obtain ⟨hb0, ha, ho⟩ := h.ready
  have hpg : PagedSealed.pageSize x = v.ps := h.page
  have hps : 0 < v.ps := hpg ▸ h.wf.page
  have hst : PagedSealed.storedPages x = (v.bytes.size + v.ps - 1) / v.ps := by
    rw [h.wf.storedPages_eq, h.size, hpg, logicalPages_eq_div _ _ hps]
  obtain ⟨f, hf, hsteady⟩ := h.holds.steady
  have hc := content_of_sealedOf h hf
  have htame : Tame w := ⟨hwf, fun p hp id hid => by rw [h.holds.2.1 p hp] at hid; cases hid⟩
  have ht := h.holds.2.2.1
  refine wp_mono (PagedSealed.wp_replay x bs o h.wf hb0 ha ho) ?_ id
    (fun _ hs => ⟨hs.1, hs.2.1⟩) id
  intro res w' hres
  dsimp only at hres
  rw [hpg, hst] at hres
  split at hres
  · rename_i hfit
    obtain ⟨t, rfl, hat, hb', -, -, hstay, -⟩ := hres
    obtain ⟨hd, hp, hdone, hnx, -⟩ := hstay
    refine ⟨hd, hp, fun _ => ⟨_, rfl, ?_⟩, fun h2 => absurd hfit (by omega)⟩
    refine ⟨PagedSealed.geomOf w x, f.visible, hat f.visible, hc, Nat.zero_le _, rfl, rfl,
      PagedSealed.bufs_front hb', ?_, Tame.congr hd hp htame,
      World.TicketsOk.congr hp hdone hnx ht, Steady.congr hd hp hsteady, ?_⟩
    · simp only [Replay.queue, PagedSealed.replayOf_inflight, List.length_nil]
      omega
    · intro y hy
      simp only [Replay.queue, PagedSealed.replayOf_inflight, List.not_mem_nil] at hy
  · rename_i hfit
    obtain ⟨rfl, rfl⟩ := hres
    exact ⟨rfl, rfl, fun h2 => absurd h2 hfit, fun _ => rfl⟩

/-- A queued batch stays one in a world with the same disk, requests, replies and next ticket. -/
theorem batchOk_congr {g : Geom} {id : Nat} {v : Bytes} {w w' : World} {x : read.Inflight}
    (hd : w'.disk = w.disk) (hp : w'.pending = w.pending) (hdone : w'.done = w.done)
    (hn : w'.next = w.next) (h : BatchOk g id v w x) : BatchOk g id v w' x := by
  obtain ⟨t, h1, ⟨htk, hs⟩, h3, h4⟩ := h
  refine ⟨t, h1, ⟨World.TicketsOk.congr hp hdone hn htk, ?_⟩, h3, h4⟩
  cases hs with
  | pending hpd hst => exact .pending (hp ▸ hpd) (Steady.congr hd hp hst)
  | done r hr hres => exact .done r (by unfold World.reply?; rw [hdone]; exact hr) hres

/-! ## The methods of the replay -/

/-- `Replay::seek_to` of a replay that stands for its view. -/
theorem replaySeek_clause (q : ReplayView) (r : Replay Blob) (w : World) (off : U64)
    (h : RealRRep q r w) :
    wp (realOps.replaySeek r off)
      { ok := fun res w' =>
          (q.bytes.size < off.toNat → res = (.Err .BlobInsufficientLength, r) ∧ w' = w) ∧
          (off.toNat ≤ q.bytes.size → res.1 = .Ok () ∧
            RealRRep ⟨q.bytes, off.toNat, 0, decide (q.bytes.size ≤ off.toNat)⟩ res.2 w' ∧
            w'.disk = w.disk ∧ w'.pending = w.pending) } w := by
  obtain ⟨g, v, hat, hc, -, -, -, hb, -, htame, ht, hst, hq⟩ := h
  have htot : g.total = q.bytes.size := by
    rw [← g.content_length v, hc, Array.length_toList]
  refine wp_mono (PagedRead.wp_seek hat off hb fun x hx => (hq x hx).imp fun _ h => h.1) ?_ id
    (fun _ h => h) id
  intro res w' hres
  dsimp only at hres
  rw [htot] at hres
  split at hres
  · rename_i hpast
    exact ⟨fun _ => hres, fun hle => absurd hle (by omega)⟩
  · rename_i hpast
    obtain ⟨rfl, hbw, -, hu, hstay⟩ := hres
    obtain ⟨hd, hp, hdone, hnx, -⟩ := hstay
    have hle : off.toNat ≤ g.total := by omega
    refine ⟨fun h => absurd h hpast, fun hle' => ⟨rfl, ⟨g, v, ?_, hc, hle', rfl, ?_, ?_, ?_,
      Tame.congr hd hp htame, World.TicketsOk.congr hp hdone hnx ht, Steady.congr hd hp hst,
      ?_⟩, hd, hp⟩⟩
    · refine (PagedRead.replayAt_seek hat off hle).congr (fun p hpp => ?_) (fun s hs => ?_)
      · exact Buf.bytesIn_unmoved hu (by simp [PagedRead.sought] at hpp; simp [hpp])
      · simp [PagedRead.sought] at hs
    · simp only [Replay.done, PagedRead.sought]
      rw [hat.reader.lbs_eq, htot]
    · simpa [replayHandles, PagedRead.sought, PagedRead.handlesOf] using hbw
    · simp only [Replay.queue, PagedRead.sought, PagedRead.items_deque, List.length_nil]
      omega
    · intro y hy
      simp only [Replay.queue, PagedRead.sought, PagedRead.items_deque, List.not_mem_nil] at hy

/-- `Replay::ensure` of a replay that stands for its view. -/
theorem replayEnsure_clause
    (q : ReplayView) (r : Replay Blob) (w : World) (n : Usize)
    (I : Disk → Prop) (h : RealRRep q r w) (hI : CrashSafe I w) :
    wp (call (realOps.replayEnsure r n))
      { ok := fun res w' => CrashSafe I w' ∧ ∃ q', RealRRep q' res.2 w' ∧ q'.bytes = q.bytes ∧
          q'.pos = q.pos ∧
          ((res.1 = .Ok true ∧ n.val.toNat ≤ q'.buffered) ∨
            (res.1 = .Ok false ∧ q'.exhausted = true ∧ q'.buffered < n.val.toNat) ∨
            ∃ e, res.1 = .Err e)
        crash := CrashSafe I } w := by
  obtain ⟨g, v, hat, hc, hpos, -, -, hb, hlen, htame, ht, hst, hq⟩ := h
  show wp (Replay.ensure.closure_0 r n) _ w
  have hb' : Buf.Bufs w (replayHandles r ++ []) := by rw [List.append_nil]; exact hb
  refine wp_mono (PagedRead.wp_ensure_of r n q.pos (PagedRead.stable_crashSafe _ I)
    (fun fp => Buf.safeAt_staysStable fp I) hat hb' hlen
    ⟨⟨htame, hI⟩, ht, hst, hq⟩) ?_ id (fun _ hc => hc.1.2) id
  intro x w' hx
  obtain ⟨hat', hb'', -, -, hblob, hlen', ⟨⟨htame', hI'⟩, ht', hst', hq'⟩, hres⟩ := hx
  have hid : x.2.blobId = r.blobId := congrArg (fun b => b.val.id) hblob
  refine ⟨hI', ⟨q.bytes, q.pos, x.2.bufferedN, x.2.done⟩, ⟨g, v, hat', hc, hpos, rfl, rfl,
    by simpa using hb'', hlen', htame', ht', by rw [hid]; exact hst',
    fun y hy => by rw [hid]; exact hq' y hy⟩, rfl, rfl, ?_⟩
  rcases hres with ⟨h1, hn⟩ | ⟨h1, hx2, hrem, hlt⟩ | ⟨e, h1, -⟩
  · exact .inl ⟨h1, hn⟩
  · exact .inr (.inl ⟨h1, hx2, by simp only [Replay.bufferedN]; omega⟩)
  · exact .inr (.inr ⟨e, h1⟩)

/-- `Replay::blob_size` returns the number of bytes of the view. -/
theorem replayBlobSize_clause (q : ReplayView) (r : Replay Blob) (w : World)
    (h : RealRRep q r w) : ∃ n, realOps.replayBlobSize r = pure n ∧ n.toNat = q.bytes.size := by
  obtain ⟨g, v, hat, hc, -⟩ := h
  refine ⟨_, PagedRead.replay_blob_size r, ?_⟩
  rw [hat.reader.lbs_eq, ← g.content_length v, hc, Array.length_toList]

/-- `Replay::is_exhausted` returns the flag of the view. -/
theorem replayIsExhausted_clause (q : ReplayView) (r : Replay Blob) (w : World)
    (h : RealRRep q r w) : realOps.replayIsExhausted r = pure q.exhausted := by
  obtain ⟨-, -, -, -, -, -, hx, -⟩ := h
  rw [← hx]
  exact PagedRead.replay_is_exhausted r

/-- `bytes::Buf::remaining` returns the number of buffered bytes of the view. -/
theorem replayRemaining_clause (q : ReplayView) (r : Replay Blob) (w : World)
    (h : RealRRep q r w) :
    ∃ n, realOps.replayRemaining r = pure n ∧ n.val.toNat = q.buffered := by
  obtain ⟨-, -, -, -, -, hn, -⟩ := h
  exact ⟨_, PagedRead.replay_remaining_eq r, hn⟩

/-- `bytes::Buf::chunk` returns a prefix of the buffered bytes of the view. -/
theorem replayChunk_clause (q : ReplayView) (r : Replay Blob) (w : World)
    (h : RealRRep q r w) :
    wp (realOps.replayChunk r)
      { ok := fun c w' => w' = w ∧
          c.toList <+: (q.bytes.extract q.pos (q.pos + q.buffered)).toList } w := by
  obtain ⟨g, v, hat, hc, -, hn, -, hb, -⟩ := h
  have hb' : Buf.Bufs w (replayHandles r ++ []) := by rw [List.append_nil]; exact hb
  refine wp_mono (PagedRead.wp_replay_chunk hat hb') ?_ id (fun _ h => h) id
  rintro c w' ⟨rfl, rfl⟩
  obtain ⟨rest, hrest⟩ := PagedRead.replay_chunk_prefix hat
  refine ⟨rfl, rest, ?_⟩
  simp only [Replay.bufferedN] at hn
  rw [← hn, ← hrest, hc, Array.toList_extract]
  simp [List.extract]

/-- `bytes::Buf::advance` by at most the buffered bytes moves the position of the view. -/
theorem replayAdvance_clause (q : ReplayView) (r : Replay Blob) (w : World) (cnt : Usize)
    (h : RealRRep q r w) (hc : cnt.val.toNat ≤ q.buffered) :
    wp (realOps.replayAdvance r cnt)
      { ok := fun res w' =>
          RealRRep ⟨q.bytes, q.pos + cnt.val.toNat, q.buffered - cnt.val.toNat, q.exhausted⟩
            res.2 w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  have hsafe := rrep_clause q r w h
  obtain ⟨g, v, hat, hcont, -, hn, hx, hb, hlen, htame, ht, hst, hq⟩ := h
  have hb' : Buf.Bufs w (replayHandles r ++ []) := by rw [List.append_nil]; exact hb
  simp only [Replay.bufferedN] at hn
  refine wp_mono (PagedRead.wp_replay_advance hat hb' cnt (hn ▸ hc)) ?_ id (fun _ h => h) id
  intro x w' hx'
  obtain ⟨hbw, -, hstay, hat', hrem, hrd, hex⟩ := hx'
  obtain ⟨hd, hp, hdone, hnx, -⟩ := hstay
  have hpos' : q.pos + cnt.val.toNat ≤ q.bytes.size := by
    have := hsafe.1
    omega
  have hbuf' : x.2.bufferedN = q.buffered - cnt.val.toNat := by
    simp only [Replay.bufferedN]
    omega
  refine ⟨⟨g, v, hat', hcont, hpos', hbuf', hex.trans hx, by simpa using hbw, ?_,
    Tame.congr hd hp htame, World.TicketsOk.congr hp hdone hnx ht, ?_, ?_⟩, hd, hp⟩
  · simp only [Replay.queue, hrd]
    exact hlen
  · simp only [Replay.blobId, hrd]
    exact Steady.congr hd hp hst
  · intro y hy
    simp only [Replay.queue, Replay.blobId, hrd] at hy ⊢
    exact batchOk_congr hd hp hdone hnx (hq y hy)

end Commonware.Proofs.Interface.Paged.Real
