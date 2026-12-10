import Commonware.Proofs.PagedWriterOpenEq
import Commonware.Proofs.PagedWriterOpenPages
import Commonware.Proofs.PagedWriterFoot
import Commonware.Proofs.PagedWriterSyncLaws
import Commonware.Proofs.PagedWriterFootOpsRead
import Commonware.Proofs.PagedZeroSlotAlways

/-!
# `Recovery::open`, `From<Recovery>` and `Writer::new` establish the writer invariant

`open` (`runtime/src/utils/buffer/paged/writer.rs`) runs on a blob whose bytes `c0` are
durable. The theorems follow the program `openM` of `PagedWriterOpenEq.lean`.

```text
 step                       what a read sees        every crash content
 start                      c0                      c0
 scan (reads only)          c0                      c0
 resize in flight / done    kept pages              c0 cut anywhere in the invalid tail
 sync of the resize         kept pages              kept pages               (trimmed)
 zeroing write in flight    ...                     trimmed, any subset of six zero bytes
 zeroing write done         openImage               openImage
 Ok                         openImage               openImage: the invariant holds with the
                                                    ghost of the visible file
```

An error or a crash leaves `OpenSafe c0` in every crash state. Ok gives the invariant on
every blob. `open` reads no page below the last valid page, so whether those pages are valid
(`AllFull`) is what it was in `c0` (`PrefixFull`), see `Opened.allFull_iff`.
-/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip (un uz nextMul)
open Commonware.Proofs.PagedFoot

/-! ## Helpers -/

/-- A well formed disk stays well formed wherever a computation stops. Error paths need it
to drop the blob. -/
theorem wp_wf {α : Type} {m : M α} {Q : Post α} {w : World} (hwf : w.disk.WellFormed)
    (h : wp m { ok := fun a w' => w'.disk.WellFormed → Q.ok a w', panic := Q.panic,
                crash := fun w' => w'.disk.WellFormed → Q.crash w', div := Q.div } w) :
    wp m Q w :=
  wp_mono (wp_with_stable stable_wellFormed hwf h) (fun _ _ h' => h'.1 h'.2) id
    (fun _ h' => h'.1 h'.2) id

/--
The invariant for the ghost of the visible file, in any state in which what a read sees is
the only crash content, `durable_page_state` equals `partial_page_state` and the count of
the blob's `Arc` is live outside the tip's footprint. This is `Inv.of_clean` without the
`Clean` state: `open` can return `Dirty` over an empty log.
-/
theorem Inv.of_durable {Phase : Type} {s : Writer Blob Phase} {w : World} {f : File}
    {nm : BlobName} (hh : Held s.blob.val.id f nm w)
    (hrel : SyncRel s.blob.val.id f w s.sync_state) (hcuts : ∀ c, Cuts f c → c = f.visible)
    (hds : s.durable_page_state = s.partial_page_state) (hs : Shape s w)
    (hv : Vis s (tipOf w s) f.visible) (ha : s.blob.Alive w)
    (ho : s.blob.strong.id ∉ Buf.foot w (handles s)) : Inv s w (cleanGhost s f nm) := by
  have hpart : ∀ d0 a, (cleanGhost s f nm).dpage = some (d0, a) →
      s.partial_page_state = some a ∧ d0 = pageAt (psOf s) f.visible (cpOf s) := by
    intro d0 a hd
    cases hp : s.partial_page_state with
    | none => simp [cleanGhost, hp] at hd
    | some a' =>
      simp only [cleanGhost, hp, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hd
      exact ⟨by rw [hd.2], hd.1.symm⟩
  have hsz : ∀ a, s.partial_page_state = some a →
      f.visible.size = (cpOf s + 1) * (psOf s + 12) := by
    intro a hp
    have := hv.size
    simpa [hp] using this
  refine ⟨hh, hrel, hs, hv, Nat.le_refl _, fun _ _ => rfl, fun c hc' => ?_,
    fun d0 a hd => ?_, fun _ => ?_, fun _ => ⟨rfl, rfl, rfl⟩, ha, ho⟩
  · rw [hcuts c hc']
    refine ⟨?_, fun _ _ => rfl, fun d0 a hd => ?_⟩
    · rw [hv.size]
      exact Nat.mul_le_mul_right _ (Nat.le_add_right _ _)
    · obtain ⟨hp, rfl⟩ := hpart d0 a hd
      exact ⟨Nat.le_of_eq (hsz a hp).symm, TornRewrite.refl _ _ _⟩
  · obtain ⟨hp, rfl⟩ := hpart d0 a hd
    obtain ⟨h1, h2, h3, _, h5⟩ := hv.part a hp
    refine ⟨pageAt_size _ _ _ (Nat.le_of_eq (hsz a hp).symm), h1, h2, h3, fun _ => ⟨h5, ?_⟩⟩
    intro p hp'
    rw [hp] at hp'
    cases hp'
    exact Nat.le_refl _
  · show s.durable_page_state =
      if cpOf s = cpOf s then (cleanGhost s f nm).dpage.map (·.2) else none
    rw [ite_eq_left rfl, hds]
    simp only [cleanGhost]
    cases s.partial_page_state <;> rfl

/-- With an empty log a read sees the durable bytes. -/
theorem visible_of_log_nil {f : File} (h : f.log = []) : f.visible = f.durable := by
  rw [File.visible, h]; rfl

/--
The error exit of `open`: the counted `Arc` of the blob handle is dropped in an idle, fresh,
well formed world. Its release from 1 runs the destructor of the blob handle, a release from
more changes only the count. Wherever that stops, no crash state is new. Of the cells of the
start only the count cell changes.
Hypotheses: `hdrop`, the destructor of the blob handle is `BlobDropSafe`, and `ha`, the
count of the `Arc` holds a reference.
-/
theorem wp_failOpen [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {w : World}
    {b : Std.Arc Blob} {I : Disk → Prop} (e : RErr) (hi : w.pending = []) (hf : w.Fresh)
    (hwf : w.disk.WellFormed) (hs : CrashSafe I w) (ha : b.Alive w) (Q : Post OpenRes)
    (hok : ∀ w', CrashSafe I w' → Buf.CellsOut [b.strong.id] w w' → Q.ok (.Err e) w')
    (hcrash : ∀ w', CrashSafe I w' → Q.crash w') :
    wp (failOpen b e) Q w := by
  unfold failOpen
  rw [wp_bind, Std.Arc.drop_glue_eq]
  have hset : ∀ s : CellSlot, Buf.CellsOut [b.strong.id] w (w.setCell b.strong.id s) :=
    fun s => ⟨by simp [World.setCell], fun _ _ hj =>
      List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩
  refine Std.Arc.wp_drop_alive b ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · refine wp_mono (hdrop b.val _ I (by simpa using hi) (ArcBlob.fresh_setCell hf _ _)
      (by simpa using hwf) (ArcBlob.crashSafe_setCell hs _ _)) (fun _ w' h => ?_) False.elim
      (fun w' h => hcrash w' h) False.elim
    rw [Post.bind_ok, wp_pure]
    exact hok w' h.1 (by rw [Buf.CellsOut, h.2]; exact hset _)
  · rw [Post.bind_ok, wp_pure]
    exact hok _ (ArcBlob.crashSafe_setCell hs _ _) (hset _)

/-- The drop of the partial page that the scan returned is the drop of its buffer. The handles
`hs` stay valid, spared and showing their bytes, and the world outside the cells of that buffer
stays (`Stays`). Panic, crash, divergence: none. Premise: the buffer and `hs` are valid
together. -/
theorem wp_drop_part {w : World} {part : Option (IoBuf × ActiveChecksum × Bool)}
    {hs : List Buf.Handle} (hb : Buf.Bufs w (partHandles part ++ hs)) :
    wp (core.mem.drop_glue part)
      { ok := fun _ w' => Buf.Bufs w' hs ∧ Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧
          Buf.Stays (Buf.foot w (partHandles part)) w w' } w := by
  cases part with
  | none =>
    show wp (pure ()) _ w
    rw [wp_pure]
    refine ⟨hb, Buf.spared_refl _ _, fun _ _ => rfl, ?_⟩
    rw [partHandles, Buf.foot_nil]
    exact Buf.stays_refl _ _
  | some x =>
    obtain ⟨buf, a, i⟩ := x
    show wp (M.dropParts [core.mem.drop_glue buf,
      M.dropParts [core.mem.drop_glue a, core.mem.drop_glue i]]) _ w
    refine M.wp_dropParts_cons
      (wp_mono (Buf.wp_and (Buf.drop_buf hb) (Buf.drop_buf_stays buf w hb))
        (fun _ w' h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim))
    obtain ⟨⟨hb', hsp, hu⟩, hst⟩ := h
    show wp (M.dropParts [M.dropParts [pure (), pure ()]]) _ w'
    simp only [M.dropParts_pure_cons, M.dropParts_nil, wp_pure]
    exact ⟨hb', hsp, hu, hst⟩

/--
The error exit of `open` after the scan (`failPart`): the drop of the partial page, then
`failOpen`. Of the cells of `w` only the count cell of `b` and the cells of the partial
page change.
Hypotheses: those of `wp_failOpen`, and the partial page is valid and does not reach the
count cell.
Outcomes: as `wp_failOpen`.
-/
theorem wp_failPart [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {w : World}
    {b : Std.Arc Blob} {I : Disk → Prop} {part : Option (IoBuf × ActiveChecksum × Bool)}
    (e : RErr) (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed)
    (hs : CrashSafe I w) (ha : b.Alive w) (hb : Buf.Bufs w (partHandles part))
    (hout : b.strong.id ∉ Buf.foot w (partHandles part)) (Q : Post OpenRes)
    (hok : ∀ w', CrashSafe I w' →
      Buf.CellsOut (b.strong.id :: Buf.foot w (partHandles part)) w w' → Q.ok (.Err e) w')
    (hcrash : ∀ w', CrashSafe I w' → Q.crash w') :
    wp (failPart b part e) Q w := by
  unfold failPart
  rw [wp_bind]
  refine wp_mono (wp_drop_part (hs := []) (by rw [List.append_nil]; exact hb))
    (fun _ w1 h => ?_) False.elim (fun _ => False.elim) False.elim
  obtain ⟨-, -, -, hst⟩ := h
  rw [Post.bind_ok]
  obtain ⟨hi1, hf1, hd1⟩ := idle_of_stays hst hi hf
  have hc1 := Buf.CellsOut.of_stays hst
  exact wp_failOpen hdrop e hi1 hf1 (by rw [hd1]; exact hwf) (PagedInv.crashSafe_of_stays hs hst)
    (alive_of_cellsOut ha hc1 hout) Q
    (fun w' h hc => hok w' h ((hc1.mono fun c hc => List.mem_cons_of_mem _ hc).trans hc
      fun c _ hm => by rw [List.mem_singleton] at hm; exact hm ▸ List.mem_cons_self))
    hcrash

/--
The trim (writer.rs:191-199) on a blob with an empty log, in an idle world: a resize to the
kept pages, then a sync. A crash or an error leaves the durable bytes cut somewhere in the
invalid tail. Ok leaves an empty log over the kept pages. Ok and Err leave the cells as they
were. It never panics.
Hypotheses: `hps` (`page_size + 12` fits a `u64`), `hfit` (the blob is inside the file limit
of the storage model).
-/
theorem wp_trim {cs : List (M Unit)} {w : World} {b : Blob} {f : File} {nm : BlobName}
    (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (ps : U64) (hps : ps.toNat + 12 < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax)
    (Q : Post (RRes Unit))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (TailCut ps.toNat f.durable)) w' → Q.crash w')
    (herr : ∀ e w', w'.pending = [] → w'.Fresh → w'.disk.WellFormed →
      CrashSafe (FileIn b.id nm (TailCut ps.toNat f.durable)) w' → w'.cells = w.cells →
      Q.ok (.Err e) w')
    (hok : ∀ w' f', w'.pending = [] → Held b.id f' nm w' → f'.log = [] →
      f'.durable = trimmed ps.toNat f.durable → w'.cells = w.cells → Q.ok (.Ok ()) w') :
    wp (trim cs b ps (keptPages ps.toNat f.durable).toUInt64) Q w := by
  have hkle := keptPages_mul_le ps.toNat f.durable
  have hmax : f.durable.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hn : (keptPages ps.toNat f.durable).toUInt64.toNat = keptPages ps.toNat f.durable :=
    toNat_toUInt64 (by
      have := Nat.le_mul_of_pos_right (keptPages ps.toNat f.durable)
        (show 0 < ps.toNat + 12 by omega)
      omega)
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have hlen : (keptPages ps.toNat f.durable * (ps.toNat + 12)).toUInt64.toNat =
      keptPages ps.toNat f.durable * (ps.toNat + 12) := toNat_toUInt64 (by omega)
  have hvis := visible_of_log_nil hlog
  have hcut : ∀ c, Resized f (keptPages ps.toNat f.durable * (ps.toNat + 12)) c →
      TailCut ps.toNat f.durable c := by
    rintro c ⟨c1, r, hc1, rfl, h1, h2⟩
    rw [(cuts_of_log_nil hlog c1).mp hc1, hvis] at h1 h2
    exact ⟨r, by omega, by omega, by rw [(cuts_of_log_nil hlog c1).mp hc1]⟩
  have h12 : (12 : U64).toNat = 12 := rfl
  unfold trim
  simp only [u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, pure_bind,
    u64_mul_eq (x := (keptPages ps.toNat f.durable).toUInt64) (y := (ps.toNat + 12).toUInt64)
      (by rw [hn, hpps]; omega), hn, hpps]
  rw [wp_bind_withDrops, wp_call_await]
  refine wp_cells (within_blob_resize _) (wp_wf hh.wf (wp_blob_resize hi hh _
    (by rw [hlen]; omega) _
    (fun w' h _ _ => hcrash w' (CrashSafe.file_mono (by rw [hlen]; exact hcut) h))
    (fun e w' hi' hf' h hwf' hc' => ?_) (fun w1 hi1 hh1 _ hc1 => ?_)))
  · rw [Post.bind_ok, wp_pure]
    exact herr e w' hi' hf' hwf' (CrashSafe.file_mono (by rw [hlen]; exact hcut) h) hc'
  · rw [hlen] at hh1
    have hcut1 : ∀ c, Cuts { f with log := f.log ++
        [.resize (keptPages ps.toNat f.durable * (ps.toNat + 12))] } c →
        TailCut ps.toNat f.durable c := by
      intro c hc
      obtain ⟨c1, r, hc1, rfl, h1, h2⟩ := cuts_log_resize _ c hc
      rw [(cuts_of_log_nil hlog c1).mp hc1] at h1 h2 ⊢
      exact ⟨r, by omega, by omega, rfl⟩
    rw [Post.bind_ok]
    show wp (commonware_runtime.Blob.sync b >>= fun fut => M.withDrops cs fut) Q w1
    rw [wp_bind_withDrops_end]
    show wp (do let fut ← commonware_runtime.Blob.sync b; Future.await fut) Q w1
    refine wp_cells within_blob_sync (wp_wf hh1.wf (wp_blob_sync hi1 hh1 _
      (fun w' h _ _ => hcrash w' (CrashSafe.file_mono hcut1 h))
      (fun e w' hi' hf' h hwf' hc' =>
        herr e w' hi' hf' hwf' (CrashSafe.file_mono hcut1 h) (hc'.trans hc1))
      (fun w2 hi2 hh2 _ hc2 => ?_)))
    refine hok w2 _ hi2 hh2 (settle_all _).1 ?_ (hc2.trans hc1)
    rw [(settle_all _).2, visible_log_resize, hvis]
    rfl

/-- A cell keeps what it holds across a step that keeps every cell of the start world. -/
theorem holds_of_keeps {T : Type} [Cell T] {w w' : World} {i : Nat} {x : T} {l : LockState}
    (hk : Buf.Keeps (List.range w.cells.length) w w') (h : w.Holds i x l) : w'.Holds i x l := by
  have hlt : i < w.cells.length := by
    unfold World.Holds at h
    exact (List.getElem?_eq_some_iff.mp h).1
  show w'.cells[i]? = _
  rw [hk.2 i (List.mem_range.mpr hlt)]
  exact h

/--
The zeroing of the slot that does not hold the checksum `a` of the partial last page
(writer.rs:212-227), on a blob with an empty log over the kept pages. Wherever it stops
before Ok, any subset of the six zero bytes landed (`OpenSafe`). Ok: the state is `Clean`, a
read sees `openImage`, and that is the only crash content. It never panics.
Hypotheses: `hpart` (the scan reported a partial page whose other slot is not inert),
`hfit` (file limit of the storage model). On Ok and on Err every cell of the start world keeps
its contents (`Keeps` of all of them): the slot bytes go through a new buffer and its cells.
-/
theorem wp_zero {cs : List (M Unit)} {w : World} {b : Blob} {f : File} {nm : BlobName}
    {st : SyncState}
    {c0 : Bytes} {buf : Bytes} {a : ActiveChecksum} (ps : U64) (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w st) (hlog : f.log = [])
    (hdur : f.durable = trimmed ps.toNat c0)
    (hpart : partScan ps.toNat c0 = some (buf, a, false)) (hps : ps.toNat + 12 < 2 ^ 64)
    (hfit : c0.size + dataOffset ≤ fileMax) (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (OpenSafe ps.toNat c0)) w' → Q.crash w')
    (herr : ∀ e s' w', w'.pending = [] → w'.Fresh → w'.disk.WellFormed →
      CrashSafe (FileIn b.id nm (OpenSafe ps.toNat c0)) w' →
      Buf.Keeps (List.range w.cells.length) w w' → Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Held b.id f' nm w' → SyncRel b.id f' w' .Clean →
      f'.visible = openImage ps.toNat c0 → (∀ c, Cuts f' c → c = f'.visible) →
      Buf.Keeps (List.range w.cells.length) w w' → Q.ok (.Ok (), .Clean) w') :
    wp (zeroSlot cs st b ps (keptPages ps.toNat c0).toUInt64 a) Q w := by
  obtain ⟨hn, -⟩ := partScan_some hpart
  have hkle := keptPages_mul_le ps.toNat c0
  have hb := slotOff_bounds ps.toNat (keptPages ps.toNat c0) a hn
  have h6 := slotIndex_le (otherSlot a.slot)
  have hmax : c0.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hn64 : (keptPages ps.toNat c0).toUInt64.toNat = keptPages ps.toNat c0 :=
    toNat_toUInt64 (by
      have := Nat.le_mul_of_pos_right (keptPages ps.toNat c0) (show 0 < ps.toNat + 12 by omega)
      omega)
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have h12 : (12 : U64).toNat = 12 := rfl
  have hlen : (keptPages ps.toNat c0 * (ps.toNat + 12)).toUInt64.toNat =
      keptPages ps.toNat c0 * (ps.toNat + 12) := toNat_toUInt64 (by omega)
  have hsub : (keptPages ps.toNat c0 * (ps.toNat + 12) - 12).toUInt64.toNat =
      keptPages ps.toNat c0 * (ps.toNat + 12) - 12 := toNat_toUInt64 (by omega)
  have hidx : (6 * slotIndex (otherSlot a.slot)).toUInt64.toNat =
      6 * slotIndex (otherSlot a.slot) := toNat_toUInt64 (by omega)
  have hoff : (keptPages ps.toNat c0 * (ps.toNat + 12) - 12 +
      6 * slotIndex (otherSlot a.slot)).toUInt64.toNat =
      slotOff ps.toNat (keptPages ps.toNat c0) a := toNat_toUInt64 (by omega)
  have hcuts : ∀ c1, Cuts f c1 → c1 = trimmed ps.toNat c0 := fun c1 h => by
    rw [(cuts_of_log_nil hlog c1).mp h, hdur]
  unfold zeroSlot
  simp only [u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, pure_bind,
    u64_mul_eq (x := (keptPages ps.toNat c0).toUInt64) (y := (ps.toNat + 12).toUInt64)
      (by rw [hn64, hpps]; omega), hn64, hpps,
    u64_sub_eq (x := (keptPages ps.toNat c0 * (ps.toNat + 12)).toUInt64) (y := 12)
      (by rw [hlen, h12]; omega), hlen,
    u64_add_eq (x := (keptPages ps.toNat c0 * (ps.toNat + 12) - 12).toUInt64)
      (y := (6 * slotIndex (otherSlot a.slot)).toUInt64) (by rw [hsub, hidx]; omega), hsub,
    hidx, write_at_eq, wp_withDrops]
  -- The slot bytes are a new vector: no handle is held, every cell of the start is kept.
  have hks : ∀ c ∈ List.range w.cells.length, c < w.cells.length ∧ c ∉ Buf.foot w [] :=
    fun c hc => ⟨List.mem_range.mp hc, by rw [Buf.foot_nil]; exact List.not_mem_nil⟩
  refine wp_wf hh.wf (PagedSync.Laws.wp_writeAt (hs := []) hh hrel _
    (PagedSync.Laws.vec_into_spec _ (Buf.bufs_nil w) (by simp) hks)
    (PagedSync.Laws.vec_drop_spec _ (Buf.bufs_nil w)) (fun _ h => h) (by simp) _
    (by rw [hoff, slotBytes_size]; omega) ⟨3⟩ _ (fun w' h _ => hcrash w' ?_)
    (fun e s' w' _ _ hks hi' hf' h hwf' => herr e s' w' hi' hf' hwf' ?_ hks)
    (fun w' f' _ _ hcells hh' hrel' hvis hc _ => ?_))
  · refine CrashSafe.file_mono (fun c hc => ?_) h
    obtain ⟨c1, keep, tail, hc1, rfl⟩ := hc
    rw [hcuts c1 hc1, hoff]
    exact Or.inr ⟨buf, a, keep, tail, hpart, rfl⟩
  · refine CrashSafe.file_mono (fun c hc => ?_) h
    obtain ⟨c1, keep, tail, hc1, rfl⟩ := hc
    rw [hcuts c1 hc1, hoff]
    exact Or.inr ⟨buf, a, keep, tail, hpart, rfl⟩
  · have hw : written ⟨3⟩ = .Clean := by simp [written, syncBit_three]
    rw [hw] at hrel' ⊢
    rw [hoff, visible_of_log_nil hlog, hdur, ← openImage_zeroed hpart] at hvis
    refine hok w' f' hh' hrel' hvis (fun c hc' => ?_) hcells
    have := hc c hc'
    rw [syncBit_three, ite_eq_left rfl] at this
    obtain ⟨c1, hc1, rfl⟩ := this
    rw [hcuts c1 hc1, hoff, ← openImage_zeroed hpart, hvis]

/-! ## The end of `open` -/

/-- The page `open` leaves in `current_page`: the last kept page if it is partial. -/
def openCp (ps : Nat) (c0 : Bytes) : Nat :=
  keptPages ps c0 - if (partScan ps c0).isSome then 1 else 0

/-- The bytes `open` leaves in the tip buffer: the covered bytes of a partial last page. -/
def openTip (ps : Nat) (c0 : Bytes) : Bytes :=
  match partScan ps c0 with
  | some x => x.1
  | none => #[]

/-- The tip holds less than a page. -/
theorem openTip_size_lt {ps : Nat} {c0 : Bytes} (hps : 0 < ps) : (openTip ps c0).size < ps := by
  unfold openTip
  cases hp : partScan ps c0 with
  | none => exact hps
  | some x =>
    obtain ⟨_, _, hlt, hb, _⟩ := partScan_some hp
    simp only [hb, Array.size_extract]
    omega

/--
`CacheRef::next_id` (cache.rs:685), the generated `CacheRef.next_id'`: a Relaxed `fetch_add`
of the id counter of the cache returns the value the counter holds and leaves its successor.
Premises: the counter is a weak counter that holds `x` in `w` (`WeakCounter`: only
read-modify-writes reached it). Outcomes.
- ok: `x`. The counter holds `x + 1`, wrapping, in the world of the return, which differs
  from `w` only in the weak memory, the views and the oracle position (`WeakStep`).
- panic, crash, div: never.
-/
theorem next_id_spec {w : World} {cr : cache.CacheRef} {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wp (cache.CacheRef.next_id' cr)
      { ok := fun r w' => r = x ∧
          w'.WeakCounter (OpenEnv.counter cr).id (Commonware.Sync.Atomic.wrapAdd x 1) ∧
          World.WeakStep (OpenEnv.counter cr).id w w' } w := by
  rw [OpenEnv.next_id]
  exact Commonware.Sync.Weak.wp_fetch_add_weakCounter hid 1 (by decide) fun _ hc hst =>
    ⟨rfl, hc, hst⟩

/--
`Buffer::from`, the drop of the buffer `d` the seed came from, then `CacheRef::next_id`: the
last three calls of `open`. The tip is seeded with `data` at `off`, then the id the counter
held is taken.
Premises: the counter is a weak counter that holds `x` in `w`, `d` is valid, `data` is a
slice, and the arguments meet the preconditions of `Buffer::from`.
Outcomes.
- ok: `k` of a tip and `x`. The tip satisfies `Inv` in the world it returns in, holds exactly
  `data` at `off` and has page size `ps`. The counter holds the successor of `x` there. Of the
  world outside buffer memory and the weak memory only the oracle position may advance
  (`Rest`), of the cells that existed only those of `d` changed (`CellsOut`), and the tip
  reaches new cells only (`FootFrom`). The increment writes the weak memory only, so it does
  not touch the tip's cells.
- panic, crash, div: never.
-/
theorem from_next_id {w : World} {cr : cache.CacheRef} {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) (off : U64) (data : Array U8) (cap ps : Usize)
    (d : IoBuf) (hd : Buf.Bufs w [.buf d])
    (hdata : data.size < 2 ^ 64) (hps : 0 < un ps) (hcap : un cap % un ps = 0)
    (hpc : un ps ≤ un cap) (hseed : PagedTip.SeedOk data ps) {β : Type}
    (k : tip.Buffer → U64 → β) :
    wp (tip.Buffer.«from» off data cap ps >>= fun buffer => core.mem.drop_glue d >>= fun _ =>
        cache.CacheRef.next_id' cr >>= fun id => pure (k buffer id))
      { ok := fun r w' => ∃ buffer, r = k buffer x ∧ PagedTip.Laws.Inv w' [] buffer
          ∧ PagedTip.Laws.content w' buffer = data ∧ buffer.offset = off
          ∧ buffer.page_size = ps
          ∧ w'.WeakCounter (OpenEnv.counter cr).id (Commonware.Sync.Atomic.wrapAdd x 1)
          ∧ PagedTip.Laws.Rest w w' ∧ Buf.CellsOut (Buf.foot w [.buf d]) w w'
          ∧ Buf.FootFrom [] w w' [.bufs buffer.«prefix», .mut buffer.tail] } w := by
  rw [wp_bind]
  refine wp_mono (PagedTip.Laws.from_spec (hs := [.buf d]) off data cap ps hd hdata hpc) ?_
    (fun h => absurd ⟨hps, hcap, hseed⟩ h) (fun _ => False.elim) False.elim
  rintro buffer w1 ⟨hinv, hcont, hoff, -, hps', -, -, hu1, hr1, hs1, hf1⟩
  -- `from` changed no cell of `w`, so `d` reaches the cells it reached in `w`.
  have hfd : Buf.foot w1 [.buf d] = Buf.foot w [.buf d] := by
    have hc1 := Buf.CellsOut.of_stays hs1
    rw [Buf.foot_nil] at hc1
    exact Buf.foot_keeps hd ⟨hc1.1, fun c hc => hc1.2 c (Buf.foot_lt hd c hc) List.not_mem_nil⟩
  -- The seed buffer is dropped: the tip keeps its bytes and the cells it reaches.
  have hb1 : Buf.Bufs w1 (.buf d :: [.bufs buffer.«prefix», .mut buffer.tail]) :=
    Buf.perm hinv.bufs (by
      have h := List.perm_middle (l₁ := [Buf.Handle.bufs buffer.«prefix», Buf.Handle.mut
        buffer.tail]) (a := Buf.Handle.buf d) (l₂ := [])
      simpa using h)
  rw [Post.bind_ok, wp_bind]
  refine wp_mono (Buf.wp_and (Buf.drop_buf hb1) (Buf.drop_buf_stays d w1 hb1)) ?_
    (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro _ w2 ⟨⟨hb2, hsp2, hu2⟩, hs2⟩
  obtain ⟨hinv2, hcont2⟩ := hinv.forget.of_views hb2 (hu2 _ (by simp)) (hu2 _ (by simp))
  have hft2 : Buf.foot w2 [.bufs buffer.«prefix», .mut buffer.tail] =
      Buf.foot w1 [.bufs buffer.«prefix», .mut buffer.tail] :=
    hsp2.foot (PagedTip.Laws.bufs_sub hb1 (List.sublist_cons_self _ _))
  -- `from` and the drop keep the weak memory and the views, so the counter.
  have hid2 : w2.WeakCounter (OpenEnv.counter cr).id x :=
    (hid.congr hs1.2.2.2.2.2.2.1 hs1.2.2.2.2.2.2.2.1).congr hs2.2.2.2.2.2.2.1
      hs2.2.2.2.2.2.2.2.1
  rw [Post.bind_ok, wp_bind]
  refine wp_mono (next_id_spec hid2) ?_ False.elim (fun _ h => h.elim) False.elim
  rintro _ w3 ⟨rfl, hc3, ⟨m, vs, rfl⟩, -, -⟩
  rw [Post.bind_ok, wp_pure]
  -- The increment keeps every cell, so the tip.
  obtain ⟨hinv3, hcont3, -⟩ :=
    hinv2.frame (w' := { w2 with weak := m, views := vs, pos := w2.pos + 1 })
      ⟨Nat.le_refl _, fun _ _ => rfl⟩
  refine ⟨buffer, rfl, hinv3, hcont3.trans (hcont2.trans hcont), hoff, hps', hc3,
    (hr1.trans (PagedTip.Laws.Stays.rest hs2)).trans ⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_succ _⟩,
    ?_, fun c hc => ?_⟩
  · have hc1 := Buf.CellsOut.of_stays hs1
    rw [Buf.foot_nil] at hc1
    have hc2 := Buf.CellsOut.of_stays hs2
    rw [hfd] at hc2
    exact ((hc1.mono fun _ h => absurd h List.not_mem_nil).trans hc2 fun _ _ h => h).trans
      (Buf.CellsOut.of_cells (fp := Buf.foot w [.buf d]) rfl) fun _ _ h => h
  · have hfe : Buf.foot { w2 with weak := m, views := vs, pos := w2.pos + 1 }
        [.bufs buffer.«prefix», .mut buffer.tail] =
        Buf.foot w1 [.bufs buffer.«prefix», .mut buffer.tail] :=
      (Buf.foot_of_cells (w' := { w2 with weak := m, views := vs, pos := w2.pos + 1 }) (w := w2)
        rfl).trans hft2
    have := hf1 c (by rw [← hfe]; exact hc)
    rw [Buf.foot_nil] at this
    exact this.imp id fun h => h

/--
`finish` builds the tip of the scan result and takes the writer's id from the counter of the
cache. The tip holds `openTip` at `openCp` pages and has the page size of the cache.
Premises: the page size is a nonzero `u16`, the capacity is a whole number of pages, the
kept pages fit a file, the counter is a weak counter that holds `x`, and `part` is the
partial page of the
scan of `c0` as a buffer (`PartIn`) valid with the handles `hs`.
Outcomes.
- ok: `Ok` of the writer with the fields of the scan, id `x` and a tip that satisfies `Inv`
  in the world it returns in. The counter holds the successor of `x` there. Of the world
  outside buffer memory and the weak memory only the oracle position may advance (`Rest`), of
  the cells that existed only those of the partial page buffer changed: `finish` drops it
  (`CellsOut`). The tip reaches new cells only (`FootFrom`).
- panic, crash, div: never.
-/
theorem finish_spec {w : World} (b : Std.Arc Blob) (cr : cache.CacheRef) (ps : U64) (c0 : Bytes)
    (cap : Usize) (st : SyncState) (hps0 : 0 < ps.toNat) (hps16 : ps.toNat < 2 ^ 16)
    (hmax : c0.size < 2 ^ 63) (hcap : un cap % ps.toNat = 0) (hpc : ps.toNat ≤ un cap)
    {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x)
    {part : Option (IoBuf × ActiveChecksum × Bool)}
    (hpart : PartIn w (partScan ps.toNat c0) part) {hs : List Buf.Handle}
    (hb : Buf.Bufs w (partHandles part ++ hs)) :
    wp (finish b cr ps (keptPages ps.toNat c0).toUInt64 cap st part)
      { ok := fun r w' => ∃ buffer, r = .Ok ⟨.mk, b, (openCp ps.toNat c0).toUInt64,
              (partScan ps.toNat c0).map (·.2.1), (partScan ps.toNat c0).map (·.2.1), st,
              x, cr, buffer⟩
          ∧ PagedTip.Laws.Inv w' [] buffer
          ∧ PagedTip.Laws.content w' buffer = openTip ps.toNat c0
          ∧ buffer.offset.toNat = openCp ps.toNat c0 * ps.toNat
          ∧ un buffer.page_size = ps.toNat
          ∧ w'.WeakCounter (OpenEnv.counter cr).id (Commonware.Sync.Atomic.wrapAdd x 1)
          ∧ PagedTip.Laws.Rest w w' ∧ Buf.CellsOut (Buf.foot w (partHandles part)) w w'
          ∧ Buf.FootFrom [] w w' [.bufs buffer.«prefix», .mut buffer.tail] } w := by
  have hkle := keptPages_mul_le ps.toNat c0
  have hnle : keptPages ps.toNat c0 ≤ keptPages ps.toNat c0 * (ps.toNat + 12) :=
    Nat.le_mul_of_pos_right _ (by omega)
  have hn64 : (keptPages ps.toNat c0).toUInt64.toNat = keptPages ps.toNat c0 :=
    toNat_toUInt64 (by omega)
  have hcple : openCp ps.toNat c0 ≤ keptPages ps.toNat c0 := Nat.sub_le _ _
  have hmul : openCp ps.toNat c0 * ps.toNat < 2 ^ 64 := by
    have h1 : openCp ps.toNat c0 * ps.toNat ≤ keptPages ps.toNat c0 * (ps.toNat + 12) :=
      Nat.mul_le_mul hcple (by omega)
    omega
  have hcp64 : (openCp ps.toNat c0).toUInt64.toNat = openCp ps.toNat c0 :=
    toNat_toUInt64 (by omega)
  have hun : un (U64.toUsize ps) = ps.toNat := by rw [u64_toUsize]
  have hlt := openTip_size_lt (ps := ps.toNat) (c0 := c0) hps0
  -- The tip and the id, at the page `openCp` with the bytes `openTip` of the buffer `d`, from
  -- a world `w1` that holds the counter.
  have hstep := fun (w1 : World) (hid1 : w1.WeakCounter (OpenEnv.counter cr).id x) (d : IoBuf)
      (hd : Buf.Bufs w1 [.buf d]) =>
    from_next_id (w := w1) hid1 (openCp ps.toNat c0 * ps.toNat).toUInt64 (openTip ps.toNat c0)
      cap (U64.toUsize ps) d hd (by omega) (by rw [hun]; exact hps0) (by rw [hun]; exact hcap)
      (by rw [hun]; exact hpc)
      ⟨by rw [hun]; exact hlt, Or.inr (by rw [hun]; omega)⟩
      (fun buffer id => (.Ok ⟨.mk, b, (openCp ps.toNat c0).toUInt64,
        (partScan ps.toNat c0).map (·.2.1), (partScan ps.toNat c0).map (·.2.1), st,
        id, cr, buffer⟩ : OpenRes))
  unfold finish
  cases hp : partScan ps.toNat c0 with
  | none =>
    have hpn : part = none := by
      cases part with
      | none => rfl
      | some _ => rw [hp] at hpart; exact hpart.elim
    subst hpn
    have hcp : openCp ps.toNat c0 = keptPages ps.toNat c0 := by simp [openCp, hp]
    have htip : openTip ps.toNat c0 = #[] := by simp [openTip, hp]
    rw [hcp] at hmul
    simp only [pure_bind, u64_mul_eq (x := (keptPages ps.toNat c0).toUInt64) (y := ps)
      (by rw [hn64]; exact hmul), hn64, Option.map_none, core.option.Option.unwrap_or_default_eq]
    -- The empty buffer of `unwrap_or_default`, then its bytes.
    rw [wp_bind]
    refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.default_buf (Buf.bufs_nil w))
      (Buf.default_buf_stays w)) (Buf.default_buf_fresh w)) ?_
      (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro y w1 ⟨⟨⟨hb1, hv1, -, -⟩, hs1⟩, hf1⟩
    rw [Post.bind_ok, wp_bind]
    refine wp_mono (Buf.buf_as_ref hb1) ?_ False.elim (fun _ => False.elim) False.elim
    rintro a w2 ⟨hw2, ha⟩
    subst w2
    rw [hv1, Option.some.injEq] at ha
    subst ha
    rw [Post.bind_ok]
    have h1 := hstep w1 (hid.congr hs1.2.2.2.2.2.2.1 hs1.2.2.2.2.2.2.2.1) y hb1
    rw [hp, hcp, htip] at h1
    refine wp_mono h1 ?_ id (fun _ h => h) id
    rintro r w' ⟨buffer, rfl, hinv, hcont, hoffs, hpsz, hid', hrest, hcells, hff⟩
    -- The empty buffer reached new cells only, so its drop changed no cell of `w`.
    have hc1 : Buf.CellsOut [] w w1 :=
      (Buf.CellsOut.of_stays hs1).mono (by rw [Buf.foot_nil]; simp)
    have hy : Buf.FootFrom [] w w1 [.buf y] := by
      intro c hc
      have := hf1 c hc
      rwa [Buf.foot_nil] at this
    refine ⟨buffer, by simp [hcp], hinv, by rw [hcont, htip], ?_, by rw [hpsz, hun], hid',
      PagedTip.Laws.Rest.trans ⟨hs1.1, hs1.2.1, hs1.2.2.1, hs1.2.2.2.1, hs1.2.2.2.2.1,
        hs1.2.2.2.2.2.1, hs1.2.2.2.2.2.2.2.2.1⟩ hrest,
      by rw [partHandles, Buf.foot_nil]; exact cellsOut_new hc1 hy hcells,
      fun c hc => (hff c hc).imp id fun h => Nat.le_trans hs1.2.2.2.2.2.2.2.2.2.1 h⟩
    rw [hoffs, toNat_toUInt64 hmul, hcp]
  | some y =>
    obtain ⟨x0, a0, i0⟩ := y
    cases part with
    | none => rw [hp] at hpart; exact hpart.elim
    | some z =>
    obtain ⟨buf, a', i'⟩ := z
    rw [hp] at hpart
    obtain ⟨hvb, rfl, rfl⟩ := hpart
    have h1 := (partScan_some hp).1
    have hcp : openCp ps.toNat c0 = keptPages ps.toNat c0 - 1 := by simp [openCp, hp]
    have htip : openTip ps.toNat c0 = x0 := by simp [openTip, hp]
    have hk1 : (keptPages ps.toNat c0 - 1).toUInt64.toNat = keptPages ps.toNat c0 - 1 :=
      toNat_toUInt64 (by omega)
    have h1n : (1 : U64).toNat = 1 := rfl
    rw [hcp] at hmul
    simp only [pure_bind, u64_sub_eq (x := (keptPages ps.toNat c0).toUInt64) (y := 1)
      (by rw [hn64, h1n]; exact h1), hn64, h1n,
      u64_mul_eq (x := (keptPages ps.toNat c0 - 1).toUInt64) (y := ps)
        (by rw [hk1]; exact hmul), hk1, Option.map_some, OpenEnv.unwrap_some]
    -- The bytes of the partial page buffer.
    rw [wp_bind]
    refine wp_mono (Buf.buf_as_ref hb) ?_ False.elim (fun _ => False.elim) False.elim
    rintro a w2 ⟨hw2, ha⟩
    subst w2
    rw [hvb, Option.some.injEq] at ha
    subst ha
    rw [Post.bind_ok]
    have h2 := hstep w hid buf (PagedTip.Laws.bufs_sub hb (List.sublist_append_left _ _))
    rw [hp, hcp, htip] at h2
    refine wp_mono h2 ?_ id (fun _ h => h) id
    rintro r w' ⟨buffer, rfl, hinv, hcont, hoffs, hpsz, hid', hrest, hcells, hff⟩
    refine ⟨buffer, by simp [hcp], hinv, by rw [hcont, htip], ?_, by rw [hpsz, hun], hid', hrest,
      hcells, hff⟩
    rw [hoffs, toNat_toUInt64 hmul, hcp]

/-! ## What a read sees after `open` -/

/--
What a read sees after `open`, for a writer with the fields `open` sets: `openCp` pages,
then the partial page if there is one, whose other slot is inert and whose covered bytes
are the tip buffer. No hypothesis on the pages below the last valid page: `Vis` does not
ask whether they are valid (see `allFull_openImage`).
-/
theorem vis_openImage {s : Writer Blob Recovering} {c0 t : Bytes}
    (hcp : cpOf s = openCp (psOf s) c0)
    (hpart : s.partial_page_state = (partScan (psOf s) c0).map (·.2.1))
    (htip : t = openTip (psOf s) c0) : Vis s t (openImage (psOf s) c0) := by
  cases hp : partScan (psOf s) c0 with
  | none =>
    have hcp' : cpOf s = keptPages (psOf s) c0 := by rw [hcp]; simp [openCp, hp]
    have hpn : s.partial_page_state = none := by rw [hpart, hp]; rfl
    refine ⟨?_, fun a ha => ?_⟩
    · rw [openImage_size, hcp', hpn]; simp
    · rw [hpn] at ha; cases ha
  | some x =>
    obtain ⟨hn, hres, hlt, hbuf, _⟩ := partScan_some hp
    obtain ⟨honly, hres', hinert, _⟩ := openImage_part hp
    have hcp' : cpOf s = keptPages (psOf s) c0 - 1 := by rw [hcp]; simp [openCp, hp]
    have hps : s.partial_page_state = some x.2.1 := by rw [hpart, hp]; rfl
    have hsz := keptPage_size (psOf s) c0 (keptPages (psOf s) c0 - 1) (by omega)
    have htip' : t =
        (pageAt (psOf s) c0 (keptPages (psOf s) c0 - 1)).extract 0 x.2.1.len.toNat := by
      rw [htip]; simp [openTip, hp, hbuf]
    refine ⟨?_, fun a ha => ?_⟩
    · rw [openImage_size, hcp', hps]
      simp only [Option.isSome_some, ite_true]
      rw [Nat.sub_add_cancel hn]
    · rw [hps] at ha
      cases ha
      rw [hcp']
      refine ⟨hres', hlt, hinert, ?_, fun j hj => ?_⟩
      · rw [htip', Array.size_extract]; omega
      · rw [htip', Array.getElem?_extract, ite_eq_left (by omega), Nat.zero_add]
        refine (honly.2 j (fun hin => ?_)).symm
        have := hin.1
        rw [hsz] at this
        omega

/--
Whether the pages below `current_page` are valid full pages after `open` (`AllFull`) is
exactly whether the pages below the last valid page of `c0` were (`PrefixFull`). `open`
reads none of those pages and changes none, and the last valid page is full when it is
below `current_page`. No other hypothesis than the fields `open` sets.
-/
theorem allFull_openImage {s : Writer Blob Recovering} {c0 : Bytes}
    (hcp : cpOf s = openCp (psOf s) c0) :
    AllFull s (openImage (psOf s) c0) ↔ PrefixFull (psOf s) c0 := by
  have hle : keptPages (psOf s) c0 - 1 ≤ cpOf s := by
    rw [hcp]; unfold openCp; split <;> omega
  refine ⟨fun h i hi => ?_, fun hfull i hi => ?_⟩
  · have := h i (by omega)
    rwa [openImage_below _ _ i hi] at this
  · rw [hcp] at hi
    by_cases hlast : i + 1 < keptPages (psOf s) c0
    · rw [openImage_below _ _ i hlast]
      exact hfull i hlast
    · cases hp : partScan (psOf s) c0 with
      | none =>
        have hi2 : i < keptPages (psOf s) c0 := by simpa [openCp, hp] using hi
        have hi' : i = keptPages (psOf s) c0 - 1 := by omega
        rw [hi', openImage_last_same (fun buf a h => by rw [hp] at h; cases h) (by omega)]
        exact partScan_none hp (by omega)
      | some x =>
        have hi2 : i < keptPages (psOf s) c0 - 1 := by simpa [openCp, hp] using hi
        omega

/-! ## The contract of `open` -/

/--
What `open` returned with Ok for a blob whose durable bytes were `c0`.

- `blob`, `cache`: the writer owns the blob, in its counted `Arc`, and the cache it was given.
- `cp`, `part`, `dur`, `tip`: its fields are those of the scan. `current_page` is the last
  kept page if that page is partial, else the number of kept pages. Both checksum fields
  hold the checksum of the partial page. The tip buffer holds the bytes it covers.
- `shape`: the tip buffer is well formed.
- `state`, `idle`: no sync is pending. The state is `Clean` after a trim or a zeroing write
  and `Dirty` when `open` wrote nothing.
- `file`: the blob is the plain handle of a file `f'` in a fresh, well formed world,
  `sync_state` describes it, a read sees `openImage`, and that is the only crash content. The
  writer invariant holds for the ghost of the visible file, on every blob: the invariant
  does not ask whether the pages below `current_page` are valid (`Opened.allFull_iff`).
-/
structure Opened (b : Blob) (nm : BlobName) (cr : cache.CacheRef) (c0 : Bytes)
    (s : Writer Blob Recovering) (w' : World) : Prop where
  blob : s.blob.val = b
  cache : s.cache_ref = cr
  cp : cpOf s = openCp (psOf s) c0
  part : s.partial_page_state = (partScan (psOf s) c0).map (·.2.1)
  dur : s.durable_page_state = s.partial_page_state
  tip : tipOf w' s = openTip (psOf s) c0
  shape : Shape s w'
  state : s.sync_state = .Clean ∨ s.sync_state = .Dirty
  idle : w'.pending = []
  file : ∃ f', Held b.id f' nm w' ∧ SyncRel b.id f' w' s.sync_state ∧
    f'.visible = openImage (psOf s) c0 ∧ (∀ c, Cuts f' c → c = f'.visible) ∧
    Inv s w' (cleanGhost s f' nm)

/-- The image `open` leaves is one of the contents `OpenSafe` allows. -/
theorem openImage_safe (ps : Nat) (c0 : Bytes) : OpenSafe ps c0 (openImage ps c0) := by
  unfold openImage
  split
  · rename_i buf a heq
    exact Or.inr ⟨buf, a, fun _ => true, 0, heq, rfl⟩
  · exact Or.inl (TailCut.trimmed ps c0)

/-- After an Ok `open` every crash state holds the blob under its name with the bytes
`openImage`, which `OpenSafe` allows. -/
theorem Opened.crashSafe {b : Blob} {nm : BlobName} {cr : cache.CacheRef}
    {c0 : Bytes} {s : Writer Blob Recovering} {w' : World} (h : Opened b nm cr c0 s w') :
    CrashSafe
      (FileIn b.id nm fun c => c = openImage (psOf s) c0 ∧ OpenSafe (psOf s) c0 c) w' := by
  obtain ⟨f', hh, hrel, hvis, hcuts, -⟩ := h.file
  refine (hrel.crashSafe_iff hh.plain).mpr fun c hc => ?_
  rw [hcuts c hc, hvis]
  exact ⟨rfl, openImage_safe _ _⟩

/--
After an Ok `open`, on every blob, the writer invariant holds for a ghost with the name of
the blob. A read sees `openImage`, that is the only crash content, and the whole recovered
length is durable: `syncedLen` of the ghost is the length of the writer. The pages below
`current_page` are valid full pages (`AllFull`) exactly when the pages below the last valid
page of `c0` were (`PrefixFull`). No hypotheses beyond `Opened`.
-/
theorem Opened.inv {b : Blob} {nm : BlobName} {cr : cache.CacheRef} {c0 : Bytes}
    {s : Writer Blob Recovering} {w' : World} (h : Opened b nm cr c0 s w') :
    ∃ g, Inv s w' g ∧ g.nm = nm ∧ g.f.visible = openImage (psOf s) c0 ∧
      (∀ c, Cuts g.f c → c = g.f.visible) ∧ syncedLen (psOf s) g = PagedInv.sizeOf s ∧
      (AllFull s g.f.visible ↔ PrefixFull (psOf s) c0) := by
  obtain ⟨f', -, -, hvis, hcuts, hinv⟩ := h.file
  refine ⟨cleanGhost s f' nm, hinv, rfl, hvis, hcuts, ?_,
    by show AllFull s f'.visible ↔ _; rw [hvis]; exact allFull_openImage h.cp⟩
  rw [hinv.shape.sizeOf_eq]
  unfold syncedLen
  show cpOf s * psOf s + _ = _
  congr 1
  rw [h.tip]
  simp only [cleanGhost, h.part, openTip]
  cases hp : partScan (psOf s) c0 with
  | none => rfl
  | some x =>
    obtain ⟨_, _, hlt, hbuf, _⟩ := partScan_some hp
    have hsz := keptPage_size (psOf s) c0 (keptPages (psOf s) c0 - 1)
      (by have := (partScan_some hp).1; omega)
    simp only [Option.map_some, hbuf, Array.size_extract]
    omega

/--
After an Ok `open`, for every ghost `g` of the writer invariant: a read of the file of `g`
sees `openImage`, and the pages below `current_page` are valid full pages (`AllFull`) exactly
when the pages below the last valid page of `c0` were (`PrefixFull`). `open` neither checks
nor changes those pages, so on a blob such as `[invalid page][valid page]` it returns a
writer that satisfies the invariant and not `AllFull`.
-/
theorem Opened.allFull_iff {b : Blob} {nm : BlobName} {cr : cache.CacheRef}
    {c0 : Bytes} {s : Writer Blob Recovering} {w' : World} (h : Opened b nm cr c0 s w')
    {g : Ghost} (hinv : Inv s w' g) :
    g.f.visible = openImage (psOf s) c0 ∧
      (AllFull s g.f.visible ↔ PrefixFull (psOf s) c0) := by
  obtain ⟨f', hh, -, hvis, -, -⟩ := h.file
  have h1 := hinv.held.plain.handle
  rw [h.blob, hh.plain.handle] at h1
  have hgf : g.f = f' := (Option.some.inj h1).symm
  rw [hgf, hvis]
  exact ⟨rfl, allFull_openImage h.cp⟩

/--
The postcondition of `Recovery::open` on a blob named `nm` with durable bytes `c0`, started
while the id counter of the cache is a weak counter that holds `x`.

- Ok: the writer is `Opened`, its id is `x`, and the counter is a weak counter that holds the
  successor of `x`.
- Err: every crash state holds the blob under its name with bytes that `OpenSafe` allows.
- Panic: never.
- Crash: as Err.
- Divergence: never.
-/
def openPost (b : Blob) (nm : BlobName) (cr : cache.CacheRef) (c0 : Bytes)
    (x : U64) : Post OpenRes where
  ok r w' :=
    match r with
    | .Ok s => Opened b nm cr c0 s w' ∧ s.id = x ∧
        w'.WeakCounter (OpenEnv.counter cr).id (Commonware.Sync.Atomic.wrapAdd x 1)
    | .Err _ => CrashSafe (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat c0)) w'
  panic := False
  crash w' := CrashSafe (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat c0)) w'
  div := False

/-- What `openM` leaves of the cells of the world `w` it starts in, with the `Arc` `b` of the
blob handle. Ok: the writer holds `b`, no cell of `w` changed and its tip reaches new cells
only. Err: `b` was dropped, and of the cells of `w` only its count cell changed. -/
def openMCells (w : World) (b : Std.Arc Blob) (r : OpenRes) (w' : World) : Prop :=
  match r with
  | .Ok s => s.blob = b ∧ Buf.CellsOut [] w w' ∧ Buf.FootFrom [] w w' (PagedInv.handles s)
  | .Err _ => Buf.CellsOut [b.strong.id] w w'

/-- What `Recovery::open` leaves of the cells of the world `w` it starts in. Ok: no cell of
`w` changed, the count cell of the writer's `Arc` is new and its tip reaches new cells only.
Err: no cell of `w` changed. -/
def openCells (w : World) (r : OpenRes) (w' : World) : Prop :=
  match r with
  | .Ok s => Buf.CellsOut [] w w' ∧ w.cells.length ≤ s.blob.strong.id ∧
      Buf.FootFrom [] w w' (PagedInv.handles s)
  | .Err _ => Buf.CellsOut [] w w'

/-- `openPost` with what `openM` leaves of the cells (`openMCells`). -/
def openMPost (w : World) (b : Std.Arc Blob) (nm : BlobName) (cr : cache.CacheRef) (c0 : Bytes)
    (x : U64) : Post OpenRes where
  ok r w' := (openPost b.val nm cr c0 x).ok r w' ∧ openMCells w b r w'
  panic := False
  crash w' := (openPost b.val nm cr c0 x).crash w'
  div := False

/--
`openM`, `open` after it made the counted `Arc` `b` of the blob handle, meets `openPost`
and leaves the cells as `openMCells` says.
Premises: those of `open_spec` for the blob `b.val`, and `ha`, the count of `b` holds a
reference. No step of `openM` before the end changes a cell that exists, so the count stays
live, and the tip that `finish` builds reaches new cells only. On an error the drop of `b`
ends by `hdrop`.
-/
theorem openM_spec
    [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {w : World}
    {b : Std.Arc Blob} {f : File} {nm : BlobName} (hi : w.pending = [])
    (hh : Held b.val.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) (ha : b.Alive w) :
    wp (openM b size cap cr) (openMPost w b nm cr f.durable x) w := by
  obtain ⟨ps, hpsdef⟩ : ∃ ps : U64, ps = (WriterEnv.pageSizeOf cr).val.toUInt64 :=
    ⟨_, rfl⟩
  have hpsN : ps.toNat = (WriterEnv.pageSizeOf cr).val.toNat := by rw [hpsdef]; simp
  have h16 : ps.toNat < 2 ^ 16 := by
    rw [hpsN]; exact (WriterEnv.pageSizeOf cr).val.toNat_lt
  have hpos : 0 < ps.toNat := by
    rw [hpsN]
    exact Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  have hps12 : ps.toNat + 12 < 2 ^ 64 := by omega
  have hmax : f.durable.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hvis0 := visible_of_log_nil hlog
  have hQc : ∀ w', CrashSafe (FileIn b.val.id nm (OpenSafe ps.toNat f.durable)) w' →
      (openMPost w b nm cr f.durable x).crash w' := fun w' h => by rw [hpsN] at h; exact h
  have hQe : ∀ e w', CrashSafe (FileIn b.val.id nm (OpenSafe ps.toNat f.durable)) w' →
      Buf.CellsOut [b.strong.id] w w' → (openMPost w b nm cr f.durable x).ok (.Err e) w' :=
    fun e w' h hc => ⟨by rw [hpsN] at h; exact h, hc⟩
  have hfail : ∀ e w', w'.pending = [] → w'.Fresh → w'.disk.WellFormed →
      CrashSafe (FileIn b.val.id nm (OpenSafe ps.toNat f.durable)) w' → b.Alive w' →
      Buf.CellsOut [] w w' → wp (failOpen b e) (openMPost w b nm cr f.durable x) w' :=
    fun e w' hi' hf' hwf' hs ha' hc => wp_failOpen hdrop e hi' hf' hwf' hs ha' _
      (fun w'' h hc'' => hQe e w'' h (cellsOut_nil_trans hc hc'')) hQc
  -- After the scan an error drops the partial page first. It reaches new cells only.
  have hlt : b.strong.id < w.cells.length := by
    obtain ⟨n, l, hn, -⟩ := ha
    exact lt_of_holds hn
  have hfailP : ∀ e w' (part : Option (IoBuf × ActiveChecksum × Bool)), w'.pending = [] →
      w'.Fresh → w'.disk.WellFormed →
      CrashSafe (FileIn b.val.id nm (OpenSafe ps.toNat f.durable)) w' → b.Alive w' →
      Buf.Bufs w' (partHandles part) → Buf.FootFrom [] w w' (partHandles part) →
      Buf.CellsOut [] w w' → wp (failPart b part e) (openMPost w b nm cr f.durable x) w' :=
    fun e w' part hi' hf' hwf' hs ha' hb' hff' hc => wp_failPart hdrop e hi' hf' hwf' hs ha' hb'
      (hff'.not_mem List.not_mem_nil hlt) _
      (fun w'' h hc'' => hQe e w'' h ((hc.mono fun _ h => absurd h List.not_mem_nil).trans hc''
        fun c hc hm => by
          rcases List.mem_cons.mp hm with h | h
          · exact h ▸ List.mem_singleton_self _
          · rcases hff' c h with h' | h'
            · cases h'
            · omega)) hQc
  have hsafe0 : CrashSafe (FileIn b.val.id nm (OpenSafe ps.toNat f.durable)) w :=
    (crashSafe_idle_iff hi hh.plain).mpr fun c hc => by
      rw [(cuts_of_log_nil hlog c).mp hc]; exact OpenSafe.refl _ _
  have hadj : adjCap (un cap) ps.toNat < 2 ^ 64 := by
    unfold adjCap; rw [← hpsN] at hcap; omega
  have hcapm : un (uz (adjCap (un cap) ps.toNat)) % ps.toNat = 0 := by
    rw [Commonware.Proofs.PagedTip.un_uz _ hadj]; exact adjCap_mod _ _ hpos
  have hcapp : ps.toNat ≤ un (uz (adjCap (un cap) ps.toNat)) := by
    rw [Commonware.Proofs.PagedTip.un_uz _ hadj]; unfold adjCap; omega
  have fin : ∀ (w3 : World) (f3 : File) (st : SyncState)
      (part : Option (IoBuf × ActiveChecksum × Bool)), Held b.val.id f3 nm w3 →
      SyncRel b.val.id f3 w3 st → (st = .Clean ∨ st = .Dirty) →
      f3.visible = openImage ps.toNat f.durable → (∀ c, Cuts f3 c → c = f3.visible) →
      w3.WeakCounter (OpenEnv.counter cr).id x → PartIn w3 (partScan ps.toNat f.durable) part →
      Buf.Bufs w3 (partHandles part) → Buf.FootFrom [] w w3 (partHandles part) → b.Alive w3 →
      Buf.CellsOut [] w w3 →
      wp (finish b cr ps (keptPages ps.toNat f.durable).toUInt64
        (uz (adjCap (un cap) ps.toNat)) st part)
        (openMPost w b nm cr f.durable x) w3 := by
    intro w3 f3 st part hh3 hrel3 hst hvis3 hcuts3 hid3 hpart3 hb3 hff3 ha3 hc3
    have hidle : w3.pending = [] := by
      rcases hst with h | h <;> subst h <;> cases hrel3 <;> assumption
    have hcpn : (openCp ps.toNat f.durable).toUInt64.toNat = openCp ps.toNat f.durable :=
      toNat_toUInt64 (by
        have h1 : openCp ps.toNat f.durable ≤ keptPages ps.toNat f.durable := Nat.sub_le _ _
        have h2 := keptPages_mul_le ps.toNat f.durable
        have h3 : keptPages ps.toNat f.durable ≤
            keptPages ps.toNat f.durable * (ps.toNat + 12) :=
          Nat.le_mul_of_pos_right _ (by omega)
        omega)
    refine wp_mono (finish_spec b cr ps f.durable (uz (adjCap (un cap) ps.toNat)) st hpos h16
      hmax hcapm hcapp hid3 hpart3 (hs := []) (by rw [List.append_nil]; exact hb3)) ?_ False.elim
      (fun _ => False.elim) False.elim
    rintro r w4 ⟨buffer, rfl, hinv, hcont, hoffs, hpsz, hid4, hr4, hc4, hff4⟩
    -- The count cell existed before the tip was built: it is kept and the tip does not reach it.
    have ha4 := alive_of_cellsOut ha3 hc4 (hff3.not_mem List.not_mem_nil hlt)
    have ho4 : b.strong.id ∉ Buf.foot w4 [.bufs buffer.«prefix», .mut buffer.tail] := by
      obtain ⟨n, l, hn, -⟩ := ha3
      exact hff4.not_mem List.not_mem_nil (lt_of_holds hn)
    have hh3' := held_rest hh3 hr4
    have hrel3' := syncRel_rest hrel3 hr4
    have hidle4 : w4.pending = [] := by rw [hr4.2.1]; exact hidle
    rw [hpsN] at hcont hoffs hpsz hvis3 hcpn hpos ⊢
    have hshape : Shape (Phase := Recovering) ⟨.mk, b, (openCp (WriterEnv.pageSizeOf cr).val.toNat
        f.durable).toUInt64, (partScan (WriterEnv.pageSizeOf cr).val.toNat f.durable).map (·.2.1),
        (partScan (WriterEnv.pageSizeOf cr).val.toNat f.durable).map (·.2.1), st,
        x, cr, buffer⟩ w4 :=
      ⟨hpos, hinv, hpsz, by rw [hoffs]; exact congrArg (· * _) hcpn.symm, fun h => h⟩
    exact ⟨⟨⟨rfl, rfl, hcpn, rfl, rfl, hcont, hshape, hst, hidle4, f3, hh3', hrel3', hvis3,
      hcuts3, Inv.of_durable hh3' hrel3' hcuts3 rfl hshape
        (by rw [hvis3]; exact vis_openImage hcpn rfl hcont) ha4 ho4⟩, rfl, hid4⟩,
      rfl, cellsOut_new hc3 hff3 hc4, footFrom_nil_trans hc3 hff4⟩
  have key : ∀ (w2 : World) (f2 : File) (st0 : SyncState) (inv : Bool)
      (part : Option (IoBuf × ActiveChecksum × Bool)), Held b.val.id f2 nm w2 →
      f2.log = [] → f2.durable = trimmed ps.toNat f.durable → SyncRel b.val.id f2 w2 st0 →
      (st0 = .Clean ∨ st0 = .Dirty) → w2.WeakCounter (OpenEnv.counter cr).id x →
      PartIn w2 (partScan ps.toNat f.durable) part → Buf.Bufs w2 (partHandles part) →
      Buf.FootFrom [] w w2 (partHandles part) → b.Alive w2 → Buf.CellsOut [] w w2 →
      wp (openTail b cr ps cap (part, (keptPages ps.toNat f.durable).toUInt64, inv) st0)
        (openMPost w b nm cr f.durable x) w2 := by
    intro w2 f2 st0 inv part hh2 hlog2 hdur2 hrel2 hst0 hid2 hpart2 hb2 hff2 ha2 hc2
    have hvis2 := visible_of_log_nil hlog2
    unfold openTail
    simp only []
    rw [adjusted_capacity_eq cap ps (by omega) (by omega) (by rw [hpsN]; exact hcap), pure_bind,
      wp_bind]
    split
    · rename_i _ buf a
      obtain ⟨xp, hxp, -⟩ := partIn_some hpart2
      -- The zeroing has effects on the blob only and drops only the chunk it makes, so it keeps
      -- the counter. A run does not see the cleanup of the await.
      rw [wp_zeroSlot_cleanup]
      refine PagedAlways.wp_of_always (PagedAlways.zeroSlot_always_of ps _ a hh2 hrel2
        (World.stable_weakCounter (fun _ h => PagedFoot.noWeak_of_ownBlob h) _ x)
        (fun fp => PagedAlways.weakCounter_staysStable fp _ x) hid2) ?_
      refine wp_zero ps hh2 hrel2 hlog2 hdur2 hxp hps12 hfit _
        (fun w' h => hQc w' h)
        (fun e s' w' hi' hf' hwf' h hks _ => ?_)
        (fun w' f' hh' hrel' hvis' hcuts' hcz hid3 => ?_)
      · rw [Post.bind_ok]
        have hk' := Buf.keeps_mono hks fun c hc => List.mem_range.mpr (Buf.foot_lt hb2 c hc)
        exact hfailP e w' _ hi' hf' hwf' h (alive_of_keeps_range ha2 hks)
          (Buf.frame hb2 hk').1 (footFrom_of_foot hff2 (Buf.foot_keeps hb2 hk'))
          (hc2.trans (cellsOut_of_keepsRange hks) fun _ _ h => h)
      · rw [Post.bind_ok]
        have hk' := Buf.keeps_mono hcz fun c hc => List.mem_range.mpr (Buf.foot_lt hb2 c hc)
        have hfr := Buf.frame hb2 hk'
        refine fin w' f' .Clean _ hh' hrel' (Or.inl rfl) hvis' hcuts' hid3 ?_ hfr.1
          (footFrom_of_foot hff2 (Buf.foot_keeps hb2 hk'))
          (alive_of_keeps_range ha2 hcz) (hc2.trans (cellsOut_of_keepsRange hcz) fun _ _ h => h)
        obtain ⟨xq, hxq, hv⟩ := partIn_some hpart2
        rw [hxq]
        exact ⟨(hfr.2 _ (List.mem_singleton_self _)).trans hv, rfl, rfl⟩
    · rename_i hne
      rw [wp_pure, Post.bind_ok]
      refine fin w2 f2 st0 _ hh2 hrel2 hst0 ?_ (fun c hc => ?_) hid2 hpart2 hb2 hff2 ha2 hc2
      · rw [hvis2, hdur2, openImage_same (fun x a h => ?_)]
        cases part with
        | none => rw [h] at hpart2; exact hpart2.elim
        | some z =>
          obtain ⟨buf, a', i'⟩ := z
          rw [h] at hpart2
          obtain ⟨-, -, hi'⟩ := hpart2
          exact hne buf a' (by rw [hi'])
      · rw [(cuts_of_log_nil hlog2 c).mp hc, hvis2]
  unfold openM
  rw [← hpsdef, wp_withDrop_bind, wp_bind]
  -- The scan reads the blob only and drops only the pages it reads, so it keeps the counter.
  refine PagedAlways.wp_of_always (PagedAlways.read_last_valid_page_always_of hi hh.fresh
    hh.plain.handle size ps hps12
    (World.stable_weakCounter (fun _ h => PagedFoot.noWeak_of_readOwn h) _ x)
    (fun fp => PagedAlways.weakCounter_staysStable fp _ x) hid) ?_
  refine wp_readLast hi hh.fresh hh.plain.handle size ps hps12 (Buf.bufs_nil w) _
    (fun w' h => hQc w' (h.crashSafe hsafe0)) (fun e w' hro _ => ?_)
    (fun o w1 hro hin hff1 hid1 => ?_)
  · rw [Post.bind_ok]
    exact hfail e w' hro.idle hro.fresh (by rw [hro.disk]; exact hh.wf)
      ((hro.noNew hi).crashSafe hsafe0) (alive_of_keeps_range ha hro.keeps)
      (cellsOut_of_keepsRange hro.keeps)
  · have hh1 : Held b.val.id f nm w1 :=
      ⟨hro.fresh, by rw [hro.disk]; exact hh.wf, by rw [hro.disk]; exact hh.plain⟩
    have ha1 := alive_of_keeps_range ha hro.keeps
    have hc1 : Buf.CellsOut [] w w1 := cellsOut_of_keepsRange hro.keeps
    obtain ⟨part, pages, inv0⟩ := o
    obtain ⟨hn2, hpart1, hb1⟩ := hin
    rw [hvis0, hsize] at hn2 hpart1
    rw [scanOut_part] at hpart1
    have hn2' : (pages, inv0) = ((keptPages ps.toNat f.durable).toUInt64,
        decide (keptPages ps.toNat f.durable * (ps.toNat + 12) ≠ f.durable.size)) := hn2
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj hn2'
    rw [List.append_nil] at hb1
    rw [Post.bind_ok]
    simp only []
    by_cases hinv : keptPages ps.toNat f.durable * (ps.toNat + 12) = f.durable.size
    · simp only [hinv, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ite_false,
        pure_bind]
      exact key w1 f .Dirty false part hh1 hlog (trimmed_self hinv).symm (.dirty hro.idle)
        (Or.inr rfl) hid1 hpart1 hb1 hff1 ha1 hc1
    · simp only [hinv, ne_eq, not_false_eq_true, decide_true, ite_true]
      -- The trim resizes and syncs the blob only, so it keeps the counter. A run does not see
      -- the cleanup of its awaits.
      rw [wp_bind, wp_trim_cleanup]
      refine World.wp_weakCounter (fun _ h => PagedFoot.noWeak_of_ownBlob h)
        (PagedFootOps.within_trim M.forall_within_nil ps _) hid1 ?_
      refine wp_trim hro.idle hh1 hlog ps hps12 hfit _
        (fun w' h => hQc w' (CrashSafe.file_mono (fun c hc => Or.inl hc) h))
        (fun e w' hi' hf' hwf' h hc' _ => ?_) (fun w2 f2 hi2 hh2 hlog2 hdur2 hc2 hid2 => ?_)
      · rw [Post.bind_ok]
        exact hfailP e w' part hi' hf' hwf' (CrashSafe.file_mono (fun c hc => Or.inl hc) h)
          (alive_of_cells ha1 hc') (Buf.frame hb1 (Buf.keeps_of_cells (w' := w') hc')).1
          (footFrom_of_foot hff1 (Buf.foot_of_cells hc'))
          (hc1.trans (Buf.CellsOut.of_cells hc') fun _ _ h => h)
      · rw [Post.bind_ok]
        have hfr := Buf.frame hb1 (Buf.keeps_of_cells (w' := w2) hc2)
        refine key w2 f2 .Clean true part hh2 hlog2 hdur2 (.clean hi2 (by simp [hlog2]))
          (Or.inl rfl) hid2 ?_ hfr.1 (footFrom_of_foot hff1 (Buf.foot_of_cells hc2))
          (alive_of_cells ha1 hc2)
          (hc1.trans (Buf.CellsOut.of_cells hc2) fun _ _ h => h)
        cases part with
        | none =>
          revert hpart1
          cases partScan ps.toNat f.durable <;> exact id
        | some z =>
          obtain ⟨buf, a', i'⟩ := z
          obtain ⟨xp, hxp, hv⟩ := partIn_some hpart1
          rw [hxp]
          exact ⟨(hfr.2 _ (List.mem_singleton_self _)).trans hv, rfl, rfl⟩

/--
`Recovery::open` on the model blob returns a writer whose view of the blob is `openImage c0`,
durable, or fails and leaves the blob with bytes `OpenSafe` allows. It ends and never panics.

Premises, each named.
- `hi`, `hh`, `hlog`: idle world, plain handle of a fresh well formed world, empty log: the
  bytes `c0 = f.durable` are durable. This is the documented "the existing tail must be
  durable". Other tasks with pending requests are not covered.
- `hsize`: `original_blob_size` is the length of the blob.
- `hps0`: the page size of the cache is not zero, as every `NonZeroU16` is (`NonZero.ne`).
- `hcap`: the capacity rounded up to whole pages fits a `usize`.
- `hfit`: the blob is inside the file limit of the storage model.
- `hid`: given a page cache whose id counter is a weak counter that holds `x`: a location of
  the weak memory that only read-modify-writes wrote since its creation, whose last value is
  `x` (`World.WeakCounter`): a premise about the starting world, which the cache
  `CacheRef::new` returns meets with `x = 0` (`PagedNewCache.wp_cacheRef_new`).
  Any `x`.
- `hdrop`: the destructor of the blob handle is `BlobDropSafe` (`Blob.close` is).

Outcomes.
- Ok: the writer is `Opened`. A read sees `openImage c0`, which is also the only crash
  content. The fields are those of the scan, the id is `x`, and the counter holds the
  successor of `x`. The writer holds the blob in the counted `Arc` that `open` made, whose
  count holds a reference outside the tip's footprint. The writer invariant holds for the
  ghost of the visible file (`Opened.inv`), whatever the pages below the last valid page hold.
- Err: every crash state holds the blob under its name with bytes that `OpenSafe` allows:
  `c0` with part of its invalid tail cut off, or the kept pages with any subset of the six
  zero bytes on the slot of the partial last page that is not inert.
- Panic: never.
- Crash: as Err.
- Divergence: never. The loop of `read_last_valid_page` has a variant, and the drop of the
  `Arc` on an error path, whose release from 1 runs the destructor of the blob handle, ends
  by `hdrop`.
- Ok and Err: no cell of the start changed. Ok: the count cell of the writer's `Arc` is new
  and its tip reaches new cells only (`openCells`).

Not covered: the validity of the pages below the last valid page, which `open` does not
read. `AllFull` after `open` is `PrefixFull` of `c0` (`Opened.allFull_iff`), and the forward
scan derives it (`PagedScan.open_scan_truncate`).
-/
theorem open_cells_spec
    [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {w : World}
    {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = []) (hh : Held b.id f nm w)
    (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size) (cap : Usize)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wp (Writer_Recovering.«open».closure_0 b size cap cr)
      { ok := fun r w' => (openPost b nm cr f.durable x).ok r w' ∧ openCells w r w'
        panic := False
        crash := (openPost b nm cr f.durable x).crash
        div := False } w := by
  rw [open_eq, wp_onDrop, wp_bind, Std.Arc.wp_new, Post.bind_ok]
  -- `Arc::new` adds the count cell: no fact about storage or the weak memory changes.
  have hh0 : Held b.id f nm (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩) :=
    ⟨⟨hh.fresh.done, hh.fresh.pending⟩, hh.wf, hh.plain⟩
  have hc0 : Buf.CellsOut [] w (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩) :=
    ⟨by simp, fun c hc _ => by simp [List.getElem?_append_left hc]⟩
  refine wp_mono (openM_spec (w := w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩)
    (b := ⟨b, ⟨w.cells.length⟩⟩) hdrop (by simpa using hi) hh0 hlog size hsize cap cr hps0 hcap
    hfit (hid.congr rfl rfl) (Std.Arc.alive_new b w)) ?_ id (fun _ h => h) id
  rintro r w' ⟨hpost, hcells⟩
  refine ⟨hpost, ?_⟩
  cases r with
  | Ok s =>
    obtain ⟨hbl, hc, hff⟩ := hcells
    exact ⟨hc0.trans hc fun _ _ h => h, by rw [hbl]; exact Nat.le_refl _,
      footFrom_nil_trans hc0 hff⟩
  | Err e =>
    exact hc0.trans hcells fun c hc hm => absurd hc (by
      rw [List.mem_singleton.mp hm]; exact Nat.lt_irrefl _)

/-- `Recovery::open` makes the `Arc` of the blob it opens: on Ok the count cell of the writer's
`Arc` holds one reference, the writer's own. Premises as `open_cells_spec`. Crash: as
`openPost`. Panic, divergence: never. -/
theorem open_count_spec
    [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {w : World}
    {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = []) (hh : Held b.id f nm w)
    (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size) (cap : Usize)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wp (Writer_Recovering.«open».closure_0 b size cap cr)
      { ok := fun r w' => ∀ s, r = .Ok s → w'.Holds s.blob.strong.id (⟨1⟩ : Usize) .free
        panic := False
        crash := (openPost b nm cr f.durable x).crash
        div := False } w := by
  rw [open_eq, wp_onDrop, wp_bind, Std.Arc.wp_new, Post.bind_ok]
  have hh0 : Held b.id f nm (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩) :=
    ⟨⟨hh.fresh.done, hh.fresh.pending⟩, hh.wf, hh.plain⟩
  refine wp_mono (openM_spec (w := w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩)
    (b := ⟨b, ⟨w.cells.length⟩⟩) hdrop (by simpa using hi) hh0 hlog size hsize cap cr hps0 hcap
    hfit (hid.congr rfl rfl) (Std.Arc.alive_new b w)) ?_ id (fun _ h => h) id
  rintro r w' ⟨-, hcells⟩ s rfl
  obtain ⟨hbl, hc, -⟩ := hcells
  rw [hbl]
  have h1 : (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩).cells[w.cells.length]? =
      some ⟨Cell.enc (⟨1⟩ : Usize), .free⟩ := by
    simp [World.addCell]
  exact hc.slot (fun h => nomatch h) h1

/-- `Recovery::open` on the model blob meets `openPost` (`open_cells_spec` without the
cells). -/
theorem open_spec
    [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {w : World}
    {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = []) (hh : Held b.id f nm w)
    (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size) (cap : Usize)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wp (Writer_Recovering.«open».closure_0 b size cap cr) (openPost b nm cr f.durable x) w :=
  wp_mono (open_cells_spec hdrop hi hh hlog size hsize cap cr hps0 hcap hfit hid)
    (fun _ _ h => h.1) id (fun _ h => h) id

end Commonware.Proofs.PagedOpen
