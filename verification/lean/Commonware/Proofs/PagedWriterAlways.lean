import Commonware.Proofs.PagedWriterPath
import Commonware.Proofs.Glue.CrashRunExample
import Commonware.Proofs.PagedWriterFootOpsShrink
import Commonware.Proofs.PagedBufsAlways

/-!
# Every visited world of `flush_internal`, `sync` and `start_sync`

The `wp` theorems of the writer speak about the outcome: Ok, Err and the crash world at a
wait. This file proves the prefix closed form next to them: in every world the run passes
through, with every fuel, every crash state satisfies the disk invariant of the crash clause
(`M.Always (SafeAt I)`, Runtime/Visited.lean).

```text
 flush_internal (tip of less than one page):
   w --await stored sync--> w1 --drain, partial, page handle--> w4 --issue write--> w5 ...
   the buffer calls between w1 and w4 issue nothing, so they keep the safety of w1.
   debt: the world right after the issue of the write. ready_always_write pays it from the
   crash content of a torn page write (Laws.writeAt_always), which Dur of the ghost covers.
 sync:        flush_internal, then SyncState::sync or the drop of the writer: no new debt
 start_sync:  flush_internal, then SyncState::start_sync or the drop: no new debt
```

The invariant is the one of `crashOk s g`: the blob is linked under its name and its bytes
satisfy `Dur` of the starting ghost or of the visible file at the start.

The walks (`flush_always_gen`, `start_sync_always_gen`) hold for every world predicate that code
issuing nothing keeps and that changes of buffer cells keep. `SafeAt I` is one of them, and so is
the frame of a partition whose fence leaves the blob outside (`PagedFrameAlways`).

The destructor of the blob handle is a class instance. `BlobDropAlways` names what the
proofs need of it for every visited world. `Blob.close` meets it (`blobDropAlways_close`).
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedJournal
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Proofs.PagedImage (pageImage pageImage_size)

/-! ## Helpers -/

section helpers

variable {α : Type} {w : World} {id : Nat} {nm : BlobName} {P Q : Bytes → Prop}

/-- A weaker property of the file bytes is safe where a stronger one is. -/
theorem safeAt_file_mono (h : ∀ c, P c → Q c) (hs : SafeAt (FileIn id nm P) w) :
    SafeAt (FileIn id nm Q) w :=
  hs.mono fun _ hd => hd.mono h

/-- `safeAt_file_mono` in every visited world. -/
theorem always_file_mono {m : M α} (hm : m.Always (SafeAt (FileIn id nm P)) w)
    (h : ∀ c, P c → Q c) : m.Always (SafeAt (FileIn id nm Q)) w :=
  hm.mono fun _ hs => safeAt_file_mono h hs

/-- The disk invariant of `crashOk s g`. -/
def okI {Phase : Type} (s : Writer Blob Phase) (g : Ghost) : Disk → Prop :=
  FileIn s.blob.val.id g.nm fun c => Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c

theorem crashOk_iff {Phase : Type} {s : Writer Blob Phase} {g : Ghost} {w : World} :
    crashOk s g w ↔ CrashSafe (okI s g) w := Iff.rfl

/-- A world that satisfies the invariant of the writer is safe for `okI`. -/
theorem safeAt_of_inv {Phase : Type} {s : Writer Blob Phase} {g : Ghost} (h : Inv s w g) :
    SafeAt (okI s g) w :=
  safeAt_of_rel h.held h.rel fun c hc => Or.inl (h.dur c hc)

end helpers

/-! ## The destructor of the blob handle -/

/--
What the proofs need of the destructor of the blob handle for every visited world: from a
safe world, every world its run passes through is safe for the same invariant.
-/
def BlobDropAlways [core.marker.Destruct Blob] : Prop :=
  ∀ (b : Blob) (w : World) (I : Disk → Prop), SafeAt I w →
    (core.mem.drop_glue b).Always (SafeAt I) w

/-- `Blob.close`, the drop of the last handle of an open, meets `BlobDropAlways`. -/
theorem blobDropAlways_close : @BlobDropAlways ⟨Blob.close⟩ :=
  fun b _ _ hs => Blob.always_close b hs

/-- The drop of a counted `Arc` of a blob handle: one reference less, a step on the count cell
that issues nothing, and the destructor of the blob handle at the release of the last
reference. A count of 0 is undefined behaviour, which visits no world. For any `V` that code
issuing nothing keeps and that the destructor of the blob handle keeps. -/
theorem arc_drop_always_gen [core.marker.Destruct Blob] {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (a : Std.Arc Blob) (hdropV : ∀ w', V w' → (core.mem.drop_glue a.val).Always V w')
    {w : World} (hs : V w) : (core.mem.drop_glue a).Always V w := by
  rw [Std.Arc.drop_glue_eq]
  have hrel : (Std.Count.release a.strong).NoIssue := by
    unfold Std.Count.release Sync.Atomic.fetch_sub Sync.decode
    refine ((M.noIssue_cell _).bind fun v => ?_).bind fun old =>
      M.noIssue_ite (fun _ => M.noIssue_ub) fun _ => M.noIssue_pure _
    split
    · split
      · exact M.noIssue_pure _
      · exact M.noIssue_panic
    · exact M.noIssue_panic
  refine M.always_bind.mpr ⟨hq _ _ hrel hs, fun b w₁ hr => ?_⟩
  have hs₁ : V w₁ := (hq _ _ hrel hs).result_ok hr
  cases b
  · simp only [Bool.false_eq_true, ite_false, M.always_pure]
    exact hs₁
  · simp only [ite_true]
    exact hdropV w₁ hs₁

/-- `arc_drop_always_gen` for crash safety. -/
theorem arc_drop_always [core.marker.Destruct Blob] (hdropA : BlobDropAlways) (a : Std.Arc Blob)
    {I : Disk → Prop} {w : World} (hs : SafeAt I w) :
    (core.mem.drop_glue a).Always (SafeAt I) w :=
  arc_drop_always_gen (fun _ _ h hs => h.always hs) a (fun w' h => hdropA a.val w' I h) hs

/-- The drop of a writer: the drop of the counted `Arc` of its blob handle
(`arc_drop_always`), then the drop of its tip buffer, which works on buffer memory only and so
keeps crash safety. The cache reference drops nothing. -/
theorem drop_writer_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [core.marker.Destruct Blob] (hdropA : BlobDropAlways) {Phase : Type}
    (x : Writer Blob Phase) {I : Disk → Prop} {w : World} (hs : SafeAt I w) :
    (core.mem.drop_glue x).Always (SafeAt I) w := by
  rw [PagedInv.drop_writer_eq]
  refine M.always_dropParts (fun c hc w₁ hs₁ => ?_) hs
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact arc_drop_always hdropA x.blob hs₁
  · exact Buf.always_of_within (PagedTip.Laws.within_drop _) (Buf.safeAt_cellBlind I) hs₁

/--
The drop of a writer whose tip is valid next to the handles `hs`: every world it passes through
keeps every world predicate `V` that holds at the start, that code issuing nothing keeps
(`hq`), that changes of buffer cells keep (`hkst`) and that the destructor of the blob handle
keeps (`hdropV`). The drop of the counted `Arc` of the
blob handle changes the count cell only, or runs the destructor of the blob handle, which
`BlobDropSafe` says changes no cell and does not panic in an idle world. The drop of the tip
then changes only the cells of the tip. The form of `drop_writer_always` for one world.

Premises: `hdrop` (`Blob.close` meets it), an idle fresh well formed start, the count cell
holds a reference, the tip and `hs` are valid together and do not reach the count cell, and
`V` at the start. Outcomes: the claim covers every visited world of every outcome (ok,
panic, crash, divergence).
-/
theorem drop_writer_always_gen [core.marker.Destruct Blob] {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V) (hdrop : BlobDropSafe) {Phase : Type}
    (x : Writer Blob Phase) (hdropV : ∀ w', V w' → (core.mem.drop_glue x.blob.val).Always V w')
    {w : World} {hs : List Buf.Handle} (hi : w.pending = []) (hf : w.Fresh)
    (hwf : w.disk.WellFormed) (ha : x.blob.Alive w) (hb : Buf.Bufs w (handles x ++ hs))
    (hout : x.blob.strong.id ∉ Buf.foot w (handles x ++ hs)) (hsafe : V w) :
    (core.mem.drop_glue x).Always V w := by
  rw [drop_writer_eq]
  have hset : ∀ s : CellSlot,
      Buf.CellsOut [x.blob.strong.id] w (w.setCell x.blob.strong.id s) :=
    fun s => ⟨by simp [World.setCell], fun _ _ hj =>
      List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩
  -- The drop of the `Arc` changes the count cell only and does not panic.
  have hwA : wp (core.mem.drop_glue x.blob)
      { ok := fun _ w₁ => Buf.CellsOut [x.blob.strong.id] w w₁, panic := False,
        crash := fun _ => True, div := True } w := by
    rw [Std.Arc.drop_glue_eq]
    refine Std.Arc.wp_drop_alive x.blob ha _ (fun n l _ _ => ?_) (fun n l _ _ => hset _)
    exact wp_mono (hdrop x.blob.val _ (fun _ => True) (by simpa using hi)
      (ArcBlob.fresh_setCell hf _ _) (by simpa using hwf) (fun _ _ => trivial))
      (fun _ w' h => (hset _).trans (Buf.CellsOut.of_cells (fp := []) h.2) fun _ _ hm => by
        cases hm) False.elim (fun _ _ => trivial) False.elim
  have hA := arc_drop_always_gen hq x.blob hdropV hsafe
  refine M.always_dropParts_cons hA (PagedTip.Laws.result_ne_panic_of_wp hwA id)
    fun w₁ hr => ?_
  -- The tip is dropped in a world that differs from `w` in the count cell only.
  have hc₁ := wp_ok_of_result hwA hr
  have hk : Buf.Keeps (Buf.foot w (handles x ++ hs)) w w₁ :=
    ⟨hc₁.1, fun c hc => hc₁.2 c (Buf.foot_lt hb c hc) fun hm => by
      rw [List.mem_singleton] at hm; exact hout (hm ▸ hc)⟩
  have hb₁ : Buf.Bufs w₁ (.bufs x.buffer.«prefix» :: .mut x.buffer.tail :: hs) :=
    (Buf.frame hb hk).1
  rw [M.dropParts_single]
  exact (PagedTip.Laws.drop_always hb₁).erase.mono fun w₂ h₂ => hkst _ _ _ h₂ (hA.result_ok hr)

/-- `drop_writer_always_gen` for crash safety, with `hdropA` (`BlobDropAlways`). -/
theorem drop_writer_always_bufs [core.marker.Destruct Blob] (hdropA : BlobDropAlways)
    (hdrop : BlobDropSafe) {Phase : Type} (x : Writer Blob Phase) {I : Disk → Prop} {w : World}
    {hs : List Buf.Handle} (hi : w.pending = []) (hf : w.Fresh) (ha : x.blob.Alive w)
    (hb : Buf.Bufs w (handles x ++ hs))
    (hout : x.blob.strong.id ∉ Buf.foot w (handles x ++ hs)) (hsafe : SafeAt I w) :
    (core.mem.drop_glue x).Always (SafeAt I) w :=
  drop_writer_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I)
    hdrop x (fun w' h => hdropA x.blob.val w' I h) hi hf hsafe.tame.disk ha hb hout hsafe

/-! ## The write of the partial page -/

section flush

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/--
In every world the write of the partial page passes through, a crash leaves the blob linked
under its name with a crash content of the file at the start with any subset of the page image
landed at page `current_page`. Premises: `Ready`, the page handle `io` is valid with the
handles `hs` and shows the page image of the buffered bytes.
-/
theorem ready_torn_write
    (h : Ready s w g) (sync : Bool) {io : IoBufs} {hs : List Buf.Handle}
    (hio : Buf.Bufs w (.bufs io :: hs))
    (hv : Buf.view w (.bufs io) = some (imgOf s (tipOf w s) s.durable_page_state)) :
    (writeAt s.sync_state s.blob (offOf s) io (optOf sync)).Always
      (SafeAt (FileIn s.blob.val.id g.nm
        (Torn g.f (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state)))) w := by
  have hoff : (offOf s).toNat = cpOf s * (psOf s + 12) := offOf_toNat s h.fits.off_lt
  have himg := h.img_size s.durable_page_state
  have hin := h.in_file
  have hw := PagedSync.Laws.writeAt_always_bufs
    (bytes := imgOf s (tipOf w s) s.durable_page_state) (nm := g.nm) (hs := hs) h.inv.held
    h.inv.rel io (fun w₁ h1 => ?_)
    (fun w₁ _ I hs₁ => by show (pure io : M IoBufs).Always _ w₁; exact M.always_pure.mpr hs₁)
    (fun w₁ h1 I hs₁ => (Buf.drop_bufs_always io (Buf.frame hio (Buf.keeps_of_cells h1)).1).mono
      fun _ hst => Buf.safeAt_staysStable _ I _ _ hst hs₁)
    (by rw [himg]; omega) (offOf s) (by rw [hoff, himg]; exact hin) (optOf sync)
  · rw [hoff] at hw
    exact hw
  · -- The conversion into `IoBufs` is the identity.
    show wp (pure io) _ w₁
    rw [wp_pure]
    obtain ⟨hb₁, hu₁⟩ := Buf.frame hio (Buf.keeps_of_cells h1)
    exact ⟨hb₁, by rw [hu₁ _ (by simp), hv], PagedTip.Laws.Rest.refl w₁⟩

/--
In every world the write of the partial page passes through, a crash leaves the blob linked
under its name with bytes that satisfy `Dur` of the ghost. Premises: as `ready_torn_write`.
-/
theorem ready_always_write
    (h : Ready s w g) (sync : Bool) {io : IoBufs} {hs : List Buf.Handle}
    (hio : Buf.Bufs w (.bufs io :: hs))
    (hv : Buf.view w (.bufs io) = some (imgOf s (tipOf w s) s.durable_page_state)) :
    (writeAt s.sync_state s.blob (offOf s) io (optOf sync)).Always
      (SafeAt (FileIn s.blob.val.id g.nm (Dur (psOf s) g))) w :=
  always_file_mono (ready_torn_write h sync hio hv) fun _ hc => h.dur_torn hc

/-- `drain_full_pages` with less than one page buffered issues no storage request. -/
theorem drain_small_noIssue {b : tip.Buffer} (hps : un b.page_size ≠ 0)
    (hlt : un b.len < un b.page_size) : (tip.Buffer.drain_full_pages b).NoIssue := by
  have hne : (b.page_size == (0 : Usize)) = false := by
    rw [PagedTip.ubeq, PagedTip.un_zero]
    exact decide_eq_false hps
  have hdiv : Usize.div b.len b.page_size = pure (0 : Usize) := by
    rw [PagedTip.udiv _ _ hps, Nat.div_eq_of_lt hlt]
    rfl
  have hmul : Usize.mul (0 : Usize) b.page_size = pure (0 : Usize) := by
    rw [PagedTip.umul _ _ (by rw [PagedTip.un_zero, Nat.zero_mul]; decide), PagedTip.un_zero,
      Nat.zero_mul]
    rfl
  unfold tip.Buffer.drain_full_pages
  simp only [hne, massert, Bool.not_false, ite_true, pure_bind, hdiv, hmul, beq_self_eq_true]
  exact Buf.bufs_default_noIssue.bind fun _ => M.noIssue_pure _

/-- `Buffer::partial` issues no storage request. -/
theorem partial_noIssue (b : tip.Buffer) : (tip.Buffer.«partial» b).NoIssue :=
  Buf.noIssue_of_within (by unfold tip.Buffer.«partial»; wauto)

set_option maxHeartbeats 1000000 in
/--
Every world `to_physical_pages` passes through for a partial page and no full page satisfies
every `V` that holds at its start, that code issuing nothing keeps (`hq`) and that changes of
buffer cells keep (`hkst`): on this path it issues no storage request. Premises: the list of
full pages `fp` is valid with the handles `hs` and shows no byte, the partial page is shorter
than a page, and `V` holds at the start.
-/
theorem to_physical_pages_partial_always
    {B : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Buf.Handle} {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V) (self : Writer B Phase) (fp : IoBufs)
    (partial_page : Array U8) (flushed durable : Option ActiveChecksum)
    (hfp : Buf.Bufs w (.bufs fp :: hs)) (hv : Buf.view w (.bufs fp) = some #[])
    (hlt : partial_page.size < (WriterEnv.pageSizeOf self.cache_ref).val.toNat)
    (hsafe : V w) :
    (Writer.to_physical_pages self fp partial_page true flushed durable).Always V w := by
  generalize hx : (WriterEnv.pageSizeOf self.cache_ref).val = x at hlt ⊢
  have hx16 := x.toNat_lt
  have hps : RInt.toInt (⟨x.toUInt64⟩ : Usize) = (x.toNat : Int) := rfl
  have hadd : Usize.add ⟨x.toUInt64⟩ (U64.toUsize 12) = pure ⟨(x.toNat + 12).toUInt64⟩ :=
    usize_add_eq _ _ _ (by rw [toInt_usize_ofNat _ (by omega), hps]; rfl)
  have hne : ((⟨x.toUInt64⟩ : Usize) == 0) = false := by
    apply beq_eq_false_iff_ne.mpr
    intro h0
    have := congrArg RInt.toInt h0
    rw [hps] at this
    have h00 : RInt.toInt (0 : Usize) = 0 := rfl
    omega
  have hdiv : Usize.div (⟨(0 : Nat).toUInt64⟩ : Usize) ⟨x.toUInt64⟩ = pure 0 :=
    usize_div_eq _ _ _ (by rw [hps]; omega) (by
      show (0 : Int) = Int.tdiv ((0 : Nat).toUInt64.toNat : Int) _
      simp)
  have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
  unfold Writer.to_physical_pages
  simp only [WriterEnv.page_size, widen_usize_eq, pure_bind, hx, hadd]
  -- The length of the full pages, read in memory, is zero: no page loop.
  refine M.always_bind_of_wp (hq _ _ (Buf.bufs_len_noIssue fp) hsafe) (Buf.bufs_len hfp) ?_
  rintro n w₀ ⟨hw, a, ha, hna⟩
  subst w₀
  rw [hv, Option.some.injEq] at ha
  subst ha
  rw [hna (by simp)]
  simp only [Array.size_empty, hne, massert, Bool.not_false, ite_true, pure_bind, hdiv, hgt0,
    Bool.false_eq_true, ite_false, core.slice.Slice.len, partial_page_dirty_eq,
    commonware_cryptography.crc32.Crc32.checksum_eq, build_crc_record_eq, to_bytes_recordOf,
    Commonware.LawProof.put_slice_lent _ _ [_, _], Commonware.LawProof.put_bytes_lent _ _ _ [_, _],
    List.map_cons, List.map_nil, M.unwinding_pure, bind_assoc]
  -- The rest allocates, fills and appends the page: buffer calls on new handles only. Each call
  -- fits its buffer, so none panics and the drops lent to it never run.
  have hsz : partial_page.size < 2 ^ 64 := by omega
  have hlen : RInt.toInt (core.slice.raw_len partial_page) = (partial_page.size : Int) :=
    toInt_usize_ofNat _ hsz
  have hsub : Usize.sub ⟨x.toUInt64⟩ (core.slice.raw_len partial_page) =
      pure ⟨(x.toNat - partial_page.size).toUInt64⟩ :=
    usize_sub_eq _ _ _ (by rw [toInt_usize_ofNat _ (by omega), hps, hlen]; omega)
  have hgt : Usize.gt ⟨(x.toNat - partial_page.size).toUInt64⟩ 0 = true := by
    have h0 : RInt.toInt (0 : Usize) = 0 := rfl
    simp only [Usize.gt, RInt.gt,
      toInt_usize_ofNat _ (show x.toNat - partial_page.size < 2 ^ 64 by omega), h0]
    simp
    omega
  have hn : (⟨(x.toNat + 12).toUInt64⟩ : Usize).val.toNat = x.toNat + 12 :=
    Commonware.Proofs.PagedRead.toNat_toUInt64 (by omega)
  have hz : (⟨(x.toNat - partial_page.size).toUInt64⟩ : Usize).val.toNat =
      x.toNat - partial_page.size :=
    Commonware.Proofs.PagedRead.toNat_toUInt64 (by omega)
  have hst : ∀ {fp : List Nat} {w₁ w₂ : World}, V w₁ → Buf.Stays fp w₁ w₂ → V w₂ :=
    fun h1 h2 => hkst _ _ _ h2 h1
  refine always_bind_safe (hq _ _ (Buf.noIssue_of_within Buf.bufs_default_within) hsafe)
    (Buf.bufs_default hfp) ?_
  rintro wb w₁ hs₁ ⟨hb₁, -, -, -⟩
  split
  · simp only [beq_self_eq_true, ite_true, pure_bind, hsub, hgt, M.unwinding_pure]
    -- The padded page: a new allocation of one physical page, then its bytes.
    refine always_bind_safe_unw (hq _ _ (Buf.noIssue_of_within (Buf.with_capacity_within _)) hs₁)
      (Buf.with_capacity _ hb₁) (by show ¬ ¬ _; rw [hn]; omega) ?_
    rintro p w₂ hs₂ ⟨hb₂, hl₂, hc₂, -⟩
    rw [hn] at hc₂
    refine always_bind_safe_unw (hq _ _ (Buf.noIssue_of_within (Buf.put_within _ _)) hs₂)
      (Buf.put_slice partial_page hb₂ (by omega)) (by show ¬ _ < _; omega) ?_
    rintro ⟨⟨⟩, p₁⟩ w₃ hs₃ ⟨hb₃, -, hl₃, hc₃, -⟩
    dsimp only at hl₃ hc₃
    refine always_bind_safe_unw (hq _ _ (Buf.noIssue_of_within (Buf.put_bytes_within _ _ _))
      hs₃)
      (Buf.put_bytes 0 _ hb₃) (by show ¬ _ < _; dsimp only; rw [hz]; omega) ?_
    rintro ⟨⟨⟩, p₂⟩ w₄ hs₄ ⟨hb₄, -, hl₄, hc₄, -⟩
    dsimp only at hl₄ hc₄
    rw [hz] at hl₄
    refine always_bind_safe_unw (hq _ _ (Buf.noIssue_of_within (Buf.put_within _ _)) hs₄)
      (Buf.put_slice _ hb₄ (by rw [PagedImage.recordImage_size]; omega))
      (by show ¬ _ < _; dsimp only; rw [PagedImage.recordImage_size]; omega) ?_
    rintro ⟨⟨⟩, p₃⟩ w₅ hs₅ ⟨hb₅, -⟩
    -- The page is frozen and appended to the write buffer: both drop only handles of the run.
    refine always_bind_safe_unw ((Buf.freeze_always _ hb₅).mono fun _ h => hst hs₅ h)
      (Buf.freeze hb₅) id ?_
    rintro y w₆ hs₆ ⟨hb₆, -⟩
    refine always_bind_safe ((LawProof.append_always (PagedTip.Laws.bufs_swap hb₆)).mono
      fun _ h => hst hs₆ h) (Buf.append (PagedTip.Laws.bufs_swap hb₆)) ?_
    rintro r w₇ hs₇ -
    exact M.always_pure.mpr hs₇
  · exact M.always_pure.mpr hs₁

/--
The walk of `flush_internal` with less than one page buffered, for any world predicate `V`
that code issuing nothing keeps (`hq`) and that changes of buffer cells keep (`hkst`): every
world it passes through satisfies `V` when the start does and the write of the partial page
keeps it. The write is the only request of the walk.

Premises: `Inv s w g`, `SmallTip s`, `Fits s`, `V w`, and `hwrite`: from every ready state the
wait for a stored sync leads to (`ready_after_wait`), in a world that satisfies `V`, on a blob whose
crash contents are crash contents of the start, the write keeps `V` in every world it passes
through.
-/
theorem flush_always_gen
    {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V) (hinv : Inv s w g) (hsm : SmallTip s) (hfit : Fits s)
    (wpp sync : Bool) {lent : List (Writer Blob Phase → M Unit)} (hs : V w)
    (hwrite : ∀ (g1 : Ghost) (w₅ : World) (io : IoBufs) (hs' : List Buf.Handle), V w₅ →
      Ready (waitedW s) w₅ g1 → g1.nm = g.nm → Settled g.f g1.f →
      (∀ c, Dur (psOf s) g1 c → Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) →
      Buf.Bufs w₅ (.bufs io :: hs') →
      Buf.view w₅ (.bufs io) =
        some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) →
      (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
        (optOf sync)).Always V w₅) :
    (Writer.flush_internal.closure_0 s wpp sync lent).Always V w := by
  have hsh := hinv.shape
  have hlt := hsm.len_lt hsh
  have hb : Buf.Bufs w (handles s ++ []) := hsh.tip.bufs
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, has_flush_work_eq s wpp hsh.ps_pos, pure_bind,
    M.unwinding_pure]
  cases hw : workB s wpp with
  | false =>
    simp only [Bool.false_eq_true, ite_false]
    exact M.always_pure.mpr hs
  | true =>
    rw [workB_small hsh hsm, Bool.and_eq_true] at hw
    obtain ⟨rfl, hd⟩ := hw
    obtain ⟨hpos, hdirty⟩ := dirtyB_small hsh hd
    simp only [ite_true, SyncState.wait_for_pending, pure_bind, wait_for_pending_eq,
      Future.await, M.unwinding_pure]
    refine M.UnwLe.always_bind (waitPending_unwLe_nil _ _)
      (waitPending_noPanic hinv.held hinv.rel) ?_
    -- The await of a stored sync issues nothing. The existing rule says where it returns.
    refine always_bind_safe (hq _ _ (noIssue_waitPending hinv.rel) hs)
      (PagedFoot.wp_cells (Q := (
        { ok := fun x w' => (∃ e, x = (.Err e, s.sync_state)) ∨
            (∃ f1, x = (.Ok (), waited s.sync_state) ∧ Held s.blob.val.id f1 g.nm w' ∧
              SyncRel s.blob.val.id f1 w' (waited s.sync_state) ∧ Settled g.f f1 ∧
              w'.cells = w.cells)
          panic := True, crash := fun _ => True, div := True } : Post (RRes Unit × SyncState)))
        (PagedFoot.within_waitPending_io (id := s.blob.val.id) (PagedFoot.tkOk_of_rel hinv.rel))
        (wp_waitPending hinv.held hinv.rel _
        (fun _ _ _ => trivial) (fun e _ _ _ _ _ => .inl ⟨e, rfl⟩)
        (fun w1 f1 hh1 hrel1 hset hcl => .inr ⟨f1, rfl, hh1, hrel1, hset, hcl⟩))) ?_
    rintro x w1 hs1 (⟨e, rfl⟩ | ⟨f1, rfl, hh1, hrel1, hset, hcl1⟩)
    · simp only [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, pure_bind, M.unwinding_pure]
      exact M.always_pure.mpr hs1
    · obtain ⟨g1, hr, hnm, -, hdur, -⟩ :=
        ready_after_wait hinv hsm hfit hpos hdirty hh1 hrel1 hset hcl1
      -- The ghost after the wait holds the file the wait returned.
      have hset1 : Settled g.f g1.f := by
        have he : g1.f = f1 :=
          Option.some.inj (hr.inv.held.plain.handle.symm.trans hh1.plain.handle)
        rw [he]
        exact hset
      have hpsU : (⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩ : Usize) = psU s := rfl
      have hne := psU_ne_zero s hsh.ps_pos
      have hdiv : Usize.div s.buffer.len (psU s) = pure (0 : Usize) := by
        rw [PagedTip.udiv _ _ (by rw [un_psU]; exact Nat.ne_of_gt hsh.ps_pos), un_psU,
          Nat.div_eq_of_lt hlt]
        rfl
      simp only [core.ops.try_trait.Try.branch, pure_bind, is_clean_eq, M.unwinding_pure]
      cases hc : cleanB (waited s.sync_state) <;>
        simp only [Bool.false_eq_true, ite_false, ite_true, WriterEnv.page_size, widen_usize_eq,
          pure_bind, PagedTip.len_eq, hpsU, hne, massert, Bool.not_false, hdiv, PathEnv.as_ref,
          M.unwinding_pure, core.option.Option.as_ref]
      all_goals (
        obtain ⟨hsh1, -⟩ := hsh.of_cells hcl1
        obtain ⟨hb1, hu1⟩ := Buf.frame hb (Buf.keeps_of_cells hcl1)
        have hti := hsh1.tip.with hb1
        have hlt' : un s.buffer.len < un s.buffer.page_size := by rw [hsh.tip_ps]; exact hlt
        -- The drain, the partial page and the page handle: buffer calls only. None of them
        -- panics here, so the cleanups on their unwind edges never run.
        refine M.UnwLe.always_bind (drain_small_unwLe s.buffer (by omega) hlt' _)
          (M.result_ne_panic_of_wp (PagedTip.Laws.drain_small_wp hti hlt') id) ?_
        refine always_bind_safe (hq _ _ (drain_small_noIssue (by omega) hlt') hs1)
          (PagedTip.Laws.drain_small_wp hti hlt') ?_
        rintro ⟨d, b'⟩ w₂ hs₂ ⟨hb', hb₂, hvd, hk₂, hu₂, hr₂, hS₂, -⟩
        dsimp only at hb' hb₂ hvd
        subst hb'
        obtain ⟨hti₂, hc₂, -⟩ := hti.frame hk₂
        refine M.always_unw_bind (M.result_ne_panic_of_wp (PagedTip.Laws.partial_spec hti₂)
          (fun hp => by dsimp only at hp; rw [hsh.tip_ps] at hp; omega)) ?_
        refine always_bind_safe (hq _ _ (partial_noIssue _) hs₂)
          (PagedTip.Laws.partial_spec hti₂) ?_
        rintro t w₃ hs₃ ⟨hw₃, -, rfl⟩
        subst w₃
        have hraw : core.slice.raw_len (PagedTip.Laws.content w₂ s.buffer) = s.buffer.len := by
          show uz (PagedTip.Laws.content w₂ s.buffer).size = _
          rw [hti₂.content_size, PagedTip.uz_un]
        refine M.always_unw_bind (M.result_ne_panic_of_wp (to_physical_pages_partial_wp _ d _ _ _
          hb₂ hvd (by rw [hti₂.content_size]; exact hlt) (by rw [hraw]; exact hd)) id) ?_
        refine always_bind_safe (to_physical_pages_partial_always hq hkst _ d _ _ _ hb₂ hvd
            (by rw [hti₂.content_size]; exact hlt) hs₂)
          (to_physical_pages_partial_wp _ d _ _ _ hb₂ hvd
            (by rw [hti₂.content_size]; exact hlt) (by rw [hraw]; exact hd)) ?_
        rintro ⟨io, a⟩ w₄ hs₄ ⟨ha, hb₄, hv₄, hk₄, hu₄, hr₄, hS₄, hF₄⟩
        dsimp only at ha hb₄ hv₄
        subst ha
        refine M.always_unw_bind (M.result_ne_panic_of_wp (Buf.bufs_is_empty hb₄) id) ?_
        refine always_bind_safe (hq _ _ (Buf.bufs_is_empty_noIssue io) hs₄)
          (Buf.bufs_is_empty hb₄) ?_
        rintro e w₅ hs₅ ⟨rfl, x, hx, rfl⟩
        rw [hv₄, Option.some.injEq] at hx
        subst hx
        have hle : (PagedTip.Laws.content w₂ s.buffer).size ≤ psOf s := by
          rw [hti₂.content_size]; exact Nat.le_of_lt hlt
        have himg : (pageImage (psOf s) (PagedTip.Laws.content w₂ s.buffer) (oldP
            (durOf s (waited s.sync_state)))).size ≠ 0 := by
          rw [pageImage_size _ _ _ hle]; omega
        simp only [durOf, hc, ite_true, ite_false, Bool.false_eq_true] at himg
        have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
        simp only [beq_iff_eq, himg, decide_false, Bool.false_eq_true, ite_false, hgt0,
          step_add, step_off s hfit, step_cp, widen_u64_eq, step_assert s hsh, beq_self_eq_true,
          ite_true, sync_eq, dont_cache_eq, sync_or_dont_cache, SyncState.write_at, write_at_eq,
          pure_bind, M.unwinding_pure]
        have hle' : (PagedTip.Laws.content w₂ s.buffer).size ≤
            (WriterEnv.pageSizeOf s.cache_ref).val.toNat := hle
        rw [pageImage_size _ _ _ hle']
        simp only [Nat.add_eq_zero_iff, show (12 : Nat) ≠ 0 by decide, and_false, ite_false]
        -- The ready state at the write: the tip's handles did not move.
        have hown : ∀ x ∈ handles s, x ∈ (Buf.Handle.bufs s.buffer.«prefix» ::
            Buf.Handle.mut s.buffer.tail :: []) := by
          intro x hx
          simp only [handles, List.mem_cons, List.not_mem_nil, or_false] at hx
          rcases hx with rfl | rfl <;> simp
        have hown' : ∀ x ∈ handles s, x ∈ (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
            Buf.Handle.mut s.buffer.tail :: []) := fun x hx => List.mem_cons_of_mem _ (hown x hx)
        have hbw : Buf.Bufs w₅ (handles s) := by
          have h3 : Buf.Bufs w₅ ([Buf.Handle.bufs s.buffer.«prefix», Buf.Handle.mut s.buffer.tail]
              ++ []) := Buf.forget (Buf.forget hb₄)
          exact PagedTip.Laws.forget_all (Buf.perm h3 List.perm_append_comm)
        have huw : Buf.Unmoved (handles s) w1 w₅ := fun x hx =>
          (hu₄ x (hown' x hx)).trans (hu₂ x (hown x hx))
        -- The run from the wait to the write changed no cell of `w1` and spared the tip, so
        -- the count cell of the blob is live.
        have hcntR : CountKept (waitedW s) w1 w₅ := CountKept.of_stays_spared
          (hS₂.step (Buf.FootFrom.nil _ w1 w₂) hS₄) hsh1.tip.bufs
          ((Buf.spared_of_keeps (Buf.keeps_mono hk₂ (Buf.foot_mono hown))).trans
            (hk₄.mono hown'))
        have hr5 : Ready (waitedW s) w₅ g1 := hr.move hbw huw (hr₂.trans hr₄) hcntR
        have htc : tipOf w₅ (waitedW s) = PagedTip.Laws.content w₂ s.buffer :=
          (hti₂.of_views (Buf.forget (Buf.forget hb₄)) (hu₄ _ (by simp))
            (hu₄ _ (by simp))).2
        have hvw : Buf.view w₅ (.bufs io) =
            some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) := by
          rw [hv₄, htc]
          simp only [imgOf, waitedW, durOf, hc, ite_true, ite_false, Bool.false_eq_true]
          rfl
        -- The write, then the drop of the empty chunk list `d`, valid where the write returns.
        -- The write does not panic (`Ready.wp_write`), so the cleanups lent to it never run.
        have hwr' := hwrite g1 w₅ io _ hs₅ hr5 hnm hset1 hdur hb₄ hvw
        have hlt₂ : s.blob.strong.id < w₂.cells.length := by
          obtain ⟨_, _, hh, -⟩ := hinv.alive
          exact Nat.lt_of_lt_of_le (by rw [hcl1]; exact lt_of_holds hh)
            (Buf.CellsOut.of_stays hS₂).1
        have hio5 : s.blob.strong.id ∉ Buf.foot w₅ [.bufs io] :=
          hF₄.not_mem (by rw [Buf.foot_nil]; exact List.not_mem_nil) hlt₂
        have hp : (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
            (optOf sync)).result w₅ ≠ .panic :=
          M.result_ne_panic (hr5.wp_write sync hb₄ hvw hio5 (ks := []) (fun _ h => nomatch h)
            (fun x hx => hown' x hx) _ (fun _ _ => trivial) (by intros; trivial)
            (by intros; trivial))
        cases sync
        all_goals (
          simp only [Bool.false_eq_true, ite_false, ite_true]
          refine always_bind_safe ((writeAt_unwLe _ _ _ _ _ _).always hp hwr')
            ((writeAt_unwLe _ _ _ _ _ _).wp_of hp
              (hr5.wp_write _ hb₄ hvw hio5 (ks := []) (fun _ h => nomatch h)
                (fun x hx => hown' x hx)
                (Q := { ok := fun _ w₆ => Buf.Bufs w₆ (Buf.Handle.bufs d ::
                  Buf.Handle.bufs s.buffer.«prefix» :: Buf.Handle.mut s.buffer.tail ::
                    List.append [] []), crash := fun _ => True })
                (fun _ _ => trivial) (fun _ _ _ hb _ _ _ _ _ _ _ => hb)
                (fun _ _ hb _ _ _ _ _ _ _ _ _ => hb))) ?_
          rintro ⟨r, st⟩ w₆ hs₆ hb₆
          have hdA := (Buf.drop_bufs_always d hb₆).mono fun _ h => hkst _ _ _ h hs₆
          -- The drop of `d` does not panic, so the cleanups lent around it never run.
          have hdP := M.result_ne_panic_of_wp (Buf.drop_bufs hb₆) id
          cases r <;> simp only [core.ops.try_trait.Try.branch,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, pure_bind,
            M.unwinding_pure] <;>
            exact M.always_bind.mpr ⟨M.always_unw_of hdP hdA,
              fun _ _ hr => M.always_pure.mpr ((M.always_unw_of hdP hdA).result_ok hr)⟩))

/--
The walk of `flush_internal` with less than one page buffered, for any crash invariant `I`:
every world it passes through is safe for `I` when the start is and the write of the partial
page keeps it. The write is the only request of the walk that can add a crash state.

Premises: `Inv s w g`, `SmallTip s`, `Fits s`, `SafeAt I w`, and `hwrite`: from every ready
state the wait for a stored sync leads to (`ready_after_wait`), on a blob whose crash contents
are crash contents of the start, the write keeps `I` in every world it passes through.
-/
theorem flush_always_of
    {I : Disk → Prop} (hinv : Inv s w g) (hsm : SmallTip s) (hfit : Fits s)
    (wpp sync : Bool) {lent : List (Writer Blob Phase → M Unit)} (hs : SafeAt I w)
    (hwrite : ∀ (g1 : Ghost) (w₅ : World) (io : IoBufs) (hs' : List Buf.Handle),
      Ready (waitedW s) w₅ g1 → g1.nm = g.nm → Settled g.f g1.f →
      (∀ c, Dur (psOf s) g1 c → Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) →
      Buf.Bufs w₅ (.bufs io :: hs') →
      Buf.view w₅ (.bufs io) =
        some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) →
      (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
        (optOf sync)).Always (SafeAt I) w₅) :
    (Writer.flush_internal.closure_0 s wpp sync lent).Always (SafeAt I) w :=
  flush_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I) hinv
    hsm hfit wpp sync hs fun g1 w₅ io hs' _ => hwrite g1 w₅ io hs'

/-- The write of the partial page keeps the invariant of `crashOk` (`ready_always_write`, then
`Dur` of the ghost after the wait implies the invariant of the start). -/
theorem write_okI
    (sync : Bool) (g1 : Ghost) (w₅ : World) (io : IoBufs) (hs' : List Buf.Handle)
    (hr5 : Ready (waitedW s) w₅ g1) (hnm : g1.nm = g.nm) (_hset : Settled g.f g1.f)
    (hdur : ∀ c, Dur (psOf s) g1 c →
      Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c)
    (hb : Buf.Bufs w₅ (.bufs io :: hs'))
    (hv : Buf.view w₅ (.bufs io) =
      some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state)) :
    (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
      (optOf sync)).Always (SafeAt (okI s g)) w₅ := by
  have hwr := ready_always_write hr5 sync hb hv
  rw [hnm] at hwr
  exact always_file_mono hwr hdur

/--
Crash safety of the generated `flush_internal` in every world it passes through, with less than
one page buffered: a crash leaves the blob linked under its name with bytes that satisfy `Dur`
of the starting ghost or of the visible file at the start (the invariant of `crashOk`).

Premises: `Inv s w g`, `SmallTip s`, `Fits s`, as in `flush_partial_wp`.
Outcomes: the claim is about every visited world, so it holds before an ok or Err return, a
panic, a crash or divergence alike. The outcomes themselves are those of `flush_partial_wp`.
-/
theorem flush_always
    (hinv : Inv s w g) (hsm : SmallTip s) (hfit : Fits s) (wpp sync : Bool)
    {lent : List (Writer Blob Phase → M Unit)} :
    (Writer.flush_internal.closure_0 s wpp sync lent).Always (SafeAt (okI s g)) w :=
  flush_always_of hinv hsm hfit wpp sync (safeAt_of_inv hinv) (write_okI sync)

end flush


/-! ## `SyncState::sync` and `SyncState::start_sync` owe nothing -/

section state

variable {w : World} {id : Nat} {f : File} {I : Disk → Prop}

/-- `SyncState::sync` issues only a sync: every visited world is safe when the start is. -/
theorem syncSt_always {b : Blob} {st : SyncState} (hrel : SyncRel id f w st) (hs : SafeAt I w) :
    (syncSt st b).Always (SafeAt I) w := by
  have hw := (noIssue_waitPending hrel).always hs
  unfold syncSt
  simp only [List.map_nil, M.unwinding_nil]
  rw [M.always_onDrops]
  refine M.always_bind.mpr ⟨hw, fun x w1 hr => ?_⟩
  have hs1 := hw.result_ok hr
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e => exact M.always_pure.mpr hs1
  | Ok u =>
    dsimp only
    split
    · exact M.always_pure.mpr hs1
    · exact always_blob_sync_then hs1 fun r2 => by cases r2 <;> exact M.noIssue_pure _

/-- `SyncState::start_sync` issues at most a sync: no debt beyond a safe start. -/
theorem startSyncSt_always {b : Blob} {st : SyncState} (hs : SafeAt I w) :
    (startSyncSt st b).Always (SafeAt I) w := by
  unfold startSyncSt
  simp only [List.map_nil, M.unwinding_nil]
  rw [M.always_onDrops]
  cases st with
  | Clean => exact M.always_pure.mpr hs
  | Pending c => exact M.always_pure.mpr hs
  | Dirty =>
    simp only [blob_start_sync, pure_bind]
    exact M.always_bind_pure.mpr (M.always_bind_pure.mpr (b.always_start_sync hs))

end state


/-! ## `sync` and `start_sync` -/

section sync

variable {Phase : Type} [core.marker.Destruct Blob] {s : Writer Blob Phase} {w : World}
  {g : Ghost}

/-- `sync_always` for any crash invariant `I` that holds at the start and that the write of
the partial page keeps (as `flush_always_of`). -/
theorem sync_always_of
    {I : Disk → Prop} (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) (hinv : Inv s w g)
    (hfit : Fits s) (hsm : SmallTip s) (hs : SafeAt I w)
    (hwrite : ∀ (g1 : Ghost) (w₅ : World) (io : IoBufs) (hs' : List Buf.Handle),
      Ready (waitedW s) w₅ g1 → g1.nm = g.nm → Settled g.f g1.f →
      (∀ c, Dur (psOf s) g1 c → Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) →
      Buf.Bufs w₅ (.bufs io :: hs') →
      Buf.view w₅ (.bufs io) =
        some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) →
      (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
        (optOf true)).Always (SafeAt I) w₅) :
    (Writer.sync.closure_0 s).Always (SafeAt I) w := by
  rw [sync_writer_eq]
  unfold syncW
  rw [M.always_onDrop]
  -- The flush keeps the tip: on an error the writer is dropped with its tip valid.
  refine always_bind_safe (flush_always_of hinv hsm hfit true true hs hwrite)
    (wp_with_stable stable_fresh hinv.held.fresh (Buf.wp_and
      (flush_small_spec s w g hinv hfit hsm true true _)
      (flush_partial_keeps s w g hinv hsm hfit true true))) fun x w1 hs1 hx => ?_
  obtain ⟨r, s1⟩ := x
  obtain ⟨⟨hx, -, hblob0, hbuf0, hbw0, hkr⟩, hf1⟩ := hx
  have hh1 : handles s1 = handles s := by unfold handles; rw [hbuf0]
  cases r with
  | Err e =>
    obtain ⟨-, hi1, ha1⟩ := hx
    have hout1 : s1.blob.strong.id ∉ Buf.foot w1 (handles s1) := by
      rw [hh1, foot_handles_keeps hinv.shape.tip.bufs hkr, hblob0]; exact hinv.out
    exact (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr
      (drop_writer_always_bufs hdropA hdrop s1 (hs := []) hi1 hf1 ha1 (by simpa using hbw0)
        (by simpa using hout1) hs1)
  | Ok b =>
    obtain ⟨⟨g', hinv', -⟩, -⟩ := hx
    cases b with
    | true => exact M.always_pure.mpr hs1
    | false =>
      dsimp only
      refine M.UnwLe.always_bind (syncSt_unwLe _ _ _) (syncSt_noPanic hinv'.held hinv'.rel) ?_
      -- The sync changes no cell: on an error the writer is dropped in an idle fresh world.
      refine always_bind_safe (syncSt_always hinv'.rel hs1)
        (PagedFoot.wp_cells (PagedFoot.within_syncSt_io (PagedFoot.tkOk_of_rel hinv'.rel))
          (Q := {
            ok := fun y w2 => ∀ e, y.1 = .Err e →
              w2.pending = [] ∧ w2.Fresh ∧ w2.cells = w1.cells
            panic := True, crash := fun _ => True, div := True })
          (wp_syncSt hinv'.held hinv'.rel _ (fun _ _ _ => trivial)
            (fun _ _ _ hi2 hf2 _ hc2 _ _ => ⟨hi2, hf2, hc2⟩)
            (fun _ _ _ _ _ _ _ _ he => nomatch he))) fun y w2 hs2 hy => ?_
      obtain ⟨r2, st2⟩ := y
      cases r2 with
      | Err e =>
        obtain ⟨hi2, hf2, hc2⟩ := hy e rfl
        obtain ⟨ha2, ho2⟩ := CountKept.of_cells hc2 hinv'.alive hinv'.out
        exact (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr
          (drop_writer_always_bufs hdropA hdrop { s1 with sync_state := st2 } (hs := []) hi2 hf2
            ha2 (Buf.frame hinv'.shape.tip.bufs (Buf.keeps_of_cells hc2)).1
            (by simpa [handles] using ho2) hs2)
      | Ok u => exact M.always_pure.mpr hs2

/--
In every world `Writer::sync` passes through with less than one page buffered, a crash leaves
the blob linked under its name with bytes that satisfy `Dur` of the starting ghost or of the
visible file at the start: the invariant of `crashOk s g`, the crash clause of `sync_spec`.

Premises: `hdropA` (`BlobDropAlways`) and `hdrop` (`BlobDropSafe`), both met by `Blob.close`,
`Inv s w g`, `Fits s`, `SmallTip s`.
-/
theorem sync_always
    (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) (hinv : Inv s w g) (hfit : Fits s)
    (hsm : SmallTip s) : (Writer.sync.closure_0 s).Always (SafeAt (okI s g)) w :=
  sync_always_of hdropA hdrop hinv hfit hsm (safeAt_of_inv hinv) (write_okI true)

/-- `start_sync_always_of` for any world predicate `V` that holds at the start, that code issuing
nothing keeps (`hq`), that changes of buffer cells keep (`hkst`), and that the write of the
partial page (`hwrite`), the destructor of the blob handle (`hdropV`) and
`SyncState::start_sync` on the blob (`hstartV`) keep. -/
theorem start_sync_always_gen
    {V : World → Prop}
    (hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue → V w' → m.Always V w')
    (hkst : ∀ fp, Buf.StaysStable fp V) (hdrop : BlobDropSafe)
    (hdropV : ∀ w', V w' → (core.mem.drop_glue s.blob.val).Always V w')
    (hstartV : ∀ (st : SyncState) (w' : World), V w' → (startSyncSt st s.blob).Always V w')
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) (hs : V w)
    (hwrite : ∀ (g1 : Ghost) (w₅ : World) (io : IoBufs) (hs' : List Buf.Handle), V w₅ →
      Ready (waitedW s) w₅ g1 → g1.nm = g.nm → Settled g.f g1.f →
      (∀ c, Dur (psOf s) g1 c → Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) →
      Buf.Bufs w₅ (.bufs io :: hs') →
      Buf.view w₅ (.bufs io) =
        some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) →
      (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
        (optOf false)).Always V w₅) :
    (Writer.start_sync.closure_0 s).Always V w := by
  rw [start_sync_writer_eq]
  unfold startSyncW
  rw [M.always_onDrop]
  -- The flush keeps the tip: on an error the writer is dropped with its tip valid.
  refine always_bind_safe (flush_always_gen hq hkst hinv hsm hfit true false hs hwrite)
    (wp_with_stable stable_wellFormed hinv.held.wf (wp_with_stable stable_fresh
      hinv.held.fresh (Buf.wp_and (flush_small_spec s w g hinv hfit hsm true false _)
        (flush_partial_keeps s w g hinv hsm hfit true false)))) fun x w1 hs1 hx => ?_
  obtain ⟨r, s1⟩ := x
  obtain ⟨⟨⟨hx, -, hblob0, hbuf0, hbw0, hkr⟩, hf1⟩, hwf1⟩ := hx
  have hblob : s1.blob = s.blob := hblob0
  have hh1 : handles s1 = handles s := by unfold handles; rw [hbuf0]
  cases r with
  | Err e =>
    obtain ⟨-, hi1, ha1⟩ := hx
    have hout1 : s1.blob.strong.id ∉ Buf.foot w1 (handles s1) := by
      rw [hh1, foot_handles_keeps hinv.shape.tip.bufs hkr, hblob0]; exact hinv.out
    have hd := drop_writer_always_gen hq hkst hdrop s1 (by rw [hblob]; exact hdropV) (hs := [])
      hi1 hf1 hwf1 ha1 (by simpa using hbw0) (by simpa using hout1) hs1
    exact M.always_bind.mpr ⟨hd, fun _ _ hr => M.always_pure.mpr (hd.result_ok hr)⟩
  | Ok b =>
    have hp : (startSyncSt s1.sync_state s1.blob).result w1 ≠ .panic :=
      startSyncSt_noPanic_any s1.sync_state s1.blob.val w1
    exact M.UnwLe.always_bind (startSyncSt_unwLe _ _ _) hp
      (M.always_bind_pure.mpr (by rw [hblob]; exact hstartV _ w1 hs1))

/-- `start_sync_always` for any crash invariant `I` that holds at the start and that the write
of the partial page keeps (as `flush_always_of`). -/
theorem start_sync_always_of
    {I : Disk → Prop} (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) (hinv : Inv s w g)
    (hfit : Fits s) (hsm : SmallTip s) (hs : SafeAt I w)
    (hwrite : ∀ (g1 : Ghost) (w₅ : World) (io : IoBufs) (hs' : List Buf.Handle),
      Ready (waitedW s) w₅ g1 → g1.nm = g.nm → Settled g.f g1.f →
      (∀ c, Dur (psOf s) g1 c → Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) →
      Buf.Bufs w₅ (.bufs io :: hs') →
      Buf.view w₅ (.bufs io) =
        some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) →
      (writeAt (waitedW s).sync_state (waitedW s).blob (offOf (waitedW s)) io
        (optOf false)).Always (SafeAt I) w₅) :
    (Writer.start_sync.closure_0 s).Always (SafeAt I) w :=
  start_sync_always_gen (fun _ _ h hs => h.always hs) (fun fp => Buf.safeAt_staysStable fp I)
    hdrop (fun w' h => hdropA s.blob.val w' I h) (fun _ _ h => startSyncSt_always h) hinv hfit
    hsm hs fun g1 w₅ io hs' _ => hwrite g1 w₅ io hs'

/--
In every world `Writer::start_sync` passes through with less than one page buffered, a crash
leaves the blob linked under its name with bytes that satisfy `Dur` of the starting ghost or
of the visible file at the start: the invariant of `crashOk s g`, the crash clause of
`start_sync_spec`.

Premises: `hdropA` (`BlobDropAlways`) and `hdrop` (`BlobDropSafe`), `Inv s w g`, `Fits s`,
`SmallTip s`.
-/
theorem start_sync_always
    (hdropA : BlobDropAlways) (hdrop : BlobDropSafe) (hinv : Inv s w g) (hfit : Fits s)
    (hsm : SmallTip s) : (Writer.start_sync.closure_0 s).Always (SafeAt (okI s g)) w :=
  start_sync_always_of hdropA hdrop hinv hfit hsm (safeAt_of_inv hinv) (write_okI false)

end sync


/-! ## Transfer and the journal form -/

section transfer

variable {Phase : Type} [core.marker.Destruct Blob] {s : Writer Blob Phase} {w : World}
  {g : Ghost}

/--
`sync_spec` and `sync_always` as one judgment: the outcomes of `syncPost`, and in every
world the run passes through a crash leaves bytes that satisfy the invariant of `crashOk`.

Premises: `hdrop` (`BlobDropSafe`) and `hdropA` (`BlobDropAlways`), both met by
`Blob.close`, `Inv s w g`, `Fits s`, `SmallTip s`.
-/
theorem wpv_sync
    (hdrop : BlobDropSafe) (hdropA : BlobDropAlways) (hinv : Inv s w g)
    (hfit : Fits s) (hsm : SmallTip s) :
    wpv (SafeAt (okI s g)) (Writer.sync.closure_0 s) (syncPost w s g) w :=
  wpv_of_wp (sync_spec hdrop s w g hinv hfit hsm) (sync_always hdropA hdrop hinv hfit hsm)

/-- `start_sync_spec` and `start_sync_always` as one judgment. Premises as `wpv_sync`. -/
theorem wpv_start_sync
    (hdrop : BlobDropSafe) (hdropA : BlobDropAlways) (hinv : Inv s w g)
    (hfit : Fits s) (hsm : SmallTip s) :
    wpv (SafeAt (okI s g)) (Writer.start_sync.closure_0 s) (startSyncPost w s g) w :=
  wpv_of_wp (start_sync_spec hdrop s w g hinv hfit hsm)
    (start_sync_always hdropA hdrop hinv hfit hsm)

omit [core.marker.Destruct Blob] in
/-- `flush_small_spec` and `flush_always` as one judgment. Premises: `Inv`, `Fits`,
`SmallTip`. For every `lent` of the caller. -/
theorem wpv_flush
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) (wpp sync : Bool)
    {lent : List (Writer Blob Phase → M Unit)} :
    wpv (SafeAt (okI s g)) (Writer.flush_internal.closure_0 s wpp sync lent)
      (flushPostG w s g wpp) w :=
  wpv_of_wp (flush_small_spec s w g hinv hfit hsm wpp sync lent)
    (flush_always hinv hsm hfit wpp sync)

/-- What every crash state of a visited world of `sync` holds, in the terms of the journal:
the bytes the starting ghost made durable, and a valid prefix of every length up to it. -/
def DurableI (s : Writer Blob Phase) (g : Ghost) : Disk → Prop :=
  FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c (synced (psOf s) g) ∧
    ∀ n, n ≤ syncedLen (psOf s) g → ValidPrefix (psOf s) c n

omit [core.marker.Destruct Blob] in
/-- A world safe for `okI` is safe for `DurableI` when the start has valid pages. -/
theorem always_durable_of_okI {α : Type} {m : M α} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) (hm : m.Always (SafeAt (okI s g)) w) :
    m.Always (SafeAt (DurableI s g)) w :=
  always_file_mono hm fun _ hc =>
    ⟨Inv.prefixHeld h hfull hc, fun _ hn => Inv.validPrefix h hfull hc hn⟩

/--
In every world `Writer::sync` passes through, a crash leaves the blob linked under its name
holding the bytes the last completed sync made durable, with a valid prefix of every length
up to that durable length. Together with `sync_durable` (the outcomes).

Premises: `hdrop`, `hdropA` (`Blob.close` meets both), `Inv s w g`, `AllFull` of the
visible file, `Fits s`, `SmallTip s`.
-/
theorem wpv_sync_durable
    (hdrop : BlobDropSafe) (hdropA : BlobDropAlways) (h : Inv s w g)
    (hfull : AllFull s g.f.visible) (hfit : Fits s) (hsm : SmallTip s) :
    wpv (SafeAt (DurableI s g)) (Writer.sync.closure_0 s) (journalSyncPost w s g) w :=
  wpv_of_wp (PagedPath.sync_durable hdrop h hfull hfit hsm)
    (always_durable_of_okI h hfull (sync_always hdropA hdrop h hfit hsm))

end transfer

end Commonware.Proofs.PagedAlways
