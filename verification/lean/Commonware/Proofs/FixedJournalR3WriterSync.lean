import Commonware.Proofs.FixedJournalR3Writer

/-!
# `Writer::sync` and `Recovery::truncate` of a tracked writer, at the model storage

```text
 PagedLocal        the one premise about the paged writer that its proofs do not give yet:
                   sync, truncate and open stay on their blob and await what they issue
 sync_tracked      Writer::sync of a tracked writer, next to an open checkpoint store
 truncate_tracked  Recovery::truncate of a tracked writer to a length at or below its cut
```

Both theorems join three facts about one computation: the contract of the paged writer on
its own blob (`PagedInv.sync_spec`, `PagedShrink.truncate_loses_nothing`), the frame of a
computation that stays on one blob (`wp_local`), and the backing by name (`BlobBacked`).
-/

namespace Commonware.Proofs.FixedJournal.R3W

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedJournal (ValidPrefix)
open Commonware.Proofs.PagedShrink (FullBelow LastCovers)
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.FixedJournal.LawsW (BlobBacked)
open Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)

/--
The premise about the paged writer that is not a theorem yet. Owner: the paged writer
proofs (`Proofs/PagedWriter*.lean`). `Writer::sync` and `Recovery::truncate` of a well
formed writer with less than one page buffered and no sync in flight, and `Recovery::open`,
issue requests on the handle of their own blob only (`OnBlob`), and from a world with
nothing pending they return in a world with nothing pending, where they have a meaning
(`CalmD`, a `wp` fact of the call rules undefined behaviour out): every request they
issue is awaited (writer.rs: each `write_at`, `resize`, `sync` and `read_at` is followed by
`.await`). The footprint half is a theorem for sync and open in `PagedWriterFootOps*.lean`
(`until_sync`, `within_open_close`). The posts of the writer proofs do not say that an
error return has nothing pending: that half has no theorem.
-/
def PagedLocal : Prop :=
  (∀ (s : Writer Blob Recovering) (w0 : World), Shape s w0 → SmallTip s → Fits s →
    (s.sync_state = .Clean ∨ s.sync_state = .Dirty) →
    Local s.blob.val.id (Writer.sync.closure_0 s)) ∧
  (∀ (s : Writer Blob Recovering) (size : U64) (w0 : World), Shape s w0 → SmallTip s →
    Fits s →
    (s.sync_state = .Clean ∨ s.sync_state = .Dirty) →
    Local s.blob.val.id (Writer_Recovering.truncate.closure_0 s size)) ∧
  ∀ (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef),
    Local b.id (Writer_Recovering.«open».closure_0 b size cap cr)

/-- Valid pages below a length are valid below every smaller length. -/
theorem fullBelow_mono {ps : Nat} {V : Bytes} {m n : Nat} (h : FullBelow ps V n)
    (hmn : m ≤ n) : FullBelow ps V m :=
  fun i hi => h i (Nat.lt_of_lt_of_le hi (Nat.div_le_div_right hmn))

/-- The page that holds the end of a smaller length covers it: it is the page that holds
the end of the larger length, or a full page below it. -/
theorem lastCovers_mono {ps : Nat} {V : Bytes} {cp m n : Nat} (hps : 0 < ps)
    (hf : FullBelow ps V n) (hl : LastCovers ps V cp n) (hmn : m ≤ n) :
    LastCovers ps V cp m := by
  intro hm hq
  by_cases he : m / ps = n / ps
  · have h1 := Nat.div_add_mod m ps
    have h2 := Nat.div_add_mod n ps
    rw [he] at h1
    have hn : n % ps ≠ 0 := by omega
    obtain ⟨c0, hc0, hle⟩ := hl hn (he ▸ hq)
    exact ⟨c0, he ▸ hc0, by omega⟩
  · have hlt : m / ps < n / ps := Nat.lt_of_le_of_ne (Nat.div_le_div_right hmn) he
    obtain ⟨a, ha, hal⟩ := hf _ hlt
    exact ⟨a, ha, by rw [hal]; exact Nat.le_of_lt (Nat.mod_lt _ hps)⟩

/-- A writer whose buffered bytes all reached the blob buffers less than one page. -/
theorem small_of_flushed {wr : Writer Blob Recovering} {w : World} {g : Ghost}
    (hi : Inv wr w g) (hf : Flushed wr) : SmallTip wr := by
  rw [SmallTip, ← hi.shape.tip_size]
  by_cases h0 : (tipOf w wr).size = 0
  · rw [h0]
    exact hi.shape.ps_pos
  · obtain ⟨a, ha, hal⟩ := hi.shape.flushed_tip hf h0
    have := (hi.vis.part a ha).2.1
    omega

/-- A writer with the same page size and no more bytes fits the file limit too. -/
theorem fits_of_le {s s1 : Writer Blob Recovering} (hps : psOf s1 = psOf s)
    (hsz : PagedInv.sizeOf s1 ≤ PagedInv.sizeOf s) (hsmall : SmallTip s) (hsmall1 : SmallTip s1)
    (hfits : Fits s) : Fits s1 := by
  refine fits_of_small hsmall1 ?_
  have hcp := Commonware.Proofs.PagedShrink.fits_cp hfits
  unfold PagedInv.sizeOf at hsz
  unfold SmallTip at hsmall
  have h1 : cpOf s1 * psOf s < (cpOf s + 1) * psOf s := by
    rw [hps] at hsz
    rw [Nat.succ_mul]
    omega
  have h2 : cpOf s1 < cpOf s + 1 := Nat.lt_of_mul_lt_mul_right h1
  have h3 : (cpOf s1 + 1) * (psOf s + 12) ≤ (cpOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (by omega)
  rw [hps]
  omega

section laws

variable {n : Nat} {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit}
  {ps : Nat} {nm : BlobName} {T D : Nat} {wr : Writer Blob Recovering} {g : Ghost} {w : World}

/-- `TrackedG.dur_valid` for both ghosts that a method of the writer may leave. -/
theorem TrackedG.crashOk_valid (h : TrackedG ps nm T D wr g w) {c : Bytes}
    (hc : Dur (psOf wr) g c ∨ Dur (psOf wr) (cleanGhost wr g.f g.nm) c) :
    ValidPrefix ps c D := by
  have hps := h.att.ps_eq
  subst hps
  have hinv := h.att.inv
  have hle := (Commonware.Proofs.PagedJournal.Inv.synced_prefix hinv).2
  have hp := Commonware.Proofs.PagedShrink.truncCut_durable_below hinv
    (Nat.min_le_right T (PagedInv.sizeOf wr)) h.full h.last (Or.inl hc)
  have hv := hp.valid
  rw [Array.size_extract, (Commonware.Proofs.PagedJournal.Inv.covers hinv).synced_size,
    Nat.sub_zero, Nat.min_eq_left (Nat.min_le_right _ _)] at hv
  have hd := h.dur
  exact hv.mono (by omega)

/-- What a step of the writer `wr` leaves of the cells of `w`. Ok with the writer `wr'`: of the
cells of `w` only cells the handles of `wr` reached changed, and the handles of `wr'` reach
such cells or new cells. Err: the writer was dropped, and of the cells of `w` only the count
cell of its `Arc` and the cells its handles reached changed. -/
def StepCells (w : World) (wr : Writer Blob Recovering) (r : RRes (Writer Blob Recovering))
    (w' : World) : Prop :=
  match r with
  | .Ok wr' => Buf.CellsOut (Buf.foot w (PagedInv.handles wr)) w w' ∧
      Buf.FootFrom (Buf.foot w (PagedInv.handles wr)) w w' (PagedInv.handles wr')
  | .Err _ => Buf.CellsOut (wr.blob.strong.id :: Buf.foot w (PagedInv.handles wr)) w w'

/-- On every return a writer step changed, of the cells of `w`, only the count cell of the
writer and the cells of its tip. -/
theorem StepCells.cellsOut {w w' : World} {wr : Writer Blob Recovering}
    {r : RRes (Writer Blob Recovering)} (h : StepCells w wr r w') :
    Buf.CellsOut (wr.blob.strong.id :: Buf.foot w (PagedInv.handles wr)) w w' := by
  cases r with
  | Ok _ => exact h.1.mono fun _ hc => List.mem_cons_of_mem _ hc
  | Err _ => exact h

/-- The postcondition of `Writer::sync` of a tracked writer next to an open store. -/
def syncTrackedPost (n : Nat) (H : Nat → Prop) (BlobPart : String → Prop) (home : Config Unit)
    (ps : Nat) (nm : BlobName) (T D : Nat) (wr : Writer Blob Recovering) (w : World) :
    Post (RRes (Writer Blob Recovering)) where
  ok r w' := Kept n H BlobPart home (· = wr.blob.val.id) w w' ∧ CrashSafe (BlobBacked ps nm D) w' ∧
    (∀ wr', r = .Ok wr' → wr'.blob = wr.blob ∧ wr'.cache_ref = wr.cache_ref ∧
      PagedInv.sizeOf wr' = PagedInv.sizeOf wr ∧
      ∃ g', TrackedG ps nm T D wr' g' w' ∧ syncedLen ps g' = PagedInv.sizeOf wr') ∧
    StepCells w wr r w'
  panic := False
  crash w' := KeptCrash n home (· = wr.blob.val.id) w w' ∧ CrashSafe (BlobBacked ps nm D) w'
  div := False

/--
`Writer::sync` of a tracked writer keeps what the writer knew durable and touches nothing
else.

Premises: `PagedLocal` (owner: paged writer proofs), a world at rest for an open store
(`RestH`), a handle that is no handle of the store, and `TrackedG`.

Outcomes. Ok or Err: the world is at rest again, the stores opened with `home` are usable,
every other object of the disk is the same object (`Kept`), and every crash state backs `D`
bytes under the name. Ok: the writer is on the same blob and cache, holds the same bytes,
is tracked with the same cut, and its whole size is durable. Ok or Err: the cells change as
`StepCells` says. Panic: never. Crash: every crash state shows old checkpoint entries, every
other plain file shows one of its own crash contents (`KeptCrash`), and `D` bytes are backed.
Divergence: never.
-/
theorem sync_tracked (hL : PagedLocal) (hr : RestH H BlobPart home w) (hid : ¬ H wr.blob.val.id)
    (ht : TrackedG ps nm T D wr g w) :
    wp (Writer.sync.closure_0 wr) (syncTrackedPost n H BlobPart home ps nm T D wr w) w := by
  have hinv := ht.att.inv
  have hnm := ht.att.nm_eq
  have hspec := sync_cells_spec blobDropSafe_close wr w g hinv ht.att.fits ht.att.small
  have hbk : ∀ w', crashOk wr g w' → CrashSafe (BlobBacked ps nm D) w' := by
    intro w' hq d hd
    have hf := hq d hd
    rw [hnm] at hf
    exact BlobBacked.of_fileIn (hf.mono fun c hc => ht.crashOk_valid hc)
  refine wp_mono (wp_local (n := n)
    (hL.1 wr _ hinv.shape ht.att.small ht.att.fits ht.att.quiet) hr hid hspec) ?_ id ?_ id
  · rintro r w' ⟨hq, hk⟩
    cases r with
    | Err e => exact ⟨hk, hbk w' hq.1, (fun wr' he => nomatch he), hq.2⟩
    | Ok wr' =>
      obtain ⟨⟨⟨g', hi', hnm', -, hsl, -, hpages⟩, hcl, hfl, hblob, hcache, hsz⟩, hcw, hbuf⟩ :=
        hq
      have hps' : psOf wr' = psOf wr := by unfold psOf; rw [hcache]
      have hpe := ht.att.ps_eq
      subst hpe
      have hsm' : SmallTip wr' := small_of_flushed hi' hfl
      obtain ⟨hcp, -⟩ :=
        Commonware.Proofs.PagedShrink.sync_keeps_cp hcache hsz ht.att.small hsm'
      have hdiv : min T (PagedInv.sizeOf wr) / psOf wr ≤ cpOf wr :=
        Commonware.Proofs.PagedShrink.div_le_cp ht.att.small (Nat.min_le_right _ _)
      have hsyn := Commonware.Proofs.PagedJournal.Inv.syncedLen_clean hi' hcl hfl
      have htr : TrackedG (psOf wr) nm T D wr' g' w' := by
        refine ⟨⟨hi', hnm'.trans hnm, hps', hsm',
          Commonware.Proofs.PagedShrink.fits_of_sync hcache hsz ht.att.small hsm' ht.att.fits,
          Or.inl (cleanB_eq hcl)⟩, ?_, ?_, ?_⟩
        · intro i hi
          rw [hsz] at hi
          rw [hpages i (Nat.lt_of_lt_of_le hi hdiv)]
          exact ht.full i hi
        · rw [hsz, hcp]
          intro hm hq
          rw [hpages _ hq]
          exact ht.last hm hq
        · have hd := ht.dur
          rw [hps'] at hsl
          omega
      refine ⟨hk, htr.backed, fun wr'' he => ?_, show StepCells w wr (.Ok wr') w' from
        ⟨hcw.mono (fun _ h => nomatch h), PagedInv.footFrom_same hinv.shape.tip.bufs hcw hbuf⟩⟩
      cases he
      exact ⟨hblob, hcache, hsz, g', htr, by rw [← hps']; exact hsyn⟩
  · rintro w' ⟨hq, hk⟩
    exact ⟨hk, hbk w' hq⟩

end laws

section truncate

open Commonware.Proofs.PagedJournal (PrefixHeld synced)

variable {n : Nat} {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit}
  {ps : Nat} {nm : BlobName} {T D : Nat} {wr : Writer Blob Recovering} {g : Ghost} {w : World}

/-- The postcondition of `Recovery::truncate` of a tracked writer next to an open store. -/
def truncTrackedPost (n : Nat) (H : Nat → Prop) (BlobPart : String → Prop) (home : Config Unit)
    (ps : Nat) (nm : BlobName) (D : Nat) (wr : Writer Blob Recovering) (bytes : U64)
    (w : World) : Post (RRes (Writer Blob Recovering)) where
  ok r w' := Kept n H BlobPart home (· = wr.blob.val.id) w w' ∧
    CrashSafe (BlobBacked ps nm (min bytes.toNat D)) w' ∧
    (∀ wr', r = .Ok wr' → wr'.blob = wr.blob ∧ wr'.cache_ref = wr.cache_ref ∧
      PagedInv.sizeOf wr' = min bytes.toNat (PagedInv.sizeOf wr) ∧
      ∃ g', syncedLen ps g' = PagedInv.sizeOf wr' ∧ AllFull wr' g'.f.visible ∧
        ∀ T', TrackedG ps nm T' (min T' (PagedInv.sizeOf wr')) wr' g' w') ∧
    StepCells w wr r w'
  panic := False
  crash w' := KeptCrash n home (· = wr.blob.val.id) w w' ∧
    CrashSafe (BlobBacked ps nm (min bytes.toNat D)) w'
  div := False

/--
`Recovery::truncate` of a tracked writer to a length at or below its cut loses nothing the
writer knew durable below the new length, and touches nothing else.

Premises: `PagedLocal` (owner: paged writer proofs), `OpenEnv` (two operations without a
body, paged writer proofs), a world at rest for an open store, a handle that is no handle
of the store, `TrackedG` with cut `T`, and `bytes <= T`.

Outcomes. Ok or Err: the world is at rest again, the stores opened with `home` are usable,
every other object is the same object (`Kept`), and every crash state backs
`min bytes D` bytes under the name. Ok: the writer is on the same blob and cache, holds
`min bytes size` bytes, all of them durable, every page is valid, and it is tracked with
every cut. Ok or Err: the cells change as `StepCells` says. Panic: never. Crash: `KeptCrash`
and `min bytes D` bytes backed. Divergence: never.
-/
theorem truncate_tracked [OpenEnv] (hL : PagedLocal) (hr : RestH H BlobPart home w)
    (hid : ¬ H wr.blob.val.id) (ht : TrackedG ps nm T D wr g w) (bytes : U64)
    (hb : bytes.toNat ≤ T) :
    wp (Writer_Recovering.truncate.closure_0 wr bytes)
      (truncTrackedPost n H BlobPart home ps nm D wr bytes w) w := by
  have hinv := ht.att.inv
  have hnm := ht.att.nm_eq
  have hpe := ht.att.ps_eq
  subst hpe
  have hmin : min bytes.toNat (PagedInv.sizeOf wr) ≤ min T (PagedInv.sizeOf wr) := by omega
  have hfb := fullBelow_mono ht.full hmin
  have hlc := lastCovers_mono hinv.shape.ps_pos ht.full ht.last hmin
  have hspec := wp_and_wpd (Commonware.Proofs.PagedShrink.truncate_loses_nothing
    blobDropSafe_close bytes hinv ht.att.small ht.att.fits hfb hlc)
    (wpd_of_wp (Commonware.Proofs.PagedShrink.truncate_cells_spec blobDropSafe_close bytes hinv
      ht.att.small ht.att.fits))
  have hle := (Commonware.Proofs.PagedJournal.Inv.synced_prefix hinv).2
  have hd' := ht.dur
  have hbk : ∀ w', Commonware.Proofs.PagedScan.keptBelow wr g bytes.toNat w' →
      CrashSafe (BlobBacked (psOf wr) nm (min bytes.toNat D)) w' := by
    intro w' hq d hd
    have hf := Commonware.Proofs.PagedScan.keptBelow.valid hinv hq d hd
    rw [hnm] at hf
    exact BlobBacked.of_fileIn (hf.mono fun c hc => hc.mono (by omega))
  refine wp_mono (wp_local (n := n)
    (hL.2.1 wr bytes _ hinv.shape ht.att.small ht.att.fits ht.att.quiet) hr hid hspec) ?_
    (fun h => h.1) ?_ (fun h => h.1)
  · rintro r w' ⟨⟨hq, -, hcells⟩, hk⟩
    cases r with
    | Err e => exact ⟨hk, hbk w' hq, (fun wr' he => nomatch he), hcells⟩
    | Ok wr' =>
      obtain ⟨⟨g', hi', hnm', -, -, hfa⟩, hsz, hcl, hfl, hblob, hcache⟩ := hq
      have hps' : psOf wr' = psOf wr := by unfold psOf; rw [hcache]
      have hsm' := small_of_flushed hi' hfl
      have hfull' := hfa hfb
      have hsyn := Commonware.Proofs.PagedJournal.Inv.syncedLen_clean hi' hcl hfl
      rw [hps'] at hsyn
      have hatt : AttachedG (psOf wr) nm wr' g' w' :=
        ⟨hi', hnm'.trans hnm, hps', hsm',
          fits_of_le hps' (by rw [hsz]; exact Nat.min_le_right _ _) ht.att.small hsm'
            ht.att.fits, Or.inl (cleanB_eq hcl)⟩
      have hall : ∀ T', TrackedG (psOf wr) nm T' (min T' (PagedInv.sizeOf wr')) wr' g' w' :=
        fun T' => hatt.tracked hfull' T' (by rw [hsyn]; exact Nat.le_refl _)
      refine ⟨hk, fun d hd => ?_, fun wr'' he => ?_, hcells⟩
      · exact ((hall (PagedInv.sizeOf wr')).backed d hd).mono (by rw [Nat.min_self, hsz]; omega)
      · cases he
        exact ⟨hblob, hcache, hsz, g', hsyn, hfull', hall⟩
  · rintro w' ⟨⟨hq, -⟩, hk⟩
    exact ⟨hk, hbk w' hq⟩

end truncate

end Commonware.Proofs.FixedJournal.R3W
