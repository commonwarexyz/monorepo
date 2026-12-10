import Commonware.Proofs.PagedSnapshot
import Commonware.Proofs.PagedWriterHealthy
import Commonware.Proofs.PagedRecoverHealthyTrunc

/-!
# Healthy runs of the paged interface at the generated writer

The fields and clauses of a healthy machine (`Interface/PagedSpec.lean`: `Unfailed`,
`call_healthy`, `seal_healthy`) for the instance `realSpec` (`Interface/PagedReal.lean`). Each
clause pairs a safety lemma of the generated function (a `wp` fact) with its healthy twin
(`PagedWriterHealthy.lean`, a `wph` fact) by `wph_and_wp`: on a healthy run the call returns Ok,
and the safety lemma says with what.

```text
 field      here
 Sole       the count cell of the blob's Arc holds 1: the writer holds the only reference
 Opened     RealOpened, Sole (Recovery::open makes the Arc, Arc::new), and a sync state that is
            not Pending: open leaves it Clean or Dirty
 Trimmed    RealTrimmed, the sync state Clean (Recovery::truncate ends with a sync), and Sole
 Unfailed   RealRep, no failure stored in the sync state (NoFailSt: a Pending state's stored
            reply is Ok), and Sole
 call       append, size, needs_sync and the reads run no request: Ok on every run, and the
            sync state and the requests done stay. sync, start_sync, wait_for_sync: their
            twins wph_sync, wph_start_sync, wph_wait_for_sync
 seal       wait_for_sync, start_sync, then sealed_handle, whose clone of the Arc finds 1
 open, scan Recovery::open and recoverable_prefix_len from 0: Ok on a healthy run (their twins
            wph_open, wph_scan_reopened: every read lies in the file, no request fails)
 truncate   Recovery::truncate to the scanned length: Ok on a healthy run (wph_truncate: the scan
            leaves the page that holds the new end valid far enough, LastCovers)
```

The count of the blob's `Arc`: `Recovery::open` makes it with one reference. On Ok no recovery
call and no call of a script clones or drops it: each keeps every cell that existed, or changes
only cells its tip reaches, and the count cell is none of those (`open_count_spec`, the
scan's `Quiet`, `truncate_cells_spec`, `append_small`, the reads' `Stays []`, `sync_cells_spec`,
`startSyncPost`, `waitSyncPost`). So `seal` from a writer with no failed sync clones an `Arc`
of count 1, which never aborts.

These are lemmas of the instance, not statements of the interface: they name the writer's
fields and the invariants of the proofs.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.PagedSync (NoFailSt noFailSt_of_ne noFailSt_waited cleanB)
open Commonware.Proofs.PagedInv (psOf cpOf tipOf)
open Commonware.Proofs.PagedClient (Live)
open Commonware.Proofs.PagedSession (validData)

/-! ## The count of the blob's `Arc` -/

/-- The writer `s` holds the only reference to its blob in `w`: the count cell of the blob's
`Arc` holds 1. -/
def Sole {Phase : Type} (s : Writer Blob Phase) (w : World) : Prop :=
  ∃ l, w.Holds s.blob.strong.id (⟨1⟩ : Usize) l

/-- Another writer on the same `Arc`. -/
theorem Sole.of_blob {Phase Phase' : Type} {s : Writer Blob Phase} {s' : Writer Blob Phase'}
    {w : World} (h : Sole s w) (hb : s'.blob = s.blob) : Sole s' w := by
  unfold Sole
  rw [hb]
  exact h

/-- A step that changes, of the cells of `w`, only cells of `fp`, which does not hold the count
cell, keeps the count. -/
theorem Sole.of_cellsOut {Phase : Type} {s : Writer Blob Phase} {w w' : World} {fp : List Nat}
    (h : Sole s w) (hc : Buf.CellsOut fp w w') (hn : s.blob.strong.id ∉ fp) : Sole s w' := by
  obtain ⟨l, hl⟩ := h
  have hl' : w.cells[s.blob.strong.id]? = some ⟨Cell.enc (⟨1⟩ : Usize), l⟩ := hl
  exact ⟨l, hc.slot hn hl'⟩

/-- A step that keeps every cell of `w` keeps the count. -/
theorem Sole.of_keeps {Phase : Type} {s : Writer Blob Phase} {w w' : World} (h : Sole s w)
    (hk : Buf.Keeps (List.range w.cells.length) w w') : Sole s w' := by
  obtain ⟨l, hl⟩ := h
  have hlt := PagedInv.lt_of_holds hl
  have hl' : w.cells[s.blob.strong.id]? = some ⟨Cell.enc (⟨1⟩ : Usize), l⟩ := hl
  refine ⟨l, ?_⟩
  show w'.cells[s.blob.strong.id]? = _
  rw [hk.2 _ (List.mem_range.mpr hlt)]
  exact hl'

/-- A clone of the `Arc` of a writer that holds the only reference does not find more than
`isize::MAX` references. -/
theorem Sole.not_countOver {s : Writer Blob Append} {w w' : World} (h : Sole s w) :
    ¬ PagedSeal.CountOver s.blob w w' := by
  rintro ⟨n, l, hgt, hn, -⟩
  obtain ⟨l1, hl1⟩ := h
  obtain ⟨rfl, -⟩ := hn.unique hl1
  exact absurd hgt (by decide)

/-! ## The fields -/

/-- The recovery handle `r` is what `Recovery::open` left on the blob `nm` whose durable bytes
were `c`, with page size `ps`: it holds the only reference to its blob, and its sync state is
not `Pending` (`Clean` after a trim or a zeroing write, else `Dirty`). -/
def RealOpenedS (nm : BlobName) (ps : Nat) (c : Bytes) (r : Writer Blob Recovering) (w : World) :
    Prop :=
  RealOpened nm ps c r w ∧ Sole r w ∧ ∀ c', r.sync_state ≠ .Pending c'

/-- The writer `s` stands for view `a`, no sync it started has failed (a `Pending` sync state
whose ticket replied holds an Ok reply), and it holds the only reference to its blob. -/
def RealUnfailed (a : View) (s : Writer Blob Append) (w : World) : Prop :=
  RealRep a s w ∧ NoFailSt s.sync_state w ∧ Sole s w

/-- A recovery handle that `Recovery::truncate` returned: live, its sync state `Clean`, and the
only reference to its blob. -/
def RealTrimmedC (a : View) (r : Writer Blob Recovering) (w : World) : Prop :=
  RealTrimmed a r w ∧ cleanB r.sync_state = true ∧ Sole r w

theorem unfailed_rep_clause (a : View) (s : Writer Blob Append) (w : World)
    (h : RealUnfailed a s w) : RealRep a s w :=
  h.1

theorem unfailed_tape_clause (a : View) (s : Writer Blob Append) (w : World) (τ : Nat → Nat)
    (h : RealUnfailed a s w) : RealUnfailed a s (w.withTape τ) :=
  ⟨⟨h.1.1.withTape τ, h.1.2⟩, h.2.1, h.2.2⟩

/-! ## The recovery calls -/

/-- `Recovery::open` on a fresh handle, with the count of the `Arc` it makes. -/
theorem open_clause_s
    (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World)
    (cap : Usize) (cr : cache.CacheRef) (p : core.num.nonzero.NonZero U16)
    (hf : Fresh nm c b size w) (hc : CacheOkC cr w) (hp : realOps.pageSize cr = pure p)
    (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    wpv (SafeAt (Keeps validData nm p.val.toNat (validData p.val.toNat c)))
      (call (realOps.open b size cap cr))
      (resultPost (fun r w' => RealOpenedS nm p.val.toNat c r w')
        (Keeps validData nm p.val.toNat (validData p.val.toNat c))) w := by
  have h1 := open_clause nm c b size w cap cr p hf hc hp hcap hroom
  obtain ⟨hidle, hfresh, hwf, ⟨f, hh, hle, hn, hl, ht, hlog, rfl⟩, hsize⟩ := hf
  have hheld : PagedSync.Held b.id f nm w := ⟨hfresh, hwf, ⟨hh, hn, hl, ht, hle⟩⟩
  obtain ⟨x, hx⟩ := hc
  have hps := page_size_eq hp
  have hpos : 0 < PagedSession.psC cr := by
    rw [hps]
    exact Nat.pos_of_ne_zero fun h => p.ne (UInt16.toNat_inj.mp (by rw [h]; rfl))
  have hcap' : PagedTip.nextMul (PagedTip.un cap) (PagedSession.psC cr) < 2 ^ 64 :=
    nextMul_lt hpos (by rw [hps]; exact hcap)
  have h2 : wp (call (realOps.open b size cap cr)) _ w :=
    PagedOpen.open_count_spec PagedInv.blobDropSafe_close hidle hheld hlog size hsize cap cr
      cr.page_size.ne hcap' (by omega) hx
  -- `Recovery::open` leaves the sync state `Clean` or `Dirty` (`Opened.state`).
  have h3 : wp (call (realOps.open b size cap cr))
      { ok := fun r _ => ∀ s, r = .Ok s → ∀ c', s.sync_state ≠ .Pending c'
        crash := fun _ => True } w := by
    show wp (Writer_Recovering.«open».closure_0 b size cap cr) _ w
    refine wp_mono (PagedAlways.wpv_open hidle hheld hlog size hsize cap cr cr.page_size.ne hcap'
      (by omega) hx).wp (fun r _ h => ?_) id (fun _ _ => trivial) id
    rintro s rfl c' hc'
    obtain ⟨hop, -, -⟩ := h
    rcases hop.state with h1 | h1 <;> rw [h1] at hc' <;> cases hc'
  refine ⟨wp_mono (Buf.wp_and (Buf.wp_and h1.1 h2) h3) (fun r w' hr => ?_) (fun h => h.1.1)
    (fun _ h => h.1.1) (fun h => h.1.1), h1.2⟩
  cases r with
  | Ok s => exact ⟨hr.1.1, ⟨.free, hr.1.2 s rfl⟩, hr.2 s rfl⟩
  | Err e => exact hr.1.1

/-- `recoverable_prefix_len` from 0 on what `Recovery::open` left: the scan keeps every cell. -/
theorem scan_clause_s
    (nm : BlobName) (ps : Nat) (c : Bytes) (r : Writer Blob Recovering)
    (w : World) (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (h : RealOpenedS nm ps c r w) :
    wpv (SafeAt (Keeps validData nm ps (validData ps c))) (call (realOps.scan r 0 buf o))
      { ok := fun n w' => RealOpenedS nm ps c r w' ∧ ∀ k, n = .Ok k →
          k.toNat = (validData ps c).size
        crash := CrashSafe (Keeps validData nm ps (validData ps c)) } w := by
  obtain ⟨ho, hso, hst⟩ := h
  have h1 := scan_clause nm ps c r w buf o ho
  obtain ⟨hr, -⟩ := ho
  obtain ⟨g, hinv, -⟩ := hr.inv
  have hcp : cpOf r + (if r.partial_page_state.isSome then 1 else 0) < 2 ^ 64 := by
    have h1 := PagedShrink.fits_cp hr.fits
    have h2 : cpOf r + 1 ≤ (cpOf r + 1) * (psOf r + 12) :=
      Nat.le_mul_of_pos_right _ (by omega)
    unfold fileMax dataOffset at h1
    split <;> omega
  have h2 : wp (call (realOps.scan r 0 buf o))
      { ok := fun _ w' => PagedScan.Quiet w w', panic := False,
        crash := fun w' => PagedOpen.NoNewCrash w w', div := False } w := by
    show wp (Writer.recoverable_prefix_len.closure_0 r 0 buf o) _ w
    rw [PagedScan.recoverable_prefix_len_eq]
    exact wp_mono (PagedScan.recoverable_prefix_len_at_most_spec hr.idle hinv.held.fresh
      hinv.held.plain.handle hinv.shape.ps_pos hcp 0 _ buf o) (fun _ _ h => h.1) id
      (fun _ h => h) id
  refine ⟨wp_mono (Buf.wp_and h1.1 h2)
    (fun n w' hn => ⟨⟨hn.1.1, hso.of_keeps hn.2.ro.keeps, hst⟩, hn.1.2⟩) (fun h => h.1)
    (fun _ h => h.1) (fun h => h.1), h1.2⟩

/-- `Recovery::truncate` to the scanned length leaves the sync state `Clean`: it ends with a
sync. -/
theorem truncate_clean {s : Writer Blob Recovering} {w : World} {nm : BlobName} {c0 : Bytes}
    (h : PagedClient.Reopened s w nm c0) (n : U64)
    (hn : n.toNat = PagedScan.scanOf s (PagedOpen.openImage (psOf s) c0) 0 (2 ^ 64 - 1)) :
    wp (Writer_Recovering.truncate.closure_0 s n)
      { ok := fun r _ => ∀ s', r = .Ok s' → cleanB s'.sync_state = true
        crash := fun _ => True } w := by
  obtain ⟨g, hinv, -, hvis, -⟩ := h.inv
  have hn' : n.toNat = PagedScan.scanOf s g.f.visible 0 (2 ^ 64 - 1) := by rw [hvis]; exact hn
  refine wp_mono (PagedScan.truncate_after_scan PagedInv.blobDropSafe_close hinv h.small h.fits
    (PagedScan.fullBelow_zero _ _) n (Nat.le_of_eq hn')) (fun r w' hr => ?_) id
    (fun _ _ => trivial) id
  rintro s' rfl
  exact hr.2.2.1

/-- `Recovery::truncate` to the scanned length, with the `Clean` state it leaves and the count
of the blob's `Arc`: of the cells that existed it changes only those of the tip. -/
theorem truncate_clause_c
    (nm : BlobName) (ps : Nat) (c : Bytes) (r : Writer Blob Recovering)
    (w : World) (k : U64) (h : RealOpenedS nm ps c r w) (hk : k.toNat = (validData ps c).size) :
    wpv (SafeAt (Keeps validData nm ps (validData ps c))) (call (realOps.truncate r k))
      (resultPost (fun r' w' => RealTrimmedC ⟨nm, ps, validData ps c, validData ps c⟩ r' w')
        (Keeps validData nm ps (validData ps c))) w := by
  obtain ⟨ho, hso, -⟩ := h
  have h1 := truncate_clause nm ps c r w k ho hk
  obtain ⟨hr, rfl⟩ := ho
  obtain ⟨g, hinv, -⟩ := hr.inv
  have h2 : wp (call (realOps.truncate r k)) _ w := truncate_clean hr k (by rw [hk, scan_eq hr])
  have h3 : wp (call (realOps.truncate r k)) _ w :=
    PagedShrink.truncate_cells_spec PagedInv.blobDropSafe_close k hinv hr.small hr.fits
  refine ⟨wp_mono (Buf.wp_and (Buf.wp_and h1.1 h2) h3) (fun x w' hx => ?_) (fun h => h.1.1)
    (fun _ h => h.1.1) (fun h => h.1.1), h1.2⟩
  cases x with
  | Ok r' =>
    obtain ⟨⟨hx1, hx2⟩, ⟨-, -, -, -, hbl, -⟩, hco, -⟩ := hx
    exact ⟨hx1, hx2 r' rfl, (hso.of_cellsOut hco hinv.out).of_blob hbl⟩
  | Err e => exact hx.1.1

/-- `From<Recovery>` of a handle `Recovery::truncate` returned: a writer with no failed sync. -/
theorem into_unfailed_clause (a : View) (r : Writer Blob Recovering) (w : World)
    (h : RealTrimmedC a r w) : ∃ s, realOps.into r = pure s ∧ RealUnfailed a s w := by
  obtain ⟨⟨hl, hps⟩, hcl, hso⟩ := h
  obtain ⟨he, hl'⟩ := PagedClient.live_toAppend hl
  refine ⟨PagedOpen.toAppend r, he, ⟨hl', hps⟩, noFailSt_of_ne (fun c hc => ?_) w, hso⟩
  have hr : r.sync_state = .Pending c := hc
  rw [hr] at hcl
  exact absurd hcl (by simp [cleanB])

/-- `Recovery::open` on a healthy run, from a fresh handle: Ok with a handle that `RealOpenedS`
describes. -/
theorem open_healthy_clause
    (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World)
    (cap : Usize) (cr : cache.CacheRef) (p : core.num.nonzero.NonZero U16)
    (hf : Fresh nm c b size w) (hc : CacheOkC cr w) (hp : realOps.pageSize cr = pure p)
    (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    wph (call (realOps.open b size cap cr))
      (okWith fun r w' => RealOpenedS nm p.val.toNat c r w') w := by
  have h1 := (open_clause_s nm c b size w cap cr p hf hc hp hcap hroom).1
  obtain ⟨hidle, hfresh, hwf, ⟨f, hh, hle, hn, hl, ht, hlog, rfl⟩, hsize⟩ := hf
  have hheld : PagedSync.Held b.id f nm w := ⟨hfresh, hwf, ⟨hh, hn, hl, ht, hle⟩⟩
  obtain ⟨x, hx⟩ := hc
  have hps := page_size_eq hp
  have hpos : 0 < PagedSession.psC cr := by
    rw [hps]
    exact Nat.pos_of_ne_zero fun h => p.ne (UInt16.toNat_inj.mp (by rw [h]; rfl))
  have hcap' : PagedTip.nextMul (PagedTip.un cap) (PagedSession.psC cr) < 2 ^ 64 :=
    nextMul_lt hpos (by rw [hps]; exact hcap)
  have h2 : wph (call (realOps.open b size cap cr)) { ok := fun r _ => ∃ s, r = .Ok s } w :=
    PagedRecover.wph_open hidle hheld hlog size hsize cap cr cr.page_size.ne hcap' (by omega) hx
  refine wph_mono (wph_and_wp h1 h2) (fun r w' hr => ?_) (fun h => h.1) (fun _ h => h.2)
    (fun h => h.1)
  obtain ⟨hr1, s, rfl⟩ := hr
  exact ⟨s, rfl, hr1⟩

/-- `recoverable_prefix_len` from 0 on a healthy run, on what `Recovery::open` left: Ok with the
length of the recovered bytes, the handle as before. -/
theorem scan_healthy_clause
    (nm : BlobName) (ps : Nat) (c : Bytes) (r : Writer Blob Recovering)
    (w : World) (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (h : RealOpenedS nm ps c r w) :
    wph (call (realOps.scan r 0 buf o))
      (okWith fun k w' => RealOpenedS nm ps c r w' ∧ k.toNat = (validData ps c).size) w := by
  have h1 := (scan_clause_s nm ps c r w buf o h).1
  have h2 : wph (call (realOps.scan r 0 buf o)) { ok := fun r _ => ∃ n, r = .Ok n } w :=
    PagedRecover.wph_scan_reopened h.1.1 buf o
  refine wph_mono (wph_and_wp h1 h2) (fun n w' hn => ?_) (fun h => h.1) (fun _ h => h.2)
    (fun h => h.1)
  obtain ⟨⟨hO, hk⟩, k, rfl⟩ := hn
  exact ⟨k, rfl, hO, hk k rfl⟩

/-- `Recovery::truncate` to the scanned length on a healthy run, on what `Recovery::open` and the
scan left: Ok with a recovery handle that `RealTrimmedC` describes. The scan proved every page
below the new end valid, and the page that holds the end valid far enough (`scanOf_premises`). -/
theorem truncate_healthy_clause
    (nm : BlobName) (ps : Nat) (c : Bytes)
    (r : Writer Blob Recovering) (w : World) (k : U64) (h : RealOpenedS nm ps c r w)
    (hk : k.toNat = (validData ps c).size) :
    wph (call (realOps.truncate r k))
      (okWith fun r' w' => RealTrimmedC ⟨nm, ps, validData ps c, validData ps c⟩ r' w') w := by
  have h1 := (truncate_clause_c nm ps c r w k h hk).1
  obtain ⟨⟨hr, rfl⟩, -, hst⟩ := h
  obtain ⟨g, hinv, -, hvis, -⟩ := hr.inv
  have hn : k.toNat = PagedScan.scanOf r g.f.visible 0 (2 ^ 64 - 1) := by
    rw [hvis, hk, scan_eq hr]
  have h2 : wph (call (realOps.truncate r k)) { ok := fun r' _ => ∃ s, r' = .Ok s } w :=
    PagedRecover.wph_truncate k hinv hr.small hr.fits hst fun _ =>
      (PagedScan.scanOf_premises hinv (PagedScan.fullBelow_zero _ _) (Nat.le_of_eq hn)).2
  refine wph_mono (wph_and_wp h1 h2) (fun t w' ht => ?_) (fun h => h.1) (fun _ h => h.2)
    (fun h => h.1)
  obtain ⟨ht1, s, rfl⟩ := ht
  exact ⟨s, rfl, ht1⟩

/-! ## The calls of a script -/

/-- Every call of a script on a healthy run, from a writer with no failed sync. -/
theorem call_healthy_clause
    (a : View) (s : Writer Blob Append) (w : World) (c : Call)
    (h : RealUnfailed a s w) (hp : ScriptOk a [c]) :
    wph (Spec.runScript realOps [c] s) (okWith fun s' w' => RealUnfailed (a.step c) s' w') w := by
  obtain ⟨⟨hl, hps⟩, hnf, hso⟩ := h
  obtain ⟨g, hi, -⟩ := hl.inv
  cases c with
  | append data =>
    obtain ⟨hfit, -⟩ := hp
    have hd' : (tipOf w s).size + data.size < psOf s := by
      rw [live_tip_size hl, hps]
      exact hfit
    have hb : Buf.Bufs w (PagedInv.handles s ++ []) := by
      rw [List.append_nil]
      exact hi.shape.tip.bufs
    have h1 : wp (Writer.append.closure_0 s data) _ w :=
      (append_clause a s w data ⟨hl, hps⟩ hfit).1
    have h2 := (PagedSession.append_small s w g hi data hd' hl.fits hb
      (Buf.safeAt_cellBlind _) hl.safeAt).1
    simp only [Spec.runScript]
    refine wph_of_wp ?_
    show wp (Writer.append.closure_0 s data >>= _) _ w
    rw [wp_bind]
    refine wp_mono (Buf.wp_and h1 h2) (fun r w' hr => ?_) (fun h => h.1) (fun _ h => h.1)
      (fun h => h.1)
    obtain ⟨⟨s', v, rfl, -, hrep⟩, ⟨v', b', heq, -, -, -, -, -, -, -, -, -, hrest, hco⟩⟩ := hr
    cases heq
    rw [Post.bind_ok, wp_pure]
    exact ⟨_, rfl, hrep, hnf.rest hrest, hso.of_cellsOut hco hi.out⟩
  | size =>
    obtain ⟨v, he, -⟩ := size_clause a s w ⟨hl, hps⟩
    simp only [Spec.runScript]
    rw [he, pure_bind]
    exact wph_pure ⟨s, rfl, ⟨hl, hps⟩, hnf, hso⟩
  | needsSync =>
    obtain ⟨b, he, -⟩ := needsSync_clause a s w ⟨hl, hps⟩
    simp only [Spec.runScript]
    rw [he, pure_bind]
    exact wph_pure ⟨s, rfl, ⟨hl, hps⟩, hnf, hso⟩
  | read buf off =>
    obtain ⟨hlo, hhi, -⟩ := hp
    have hlo' : cpOf s * psOf s ≤ off.toNat := by
      rw [live_cp_eq hl, hps]
      exact hlo
    have hw := PagedClient.live_read hl buf off hlo' hhi
    simp only [Spec.runScript]
    refine wph_of_wp ?_
    show wp (Writer.read_into.closure_0 s buf off >>= _) _ w
    rw [wp_bind]
    refine wp_mono hw (fun r w' hr => ?_) id (fun _ h => h) id
    rw [Post.bind_ok, wp_pure]
    exact ⟨s, rfl, ⟨hr.2.1, hps⟩, hnf.rest (PagedTip.Laws.Stays.rest hr.1),
      hso.of_cellsOut (Buf.CellsOut.of_stays hr.1) List.not_mem_nil⟩
  | tryRead buf off =>
    obtain ⟨hlo, hhi, -⟩ := hp
    have hlo' : cpOf s * psOf s ≤ off.toNat := by
      rw [live_cp_eq hl, hps]
      exact hlo
    have hw := PagedClient.live_try_read hl buf off hlo' hhi
    simp only [Spec.runScript]
    refine wph_of_wp ?_
    rw [wp_bind]
    refine wp_mono hw (fun r w' hr => ?_) id (fun _ h => h) id
    rw [Post.bind_ok, wp_pure]
    exact ⟨s, rfl, ⟨hr.2.1, hps⟩, hnf.rest (PagedTip.Laws.Stays.rest hr.1),
      hso.of_cellsOut (Buf.CellsOut.of_stays hr.1) List.not_mem_nil⟩
  | readAt off len =>
    obtain ⟨hl0, hlo, hhi, -⟩ := hp
    have hlo' : cpOf s * psOf s ≤ off.toNat := by
      rw [live_cp_eq hl, hps]
      exact hlo
    have hw := live_read_at hl off len hl0 hlo' hhi
    simp only [Spec.runScript]
    refine wph_of_wp ?_
    show wp (Writer.read_at.closure_0 s off len >>= _) _ w
    rw [wp_bind]
    refine wp_mono hw (fun r w' hr => ?_) id (fun _ h => h) id
    rw [Post.bind_ok, wp_pure]
    exact ⟨s, rfl, ⟨hr.2.1, hps⟩, hnf.rest (PagedTip.Laws.Stays.rest hr.1),
      hso.of_cellsOut (Buf.CellsOut.of_stays hr.1) List.not_mem_nil⟩
  | sync =>
    have h1 : wp (Writer.sync.closure_0 s) _ w := (sync_clause a s w ⟨hl, hps⟩).1
    have h3 := PagedInv.sync_cells_spec PagedInv.blobDropSafe_close s w g hi hl.fits hl.small
    have h2 := PagedInv.wph_sync s g hi hl.small hl.fits hnf
    simp only [Spec.runScript]
    show wph (Writer.sync.closure_0 s >>= _) _ w
    refine wph_bind (wph_mono (wph_and_wp (Buf.wp_and h1 h3) h2) (fun r w' hr => ?_)
      (fun h => h.2) (fun _ h => h.2) (fun h => h.2))
    obtain ⟨⟨hr1, hr3⟩, s', rfl, hnf'⟩ := hr
    obtain ⟨⟨-, -, -, hbl, -⟩, hco, -⟩ := hr3
    exact wph_pure ⟨s', rfl, hr1.1, hnf', (hso.of_cellsOut hco List.not_mem_nil).of_blob hbl⟩
  | startSync =>
    have h1 : wp (Writer.start_sync.closure_0 s) _ w := (startSync_clause a s w ⟨hl, hps⟩).1
    have h3 := PagedInv.start_sync_spec PagedInv.blobDropSafe_close s w g hi hl.fits hl.small
    have h2 := PagedInv.wph_start_sync s g hi hl.small hl.fits hnf
    simp only [Spec.runScript]
    show wph (Writer.start_sync.closure_0 s >>= _) _ w
    refine wph_bind (wph_mono (wph_and_wp (Buf.wp_and h1 h3) h2) (fun r w' hr => ?_)
      (fun h => h.2) (fun _ h => h.2) (fun h => h.2))
    obtain ⟨⟨hr1, hr3⟩, x, rfl, hnf'⟩ := hr
    obtain ⟨-, -, -, hbl, -, -, -, hco⟩ := hr3
    exact wph_pure ⟨x.1, rfl, started_clause _ _ _ hr1, hnf',
      (hso.of_cellsOut hco List.not_mem_nil).of_blob hbl⟩
  | waitForSync =>
    have h1 : wp (Writer.wait_for_sync.closure_0 s) _ w :=
      (waitForSync_clause a s w ⟨hl, hps⟩).1
    have h3 := PagedInv.wait_for_sync_spec PagedInv.blobDropSafe_close s w g hi
    have h2 := PagedInv.wph_wait_for_sync s hi.held hi.rel hnf
    simp only [Spec.runScript]
    show wph (Writer.wait_for_sync.closure_0 s >>= _) _ w
    refine wph_bind (wph_mono (wph_and_wp (Buf.wp_and h1 h3) h2) (fun r w' hr => ?_)
      (fun h => h.2) (fun _ h => h.2) (fun h => h.2))
    obtain ⟨⟨hr1, hr3⟩, rfl⟩ := hr
    obtain ⟨-, -, -, hco⟩ := hr3
    exact wph_pure ⟨_, rfl, hr1, noFailSt_waited _ _, hso.of_cellsOut hco List.not_mem_nil⟩

/-! ## `Writer::seal` -/

/--
`Writer::seal` of a live writer that holds the only reference to its blob, on a healthy run: Ok.

Premises: `Live s w nm A S`, no stored failure in the writer's sync state, and the count cell of
the blob's `Arc` holds 1 (`Sole`).
- Ok: on a healthy run. Err, panic, divergence: never there.
- crash: never. The only crash of seal on a healthy run is the abort of the clone of the blob's
  `Arc` in `sealed_handle` above `isize::MAX` references (`CountOver`). Wait and the start of the
  sync change no cell that existed, so the clone finds the count 1.
-/
theorem wph_seal
    {s : Writer Blob Append} {w : World} {nm : BlobName} {A S : Bytes}
    (h : Live s w nm A S) (hnf : NoFailSt s.sync_state w) (hso : Sole s w) :
    wph (Writer_Append.seal.closure_0 s) { ok := fun r _ => ∃ x, r = .Ok x } w := by
  refine (wph_congr_erase (PagedSnapshot.seal_erase s) _ _).mpr ?_
  obtain ⟨g, hi, -⟩ := h.inv
  have hw := Buf.wp_and (PagedClient.live_wait_for_sync h).1
    (PagedInv.wait_for_sync_spec PagedInv.blobDropSafe_close s w g hi)
  refine wph_bind (wph_mono (wph_and_wp hw (PagedInv.wph_wait_for_sync s hi.held hi.rel hnf))
    (fun r w1 hr => ?_) (fun h => h.2) (fun _ h => h.2.elim) (fun h => h.2))
  obtain ⟨⟨hr1, hr3⟩, rfl⟩ := hr
  obtain ⟨h1, -⟩ := hr1
  obtain ⟨-, -, -, hc1⟩ := hr3
  have hso1 := hso.of_cellsOut hc1 List.not_mem_nil
  obtain ⟨g1, hi1, -⟩ := h1.inv
  dsimp only [Post.bindH]
  have hs := Buf.wp_and (PagedClient.live_start_sync h1).1
    (PagedInv.start_sync_spec PagedInv.blobDropSafe_close _ w1 g1 hi1 h1.fits h1.small)
  refine wph_bind (wph_mono (wph_and_wp hs
    (PagedInv.wph_start_sync _ g1 hi1 h1.small h1.fits (noFailSt_waited _ _)))
    (fun r2 w2 hr => ?_) (fun h => h.2) (fun _ h => h.2.elim) (fun h => h.2))
  obtain ⟨⟨hr1', hr3'⟩, ⟨s2, hd⟩, rfl, -⟩ := hr
  obtain ⟨h2, hb2, -⟩ := hr1'
  obtain ⟨-, -, -, -, -, -, -, hc2⟩ := hr3'
  have hso2 : Sole s2 w2 := (hso1.of_cellsOut hc2 List.not_mem_nil).of_blob hb2
  dsimp only [Post.bindH]
  refine wph_of_wp (wp_mono (PagedSnapshot.live_seal_tail h2) (fun r w' hr => ?_) id
    (fun w' hc => hso2.not_countOver hc.2) id)
  obtain ⟨-, x, hx, -⟩ := hr
  exact ⟨_, hx⟩

/-- `Writer::seal` on a healthy run, from a writer with no failed sync: Ok. -/
theorem seal_healthy_clause
    (a : View) (s : Writer Blob Append) (w : World)
    (h : RealUnfailed a s w) :
    wph (call (realOps.«seal» s)) (okWith fun r w' => RealSRep ⟨a.ps, a.bytes⟩ r.1 w') w := by
  obtain ⟨⟨hl, hps⟩, hnf, hso⟩ := h
  have h1 : wp (Writer_Append.seal.closure_0 s) _ w := (seal_clause a s w ⟨hl, hps⟩).1
  refine wph_mono (wph_and_wp h1 (wph_seal hl hnf hso)) (fun r w' hr => ?_) (fun h => h.2)
    (fun _ h => h.2) (fun h => h.2)
  obtain ⟨hr1, x, rfl⟩ := hr
  exact ⟨x, rfl, hr1⟩

/-! ## The snapshots -/

/-- `Writer::try_snapshot` from a writer with no failed sync returns: its clone of the blob's
`Arc` finds the count 1. -/
theorem trySnapshot_unfailed_clause (a : View) (s : Writer Blob Append) (w : World)
    (h : RealUnfailed a s w) : wp (realOps.trySnapshot s) { ok := fun _ _ => True } w := by
  obtain ⟨⟨hl, -⟩, -, hso⟩ := h
  exact wp_mono (PagedSnapshot.live_try_snapshot hl) (fun _ _ _ => trivial) id
    (fun _ hc => hso.not_countOver hc.2) id

/-- `Writer::snapshot` from a writer with no failed sync returns: its clone of the blob's `Arc`
finds the count 1. -/
theorem snapshot_unfailed_clause (a : View) (s : Writer Blob Append) (w : World)
    (h : RealUnfailed a s w) : wp (call (realOps.snapshot s)) { ok := fun _ _ => True } w := by
  obtain ⟨⟨hl, -⟩, -, hso⟩ := h
  show wp (Writer_Append.snapshot.closure_0 s) _ w
  exact wp_mono (PagedSnapshot.live_snapshot hl) (fun _ _ _ => trivial) id
    (fun _ hc => hso.not_countOver hc.2) id

end Commonware.Proofs.Interface.Paged.Real
