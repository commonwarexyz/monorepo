import Commonware.Proofs.PagedWriterScanLoop
import Commonware.Proofs.PagedWriterPathTruncateSync
import Commonware.Proofs.PagedWriterOpen

/-!
# The forward scan of the paged writer under the writer invariant

`Recovery::open` validates only the last page of a blob. The fixed journal therefore runs
`open`, then `recoverable_prefix_len_at_most`, then `truncate` to a length at most the
scanned one. This file gives the scan in the terms of the writer invariant `Inv` and joins
the three steps.

```text
 open        Opened: Inv, idle, less than a page buffered. Pages below the last one unchecked
 scan        reads only: Inv and the disk unchanged in every outcome (scan_spec)
             Ok n: n = scanOf, and for every T <= n
               FullBelow T, LastCovers T       the premises of truncate   (scanOf_premises)
               n <= size                       nothing beyond the writer  (scanOf_le_size)
               current_page * ps <= n          gives AllFull              (scanOf_allFull)
 truncate    to any size <= n: Ok gives Inv, AllFull, exactly the first size bytes, all
             durable. Error or crash: the durable bytes below size are a recoverable prefix
             of every crash state                                         (scan_truncate_spec)
 all three   from Opened, the Ok postcondition of open                    (open_scan_truncate)
```

The pages below the one that holds byte `proven` are accepted without a read. That is the
one premise on the bytes: `FullBelow` at `proven`. It holds for `proven = 0`, and for a
`proven` that was a valid prefix before `open` (`fullBelow_openImage`).
-/

namespace Commonware.Proofs.PagedScan

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedOpen (ReadOnly NoNewCrash OpenEnv)
open Commonware.Proofs.PagedJournal (ValidPrefix PrefixHeld synced DurableLen pageResult_len)
open Commonware.Proofs.PagedShrink (FullBelow LastCovers truncatePost)

/-! ## The invariant over reads -/

section inv

variable {Phase : Type}

/--
Reads and buffer calls keep the writer invariant, with the same ghost: the disk is the same,
no cell of the start changed, the world is idle and fresh, and a stored reply of a completed
`start_sync` is still stored.
Hypothesis `hi`: the world was idle, so no started sync was in flight.
-/
theorem inv_quiet {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hi : w.pending = []) (hq : Quiet w w') : Inv s w' g := by
  have hrel : SyncRel s.blob.val.id g.f w' s.sync_state := by
    have h0 := h.rel
    revert h0
    generalize s.sync_state = st
    intro h0
    cases h0 with
    | clean _ hp => exact .clean hq.ro.idle hp
    | dirty _ => exact .dirty hq.ro.idle
    | busy t hb _ => rw [hi] at hb; cases hb
    | done t r _ hr hne hl => exact .done t r hq.ro.idle (hq.replies _ _ hr) hne hl
  have hk := Buf.keeps_mono hq.ro.keeps fun c hc =>
    List.mem_range.mpr (Buf.foot_lt h.shape.tip.bufs c hc)
  exact h.frame hk
    ⟨hq.ro.fresh, by rw [hq.ro.disk]; exact h.held.wf, by rw [hq.ro.disk]; exact h.held.plain⟩
    hrel fun ha ho =>
      ⟨alive_of_keeps_range ha hq.ro.keeps, by
        rw [Buf.foot_keeps (hs := handles s) h.shape.tip.bufs hk]; exact ho⟩

/-- The pages the scan may read lie inside the visible file. -/
theorem inv_vis_pages {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    g.f.visible.size =
      (cpOf s + if s.partial_page_state.isSome then 1 else 0) * (psOf s + 12) :=
  h.vis.size

/-- What the scan of the writer `s` returns on visible bytes `V`: `scanLen` at the page
size, `current_page` and `partial_page_state` of the writer. -/
def scanOf (s : Writer Blob Phase) (V : Bytes) (proven maxSize : Nat) : Nat :=
  scanLen (psOf s) V (cpOf s) s.partial_page_state.isSome proven maxSize

end inv


/-! ## The scan under the invariant -/

section scan

variable {Phase : Type}

/--
`recoverable_prefix_len_at_most` under the writer invariant, in an idle world. The scan only
reads: in every outcome the disk is the one it started with.

- Ok or error: the invariant holds again for the same writer and the same ghost, the world
  is idle and shows no new crash state. An Ok result is `scanOf` of the visible bytes.
- Crash, at any read: no crash state is new (`NoNewCrash`), so every `CrashSafe` fact of
  before still holds, such as `Inv.crashSafe`.
- It never panics and always ends.

Hypotheses: `Inv`, `hi` (idle world: no started sync of this writer is in flight), `hcp`
(`current_page + 1` fits a `u64`, which `Fits` implies).
Not covered: other tasks, a scan while a started sync is in flight.
-/
theorem scan_spec {s : Writer Blob Phase} {w : World} {g : Ghost} (hinv : Inv s w g)
    (hi : w.pending = []) (hcp : cpOf s + 1 < 2 ^ 64) (proven maxSize : U64)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    wp (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o)
      { ok := fun r w' => Inv s w' g ∧ w'.pending = [] ∧ NoNewCrash w w' ∧ ∀ n, r = .Ok n →
          n.toNat = scanOf s g.f.visible proven.toNat maxSize.toNat
        panic := False
        crash := fun w' => NoNewCrash w w'
        div := False } w := by
  have hcp' : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64 := by
    split <;> omega
  refine wp_mono (recoverable_prefix_len_at_most_spec hi hinv.held.fresh
    hinv.held.plain.handle hinv.shape.ps_pos hcp' proven maxSize buf o)
    (fun r w' h => ?_) id (fun _ h => h) id
  exact ⟨inv_quiet hinv hi h.1, h.1.ro.idle, h.1.ro.noNew hi, h.2⟩

/-- The unbounded scan `recoverable_prefix_len` under the invariant: `scan_spec` with the
limit `u64::MAX`. -/
theorem scan_unbounded_spec {s : Writer Blob Phase} {w : World} {g : Ghost}
    (hinv : Inv s w g) (hi : w.pending = []) (hcp : cpOf s + 1 < 2 ^ 64) (proven : U64)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    wp (Writer.recoverable_prefix_len.closure_0 s proven buf o)
      { ok := fun r w' => Inv s w' g ∧ w'.pending = [] ∧ NoNewCrash w w' ∧ ∀ n, r = .Ok n →
          n.toNat = scanOf s g.f.visible proven.toNat (2 ^ 64 - 1)
        panic := False
        crash := fun w' => NoNewCrash w w'
        div := False } w := by
  rw [recoverable_prefix_len_eq]
  exact scan_spec hinv hi hcp proven _ buf o

end scan

/-! ## What an Ok scan says about the visible bytes -/

section pure

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/--
The scanned length is a recoverable length of the visible bytes. Hypotheses: `Inv`, and
`hprov`: the pages below the one that holds byte `proven` are valid full pages. The code
accepts them without reading, so this premise stands for the caller's proof (a completed
sync). With `proven = 0` it is `fullBelow_zero`.
-/
theorem scanOf_validPrefix (hinv : Inv s w g) {proven : Nat}
    (hprov : FullBelow (psOf s) g.f.visible proven) (maxSize : Nat) :
    ValidPrefix (psOf s) g.f.visible (scanOf s g.f.visible proven maxSize) :=
  scanLen_validPrefix hinv.shape.ps_pos hprov (Nat.le_of_eq (inv_vis_pages hinv).symm)

/--
The premises of `truncate` from an Ok scan: for every `T` at most the scanned length the
pages below `T` are valid full pages (`FullBelow`) and a `T` inside a page ends inside a page
that validates far enough (`LastCovers`). The journal truncates to an item boundary at or
below the scanned length, hence every `T`.
-/
theorem scanOf_premises (hinv : Inv s w g) {proven : Nat}
    (hprov : FullBelow (psOf s) g.f.visible proven) {maxSize T : Nat}
    (hT : T ≤ scanOf s g.f.visible proven maxSize) :
    FullBelow (psOf s) g.f.visible T ∧ LastCovers (psOf s) g.f.visible (cpOf s) T :=
  scanLen_premises hinv.shape.ps_pos hprov (Nat.le_of_eq (inv_vis_pages hinv).symm) hT

/-- No longer length within the limit is recoverable: the scan returns the longest valid
prefix of the visible bytes that is at most `maxSize`. No premise on `proven`. -/
theorem scanOf_max (hinv : Inv s w g) {proven maxSize m : Nat}
    (hlt : scanOf s g.f.visible proven maxSize < m) (hm : m ≤ maxSize) :
    ¬ ValidPrefix (psOf s) g.f.visible m :=
  scanLen_max hinv.shape.ps_pos (inv_vis_pages hinv) hlt hm

end pure


section size

open Commonware.Proofs.PagedJournal (div_mod_page)

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/-- The scan never returns more than the writer holds: "The scan clamps to the pages
physically present, so it can never exceed the size." -/
theorem scanOf_le_size (hinv : Inv s w g) (proven maxSize : Nat) :
    scanOf s g.f.visible proven maxSize ≤ PagedInv.sizeOf s := by
  obtain ⟨tot, htd⟩ : ∃ tot, tot = scanTotal (psOf s) (cpOf s) s.partial_page_state.isSome
    maxSize := ⟨_, rfl⟩
  obtain ⟨st, hsd⟩ : ∃ st, st = scanStart (psOf s) (cpOf s) s.partial_page_state.isSome
    proven maxSize := ⟨_, rfl⟩
  have hst : st ≤ tot := by rw [hsd, htd]; exact scanStart_le_total _ _ _ _ _
  have hsc : st ≤ cpOf s := by rw [hsd]; exact scanStart_le_cp _ _ _ _ _
  have htot : tot ≤ cpOf s + if s.partial_page_state.isSome then 1 else 0 := by
    rw [htd]; exact Nat.min_le_left _ _
  rw [hinv.shape.sizeOf_eq]
  unfold scanOf scanLen
  rw [← htd, ← hsd]
  refine Nat.le_trans (Nat.min_le_left _ _) ?_
  obtain ⟨q, h1, h2, h3, h4⟩ := fwdLen_stop (psOf s) g.f.visible (tot - st) st
  rw [Nat.add_sub_cancel' hst] at h2 h4
  by_cases hP : s.partial_page_state.isSome = true
  · obtain ⟨a, hp⟩ := Option.isSome_iff_exists.mp hP
    obtain ⟨hres, hlt, -, hlen, -⟩ := hinv.vis.part a hp
    simp only [hP, ite_true] at htot
    have hq : q ≤ cpOf s := by
      rcases Nat.lt_or_ge (cpOf s) q with hlt' | hge
      · obtain ⟨a', ha', hl'⟩ := h3 (cpOf s) hsc hlt'
        rw [hres] at ha'
        cases ha'
        omega
      · exact hge
    have hqm : q * psOf s ≤ cpOf s * psOf s := Nat.mul_le_mul_right _ hq
    rcases h4 with ⟨h5, -⟩ | ⟨b, -, h6, h7, h8⟩
    · omega
    · rcases Nat.eq_or_lt_of_le hq with rfl | hlt2
      · rw [hres] at h6
        cases h6
        omega
      · have := Nat.mul_le_mul_right (psOf s) (show q + 1 ≤ cpOf s from hlt2)
        rw [Nat.succ_mul] at this
        omega
  · simp only [hP, Bool.false_eq_true, ite_false, Nat.add_zero] at htot
    have hb := (fwdLen_bounds (psOf s) g.f.visible (tot - st) st).2
    rw [Nat.add_sub_cancel' hst] at hb
    have := Nat.mul_le_mul_right (psOf s) htot
    omega

/--
A scan that reaches `current_page` shows that every page below it is a valid full page:
`AllFull`, without a truncate. This is the branch of the journal that keeps a blob whose
scanned length is its size. Hypotheses: `Inv`, `hprov` (see `scanOf_validPrefix`).
-/
theorem scanOf_allFull (hinv : Inv s w g) {proven maxSize : Nat}
    (hprov : FullBelow (psOf s) g.f.visible proven)
    (h : cpOf s * psOf s ≤ scanOf s g.f.visible proven maxSize) : AllFull s g.f.visible := by
  intro i hi
  refine (scanOf_premises hinv hprov h).1 i ?_
  rw [Nat.mul_div_cancel _ hinv.shape.ps_pos]
  exact hi

/-- Under `AllFull`, with every buffered byte flushed, the whole length of the writer is a
recoverable length of the visible bytes. -/
theorem validPrefix_size (hinv : Inv s w g) (hfull : AllFull s g.f.visible) (hfl : Flushed s) :
    ValidPrefix (psOf s) g.f.visible (PagedInv.sizeOf s) := by
  have hfl := hinv.shape.flushed_tip hfl
  have hps := hinv.shape.ps_pos
  have hsz := inv_vis_pages hinv
  have hsmall : (tipOf w s).size < psOf s := by
    rcases Nat.eq_zero_or_pos (tipOf w s).size with h0 | hpos
    · omega
    · obtain ⟨a, ha, hal⟩ := hfl (by omega)
      obtain ⟨-, hlt, -⟩ := hinv.vis.part a ha
      omega
  obtain ⟨hq, hm⟩ := div_mod_page (K := cpOf s) hps hsmall
  rw [hinv.shape.sizeOf_eq]
  refine ⟨fun i hi => ?_, fun hr => ?_⟩
  · rw [hq] at hi
    exact ⟨Commonware.Proofs.PagedJournal.FullPage.inside (hfull i hi), hfull i hi⟩
  · rw [hm] at hr
    obtain ⟨a, ha, hal⟩ := hfl hr
    obtain ⟨hres, -⟩ := hinv.vis.part a ha
    rw [ha] at hsz
    rw [hq, hm]
    exact ⟨by simp only [Option.isSome_some, ite_true] at hsz; omega, a, hres, by omega⟩

/--
The scan of a healthy writer returns its length: when every page below `current_page` is a
valid full page and every buffered byte reached the blob, the result is `Writer::size`, or
`max_size` when that is less. No premise on `proven`. This is the doc sentence "returns the
full logical size when every page is well-formed".
-/
theorem scanOf_of_allFull (hinv : Inv s w g) (hfull : AllFull s g.f.visible) (hfl : Flushed s)
    (proven maxSize : Nat) :
    scanOf s g.f.visible proven maxSize = min (PagedInv.sizeOf s) maxSize := by
  have h1 := scanOf_le_size hinv proven maxSize
  have h2 : scanOf s g.f.visible proven maxSize ≤ maxSize := scanLen_le_max _ _ _ _ _ _
  rcases Nat.lt_or_ge (scanOf s g.f.visible proven maxSize) (min (PagedInv.sizeOf s) maxSize)
    with hlt | hge
  · exact absurd ((validPrefix_size hinv hfull hfl).mono (Nat.min_le_left _ _))
      (scanOf_max hinv hlt (Nat.min_le_right _ _))
  · omega

end size


/-! ## Scan, then truncate -/

section compose

open Commonware.Proofs.PagedShrink (TruncCut truncCut_durable_below truncate_keeps_synced_prefix
  fits_cp)

variable {s : Writer Blob Recovering} {w : World} {g : Ghost}

/-- Every crash state of `w'` holds the bytes the ghost `g` made durable, cut at `T`, as a
recoverable prefix: nothing durable below `T` is lost. -/
def keptBelow (s : Writer Blob Recovering) (g : Ghost) (T : Nat) (w' : World) : Prop :=
  CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
    ((synced (psOf s) g).extract 0 (min T (syncedLen (psOf s) g)))) w'

/-- The validity part of `keptBelow`, the form the journal uses: every crash state has a
valid prefix of `min T syncedLen` bytes. -/
theorem keptBelow.valid (hinv : Inv s w g) {T : Nat} {w' : World} (h : keptBelow s g T w') :
    CrashSafe (FileIn s.blob.val.id g.nm
      (ValidPrefix (psOf s) · (min T (syncedLen (psOf s) g)))) w' := by
  refine CrashSafe.file_mono (fun c hc => ?_) h
  have hv := hc.valid
  rw [Array.size_extract, (Commonware.Proofs.PagedJournal.Inv.covers hinv).synced_size,
    Nat.sub_zero, Nat.min_eq_left (Nat.min_le_right _ _)] at hv
  exact hv

/--
A world that shows no crash state beyond those of `w` keeps the durable bytes below every
length the scan can return. So a crash in the middle of the scan, or an error of it, loses
nothing below the length the journal would have truncated to.
Hypotheses: `Inv` in `w`, `hprov` (see `scanOf_validPrefix`), `hT`.
-/
theorem kept_of_noNew (hinv : Inv s w g) {proven maxSize T : Nat}
    (hprov : FullBelow (psOf s) g.f.visible proven)
    (hT : T ≤ scanOf s g.f.visible proven maxSize) {w' : World} (hn : NoNewCrash w w') :
    keptBelow s g T w' := by
  obtain ⟨hfb, hlc⟩ := scanOf_premises hinv hprov hT
  refine CrashSafe.file_mono (fun c hc => ?_) (hn.crashSafe hinv.crashSafe)
  exact truncCut_durable_below hinv (Nat.le_trans hT (scanOf_le_size hinv _ _)) hfb hlc
    (Or.inl (Or.inl hc))

/--
The postcondition of `truncate(size)` for a `size` at most the scanned length, started with
ghost `g`.

Ok: the invariant holds for the returned writer on the same blob and cache, every page below
`current_page` is a valid full page (`AllFull`), the writer holds exactly the first `size`
logical bytes of before, and all of them are durable (`syncedLen` is `size`, the state is
`Clean` and `Flushed`). Error or crash: `keptBelow` at `size`. No panic.
-/
def scanTruncPost (w : World) (s : Writer Blob Recovering) (g : Ghost) (size : U64) :
    Post (core.result.Result (Writer Blob Recovering) RErr) where
  ok r w' :=
    match r with
    | .Ok s' =>
      (∃ g', Inv s' w' g' ∧ g'.nm = g.nm ∧ AllFull s' g'.f.visible ∧
        dataOf w' s' g'.f = (dataOf w s g.f).extract 0 size.toNat ∧
        syncedLen (psOf s') g' = size.toNat) ∧
        PagedInv.sizeOf s' = size.toNat ∧ cleanB s'.sync_state = true ∧ Flushed s' ∧
        s'.blob = s.blob ∧ s'.cache_ref = s.cache_ref
    | .Err _ => keptBelow s g size.toNat w'
  panic := False
  crash w' := keptBelow s g size.toNat w'
  div := False

variable [core.marker.Destruct Blob]

/--
`Recovery::truncate` to a size at most the scanned length, from the invariant alone. The
premises `FullBelow` and `LastCovers` of `truncate_keeps_synced_prefix` are discharged by the pure
scan result: no page below `current_page` is assumed valid beyond the pages below `proven`.

Hypotheses: `hdrop` (destructor of the blob), `Inv`,
`SmallTip` and `Fits` (as for `truncate_sync_spec`), `hprov`, and `hsize`: the size is at
most `scanOf`, which is what an Ok scan returned (`scan_spec`).
Not covered: termination of `truncate` (its post allows divergence), other tasks.
-/
theorem truncate_after_scan (hdrop : BlobDropSafe) (hinv : Inv s w g) (hsmall : SmallTip s)
    (hfits : Fits s) {proven maxSize : Nat} (hprov : FullBelow (psOf s) g.f.visible proven)
    (size : U64) (hsize : size.toNat ≤ scanOf s g.f.visible proven maxSize) :
    wp (Writer_Recovering.truncate.closure_0 s size) (scanTruncPost w s g size) w := by
  have hle := scanOf_le_size hinv proven maxSize
  have hmin : min size.toNat (PagedInv.sizeOf s) = size.toNat := Nat.min_eq_left (by omega)
  obtain ⟨hfb, hlc⟩ := scanOf_premises hinv hprov hsize
  refine wp_mono (truncate_keeps_synced_prefix hdrop size hinv hsmall hfits
    (by rw [hmin]; exact hfb) (by rw [hmin]; exact hlc)) (fun r w' h => ?_) id (fun _ h => h) id
  cases r with
  | Err e => exact h
  | Ok s' =>
    obtain ⟨⟨g', hI', hnm, hd, -, hfa⟩, hsz, hcl, hfl, hb, hc⟩ := h
    rw [hmin] at hd hsz hfa
    exact ⟨⟨g', hI', hnm, hfa hfb, hd,
      by rw [Commonware.Proofs.PagedJournal.Inv.syncedLen_clean hI' hcl hfl, hsz]⟩,
      hsz, hcl, hfl, hb, hc⟩

end compose


/-! ## Open, scan, truncate -/

section recover

open Commonware.Proofs.PagedShrink (fits_cp)
open Commonware.Proofs.PagedOpen (Opened openImage openTip_size_lt)

variable [core.marker.Destruct Blob] {s : Writer Blob Recovering}
  {w : World} {g : Ghost}

/--
The postcondition of the scan in the terms of the journal, started in world `w` with ghost
`g`.

- Every return: the invariant holds for the same writer and ghost in an idle world that
  shows no new crash state.
- Ok `n`: `n` is `scanOf`. If `n` reaches `current_page` every page below it is a valid full
  page already (`AllFull`). And `truncate` to any `size` at most `n`, run in the world the
  scan left, meets `scanTruncPost`: `AllFull` and all `size` bytes durable after Ok, nothing
  durable below `size` lost otherwise.
- Crash: no new crash state. It never panics and always ends.
-/
def scanJournalPost (s : Writer Blob Recovering) (g : Ghost) (w : World)
    (proven maxSize : U64) : Post (RRes U64) where
  ok r w1 := Inv s w1 g ∧ w1.pending = [] ∧ NoNewCrash w w1 ∧ ∀ n, r = .Ok n →
    n.toNat = scanOf s g.f.visible proven.toNat maxSize.toNat ∧
      (cpOf s * psOf s ≤ n.toNat → AllFull s g.f.visible) ∧
      ∀ size : U64, size.toNat ≤ n.toNat →
        wp (Writer_Recovering.truncate.closure_0 s size) (scanTruncPost w1 s g size) w1
  panic := False
  crash w1 := NoNewCrash w w1
  div := False

/--
Scan, then truncate, as one statement about the extracted code: the recovery sequence of the
fixed journal on one blob after `open`. `recoverable_prefix_len_at_most` changes nothing, and
after an Ok result `n` a `truncate` to any size at most `n` (the journal rounds `n` down to
whole items) returns a writer that satisfies the invariant with `AllFull`, holds exactly the
first `size` bytes, all durable. Wherever the sequence stops otherwise, every crash state
holds the durable bytes below `size` as a recoverable prefix (`kept_of_noNew` for the scan,
`scanTruncPost` for `truncate`).

Hypotheses: `hdrop` (destructor of the blob), `Inv`, `hi` (idle world), `SmallTip`, `Fits`,
and `hprov`: the pages below the one that holds byte `proven` are valid full pages. The code does not read them. For `proven = 0`
the premise is `fullBelow_zero`.
Not covered: other tasks, a tip of a page or more.
-/
theorem scan_truncate_spec (hdrop : BlobDropSafe) (hinv : Inv s w g) (hi : w.pending = [])
    (hsmall : SmallTip s) (hfits : Fits s) (proven maxSize : U64)
    (hprov : FullBelow (psOf s) g.f.visible proven.toNat)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    wp (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o)
      (scanJournalPost s g w proven maxSize) w := by
  have hcp : cpOf s + 1 < 2 ^ 64 := by
    have h1 := fits_cp hfits
    have h2 : cpOf s + 1 ≤ (cpOf s + 1) * (psOf s + 12) := Nat.le_mul_of_pos_right _ (by omega)
    unfold fileMax dataOffset at h1
    omega
  refine wp_mono (scan_spec hinv hi hcp proven maxSize buf o) (fun r w1 h => ?_) id
    (fun _ h => h) id
  obtain ⟨hinv1, hi1, hnn, hn⟩ := h
  refine ⟨hinv1, hi1, hnn, fun n hr => ?_⟩
  have hne := hn n hr
  refine ⟨hne, fun hc => scanOf_allFull hinv hprov (by rw [← hne]; exact hc), fun size hs => ?_⟩
  exact truncate_after_scan hdrop hinv1 hsmall hfits hprov size (by rw [← hne]; exact hs)

omit [core.marker.Destruct Blob] in
/-- After an Ok `truncate` of `scanTruncPost` the new length is durable in the form the
journal uses (`DurableLen`), so every crash state has a valid prefix of that length. -/
theorem scanTruncPost_durable {size : U64} {s' : Writer Blob Recovering} {w' : World}
    (h : (scanTruncPost w s g size).ok (.Ok s') w') : DurableLen s' w' g.nm size.toNat := by
  obtain ⟨⟨g', hI, hnm, hfull, -, hsl⟩, -⟩ := h
  exact ⟨g', hI, hfull, hnm, Nat.le_of_eq hsl.symm⟩

/--
Open, scan, truncate. Start from `Opened`, the Ok postcondition of `Recovery::open`
(`open_spec`), which says nothing about the pages below the last valid one. Then the scan and
a `truncate` to at most its result meet `scanJournalPost`: the returned writer satisfies the
invariant with `AllFull`, and nothing below the new size is lost. After `open` every byte the
writer holds is durable (`syncedLen` is its size), so "the durable bytes below `size`" are
the first `size` bytes of the opened writer.

Hypotheses: `Opened` (from `open_spec`), `Fits` (the file limit of the model, one more page
than `open_spec` asks), `hprov` on the image `open` left, `hdrop`.
Not covered: see `scan_truncate_spec`.
-/
theorem open_scan_truncate (hdrop : BlobDropSafe) {b : Blob} {nm : BlobName}
    {cr : cache.CacheRef} {c0 : Bytes} {w1 : World} (hop : Opened b nm cr c0 s w1)
    (hfits : Fits s) (proven maxSize : U64)
    (hprov : FullBelow (psOf s) (openImage (psOf s) c0) proven.toNat)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    ∃ g, Inv s w1 g ∧ g.nm = nm ∧ g.f.visible = openImage (psOf s) c0 ∧
      syncedLen (psOf s) g = PagedInv.sizeOf s ∧
      wp (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o)
        (scanJournalPost s g w1 proven maxSize) w1 := by
  obtain ⟨g, hinv, hnm, hvis, -, hsl, -⟩ := hop.inv
  have hsmall : SmallTip s := by
    unfold SmallTip
    rw [← hinv.shape.tip_size, hop.tip]
    exact openTip_size_lt hinv.shape.ps_pos
  exact ⟨g, hinv, hnm, hvis, hsl, scan_truncate_spec hdrop hinv hop.idle hsmall hfits proven
    maxSize (by rw [hvis]; exact hprov) buf o⟩

end recover


/-! ## A prefix that was valid before `open` -/

section before

open Commonware.Proofs.PagedOpen (openImage keptPages partScan open_retains partScan_some
  after_invalid)

/-- A valid page that lies inside the bytes `open` starts from is one of the kept pages. -/
theorem valid_lt_kept {ps : Nat} {c0 : Bytes} {i : Nat} {x : ActiveChecksum}
    (hin : (i + 1) * (ps + 12) ≤ c0.size) (hx : pageResult (pageAt ps c0 i) = some x) :
    i < keptPages ps c0 := by
  rcases Nat.lt_or_ge i (keptPages ps c0) with h | h
  · exact h
  · have hi : i < c0.size / (ps + 12) := (Nat.le_div_iff_mul_le (by omega)).mpr hin
    rw [after_invalid ps c0 i h hi] at hx
    cases hx

/-- A kept page that validates in `c0` validates to the same checksum in the image `open`
leaves, and lies inside it. -/
theorem openImage_page {ps : Nat} {c0 : Bytes} {i : Nat} {x : ActiveChecksum}
    (hi : i < keptPages ps c0) (hx : pageResult (pageAt ps c0 i) = some x) :
    (i + 1) * (ps + 12) ≤ (openImage ps c0).size ∧
      pageResult (pageAt ps (openImage ps c0) i) = some x := by
  obtain ⟨hsz, hbelow, hfull, hpart⟩ := open_retains ps c0
  refine ⟨by rw [hsz]; exact Nat.mul_le_mul_right _ hi, ?_⟩
  rcases Nat.lt_or_ge (i + 1) (keptPages ps c0) with hlt | hge
  · rw [hbelow i hlt]
    exact hx
  · have hie : i = keptPages ps c0 - 1 := by omega
    subst hie
    cases hp : partScan ps c0 with
    | none => rw [(hfull hp (by omega)).1]; exact hx
    | some y =>
      obtain ⟨-, hy, -⟩ := partScan_some hp
      rw [hx] at hy
      cases hy
      exact (hpart y hp).2.1

/--
A length that was a valid prefix of the bytes `open` started from is a valid prefix of the
image it leaves. So the durability the journal recorded before a crash (`ValidPrefix` of
every crash state, `DurableLen.crashSafe`) gives the premise on `proven` of the scan after
the next `open`. No hypotheses beyond the valid prefix.
-/
theorem validPrefix_openImage {ps : Nat} {c0 : Bytes} {D : Nat} (h : ValidPrefix ps c0 D) :
    ValidPrefix ps (openImage ps c0) D := by
  refine ⟨fun i hi => ?_, fun hr => ?_⟩
  · obtain ⟨hin, a, ha, hal⟩ := h.1 i hi
    obtain ⟨h1, h2⟩ := openImage_page (valid_lt_kept hin ha) ha
    exact ⟨h1, a, h2, hal⟩
  · obtain ⟨hin, x, hx, hl⟩ := h.2 hr
    obtain ⟨h1, h2⟩ := openImage_page (valid_lt_kept hin hx) hx
    exact ⟨h1, x, h2, hl⟩

/-- The premise `hprov` of `open_scan_truncate` for a `proven` that was a valid prefix before
`open`. -/
theorem fullBelow_openImage {ps : Nat} {c0 : Bytes} {D : Nat} (h : ValidPrefix ps c0 D) :
    FullBelow ps (openImage ps c0) D :=
  (premises_of_validPrefix (validPrefix_openImage h) 0).1

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/--
The scan never returns less than a length that is known to be a valid prefix of the visible
bytes, up to the limit. So "valid < acknowledged" in the journal means the acknowledged
bytes are not a valid prefix. Hypotheses: `Inv`, the valid prefix.
-/
theorem scanOf_ge_of_valid (hinv : Inv s w g) {D : Nat}
    (hv : ValidPrefix (psOf s) g.f.visible D) (proven maxSize : Nat) :
    min D maxSize ≤ scanOf s g.f.visible proven maxSize := by
  rcases Nat.lt_or_ge (scanOf s g.f.visible proven maxSize) (min D maxSize) with hlt | hge
  · exact absurd (hv.mono (Nat.min_le_left _ _)) (scanOf_max hinv hlt (Nat.min_le_right _ _))
  · exact hge

end before

end Commonware.Proofs.PagedScan
