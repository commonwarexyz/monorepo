import Commonware.Proofs.PagedWriterClient
import Commonware.Proofs.PagedWriterSession
import Commonware.Proofs.PagedWriterAlwaysOpen
import Commonware.Proofs.PagedWriterAlwaysScan
import Commonware.Proofs.PagedWriterAlwaysTruncate
import Commonware.Proofs.PagedScanAlways

/-!
# Recovery of a paged blob re-establishes the invariant

A caller recovers a blob with three generated calls and one conversion: `Recovery::open`,
the forward scan `Writer::recoverable_prefix_len`, `Recovery::truncate` to the scanned length
and `From<Recovery>`. Each call is stated on its own, from the state the previous one leaves.

```text
 handle with durable bytes c0, nothing logged
   Recovery::open        Ok: Reopened s w nm c0
   recoverable_prefix_len   Reopened s w nm c0 on every return, Ok n: n is the scan of c0
   Recovery::truncate n  Ok: Live s w nm V V             V = validData ps c0
   From<Recovery>        Live (toAppend s) w nm V V
 every visited world of every call: Recoverable id nm ps V
```

`V` is the longest valid prefix of `c0`, as logical bytes. A crash content `c0` that holds
`S` (`Recoverable S`, what `Live` leaves at every crash point) has `S` as a prefix of `V`
(`recovers_synced`): recovery loses nothing a completed sync covered.
-/

namespace Commonware.Proofs.PagedClient

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedJournal (PrefixHeld IsPre synced)
open Commonware.Proofs.PagedTip (un nextMul)
open Commonware.Proofs.PagedOpen (OpenEnv Opened OpenSafe openImage openPost openTip_size_lt
  openImage_safe toAppend from_eq inv_toAppend)
open Commonware.Proofs.PagedScan (scanOf scan_unbounded_spec keptBelow fullBelow_zero
  scanOf_le_size scanOf_premises)
open Commonware.Proofs.PagedSession (psC validData validLen validData_held held_pre
  keeps_of_openSafe dur_holds_scanned validData_openImage validLen_le openSafe_size_le
  synced_eq_data)

/-- The destructor of the blob handle in this file is `Blob.close`. -/
example : (inferInstance : core.marker.Destruct Blob) = ⟨Blob.close⟩ := rfl

/-! ## The recovery writer -/

/--
The writer `Recovery::open` returned for a blob named `nm` whose durable bytes were `c0`.
The invariant holds for a ghost that sees the image `open` left, all of it durable, nothing
is pending, less than one page is buffered, and `c0` plus one page fits the file limit.
-/
structure Reopened (s : Writer Blob Recovering) (w : World) (nm : BlobName) (c0 : Bytes) :
    Prop where
  inv : ∃ g, Inv s w g ∧ g.nm = nm ∧ g.f.visible = openImage (psOf s) c0 ∧
    syncedLen (psOf s) g = PagedInv.sizeOf s
  idle : w.pending = []
  small : SmallTip s
  fits : Fits s
  room : c0.size + (psOf s + 12) + dataOffset ≤ fileMax

section reopened

variable {s : Writer Blob Recovering} {w : World} {nm : BlobName} {c0 : Bytes}

/-- The scan of the image `open` left stops inside the range of `u64`. -/
theorem Reopened.scan_bound {g : Ghost} (h : Reopened s w nm c0)
    (hvis : g.f.visible = openImage (psOf s) c0) :
    validLen (psOf s) g.f.visible ≤ 2 ^ 64 - 1 := by
  have h1 := PagedSession.validLen_le (psOf s) g.f.visible
  have h2 : g.f.visible.size / (psOf s + 12) * psOf s ≤ g.f.visible.size :=
    Nat.le_trans (Nat.mul_le_mul_left _ (Nat.le_add_right _ 12)) (Nat.div_mul_le_self _ _)
  have hvs : g.f.visible.size ≤ c0.size := by
    rw [hvis]
    exact openSafe_size_le (openImage_safe _ _)
  have hr := h.room
  unfold fileMax dataOffset at hr
  omega

/-- A recovery writer is safe: every crash of its world leaves the longest valid prefix of
`c0` as a recoverable prefix. -/
theorem Reopened.safeAt (h : Reopened s w nm c0) :
    SafeAt (Recoverable s.blob.val.id nm (psOf s) (validData (psOf s) c0)) w := by
  obtain ⟨g, hinv, hnm, hvis, hsl⟩ := h.inv
  obtain ⟨-, hdur⟩ := dur_holds_scanned hinv hsl (h.scan_bound hvis)
  have hVD : validData (psOf s) g.f.visible = validData (psOf s) c0 := by
    rw [hvis]
    exact validData_openImage hinv.shape.ps_pos c0
  have h0 := hinv.crashSafe
  rw [hnm] at h0
  refine ⟨(PagedAlways.safeAt_of_inv hinv).tame, CrashSafe.file_mono (fun c hc => ?_) h0⟩
  rw [← hVD]
  exact hdur c hc

end reopened

/-! ## The three calls of recovery -/

section calls

open Commonware.Proofs.PagedFootOps
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedShrink (truncate_eq truncateM size_eq_sizeOf u64_lt fits_cp)

/-- An `Ok` return of `Recovery::truncate` with less than one page buffered keeps less than one
page buffered and the flush inside the file limit. -/
theorem until_truncate_shape [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) {w0 : World} (hs : Shape s w0)
    (hsm : SmallTip s)
    (hfit : Fits s) (hst : TkOk s.sync_state) (size : U64) :
    (Writer_Recovering.truncate.closure_0 s size).Until (OwnBlob s.blob.val.id) (fun _ => False)
      (fun r => ∀ s', r = .Ok s' → SmallTip s' ∧ Fits s') := by
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hs hsm hfit
  rw [truncate_eq]
  unfold truncateM
  refine M.until_onDrop (within_drop_writer within_drop_close s) ?_
  rw [hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · simp only [hlt, decide_true, ite_true]
    refine (until_shrink_shape within_drop_close s hs.fields hsm hfit hst size hlt).bind
      fun r hr => ?_
    cases r with
    | Err e => exact M.until_pure _ fun _ h => nomatch h
    | Ok s1 =>
      obtain ⟨hb, hs1, hsm1, hfit1, hq1⟩ := hr s1 rfl
      exact (until_id (by rw [hb]) (until_sync_shape within_drop_close s1 hs1 hsm1 hfit1
        (tkOk_of_quiet hq1))).mono fun _ h s' hs' =>
          let ⟨_, _, _, h1, h2, _⟩ := h s' hs'
          ⟨h1, h2⟩
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    exact (until_sync_shape within_drop_close s hs.fields hsm hfit hst).mono fun _ h s' hs' =>
      let ⟨_, _, _, h1, h2, _⟩ := h s' hs'
      ⟨h1, h2⟩

/--
`Recovery::open` of a blob whose durable bytes are `c0`, all durable.

Premises: an idle world in which `b` is a plain handle of a fresh, well formed world, its
file is named `nm` and logs nothing (`hi`, `hh`, `hlog`). `hsize`: the size argument is the
length of `c0`. `hps0`: the page size is not zero, as every `NonZeroU16` is (`NonZero.ne`).
`hcap`: the capacity rounded to pages fits `usize`. `hroom`: `c0` plus one page fits
the file limit of the model. `hid`: the id counter of the cache exists.
Outcomes.
- Ok `s`: `Reopened s w' nm c0`, the blob `b` and the cache `cr`.
- Err: every crash state holds `V = validData c0`.
- Panic: never. Crash: every crash state holds `V`. Divergence: never.
- Every visited world, for every fuel: every crash state holds `V`.
-/
theorem live_open
    {w : World} {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (PagedBuild.WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (psC cr) < 2 ^ 64)
    (hroom : f.durable.size + (psC cr + 12) + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wpv (SafeAt (Recoverable b.id nm (psC cr) (validData (psC cr) f.durable)))
      (Writer_Recovering.«open».closure_0 b size cap cr)
      (livePost b.id nm (psC cr) (validData (psC cr) f.durable) fun s w' =>
        Reopened s w' nm f.durable ∧ s.blob.val = b ∧ s.cache_ref = cr) w := by
  have hps : 0 < psC cr := Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  have hD0 := validData_held hps f.durable
  have hconv : ∀ c, OpenSafe (psC cr) f.durable c →
      PrefixHeld (psC cr) c (validData (psC cr) f.durable) :=
    fun c hc => (keeps_of_openSafe hc).held hps hD0
  have hv := PagedAlways.wpv_open hi hh hlog size hsize cap cr hps0 hcap (by omega) hid
  refine ⟨wp_mono hv.wp (fun r w1 h => ?_) id (fun _ h => CrashSafe.file_mono hconv h) id,
    PagedAlways.always_file_mono hv.always hconv⟩
  cases r with
  | Err e => exact CrashSafe.file_mono hconv h
  | Ok s =>
    obtain ⟨hop, -, -⟩ := h
    obtain ⟨g, hinv, hnm, hvis, -, hsl, -⟩ := hop.inv
    have hpsS : psOf s = psC cr := by unfold psOf psC; rw [hop.cache]
    have hsmall : SmallTip s := by
      unfold SmallTip
      rw [← hinv.shape.tip_size, hop.tip]
      exact openTip_size_lt hinv.shape.ps_pos
    have hvs : g.f.visible.size ≤ f.durable.size := by
      rw [hvis]
      exact openSafe_size_le (openImage_safe _ _)
    have hcpv := PagedJournal.Inv.vis_size hinv
    have hfits : Fits s := by
      unfold Fits
      rw [Nat.div_eq_of_lt hsmall, Nat.add_zero, Nat.succ_mul]
      rw [hpsS] at hcpv ⊢
      omega
    exact ⟨⟨⟨g, hinv, hnm, hvis, hsl⟩, hop.idle, hsmall, hfits, by rw [hpsS]; exact hroom⟩,
      hop.blob, hop.cache⟩

/--
`Writer::recoverable_prefix_len` (the forward scan from the start, no limit) on a recovery
writer. It borrows the writer, so the writer stays usable after an error.

Premises: `Reopened s w nm c0`.
Outcomes.
- Ok `n` and Err: `Reopened s w' nm c0` for the same writer. Ok `n`: `n` is the scanned
  length of the image `open` left.
- Panic: never. Crash: every crash state holds `V = validData c0`. Divergence: never.
- Every visited world, for every fuel: every crash state holds `V`.
-/
theorem live_scan
    {s : Writer Blob Recovering} {w : World} {nm : BlobName} {c0 : Bytes}
    (h : Reopened s w nm c0) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) (validData (psOf s) c0)))
      (Writer.recoverable_prefix_len.closure_0 s 0 buf o)
      { ok := fun r w' => Reopened s w' nm c0 ∧
          ∀ n, r = .Ok n → n.toNat = scanOf s (openImage (psOf s) c0) 0 (2 ^ 64 - 1)
        crash := fun w' => CrashSafe (Recoverable s.blob.val.id nm (psOf s) (validData (psOf s) c0))
          w' } w := by
  obtain ⟨g, hinv, hnm, hvis, hsl⟩ := h.inv
  have hsafe := h.safeAt
  have hcp : cpOf s + 1 < 2 ^ 64 := by
    have h1 := fits_cp h.fits
    have h2 : cpOf s + 1 ≤ (cpOf s + 1) * (psOf s + 12) :=
      Nat.le_mul_of_pos_right _ (by omega)
    unfold fileMax dataOffset at h1
    omega
  refine ⟨wp_mono (scan_unbounded_spec hinv h.idle hcp 0 buf o) (fun r w' hr => ?_) id
    (fun _ hc => hc.crashSafe hsafe.crashSafe) id,
    PagedScan.scan_unbounded_always_inv hinv h.idle hcp 0 buf o hsafe⟩
  obtain ⟨hinv', hi', -, hn⟩ := hr
  refine ⟨⟨⟨g, hinv', hnm, hvis, hsl⟩, hi', h.small, h.fits, h.room⟩, fun n hr => ?_⟩
  rw [hn n hr, hvis]
  rfl

/--
`Recovery::truncate` to the length the scan returned: the writer becomes live with the longest
valid prefix `V = validData c0`, all of it durable.

Premises: `Reopened s w nm c0` and `hn`: `n` is what `live_scan` returned.
Outcomes.
- Ok `s'`: `Live s' w' nm V V`, the same blob and cache.
- Err: the writer is dropped, every crash state holds `V`.
- Panic: never. Crash: every crash state holds `V`. Divergence: never.
- Every visited world, for every fuel: every crash state holds `V`.
-/
theorem live_truncate
    {s : Writer Blob Recovering} {w : World} {nm : BlobName} {c0 : Bytes}
    (h : Reopened s w nm c0) (n : U64)
    (hn : n.toNat = scanOf s (openImage (psOf s) c0) 0 (2 ^ 64 - 1)) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) (validData (psOf s) c0)))
      (Writer_Recovering.truncate.closure_0 s n)
      (livePost s.blob.val.id nm (psOf s) (validData (psOf s) c0) fun s' w' =>
        Live s' w' nm (validData (psOf s) c0) (validData (psOf s) c0) ∧ s'.blob = s.blob ∧
          s'.cache_ref = s.cache_ref) w := by
  obtain ⟨g, hinv, hnm, hvis, hsl⟩ := h.inv
  have hps := hinv.shape.ps_pos
  obtain ⟨hX, -⟩ := dur_holds_scanned hinv hsl (h.scan_bound hvis)
  have hVD : validData (psOf s) g.f.visible = validData (psOf s) c0 := by
    rw [hvis]
    exact validData_openImage hps c0
  have hn' : n.toNat = scanOf s g.f.visible 0 (2 ^ 64 - 1) := by rw [hvis]; exact hn
  have hle := scanOf_le_size hinv 0 (2 ^ 64 - 1)
  have hmin : min n.toNat (PagedInv.sizeOf s) = n.toNat := Nat.min_eq_left (by omega)
  have hkeep : (synced (psOf s) g).extract 0 (min n.toNat (syncedLen (psOf s) g)) =
      validData (psOf s) c0 := by
    rw [← hVD, ← hX, hn']
  obtain ⟨hfb, hlc⟩ := scanOf_premises hinv (fullBelow_zero _ _) (Nat.le_of_eq hn')
  have hv := PagedAlways.wpv_truncate_keeps_synced_prefix n hinv h.small h.fits
    (by rw [hmin]; exact hfb) (by rw [hmin]; exact hlc)
  have hw := PagedScan.truncate_after_scan blobDropSafe_close hinv h.small h.fits
    (fullBelow_zero _ _) n (Nat.le_of_eq hn')
  have hu := PagedShrink.truncate_shape_spec blobDropSafe_close n hinv h.small h.fits
  have hk : ∀ w', keptBelow s g n.toNat w' →
      CrashSafe (Recoverable s.blob.val.id nm (psOf s) (validData (psOf s) c0)) w' := by
    intro w' hw'
    unfold keptBelow at hw'
    rw [hkeep, hnm] at hw'
    exact hw'
  refine ⟨wp_mono (Buf.wp_and hw hu) (fun r w' hr => ?_) (fun hp => hp.1)
    (fun w' hc => hk w' hc.1) (fun hd => hd.1), ?_⟩
  · obtain ⟨hr1, hr2⟩ := hr
    cases r with
    | Err e => exact hk w' hr1
    | Ok s' =>
      obtain ⟨⟨g', hI', hnm', hfull', hd', -⟩, -, hcl, hfl, hb, hc⟩ := hr1
      obtain ⟨hsm', hft'⟩ := hr2 s' rfl
      have hdata : dataOf w' s' g'.f = validData (psOf s) c0 := by
        rw [hd', ← synced_eq_data hinv hsl, ← hVD, ← hX, hn',
          Nat.min_eq_left (by rw [hsl]; exact hle)]
      refine ⟨⟨⟨g', hI', hnm'.trans hnm, hfull', hdata, ?_⟩, hsm', hft'⟩, hb, hc⟩
      rw [synced_clean hI' hcl hfl, hdata]
      exact IsPre.refl _
  · have ha := hv.always
    rw [hkeep, hnm] at ha
    exact ha

/-- `From<Recovery>` copies every field: no effect, and the append writer is live with the
same bytes. -/
theorem live_toAppend {s : Writer Blob Recovering} {w : World} {nm : BlobName} {A S : Bytes}
    (h : Live s w nm A S) :
    Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from» s =
        pure (toAppend s) ∧ Live (toAppend s) w nm A S := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  exact ⟨from_eq s, ⟨⟨g, inv_toAppend hi, hnm, hfull, hA, hS⟩, h.small, h.fits⟩⟩

/-- A crash content that holds the bytes of the last completed sync recovers to bytes that
start with them: recovery loses nothing a completed sync covered. -/
theorem recovers_synced {ps : Nat} (hps : 0 < ps) {c S : Bytes} (h : PrefixHeld ps c S) :
    IsPre S (validData ps c) :=
  held_pre hps h

end calls

end Commonware.Proofs.PagedClient
