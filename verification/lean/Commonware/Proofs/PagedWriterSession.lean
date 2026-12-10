import Commonware.Proofs.PagedWriterSessionBytes
import Commonware.Proofs.PagedWriterSessionAppend
import Commonware.Proofs.PagedWriterPathAppend
import Commonware.Proofs.PagedWriterOpenNew
import Commonware.Glue.Destructors

/-!
# Recovery of a paged blob as one program: a worked example

This file and `PagedWriterSessionRecovers.lean` compose the generated calls in one fixed order.
They are an example. The statement for every client program is the invariant of
`PagedWriterClient.lean` and `PagedWriterClientRecover.lean`: one theorem for each call.

`Recovery::open` validates only the last page of a blob, so a caller recovers a blob with
three calls. This file states them as one program of the generated operations on the model
blob, with the destructor of the blob handle fixed to `Blob.close` (`open Commonware.Glue`).

```text
 recover   let r = Recovery::open(blob, size, capacity, cache_ref).await?;
           let n = r.recoverable_prefix_len(0, buffer_size, read_options).await?;
           r.truncate(n).await
 on bytes  c0 (any bytes)  ->  D0 = validData c0, the longest valid prefix of c0
 Ok s      the writer holds exactly D0, all of it durable, the pages below current_page are
           valid, and the one crash content has valid data D0
 Err,      every crash content holds D0 as a recoverable prefix (PrefixHeld), at whatever
 crash     step the program stopped: inside open, the scan, the drop, or truncate
```

`PrefixHeld ps c D0` is the invariant on disk contents: `PagedWriterSessionBytes.lean` shows
that every content `open` can leave keeps it, and that recovery of a content that holds
`D0` returns bytes that start with `D0`.
-/

namespace Commonware.Proofs.PagedSession

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedBuild
open Commonware.Proofs.PagedJournal (PrefixHeld IsPre synced)
open Commonware.Proofs.PagedOpen (OpenEnv Opened OpenSafe openImage open_spec openPost
  openTip_size_lt NoNewCrash openImage_safe toAppend from_eq inv_toAppend)
open Commonware.Proofs.PagedScan (scanOf scan_unbounded_spec truncate_after_scan scanTruncPost
  keptBelow fullBelow_zero scanOf_le_size)
open Commonware.Proofs.PagedTip (un nextMul)

/-- The destructor of the blob handle in this file is `Blob.close`, the scoped instance of
`Commonware.Glue`. Without it instance resolution falls back to a destructor of which nothing
is known. -/
example : (inferInstance : core.marker.Destruct Blob) = ⟨Blob.close⟩ := rfl

/-- The page size of a cache as a number. -/
def psC (cr : cache.CacheRef) : Nat := (WriterEnv.pageSizeOf cr).val.toNat


/--
Recovery of one paged blob, as a caller writes it: `open`, then the forward scan from the
start without a limit, then `truncate` to the scanned length. The `?` after the scan drops
the recovery writer, which closes the blob.
-/
def recover (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    M (RRes (Writer Blob Recovering)) := do
  let fut ← Writer_Recovering.«open» b size cap cr
  let r ← Future.await fut
  match r with
  | .Err e => pure (.Err e)
  | .Ok s =>
    let fut ← Writer.recoverable_prefix_len s 0 buf o
    let r ← Future.await fut
    match r with
    | .Err e => do
      core.mem.drop_glue s
      pure (.Err e)
    | .Ok n =>
      let fut ← Writer_Recovering.truncate s n
      Future.await fut

/-- `recover` with every call awaited at once: the three bodies in sequence. -/
theorem recover_eq (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    recover b size cap cr buf o = (do
      let r ← Writer_Recovering.«open».closure_0 b size cap cr
      match r with
      | .Err e => pure (.Err e)
      | .Ok s =>
        let r ← Writer.recoverable_prefix_len.closure_0 s 0 buf o
        match r with
        | .Err e => do
          core.mem.drop_glue s
          pure (.Err e)
        | .Ok n => Writer_Recovering.truncate.closure_0 s n) := by
  simp only [recover, Writer_Recovering.«open», Writer.recoverable_prefix_len,
    Writer_Recovering.truncate, Future.await, pure_bind]

/-! ## The contract of `recover` -/

/--
The postcondition of `recover` on a blob named `nm` whose durable bytes were `c0`.

- Ok: the writer holds exactly the valid data of `c0`. The invariant holds for a ghost with
  the name of the blob, the pages below `current_page` are valid, the state is `Clean` with
  every byte flushed, and every crash content has the valid data of `c0`.
- Err or crash: every crash content holds the valid data of `c0` as a recoverable prefix.
- No panic, no divergence.
-/
def recoverPost (b : Blob) (nm : BlobName) (cr : cache.CacheRef) (c0 : Bytes) :
    Post (RRes (Writer Blob Recovering)) where
  ok r w' :=
    match r with
    | .Ok s =>
      (∃ g, Inv s w' g ∧ g.nm = nm ∧ AllFull s g.f.visible ∧
        dataOf w' s g.f = validData (psC cr) c0) ∧
        cleanB s.sync_state = true ∧ Flushed s ∧ s.blob.val = b ∧ s.cache_ref = cr ∧
        CrashSafe (FileIn b.id nm fun c => validData (psC cr) c = validData (psC cr) c0) w'
    | .Err _ =>
      CrashSafe (FileIn b.id nm fun c => PrefixHeld (psC cr) c (validData (psC cr) c0)) w'
  panic := False
  crash w' :=
    CrashSafe (FileIn b.id nm fun c => PrefixHeld (psC cr) c (validData (psC cr) c0)) w'
  div := False

/-- All bytes of a writer are durable: what the ghost made durable is what the writer
holds. -/
theorem synced_eq_data {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}
    (hinv : Inv s w g) (hsl : syncedLen (psOf s) g = PagedInv.sizeOf s) :
    synced (psOf s) g = dataOf w s g.f := by
  obtain ⟨hpre, -⟩ := Commonware.Proofs.PagedJournal.Inv.synced_prefix hinv
  rw [hsl, ← Commonware.Proofs.PagedJournal.dataOf_size hinv,
    Commonware.Proofs.PagedJournal.extract_self] at hpre
  exact hpre.symm

/-- In a `Clean` state with every byte flushed and valid pages, every crash content has
exactly the valid data the writer holds. -/
theorem crashSafe_exact {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}
    (hinv : Inv s w g) (hfull : AllFull s g.f.visible) (hcl : cleanB s.sync_state = true)
    (hfl : Flushed s) :
    CrashSafe (FileIn s.blob.val.id g.nm fun c => validData (psOf s) c = dataOf w s g.f) w := by
  have hrel := hinv.rel
  rw [cleanB_eq hcl] at hrel
  refine (hinv.rel.crashSafe_iff hinv.held.plain).mpr fun c hc => ?_
  rw [hrel.cuts_clean hc]
  exact validData_of_clean hinv hfull hcl hfl

/-- The scan and the `truncate` of `recover`, from the state `open` returned (`Opened`, with
its ghost). The premises are what `recover_spec` derives from `open_spec`. -/
theorem recover_tail {b : Blob} {nm : BlobName} {cr : cache.CacheRef} {c0 : Bytes}
    {s : Writer Blob Recovering} {w1 : World} {g : Ghost} (hps : 0 < psC cr)
    (hop : Opened b nm cr c0 s w1) (hinv : Inv s w1 g) (hnm : g.nm = nm)
    (hvis : g.f.visible = openImage (psOf s) c0)
    (hsl : syncedLen (psOf s) g = PagedInv.sizeOf s) (hpsS : psOf s = psC cr)
    (hsmall : SmallTip s) (hvs : g.f.visible.size ≤ c0.size) (hfits : Fits s)
    (hfit : c0.size + (psC cr + 12) + dataOffset ≤ fileMax)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    wp (do
      let r ← Writer.recoverable_prefix_len.closure_0 s 0 buf o
      match r with
      | .Err e => do
        core.mem.drop_glue s
        pure (.Err e)
      | .Ok n => Writer_Recovering.truncate.closure_0 s n) (recoverPost b nm cr c0) w1 := by
  have hcp : cpOf s + 1 < 2 ^ 64 := by
    have h1 := Commonware.Proofs.PagedShrink.fits_cp hfits
    have h2 : cpOf s + 1 ≤ (cpOf s + 1) * (psOf s + 12) := Nat.le_mul_of_pos_right _ (by omega)
    unfold fileMax dataOffset at h1
    omega
  have hM : validLen (psOf s) g.f.visible ≤ 2 ^ 64 - 1 := by
    have h1 := validLen_le (psOf s) g.f.visible
    have h2 : g.f.visible.size / (psOf s + 12) * psOf s ≤ g.f.visible.size :=
      Nat.le_trans (Nat.mul_le_mul_left _ (Nat.le_add_right _ 12)) (Nat.div_mul_le_self _ _)
    unfold fileMax dataOffset at hfit
    omega
  obtain ⟨hX, hdur⟩ := dur_holds_scanned hinv hsl hM
  have hVD : validData (psOf s) g.f.visible = validData (psC cr) c0 := by
    rw [hvis, hpsS]
    exact validData_openImage hps c0
  have hsafe1 : CrashSafe (FileIn b.id nm fun c =>
      PrefixHeld (psC cr) c (validData (psC cr) c0)) w1 := by
    have h0 := hinv.crashSafe
    rw [hop.blob, hnm] at h0
    refine CrashSafe.file_mono (fun c hc => ?_) h0
    have := hdur c hc
    rw [hVD, hpsS] at this
    exact this
  have hk : ∀ w', keptBelow s g (scanOf s g.f.visible 0 (2 ^ 64 - 1)) w' →
      CrashSafe (FileIn b.id nm fun c =>
        PrefixHeld (psC cr) c (validData (psC cr) c0)) w' := by
    intro w' h
    unfold keptBelow at h
    rw [hX, hVD, hop.blob, hnm, hpsS] at h
    exact h
  rw [wp_bind]
  refine wp_mono (scan_unbounded_spec hinv hop.idle hcp 0 buf o) (fun r w2 h2 => ?_) id
    (fun w' h' => h'.crashSafe hsafe1) id
  obtain ⟨hinv2, hi2, hnn, hn⟩ := h2
  cases r with
  | Err e =>
    rw [Post.bind_ok]
    show wp (core.mem.drop_glue s >>= fun _ => pure (core.result.Result.Err e))
      (recoverPost b nm cr c0) w2
    rw [wp_bind]
    refine wp_drop_writer blobDropSafe_close s hi2 hinv2.held.fresh hinv2.held.wf
      (hnn.crashSafe hsafe1) hinv2.alive hinv2.shape.tip.bufs hinv2.out _ (fun w' h _ => ?_)
      (fun w' h => h)
    rw [Post.bind_ok, wp_pure]
    exact h
  | Ok n =>
    have hne := hn n rfl
    rw [show (0 : U64).toNat = 0 from rfl] at hne
    rw [Post.bind_ok]
    show wp (Writer_Recovering.truncate.closure_0 s n) _ w2
    refine wp_mono (truncate_after_scan blobDropSafe_close hinv2 hsmall hfits
      (fullBelow_zero _ _) n (Nat.le_of_eq hne)) (fun r w3 h3 => ?_) id
      (fun w' h' => hk w' (by rw [← hne]; exact h')) id
    cases r with
    | Err e => exact hk w3 (by rw [← hne]; exact h3)
    | Ok s' =>
      obtain ⟨⟨g', hI', hnm', hfull', hd', -⟩, -, hcl', hfl', hb', hc'⟩ := h3
      have hps' : psOf s' = psC cr := by rw [← hpsS]; unfold psOf; rw [hc']
      have hdata : dataOf w3 s' g'.f = validData (psC cr) c0 := by
        rw [hd', ← synced_eq_data hinv2 hsl, ← hVD, ← hX, hne,
          Nat.min_eq_left (by rw [hsl]; exact scanOf_le_size hinv 0 _)]
      have hex := crashSafe_exact hI' hfull' hcl' hfl'
      rw [hb', hop.blob, hnm', hnm, hps', hdata] at hex
      exact ⟨⟨g', hI', hnm'.trans hnm, hfull', hdata⟩, hcl', hfl', by rw [hb']; exact hop.blob,
        hc'.trans hop.cache, hex⟩

/--
`recover` returns the longest valid prefix of the blob and loses none of it on the way.

Premises: an idle, fresh, well formed world in which `b` is a plain handle of a file with an
empty log (`hi`, `hh`, `hlog`). The durable bytes `f.durable` are arbitrary. `hsize`: the size
argument is their length. `hps0`, `hcap`: the page size is not zero and the capacity rounded
to pages fits `usize`. `hfit`: the file plus one page is inside the file limit of the model.
`hid`: the id counter of the cache exists. The destructor of the blob handle is `Blob.close`.
No operation is assumed: every callee has a body or a model.

Outcomes (`recoverPost`).
- Ok: the writer holds exactly `validData` of the bytes, all durable. Err: every crash content
  holds `validData` of the bytes as a recoverable prefix.
- Panic: never.
- Crash, at any wait of `open`, the scan, the drop or `truncate`: as Err.
- Divergence: never.
-/
theorem recover_spec
    {w : World} {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0) (hcap : nextMul (un cap) (psC cr) < 2 ^ 64)
    (hfit : f.durable.size + (psC cr + 12) + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (recover b size cap cr buf o) (recoverPost b nm cr f.durable) w := by
  have hps : 0 < psC cr := Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  have hD0 := validData_held hps f.durable
  have hopen : ∀ w', CrashSafe (FileIn b.id nm (OpenSafe (psC cr) f.durable)) w' →
      CrashSafe (FileIn b.id nm fun c =>
        PrefixHeld (psC cr) c (validData (psC cr) f.durable)) w' :=
    fun w' h => CrashSafe.file_mono (fun c hc => (keeps_of_openSafe hc).held hps hD0) h
  rw [recover_eq, wp_bind]
  refine wp_mono (open_spec blobDropSafe_close hi hh hlog size hsize cap cr hps0 hcap
    (by omega) hid) (fun r w1 h => ?_) id (fun w' h => hopen w' h) id
  cases r with
  | Err e =>
    rw [Post.bind_ok]
    show wp (pure (core.result.Result.Err e)) (recoverPost b nm cr f.durable) w1
    rw [wp_pure]
    exact hopen w1 h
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
    have hcpv := Commonware.Proofs.PagedJournal.Inv.vis_size hinv
    have hfits : Fits s := by
      unfold Fits
      rw [Nat.div_eq_of_lt hsmall, Nat.add_zero, Nat.succ_mul]
      rw [hpsS] at hcpv ⊢
      omega
    exact recover_tail hps hop hinv hnm hvis hsl hpsS hsmall hvs hfits hfit buf o

/-! ## The session: recover, convert, append, sync -/

/--
One session of a caller on one blob: `recover`, then `Writer::from` (the append writer),
then `append` of `data`, then `sync`. An error of `append` or `sync` ends the session. Both
consume the writer.
-/
def session (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (data : Array U8) : M (RRes (Writer Blob Append)) := do
  let r ← recover b size cap cr buf o
  match r with
  | .Err e => pure (.Err e)
  | .Ok s =>
    let s ← Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from» s
    let fut ← Writer.append s data
    let r ← Future.await fut
    match r with
    | .Err e => pure (.Err e)
    | .Ok (s, _) =>
      let fut ← Writer.sync s
      Future.await fut

/-- `session` with every call awaited at once and the conversion as the field copy. -/
theorem session_eq (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (data : Array U8) :
    session b size cap cr buf o data = (do
      let r ← recover b size cap cr buf o
      match r with
      | .Err e => pure (.Err e)
      | .Ok s =>
        let r ← Writer.append.closure_0 (toAppend s) data
        match r with
        | .Err e => pure (.Err e)
        | .Ok (s, _) => Writer.sync.closure_0 s) := by
  simp only [session, from_eq, Writer.append, Writer.sync, Future.await, pure_bind]

/--
The postcondition of `session` on a blob named `nm` whose durable bytes were `c0`, with
`D0 = validData c0`.

- Ok: the writer holds exactly `D0 ++ data`, the state is `Clean` with every byte flushed,
  and every crash content has valid data `D0 ++ data`.
- Err or crash: every crash content holds `D0` as a recoverable prefix.
- No panic, no divergence.
-/
def sessionPost (b : Blob) (nm : BlobName) (cr : cache.CacheRef) (c0 data : Bytes) :
    Post (RRes (Writer Blob Append)) where
  ok r w' :=
    match r with
    | .Ok s =>
      (∃ g, Inv s w' g ∧ g.nm = nm ∧ AllFull s g.f.visible ∧
        dataOf w' s g.f = validData (psC cr) c0 ++ data) ∧
        cleanB s.sync_state = true ∧ Flushed s ∧ s.blob.val = b ∧ s.cache_ref = cr ∧
        CrashSafe (FileIn b.id nm fun c =>
          validData (psC cr) c = validData (psC cr) c0 ++ data) w'
    | .Err _ =>
      CrashSafe (FileIn b.id nm fun c => PrefixHeld (psC cr) c (validData (psC cr) c0)) w'
  panic := False
  crash w' :=
    CrashSafe (FileIn b.id nm fun c => PrefixHeld (psC cr) c (validData (psC cr) c0)) w'
  div := False

/-- The append and the sync of `session`, from the state `recover` returned. -/
theorem session_tail
    {b : Blob} {nm : BlobName} {cr : cache.CacheRef} {c0 : Bytes}
    {s : Writer Blob Recovering} {w1 : World} {g : Ghost} (hps : 0 < psC cr)
    (hinv : Inv s w1 g) (hnm : g.nm = nm) (hfull : AllFull s g.f.visible)
    (hd : dataOf w1 s g.f = validData (psC cr) c0) (hcl : cleanB s.sync_state = true)
    (hfl : Flushed s) (hb : s.blob.val = b) (hc : s.cache_ref = cr)
    (hfit : c0.size + (psC cr + 12) + dataOffset ≤ fileMax) (data : Array U8)
    (hdata : validLen (psC cr) c0 % psC cr + data.size < psC cr) :
    wp (do
      let r ← Writer.append.closure_0 (toAppend s) data
      match r with
      | .Err e => pure (.Err e)
      | .Ok (s, _) => Writer.sync.closure_0 s) (sessionPost b nm cr c0 data) w1 := by
  have hpsS : psOf s = psC cr := by unfold psOf psC; rw [hc]
  have htip := Commonware.Proofs.PagedShrink.flushed_tip_lt hinv hfl
  have hsz : PagedInv.sizeOf s = validLen (psC cr) c0 := by
    rw [← Commonware.Proofs.PagedJournal.dataOf_size hinv, hd, validData_size hps]
  obtain ⟨-, hm⟩ :=
    Commonware.Proofs.PagedJournal.div_mod_page (K := cpOf s) hinv.shape.ps_pos htip
  have htipeq : (tipOf w1 s).size = validLen (psC cr) c0 % psC cr := by
    rw [← hsz, ← hpsS, hinv.shape.sizeOf_eq]
    exact hm.symm
  have hcple : cpOf s * (psC cr + 12) ≤ c0.size := by
    have h1 := validLen_le (psC cr) c0
    have h2 : cpOf s * psC cr ≤ validLen (psC cr) c0 := by
      rw [← hsz, ← hpsS]
      exact Nat.le_add_right _ _
    have h3 : cpOf s ≤ c0.size / (psC cr + 12) :=
      Nat.le_of_mul_le_mul_right (Nat.le_trans h2 h1) hps
    exact Nat.le_trans (Nat.mul_le_mul_right _ h3) (Nat.div_mul_le_self _ _)
  have hsm : (tipOf w1 (toAppend s)).size + data.size < psOf (toAppend s) := by
    show (tipOf w1 s).size + data.size < psOf s
    rw [htipeq, hpsS]
    exact hdata
  have hfitsA : Fits (toAppend s) := by
    show (cpOf s + un s.buffer.len / psOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax
    have hsm0 : un s.buffer.len < psOf s := by rw [← hinv.shape.tip_size]; exact htip
    rw [Nat.div_eq_of_lt hsm0, Nat.add_zero, Nat.succ_mul, hpsS]
    omega
  have hbA : Buf.Bufs w1 (handles (toAppend s) ++ []) := by
    rw [List.append_nil]
    exact hinv.shape.tip.bufs
  refine PagedTip.Laws.wp_seq (append_small (toAppend s) w1 g (inv_toAppend hinv) data hsm
    hfitsA hbA (V := fun _ => True) (fun _ _ _ _ _ _ _ _ h => h) trivial).1 ?_ False.elim
    (fun _ h => h.elim) False.elim
  rintro r wA ⟨v, b', rfl, -, hinvA, hcA, hdA, -, hfullA, -⟩
  have hsm2 : SmallTip ({ toAppend s with buffer := b' } : Writer Blob Append) := by
    have h1 : (tipOf w1 (toAppend s) ++ data).size = un b'.len := by
      rw [← hcA]; exact hinvA.shape.tip_size
    show un b'.len < psOf s
    rw [← h1, Array.size_append]
    exact hsm
  have hfits2 : Fits ({ toAppend s with buffer := b' } : Writer Blob Append) := by
    show (cpOf s + un b'.len / psOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax
    have hlt : un b'.len < psOf s := hsm2
    rw [Nat.div_eq_of_lt hlt, Nat.add_zero, Nat.succ_mul, hpsS]
    omega
  have hsy : synced (psOf s) g = validData (psC cr) c0 := by
    rw [Commonware.Proofs.PagedJournal.Inv.synced_clean hinv hcl hfl, hd]
  have hcrash : ∀ w', crashOk ({ toAppend s with buffer := b' } : Writer Blob Append) g w' →
      CrashSafe (FileIn b.id nm fun c =>
        PrefixHeld (psC cr) c (validData (psC cr) c0)) w' := by
    intro w' h
    have h' : CrashSafe (FileIn s.blob.val.id g.nm fun c => Dur (psOf s) g c ∨ Dur (psOf s)
        (cleanGhost ({ toAppend s with buffer := b' } : Writer Blob Append) g.f g.nm) c) w' := h
    rw [hb, hnm] at h'
    refine CrashSafe.file_mono (fun c hc' => ?_) h'
    have h2 : PrefixHeld (psOf s) c (synced (psOf s) g) :=
      Commonware.Proofs.PagedJournal.Inv.prefixHeld hinvA (hfullA hfull) hc'
    rw [hsy, hpsS] at h2
    exact h2
  show wp (Writer.sync.closure_0 ({ toAppend s with buffer := b' } : Writer Blob Append))
    (sessionPost b nm cr c0 data) wA
  refine wp_mono (sync_spec blobDropSafe_close _ wA g hinvA hfits2 hsm2) (fun r w2 h2 => ?_) id
    (fun w' h' => hcrash w' h') id
  cases r with
  | Err e => exact hcrash w2 h2
  | Ok s2 =>
    obtain ⟨⟨g2, hI2, hnm2, hd2, -, hfa2, -⟩, hcl2, hfl2, hb2, hc2, -⟩ := h2
    have hps2 : psOf s2 = psC cr := by rw [← hpsS]; unfold psOf; rw [hc2]; rfl
    have hdata2 : dataOf w2 s2 g2.f = validData (psC cr) c0 ++ data := by
      rw [hd2, hdA, ← hd]
      rfl
    have hb2' : s2.blob.val = b := (congrArg Std.Arc.val hb2).trans hb
    have hex := crashSafe_exact hI2 (hfa2 (hfullA hfull)) hcl2 hfl2
    rw [hdata2, hps2, hnm2, hnm, hb2'] at hex
    exact ⟨⟨g2, hI2, hnm2.trans hnm, hfa2 (hfullA hfull), hdata2⟩, hcl2, hfl2, hb2',
      hc2.trans hc, hex⟩

/--
`session` on any bytes: after Ok the blob holds exactly the recovered bytes followed by the
appended data, and wherever the session stops no recovered byte is lost.

Premises: those of `recover_spec` (idle, fresh, well formed world, plain handle, empty log,
ANY durable bytes, size argument their length, nonzero page size, capacity bound, the file
plus one page inside the file limit of the model, the id counter is a weak counter), and
`hdata`: the
data leaves less than one page buffered. No premise on the flush threshold of the tip buffer
and none on the checksum function.

Outcomes (`sessionPost`), with `D0 = validData` of the durable bytes.
- Ok: the writer holds `D0 ++ data`, and every crash content has valid data `D0 ++ data`.
  Err: every crash content holds `D0` as a recoverable prefix.
- Panic: never.
- Crash, at any wait of `open`, the scan, the drop, `truncate` or `sync`: as Err.
- Divergence: never.
-/
theorem session_spec
    {w : World} {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0) (hcap : nextMul (un cap) (psC cr) < 2 ^ 64)
    (hfit : f.durable.size + (psC cr + 12) + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (data : Array U8)
    (hdata : validLen (psC cr) f.durable % psC cr + data.size < psC cr) :
    wp (session b size cap cr buf o data) (sessionPost b nm cr f.durable data) w := by
  have hps : 0 < psC cr := Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  rw [session_eq, wp_bind]
  refine wp_mono (recover_spec hi hh hlog size hsize cap cr hps0 hcap hfit hid buf o)
    (fun r w1 h => ?_) id (fun _ h => h) id
  cases r with
  | Err e =>
    rw [Post.bind_ok]
    show wp (pure (core.result.Result.Err e)) (sessionPost b nm cr f.durable data) w1
    rw [wp_pure]
    exact h
  | Ok s =>
    obtain ⟨⟨g, hinv, hnm, hfull, hd⟩, hcl, hfl, hb, hc, -⟩ := h
    rw [Post.bind_ok]
    exact session_tail hps hinv hnm hfull hd hcl hfl hb hc hfit data hdata

end Commonware.Proofs.PagedSession
