import Commonware.Proofs.Interface.PagedSpec
import Commonware.Proofs.PagedWriterClientReboot
import Commonware.Proofs.PagedWriterRoom
import Commonware.Proofs.PagedViewReadAt
import Commonware.Proofs.PagedWriterOpenExamples
import Commonware.Proofs.PagedSyncShapes
import Commonware.Proofs.PagedScanAlways

/-!
# The clauses of the paged interface at the generated writer

The instance `realSpec` (`Interface/PagedReal.lean`) of `Spec` (`Interface/PagedSpec.lean`)
takes its operations and fields from this file and its clauses from the theorems here, which
rest on the theorems of `PagedWriterClient*.lean`:

```text
 field      here                                       from
 Rep        Live: the writer holds the bytes, the      PagedWriterClient
            synced prefix is durable, less than one
            page buffered, the page size
 Opened     Reopened: what Recovery::open left         PagedWriterClientRecover
 Trimmed    Live of the recovery writer                PagedWriterClientRecover
 load       validData: the longest prefix of valid     PagedWriterSessionBytes
            pages, as logical bytes
 CacheOk    the id counter of the cache is a weak      PagedWriterOpen (WeakCounter)
            counter
 open       live_open                                  scan       live_scan
 truncate   live_truncate                              into       live_toAppend
 append     live_append                                size       live_size
 read       live_read, live_read_always                sync       live_sync_flushed
 tryRead    live_try_read, live_try_read_always
 readAt     live_read_at, live_read_at_always       PagedViewReadAt, this file
 no byte    live_read_none, live_try_read_none,     PagedViewLaws, PagedViewReadAt, this
            live_read_at_none, live_always_of_stays file
 start_sync live_start_sync_started                    wait       live_wait_for_sync,
                                                                  live_wait_started
 Started    Live, every buffered byte flushed, the     this file
            sync state Clean or Pending
 crash      Live.safeAt, recoverable_bytesAt, recovers_synced
```

`Rep` holds less than one page buffered (`SmallTip`): a limit of the proofs, which is why the
interface restricts appends to those that complete no page. `CacheOk` is a premise on the
caller's cache, which the cache `CacheRef::new` returns meets (`newCache_clause`). The flush
writes through
`Blob::write_at`, run by the
glue instance `writeAtFut`.

These are lemmas of the instance, not statements of the interface: they name the writer's
fields and the invariants of the proofs.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call wpv_withV)
open Commonware.Proofs.Metadata.Real (bytesAt)
open Commonware.Proofs.PagedSync (Held)
open Commonware.Proofs.PagedInv (psOf cpOf tipOf SmallTip)
open Commonware.Proofs.PagedClient (Live Reopened Recoverable livePost)
open Commonware.Proofs.PagedSession (validData validLen psC)
open Commonware.Proofs.PagedOpen (OpenEnv openImage toAppend)
open Commonware.Proofs.PagedTip (un nextMul)

/-! ## The operations -/

/-- The generated public functions: the operations the interface is stated at. -/
noncomputable def realOps : Ops where
  «open» := Writer_Recovering.«open»
  scan := Writer.recoverable_prefix_len
  truncate := Writer_Recovering.truncate
  into := Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from»
  append := Writer.append
  tryAppend := Writer.try_append
  needsSync := Writer.needs_sync
  size := Writer.size
  readInto s buf off := Writer.read_into s buf off
  tryRead := Writer.try_read_sync_into
  readAt := Writer.read_at
  readUpTo s off len b := Writer.read_up_to s off len b
  sync := Writer.sync
  startSync := Writer.start_sync
  waitForSync := Writer.wait_for_sync
  pageSize := cache.CacheRef.page_size'
  newCache := cache.CacheRef.new
  trySnapshot := Writer_Append.try_snapshot
  snapshot := Writer_Append.snapshot
  «seal» := Writer_Append.«seal»
  sealedSize := sealed.Sealed.size
  sealedReadInto x buf off := sealed.Sealed.read_into x buf off
  sealedTryRead := sealed.Sealed.try_read_sync_into
  sealedReadAt := sealed.Sealed.read_at
  sealedReadUpTo x off len b := sealed.Sealed.read_up_to x off len b
  sealedReplay := sealed.Sealed.replay
  replaySeek := read.Replay.seek_to
  replayEnsure r n := read.Replay.ensure r n
  replayBlobSize := read.Replay.blob_size
  replayIsExhausted := read.Replay.is_exhausted
  replayRemaining := read.Replay.Buf.remaining
  replayChunk := read.Replay.Buf.chunk
  replayAdvance := read.Replay.Buf.advance
  readRange b p off len o := Writer_Append.read_range b p off len o
  readTail b size p len o := Writer_Append.read_tail b size p len o

/-! ## The fields -/

/-- The writer `s` in world `w` stands for view `a`: it is live on the blob of `a` with the bytes
and synced bytes of `a`, and its page size is that of `a`. -/
def RealRep (a : View) (s : Writer Blob Append) (w : World) : Prop :=
  Live s w a.name a.bytes a.synced ∧ psOf s = a.ps

/-- The recovery handle `r` is what `Recovery::open` left on the blob `nm` whose durable bytes
were `c`, with page size `ps`. -/
def RealOpened (nm : BlobName) (ps : Nat) (c : Bytes) (r : Writer Blob Recovering) (w : World) :
    Prop :=
  Reopened r w nm c ∧ psOf r = ps

/-- The recovery handle `r` is live with the bytes and synced bytes of `a`. -/
def RealTrimmed (a : View) (r : Writer Blob Recovering) (w : World) : Prop :=
  Live r w a.name a.bytes a.synced ∧ psOf r = a.ps

/-- The id counter of the cache `cr` is a weak counter in `w`. -/
def CacheOkC (cr : cache.CacheRef) (w : World) : Prop :=
  ∃ x : U64, w.WeakCounter (OpenEnv.counter cr).id x

/-- A world whose weak memory is empty accepts no cache: the id counter of a cache is an atomic
of the weak memory. A new run (`reboot`) starts with an empty weak memory. -/
theorem cacheOk_empty_weak (cr : cache.CacheRef) {w : World}
    (hw : w.weak = Commonware.Weak.Mem.empty) : ¬ CacheOkC cr w := by
  rintro ⟨x, l, hl, -⟩
  rw [hw] at hl
  simp [Commonware.Weak.Mem.loc, Commonware.Weak.Mem.empty] at hl

/-- `Storage::open` in an idle, fresh world keeps the caller's memory: the cells, the weak
memory and the views. -/
theorem open_keeps_mem {w : World} (hi : w.pending = []) (hf : w.Fresh) (st : Storage)
    (nm : BlobName) :
    wp (call (commonware_runtime.Storage.«open» st nm.partition nm.name))
      { ok := fun _ w' => w'.cells = w.cells ∧ w'.weak = w.weak ∧ w'.views = w.views
        crash := fun _ => True } w := by
  rw [show call (commonware_runtime.Storage.«open» st nm.partition nm.name) =
    openFut st nm.partition nm.name by unfold call; rw [storage_open, pure_bind]]
  rw [wp_openFut hi hf]
  split
  · trivial
  · intro _ _
    exact ⟨rfl, rfl, rfl⟩

/-! ## From the crash predicate of the proofs to the one of the interface -/

/-- A prefix by positions is a list prefix. -/
theorem isPrefix_of_isPre {a b : Bytes} (h : PagedJournal.IsPre a b) :
    a.toList <+: b.toList := by
  rw [List.prefix_iff_eq_take]
  apply List.ext_getElem?
  intro j
  rw [List.getElem?_take]
  by_cases hj : j < a.toList.length
  · simp only [hj, ↓reduceIte]
    simp only [Array.length_toList] at hj
    simpa [Array.getElem?_toList] using h.2 j hj
  · simp only [hj, ↓reduceIte]
    exact List.getElem?_eq_none (Nat.le_of_not_lt hj)

/-- Every crash state that holds `S` as a recoverable prefix recovers bytes that start with
`S`. -/
theorem keeps_of_recoverable {w : World} (hwf : w.disk.WellFormed) {bid : Nat} {nm : BlobName}
    {ps : Nat} {S : Bytes} (hps : 0 < ps) (h : CrashSafe (Recoverable bid nm ps S) w) :
    CrashSafe (Keeps validData nm ps S) w := fun d hd =>
  isPrefix_of_isPre (PagedClient.recovers_synced hps
    (PagedClient.recoverable_bytesAt hwf hd (h d hd)))

theorem safeAt_keeps {w : World} {bid : Nat} {nm : BlobName} {ps : Nat} {S : Bytes}
    (hps : 0 < ps) (h : SafeAt (Recoverable bid nm ps S) w) :
    SafeAt (Keeps validData nm ps S) w :=
  ⟨h.1, keeps_of_recoverable h.1.disk hps h.2⟩

/-- A writer call stated with `livePost` meets the same call stated with `resultPost`. -/
theorem wpv_result {α : Type} {m : M (RRes α)} {w : World} {bid : Nat} {nm : BlobName}
    {ps : Nat} {S : Bytes} (hps : 0 < ps) {ok ok' : α → World → Prop}
    (h : wpv (SafeAt (Recoverable bid nm ps S)) m (livePost bid nm ps S ok) w)
    (hok : ∀ x w', ok x w' → ok' x w') :
    wpv (SafeAt (Keeps validData nm ps S)) m (resultPost ok' (Keeps validData nm ps S)) w := by
  refine wpv_mono (wpv_withV h) ?_ id ?_ id (fun _ hv => safeAt_keeps hps hv)
  · intro r w' ⟨hr, hv⟩
    cases r with
    | Ok x => exact hok x w' hr
    | Err e => exact keeps_of_recoverable hv.1.disk hps hr
  · intro w' ⟨hc, hv⟩
    exact keeps_of_recoverable hv.1.disk hps hc

/-- Every world a run passes through from a world with a well formed disk has a well formed
disk: an effect changes the disk only through `Disk.complete`, which keeps it well formed
(`Glue.stable_wellFormed`). It holds for every program, so a statement about the visited
worlds of a run needs no premise on their disks. -/
theorem always_wellFormed {α : Type} (m : M α) {w : World} (h : w.disk.WellFormed) :
    M.Always m (fun v => v.disk.WellFormed) w :=
  M.Within.always (A := fun _ => True)
    ⟨fun e _ w _ w' hw hx => by
        have h' := Glue.stable_wellFormed e w hw
        rw [hx] at h'
        exact h',
      fun e _ w w' hw hx => by
        have h' := Glue.stable_wellFormed e w hw
        rw [hx] at h'
        exact h'⟩
    (M.within_true m) h

/-! ## Facts about a live writer in the caller's terms -/

section live

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName} {A S : Bytes}

/-- The page size of a live writer is positive. -/
theorem live_ps_pos (h : Live s w nm A S) : 0 < psOf s := by
  obtain ⟨g, hi, -⟩ := h.inv
  exact hi.shape.ps_pos

/-- The bytes of a live writer: whole pages below `current_page`, then the buffered bytes. -/
theorem live_size_eq (h : Live s w nm A S) :
    A.size = cpOf s * psOf s + (tipOf w s).size := by
  obtain ⟨g, hi, -, -, hA, -⟩ := h.inv
  have hsz := PagedJournal.dataOf_size hi
  rw [hA] at hsz
  rw [hsz, hi.shape.tip_size]
  rfl

/-- Less than one page is buffered: the buffered bytes are the bytes past the last page
boundary. -/
theorem live_tip_size (h : Live s w nm A S) : (tipOf w s).size = A.size % psOf s := by
  have hps := live_ps_pos h
  have hsm := h.small
  obtain ⟨g, hi, -⟩ := h.inv
  have ht : (tipOf w s).size < psOf s := by
    rw [hi.shape.tip_size]
    exact hsm
  rw [live_size_eq h, Nat.mul_comm, Nat.mul_add_mod, Nat.mod_eq_of_lt ht]

/-- `current_page` is the number of whole pages of the bytes. -/
theorem live_cp_eq (h : Live s w nm A S) : cpOf s = A.size / psOf s := by
  have hps := live_ps_pos h
  have ht : (tipOf w s).size < psOf s := by
    rw [live_tip_size h]
    exact Nat.mod_lt _ hps
  rw [live_size_eq h, Nat.mul_comm, Nat.mul_add_div hps, Nat.div_eq_of_lt ht, Nat.add_zero]

end live

/-! ## The clauses at the generated functions -/

theorem page_size_eq {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
    (hp : cache.CacheRef.page_size' cr = pure p) : psC cr = p.val.toNat := by
  have h := congrArg (fun m => M.result m World.init) hp
  simp only [cache.CacheRef.page_size'] at h
  have hv : cr.page_size = p := by simpa using h
  unfold psC PagedBuild.WriterEnv.pageSizeOf
  rw [hv]

theorem nextMul_lt {a b : Nat} (hb : 0 < b) (h : a + b ≤ 2 ^ 64) : nextMul a b < 2 ^ 64 := by
  unfold nextMul
  have := Nat.mod_lt a hb
  split <;> omega

theorem rep_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    0 < a.ps ∧ a.synced.toList <+: a.bytes.toList ∧
      SafeAt (Keeps validData a.name a.ps a.synced) w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  rw [hps] at hpos
  refine ⟨hpos, isPrefix_of_isPre hl.isPre, ?_⟩
  have := hl.safeAt
  rw [hps] at this
  exact safeAt_keeps hpos this

/-- `Recovery::open` on a fresh handle. -/
theorem open_clause
    (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World) (cap : Usize)
    (cr : cache.CacheRef) (p : core.num.nonzero.NonZero U16) (hf : Fresh nm c b size w)
    (hc : CacheOkC cr w) (hp : realOps.pageSize cr = pure p)
    (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    wpv (SafeAt (Keeps validData nm p.val.toNat (validData p.val.toNat c)))
      (call (realOps.open b size cap cr))
      (resultPost (fun r w' => RealOpened nm p.val.toNat c r w')
        (Keeps validData nm p.val.toNat (validData p.val.toNat c))) w := by
  obtain ⟨hidle, hfresh, hwf, ⟨f, hh, hle, hn, hl, ht, hlog, rfl⟩, hsize⟩ := hf
  have hheld : Held b.id f nm w := ⟨hfresh, hwf, ⟨hh, hn, hl, ht, hle⟩⟩
  obtain ⟨x, hx⟩ := hc
  have hps := page_size_eq hp
  have hpos : 0 < psC cr := by
    rw [hps]
    exact Nat.pos_of_ne_zero fun h => p.ne (UInt16.toNat_inj.mp (by rw [h]; rfl))
  have h := PagedClient.live_open hidle hheld hlog size hsize cap cr cr.page_size.ne
    (nextMul_lt hpos (by rw [hps]; exact hcap)) (by rw [hps]; exact hroom) hx
  rw [hps] at h hpos
  show wpv _ (Writer_Recovering.«open».closure_0 b size cap cr) _ w
  refine wpv_result hpos h fun r w' ⟨hr, _, hcr⟩ => ⟨hr, ?_⟩
  unfold psOf
  rw [hcr, ← hps]
  rfl

/-- The scan of what `Recovery::open` left is the length of the recovered bytes. -/
theorem scan_eq {r : Writer Blob Recovering} {w : World} {nm : BlobName} {c : Bytes}
    (h : Reopened r w nm c) :
    PagedScan.scanOf r (openImage (psOf r) c) 0 (2 ^ 64 - 1) = (validData (psOf r) c).size := by
  obtain ⟨g, hinv, -, hvis, -⟩ := h.inv
  have hps := hinv.shape.ps_pos
  have hb := h.scan_bound hvis
  rw [← hvis, PagedSession.scanOf_eq_validLen hinv hb, ← PagedSession.validData_size hps,
    hvis, PagedSession.validData_openImage hps]

/-- `recoverable_prefix_len` from 0 on what `Recovery::open` left. -/
theorem scan_clause
    (nm : BlobName) (ps : Nat) (c : Bytes) (r : Writer Blob Recovering)
    (w : World) (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (h : RealOpened nm ps c r w) :
    wpv (SafeAt (Keeps validData nm ps (validData ps c))) (call (realOps.scan r 0 buf o))
      { ok := fun n w' => RealOpened nm ps c r w' ∧ ∀ k, n = .Ok k →
          k.toNat = (validData ps c).size
        crash := CrashSafe (Keeps validData nm ps (validData ps c)) } w := by
  obtain ⟨hr, rfl⟩ := h
  obtain ⟨g, hinv, -⟩ := hr.inv
  have hpos := hinv.shape.ps_pos
  have h := PagedClient.live_scan hr buf o
  show wpv _ (Writer.recoverable_prefix_len.closure_0 r 0 buf o) _ w
  refine wpv_mono (wpv_withV h) ?_ id ?_ id (fun _ hv => safeAt_keeps hpos hv)
  · rintro n w' ⟨⟨hr', hn⟩, -⟩
    refine ⟨⟨hr', rfl⟩, fun k hk => ?_⟩
    rw [hn k hk, scan_eq hr]
  · intro w' ⟨hc, hv⟩
    exact keeps_of_recoverable hv.1.disk hpos hc

/-- `Recovery::truncate` to the scanned length. -/
theorem truncate_clause
    (nm : BlobName) (ps : Nat) (c : Bytes) (r : Writer Blob Recovering)
    (w : World) (k : U64) (h : RealOpened nm ps c r w) (hk : k.toNat = (validData ps c).size) :
    wpv (SafeAt (Keeps validData nm ps (validData ps c))) (call (realOps.truncate r k))
      (resultPost (fun r' w' => RealTrimmed ⟨nm, ps, validData ps c, validData ps c⟩ r' w')
        (Keeps validData nm ps (validData ps c))) w := by
  obtain ⟨hr, rfl⟩ := h
  obtain ⟨g, hinv, -⟩ := hr.inv
  have hpos := hinv.shape.ps_pos
  have h := PagedClient.live_truncate hr k (by rw [hk, scan_eq hr])
  show wpv _ (Writer_Recovering.truncate.closure_0 r k) _ w
  refine wpv_result hpos h fun r' w' ⟨hl, _, hcr⟩ => ⟨hl, ?_⟩
  unfold psOf
  rw [hcr]

/-- `From<Recovery>` keeps the view. -/
theorem into_clause (a : View) (r : Writer Blob Recovering) (w : World) (h : RealTrimmed a r w) :
    ∃ s, realOps.into r = pure s ∧ RealRep a s w := by
  obtain ⟨hl, hps⟩ := h
  obtain ⟨he, hl'⟩ := PagedClient.live_toAppend hl
  exact ⟨toAppend r, he, hl', hps⟩

/-- `Writer::append` of data that completes no page. -/
theorem append_clause
    (a : View) (s : Writer Blob Append) (w : World) (data : Array U8)
    (h : RealRep a s w) (hd : a.bytes.size % a.ps + data.size < a.ps) :
    wpv (SafeAt (Keeps validData a.name a.ps a.synced)) (call (realOps.append s data))
      { ok := fun r w' => ∃ s' v, r = .Ok (s', v) ∧ v.toNat = a.bytes.size ∧
          RealRep (a.step (.append data)) s' w' } w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  have hd' : (tipOf w s).size + data.size < psOf s := by
    rw [live_tip_size hl, hps]
    exact hd
  obtain ⟨g, hi, -⟩ := hl.inv
  have hb : Buf.Bufs w (PagedInv.handles s ++ []) := by
    rw [List.append_nil]
    exact hi.shape.tip.bufs
  have h := PagedClient.live_append hl data hd' hb
  rw [hps] at h hpos
  show wpv _ (Writer.append.closure_0 s data) _ w
  refine wpv_mono h ?_ id (fun _ h => h) id (fun _ hv => safeAt_keeps hpos hv)
  rintro r w' ⟨v, s', rfl, hv, -, hcr, hl', -⟩
  refine ⟨s', v, rfl, hv, hl', ?_⟩
  show psOf s' = a.ps
  rw [← hps]
  unfold psOf
  rw [hcr]

/-- The end of the tip of a live writer fits `u64`: `tip_range` at the end of the bytes. -/
theorem live_tip_end {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64 := by
  have hlt := h.size_lt
  have hA : A.size.toUInt64.toNat = A.size := PagedRead.toNat_toUInt64 (by omega)
  have hcp : cpOf s * psOf s ≤ A.size.toUInt64.toNat := by
    rw [hA, live_cp_eq h]
    exact Nat.div_mul_le_self _ _
  exact (h.tip_range #[] A.size.toUInt64 hcp (by rw [hA]; simp)).2.1

/-- A call of a live writer that changes no cell that existed, from every oracle, keeps `S`
recoverable at each visited world whose disk is well formed, as `M.crashSafe_of_wp` asks. -/
theorem live_always_of_stays {Phase α : Type} {s : Writer Blob Phase} {w : World}
    {nm : BlobName} {A S : Bytes} {m : M α} (h : Live s w nm A S)
    (hm : ∀ τ, wp m { ok := fun _ w' => Buf.Stays [] (w.withTape τ) w' } (w.withTape τ)) :
    M.Always m
      (fun v => v.disk.WellFormed → CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) v) w :=
  fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (Q := { ok := fun _ w' => CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w' })
    (fun τ => wp_mono (hm τ)
      (fun _ _ hr => PagedInv.crashSafe_of_stays (h.withTape τ).safeAt.2 hr) id
      (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hv hwfv

/-- `Writer::read_into` of an empty buffer, at any offset ("An empty `buf` succeeds at any
offset"): Ok and the empty buffer, the world as before, so the writer stays live.
Premise: `Live s w nm A S`. Outcomes: ok as above. Err, panic, crash, divergence: never. -/
theorem live_read_none {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) (offset : U64) :
    wp (Writer.read_into.closure_0 s #[] offset)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧ r = (.Ok (), #[]) } w :=
  wp_mono (PagedView.Laws.writer_read_into_none s (live_tip_end h) offset)
    (fun _ _ ⟨hw, hr⟩ => by subst hw; exact ⟨Buf.stays_refl [] _, h, hr⟩) id (fun _ h => h) id

/-- `Writer::try_read_sync_into` of an empty buffer, at any offset: true and the empty buffer,
the world as before, so the writer stays live.
Premise: `Live s w nm A S`. Outcomes: ok as above. Panic, crash, divergence: never. -/
theorem live_try_read_none {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) (offset : U64) :
    wp (Writer.try_read_sync_into s #[] offset)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧ r = (true, #[]) } w := by
  rw [PagedView.Laws.writer_try_read_none s (live_tip_end h) offset, wp_pure]
  exact ⟨Buf.stays_refl [] w, h, rfl⟩

/-- `Writer::size` returns the number of bytes. -/
theorem size_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    ∃ v, realOps.size s = pure v ∧ v.toNat = a.bytes.size :=
  PagedClient.live_size h.1

/-- `Writer::read_into` of a range in the page that holds the end of the bytes, or of an empty
buffer at any offset. -/
theorem read_clause (a : View) (s : Writer Blob Append) (w : World) (buf : Array U8) (off : U64)
    (h : RealRep a s w)
    (hr : buf.size = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ a.bytes.size) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps validData a.name a.ps a.synced) v)
      (call (realOps.readInto s buf off))
      { ok := fun r w' => r = (.Ok (), a.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          RealRep a s w' } w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  by_cases hb : buf.size = 0
  · obtain rfl : buf = #[] := Array.eq_empty_of_size_eq_zero hb
    rw [Array.size_empty, Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    have ha := live_always_of_stays (nm := a.name) hl fun τ =>
      wp_mono (live_read_none (hl.withTape τ) off) (fun _ _ hr => hr.1) id (fun _ h => h) id
    rw [hps] at ha hpos
    show wpv _ (Writer.read_into.closure_0 s #[] off) _ w
    refine ⟨wp_mono (live_read_none hl off) (fun r w' ⟨_, hl', hr⟩ => ⟨hr, hl', hps⟩) id
      (fun _ h => h) id, ?_⟩
    exact ha.mono fun v hv hwf => keeps_of_recoverable hwf hpos (hv hwf)
  obtain ⟨hlo, hhi⟩ := hr.resolve_left hb
  have hlo' : cpOf s * psOf s ≤ off.toNat := by
    rw [live_cp_eq hl, hps]
    exact hlo
  have hw := PagedClient.live_read hl buf off hlo' hhi
  have ha := (PagedClient.live_read_always (nm := a.name) hl buf off hlo' hhi).2
  rw [hps] at ha hpos
  show wpv _ (Writer.read_into.closure_0 s buf off) _ w
  refine ⟨wp_mono hw (fun r w' ⟨_, hl', hr⟩ => ⟨hr, hl', hps⟩) id (fun _ h => h) id, ?_⟩
  exact ha.mono fun v hv hwf => keeps_of_recoverable hwf hpos (hv hwf)

/-- `Writer::try_read_sync_into` of a range in the page that holds the end of the bytes, or of
an empty buffer at any offset. -/
theorem tryRead_clause (a : View) (s : Writer Blob Append) (w : World) (buf : Array U8)
    (off : U64) (h : RealRep a s w)
    (hr : buf.size = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ a.bytes.size) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps validData a.name a.ps a.synced) v)
      (realOps.tryRead s buf off)
      { ok := fun r w' => r = (true, a.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          RealRep a s w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  by_cases hb : buf.size = 0
  · obtain rfl : buf = #[] := Array.eq_empty_of_size_eq_zero hb
    rw [Array.size_empty, Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    have ha := live_always_of_stays (nm := a.name) hl fun τ =>
      wp_mono (live_try_read_none (hl.withTape τ) off) (fun _ _ hr => hr.1) id (fun _ h => h) id
    rw [hps] at ha hpos
    refine ⟨wp_mono (live_try_read_none hl off)
      (fun r w' ⟨hst, hl', hr⟩ => ⟨hr, ⟨hl', hps⟩, hst.1, hst.2.1⟩) id (fun _ h => h) id, ?_⟩
    exact ha.mono fun v hv hwf => keeps_of_recoverable hwf hpos (hv hwf)
  obtain ⟨hlo, hhi⟩ := hr.resolve_left hb
  have hlo' : cpOf s * psOf s ≤ off.toNat := by
    rw [live_cp_eq hl, hps]
    exact hlo
  have hw := PagedClient.live_try_read hl buf off hlo' hhi
  have ha := PagedClient.live_try_read_always (nm := a.name) hl buf off hlo' hhi
  rw [hps] at ha hpos
  refine ⟨wp_mono hw (fun r w' ⟨hst, hl', hr⟩ => ⟨hr, ⟨hl', hps⟩, hst.1, hst.2.1⟩) id
    (fun _ h => h) id, ?_⟩
  exact ha.mono fun v hv hwf => keeps_of_recoverable hwf hpos (hv hwf)

/-! ## `Writer::read_at` -/

/--
`Writer::read_at` of at least one byte at or above `current_page`: Ok with a buffer list, valid
on its own, whose bytes are those of `A` in the range, and which holds them through its public
functions (`Buf.Holds`). The call changes no cell that existed (`Stays []`): it writes only into
the memory it allocates, so the writer stays live.

Premises: `Live s w nm A S`, the range starts at or above `current_page`, is not empty and ends
at or before `A.size`. Outcomes: ok as above. Err, panic, crash, divergence: never.
-/
theorem live_read_at {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) (offset : U64) (len : Usize) (hlen : 0 < len.val.toNat)
    (hlo : cpOf s * psOf s ≤ offset.toNat) (hend : offset.toNat + len.val.toNat ≤ A.size) :
    wp (Writer.read_at.closure_0 s offset len)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧ ∃ bs, r = .Ok bs ∧
          Buf.Bufs w' [.bufs bs] ∧
          Buf.view w' (.bufs bs) = some (A.extract offset.toNat (offset.toNat + len.val.toNat)) ∧
          Buf.Holds bs (A.extract offset.toNat (offset.toNat + len.val.toNat)) w' }
      w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  obtain ⟨-, h2, h3, h4, h5, hX⟩ := h.tip_range (Array.replicate len.val.toNat 0) offset hlo
    (by rw [Array.size_replicate]; exact hend)
  rw [Array.size_replicate] at h4 hX
  have h63 : len.val.toNat < 2 ^ 63 := by
    have := h.size_lt
    omega
  refine wp_mono (PagedView.Laws.writer_read_at_buffered s hi.shape.tip offset len hlen h63 h2 h3
    h4 h5) ?_ id (fun _ h => h) id
  rintro r w' ⟨bs, rfl, hb', hv', hh', hst⟩
  refine ⟨hst, h.of_stays hst, bs, rfl, ?_, ?_, (by rw [← hX]; exact hh')⟩
  · exact PagedTip.Laws.forget_all
      (Buf.perm hb' (List.perm_append_comm (l₁ := [Buf.Handle.bufs bs])))
  · rw [hv']
    exact congrArg some hX

/-- A death at any point of `Writer::read_at`, for a nonempty range at or above `current_page`,
keeps `S` recoverable: the call changes no crash state. Premises: those of `live_read_at`. The
claim is made at each visited world whose disk is well formed, as `M.crashSafe_of_wp` asks. -/
theorem live_read_at_always {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) (offset : U64) (len : Usize) (hlen : 0 < len.val.toNat)
    (hlo : cpOf s * psOf s ≤ offset.toNat) (hend : offset.toNat + len.val.toNat ≤ A.size) :
    M.Always (Writer.read_at.closure_0 s offset len)
      (fun v => v.disk.WellFormed → CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) v) w :=
  fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (Q := { ok := fun _ w' => CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w' })
    (fun τ => wp_mono (live_read_at (h.withTape τ) offset len hlen hlo hend)
      (fun _ _ hr => PagedInv.crashSafe_of_stays (h.withTape τ).safeAt.2 hr.1) id
      (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hv hwfv

/--
`Writer::read_at` of no byte, at any offset ("A zero-length read succeeds at any offset"): Ok
with a buffer list, valid on its own, that holds no byte (`Buf.Holds`). The call changes no
cell that existed (`Stays []`), so the writer stays live.

Premises: `Live s w nm A S`, `len = 0`. Outcomes: ok as above. Err, panic, crash, divergence:
never.
-/
theorem live_read_at_none {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) (offset : U64) (len : Usize)
    (h0 : len.val.toNat = 0) :
    wp (Writer.read_at.closure_0 s offset len)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧ ∃ bs, r = .Ok bs ∧
          Buf.Bufs w' [.bufs bs] ∧ Buf.Holds bs #[] w' } w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  refine wp_mono (PagedView.Laws.writer_read_at_none s hi.shape.tip (live_tip_end h) offset len
    h0) ?_ id (fun _ h => h) id
  rintro r w' ⟨bs, rfl, hb', hh', hst⟩
  exact ⟨hst, h.of_stays hst, bs, rfl, hb', hh'⟩

/-- `Writer::read_at` of a range in the page that holds the end of the bytes, or of no byte at
any offset. -/
theorem readAt_clause (a : View) (s : Writer Blob Append) (w : World) (off : U64) (len : Usize)
    (h : RealRep a s w)
    (hr : len.val.toNat = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat ∧
      off.toNat + len.val.toNat ≤ a.bytes.size) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps validData a.name a.ps a.synced) v)
      (call (realOps.readAt s off len))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (a.bytes.extract off.toNat (off.toNat + len.val.toNat)) w') ∧
          RealRep a s w' } w := by
  obtain ⟨hl', hps⟩ := h
  have hpos := live_ps_pos hl'
  by_cases hl : len.val.toNat = 0
  · rw [hl, Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    have hw := live_read_at_none hl' off len hl
    have ha := live_always_of_stays (nm := a.name) hl' fun τ =>
      wp_mono (live_read_at_none (hl'.withTape τ) off len hl) (fun _ _ hr => hr.1) id
        (fun _ h => h) id
    rw [hps] at ha hpos
    show wpv _ (Writer.read_at.closure_0 s off len) _ w
    refine ⟨wp_mono hw (fun r w' ⟨_, hl'', bs, hr, _, hh⟩ => ⟨⟨bs, hr, hh⟩, hl'', hps⟩) id
      (fun _ h => h) id, ?_⟩
    exact ha.mono fun v hv hwf => keeps_of_recoverable hwf hpos (hv hwf)
  obtain ⟨hlo, hhi⟩ := hr.resolve_left hl
  have hlo' : cpOf s * psOf s ≤ off.toNat := by
    rw [live_cp_eq hl', hps]
    exact hlo
  have hw := live_read_at hl' off len (by omega) hlo' hhi
  have ha := live_read_at_always (nm := a.name) hl' off len (by omega) hlo' hhi
  rw [hps] at ha hpos
  show wpv _ (Writer.read_at.closure_0 s off len) _ w
  refine ⟨wp_mono hw (fun r w' ⟨_, hl'', bs, hr, _, _, hh⟩ => ⟨⟨bs, hr, hh⟩, hl'', hps⟩) id
    (fun _ h => h) id, ?_⟩
  exact ha.mono fun v hv hwf => keeps_of_recoverable hwf hpos (hv hwf)

/-! ## `Writer::read_up_to` -/

/--
`Writer::read_up_to` into a new buffer (`IoBufMut::with_capacity n`) with room for the bytes
available, of no byte at any offset, or from an offset at or above `current_page`: what `UpTo`
says of `A`. The call changes no cell that existed (`Stays []`): it writes only into the
buffer it made, so the writer stays live.

Premises: `Live s w nm A S`, no byte asked or the offset at or above `current_page`, the bytes
available `min (A.size - off) len` at most `n`, and `n < 2 ^ 63`.
Outcomes: ok as above. Panic, crash, divergence: never.
-/
theorem live_read_up_to_new {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) (off : U64) (len n : Usize)
    (hr : len.val.toNat = 0 ∨ cpOf s * psOf s ≤ off.toNat)
    (hcap : min (A.size - off.toNat) len.val.toNat ≤ n.val.toNat) (hn : n.val.toNat < 2 ^ 63) :
    wp (commonware_runtime.iobuf.buf.IoBufMut.with_capacity n >>= fun b =>
        Writer.read_up_to.closure_0 s off len b)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧ UpTo A off len r w' } w := by
  have hsum := h.tip_sum
  have hsz := live_tip_end h
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.with_capacity n (Buf.bufs_nil w))
    (Buf.with_capacity_stays n w)) (Buf.with_capacity_fresh n w)) ?_
    (fun h' => absurd hn h'.1.1) (fun _ h' => h'.1.1) (fun h' => h'.1.1)
  rintro b w1 ⟨⟨⟨hb1, -, hc1, -, -, -⟩, hs1⟩, hf1⟩
  have hs1' : Buf.Stays [] w w1 := Buf.stays_foot_nil.mp hs1
  have hfr1 : ∀ c ∈ Buf.foot w1 [.mut b], w.cells.length ≤ c := fun c hc =>
    (hf1 c hc).resolve_left (by rw [Buf.foot_nil]; exact List.not_mem_nil)
  have h1 := h.of_stays hs1'
  obtain ⟨g1, hi1, -, -, -, -⟩ := h1.inv
  -- The range is empty, at or past the end, or starts in the tip at or past its prefix.
  have hr' : un len = 0 ∨ s.buffer.offset.toNat + un s.buffer.len ≤ off.toNat ∨
      s.buffer.offset.toNat ≤ off.toNat ∧
        (PagedTip.Laws.prefixBytes w1 s.buffer).size ≤ off.toNat - s.buffer.offset.toNat := by
    rcases hr with h0 | hlo
    · exact Or.inl h0
    by_cases hp : A.size ≤ off.toNat
    · exact Or.inr (Or.inl (by rw [hsum]; exact hp))
    obtain ⟨-, -, h3, -, h5, -⟩ := h1.tip_range #[] off hlo (by simp; omega)
    exact Or.inr (Or.inr ⟨h3, h5⟩)
  simp only [Post.bind_ok]
  refine wp_mono (PagedView.Laws.writer_read_up_to_buffered s hi1.shape.tip hsz off len b b rfl
    hb1 (by rw [hsum, hc1]; exact hcap) hr') ?_ id (fun _ h => h) id
  rintro r w2 ⟨hst, hok, herr⟩
  have hs12 : Buf.Stays [] w w2 := PagedView.Laws.stays_fresh_trans hs1' hst hfr1
  rw [hsum] at hok herr
  refine ⟨hs12, h.of_stays hs12, fun hk => ?_, fun hl hp => herr hl hp⟩
  obtain ⟨b', rfl, hb', hview⟩ := hok hk
  have hk64 : (PagedTip.uz (min (A.size - off.toNat) len.val.toNat)).val.toNat =
      min (A.size - off.toNat) len.val.toNat := PagedTip.un_uz _ (by
    have := PagedTip.un_lt len
    unfold un at this
    omega)
  refine ⟨b', _, rfl, hk64, ?_⟩
  rw [hk64]
  -- The tip holds the bytes of `A` in the range read.
  have hbytes : PagedView.Laws.bufferedRange w1 s.buffer off
      (min (A.size - off.toNat) len.val.toNat) =
      A.extract off.toNat (off.toNat + min (A.size - off.toNat) len.val.toNat) := by
    by_cases h0 : len.val.toNat = 0
    · rw [h0, Nat.min_zero, Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
      unfold PagedView.Laws.bufferedRange
      rw [Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    · have hlo := hr.resolve_left h0
      have hin : off.toNat < A.size := hk.resolve_left h0
      have hX := (h1.tip_range (Array.replicate (min (A.size - off.toNat) len.val.toNat) 0) off
        hlo (by rw [Array.size_replicate]; omega)).2.2.2.2.2
      rw [Array.size_replicate] at hX
      exact hX
  exact Interface.Buf.holdsMut_of hb' (hbytes ▸ hview)

/--
`Writer::read_up_to` into a new buffer with less capacity than the bytes available, at any
offset: a panic. `IoBufMut::with_capacity n` panics when `n` exceeds `isize::MAX`, and
`read_up_to` otherwise, at the index of the spare capacity.

Premises: `Live s w nm A S`, `n < min (A.size - off) len`.
Outcomes: panic, nothing else. No crash or divergence.
-/
theorem live_read_up_to_small {Phase : Type} {s : Writer Blob Phase} {w : World}
    {nm : BlobName} {A S : Bytes} (h : Live s w nm A S) (off : U64) (len n : Usize)
    (hsmall : n.val.toNat < min (A.size - off.toNat) len.val.toNat) :
    wp (commonware_runtime.iobuf.buf.IoBufMut.with_capacity n >>= fun b =>
        Writer.read_up_to.closure_0 s off len b)
      { ok := fun _ _ => False, panic := True } w := by
  have hsum := h.tip_sum
  have hsz := live_tip_end h
  rw [wp_bind]
  refine wp_mono (Buf.with_capacity n (Buf.bufs_nil w)) ?_ (fun _ => trivial)
    (fun _ h' => h'.elim) (fun h' => h'.elim)
  rintro b w1 ⟨hb1, -, hc1, -, -, -⟩
  simp only [Post.bind_ok]
  exact PagedView.Laws.writer_read_up_to_small s hsz off len b b rfl hb1
    (by rw [hsum, hc1]; exact hsmall)

/-- `Writer::read_up_to` into a new buffer with room for the bytes available, of no byte at
any offset, or from an offset in or past the page that holds the end of the bytes. -/
theorem readUpTo_clause (a : View) (s : Writer Blob Append) (w : World) (off : U64)
    (len n : Usize) (h : RealRep a s w)
    (hr : len.val.toNat = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat)
    (hcap : min (a.bytes.size - off.toNat) len.val.toNat ≤ n.val.toNat)
    (hn : n.val.toNat < 2 ^ 63) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps validData a.name a.ps a.synced) v)
      (Spec.readUpToNew realOps s off len n)
      { ok := fun r w' => UpTo a.bytes off len r w' ∧ RealRep a s w' } w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  have hr' : len.val.toNat = 0 ∨ cpOf s * psOf s ≤ off.toNat := by
    rcases hr with h0 | hlo
    · exact Or.inl h0
    · right
      rw [live_cp_eq hl, hps]
      exact hlo
  have ha := live_always_of_stays (nm := a.name) hl fun τ =>
    wp_mono (live_read_up_to_new (hl.withTape τ) off len n hr' hcap hn) (fun _ _ hr => hr.1) id
      (fun _ h => h) id
  rw [hps] at ha hpos
  show wpv _ (commonware_runtime.iobuf.buf.IoBufMut.with_capacity n >>= fun b =>
    Writer.read_up_to.closure_0 s off len b) _ w
  refine ⟨wp_mono (live_read_up_to_new hl off len n hr' hcap hn)
    (fun r w' ⟨_, hl', hu⟩ => ⟨hu, hl', hps⟩) id (fun _ h => h) id, ?_⟩
  exact ha.mono fun v hv hwf => keeps_of_recoverable hwf hpos (hv hwf)

/-- `Writer::read_up_to` into a new buffer with less room than the bytes available. -/
theorem readUpToSmall_clause (a : View) (s : Writer Blob Append) (w : World) (off : U64)
    (len n : Usize) (h : RealRep a s w)
    (hsmall : n.val.toNat < min (a.bytes.size - off.toNat) len.val.toNat) :
    wp (Spec.readUpToNew realOps s off len n) { ok := fun _ _ => False, panic := True } w :=
  live_read_up_to_small h.1 off len n hsmall

/-- `Writer::wait_for_sync`. -/
theorem waitForSync_clause
    (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wpv (SafeAt (Keeps validData a.name a.ps a.synced)) (call (realOps.waitForSync s))
      (resultPost (fun s' w' => RealRep a s' w') (Keeps validData a.name a.ps a.synced)) w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  have h := PagedClient.live_wait_for_sync hl
  rw [hps] at h hpos
  show wpv _ (Writer.wait_for_sync.closure_0 s) _ w
  refine wpv_result hpos h fun s' w' ⟨hl', he⟩ => ⟨hl', ?_⟩
  rw [he, ← hps]
  rfl

/-! ## `try_append` and `needs_sync` -/

/--
`Writer::try_append` on a live writer, of data that completes no page. It runs no I/O.

Premises: `Live s w nm A S`, the buffered bytes and the data take less than a page.
- ok: `some v` with `v` the old length and a live writer that holds `A ++ data` with the same
  synced bytes. The disk and the requests in flight are as before. Never `none`: the tip holds at
  least a page (`PagedTip.Laws.Inv.cap_page`), and the buffered bytes and the data take less.
- panic, crash, divergence: never.
- Every visited world: every crash state holds `S`.
-/
theorem live_try_append
    {s : Writer Blob Append} {w : World} {nm : BlobName} {A S : Bytes}
    (h : Live s w nm A S) (data : Array U8) (hd : (tipOf w s).size + data.size < psOf s) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.try_append s data)
      { ok := fun r w' => (∃ v : U64, r.1 = some v ∧ v.toNat = A.size ∧
            r.2.cache_ref = s.cache_ref ∧ Live r.2 w' nm (A ++ data) S) ∧
          w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hs0 := hi.shape
  have hcl : un s.buffer.len = (tipOf w s).size := hs0.tip_size.symm
  have hsz := PagedJournal.dataOf_size hi
  rw [hA] at hsz
  have hlt := h.size_lt
  by_cases hfit : un s.buffer.len + data.size ≤ un s.buffer.capacity
  · have h64 : PagedInv.sizeOf s < 2 ^ 64 := by
      rw [← hsz]
      omega
    have hW := PagedInv.try_append_some_small s w g hi data hfit h64 (by rw [hcl]; exact hd)
    have hCB : Buf.CellBlind fun v => SafeAt (Recoverable s.blob.val.id nm (psOf s) S) v ∧
        v.disk = w.disk ∧ v.pending = w.pending :=
      fun v1 v2 hd2 hp2 hdn hn ht htr hv1 =>
        ⟨Buf.safeAt_cellBlind _ v1 v2 hd2 hp2 hdn hn ht htr hv1.1, hd2.trans hv1.2.1,
          hp2.trans hv1.2.2⟩
    have hlen : s.buffer.offset.toNat + un s.buffer.len = PagedInv.sizeOf s := by
      rw [PagedInv.sizeOf, hs0.tip_off]
    have hP := PagedAlways.writer_try_append_always s hs0.tip data hfit (by rw [hlen]; exact h64)
      hCB ⟨h.safeAt, rfl, rfl⟩
    refine wpv_mono (wpv_withV (wpv_of_wp hW hP)) ?_ id (fun _ h => h.1) id (fun _ h => h.1)
    rintro r w' ⟨⟨v, b', hr, hv, hi', htip, hdata, -, -, hfull'⟩, -, hd', hp'⟩
    subst hr
    have h1 : (tipOf w s ++ data).size = un b'.len := by
      rw [← htip]
      exact hi'.shape.tip_size
    refine ⟨⟨v, rfl, ?_, rfl, ⟨⟨g, hi', hnm, hfull' hfull, by rw [hdata, hA], hS⟩, ?_, ?_⟩⟩,
      hd', hp'⟩
    · rw [hv, hsz]
    · show un b'.len < psOf s
      rw [← h1, Array.size_append]
      exact hd
    · have hf := h.fits
      unfold PagedInv.Fits at hf ⊢
      show (cpOf s + un b'.len / psOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax
      rw [← h1, Array.size_append, Nat.div_eq_of_lt hd]
      rw [Nat.div_eq_of_lt h.small] at hf
      exact hf
  · exfalso
    have hcap := hs0.tip.cap_page
    rw [hs0.tip_ps] at hcap
    omega

/-- `Writer::try_append` of data that completes no page. -/
theorem tryAppend_clause
    (a : View) (s : Writer Blob Append) (w : World) (data : Array U8)
    (h : RealRep a s w) (hd : a.bytes.size % a.ps + data.size < a.ps) :
    wpv (SafeAt (Keeps validData a.name a.ps a.synced)) (realOps.tryAppend s data)
      { ok := fun r w' => (∃ v : U64, r.1 = some v ∧ v.toNat = a.bytes.size ∧
            RealRep { a with bytes := a.bytes ++ data } r.2 w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  have hd' : (tipOf w s).size + data.size < psOf s := by
    rw [live_tip_size hl, hps]
    exact hd
  have h := live_try_append hl data hd'
  rw [hps] at h hpos
  refine wpv_mono h ?_ id (fun _ h => h) id (fun _ hv => safeAt_keeps hpos hv)
  rintro r w' ⟨⟨v, h1, h2, hcr, hl'⟩, hd2, hp2⟩
  refine ⟨⟨v, h1, h2, hl', ?_⟩, hd2, hp2⟩
  show psOf r.2 = a.ps
  rw [← hps]
  unfold psOf
  rw [hcr]

/-- What `Writer::needs_sync` returns, for a writer of either phase: the sync state is not
`Clean`, or a flush with the partial page has work. -/
def needsSyncOf {Phase : Type} (s : Writer Blob Phase) : Bool :=
  !PagedSync.cleanB s.sync_state || PagedInv.workB s true

/-- `needs_sync` is the pure test `needsSyncOf`. Hypothesis: the page size is not zero. -/
theorem needs_sync_pure {Phase : Type} (s : Writer Blob Phase) (hps : 0 < psOf s) :
    Writer.needs_sync s = pure (needsSyncOf s) := by
  unfold Writer.needs_sync needsSyncOf
  dsimp only
  simp only [PagedSync.is_clean_eq, pure_bind, PagedInv.has_flush_work_eq s true hps]
  cases PagedSync.cleanB s.sync_state <;> rfl

/-- A writer that needs no sync made all its bytes durable. In a `Clean` state the ghost is the
visible file, and without flush work the flushed partial page covers the whole tip. -/
theorem syncedLen_of_noSync {Phase : Type} {s : Writer Blob Phase} {w : World}
    {g : PagedInv.Ghost} (hi : PagedInv.Inv s w g) (hsm : SmallTip s)
    (hn : needsSyncOf s = false) :
    PagedInv.syncedLen (psOf s) g = PagedInv.sizeOf s := by
  simp only [needsSyncOf, Bool.or_eq_false_iff, Bool.not_eq_eq_eq_not, Bool.not_false] at hn
  obtain ⟨hc, hw⟩ := hn
  obtain ⟨hK, -, hd⟩ := hi.ds_clean hc
  rw [PagedInv.workB_small hi.shape hsm, Bool.true_and] at hw
  have hfl : un s.buffer.len ≠ 0 → ∃ a, s.partial_page_state = some a ∧
      a.len.toNat = un s.buffer.len := by
    intro hne
    have h0 : (s.buffer.len != 0) = true := by
      rw [bne_iff_ne]
      intro h
      apply hne
      rw [h]
      rfl
    cases hp : s.partial_page_state with
    | none => simp [PagedBuild.dirtyB, h0, hp] at hw
    | some a =>
      refine ⟨a, rfl, ?_⟩
      simp only [PagedBuild.dirtyB, h0, hp, Bool.true_and, Bool.or_eq_false_iff,
        bne_eq_false_iff_eq] at hw
      rw [← hw.2]
      exact (Commonware.Proofs.Paged.toNat_cast_U16_Usize a.len).symm
  unfold PagedInv.syncedLen PagedInv.sizeOf
  rw [hd, hK]
  by_cases h0 : un s.buffer.len = 0
  · cases hp : s.partial_page_state with
    | none => simp [h0]
    | some a =>
      have hle := (hi.vis.part a hp).2.2.2.1
      rw [hi.shape.tip_size, h0] at hle
      simp [h0]
      omega
  · obtain ⟨a, hp, ha⟩ := hfl h0
    simp [hp, ha]

/-- `Writer::needs_sync` answers no only when every byte is durable: the writer then stands for
the view with all its bytes synced. -/
theorem needsSync_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    ∃ b, realOps.needsSync s = pure b ∧ (b = false → RealRep { a with synced := a.bytes } s w) := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  refine ⟨needsSyncOf s, needs_sync_pure s hpos, fun hb => ⟨?_, hps⟩⟩
  obtain ⟨g, hi, hnm, hfull, hA, -⟩ := hl.inv
  have hlen := syncedLen_of_noSync hi hl.small hb
  have hpre := PagedClient.synced_isPre hi
  have hsz := PagedJournal.dataOf_size hi
  have hsyn := PagedClient.synced_size hi
  have heq : PagedJournal.synced (psOf s) g = a.bytes := by
    rw [← hA]
    apply Array.ext
    · rw [hsyn, hlen, hsz]
    · intro j h1 h2
      have := hpre.2 j h1
      simpa [Array.getElem?_eq_getElem h1, Array.getElem?_eq_getElem h2] using this
  exact ⟨⟨g, hi, hnm, hfull, hA, by rw [heq]; exact PagedJournal.IsPre.refl a.bytes⟩, hl.small,
    hl.fits⟩

/-! ## A completed sync and a started sync

`Writer::sync` leaves its writer `Clean` with every buffered byte on the blob, so it needs no
sync. `Writer::start_sync` leaves every buffered byte on the blob and its sync state `Clean` or
`Pending` on the one sync that covers the whole log (`PagedSync.HandleOf`). `wait_for_sync` from
there returns, if Ok, in a `Clean` state, where the synced bytes are all the bytes
(`PagedClient.synced_clean`).
-/

section synced

open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedJournal (IsPre)
open Commonware.Proofs.PagedFootOps
open commonware_runtime.utils.buffer (SyncState)

variable {s : Writer Blob Append} {w : World} {nm : BlobName} {A S : Bytes}

/-- A writer whose state is `Clean` and whose buffered bytes all reached the blob needs no
sync. -/
theorem needsSyncOf_clean {Phase : Type} {s : Writer Blob Phase} {w : World} (hs : Shape s w)
    (hsm : SmallTip s) (hc : cleanB s.sync_state = true) (hf : Flushed s) :
    needsSyncOf s = false := by
  unfold needsSyncOf
  rw [hc, workB_small hs hsm]
  simp only [Bool.not_true, Bool.false_or, Bool.true_and]
  unfold PagedBuild.dirtyB
  by_cases h0 : un s.buffer.len = 0
  · have h0' : s.buffer.len = 0 := by
      rw [← PagedTip.uz_un s.buffer.len, h0]
      rfl
    simp [h0']
  · obtain ⟨a, hp, ha⟩ := hf h0
    have hlen : U16.toUsize a.len = s.buffer.len := by
      have hc : un (U16.toUsize a.len) = a.len.toNat :=
        Commonware.Proofs.Paged.toNat_cast_U16_Usize a.len
      rw [← PagedTip.uz_un (U16.toUsize a.len), ← PagedTip.uz_un s.buffer.len, hc, ha]
    simp [hp, hlen]

/-- `Writer::sync` on a live writer, as `PagedClient.live_sync`, and every buffered byte of the
writer it returns reached the blob. -/
theorem live_sync_flushed (h : Live s w nm A S) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.sync.closure_0 s)
      (livePost s.blob.val.id nm (psOf s) S fun s' w' =>
        Live s' w' nm A A ∧ s'.blob = s.blob ∧ s'.cache_ref = s.cache_ref ∧
          s'.sync_state = .Clean ∧ Flushed s') w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hv := PagedAlways.wpv_sync blobDropSafe_close PagedAlways.blobDropAlways_close hi h.fits
    h.small
  have hu := sync_cells_spec blobDropSafe_close s w g hi h.fits h.small
  refine ⟨wp_mono (Buf.wp_and hv.wp hu) (fun r w' hr => ?_) (fun hp => hp.1)
    (fun w' hc => PagedClient.crashOk_recoverable hi hnm hfull hS hc.1) (fun hd => hd.1), ?_⟩
  · obtain ⟨hr1, hr2⟩ := hr
    cases r with
    | Err e => exact PagedClient.crashOk_recoverable hi hnm hfull hS hr1
    | Ok s' =>
      obtain ⟨⟨g', hi', hnm', hdata, -, hfull', -⟩, hcl, hfl, hb, hcr, -⟩ := hr1
      obtain ⟨hsm', hft', hst'⟩ := sync_ret_shape hi.shape.ps_pos h.small h.fits hr2
      refine ⟨⟨⟨g', hi', hnm'.trans hnm, hfull' hfull, hdata.trans hA, ?_⟩, hsm', hft'⟩,
        hb, hcr, hst', hfl⟩
      rw [PagedClient.synced_clean hi' hcl hfl, hdata, hA]
      exact IsPre.refl A
  · exact hv.always.mono fun w' hs => hs.mono fun d hd =>
      PagedClient.okI_recoverable hi hnm hfull hS d hd

/-- `Writer::start_sync` on a live writer, as `PagedClient.live_start_sync`, and what the
started sync covers: every buffered byte of the writer it returns reached the blob, and its
sync state is not `Dirty`. -/
theorem live_start_sync_started
    (h : Live s w nm A S) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.start_sync.closure_0 s)
      (livePost s.blob.val.id nm (psOf s) S fun x w' =>
        Live x.1 w' nm A S ∧ x.1.cache_ref = s.cache_ref ∧ Flushed x.1 ∧
          x.1.sync_state ≠ .Dirty) w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hv := PagedAlways.wpv_start_sync blobDropSafe_close PagedAlways.blobDropAlways_close hi
    h.fits h.small
  have hu := start_sync_keeps_spec blobDropSafe_close s w g hi h.fits h.small
  refine ⟨wp_mono (Buf.wp_and hv.wp hu) (fun r w' hr => ?_) (fun hp => hp.1)
    (fun w' hc => PagedClient.crashOk_recoverable hi hnm hfull hS hc.1) (fun hd => hd.1), ?_⟩
  · obtain ⟨hr1, hr2⟩ := hr
    cases r with
    | Err e => exact PagedClient.crashOk_recoverable hi hnm hfull hS hr1
    | Ok x =>
      obtain ⟨⟨g', hi', hnm', hdata, hsl, hfull', -⟩, hfl, hho, -, hcr, -, -⟩ := hr1
      obtain ⟨hbuf, hcp, -⟩ := hr2.2 x rfl
      have hps : psOf x.1 = psOf s := by unfold psOf; rw [hcr]
      have hsm' : SmallTip x.1 := by
        unfold SmallTip
        rw [hbuf, hps]
        exact h.small
      have hft' : Fits x.1 := by
        have hf := h.fits
        unfold Fits at hf ⊢
        unfold cpOf
        rw [hbuf, hps, hcp]
        exact hf
      refine ⟨⟨⟨g', hi', hnm'.trans hnm, hfull' hfull, hdata.trans hA, ?_⟩, hsm', hft'⟩, hcr,
        hfl, fun hd => ?_⟩
      · have h1 := PagedClient.synced_isPre hi
        have h2 := PagedClient.synced_isPre hi'
        rw [hA] at h1
        rw [hdata, hA] at h2
        exact hS.trans (PagedClient.isPre_of_common h1 h2
          (by rw [PagedClient.synced_size hi, PagedClient.synced_size hi']; exact hsl))
      · rw [hd] at hho
        exact hho
  · exact hv.always.mono fun w' hs => hs.mono fun d hd =>
      PagedClient.okI_recoverable hi hnm hfull hS d hd

/-- `Writer::wait_for_sync` on a live writer whose buffered bytes all reached the blob and whose
sync state is not `Dirty`. Ok: the state is `Clean`, so every byte is durable: the synced
prefix becomes all of `A`. Err, crash, panic, divergence and every visited world: as
`PagedClient.live_wait_for_sync`. -/
theorem live_wait_started
    (h : Live s w nm A S) (hf : Flushed s)
    (hd : s.sync_state ≠ .Dirty) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.wait_for_sync.closure_0 s)
      (livePost s.blob.val.id nm (psOf s) S fun s' w' =>
        Live s' w' nm A A ∧ s'.cache_ref = s.cache_ref) w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hw := wait_for_sync_spec blobDropSafe_close s w g hi
  refine ⟨wp_mono hw (fun r w' hr => ?_) (fun hp => hp)
    (fun w' hc => PagedClient.crashOk_recoverable hi hnm hfull hS hc) (fun hd => hd), ?_⟩
  · cases r with
    | Err e => exact PagedClient.crashOk_recoverable hi hnm hfull hS hr
    | Ok s' =>
      obtain ⟨rfl, ⟨g', hi', hnm', hdata, -, hfull', -⟩, -⟩ := hr
      have hcl : cleanB (waited s.sync_state) = true := by
        cases hs : s.sync_state with
        | Clean => rfl
        | Dirty => exact absurd hs hd
        | Pending c => rfl
      refine ⟨⟨⟨g', hi', hnm'.trans hnm, hfull' hfull, hdata.trans hA, ?_⟩, h.small, h.fits⟩,
        rfl⟩
      rw [PagedClient.synced_clean hi' hcl hf, hdata, hA]
      exact IsPre.refl A
  · exact (PagedClient.wait_for_sync_always hi).mono fun w' hs =>
      hs.mono fun d hd => PagedClient.okI_recoverable hi hnm hfull hS d hd

end synced

/-- The writer `s` stands for view `a` and a sync it started covers every byte of `a`: every
buffered byte reached the blob, and its sync state is `Clean` or `Pending` on that sync. -/
def RealStarted (a : View) (s : Writer Blob Append) (w : World) : Prop :=
  RealRep a s w ∧ PagedInv.Flushed s ∧
    s.sync_state ≠ commonware_runtime.utils.buffer.SyncState.Dirty

theorem started_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealStarted a s w) :
    RealRep a s w := h.1

/-- `Writer::sync`, and `needs_sync` of the writer it returns answers no. -/
theorem sync_clause
    (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wpv (SafeAt (Keeps validData a.name a.ps a.synced)) (call (realOps.sync s))
      (resultPost (fun s' w' => RealRep (a.step .sync) s' w' ∧ realOps.needsSync s' = pure false)
        (Keeps validData a.name a.ps a.synced)) w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  have h := live_sync_flushed hl
  rw [hps] at h hpos
  show wpv _ (Writer.sync.closure_0 s) _ w
  refine wpv_result hpos h fun s' w' ⟨hl', _, hcr, hcl, hfl⟩ => ⟨⟨hl', ?_⟩, ?_⟩
  · show psOf s' = a.ps
    rw [← hps]
    unfold psOf
    rw [hcr]
  · obtain ⟨g', hi', -⟩ := hl'.inv
    show Writer.needs_sync s' = pure false
    rw [needs_sync_pure s' (live_ps_pos hl'),
      needsSyncOf_clean hi'.shape hl'.small (by rw [hcl]; rfl) hfl]

/-- `Writer::start_sync`: the writer it returns stands for the view, with every byte covered by
the started sync. -/
theorem startSync_clause
    (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wpv (SafeAt (Keeps validData a.name a.ps a.synced)) (call (realOps.startSync s))
      (resultPost (fun x w' => RealStarted a x.1 w') (Keeps validData a.name a.ps a.synced)) w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  have h := live_start_sync_started hl
  rw [hps] at h hpos
  show wpv _ (Writer.start_sync.closure_0 s) _ w
  refine wpv_result hpos h fun x w' ⟨hl', hcr, hfl, hnd⟩ => ⟨⟨hl', ?_⟩, hfl, hnd⟩
  rw [← hps]
  unfold psOf
  rw [hcr]

/-- `Writer::wait_for_sync` after `start_sync`: Ok makes every byte durable. -/
theorem waitStarted_clause
    (a : View) (s : Writer Blob Append) (w : World)
    (h : RealStarted a s w) :
    wpv (SafeAt (Keeps validData a.name a.ps a.synced)) (call (realOps.waitForSync s))
      (resultPost (fun s' w' => RealRep { a with synced := a.bytes } s' w')
        (Keeps validData a.name a.ps a.synced)) w := by
  obtain ⟨⟨hl, hps⟩, hf, hd⟩ := h
  have hpos := live_ps_pos hl
  have h := live_wait_started hl hf hd
  rw [hps] at h hpos
  show wpv _ (Writer.wait_for_sync.closure_0 s) _ w
  refine wpv_result hpos h fun s' w' ⟨hl', hcr⟩ => ⟨hl', ?_⟩
  show psOf s' = a.ps
  rw [← hps]
  unfold psOf
  rw [hcr]

/-! ## The length of the blob in every crash state

`Recovery::open` asks for room for one more page past the blob it opens (`Fits`). The
statement of a new run after a crash takes that room from a bound on what every crash state of
the run before shows under the name (`ShowsAtMost`). `PagedWriterRoom.lean` bounds each call
of the writer, and the lemmas below carry the bound through the recovery calls and a script:

```text
 run                       bound on every crash state of every visited world
 Recovery::open            c.size: never longer than the blob it opened
 recoverable_prefix_len    as before: reads only
 Recovery::truncate        c.size + (ps + 12): a cut resize, rewrites inside, the tip page
 a script in scope         c.size + (ps + 12): the tip page ends at
                           (|bytes| / ps + 1) * (ps + 12), and |bytes| / ps whole pages of
                           (ps + 12) bytes each are valid pages of c
```
-/

section room

open Commonware.Proofs.PagedAlways (LenLe)
open Commonware.Proofs.PagedSync (FileIn Cuts SyncRel safeAt_of_rel)
open Commonware.Proofs.PagedInv (Inv)

/-- A crash state shows under `nm` the bytes of the file linked under `nm`. -/
theorem bytesAt_of_fileIn {w : World} {d : Disk} (hwf : w.disk.WellFormed)
    (hc : crashStates w d) {id : Nat} {nm : BlobName} {P : Bytes → Prop}
    (h : FileIn id nm P d) : P (bytesAt d nm) := by
  obtain ⟨g, hg, hn, hP⟩ := h
  have hwd := hwf.crashStates hc
  have hlog : g.log = [] := by
    obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
    rw [Disk.crash_getElem?, Option.map_eq_some_iff] at hg
    obtain ⟨a, -, rfl⟩ := hg
    exact (Metadata.Real.crash_isSettled _ _).2.1
  rw [PagedClient.bytesAt_of_file hwd.names hg hn]
  simp only [File.visible, hlog, applyLog]
  exact hP

/-- A bound on the file linked under `nm` is a bound on what every crash state shows there. -/
theorem showsAtMost_of_safeAt {v : World} {id : Nat} {nm : BlobName} {B : Nat}
    (hv : SafeAt (FileIn id nm (LenLe B)) v) : ShowsAtMost nm B v :=
  fun d hd => bytesAt_of_fileIn hv.1.disk hd (hv.2 d hd)

/-- For the file of a held handle: a bound on what every crash state shows under its name
bounds every crash content of the file. -/
theorem cuts_le_of_showsAtMost {w : World} {id : Nat} {f : File} {nm : BlobName}
    {st : commonware_runtime.utils.buffer.SyncState} {B : Nat} (hh : Held id f nm w)
    (hrel : SyncRel id f w st) (h : ShowsAtMost nm B w) : ∀ c, Cuts f c → LenLe B c := by
  have hT : CrashSafe (FileIn id nm fun _ => True) w :=
    (hrel.crashSafe_iff hh.plain).mpr fun _ _ => trivial
  refine (hrel.crashSafe_iff hh.plain).mp fun d hd => ?_
  obtain ⟨g, hg, hn, -⟩ := hT d hd
  refine ⟨g, hg, hn, ?_⟩
  have he : bytesAt d nm = g.durable :=
    bytesAt_of_fileIn (P := fun c => c = g.durable) hh.wf hd ⟨g, hg, hn, rfl⟩
  have h2 := h d hd
  rw [he] at h2
  exact h2

/-- The bound does not read the oracle. -/
theorem showsAtMost_withTape {nm : BlobName} {B : Nat} {w : World} (h : ShowsAtMost nm B w)
    (τ : Nat → Nat) : ShowsAtMost nm B (w.withTape τ) :=
  fun d hd => h d ((crashStates_congr rfl rfl d).mp hd)

/-- A writer that stands for a view, with the bound: its ghost, and every crash content of its
file within the bound. -/
theorem rep_room {a : View} {s : Writer Blob Append} {w : World} {B : Nat} (h : RealRep a s w)
    (hs : ShowsAtMost a.name B w) :
    ∃ g, Inv s w g ∧ g.nm = a.name ∧ ∀ c, Cuts g.f c → LenLe B c := by
  obtain ⟨g, hi, hnm, -, -, -⟩ := h.1.inv
  refine ⟨g, hi, hnm, cuts_le_of_showsAtMost hi.held hi.rel ?_⟩
  rw [hnm]
  exact hs

/-- The page `current_page` of a writer that stands for view `a`, in the view's terms. -/
theorem rep_cp {a : View} {s : Writer Blob Append} {w : World} {B : Nat} (h : RealRep a s w)
    (hB : (a.bytes.size / a.ps + 1) * (a.ps + 12) ≤ B) : (cpOf s + 1) * (psOf s + 12) ≤ B := by
  rw [live_cp_eq h.1, h.2]
  exact hB

/-- `Writer::append` in scope keeps the bound. -/
theorem append_showsAtMost
    {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (data : Array U8) (h : RealRep a s w) (hd : a.bytes.size % a.ps + data.size < a.ps)
    (hs : ShowsAtMost a.name B w) :
    (call (realOps.append s data)).Always (ShowsAtMost a.name B) w := by
  obtain ⟨g, hi, hnm, hB⟩ := rep_room h hs
  obtain ⟨hl, hps⟩ := h
  have hd' : (tipOf w s).size + data.size < psOf s := by
    rw [live_tip_size hl, hps]
    exact hd
  have hb : Buf.Bufs w (PagedInv.handles s ++ []) := by
    rw [List.append_nil]
    exact hi.shape.tip.bufs
  have hv := PagedSession.append_small s w g hi data hd' hl.fits hb (Buf.safeAt_cellBlind _)
    (safeAt_of_rel hi.held hi.rel hB)
  show (Writer.append.closure_0 s data).Always _ w
  refine hv.always.mono fun v hv' => ?_
  rw [← hnm]
  exact showsAtMost_of_safeAt hv'

/-- `Writer::read_into` in the page that holds the end keeps the bound: it changes no crash
state. -/
theorem read_showsAtMost {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (buf : Array U8) (off : U64) (h : RealRep a s w)
    (hlo : a.bytes.size / a.ps * a.ps ≤ off.toNat) (hhi : off.toNat + buf.size ≤ a.bytes.size)
    (hs : ShowsAtMost a.name B w) :
    (call (realOps.readInto s buf off)).Always (ShowsAtMost a.name B) w := by
  obtain ⟨hl, hps⟩ := h
  have hlo' : cpOf s * psOf s ≤ off.toNat := by
    rw [live_cp_eq hl, hps]
    exact hlo
  have hwf := hl.safeAt.1.disk
  show (Writer.read_into.closure_0 s buf off).Always _ w
  intro v hv
  have hwfv := always_wellFormed _ hwf v hv
  obtain ⟨_, hvn⟩ := hv
  exact M.crashSafe_of_wp (I := fun d => (bytesAt d a.name).size ≤ B)
    (Q := { ok := fun _ w' => ShowsAtMost a.name B w' })
    (fun τ => wp_mono (PagedClient.live_read (hl.withTape τ) buf off hlo' hhi)
      (fun _ _ hr => PagedInv.crashSafe_of_stays (showsAtMost_withTape hs τ) hr.1) id
      (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hvn hwfv

/-- `Writer::try_read_sync_into` in the page that holds the end keeps the bound: it changes no
crash state. -/
theorem tryRead_showsAtMost {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (buf : Array U8) (off : U64) (h : RealRep a s w)
    (hlo : a.bytes.size / a.ps * a.ps ≤ off.toNat) (hhi : off.toNat + buf.size ≤ a.bytes.size)
    (hs : ShowsAtMost a.name B w) :
    (realOps.tryRead s buf off).Always (ShowsAtMost a.name B) w := by
  obtain ⟨hl, hps⟩ := h
  have hlo' : cpOf s * psOf s ≤ off.toNat := by
    rw [live_cp_eq hl, hps]
    exact hlo
  have hwf := hl.safeAt.1.disk
  intro v hv
  have hwfv := always_wellFormed _ hwf v hv
  obtain ⟨_, hvn⟩ := hv
  exact M.crashSafe_of_wp (I := fun d => (bytesAt d a.name).size ≤ B)
    (Q := { ok := fun _ w' => ShowsAtMost a.name B w' })
    (fun τ => wp_mono (PagedClient.live_try_read (hl.withTape τ) buf off hlo' hhi)
      (fun _ _ hr => PagedInv.crashSafe_of_stays (showsAtMost_withTape hs τ) hr.1) id
      (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hvn hwfv

/-- `Writer::read_at` in the page that holds the end keeps the bound: it changes no crash
state. -/
theorem readAt_showsAtMost {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (off : U64) (len : Usize) (h : RealRep a s w) (hl : 0 < len.val.toNat)
    (hlo : a.bytes.size / a.ps * a.ps ≤ off.toNat)
    (hhi : off.toNat + len.val.toNat ≤ a.bytes.size) (hs : ShowsAtMost a.name B w) :
    (call (realOps.readAt s off len)).Always (ShowsAtMost a.name B) w := by
  obtain ⟨hl', hps⟩ := h
  have hlo' : cpOf s * psOf s ≤ off.toNat := by
    rw [live_cp_eq hl', hps]
    exact hlo
  have hwf := hl'.safeAt.1.disk
  show (Writer.read_at.closure_0 s off len).Always _ w
  intro v hv
  have hwfv := always_wellFormed _ hwf v hv
  obtain ⟨_, hvn⟩ := hv
  exact M.crashSafe_of_wp (I := fun d => (bytesAt d a.name).size ≤ B)
    (Q := { ok := fun _ w' => ShowsAtMost a.name B w' })
    (fun τ => wp_mono (live_read_at (hl'.withTape τ) off len hl hlo' hhi)
      (fun _ _ hr => PagedInv.crashSafe_of_stays (showsAtMost_withTape hs τ) hr.1) id
      (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hvn hwfv

/-- `Writer::sync` keeps the bound when the page `current_page` ends inside it. -/
theorem sync_showsAtMost
    {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (h : RealRep a s w) (hB : (a.bytes.size / a.ps + 1) * (a.ps + 12) ≤ B)
    (hs : ShowsAtMost a.name B w) :
    (call (realOps.sync s)).Always (ShowsAtMost a.name B) w := by
  obtain ⟨g, hi, hnm, hc⟩ := rep_room h hs
  have hv := PagedAlways.sync_lenLe PagedAlways.blobDropAlways_close
    PagedInv.blobDropSafe_close hi h.1.fits h.1.small hc
    (rep_cp h hB)
  show (Writer.sync.closure_0 s).Always _ w
  refine hv.mono fun v hv' => ?_
  rw [← hnm]
  exact showsAtMost_of_safeAt hv'

/-- `Writer::start_sync` keeps the bound when the page `current_page` ends inside it. -/
theorem startSync_showsAtMost
    {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (h : RealRep a s w) (hB : (a.bytes.size / a.ps + 1) * (a.ps + 12) ≤ B)
    (hs : ShowsAtMost a.name B w) :
    (call (realOps.startSync s)).Always (ShowsAtMost a.name B) w := by
  obtain ⟨g, hi, hnm, hc⟩ := rep_room h hs
  have hv := PagedAlways.start_sync_lenLe PagedAlways.blobDropAlways_close
    PagedInv.blobDropSafe_close hi h.1.fits h.1.small hc (rep_cp h hB)
  show (Writer.start_sync.closure_0 s).Always _ w
  refine hv.mono fun v hv' => ?_
  rw [← hnm]
  exact showsAtMost_of_safeAt hv'

/-- `Writer::wait_for_sync` keeps the bound: it issues nothing. -/
theorem waitForSync_showsAtMost
    {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (h : RealRep a s w) (hs : ShowsAtMost a.name B w) :
    (call (realOps.waitForSync s)).Always (ShowsAtMost a.name B) w := by
  obtain ⟨g, hi, hnm, hc⟩ := rep_room h hs
  have hv := PagedClient.wait_for_sync_always_of hi (safeAt_of_rel hi.held hi.rel hc)
  show (Writer.wait_for_sync.closure_0 s).Always _ w
  refine hv.mono fun v hv' => ?_
  rw [← hnm]
  exact showsAtMost_of_safeAt hv'

/-- An append that completes no page keeps the number of whole pages. -/
theorem div_add_of_mod {n k ps : Nat} (h : n % ps + k < ps) : (n + k) / ps = n / ps := by
  have hps : 0 < ps := by omega
  have e : n + k = ps * (n / ps) + (n % ps + k) := by
    have := Nat.div_add_mod n ps
    omega
  rw [e, Nat.mul_add_div hps, Nat.div_eq_of_lt h, Nat.add_zero]

/-- A script in scope keeps the bound in every world it passes through, when the page after
the whole pages of the view ends inside it. The appends of the scope complete no page, so that
page stays the same for the whole script. -/
theorem script_showsAtMost
    {a : View} {s : Writer Blob Append} {w : World} {B : Nat}
    (h : RealRep a s w) (p : List Call) (hp : ScriptOk a p)
    (hB : (a.bytes.size / a.ps + 1) * (a.ps + 12) ≤ B) (hs : ShowsAtMost a.name B w) :
    (Spec.runScript realOps p s).Always (ShowsAtMost a.name B) w := by
  induction p generalizing a s w with
  | nil => exact M.always_pure.mpr hs
  | cons c p ih =>
    cases c with
    | append data =>
      obtain ⟨hfit, hp'⟩ := hp
      have hA := append_showsAtMost data h hfit hs
      have hW := (append_clause a s w data h hfit).1
      simp only [Spec.runScript]
      refine M.always_bind.mpr ⟨hA, fun r w' hres => ?_⟩
      obtain ⟨s', v, rfl, -, hr⟩ := wp_ok_of_result hW hres
      have hB' : ((a.step (.append data)).bytes.size / (a.step (.append data)).ps + 1) *
          ((a.step (.append data)).ps + 12) ≤ B := by
        show ((a.bytes ++ data).size / a.ps + 1) * (a.ps + 12) ≤ B
        rw [Array.size_append, div_add_of_mod hfit]
        exact hB
      exact ih (a := a.step (.append data)) hr hp' hB' (hA.result_ok hres)
    | size =>
      obtain ⟨v, he, -⟩ := size_clause a s w h
      simp only [Spec.runScript]
      rw [he, pure_bind]
      exact ih h hp hB hs
    | needsSync =>
      obtain ⟨v, he, -⟩ := needsSync_clause a s w h
      simp only [Spec.runScript]
      rw [he, pure_bind]
      exact ih h hp hB hs
    | read buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      have hA := read_showsAtMost buf off h hlo hhi hs
      have hW := (read_clause a s w buf off h (Or.inr ⟨hlo, hhi⟩)).1
      simp only [Spec.runScript]
      refine M.always_bind.mpr ⟨hA, fun r w' hres => ?_⟩
      obtain ⟨-, hr⟩ := wp_ok_of_result hW hres
      exact ih hr hp' hB (hA.result_ok hres)
    | tryRead buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      have hA := tryRead_showsAtMost buf off h hlo hhi hs
      have hW := (tryRead_clause a s w buf off h (Or.inr ⟨hlo, hhi⟩)).1
      simp only [Spec.runScript]
      refine M.always_bind.mpr ⟨hA, fun r w' hres => ?_⟩
      obtain ⟨-, hr, -, -⟩ := wp_ok_of_result hW hres
      exact ih hr hp' hB (hA.result_ok hres)
    | readAt off len =>
      obtain ⟨hl0, hlo, hhi, hp'⟩ := hp
      have hA := readAt_showsAtMost off len h hl0 hlo hhi hs
      have hW := (readAt_clause a s w off len h (Or.inr ⟨hlo, hhi⟩)).1
      simp only [Spec.runScript]
      refine M.always_bind.mpr ⟨hA, fun r w' hres => ?_⟩
      obtain ⟨-, hr⟩ := wp_ok_of_result hW hres
      exact ih hr hp' hB (hA.result_ok hres)
    | sync =>
      have hA := sync_showsAtMost h hB hs
      have hW := (sync_clause a s w h).1
      simp only [Spec.runScript]
      refine M.always_bind.mpr ⟨hA, fun r w' hres => ?_⟩
      have hs' := hA.result_ok hres
      have hr := wp_ok_of_result hW hres
      cases r with
      | Ok s' => exact ih (a := a.step .sync) hr.1 hp hB hs'
      | Err e => exact M.always_pure.mpr hs'
    | startSync =>
      have hA := startSync_showsAtMost h hB hs
      have hW := (startSync_clause a s w h).1
      simp only [Spec.runScript]
      refine M.always_bind.mpr ⟨hA, fun r w' hres => ?_⟩
      have hs' := hA.result_ok hres
      have hr := wp_ok_of_result hW hres
      cases r with
      | Ok x => exact ih (a := a) hr.1 hp hB hs'
      | Err e => exact M.always_pure.mpr hs'
    | waitForSync =>
      have hA := waitForSync_showsAtMost h hs
      have hW := (waitForSync_clause a s w h).1
      simp only [Spec.runScript]
      refine M.always_bind.mpr ⟨hA, fun r w' hres => ?_⟩
      have hs' := hA.result_ok hres
      have hr := wp_ok_of_result hW hres
      cases r with
      | Ok s' => exact ih (a := a) hr hp hB hs'
      | Err e => exact M.always_pure.mpr hs'

/-- The recovery calls of a run on the blob whose durable bytes are `c` keep every crash state
at most one page past `c`: `Recovery::open` never lengthens the blob, the scan only reads, and
`Recovery::truncate` writes at most the page after the whole pages it opened. Premises: those
of `recover_real`. -/
theorem recoverRun_showsAtMost
    {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w : World}
    {cap : Usize} {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (hf : Fresh nm c b size w) (hc : CacheOkC cr w) (hp : realOps.pageSize cr = pure p)
    (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    (Spec.recoverRun realOps b size cap cr buf o).Always
      (ShowsAtMost nm (c.size + (p.val.toNat + 12))) w := by
  have hOw := (open_clause nm c b size w cap cr p hf hc hp hcap hroom).1
  obtain ⟨hidle, hfresh, hwf, ⟨f, hh, hle, hn, hl, ht, hlog, rfl⟩, hsize⟩ := hf
  have hheld : Held b.id f nm w := ⟨hfresh, hwf, ⟨hh, hn, hl, ht, hle⟩⟩
  obtain ⟨x, hx⟩ := hc
  have hps := page_size_eq hp
  have hpos : 0 < psC cr := by
    rw [hps]
    exact Nat.pos_of_ne_zero fun h => p.ne (UInt16.toNat_inj.mp (by rw [h]; rfl))
  -- Recovery::open: never longer than the blob.
  have hO := PagedAlways.open_lenLe hidle hheld hlog size hsize cap cr cr.page_size.ne
    (nextMul_lt hpos (by show un cap + psC cr ≤ 2 ^ 64; rw [hps]; exact hcap)) (by omega) hx
  have hOA : (call (realOps.open b size cap cr)).Always
      (ShowsAtMost nm (f.durable.size + (p.val.toNat + 12))) w := by
    show (Writer_Recovering.«open».closure_0 b size cap cr).Always _ w
    refine hO.mono fun v hv d hd => ?_
    have := showsAtMost_of_safeAt hv d hd
    omega
  unfold Spec.recoverRun
  refine M.always_bind.mpr ⟨hOA, fun r w1 hres1 => ?_⟩
  have hs1 := hOA.result_ok hres1
  cases r with
  | Err e => exact M.always_pure.mpr hs1
  | Ok r =>
    have hR1 : RealOpened nm p.val.toNat f.durable r w1 := wp_ok_of_result hOw hres1
    -- The scan: reads only.
    obtain ⟨⟨g1, hi1, hnm1, -, -⟩, hid1, -, hfit1, -⟩ := hR1.1
    have hcp1 : cpOf r + 1 < 2 ^ 64 := by
      have h1 := PagedShrink.fits_cp hfit1
      have h2 : cpOf r + 1 ≤ (cpOf r + 1) * (psOf r + 12) := Nat.le_mul_of_pos_right _ (by omega)
      unfold fileMax dataOffset at h1
      omega
    have hS1 : SafeAt (FileIn r.blob.val.id g1.nm (LenLe (f.durable.size + (p.val.toNat + 12))))
        w1 := safeAt_of_rel hi1.held hi1.rel (cuts_le_of_showsAtMost hi1.held hi1.rel
          (by rw [hnm1]; exact hs1))
    have hSA : (call (realOps.scan r 0 buf o)).Always
        (ShowsAtMost nm (f.durable.size + (p.val.toNat + 12))) w1 := by
      show (Writer.recoverable_prefix_len.closure_0 r 0 buf o).Always _ w1
      refine (PagedScan.scan_unbounded_always_inv hi1 hid1 hcp1 0 buf o hS1).mono
        fun v hv => ?_
      rw [← hnm1]
      exact showsAtMost_of_safeAt hv
    have hSw := (scan_clause nm p.val.toNat f.durable r w1 buf o hR1).1
    refine M.always_bind.mpr ⟨hSA, fun n w2 hres2 => ?_⟩
    have hs2 := hSA.result_ok hres2
    obtain ⟨hR2, hk⟩ := wp_ok_of_result hSw hres2
    cases n with
    | Err e => exact M.always_pure.mpr hs2
    | Ok k =>
      -- Recovery::truncate: the page after the whole pages it opened ends past the blob by at
      -- most one page.
      obtain ⟨⟨g2, hi2, hnm2, hvis2, -⟩, -, hsm2, hft2, -⟩ := hR2.1
      have hcpv := PagedJournal.Inv.vis_size hi2
      have hvs : g2.f.visible.size ≤ f.durable.size := by
        rw [hvis2]
        exact PagedSession.openSafe_size_le (PagedOpen.openImage_safe _ _)
      have hps2 : psOf r = p.val.toNat := hR2.2
      have hcp2 : (cpOf r + 1) * (psOf r + 12) ≤ f.durable.size + (p.val.toNat + 12) := by
        rw [Nat.succ_mul, ← hps2]
        omega
      have hTA : (call (realOps.truncate r k)).Always
          (ShowsAtMost nm (f.durable.size + (p.val.toNat + 12))) w2 := by
        show (Writer_Recovering.truncate.closure_0 r k).Always _ w2
        refine (PagedAlways.truncate_lenLe PagedInv.blobDropSafe_close
          PagedAlways.blobDropAlways_close k hi2 hsm2 hft2
          (cuts_le_of_showsAtMost hi2.held hi2.rel (by rw [hnm2]; exact hs2)) hcp2).mono
          fun v hv => ?_
        rw [← hnm2]
        exact showsAtMost_of_safeAt hv
      have hTw := (truncate_clause nm p.val.toNat f.durable r w2 k hR2 (hk k rfl)).1
      refine M.always_bind.mpr ⟨hTA, fun t w3 hres3 => ?_⟩
      have hs3 := hTA.result_ok hres3
      cases t with
      | Err e => exact M.always_pure.mpr hs3
      | Ok r' =>
        have hT3 := wp_ok_of_result hTw hres3
        obtain ⟨s', he, -⟩ := into_clause _ r' w3 hT3
        simp only [he, pure_bind]
        exact M.always_pure.mpr hs3

/-- The whole pages of what recovery keeps of `c` fit in `c`: each takes `ps + 12` bytes. -/
theorem load_pages_le (ps : Nat) (c : Bytes) (hps : 0 < ps) :
    ((validData ps c).size / ps + 1) * (ps + 12) ≤ c.size + (ps + 12) := by
  rw [PagedSession.validData_size hps]
  have h1 := PagedSession.validLen_le ps c
  have h2 : validLen ps c / ps ≤ c.size / (ps + 12) :=
    Nat.div_le_of_le_mul (by rw [Nat.mul_comm]; exact h1)
  have h3 : validLen ps c / ps * (ps + 12) ≤ c.size :=
    Nat.le_trans (Nat.mul_le_mul_right _ h2) (Nat.div_mul_le_self _ _)
  rw [Nat.succ_mul]
  omega

/-- Every cache and every content that leaves room for a page: a world with a fresh handle on the
content whose weak counter stands at the place of the cache's id counter. -/
theorem cacheOk_exists_clause (nm : BlobName) (c : Bytes) (cr : cache.CacheRef)
    (p : core.num.nonzero.NonZero U16) (_hp : realOps.pageSize cr = pure p)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    ∃ w b size, Fresh nm c b size w ∧ CacheOkC cr w := by
  obtain ⟨m, vs, hid⟩ := PagedOpen.ex_counter nm c [] cr 0
  have hlt : c.size < 2 ^ 64 := by
    unfold fileMax dataOffset at hroom
    omega
  have hh := PagedOpen.exWorld_held nm c [] m vs
  exact ⟨PagedOpen.exWorld nm c [] m vs, ⟨0⟩, c.size.toUInt64,
    ⟨rfl, hh.fresh, hh.wf, ⟨PagedOpen.exFile nm c, hh.plain.handle, hh.plain.held,
      hh.plain.name, hh.plain.settled, hh.plain.committed, rfl, rfl⟩, Nat.mod_eq_of_lt hlt⟩,
      ⟨0, hid⟩⟩

/-- The whole pages recovery keeps of `c` are pages of `c`, each with its 12 bytes of checksum
records. -/
theorem load_pages_clause (ps : Nat) (c : Bytes) (hps : 0 < ps) :
    (validData ps c).size / ps * (ps + 12) ≤ c.size := by
  have h := load_pages_le ps c hps
  rw [Nat.add_mul, Nat.one_mul] at h
  omega

end room

/-! ## A run of the generated writer from an empty blob -/

section oneRun

open Commonware.Proofs.PagedOpen (exWorld exFile exWorld_held)

/-- The blob of the example. -/
def exName : BlobName := ⟨"p", #[1]⟩

/-- Page size 8. -/
def ps8 : core.num.nonzero.NonZero U16 := ⟨8, by decide⟩

/-- A page cache handle of page size 8 whose id counter is the atomic `a`, built from its
fields: the kernel cannot run the generated `CacheRef::new`, whose page table depends on the
uninterpreted hash group of the target. Its lock of the page table names cell 0,
which the example world does not hold: no call of the example takes that lock, or the run would
not return. -/
def exCache (a : Commonware.Sync.Atomic U64) : cache.CacheRef :=
  { page_size := ps8, next_id := a, cache := ⟨0⟩ }

/-- The read buffer size of the scan. -/
def exBuf : core.num.nonzero.NonZero Usize := ⟨1, by decide⟩

/-- The read options of the scan. -/
def exOpts : commonware_runtime.ReadOptions := default

/-- The world of the example before the id counter exists: one empty blob file, an idle
storage, an oracle that answers 0 forever (no injected failure, no crash). -/
def exW0 : World := exWorld exName #[] [] .empty []

/-- The world after `Atomic::new(0)` made the id counter of the cache. -/
def exW1 : World :=
  match (Commonware.Sync.Weak.new (0 : U64)).run 4 exW0 with
  | .ok _ w => w
  | _ => exW0

theorem exW1_run : (Commonware.Sync.Weak.new (0 : U64)).run 4 exW0 = .ok ⟨0⟩ exW1 := by
  rfl

theorem exW1_result : (Commonware.Sync.Weak.new (0 : U64)).result exW0 = .ok ⟨0⟩ exW1 := by
  rw [M.result_eq_run _ _ 4 (by rw [exW1_run]; exact fun h => nomatch h)]
  exact exW1_run

/-- `Atomic::new(0)` made a weak counter holding 0 at location 0, and changed only the weak
memory, the views and the oracle position. -/
theorem exW1_counter :
    exW1.WeakCounter 0 (0 : U64) ∧ World.WeakStep 0 exW0 exW1 := by
  have h := Commonware.Sync.Weak.wp_new_weakCounter (w := exW0) (0 : U64)
    (Q := ⟨fun a w => a = ⟨0⟩ → w.WeakCounter 0 (0 : U64) ∧ World.WeakStep 0 exW0 w, False,
      fun _ => False, False⟩) fun w' hc hs _ => ⟨hc, hs⟩
  unfold wp at h
  rw [exW1_result] at h
  exact h rfl

/-- The handle of the example blob is a fresh handle on its empty bytes in `exW1`. -/
theorem exW1_fresh : Fresh exName #[] ⟨0⟩ 0 exW1 := by
  obtain ⟨⟨m, vs, he⟩, -, -⟩ := exW1_counter.2
  have hh := exWorld_held exName #[] [] .empty []
  rw [he]
  exact ⟨rfl, ⟨hh.fresh.done, hh.fresh.pending⟩, hh.wf, ⟨exFile exName #[], hh.plain.handle,
    hh.plain.held, hh.plain.name, hh.plain.settled, hh.plain.committed, rfl, rfl⟩, rfl⟩

theorem exW1_cache : CacheOkC (exCache ⟨0⟩) exW1 := ⟨0, exW1_counter.1⟩

theorem ex_pageSize : realOps.pageSize (exCache ⟨0⟩) = pure ps8 := rfl

/-- Whether an outcome is a return of Ok. -/
def okOf {α : Type} (o : Outcome (RRes α)) : Bool :=
  match o with
  | .ok (.Ok _) _ => true
  | _ => false

/-- The recovery calls, `append [1, 2, 3]` and `sync` on the example blob, run by the kernel:
the run returns Ok. -/
theorem ex_run_ok :
    okOf ((Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      [.append #[1, 2, 3], .sync]).run 100 exW1) = true := by
  decide +kernel

theorem ex_result : ∃ s w', (Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
    [.append #[1, 2, 3], .sync]).result exW1 = .ok (.Ok s) w' := by
  have h := ex_run_ok
  revert h
  cases hr : (Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
    [.append #[1, 2, 3], .sync]).run 100 exW1 with
  | ok r w' =>
    cases r with
    | Ok s =>
      intro _
      exact ⟨s, w', by rw [M.result_eq_run _ _ 100 (by rw [hr]; exact fun h => nomatch h), hr]⟩
    | Err e => intro h; exact absurd h (by simp [okOf])
  | panic => intro h; exact absurd h (by simp [okOf])
  | ub => intro h; exact absurd h (by simp [okOf])
  | crash w' => intro h; exact absurd h (by simp [okOf])
  | div => intro h; exact absurd h (by simp [okOf])

/-- The empty blob recovers no byte. -/
theorem ex_load : PagedSession.validData 8 #[] = #[] := by
  decide +kernel

/-- A run that the kernel found to return Ok within the fuel gives its result. -/
theorem result_of_okOf {m : M (RRes (Writer Blob Append))} {w : World}
    (h : okOf (m.run 100 w) = true) : ∃ s w', m.result w = .ok (.Ok s) w' := by
  revert h
  cases hr : m.run 100 w with
  | ok r w' =>
    cases r with
    | Ok s =>
      intro _
      exact ⟨s, w', by rw [M.result_eq_run _ _ 100 (by rw [hr]; exact fun h => nomatch h), hr]⟩
    | Err e => intro h; exact absurd h (by simp [okOf])
  | panic => intro h; exact absurd h (by simp [okOf])
  | ub => intro h; exact absurd h (by simp [okOf])
  | crash w' => intro h; exact absurd h (by simp [okOf])
  | div => intro h; exact absurd h (by simp [okOf])

/-- A script whose bytes a sync that `start_sync` started and `wait_for_sync` awaited makes
durable. -/
def pipeScript : List Call := [.append #[1, 2, 3], .startSync, .waitForSync]

/-- The recovery calls and `pipeScript` on the example blob, run by the kernel: Ok. -/
theorem exPipe_run_ok :
    okOf ((Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts pipeScript).run 100
      exW1) = true := by
  decide +kernel

end oneRun

end Commonware.Proofs.Interface.Paged.Real
