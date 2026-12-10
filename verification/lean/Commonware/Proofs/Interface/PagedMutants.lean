import Commonware.Proofs.Interface.PagedReal
import Commonware.Proofs.PagedWriterOpenExamples
import Commonware.Proofs.Interface.StatementGuard

/-!
# The paged interface clauses can fail: mutated implementations

Each theorem here takes one clause of `realSpec` (`Interface/PagedReal.lean`) and shows it false
when a mutated function stands in for the generated one, at every handle where the clause
applies and the mutant's output differs from the documented one. A clause that held for the
mutant too would say nothing about the code it is stated for.

```text
 mutant      in place of                    what it does                  clause it breaks
 appendBad   Writer::append                 returns Ok and the old        append_spec and
                                            length, drops the data        appendSealed_spec, at
                                                                          a nonempty append
 sizeBad     Writer::size                   returns 0                     size_spec, at nonempty
                                                                          bytes
 readBad     Writer::read_into              hands the buffer back         read_spec, where the
                                            unchanged                     buffer differs
 readAtBad   Writer::read_at                returns Ok and an empty       readAt_spec, at a
                                            buffer list                   nonempty range
 tryReadBad  Writer::try_read_sync_into     answers true and hands the    tryRead_spec, where
                                            buffer back unchanged         the buffer differs
 syncBad     Writer::sync                   returns Ok, writes nothing    sync_spec and script,
                                                                          at bytes not durable
 tryAppendBad Writer::try_append            returns the old length,       tryAppend_spec, at a
                                            drops the data                nonempty append
 needsSyncBad Writer::needs_sync            answers that no sync is       needsSync_spec, at
                                            needed                        bytes not durable
 scanBad     recoverable_prefix_len         returns Ok 0                  scan_spec, at nonempty
                                                                          recovered bytes
 trySnapshotBad
             Writer::try_snapshot           returns None                  trySnapshot_spec, at
                                                                          every handle
 snapshotBad
             Writer::snapshot               returns Err                   snapshot_spec, at
                                                                          every handle
 sealBad     Writer::seal                   returns Ok, a handle of no    seal_spec, at nonempty
                                            bytes                         bytes
 sealedSizeBad
             Sealed::size                   returns 0                     sealedSize_spec, at
                                                                          nonempty bytes
 sealedReadBad
             Sealed::read_into              hands the buffer back         sealedRead_spec, where
                                            unchanged                     the buffer differs
 sealedTryReadBad
             Sealed::try_read_sync_into     answers true and hands the    sealedTryRead_spec,
                                            buffer back unchanged         where it differs
 sealedReadAtBad
             Sealed::read_at                returns Ok and an empty       sealedReadAt_spec, at
                                            buffer list                   a nonempty range
 sealedReplayErr
             Sealed::replay                 returns Err OffsetOverflow    sealedReplay_spec, where
                                                                          the pages fit u64
 replaySeekStay
             Replay::seek_to                returns Ok, the replay as it  replaySeek_spec, a seek
                                            was (not exhausted at the     to the end of no bytes
                                            end)
 replayEnsureNoFill
             Replay::ensure                 returns Ok(true), buffers     replayEnsure_spec, when
                                            nothing                       nothing is buffered
 replayBlobSizeBad, replayIsExhaustedBad, replayRemainingBad, replayChunkBad,
 replayAdvanceDone
             Replay::blob_size, is_exhausted, Buf::remaining, Buf::chunk, Buf::advance: 1, true,
             1, the byte 0, marks it exhausted: their clauses, at a replay of no bytes, not
             exhausted, nothing buffered
 readFailsPast, tryReadFailsPast, readAtFailsPast, sealedReadFailsPast,
 sealedTryReadFailsPast, sealedReadAtFailsPast
             read_into, try_read_sync_into and read_at of the writer and of a sealed handle:
             fail every read that starts past the end of the bytes, also one of no byte: their
             clauses, at an offset past the end (a sealed handle of no bytes, offset 1)
```

The refutations use the clauses of `realSpec` (`size_spec`, `rep_safe`), not the definition of
its `Rep`. They are stated at every handle that stands for a view: the premises of the
recovery calls that produce such handles are satisfiable (`recover_premises`), and no Ok run of
the generated recovery is computed here.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.PagedOpen (exWorld exFile exWorld_held ex_counter)

theorem pure_inj {α : Type} {x y : α} (h : (pure x : M α) = pure y) : x = y := by
  have := congrArg (fun m => M.result m World.init) h
  simpa using this

/-! ## The premises of recovery hold together -/

/-- The premises of `Spec.recover` hold together under an instance at the generated functions:
for any blob name, durable bytes `c` and cache, the cache has a page size `p`, and when `c`
leaves room for a page some world has a fresh handle on `c` and a cache the instance accepts
(`cacheOk_exists`). -/
theorem recover_premises
    : ∃ sp : Spec realOps, ∀ (nm : BlobName) (c : Bytes)
    (cr : cache.CacheRef), ∃ p : core.num.nonzero.NonZero U16, realOps.pageSize cr = pure p ∧
      (c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax →
        ∃ w b size, Fresh nm c b size w ∧ sp.CacheOk cr w ∧
          (0 : Usize).val.toNat + p.val.toNat ≤ 2 ^ 64) := by
  refine ⟨realSpec, fun nm c cr => ⟨cr.page_size, rfl, fun hroom => ?_⟩⟩
  obtain ⟨w, b, size, hf, hc⟩ := realSpec.cacheOk_exists nm c cr _ rfl hroom
  refine ⟨w, b, size, hf, hc, ?_⟩
  have := cr.page_size.val.toNat_lt
  show 0 + _ ≤ _
  omega

/-! ## The mutants -/

/-- Writer::append mutated: it returns Ok and the old length, and drops the data. -/
def appendBad (s : Writer Blob Append) (_data : Array U8) :
    M (Future (RRes (Writer Blob Append × U64))) :=
  Writer.size s >>= fun v => pure (pure (.Ok (s, v)))

/-- The append clause rejects `appendBad` at every handle and nonempty append in scope. -/
theorem appendBad_breaks_append
    {a : View} {s : Writer Blob Append} {w : World}
    {data : Array U8} (h : realSpec.Rep a s w) (_hd : a.bytes.size % a.ps + data.size < a.ps)
    (hne : data.size ≠ 0) :
    ¬ wpv (SafeAt (Keeps realSpec.load a.name a.ps a.synced)) (call (appendBad s data))
      { ok := fun r w' => ∃ s' v, r = .Ok (s', v) ∧ v.toNat = a.bytes.size ∧
          realSpec.Rep (a.step (.append data)) s' w' } w := by
  intro hw
  obtain ⟨v, hv, hvn⟩ := realSpec.size_spec a s w h
  have hp : call (appendBad s data) = pure (.Ok (s, v)) := by
    unfold call appendBad
    rw [show Writer.size s = pure v from hv]
    rfl
  rw [hp, wpv_pure] at hw
  obtain ⟨⟨s', v', he, -, hr⟩, -⟩ := hw
  cases he
  obtain ⟨v2, hv2, hv2n⟩ := realSpec.size_spec _ s w hr
  have h12 : v = v2 := pure_inj (hv.symm.trans hv2)
  subst h12
  simp only [View.step, Array.size_append] at hv2n
  omega

/-- The clause of an append next to a sealed handle rejects `appendBad` at every writer and
handle held apart and every nonempty append in scope: the writer it returns does not stand for
the bytes with the data. -/
theorem appendBad_breaks_appendSealed
    {a : View} {s : Writer Blob Append} {v : SealedView}
    {x : sealed.Sealed Blob} {w : World} {data : Array U8} (h : realSpec.Both a s v x w)
    (hd : a.bytes.size % a.ps + data.size < a.ps) (hne : data.size ≠ 0) :
    ¬ wpv (SafeAt (Keeps realSpec.load a.name a.ps a.synced)) (call (appendBad s data))
      { ok := fun r w' => ∃ s' n, r = .Ok (s', n) ∧ n.toNat = a.bytes.size ∧
          realSpec.Both (a.step (.append data)) s' v x w' } w := fun hw =>
  appendBad_breaks_append (realSpec.both_rep a s v x w h).1 hd hne
    (wpv_mono hw (fun _ _ ⟨s', n, he, hn, hb⟩ => ⟨s', n, he, hn,
      (realSpec.both_rep _ _ _ _ _ hb).1⟩) id (fun _ h => h) id (fun _ h => h))

/-- Writer::size mutated: it returns 0. -/
def sizeBad (_s : Writer Blob Append) : M U64 := pure 0

/-- The size clause rejects `sizeBad` at every handle with nonempty bytes. -/
theorem sizeBad_breaks_size
    {a : View} {s : Writer Blob Append} {w : World}
    (_h : realSpec.Rep a s w) (hne : a.bytes.size ≠ 0) :
    ¬ ∃ v, sizeBad s = pure v ∧ v.toNat = a.bytes.size := by
  rintro ⟨v, he, hv⟩
  have h0 : (0 : U64) = v := pure_inj he
  subst h0
  exact hne hv.symm

/-- Writer::read_into mutated: it hands the buffer back unchanged. -/
def readBad (_s : Writer Blob Append) (buf : Array U8) (_off : U64) :
    M (Future (RRes Unit × Array U8)) :=
  pure (pure (.Ok (), buf))

/-- The read clause rejects `readBad` at every handle and range in scope whose bytes differ from
the buffer passed in. -/
theorem readBad_breaks_read
    {a : View} {s : Writer Blob Append} {w : World} {buf : Array U8}
    {off : U64} (_h : realSpec.Rep a s w) (_hlo : a.bytes.size / a.ps * a.ps ≤ off.toNat)
    (_hhi : off.toNat + buf.size ≤ a.bytes.size)
    (hne : a.bytes.extract off.toNat (off.toNat + buf.size) ≠ buf) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (call (readBad s buf off))
      { ok := fun r w' => r = (.Ok (), a.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          realSpec.Rep a s w' } w := by
  intro hw
  rw [show call (readBad s buf off) = pure (.Ok (), buf) from rfl, wpv_pure] at hw
  obtain ⟨⟨he, -⟩, -⟩ := hw
  exact hne (congrArg Prod.snd he).symm

/-- Writer::try_read_sync_into mutated: it answers true and hands the buffer back unchanged. -/
def tryReadBad (_s : Writer Blob Append) (buf : Array U8) (_off : U64) : M (Bool × Array U8) :=
  pure (true, buf)

/-- The try_read_sync_into clause rejects `tryReadBad` at every handle and range in scope whose
bytes differ from the buffer passed in. -/
theorem tryReadBad_breaks_tryRead
    {a : View} {s : Writer Blob Append} {w : World}
    {buf : Array U8} {off : U64} (_h : realSpec.Rep a s w)
    (_hlo : a.bytes.size / a.ps * a.ps ≤ off.toNat) (_hhi : off.toNat + buf.size ≤ a.bytes.size)
    (hne : a.bytes.extract off.toNat (off.toNat + buf.size) ≠ buf) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (tryReadBad s buf off)
      { ok := fun r w' => r = (true, a.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          realSpec.Rep a s w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  intro hw
  rw [show tryReadBad s buf off = pure (true, buf) from rfl, wpv_pure] at hw
  obtain ⟨⟨he, -⟩, -⟩ := hw
  exact hne (congrArg Prod.snd he).symm

/-- `Writer::read_at` mutated: it returns Ok and an empty buffer list. -/
def readAtBad (_s : Writer Blob Append) (_off : U64) (_len : Usize) :
    M (Future (RRes commonware_runtime.iobuf.bufs.IoBufs)) :=
  pure (do
    let d ← core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)
    pure (.Ok d))

/-- The read_at clause rejects `readAtBad` at every handle and nonempty range in scope: the
buffer list it returns holds no byte (`Buf.default_holds`), and a list holds one byte string in a
world (`Buf.holds_unique`). -/
theorem readAtBad_breaks_readAt
    {a : View} {s : Writer Blob Append} {w : World} {off : U64}
    {len : Usize} (_h : realSpec.Rep a s w) (hl : 0 < len.val.toNat)
    (_hlo : a.bytes.size / a.ps * a.ps ≤ off.toNat)
    (hhi : off.toNat + len.val.toNat ≤ a.bytes.size) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (call (readAtBad s off len))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (a.bytes.extract off.toNat (off.toNat + len.val.toNat)) w') ∧
          realSpec.Rep a s w' } w := by
  intro hw
  have hd := Buf.default_holds (Commonware.Buf.bufs_nil w)
  have h1 := hw.1
  rw [show call (readAtBad s off len) = (do
      let d ← core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)
      pure (.Ok d)) from rfl, wp_bind] at h1
  have h2 := Commonware.Buf.wp_and hd h1
  unfold wp at h2
  cases hr : (core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)).result w
  with
  | ok d w' =>
    rw [hr] at h2
    simp only [Post.holds, Post.bind_ok, wp_pure] at h2
    obtain ⟨⟨-, h0⟩, ⟨bs, he, hx⟩, -⟩ := h2
    cases he
    have hs := congrArg Array.size (Buf.holds_unique h0 hx)
    simp only [Array.size_empty, Array.size_extract] at hs
    omega
  | _ => rw [hr] at h2; simp [Post.holds] at h2

/-- Writer::sync mutated: it returns Ok and writes nothing. -/
def syncBad (s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) :=
  pure (pure (.Ok s))

/-- The sync clause rejects `syncBad` at every handle whose bytes some crash state does not
recover. -/
theorem syncBad_breaks_sync
    {a : View} {s : Writer Blob Append} {w : World}
    (_h : realSpec.Rep a s w) (hu : ¬ CrashSafe (Keeps realSpec.load a.name a.ps a.bytes) w) :
    ¬ wpv (SafeAt (Keeps realSpec.load a.name a.ps a.synced)) (call (syncBad s))
      (resultPost (fun s' w' => realSpec.Rep (a.step .sync) s' w' ∧
          realOps.needsSync s' = pure false)
        (Keeps realSpec.load a.name a.ps a.synced)) w := by
  intro hw
  rw [show call (syncBad s) = pure (.Ok s) from rfl, wpv_pure] at hw
  obtain ⟨⟨hr, -⟩, -⟩ := hw
  exact hu (realSpec.rep_safe _ s w hr).2.2.2

/-- The public functions of the generated writer with `syncBad` in place of `Writer::sync`. -/
noncomputable def badOps : Ops := { realOps with sync := syncBad }

/-- The script theorem is false for `badOps`: the script `[sync]` on a handle whose bytes some
crash state does not recover. -/
theorem syncBad_breaks_script
    {a : View} {s : Writer Blob Append} {w : World}
    (_h : realSpec.Rep a s w) (hu : ¬ CrashSafe (Keeps realSpec.load a.name a.ps a.bytes) w) :
    ¬ wpv (realSpec.ScriptCrash a [.sync]) (Spec.runScript badOps [.sync] s)
      (realSpec.scriptPost a [.sync]) w := by
  intro hw
  rw [show Spec.runScript badOps [.sync] s = pure (.Ok s) from rfl, wpv_pure] at hw
  obtain ⟨hr, -⟩ := hw
  exact hu (realSpec.rep_safe _ s w hr).2.2.2

/-- Writer::try_append mutated: it returns the old length and drops the data. -/
def tryAppendBad (s : Writer Blob Append) (_data : Array U8) :
    M (Option U64 × Writer Blob Append) :=
  Writer.size s >>= fun v => pure (some v, s)

/-- The try_append clause rejects `tryAppendBad` at every handle and nonempty append in scope. -/
theorem tryAppendBad_breaks_tryAppend
    {a : View} {s : Writer Blob Append} {w : World}
    {data : Array U8} (h : realSpec.Rep a s w) (_hd : a.bytes.size % a.ps + data.size < a.ps)
    (hne : data.size ≠ 0) :
    ¬ wpv (SafeAt (Keeps realSpec.load a.name a.ps a.synced)) (tryAppendBad s data)
      { ok := fun r w' => (∃ v : U64, r.1 = some v ∧ v.toNat = a.bytes.size ∧
            realSpec.Rep { a with bytes := a.bytes ++ data } r.2 w') ∧ w'.disk = w.disk ∧
          w'.pending = w.pending } w := by
  intro hw
  obtain ⟨v, hv, hvn⟩ := realSpec.size_spec a s w h
  have hp : tryAppendBad s data = pure (some v, s) := by
    unfold tryAppendBad
    rw [show Writer.size s = pure v from hv]
    rfl
  rw [hp, wpv_pure] at hw
  obtain ⟨⟨⟨-, -, -, hr⟩, -, -⟩, -⟩ := hw
  obtain ⟨v2, hv2, hv2n⟩ := realSpec.size_spec _ s w hr
  have h12 : v = v2 := pure_inj (hv.symm.trans hv2)
  subst h12
  simp only [Array.size_append] at hv2n
  omega

/-- Writer::needs_sync mutated: it always answers that no sync is needed. -/
def needsSyncBad (_s : Writer Blob Append) : M Bool := pure false

/-- The needs_sync clause rejects `needsSyncBad` at every handle whose bytes some crash state does
not recover. -/
theorem needsSyncBad_breaks_needsSync
    {a : View} {s : Writer Blob Append} {w : World}
    (_h : realSpec.Rep a s w) (hu : ¬ CrashSafe (Keeps realSpec.load a.name a.ps a.bytes) w) :
    ¬ ∃ b, needsSyncBad s = pure b ∧
      (b = false → realSpec.Rep { a with synced := a.bytes } s w) := by
  rintro ⟨b, he, hb⟩
  have h0 : false = b := pure_inj he
  exact hu (realSpec.rep_safe _ s w (hb h0.symm)).2.2.2

/-- `recoverable_prefix_len` mutated: it returns Ok 0. -/
def scanBad (_r : Writer Blob Recovering) (_proven : U64) (_buf : core.num.nonzero.NonZero Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes U64)) :=
  pure (pure (.Ok 0))

/-- The scan clause rejects `scanBad` at every opened handle whose recovered bytes are not
empty. -/
theorem scanBad_breaks_scan
    {nm : BlobName} {ps : Nat} {c : Bytes} {r : Writer Blob Recovering}
    {w : World} {buf : core.num.nonzero.NonZero Usize} {o : commonware_runtime.ReadOptions}
    (_h : realSpec.Opened nm ps c r w) (hne : (realSpec.load ps c).size ≠ 0) :
    ¬ wpv (SafeAt (Keeps realSpec.load nm ps (realSpec.load ps c))) (call (scanBad r 0 buf o))
      { ok := fun n w' => realSpec.Opened nm ps c r w' ∧
          ∀ k, n = .Ok k → k.toNat = (realSpec.load ps c).size
        crash := CrashSafe (Keeps realSpec.load nm ps (realSpec.load ps c)) } w := by
  intro hw
  rw [show call (scanBad r 0 buf o) = pure (.Ok 0) from rfl, wpv_pure] at hw
  have h0 := hw.1.2 0 rfl
  exact hne h0.symm

/-! ## The bytes of a returned buffer through private code: refused

Each statement below names the bytes of the buffer list `Writer::read_at` returns through the
buffer's representation instead of its public functions (`Buf.Holds`), one way each. They are
tests: the guard refuses each (`#interface_statements_refused` below). -/

open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs in
/-- Through the vocabulary of the buffer laws, `Buf.view` and `Buf.Bufs`. -/
theorem readAtViaView (s : Writer Blob Append) (off : U64) (len : Usize) (w : World) (x : Bytes)
    (h : wp (call (realOps.readAt s off len))
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧ Commonware.Buf.Bufs w' [.bufs bs] ∧
          Commonware.Buf.view w' (.bufs bs) = some x } w) :
    wp (call (realOps.readAt s off len))
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧ Commonware.Buf.Bufs w' [.bufs bs] ∧
          Commonware.Buf.view w' (.bufs bs) = some x } w := h

open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs in
/-- Through the chunks of the list, a function of the proof layer over a private field. -/
theorem readAtViaChunks (bs : IoBufs) (c : IoBuf) (h : Commonware.LawProof.chunkBufs bs = [c]) :
    Commonware.LawProof.chunkBufs bs = [c] := h

open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs in
/-- Through a match on the private enum of the list. -/
theorem readAtViaMatch (bs : IoBufs) (w : World) (x : Bytes)
    (h : (match bs.inner with
      | .Single c => Buf.HoldsBuf c x w
      | _ => False)) :
    (match bs.inner with
      | .Single c => Buf.HoldsBuf c x w
      | _ => False) := h

open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs in
/-- Through the fields of the only chunk: its pointer and length. -/
theorem readAtViaFields (c : IoBuf) (x : Bytes) (w : World)
    (h : wp (Commonware.Raw.fromRawParts c.ptr c.len.val.toNat) { ok := fun r _ => r = x } w) :
    wp (Commonware.Raw.fromRawParts c.ptr c.len.val.toNat) { ok := fun r _ => r = x } w := h

open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs in
/-- Through a generated function outside the public API (`IoBufs::iter` is pub(crate)). -/
theorem readAtViaIter (bs : IoBufs) (w : World)
    (h : wp (IoBufs.iter bs) { ok := fun _ _ => True } w) :
    wp (IoBufs.iter bs) { ok := fun _ _ => True } w := h

/-! ## Mutants of the sealed handle -/

/-- `Writer::try_snapshot` mutated: it returns `None`. -/
def trySnapshotBad (_s : Writer Blob Append) : M (Option (sealed.Sealed Blob)) := pure none

/-- The try_snapshot clause rejects `trySnapshotBad` at every handle. -/
theorem trySnapshotBad_breaks_trySnapshot
    {a : View} {s : Writer Blob Append} {w : World}
    (_h : realSpec.Rep a s w) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (trySnapshotBad s)
      { ok := fun r w' => (∃ x, r = some x ∧ realSpec.Both a s ⟨a.ps, a.bytes⟩ x w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending
        crash := CrashSafe (Keeps realSpec.load a.name a.ps a.synced) } w := by
  intro hw
  rw [show trySnapshotBad s = pure none from rfl, wpv_pure] at hw
  obtain ⟨⟨⟨x, hx, -⟩, -⟩, -⟩ := hw
  cases hx

/-- `Writer::snapshot` mutated: it returns an error. -/
def snapshotBad (_s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × sealed.Sealed Blob))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- The snapshot clause rejects `snapshotBad` at every handle. -/
theorem snapshotBad_breaks_snapshot
    {a : View} {s : Writer Blob Append} {w : World}
    (_h : realSpec.Rep a s w) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (call (snapshotBad s))
      { ok := fun r w' => (∃ s' x, r = .Ok (s', x) ∧ realSpec.Both a s' ⟨a.ps, a.bytes⟩ x w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending
        crash := CrashSafe (Keeps realSpec.load a.name a.ps a.synced) } w := by
  intro hw
  rw [show call (snapshotBad s) = pure (.Err .BlobInsufficientLength) from rfl, wpv_pure] at hw
  obtain ⟨⟨⟨s', x, hx, -⟩, -⟩, -⟩ := hw
  cases hx

/-- The handle `Writer::seal` mutated returns: size 0 over the writer's blob, no partial page. -/
def sealBadVal (s : Writer Blob Append) :
    sealed.Sealed Blob × commonware_runtime.utils.handle.Handle Unit :=
  (⟨⟨⟨s.blob, 0, none, s.cache_ref, s.id⟩, ⟨0⟩⟩⟩,
    ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩)

/-- `Writer::seal` mutated: it returns Ok with a handle of no bytes and a ready sync handle. -/
def sealBad (s : Writer Blob Append) :
    M (Future (RRes (sealed.Sealed Blob × commonware_runtime.utils.handle.Handle Unit))) :=
  pure (pure (.Ok (sealBadVal s)))

/-- The seal clause rejects `sealBad` at every handle with nonempty bytes: the handle it
returns has size 0 (`sealedSize_spec`). -/
theorem sealBad_breaks_seal
    {a : View} {s : Writer Blob Append} {w : World}
    (_h : realSpec.Rep a s w) (hne : a.bytes.size ≠ 0) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (call (sealBad s))
      (resultPost (fun r w' => realSpec.SRep ⟨a.ps, a.bytes⟩ r.1 w')
        (Keeps realSpec.load a.name a.ps a.synced)) w := by
  intro hw
  rw [show call (sealBad s) = pure (.Ok (sealBadVal s)) from rfl, wpv_pure] at hw
  obtain ⟨hr, -⟩ := hw
  obtain ⟨n, he, hn⟩ := realSpec.sealedSize_spec _ _ w hr
  have h0 : (0 : U64) = n := pure_inj ((PagedSnapshot.sealed_size_eq _).symm.trans he)
  subst h0
  exact hne hn.symm

/-- `Sealed::size` mutated: it returns 0. -/
def sealedSizeBad (_x : sealed.Sealed Blob) : M U64 := pure 0

/-- The sealed size clause rejects `sealedSizeBad` at every handle with nonempty bytes. -/
theorem sealedSizeBad_breaks_sealedSize
    {v : SealedView} {x : sealed.Sealed Blob} {w : World}
    (_h : realSpec.SRep v x w) (hne : v.bytes.size ≠ 0) :
    ¬ ∃ n, sealedSizeBad x = pure n ∧ n.toNat = v.bytes.size := by
  rintro ⟨n, he, hn⟩
  have h0 : (0 : U64) = n := pure_inj he
  subst h0
  exact hne hn.symm

/-- `Sealed::read_into` mutated: it hands the buffer back unchanged. -/
def sealedReadBad (_x : sealed.Sealed Blob) (buf : Array U8) (_off : U64) :
    M (Future (RRes Unit × Array U8)) :=
  pure (pure (.Ok (), buf))

/-- The sealed read clause rejects `sealedReadBad` at every handle and range whose bytes differ
from the buffer passed in. -/
theorem sealedReadBad_breaks_sealedRead
    {v : SealedView} {x : sealed.Sealed Blob} {w : World}
    {buf : Array U8} {off : U64} {I : Disk → Prop} (_h : realSpec.SRep v x w)
    (hne : v.bytes.extract off.toNat (off.toNat + buf.size) ≠ buf) :
    ¬ wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (sealedReadBad x buf off))
      { ok := fun r w' => r = (.Ok (), v.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          realSpec.SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  intro hw
  rw [show call (sealedReadBad x buf off) = pure (.Ok (), buf) from rfl, wpv_pure] at hw
  obtain ⟨⟨he, -⟩, -⟩ := hw
  exact hne (congrArg Prod.snd he).symm

/-- `Sealed::try_read_sync_into` mutated: it answers true and hands the buffer back unchanged. -/
def sealedTryReadBad (_x : sealed.Sealed Blob) (buf : Array U8) (_off : U64) :
    M (Bool × Array U8) :=
  pure (true, buf)

/-- The sealed try_read_sync_into clause rejects `sealedTryReadBad` at every handle and range
whose bytes differ from the buffer passed in. -/
theorem sealedTryReadBad_breaks_sealedTryRead
    {v : SealedView} {x : sealed.Sealed Blob}
    {w : World} {buf : Array U8} {off : U64} {I : Disk → Prop} (_h : realSpec.SRep v x w)
    (hne : v.bytes.extract off.toNat (off.toNat + buf.size) ≠ buf) :
    ¬ wpv (fun u => u.disk.WellFormed → CrashSafe I u) (sealedTryReadBad x buf off)
      { ok := fun r w' => r = (true, v.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          realSpec.SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  intro hw
  rw [show sealedTryReadBad x buf off = pure (true, buf) from rfl, wpv_pure] at hw
  obtain ⟨⟨he, -⟩, -⟩ := hw
  exact hne (congrArg Prod.snd he).symm

/-- `Sealed::read_at` mutated: it returns Ok and an empty buffer list. -/
def sealedReadAtBad (_x : sealed.Sealed Blob) (_off : U64) (_len : Usize) :
    M (Future (RRes commonware_runtime.iobuf.bufs.IoBufs)) :=
  pure (do
    let d ← core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)
    pure (.Ok d))

/-- The sealed read_at clause rejects `sealedReadAtBad` at every handle and nonempty range in
scope: the buffer list it returns holds no byte. -/
theorem sealedReadAtBad_breaks_sealedReadAt
    {v : SealedView} {x : sealed.Sealed Blob}
    {w : World} {off : U64} {len : Usize} {I : Disk → Prop} (_h : realSpec.SRep v x w)
    (hl : 0 < len.val.toNat) (hhi : off.toNat + len.val.toNat ≤ v.bytes.size) :
    ¬ wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (sealedReadAtBad x off len))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (v.bytes.extract off.toNat (off.toNat + len.val.toNat)) w') ∧
          realSpec.SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  intro hw
  have hd := Buf.default_holds (Commonware.Buf.bufs_nil w)
  have h1 := hw.1
  rw [show call (sealedReadAtBad x off len) = (do
      let d ← core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)
      pure (.Ok d)) from rfl, wp_bind] at h1
  have h2 := Commonware.Buf.wp_and hd h1
  unfold wp at h2
  cases hr : (core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)).result w
  with
  | ok d w' =>
    rw [hr] at h2
    simp only [Post.holds, Post.bind_ok, wp_pure] at h2
    obtain ⟨⟨-, h0⟩, ⟨bs, he, hx⟩, -⟩ := h2
    cases he
    have hs := congrArg Array.size (Buf.holds_unique h0 hx)
    simp only [Array.size_empty, Array.size_extract] at hs
    omega
  | _ => rw [hr] at h2; simp [Post.holds] at h2

/-- The clause of a read past the bytes rejects `sealedReadAtBad`, which returns Ok there, at every
handle: it reads no state. -/
theorem sealedReadAtBad_breaks_sealedReadAtPast {x : sealed.Sealed Blob} {w : World} {off : U64}
    {len : Usize} :
    ¬ wp (call (sealedReadAtBad x off len))
      { ok := fun r w' => w' = w ∧ r = .Err (if off.toNat + len.val.toNat < 2 ^ 64 then
          .BlobInsufficientLength else .OffsetOverflow) } w := by
  intro h1
  rw [show call (sealedReadAtBad x off len) = (do
      let d ← core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)
      pure (.Ok d)) from rfl, wp_bind] at h1
  unfold wp at h1
  cases hr : (core.default.Default.default (Self := commonware_runtime.iobuf.bufs.IoBufs)).result w
  with
  | ok d w' =>
    rw [hr] at h1
    simp only [Post.holds, Post.bind_ok, wp_pure] at h1
    obtain ⟨-, he⟩ := h1
    cases he
  | _ => rw [hr] at h1; simp [Post.holds] at h1

/-! ## Writers that do less than the docs say: no instance of the interface

Each wrong writer below returns what a caller expects and does less than the documentation of
`Writer` says. The theorems show that no instance of `Spec` exists at operations equal to those
where it replaces the generated function, among the instances that accept the page cache of the example
world (`exCache` in `exW1`, built from its fields like the cache `CacheRef::new` makes: an
instance that accepts no cache meets every clause vacuously). Each refutation runs, in the
kernel, the generated recovery of the example's empty blob and the calls of a scenario, and
applies the clauses of the instance to that run.

```text
 wrong writer           in place of               scenario after recovery     clause it fails
 tryAppendAlwaysNone    Writer::try_append        try_append [1, 2, 3]        tryAppend_spec
 needsSyncAlwaysTrue    Writer::needs_sync        append, sync, needs_sync    sync_spec
 startSyncNoop          Writer::start_sync        append, start_sync,         waitStarted_spec
                                                  wait_for_sync, a crash
 waitForSyncNoop        Writer::wait_for_sync     the same                    waitStarted_spec
 tryAppendHalf          Writer::try_append        append [1], try_append [2]  tryAppend_spec
 startSyncForget        Writer::start_sync        as startSyncNoop            waitStarted_spec
 syncLeavesDirty        Writer::sync              as needsSyncAlwaysTrue      sync_spec
 waitForSyncForget      Writer::wait_for_sync     append, sync,               open_prefix_then_open
                                                  wait_for_sync: it empties   (the script
                                                  the blob and fails          statement does not)
```

The first four are the witnesses of the tenth audit (a start_sync that drops its `Handle`, a
wait_for_sync that waits for nothing, a try_append that never appends, a needs_sync that always
answers yes): each met the clauses before `Started`, `waitStarted_spec`, the Some of
`tryAppend_spec` and the needs_sync part of `sync_spec`. The wrong writers that fail on a healthy
run are refuted by the liveness clauses, last in this section.
-/

section noInstance

open Commonware.Proofs.Metadata.Real (bytesAt)
open commonware_runtime.utils.buffer (SyncState)

variable {ops : Ops}

/-- `Writer::try_append` that never appends. -/
def tryAppendAlwaysNone (s : Writer Blob Append) (_data : Array U8) :
    M (Option U64 × Writer Blob Append) :=
  pure (none, s)

/-- `Writer::try_append` that appends only to an empty writer. -/
def tryAppendHalf (s : Writer Blob Append) (data : Array U8) :
    M (Option U64 × Writer Blob Append) := do
  let n ← Writer.size s
  if n = 0 then Writer.try_append s data else pure (none, s)

/-- `Writer::needs_sync` that always answers yes. -/
def needsSyncAlwaysTrue (_s : Writer Blob Append) : M Bool := pure true

/-- `Writer::start_sync` that flushes nothing, starts nothing and returns a ready handle. -/
def startSyncNoop (s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit))) :=
  pure (pure (.Ok (s, ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩)))

/-- `Writer::start_sync` that starts the sync and then forgets it: the writer it returns is
`Clean`, so a later wait_for_sync waits for nothing. -/
def startSyncForget (s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit))) := do
  let r ← call (Writer.start_sync s)
  pure (pure (match r with
    | .Ok x => .Ok (x.1.withSyncState .Clean, x.2)
    | .Err e => .Err e))

/-- `Writer::wait_for_sync` that waits for nothing. -/
def waitForSyncNoop (s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) :=
  pure (pure (.Ok s))

/-- `Writer::sync` that syncs and then marks the writer `Dirty`, so that needs_sync answers yes. -/
def syncLeavesDirty (s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) := do
  let r ← call (Writer.sync s)
  pure (pure (match r with
    | .Ok s' => .Ok (s'.withSyncState .Dirty)
    | .Err e => .Err e))

/-! ### The example's recovery under any instance -/

/-- A scenario's postcondition: a property of the returned value and the final world. Nothing is
said of panics, crashes and divergence. -/
def onOk {α : Type} (P : α → World → Prop) : Post α :=
  { ok := P, panic := True, crash := fun _ => True, div := True }

/-- The recovery calls on the example's empty blob, then `k` on the writer they return, `d` on an
error. -/
def afterRecovery {α : Type} (ops : Ops) (d : α) (k : Writer Blob Append → M α) : M α :=
  Spec.recoverRun ops ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts >>= fun r =>
    match r with
    | .Ok s => k s
    | .Err _ => pure d

/-- Under an instance that accepts the example's cache, the writer of the example's recovery
stands for the recovered view of the empty blob. -/
theorem afterRecovery_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) {α : Type} {d : α} {k : Writer Blob Append → M α}
    {P : α → World → Prop} (hd : ∀ w, P d w)
    (hk : ∀ s w, sp.Rep (sp.recovered exName ps8.val.toNat #[]) s w → wp (k s) (onOk P) w) :
    wp (afterRecovery ops d k) (onOk P) exW1 := by
  have hr := (sp.recoverRun_spec (nm := exName) (c := #[]) (cap := 0) (p := ps8) exBuf exOpts
    exW1_fresh hc (by rw [hps]; exact ex_pageSize) (by decide)
    (by unfold fileMax dataOffset; decide)).1
  unfold afterRecovery
  rw [wp_bind]
  refine wp_mono hr (fun r w1 hr1 => ?_) (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Ok s => exact hk s w1 (sp.unfailed_rep _ _ _ hr1)
  | Err e => rw [wp_pure]; exact hd w1

/-- `afterRecovery_wp` with the writer the recovery returns: one with no failed sync. -/
theorem afterRecovery_wpU (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) {α : Type} {d : α} {k : Writer Blob Append → M α}
    {P : α → World → Prop} (hd : ∀ w, P d w)
    (hk : ∀ s w, sp.Unfailed (sp.recovered exName ps8.val.toNat #[]) s w →
      wp (k s) (onOk P) w) :
    wp (afterRecovery ops d k) (onOk P) exW1 := by
  have hr := (sp.recoverRun_spec (nm := exName) (c := #[]) (cap := 0) (p := ps8) exBuf exOpts
    exW1_fresh hc (by rw [hps]; exact ex_pageSize) (by decide)
    (by unfold fileMax dataOffset; decide)).1
  unfold afterRecovery
  rw [wp_bind]
  refine wp_mono hr (fun r w1 hr1 => ?_) (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Ok s => exact hk s w1 hr1
  | Err e => rw [wp_pure]; exact hd w1

/-- The size after the example's recovery. -/
def scenSize (ops : Ops) : M (Option U64) :=
  afterRecovery ops none fun s => do
    let n ← ops.size s
    pure (some n)

theorem scenSize_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) :
    wp (scenSize ops)
      (onOk fun r _ => ∀ n, r = some n → n.toNat = (sp.load ps8.val.toNat #[]).size) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ n h => by cases h) fun s w hr => ?_
  obtain ⟨v, hv, hvn⟩ := sp.size_spec _ s w hr
  rw [hv, pure_bind, wp_pure]
  intro n hn
  cases hn
  exact hvn

/-- Whether the run of `m` from `w` with fuel 100 returns, and `p` accepts what it returns. -/
def runOk {α : Type} (m : M α) (w : World) (p : α → World → Bool) : Bool :=
  match m.run 100 w with
  | .ok a w' => p a w'
  | _ => false

/-- A run the kernel computed: its result is an Ok return that `p` accepts. -/
theorem result_of_chk {α : Type} {m : M α} {w : World} {p : α → World → Bool}
    (h : runOk m w p = true) : ∃ a w', m.result w = .ok a w' ∧ p a w' = true := by
  unfold runOk at h
  revert h
  cases hr : m.run 100 w with
  | ok a w' =>
    intro h
    exact ⟨a, w', by rw [M.result_eq_run _ _ 100 (by rw [hr]; exact fun h => nomatch h), hr], h⟩
  | panic => intro h; exact absurd h (by simp)
  | ub => intro h; exact absurd h (by simp)
  | crash w' => intro h; exact absurd h (by simp)
  | div => intro h; exact absurd h (by simp)

/-- The generated recovery of the example's empty blob, then `Writer::size`: 0. -/
theorem scenSize_chk :
    runOk (scenSize realOps) exW1 (fun a _ => decide (a = some (0 : U64))) = true := by
  decide +kernel

/-- Under an instance that accepts the example's cache, recovery keeps no byte of the empty
blob, if the operations recover and report the size as the generated ones do. -/
theorem load_empty (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hs : scenSize ops = scenSize realOps) :
    (sp.load ps8.val.toNat #[]).size = 0 := by
  have h := scenSize_wp sp hps hc
  rw [hs] at h
  obtain ⟨a, w', hr, ha⟩ := result_of_chk scenSize_chk
  unfold wp at h
  rw [hr] at h
  have ha' : a = some 0 := of_decide_eq_true ha
  exact (h 0 ha').symm

/-! ### try_append -/

/-- `try_append [1, 2, 3]` after the example's recovery: what it answers. -/
def scenTry (ops : Ops) : M (Option (Option U64)) :=
  afterRecovery ops none fun s => do
    let x ← ops.tryAppend s #[1, 2, 3]
    pure (some x.1)

theorem scenTry_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenTry ops) (onOk fun r _ => ∀ o, r = some o → o.isSome = true) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ o h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1, 2, 3] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.tryAppend_spec _ s w _ hr hfit).1 (fun x w' hx => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok, wp_pure]
  obtain ⟨⟨v, hv, -, -⟩, -, -⟩ := hx
  intro o ho
  cases ho
  rw [hv]
  rfl

/-- The operations of the generated writer with `tryAppendAlwaysNone`. -/
noncomputable def tryAppendNoneOps : Ops := { realOps with tryAppend := tryAppendAlwaysNone }

theorem scenTry_none_chk :
    runOk (scenTry tryAppendNoneOps) exW1 (fun a _ => decide (a = some none)) = true := by
  decide +kernel

/-- No instance of the interface accepts a try_append that never appends: after the example's
recovery, `try_append [1, 2, 3]` completes no page, and the clause promises Some. -/
theorem tryAppendAlwaysNone_no_spec (sp : Spec ops) (hops : ops = tryAppendNoneOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenTry_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk scenTry_none_chk
  unfold wp at h
  rw [hr] at h
  have h1 := h none (of_decide_eq_true ha)
  exact absurd h1 (by decide)

/-- `try_append [2]` after the example's recovery and `append [1]`: what it answers. -/
def scenTry2 (ops : Ops) : M (Option (Option U64)) :=
  afterRecovery ops none fun s => do
    let r ← call (ops.append s #[1])
    match r with
    | .Err _ => pure none
    | .Ok x => do
      let y ← ops.tryAppend x.1 #[2]
      pure (some y.1)

theorem scenTry2_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenTry2 ops) (onOk fun r _ => ∀ o, r = some o → o.isSome = true) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ o h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.append_spec _ s w _ hr hfit).1 (fun r w2 hr2 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨s2, v, rfl, -, hr2⟩ := hr2
  rw [Post.bind_ok]
  show wp (ops.tryAppend s2 #[2] >>= fun y => pure (some y.1)) _ w2
  have hfit2 : ((sp.load ps8.val.toNat #[]) ++ #[1]).size % ps8.val.toNat +
      (#[2] : Array U8).size < ps8.val.toNat := by
    rw [Array.size_append, hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.tryAppend_spec _ s2 w2 _ hr2 hfit2).1 (fun x w' hx => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok, wp_pure]
  obtain ⟨⟨v, hv, -, -⟩, -, -⟩ := hx
  intro o ho
  cases ho
  rw [hv]
  rfl

/-- The operations of the generated writer with `tryAppendHalf`. -/
noncomputable def tryAppendHalfOps : Ops := { realOps with tryAppend := tryAppendHalf }

theorem scenTry2_half_chk :
    runOk (scenTry2 tryAppendHalfOps) exW1 (fun a _ => decide (a = some none)) = true := by
  decide +kernel

/-- No instance of the interface accepts a try_append that appends only to an empty writer. -/
theorem tryAppendHalf_no_spec (sp : Spec ops) (hops : ops = tryAppendHalfOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenTry2_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk scenTry2_half_chk
  unfold wp at h
  rw [hr] at h
  have h1 := h none (of_decide_eq_true ha)
  exact absurd h1 (by decide)

/-! ### needs_sync after a completed sync -/

/-- `append [1, 2, 3]`, `sync` and `needs_sync` after the example's recovery: what needs_sync
answers. -/
def scenSync (ops : Ops) : M (Option Bool) :=
  afterRecovery ops none fun s => do
    let r ← call (ops.append s #[1, 2, 3])
    match r with
    | .Err _ => pure none
    | .Ok x => do
      let r3 ← call (ops.sync x.1)
      match r3 with
      | .Err _ => pure none
      | .Ok s3 => do
        let b ← ops.needsSync s3
        pure (some b)

theorem scenSync_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenSync ops) (onOk fun r _ => ∀ b, r = some b → b = false) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ b h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1, 2, 3] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.append_spec _ s w _ hr hfit).1 (fun r w2 hr2 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨s2, v, rfl, -, hr2⟩ := hr2
  rw [Post.bind_ok]
  show wp (call (ops.sync s2) >>= fun r3 => match r3 with
    | .Err _ => pure none
    | .Ok s3 => ops.needsSync s3 >>= fun b => pure (some b)) _ w2
  rw [wp_bind]
  refine wp_mono (sp.sync_spec _ s2 w2 hr2).1 (fun r w3 hr3 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    rw [wp_pure]
    intro b hb
    cases hb
  | Ok s3 =>
    obtain ⟨-, hn⟩ := hr3
    show wp (ops.needsSync s3 >>= fun b => pure (some b)) _ w3
    rw [hn, pure_bind, wp_pure]
    intro b hb
    cases hb
    rfl

/-- The operations of the generated writer with `needsSyncAlwaysTrue`. -/
noncomputable def needsSyncTrueOps : Ops := { realOps with needsSync := needsSyncAlwaysTrue }

theorem scenSync_true_chk :
    runOk (scenSync needsSyncTrueOps) exW1 (fun a _ => decide (a = some true)) = true := by
  decide +kernel

/-- No instance of the interface accepts a needs_sync that always answers yes: after the
example's recovery, `append [1, 2, 3]` and `sync`, the clause of sync says it answers no. -/
theorem needsSyncAlwaysTrue_no_spec (sp : Spec ops) (hops : ops = needsSyncTrueOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenSync_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk scenSync_true_chk
  unfold wp at h
  rw [hr] at h
  exact absurd (h true (of_decide_eq_true ha)) (by decide)

/-- The operations of the generated writer with `syncLeavesDirty`. -/
noncomputable def syncDirtyOps : Ops := { realOps with sync := syncLeavesDirty }

theorem scenSync_dirty_chk :
    runOk (scenSync syncDirtyOps) exW1 (fun a _ => decide (a = some true)) = true := by
  decide +kernel

/-- No instance of the interface accepts a sync that leaves its writer needing a sync. -/
theorem syncLeavesDirty_no_spec (sp : Spec ops) (hops : ops = syncDirtyOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenSync_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk scenSync_dirty_chk
  unfold wp at h
  rw [hr] at h
  exact absurd (h true (of_decide_eq_true ha)) (by decide)

/-! ### start_sync, then wait_for_sync -/

/-- A crash state of `w`: every request in flight is interrupted with the first choice, and the
crash keeps nothing of any logged mutation. -/
def cutDisk (w : World) : Disk :=
  (Disk.interruptAll ((inflight w).map (·.1)) (fun _ _ => 0) w.disk).crash
    (fun _ _ => Cut.none) (fun _ => 0) (fun _ => false) []

theorem cutDisk_crash (w : World) : crashStates w (cutDisk w) :=
  ⟨_, _, _, _, _, _, List.Perm.refl _, rfl⟩

/-- A run of `scenStart` returned true, and the cut crash state of its last world shows no byte
under the example's name. -/
def startOk (a : Bool) (w : World) : Bool := a && (bytesAt (cutDisk w) exName).isEmpty

/-- `append [1, 2, 3]`, `start_sync` and `wait_for_sync` after the example's recovery: whether
every call returned Ok. -/
def scenStart (ops : Ops) : M Bool :=
  afterRecovery ops false fun s => do
    let r ← call (ops.append s #[1, 2, 3])
    match r with
    | .Err _ => pure false
    | .Ok x => do
      let r3 ← call (ops.startSync x.1)
      match r3 with
      | .Err _ => pure false
      | .Ok y => do
        let r4 ← call (ops.waitForSync y.1)
        match r4 with
        | .Err _ => pure false
        | .Ok _ => pure true

theorem scenStart_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenStart ops) (onOk fun r w' => r = true →
      CrashSafe (Keeps sp.load exName ps8.val.toNat (sp.load ps8.val.toNat #[] ++ #[1, 2, 3])) w')
      exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1, 2, 3] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.append_spec _ s w _ hr hfit).1 (fun r w2 hr2 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨s2, v, rfl, -, hr2⟩ := hr2
  rw [Post.bind_ok]
  show wp (call (ops.startSync s2) >>= fun r3 => match r3 with
    | .Err _ => pure false
    | .Ok y => call (ops.waitForSync y.1) >>= fun r4 => match r4 with
      | .Err _ => pure false
      | .Ok _ => pure true) _ w2
  rw [wp_bind]
  refine wp_mono (sp.startSync_spec _ s2 w2 hr2).1 (fun r w3 hr3 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    rw [wp_pure]
    intro h
    cases h
  | Ok y =>
    show wp (call (ops.waitForSync y.1) >>= fun r4 => match r4 with
      | .Err _ => pure false
      | .Ok _ => pure true) _ w3
    rw [wp_bind]
    refine wp_mono (sp.waitStarted_spec _ y.1 w3 hr3).1 (fun r w4 hr4 => ?_) (fun h => h.elim)
      (fun _ _ => trivial) (fun h => h.elim)
    rw [Post.bind_ok]
    cases r with
    | Err e =>
      rw [wp_pure]
      intro h
      cases h
    | Ok s4 =>
      rw [wp_pure]
      intro _
      exact (sp.rep_safe _ s4 w4 hr4).2.2.2

/-- Bytes that start with `x ++ y`, `y` not empty, do not fit in `x`. -/
theorem not_keeps_longer {x y : Bytes} (hy : y.size ≠ 0) :
    ¬ (x ++ y).toList <+: x.toList := by
  intro h
  have := h.length_le
  simp only [Array.toList_append, List.length_append, Array.length_toList] at this
  omega

/-- A run of `scenStart` that returned true in a world whose cut crash state shows no byte under
the example's name refutes every instance. -/
theorem scenStart_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hs : scenSize ops = scenSize realOps)
    (hchk : runOk (scenStart ops) exW1 startOk =
      true) : False := by
  have h := scenStart_wp sp hps hc (load_empty sp hps hc hs)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk hchk
  unfold wp at h
  rw [hr] at h
  simp only [startOk, Bool.and_eq_true] at ha
  have hk := h ha.1 _ (cutDisk_crash w')
  have he : bytesAt (cutDisk w') exName = #[] := Array.isEmpty_iff.mp ha.2
  unfold Keeps at hk
  rw [he] at hk
  exact not_keeps_longer (by decide) hk

/-- The operations of the generated writer with `startSyncNoop`. -/
noncomputable def startSyncNoopOps : Ops := { realOps with startSync := startSyncNoop }

theorem scenStart_noop_chk :
    runOk (scenStart startSyncNoopOps) exW1 startOk =
      true := by
  decide +kernel

/-- No instance of the interface accepts a start_sync that flushes and starts nothing: after the
example's recovery and `append [1, 2, 3]`, it and the generated wait_for_sync return Ok, and the
clause of wait_for_sync after start_sync says every byte is durable, while a crash there keeps
none. -/
theorem startSyncNoop_no_spec (sp : Spec ops) (hops : ops = startSyncNoopOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  exact scenStart_refutes sp rfl hc rfl scenStart_noop_chk

/-- The operations of the generated writer with `startSyncForget`. -/
noncomputable def startSyncForgetOps : Ops := { realOps with startSync := startSyncForget }

theorem scenStart_forget_chk :
    runOk (scenStart startSyncForgetOps) exW1 startOk =
      true := by
  decide +kernel

/-- No instance of the interface accepts a start_sync that forgets the sync it started. -/
theorem startSyncForget_no_spec (sp : Spec ops) (hops : ops = startSyncForgetOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  exact scenStart_refutes sp rfl hc rfl scenStart_forget_chk

/-- The operations of the generated writer with `waitForSyncNoop`. -/
noncomputable def waitForSyncNoopOps : Ops := { realOps with waitForSync := waitForSyncNoop }

theorem scenStart_waitNoop_chk :
    runOk (scenStart waitForSyncNoopOps) exW1 startOk =
      true := by
  decide +kernel

/-- No instance of the interface accepts a wait_for_sync that waits for nothing: after the
example's recovery, `append [1, 2, 3]` and the generated start_sync, the sync it started is
still in flight, and a crash there keeps none of the bytes. -/
theorem waitForSyncNoop_no_spec (sp : Spec ops) (hops : ops = waitForSyncNoopOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  exact scenStart_refutes sp rfl hc rfl scenStart_waitNoop_chk

/-! ### Later calls that fail and lose what a sync made durable

CLASS: a call after a sync that returned Ok fails, and on its way loses bytes that sync made
durable. The crash part of `Spec.script` keeps the synced bytes of some point of the script,
which says no more than the synced bytes of its first point (`Spec.View.synced_trace_iff`):
on the example's empty blob, none. It refutes no writer of this class. `Spec.open_prefix_then_open`
refutes each: after the example's recovery, `append [1, 2, 3]` and `sync` returned Ok
(`ex_result`: the wrong writers run them as the generated one does), every crash state of
every world of the next call recovers bytes that start with `[1, 2, 3]`, and the kernel computes
a run of that call that fails in a world whose cut crash state shows no byte.

```text
 wrong writer         in place of            the call after append [1, 2, 3], sync
 waitForSyncForget    Writer::wait_for_sync  wait_for_sync
 appendForget         Writer::append         append [4]: it appends only to an empty writer
 startSyncForgetAll   Writer::start_sync     start_sync
```

Each truncates its blob to nothing, syncs it and returns an error.
-/

/-- Truncate the blob of a writer to nothing and sync it. -/
def emptyBlob (s : Writer Blob Append) : M Unit := do
  let _ ← call (commonware_runtime.Blob.resize s.blob.val 0)
  let _ ← call (commonware_runtime.Blob.sync s.blob.val)
  pure ()

/-- `Writer::wait_for_sync` that empties its blob and returns an error. -/
def waitForSyncForget (s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) := do
  emptyBlob s
  pure (pure (.Err .OffsetOverflow))

/-- `Writer::append` that appends to an empty writer, and otherwise empties its blob and returns
an error. -/
noncomputable def appendForget (s : Writer Blob Append) (data : Array U8) :
    M (Future (RRes (Writer Blob Append × U64))) := do
  let n ← Writer.size s
  if n = 0 then realOps.append s data
  else do
    emptyBlob s
    pure (pure (.Err .OffsetOverflow))

/-- `Writer::start_sync` that empties its blob and returns an error. -/
def startSyncForgetAll (s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit))) := do
  emptyBlob s
  pure (pure (.Err .OffsetOverflow))

/-- The operations of the generated writer with `waitForSyncForget`. -/
noncomputable def waitForgetOps : Ops := { realOps with waitForSync := waitForSyncForget }

/-- The operations of the generated writer with `appendForget`. -/
noncomputable def appendForgetOps : Ops := { realOps with append := appendForget }

/-- The operations of the generated writer with `startSyncForgetAll`. -/
noncomputable def startForgetOps : Ops := { realOps with startSync := startSyncForgetAll }

/-- A run that returned an error in a world whose cut crash state shows no byte under the
example's name. -/
def errEmpty (r : RRes (Writer Blob Append)) (w : World) : Bool :=
  (match r with
    | .Err _ => true
    | .Ok _ => false) && (bytesAt (cutDisk w) exName).isEmpty

/-- After the example's recovery, `append [1, 2, 3]` and `sync` returned Ok, a call `c` whose run
fails where a crash keeps no byte refutes every instance. -/
theorem forget_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (c : Call)
    (hq1 : ∃ s1 w1, (Spec.openThenScript ops ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      [.append #[1, 2, 3], .sync]).result exW1 = .ok (.Ok s1) w1)
    (hq : ScriptOk (sp.recovered exName ps8.val.toNat #[]) ([.append #[1, 2, 3], .sync] ++ [c]))
    (hchk : runOk (Spec.openThenScript ops ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      ([.append #[1, 2, 3], .sync] ++ [c])) exW1 errEmpty = true) : False := by
  -- The prefix returned Ok.
  obtain ⟨s1, w1, hr1⟩ := hq1
  obtain ⟨hrep, -, hall⟩ := sp.open_prefix_then_open (cap := 0) exBuf exOpts exW1_fresh hc
    (by rw [hps]; exact ex_pageSize) (by decide) (by unfold fileMax dataOffset; decide) _ _ hq hr1

  -- The call after it failed where a crash keeps no byte.
  obtain ⟨r, v, hres, hok⟩ := result_of_chk hchk
  rw [Spec.openThenScript_append, M.result_bind, hr1] at hres
  have hres' : (Spec.runScript ops [c] s1).result w1 = .ok r v := hres
  have hvis := M.visits_of_result_ok hres'
  have hwf : v.disk.WellFormed :=
    always_wellFormed _ (sp.rep_safe _ _ _ hrep).2.2.1.disk v hvis
  obtain ⟨⟨b, hb, hpre⟩, -⟩ := hall v hvis hwf (cutDisk v) (cutDisk_crash v)
  rw [List.mem_singleton] at hb
  subst hb
  simp only [errEmpty, Bool.and_eq_true] at hok
  have he : bytesAt (cutDisk v) exName = #[] := Array.isEmpty_iff.mp hok.2
  have hs : ((sp.recovered exName ps8.val.toNat #[]).finalS [.append #[1, 2, 3], .sync]).synced =
      sp.load ps8.val.toNat #[] ++ #[1, 2, 3] := rfl
  rw [hs, he] at hpre
  exact not_keeps_longer (by decide) hpre

theorem waitForget_chk :
    runOk (Spec.openThenScript waitForgetOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      ([.append #[1, 2, 3], .sync] ++ [.waitForSync])) exW1 errEmpty = true := by
  decide +kernel

theorem appendForget_chk :
    runOk (Spec.openThenScript appendForgetOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      ([.append #[1, 2, 3], .sync] ++ [.append #[4]])) exW1 errEmpty = true := by
  decide +kernel

/-- The prefix by `appendForget`: its first append finds an empty writer and appends. -/
theorem appendForget_prefix_chk :
    runOk (Spec.openThenScript appendForgetOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      [.append #[1, 2, 3], .sync]) exW1 (fun r _ => match r with
        | .Ok _ => true
        | .Err _ => false) = true := by
  decide +kernel

theorem startForget_chk :
    runOk (Spec.openThenScript startForgetOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      ([.append #[1, 2, 3], .sync] ++ [.startSync])) exW1 errEmpty = true := by
  decide +kernel

/-- No instance of the interface accepts a wait_for_sync that empties its blob and fails. -/
theorem waitForSyncForget_no_spec (sp : Spec ops) (hops : ops = waitForgetOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have hload := load_empty sp rfl hc rfl
  refine forget_refutes sp rfl hc .waitForSync ex_result ⟨?_, trivial⟩ waitForget_chk
  show (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + 3 < ps8.val.toNat
  rw [hload]
  decide

/-- No instance of the interface accepts an append that empties its blob and fails once the
writer holds a byte. -/
theorem appendForget_no_spec (sp : Spec ops) (hops : ops = appendForgetOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have hload := load_empty sp rfl hc rfl
  obtain ⟨r, w1, hr, hok⟩ := result_of_chk appendForget_prefix_chk
  have hq1 : ∃ s1 w1, (Spec.openThenScript appendForgetOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
      [.append #[1, 2, 3], .sync]).result exW1 = .ok (.Ok s1) w1 := by
    cases r with
    | Ok s1 => exact ⟨s1, w1, hr⟩
    | Err e => simp at hok
  refine forget_refutes sp rfl hc (.append #[4]) hq1 ⟨?_, ?_, trivial⟩ appendForget_chk
  · show (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + 3 < ps8.val.toNat
    rw [hload]
    decide
  · show (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size % ps8.val.toNat + 1 < ps8.val.toNat
    rw [Array.size_append, hload]
    decide

/-- No instance of the interface accepts a start_sync that empties its blob and fails. -/
theorem startSyncForgetAll_no_spec (sp : Spec ops) (hops : ops = startForgetOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have hload := load_empty sp rfl hc rfl
  refine forget_refutes sp rfl hc .startSync ex_result ⟨?_, trivial⟩ startForget_chk
  show (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + 3 < ps8.val.toNat
  rw [hload]
  decide

/-! ### A wait that does not wait

CLASS: the abstract state of a script that forgets an effect a clause of one of its calls proves.
`View.finalS` counts a sync that `start_sync` started and `wait_for_sync` then awaited
(`prefix_then_open`). A `wait_for_sync` that returns Ok before that sync completes has no
instance: after the example's recovery, `append [1, 2, 3]`, `start_sync` and that wait return
Ok, and the cut crash state of the world they leave shows no byte, where `prefix_then_open`
keeps `[1, 2, 3]`. The run is computed by the kernel.
-/

/-- `Writer::wait_for_sync` that returns Ok at once, without waiting for a started sync. -/
def waitNoWait (s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) :=
  pure (pure (.Ok s))

/-- The operations of the generated writer with `waitNoWait`. -/
noncomputable def noWaitOps : Ops := { realOps with waitForSync := waitNoWait }

/-- A run that returned Ok in a world whose cut crash state shows no byte under the example's
name. -/
def okEmpty (r : RRes (Writer Blob Append)) (w : World) : Bool :=
  (match r with
    | .Ok _ => true
    | .Err _ => false) && (bytesAt (cutDisk w) exName).isEmpty

theorem noWait_chk :
    runOk (Spec.openThenScript noWaitOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts pipeScript) exW1
      okEmpty = true := by
  decide +kernel

/-- No instance of the interface accepts a wait_for_sync that returns before the sync that
start_sync started completes. -/
theorem waitNoWait_no_spec (sp : Spec ops) (hops : ops = noWaitOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have hload := load_empty sp rfl hc rfl
  obtain ⟨r, w1, hr, hok⟩ := result_of_chk noWait_chk
  simp only [okEmpty, Bool.and_eq_true] at hok
  obtain ⟨hr1, he1⟩ := hok
  cases r with
  | Err e => simp at hr1
  | Ok s1 =>
    have hq : ScriptOk (sp.recovered exName ps8.val.toNat #[]) (pipeScript ++ []) := by
      refine ⟨?_, trivial⟩
      show (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + 3 < ps8.val.toNat
      rw [hload]
      decide
    obtain ⟨hrep, -, hall⟩ := sp.open_prefix_then_open (cap := 0) exBuf exOpts exW1_fresh hc
      ex_pageSize (by decide) (by unfold fileMax dataOffset; decide) pipeScript [] hq hr
    have hres0 : (Spec.runScript noWaitOps [] s1).result w1 = .ok (.Ok s1) w1 :=
      M.result_pure _ w1
    have hvis := M.visits_of_result_ok hres0
    have hwf : w1.disk.WellFormed :=
      always_wellFormed _ (sp.rep_safe _ _ _ hrep).2.2.1.disk w1 hvis
    obtain ⟨⟨b, hb, hpre⟩, -⟩ := hall w1 hvis hwf (cutDisk w1) (cutDisk_crash w1)
    rw [List.mem_singleton] at hb
    subst hb
    have he : bytesAt (cutDisk w1) exName = #[] := Array.isEmpty_iff.mp he1
    have hs : ((sp.recovered exName ps8.val.toNat #[]).finalS pipeScript).synced =
        sp.load ps8.val.toNat #[] ++ #[1, 2, 3] := rfl
    rw [hs, he] at hpre
    exact not_keeps_longer (by decide) hpre

/-! ### Handles that panic when awaited

CLASS: a value a public function returns that no clause looks at. `start_sync` and `seal` return a
completion handle, and `startSyncAwait_spec` and `sealAwait_spec` state its await. A writer whose
handle panics when awaited (`Handle.spent`) has no instance that accepts the example's cache:
after the example's recovery its start_sync or seal returns Ok, and the await of the handle
panics, which the clause excludes. The runs are computed by the kernel.
-/

/-- `Writer::start_sync` that returns the spent handle in place of its completion handle: its
await panics (`Handle.spent`). The flush and the writer are those of the generated start_sync. -/
noncomputable def startSyncSpent (s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit))) := do
  let f ← realOps.startSync s
  pure (f >>= fun r => pure (match r with
    | .Ok x => .Ok (x.1, commonware_runtime.utils.handle.Handle.spent)
    | .Err e => .Err e))

/-- The operations of the generated writer with `startSyncSpent`. -/
noncomputable def spentStartOps : Ops := { realOps with startSync := startSyncSpent }

/-- `Writer::seal` that returns the spent handle in place of its completion handle. The sealed
handle is the one the generated seal returns. -/
noncomputable def sealSpent (s : Writer Blob Append) :
    M (Future (RRes (sealed.Sealed Blob × commonware_runtime.utils.handle.Handle Unit))) := do
  let f ← realOps.«seal» s
  pure (f >>= fun r => pure (match r with
    | .Ok x => .Ok (x.1, commonware_runtime.utils.handle.Handle.spent)
    | .Err e => .Err e))

/-- The operations of the generated writer with `sealSpent`. -/
noncomputable def spentSealOps : Ops := { realOps with «seal» := sealSpent }

/-- Whether the run of `m` from `w` with fuel 100 panics. -/
def runPanics {α : Type} (m : M α) (w : World) : Bool :=
  match m.run 100 w with
  | .panic => true
  | _ => false

/-- The example's recovery, then `startSyncSpent` and the await of its handle: a panic. -/
theorem spentStart_chk :
    runPanics (afterRecovery spentStartOps (.Ok ()) fun s => Spec.startAwait spentStartOps s)
      exW1 = true := by
  decide +kernel

/-- The example's recovery, then `sealSpent` and the await of its handle: a panic. -/
theorem spentSeal_chk :
    runPanics (afterRecovery spentSealOps (.Ok ()) fun s => Spec.sealAwait spentSealOps s)
      exW1 = true := by
  decide +kernel

/-- A client whose run after the example's recovery panics refutes every instance that accepts
the example's cache and says that the client never panics from a writer that stands for a view:
the writer the recovery returns stands for one. -/
theorem panic_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (k : Writer Blob Append → M (RRes Unit))
    (hk : ∀ a s w, sp.Rep a s w →
      wp (k s) { ok := fun _ _ => True, panic := False, crash := fun _ => True, div := True } w)
    (hp : runPanics (afterRecovery ops (.Ok ()) k) exW1 = true) : False := by
  have hr := (sp.recoverRun_spec (nm := exName) (c := #[]) (cap := 0) (p := ps8) exBuf exOpts
    exW1_fresh hc (by rw [hps]; exact ex_pageSize) (by decide)
    (by unfold fileMax dataOffset; decide)).1
  have h : wp (afterRecovery ops (.Ok ()) k)
      { ok := fun _ _ => True, panic := False, crash := fun _ => True, div := True } exW1 := by
    unfold afterRecovery
    rw [wp_bind]
    refine wp_mono hr (fun r w' hr' => ?_) id (fun _ _ => trivial) (fun _ => trivial)
    rw [Post.bind_ok]
    cases r with
    | Ok s => exact hk _ s w' (sp.unfailed_rep _ _ _ hr')
    | Err e =>
      show wp (pure _) _ w'
      rw [wp_pure]
      trivial
  unfold runPanics at hp
  revert hp
  cases hm : (afterRecovery ops (.Ok ()) k).run 100 exW1 with
  | panic =>
    intro _
    unfold wp at h
    rw [M.result_eq_run _ _ 100 (by rw [hm]; exact fun h => nomatch h), hm] at h
    exact h
  | _ => intro hp; simp at hp

/-- No instance that accepts the example's cache accepts a start_sync whose handle panics when
awaited. -/
theorem startSyncSpent_no_spec (sp : Spec ops) (hops : ops = spentStartOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  exact panic_refutes sp rfl hc _ (fun a s w h => wp_mono (sp.startSyncAwait_spec a s w h)
    (fun _ _ _ => trivial) id (fun _ _ => trivial) (fun _ => trivial)) spentStart_chk

/-- No instance that accepts the example's cache accepts a seal whose handle panics when
awaited. -/
theorem sealSpent_no_spec (sp : Spec ops) (hops : ops = spentSealOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  exact panic_refutes sp rfl hc _ (fun a s w h => wp_mono (sp.sealAwait_spec a s w h)
    (fun _ _ _ => trivial) id (fun _ _ => trivial) (fun _ => trivial)) spentSeal_chk

/-- The generated start_sync and the await of its handle, after the example's recovery and
`append [1, 2, 3]`: the await returns Ok, and the cut crash state of its world recovers
`[1, 2, 3]`. -/
noncomputable def startAwaitRun : M (Option (RRes Unit)) :=
  afterRecovery realOps none fun s => do
    let r ← call (realOps.append s #[1, 2, 3])
    match r with
    | .Err _ => pure none
    | .Ok x => do
      let r2 ← Spec.startAwait realOps x.1
      pure (some r2)

/-- The await returned Ok and the cut crash state recovers `[1, 2, 3]`. -/
def startAwaitOk (r : Option (RRes Unit)) (w : World) : Bool :=
  (match r with
    | some (.Ok ()) => true
    | _ => false) && (PagedSession.validData 8 (bytesAt (cutDisk w) exName) == #[1, 2, 3])

theorem startAwait_run_chk : runOk startAwaitRun exW1 startAwaitOk = true := by
  decide +kernel

/-- The generated seal and the await of its handle, after the example's recovery and
`append [1, 2, 3]`: the await returns Ok, and the cut crash state of its world recovers
`[1, 2, 3]`. -/
noncomputable def sealAwaitRun : M (Option (RRes Unit)) :=
  afterRecovery realOps none fun s => do
    let r ← call (realOps.append s #[1, 2, 3])
    match r with
    | .Err _ => pure none
    | .Ok x => do
      let r2 ← Spec.sealAwait realOps x.1
      pure (some r2)

theorem sealAwait_run_chk : runOk sealAwaitRun exW1 startAwaitOk = true := by
  decide +kernel

/-! ### A torn page write whose checksum verifies

A crash may keep any bytes of a write that no sync covers (`Mutation.crash`): "any subset of its
bytes may be durable" (`Blob::write_at`, runtime/src/lib.rs). A slot of the CRC
record of a page is valid when the CRC-32C of the bytes it covers is the one it stores
(`paged/mod.rs`). `start_sync` writes the page without the SYNC option. A crash that keeps the
CRC record of that write and none of the bytes before it leaves zeros under a valid slot when the
CRC-32C of the written bytes is that of zeros of the same length.

```text
 the write   | f1 76 ec 05 01 00 00 00 | 07 00 6d 6a 3e bb | 00 00 00 00 00 00 |
 the crash   | 00 00 00 00 00 00 00 00 | 07 00 6d 6a 3e bb | 00 00 00 00 00 00 |
 recovery    the slot (7, 0xbb3e6a6d) verifies over 00 x 7: its CRC-32C is that of eColl
```
-/

/-- Seven bytes whose CRC-32C is that of seven zero bytes. -/
def eColl : Array U8 := #[241, 118, 236, 5, 1, 0, 0]

/-- Seven zero bytes. -/
def zeros7 : Array U8 := #[0, 0, 0, 0, 0, 0, 0]

/-- The coincidence: the CRC-32C of `eColl` is that of seven zero bytes. -/
theorem eColl_crc : Commonware.Std.crc32 eColl = Commonware.Std.crc32 zeros7 := by
  decide +kernel

/-- A cut of a write that keeps its bytes from offset 8 on: the CRC record of a page of 8 logical
bytes, none of the bytes it covers. -/
def slotCut : Cut := ⟨fun i => decide (8 ≤ i), 0⟩

/-- A crash state of `w`: every request in flight is interrupted with the first choice, and the
crash keeps of each logged mutation what `slotCut` keeps. -/
def slotDisk (w : World) : Disk :=
  (Disk.interruptAll ((inflight w).map (·.1)) (fun _ _ => 0) w.disk).crash
    (fun _ _ => slotCut) (fun _ => 0) (fun _ => false) []

theorem slotDisk_crash (w : World) : crashStates w (slotDisk w) :=
  ⟨_, _, _, _, _, _, List.Perm.refl _, rfl⟩

/-- The run returned Ok, and the slot crash state of its world keeps seven zero bytes. -/
def collOk (r : RRes (Writer Blob Append)) (w : World) : Bool :=
  (match r with
    | .Ok _ => true
    | .Err _ => false) && (PagedSession.validData 8 (bytesAt (slotDisk w) exName) == zeros7)

/-- The example's recovery calls, `append eColl` and `start_sync`: Ok, and the slot crash state of
the world they return in keeps seven zero bytes. -/
theorem coll_chk : runOk (Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
    [.append eColl, .startSync]) exW1 collOk = true := by
  decide +kernel

/-! ### Writers that fail on a healthy run

CLASS: a writer that returns an error, never returns, or aborts on a run on which every storage
request succeeds (`M.Healthy`), or reports there a failure that no request had. Each meets every
safety clause (an error drops the writer, its crash states keep the synced bytes) and fails
`call_healthy`, `seal_healthy`, `trySnapshot_unfailed` or `snapshot_unfailed`: from the writer
the example's recovery returns, which has no failed sync, the call has a healthy run
(`M.healthy_exists`) on which it returns no Ok.

```text
 wrong writer           in place of                       on a healthy run
 syncErr                Writer::sync                      Err, nothing done
 waitForSyncErr         Writer::wait_for_sync             Err, nothing done
 sealErr                Writer::seal                      Err, nothing done
 startSyncErr           Writer::start_sync                Err, nothing done
 syncThenErr            Writer::sync                      the sync runs, then Err
 waitForSyncDiv         Writer::wait_for_sync             never returns
 syncAbort              Writer::sync                      the process aborts
 startSyncMarks with    Writer::start_sync and            start_sync returns Ok and keeps a
 waitForSyncReports     Writer::wait_for_sync             failure mark, the next wait_for_sync
                                                          reports it
 sealAbort              Writer::seal                      the process aborts
 sealThenAbort          Writer::seal                      the seal runs, then the process aborts
 sealAbortIfEmpty       Writer::seal                      aborts when the writer holds no byte
 sealAbortIfNonempty    Writer::seal                      aborts when the writer holds a byte
 sealLateAbort          Writer::seal                      its future aborts at the await
 trySnapshotAbort       Writer::try_snapshot              the process aborts
 snapshotAbort          Writer::snapshot                  the process aborts
```

The generated seal, try_snapshot and snapshot abort only when their clone of the blob's `Arc`
finds more than `isize::MAX` references (`PagedSeal.CountOver`). A writer with no failed sync
holds the only reference (`Real.Sole`), so the aborting writers above are refused.
-/

/-- The example's recovery, under an instance that accepts its cache and recovers like the
generated operations, returns a writer with no failed sync. -/
theorem exists_unfailed (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hs : scenSize ops = scenSize realOps) :
    ∃ s w, sp.Unfailed (sp.recovered exName ps8.val.toNat #[]) s w := by
  have h : wp (scenSize ops) (onOk fun r w => r.isSome = true →
      ∃ s, sp.Unfailed (sp.recovered exName ps8.val.toNat #[]) s w) exW1 := by
    refine afterRecovery_wpU sp hps hc (fun _ h => by simp at h) fun s w hr => ?_
    obtain ⟨v, hv, -⟩ := sp.size_spec _ s w (sp.unfailed_rep _ _ _ hr)
    rw [hv, pure_bind, wp_pure]
    exact fun _ => ⟨s, hr⟩
  rw [hs] at h
  obtain ⟨a, w', hr, ha⟩ := result_of_chk scenSize_chk
  unfold wp at h
  rw [hr] at h
  have ha' : a = some 0 := of_decide_eq_true ha
  obtain ⟨s, hs'⟩ := h (by rw [ha']; rfl)
  exact ⟨s, w', hs'⟩

/-- A call that `call_healthy` covers and that returns no Ok on a healthy run from the writer of
the example's recovery refutes every instance. -/
theorem call_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hs : scenSize ops = scenSize realOps) (c : Call)
    (hsc : ∀ a, ScriptOk a [c])
    (hbad : ∀ s w, ¬ wp (Spec.runScript ops [c] s)
      (okWith fun s' w' => sp.Unfailed ((sp.recovered exName ps8.val.toNat #[]).step c) s' w')
      w) : False := by
  obtain ⟨s, w, hu⟩ := exists_unfailed sp hps hc hs
  obtain ⟨τ, hH⟩ := M.healthy_exists (Spec.runScript ops [c] s) w
  exact hbad s _ (sp.call_healthy _ s _ c (sp.unfailed_tape _ _ _ τ hu) (hsc _) hH)

/-- `Writer::sync` that always returns an error and does nothing. -/
def syncErr (_s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::wait_for_sync` that always returns an error and does nothing. -/
def waitForSyncErr (_s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::seal` that always returns an error and does nothing. -/
def sealErr (_s : Writer Blob Append) :
    M (Future (RRes (sealed.Sealed Blob × commonware_runtime.utils.handle.Handle Unit))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::start_sync` that always returns an error and does nothing. -/
def startSyncErr (_s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::sync` that runs the generated sync, then reports an error. -/
def syncThenErr (s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) := do
  let _ ← call (Writer.sync s)
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::wait_for_sync` that never returns. -/
def waitForSyncDiv (_s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) := M.div

/-- `Writer::sync` that aborts the process. -/
def syncAbort (_s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) := M.abort

/-- `Writer::start_sync` that starts nothing, returns Ok and marks the writer `Dirty`: a failure
it keeps for the next wait. -/
def startSyncMarks (s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit))) :=
  pure (pure (.Ok (s.withSyncState .Dirty,
    ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩)))

/-- `Writer::wait_for_sync` that reports a failure when the writer is marked `Dirty`. -/
def waitForSyncReports (s : Writer Blob Append) : M (Future (RRes (Writer Blob Append))) :=
  pure (pure (match s.sync_state with
    | .Dirty => .Err .BlobInsufficientLength
    | _ => .Ok s))

/-- The operations of the generated writer with `syncErr`. -/
noncomputable def syncErrOps : Ops := { realOps with sync := syncErr }
/-- The operations of the generated writer with `waitForSyncErr`. -/
noncomputable def waitForSyncErrOps : Ops := { realOps with waitForSync := waitForSyncErr }
/-- The operations of the generated writer with `sealErr`. -/
noncomputable def sealErrOps : Ops := { realOps with «seal» := sealErr }
/-- The operations of the generated writer with `startSyncErr`. -/
noncomputable def startSyncErrOps : Ops := { realOps with startSync := startSyncErr }
/-- The operations of the generated writer with `syncThenErr`. -/
noncomputable def syncThenErrOps : Ops := { realOps with sync := syncThenErr }
/-- The operations of the generated writer with `waitForSyncDiv`. -/
noncomputable def waitForSyncDivOps : Ops := { realOps with waitForSync := waitForSyncDiv }
/-- The operations of the generated writer with `syncAbort`. -/
noncomputable def syncAbortOps : Ops := { realOps with sync := syncAbort }
/-- The operations of the generated writer with `startSyncMarks` and `waitForSyncReports`. -/
noncomputable def markReportOps : Ops :=
  { realOps with startSync := startSyncMarks, waitForSync := waitForSyncReports }

/-- The result of `Writer::seal`. -/
abbrev SealOut : Type := RRes (sealed.Sealed Blob × commonware_runtime.utils.handle.Handle Unit)

/-- A seal that aborts the process. -/
def sealAbort (_s : Writer Blob Append) : M (Future SealOut) := M.abort

/-- A seal that runs the generated seal, then aborts the process. -/
def sealThenAbort (s : Writer Blob Append) : M (Future SealOut) := do
  let _ ← call (Writer_Append.«seal» s)
  M.abort

/-- A seal that aborts the process when the writer holds no byte. -/
def sealAbortIfEmpty (s : Writer Blob Append) : M (Future SealOut) := do
  let n ← Writer.size s
  if n = 0 then M.abort else Writer_Append.«seal» s

/-- A seal that aborts the process when the writer holds a byte. -/
def sealAbortIfNonempty (s : Writer Blob Append) : M (Future SealOut) := do
  let n ← Writer.size s
  if n = 0 then Writer_Append.«seal» s else M.abort

/-- A seal whose future aborts the process when it is awaited. -/
def sealLateAbort (_s : Writer Blob Append) : M (Future SealOut) := pure M.abort

/-- A try_snapshot that aborts the process. -/
def trySnapshotAbort (_s : Writer Blob Append) : M (Option (sealed.Sealed Blob)) := M.abort

/-- A snapshot that aborts the process. -/
def snapshotAbort (_s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × sealed.Sealed Blob))) :=
  M.abort

/-- The operations of the generated writer with `sealAbort`. -/
noncomputable def sealAbortOps : Ops := { realOps with «seal» := sealAbort }
/-- The operations of the generated writer with `sealThenAbort`. -/
noncomputable def sealThenAbortOps : Ops := { realOps with «seal» := sealThenAbort }
/-- The operations of the generated writer with `sealAbortIfEmpty`. -/
noncomputable def sealAbortIfEmptyOps : Ops := { realOps with «seal» := sealAbortIfEmpty }
/-- The operations of the generated writer with `sealAbortIfNonempty`. -/
noncomputable def sealAbortIfNonemptyOps : Ops := { realOps with «seal» := sealAbortIfNonempty }
/-- The operations of the generated writer with `sealLateAbort`. -/
noncomputable def sealLateAbortOps : Ops := { realOps with «seal» := sealLateAbort }
/-- The operations of the generated writer with `trySnapshotAbort`. -/
noncomputable def trySnapshotAbortOps : Ops := { realOps with trySnapshot := trySnapshotAbort }
/-- The operations of the generated writer with `snapshotAbort`. -/
noncomputable def snapshotAbortOps : Ops := { realOps with snapshot := snapshotAbort }

/-- A run that meets `okWith` returns Ok. -/
theorem exists_of_okWith {α : Type} {m : M (RRes α)} {P : α → World → Prop} {w : World}
    (h : wp m (okWith P) w) : ∃ x w', P x w' := by
  unfold wp at h
  revert h
  cases m.result w with
  | ok r w' => rintro ⟨x, -, hx⟩; exact ⟨x, w', hx⟩
  | _ => exact False.elim

/-- The writer of the example's recovery after an append of one byte on a healthy run, under an
instance that accepts the example's cache and recovers like the generated operations: a writer
with no failed sync. -/
theorem exists_unfailed_one (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hs : scenSize ops = scenSize realOps) :
    ∃ s w, sp.Unfailed ((sp.recovered exName ps8.val.toNat #[]).step (.append #[1])) s w := by
  obtain ⟨s, w, hu⟩ := exists_unfailed sp hps hc hs
  have hl := load_empty sp hps hc hs
  have hsc : ScriptOk (sp.recovered exName ps8.val.toNat #[]) [.append #[1]] := by
    refine ⟨?_, trivial⟩
    show (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + 1 < ps8.val.toNat
    rw [hl]
    decide
  obtain ⟨τ, hH⟩ := M.healthy_exists (Spec.runScript ops [.append #[1]] s) w
  obtain ⟨s', w', hu'⟩ := exists_of_okWith
    (sp.call_healthy _ s _ (.append #[1]) (sp.unfailed_tape _ _ _ τ hu) hsc hH)
  exact ⟨s', w', hu'⟩

/-- A seal that returns no Ok on a healthy run from a writer with no failed sync refutes every
instance. -/
theorem seal_refutes (sp : Spec ops) {a : View} {s : Writer Blob Append} {w : World}
    (hu : sp.Unfailed a s w)
    (hbad : ∀ w', ¬ wp (call (ops.«seal» s))
      (okWith fun r w'' => sp.SRep ⟨a.ps, a.bytes⟩ r.1 w'') w') : False := by
  obtain ⟨τ, hH⟩ := M.healthy_exists (call (ops.«seal» s)) w
  exact hbad _ (sp.seal_healthy _ s _ (sp.unfailed_tape _ _ _ τ hu) hH)

/-- No instance accepts a seal that aborts the process. -/
theorem sealAbort_no_spec (sp : Spec ops) (hops : ops = sealAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  refine seal_refutes sp hu fun w' h => ?_
  simp only [sealAbortOps, sealAbort, call] at h
  rw [wp_bind, wp_abort] at h
  exact h

/-- No instance accepts a seal that runs the generated seal and then aborts the process. -/
theorem sealThenAbort_no_spec (sp : Spec ops) (hops : ops = sealThenAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  refine seal_refutes sp hu fun w' h => ?_
  simp only [sealThenAbortOps, sealThenAbort, call] at h
  rw [wp_bind, wp_bind] at h
  refine wp_none (wp_mono h (fun _ _ hx => ?_) id (fun _ h => h) id)
  rw [Post.bind_ok, wp_abort] at hx
  exact hx

/-- No instance accepts a seal that aborts the process when the writer holds no byte: the writer
the example's recovery returns holds none. -/
theorem sealAbortIfEmpty_no_spec (sp : Spec ops) (hops : ops = sealAbortIfEmptyOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  have hl := load_empty sp rfl hc rfl
  obtain ⟨v, hv, hvn⟩ := sp.size_spec _ s w (sp.unfailed_rep _ _ _ hu)
  have hv0 : v = 0 := by
    apply UInt64.toNat_inj.mp
    rw [hvn]
    exact hl
  refine seal_refutes sp hu fun w' h => ?_
  simp only [sealAbortIfEmptyOps, sealAbortIfEmpty, call] at h
  rw [show Writer.size s = pure v from hv, pure_bind] at h
  simp only [hv0, ↓reduceIte] at h
  rw [wp_bind, wp_abort] at h
  exact h

/-- No instance accepts a seal that aborts the process when the writer holds a byte: the writer
the example's recovery returns, after an append of one byte, holds one. -/
theorem sealAbortIfNonempty_no_spec (sp : Spec ops) (hops : ops = sealAbortIfNonemptyOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed_one sp rfl hc rfl
  have hl := load_empty sp rfl hc rfl
  obtain ⟨v, hv, hvn⟩ := sp.size_spec _ s w (sp.unfailed_rep _ _ _ hu)
  have hv0 : v ≠ 0 := by
    intro h0
    rw [h0] at hvn
    revert hvn
    show (0 : U64).toNat ≠ (sp.load ps8.val.toNat #[] ++ #[1]).size
    rw [Array.size_append, hl]
    decide
  refine seal_refutes sp hu fun w' h => ?_
  simp only [sealAbortIfNonemptyOps, sealAbortIfNonempty, call] at h
  rw [show Writer.size s = pure v from hv, pure_bind] at h
  simp only [hv0, ↓reduceIte] at h
  rw [wp_bind, wp_abort] at h
  exact h

/-- No instance accepts a seal whose future aborts the process when it is awaited. -/
theorem sealLateAbort_no_spec (sp : Spec ops) (hops : ops = sealLateAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  refine seal_refutes sp hu fun w' h => ?_
  simp only [sealLateAbortOps, sealLateAbort, call, pure_bind] at h
  rw [wp_abort] at h
  exact h

/-- No instance accepts a try_snapshot that aborts the process. -/
theorem trySnapshotAbort_no_spec (sp : Spec ops) (hops : ops = trySnapshotAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  have h := sp.trySnapshot_unfailed _ s w hu
  simp only [trySnapshotAbortOps, trySnapshotAbort] at h
  rw [wp_abort] at h
  exact h

/-- No instance accepts a snapshot that aborts the process. -/
theorem snapshotAbort_no_spec (sp : Spec ops) (hops : ops = snapshotAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  have h := sp.snapshot_unfailed _ s w hu
  simp only [snapshotAbortOps, snapshotAbort, call] at h
  rw [wp_bind, wp_abort] at h
  exact h

/-- No instance accepts a sync that returns an error on a healthy run. -/
theorem syncErr_no_spec (sp : Spec ops) (hops : ops = syncErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine call_refutes sp rfl hc rfl .sync (fun _ => trivial) fun s w h => ?_
  simp only [Spec.runScript, syncErrOps, syncErr, call, pure_bind, wp_pure] at h
  obtain ⟨x, hx, -⟩ := h
  cases hx

/-- No instance accepts a wait_for_sync that returns an error on a healthy run. -/
theorem waitForSyncErr_no_spec (sp : Spec ops) (hops : ops = waitForSyncErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine call_refutes sp rfl hc rfl .waitForSync (fun _ => trivial) fun s w h => ?_
  simp only [Spec.runScript, waitForSyncErrOps, waitForSyncErr, call, pure_bind, wp_pure] at h
  obtain ⟨x, hx, -⟩ := h
  cases hx

/-- No instance accepts a start_sync that returns an error on a healthy run. -/
theorem startSyncErr_no_spec (sp : Spec ops) (hops : ops = startSyncErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine call_refutes sp rfl hc rfl .startSync (fun _ => trivial) fun s w h => ?_
  simp only [Spec.runScript, startSyncErrOps, startSyncErr, call, pure_bind, wp_pure] at h
  obtain ⟨x, hx, -⟩ := h
  cases hx

/-- No instance accepts a sync that syncs and then reports an error. -/
theorem syncThenErr_no_spec (sp : Spec ops) (hops : ops = syncThenErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine call_refutes sp rfl hc rfl .sync (fun _ => trivial) fun s w h => ?_
  have he : Spec.runScript syncThenErrOps [.sync] s =
      call (Writer.sync s) >>= fun _ => pure (.Err .BlobInsufficientLength) := by
    simp only [Spec.runScript, syncThenErrOps, syncThenErr, call, bind_assoc, pure_bind]
  rw [he, wp_bind] at h
  refine wp_none (wp_mono h (fun _ _ hx => ?_) id (fun _ h => h) id)
  rw [Post.bind_ok, wp_pure] at hx
  obtain ⟨x, hx, -⟩ := hx
  cases hx

/-- No instance accepts a wait_for_sync that never returns. -/
theorem waitForSyncDiv_no_spec (sp : Spec ops) (hops : ops = waitForSyncDivOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine call_refutes sp rfl hc rfl .waitForSync (fun _ => trivial) fun s w h => ?_
  simp only [Spec.runScript, waitForSyncDivOps, waitForSyncDiv, call] at h
  rw [wp_bind, wp_bind, wp_div] at h
  exact h

/-- No instance accepts a sync that aborts the process on a healthy run. -/
theorem syncAbort_no_spec (sp : Spec ops) (hops : ops = syncAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine call_refutes sp rfl hc rfl .sync (fun _ => trivial) fun s w h => ?_
  simp only [Spec.runScript, syncAbortOps, syncAbort, call] at h
  rw [wp_bind, wp_bind, wp_abort] at h
  exact h

/-- No instance accepts a seal that returns an error on a healthy run. -/
theorem sealErr_no_spec (sp : Spec ops) (hops : ops = sealErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  have hH : M.Healthy (call (sealErrOps.«seal» s)) w := by
    simp only [call, sealErrOps, sealErr, pure_bind]
    exact M.healthy_pure _ _
  have h := sp.seal_healthy _ s w hu hH
  simp only [sealErrOps, sealErr, call, pure_bind, wp_pure] at h
  obtain ⟨x, hx, -⟩ := h
  cases hx

/-- No instance accepts a start_sync that keeps a failure mark and a wait_for_sync that reports
it: a failure reported on a healthy run that no request had. -/
theorem markReport_no_spec (sp : Spec ops) (hops : ops = markReportOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  obtain ⟨s, w, hu⟩ := exists_unfailed sp rfl hc rfl
  have hH : M.Healthy (Spec.runScript markReportOps [.startSync, .waitForSync] s) w := by
    simp only [Spec.runScript, markReportOps, startSyncMarks, waitForSyncReports, call,
      pure_bind, Writer.withSyncState]
    exact M.healthy_pure _ _
  have h := sp.script_healthy hu [.startSync, .waitForSync] trivial hH
  simp only [Spec.runScript, markReportOps, startSyncMarks, waitForSyncReports, call, pure_bind,
    Writer.withSyncState, wp_pure] at h
  obtain ⟨x, hx, -⟩ := h
  cases hx

end noInstance


/-! ## Wrong replays -/

section replay

open commonware_runtime.utils.buffer.paged.read (Replay)

/-- `Sealed::replay` mutated: it returns Err `OffsetOverflow`. -/
def sealedReplayErr (_x : sealed.Sealed Blob) (_bs : core.num.nonzero.NonZero Usize)
    (_o : commonware_runtime.ReadOptions) : M (RRes (Replay Blob)) :=
  pure (.Err .OffsetOverflow)

/-- The replay clause rejects `sealedReplayErr` at every handle whose stored pages fit `u64`. -/
theorem sealedReplayErr_breaks_sealedReplay
    {v : SealedView} {x : sealed.Sealed Blob} {w : World} (bs : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (_h : realSpec.SRep v x w)
    (hfit : (v.ps + 12) * ((v.bytes.size + v.ps - 1) / v.ps) < 2 ^ 64) :
    ¬ wp (sealedReplayErr x bs o)
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧
          ((v.ps + 12) * ((v.bytes.size + v.ps - 1) / v.ps) < 2 ^ 64 →
            ∃ y, r = .Ok y ∧ realSpec.RRep ⟨v.bytes, 0, 0, false⟩ y w') ∧
          (2 ^ 64 ≤ (v.ps + 12) * ((v.bytes.size + v.ps - 1) / v.ps) →
            r = .Err .OffsetOverflow)
        crash := fun w' => w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  intro hw
  rw [sealedReplayErr, wp_pure] at hw
  obtain ⟨-, -, h, -⟩ := hw
  obtain ⟨y, hy, -⟩ := h hfit
  cases hy

/-- `Replay::seek_to` mutated as it behaved before a replay ended at its range: Ok, and the
replay left as it was, so a seek to the end does not exhaust it. -/
def replaySeekStay (r : Replay Blob) (_off : U64) : M (RRes Unit × Replay Blob) :=
  pure (.Ok (), r)

/-- The seek clause rejects `replaySeekStay` at a replay of no bytes at position 0, not
exhausted, sought to its end: it must then be exhausted (`replayIsExhausted_spec`). -/
theorem replaySeekStay_breaks_seek
    {r : Replay Blob} {w : World} (h : realSpec.RRep ⟨#[], 0, 0, false⟩ r w) :
    ¬ wp (replaySeekStay r 0)
      { ok := fun res w' =>
          ((#[] : Bytes).size < (0 : U64).toNat →
            res = (.Err .BlobInsufficientLength, r) ∧ w' = w) ∧
          ((0 : U64).toNat ≤ (#[] : Bytes).size → res.1 = .Ok () ∧
            realSpec.RRep ⟨#[], (0 : U64).toNat, 0,
              decide ((#[] : Bytes).size ≤ (0 : U64).toNat)⟩ res.2 w' ∧
            w'.disk = w.disk ∧ w'.pending = w.pending) } w := by
  intro hw
  rw [replaySeekStay, wp_pure] at hw
  obtain ⟨-, h2⟩ := hw
  obtain ⟨-, h3, -⟩ := h2 (Nat.zero_le _)
  have e1 := realSpec.replayIsExhausted_spec _ _ _ h
  have e2 := realSpec.replayIsExhausted_spec _ _ _ h3
  have := pure_inj (e1.symm.trans e2)
  simp at this

/-- `Replay::ensure` mutated: it answers Ok(true) and buffers nothing. -/
def replayEnsureNoFill (r : Replay Blob) (_n : Usize) : M (Future (RRes Bool × Replay Blob)) :=
  pure (pure (.Ok true, r))

/-- The ensure clause rejects `replayEnsureNoFill` at every replay that buffers no byte, asked
for one: Ok(true) needs that byte buffered (`replayRemaining_spec`). -/
theorem replayEnsureNoFill_breaks_ensure
    {q : ReplayView} {r : Replay Blob} {w : World} (I : Disk → Prop) (h : realSpec.RRep q r w)
    (h0 : q.buffered = 0) :
    ¬ wp (call (replayEnsureNoFill r 1))
      { ok := fun res w' => CrashSafe I w' ∧ ∃ q', realSpec.RRep q' res.2 w' ∧
          q'.bytes = q.bytes ∧ q'.pos = q.pos ∧
          ((res.1 = .Ok true ∧ (1 : Usize).val.toNat ≤ q'.buffered) ∨
            (res.1 = .Ok false ∧ q'.exhausted = true ∧ q'.buffered < (1 : Usize).val.toNat) ∨
            ∃ e, res.1 = .Err e)
        crash := CrashSafe I } w := by
  intro hw
  simp only [call, replayEnsureNoFill, pure_bind, wp_pure] at hw
  obtain ⟨-, q', h', -, -, hres⟩ := hw
  obtain ⟨n1, e1, hn1⟩ := realSpec.replayRemaining_spec _ _ _ h
  obtain ⟨n2, e2, hn2⟩ := realSpec.replayRemaining_spec _ _ _ h'
  have := pure_inj (e1.symm.trans e2)
  subst this
  have h1 : (1 : Usize).val.toNat = 1 := rfl
  rcases hres with ⟨-, hle⟩ | ⟨hx, -⟩ | ⟨e, he⟩
  · omega
  · cases hx
  · cases he

/-- `Replay::blob_size` mutated: it returns 1. -/
def replayBlobSizeBad (_r : Replay Blob) : M U64 := pure 1

/-- The blob size clause rejects `replayBlobSizeBad` at every replay of no bytes. -/
theorem replayBlobSizeBad_breaks_blobSize
    {q : ReplayView} {r : Replay Blob} {w : World} (_h : realSpec.RRep q r w)
    (h0 : q.bytes.size = 0) : ¬ ∃ n, replayBlobSizeBad r = pure n ∧ n.toNat = q.bytes.size := by
  rintro ⟨n, he, hn⟩
  have h1 : (1 : U64) = n := pure_inj he
  subst h1
  rw [h0] at hn
  cases hn

/-- `Replay::is_exhausted` mutated: it answers true. -/
def replayIsExhaustedBad (_r : Replay Blob) : M Bool := pure true

/-- The exhaustion clause rejects `replayIsExhaustedBad` at every replay that is not
exhausted. -/
theorem replayIsExhaustedBad_breaks
    {q : ReplayView} {r : Replay Blob} {w : World} (_h : realSpec.RRep q r w)
    (hq : q.exhausted = false) : ¬ replayIsExhaustedBad r = pure q.exhausted := by
  intro he
  rw [hq] at he
  cases pure_inj he

/-- `bytes::Buf::remaining` of a replay mutated: it answers 1. -/
def replayRemainingBad (_r : Replay Blob) : M Usize := pure 1

/-- The remaining clause rejects `replayRemainingBad` at every replay that buffers no byte. -/
theorem replayRemainingBad_breaks
    {q : ReplayView} {r : Replay Blob} {w : World} (_h : realSpec.RRep q r w)
    (hq : q.buffered = 0) :
    ¬ ∃ n, replayRemainingBad r = pure n ∧ n.val.toNat = q.buffered := by
  rintro ⟨n, he, hn⟩
  have h1 : (1 : Usize) = n := pure_inj he
  subst h1
  rw [hq] at hn
  cases hn

/-- `bytes::Buf::chunk` of a replay mutated: it yields the byte 0. -/
def replayChunkBad (_r : Replay Blob) : M (Array U8) := pure #[0]

/-- The chunk clause rejects `replayChunkBad` at every replay that buffers no byte. -/
theorem replayChunkBad_breaks
    {q : ReplayView} {r : Replay Blob} {w : World} (_h : realSpec.RRep q r w)
    (hq : q.buffered = 0) :
    ¬ wp (replayChunkBad r)
      { ok := fun c w' => w' = w ∧
          c.toList <+: (q.bytes.extract q.pos (q.pos + q.buffered)).toList } w := by
  intro hw
  rw [replayChunkBad, wp_pure] at hw
  obtain ⟨-, hp⟩ := hw
  rw [hq, Nat.add_zero] at hp
  simp at hp

/-- `bytes::Buf::advance` of a replay mutated: it marks the replay exhausted. -/
def replayAdvanceDone (r : Replay Blob) (_cnt : Usize) : M (Unit × Replay Blob) :=
  pure ((), r.withDone true)

/-- The advance clause rejects `replayAdvanceDone` at every replay that is not exhausted,
advanced by no byte: the replay keeps its flag (`replayIsExhausted_spec`). -/
theorem replayAdvanceDone_breaks
    {q : ReplayView} {r : Replay Blob} {w : World} (_h : realSpec.RRep q r w)
    (hq : q.exhausted = false) :
    ¬ wp (replayAdvanceDone r 0)
      { ok := fun res w' =>
          realSpec.RRep ⟨q.bytes, q.pos + (0 : Usize).val.toNat,
            q.buffered - (0 : Usize).val.toNat, q.exhausted⟩ res.2 w' ∧
          w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  intro hw
  rw [replayAdvanceDone, wp_pure] at hw
  obtain ⟨h', -, -⟩ := hw
  have e := realSpec.replayIsExhausted_spec _ _ _ h'
  simp only [hq] at e
  have := pure_inj ((PagedRead.replay_is_exhausted (r.withDone true)).symm.trans e)
  cases this

end replay

/-! ## Reads that fail a read of no byte past the end -/

/-- A reader mutated to fail every read that starts past the end of the bytes, also one of no
byte: it asks the size through the public `size`, then fails or does the real read. -/
def pastFails {α : Type} (size : M U64) (off : U64) (fail : α) (real : M α) : M α := do
  let n ← size
  if n.toNat < off.toNat then pure fail else real

theorem pastFails_past {α : Type} {size : M U64} {n off : U64} {fail : α} {real : M α}
    (hn : size = pure n) (hpast : n.toNat < off.toNat) :
    pastFails size off fail real = pure fail := by
  simp [pastFails, hn, hpast]

/-- `Writer::read_into` mutated by `pastFails`. -/
def readFailsPast (s : Writer Blob Append) (buf : Array U8) (off : U64) :
    M (Future (RRes Unit × Array U8)) :=
  pastFails (Writer.size s) off (pure (.Err .BlobInsufficientLength, buf))
    (Writer.read_into s buf off)

/-- The read clause rejects `readFailsPast` at every writer and offset past its bytes: it fails the
read of an empty buffer there, which the clause says returns Ok. -/
theorem readFailsPast_breaks_read {a : View} {s : Writer Blob Append} {w : World} {off : U64}
    (h : realSpec.Rep a s w) (hpast : a.bytes.size < off.toNat) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (call (readFailsPast s #[] off))
      { ok := fun r w' =>
          r = (.Ok (), a.bytes.extract off.toNat (off.toNat + (#[] : Array U8).size)) ∧
          realSpec.Rep a s w' } w := by
  obtain ⟨n, hn, hsz⟩ := realSpec.size_spec a s w h
  have hn' : Writer.size s = pure n := hn
  intro hw
  rw [show call (readFailsPast s #[] off) = pure (.Err .BlobInsufficientLength, #[]) by
      simp only [call, readFailsPast, pastFails_past (off := off) hn' (by omega),
        pure_bind],
    wpv_pure] at hw
  simp at hw

/-- `Writer::try_read_sync_into` mutated by `pastFails`. -/
def tryReadFailsPast (s : Writer Blob Append) (buf : Array U8) (off : U64) : M (Bool × Array U8) :=
  pastFails (Writer.size s) off (false, buf) (Writer.try_read_sync_into s buf off)

/-- The try_read_sync_into clause rejects `tryReadFailsPast` at every writer and offset past its
bytes: it answers false for an empty buffer there, which the clause says gets true. -/
theorem tryReadFailsPast_breaks_tryRead {a : View} {s : Writer Blob Append} {w : World} {off : U64}
    (h : realSpec.Rep a s w) (hpast : a.bytes.size < off.toNat) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (tryReadFailsPast s #[] off)
      { ok := fun r w' =>
          r = (true, a.bytes.extract off.toNat (off.toNat + (#[] : Array U8).size)) ∧
          realSpec.Rep a s w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  obtain ⟨n, hn, hsz⟩ := realSpec.size_spec a s w h
  have hn' : Writer.size s = pure n := hn
  intro hw
  rw [tryReadFailsPast, pastFails_past (off := off) hn' (by omega), wpv_pure] at hw
  simp at hw

/-- `Writer::read_at` mutated by `pastFails`. -/
def readAtFailsPast (s : Writer Blob Append) (off : U64) (len : Usize) :
    M (Future (RRes commonware_runtime.iobuf.bufs.IoBufs)) :=
  pastFails (Writer.size s) off (pure (.Err .BlobInsufficientLength)) (Writer.read_at s off len)

/-- The read_at clause rejects `readAtFailsPast` at every writer and offset past its bytes: it fails
the read of no byte there, which the clause says returns Ok. -/
theorem readAtFailsPast_breaks_readAt {a : View} {s : Writer Blob Append} {w : World} {off : U64}
    (h : realSpec.Rep a s w) (hpast : a.bytes.size < off.toNat) :
    ¬ wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps realSpec.load a.name a.ps a.synced) v)
      (call (readAtFailsPast s off 0))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (a.bytes.extract off.toNat (off.toNat + (0 : Usize).val.toNat)) w') ∧
          realSpec.Rep a s w' } w := by
  obtain ⟨n, hn, hsz⟩ := realSpec.size_spec a s w h
  have hn' : Writer.size s = pure n := hn
  intro hw
  rw [show call (readAtFailsPast s off 0) = pure (.Err .BlobInsufficientLength) by
      simp only [call, readAtFailsPast, pastFails_past (off := off) hn' (by omega),
        pure_bind],
    wpv_pure] at hw
  simp at hw

/-- `Sealed::read_into` mutated by `pastFails`. -/
def sealedReadFailsPast (x : sealed.Sealed Blob) (buf : Array U8) (off : U64) :
    M (Future (RRes Unit × Array U8)) :=
  pastFails (sealed.Sealed.size x) off (pure (.Err .BlobInsufficientLength, buf))
    (sealed.Sealed.read_into x buf off)

/-- The sealed read clause rejects `sealedReadFailsPast` at every handle and offset past its
bytes. -/
theorem sealedReadFailsPast_breaks_sealedRead {v : SealedView} {x : sealed.Sealed Blob} {w : World}
    {off : U64} {I : Disk → Prop} (h : realSpec.SRep v x w) (hpast : v.bytes.size < off.toNat) :
    ¬ wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (sealedReadFailsPast x #[] off))
      { ok := fun r w' =>
          r = (.Ok (), v.bytes.extract off.toNat (off.toNat + (#[] : Array U8).size)) ∧
          realSpec.SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  obtain ⟨n, hn, hsz⟩ := realSpec.sealedSize_spec v x w h
  have hn' : sealed.Sealed.size x = pure n := hn
  intro hw
  rw [show call (sealedReadFailsPast x #[] off) = pure (.Err .BlobInsufficientLength, #[]) by
      simp only [call, sealedReadFailsPast, pastFails_past (off := off) hn' (by omega),
        pure_bind],
    wpv_pure] at hw
  simp at hw

/-- `Sealed::try_read_sync_into` mutated by `pastFails`. -/
def sealedTryReadFailsPast (x : sealed.Sealed Blob) (buf : Array U8) (off : U64) :
    M (Bool × Array U8) :=
  pastFails (sealed.Sealed.size x) off (false, buf) (sealed.Sealed.try_read_sync_into x buf off)

/-- The sealed try_read_sync_into clause rejects `sealedTryReadFailsPast` at every handle and offset
past its bytes. -/
theorem sealedTryReadFailsPast_breaks_sealedTryRead {v : SealedView} {x : sealed.Sealed Blob}
    {w : World} {off : U64} {I : Disk → Prop} (h : realSpec.SRep v x w)
    (hpast : v.bytes.size < off.toNat) :
    ¬ wpv (fun u => u.disk.WellFormed → CrashSafe I u) (sealedTryReadFailsPast x #[] off)
      { ok := fun r w' =>
          r = (true, v.bytes.extract off.toNat (off.toNat + (#[] : Array U8).size)) ∧
          realSpec.SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  obtain ⟨n, hn, hsz⟩ := realSpec.sealedSize_spec v x w h
  have hn' : sealed.Sealed.size x = pure n := hn
  intro hw
  rw [sealedTryReadFailsPast, pastFails_past (off := off) hn' (by omega), wpv_pure] at hw
  simp at hw

/-- `Sealed::read_at` mutated by `pastFails`. -/
def sealedReadAtFailsPast (x : sealed.Sealed Blob) (off : U64) (len : Usize) :
    M (Future (RRes commonware_runtime.iobuf.bufs.IoBufs)) :=
  pastFails (sealed.Sealed.size x) off (pure (.Err .BlobInsufficientLength))
    (sealed.Sealed.read_at x off len)

/-- The sealed read_at clause rejects `sealedReadAtFailsPast` at every handle and offset past its
bytes. -/
theorem sealedReadAtFailsPast_breaks_sealedReadAt {v : SealedView} {x : sealed.Sealed Blob}
    {w : World} {off : U64} {I : Disk → Prop} (h : realSpec.SRep v x w)
    (hpast : v.bytes.size < off.toNat) :
    ¬ wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (sealedReadAtFailsPast x off 0))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (v.bytes.extract off.toNat (off.toNat + (0 : Usize).val.toNat)) w') ∧
          realSpec.SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  obtain ⟨n, hn, hsz⟩ := realSpec.sealedSize_spec v x w h
  have hn' : sealed.Sealed.size x = pure n := hn
  intro hw
  rw [show call (sealedReadAtFailsPast x off 0) = pure (.Err .BlobInsufficientLength) by
      simp only [call, sealedReadAtFailsPast, pastFails_past (off := off) hn' (by omega),
        pure_bind],
    wpv_pure] at hw
  simp at hw

/-! ## Reads of up to `len` bytes

After the example's recovery and `append [1, 2, 3]`, a read of up to five bytes at offset 1
finds two bytes available. Into a buffer of capacity five the clauses say it returns two, and
into one of capacity zero that it panics. Each mutant below breaks one of the four clauses
there, under every instance that accepts the example's cache.

```text
 mutant                 of                     run (kernel)      breaks
 readUpToExact          Writer::read_up_to     Err               readUpTo_spec
 readUpToRoomy          Writer::read_up_to     Ok, two bytes     readUpToSmall_spec
 sealedReadUpToExact    Sealed::read_up_to     Err               sealedReadUpTo_spec
 sealedReadUpToRoomy    Sealed::read_up_to     Ok, two bytes     sealedReadUpToSmall_spec
```
-/

section upTo

variable {ops : Ops}

/-- The count a read of up to `len` bytes returns, or none for an error. -/
def upToCount (r : RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize)) : Option Nat :=
  match r with
  | .Ok x => some x.2.val.toNat
  | .Err _ => none

/-- `append [1, 2, 3]` after the example's recovery, then a read of up to five bytes at offset 1
into a new buffer of capacity `n` through `Writer::read_up_to`: the count it returns. -/
def scenUpTo (ops : Ops) (n : Usize) : M (Option (Option Nat)) :=
  afterRecovery ops none fun s => do
    let r ← call (ops.append s #[1, 2, 3])
    match r with
    | .Err _ => pure none
    | .Ok x => do
      let y ← Spec.readUpToNew ops x.1 1 5 n
      pure (some (upToCount y))

/-- The same read through `Sealed::read_up_to` of the handle `try_snapshot` returns. -/
def scenSealedUpTo (ops : Ops) (n : Usize) : M (Option (Option Nat)) :=
  afterRecovery ops none fun s => do
    let r ← call (ops.append s #[1, 2, 3])
    match r with
    | .Err _ => pure none
    | .Ok x => do
      let y ← ops.trySnapshot x.1
      match y with
      | none => pure none
      | some z => do
        let u ← Spec.sealedReadUpToNew ops z 1 5 n
        pure (some (upToCount u))

/-- The writer clause of a read with room: the read returns two bytes. -/
theorem scenUpTo_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenUpTo ops 5) (onOk fun r _ => ∀ o, r = some o → o = some 2) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ o h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1, 2, 3] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.append_spec _ s w _ hr hfit).1 (fun r w2 hr2 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨s2, v, rfl, -, hr2⟩ := hr2
  rw [Post.bind_ok]
  have h3 : (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size = 3 := by
    rw [Array.size_append, hload]
    rfl
  show wp (Spec.readUpToNew ops s2 1 5 5 >>= fun y => pure (some (upToCount y))) _ w2
  rw [wp_bind]
  have hlo : (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size / ps8.val.toNat * ps8.val.toNat ≤
      (1 : U64).toNat := by
    rw [h3]
    decide
  have hcap : min ((sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size - (1 : U64).toNat)
      (5 : Usize).val.toNat ≤ (5 : Usize).val.toNat := by
    rw [h3]
    decide
  refine wp_mono (sp.readUpTo_spec _ s2 w2 1 5 5 hr2 (Or.inr hlo) hcap (by decide)).1
    (fun y w3 hy => ?_) (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok, wp_pure]
  intro o ho
  cases ho
  obtain ⟨b, k, rfl, hk2, -⟩ := hy.1.1 (Or.inr (by
    show (1 : U64).toNat < (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size
    rw [h3]
    decide))
  show some k.val.toNat = some 2
  rw [hk2]
  show some (min ((sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size - (1 : U64).toNat)
    (5 : Usize).val.toNat) = some 2
  rw [h3]
  rfl

/-- The writer clause of a read without room: the read panics, so the scenario returns no
value. -/
theorem scenUpToSmall_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenUpTo ops 0) (onOk fun r _ => ∀ o, r = some o → False) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ o h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1, 2, 3] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.append_spec _ s w _ hr hfit).1 (fun r w2 hr2 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨s2, v, rfl, -, hr2⟩ := hr2
  rw [Post.bind_ok]
  have h3 : (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size = 3 := by
    rw [Array.size_append, hload]
    rfl
  show wp (Spec.readUpToNew ops s2 1 5 0 >>= fun y => pure (some (upToCount y))) _ w2
  rw [wp_bind]
  exact wp_mono (sp.readUpToSmall_spec _ s2 w2 1 5 0 hr2
    (by show (0 : Usize).val.toNat < min ((sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size -
      (1 : U64).toNat) (5 : Usize).val.toNat; rw [h3]; decide))
    (fun _ _ h => h.elim) (fun _ => trivial) (fun _ h => h.elim) (fun h => h.elim)

/-- The sealed clause of a read with room: the read returns two bytes. -/
theorem scenSealedUpTo_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenSealedUpTo ops 5) (onOk fun r _ => ∀ o, r = some o → o = some 2) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ o h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1, 2, 3] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.append_spec _ s w _ hr hfit).1 (fun r w2 hr2 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨s2, v, rfl, -, hr2⟩ := hr2
  rw [Post.bind_ok]
  have h3 : (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size = 3 := by
    rw [Array.size_append, hload]
    rfl
  show wp (ops.trySnapshot s2 >>= fun y => match y with
    | none => pure none
    | some z => Spec.sealedReadUpToNew ops z 1 5 5 >>= fun u => pure (some (upToCount u))) _ w2
  rw [wp_bind]
  refine wp_mono (sp.trySnapshot_spec _ s2 w2 hr2).1 (fun y w3 hy => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨⟨z, rfl, hb⟩, -, -⟩ := hy
  have hz := (sp.both_rep _ _ _ _ _ hb).2
  rw [Post.bind_ok]
  show wp (Spec.sealedReadUpToNew ops z 1 5 5 >>= fun u => pure (some (upToCount u))) _ w3
  rw [wp_bind]
  have hlo : (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size / ps8.val.toNat * ps8.val.toNat ≤
      (1 : U64).toNat := by
    rw [h3]
    decide
  have hcap : min ((sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size - (1 : U64).toNat)
      (5 : Usize).val.toNat ≤ (5 : Usize).val.toNat := by
    rw [h3]
    decide
  refine wp_mono (sp.sealedReadUpTo_spec _ z w3 1 5 5 (fun _ => True) hz (Or.inr hlo) hcap
    (by decide) (fun _ _ => trivial)).1
    (fun u w4 hu => ?_) (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok, wp_pure]
  intro o ho
  cases ho
  obtain ⟨b, k, rfl, hk2, -⟩ := hu.1.1 (Or.inr (by
    show (1 : U64).toNat < (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size
    rw [h3]
    decide))
  show some k.val.toNat = some 2
  rw [hk2]
  show some (min ((sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size - (1 : U64).toNat)
    (5 : Usize).val.toNat) = some 2
  rw [h3]
  rfl

/-- The sealed clause of a read without room: the read panics. -/
theorem scenSealedUpToSmall_wp (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (hload : (sp.load ps8.val.toNat #[]).size = 0) :
    wp (scenSealedUpTo ops 0) (onOk fun r _ => ∀ o, r = some o → False) exW1 := by
  refine afterRecovery_wp sp hps hc (fun _ o h => by cases h) fun s w hr => ?_
  have hfit : (sp.load ps8.val.toNat #[]).size % ps8.val.toNat + (#[1, 2, 3] : Array U8).size <
      ps8.val.toNat := by
    rw [hload]
    decide
  rw [wp_bind]
  refine wp_mono (sp.append_spec _ s w _ hr hfit).1 (fun r w2 hr2 => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨s2, v, rfl, -, hr2⟩ := hr2
  rw [Post.bind_ok]
  have h3 : (sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size = 3 := by
    rw [Array.size_append, hload]
    rfl
  show wp (ops.trySnapshot s2 >>= fun y => match y with
    | none => pure none
    | some z => Spec.sealedReadUpToNew ops z 1 5 0 >>= fun u => pure (some (upToCount u))) _ w2
  rw [wp_bind]
  refine wp_mono (sp.trySnapshot_spec _ s2 w2 hr2).1 (fun y w3 hy => ?_) (fun h => h.elim)
    (fun _ _ => trivial) (fun h => h.elim)
  obtain ⟨⟨z, rfl, hb⟩, -, -⟩ := hy
  have hz := (sp.both_rep _ _ _ _ _ hb).2
  rw [Post.bind_ok]
  show wp (Spec.sealedReadUpToNew ops z 1 5 0 >>= fun u => pure (some (upToCount u))) _ w3
  rw [wp_bind]
  exact wp_mono (sp.sealedReadUpToSmall_spec _ z w3 1 5 0 hz
    (by show (0 : Usize).val.toNat < min ((sp.load ps8.val.toNat #[] ++ #[1, 2, 3]).size -
      (1 : U64).toNat) (5 : Usize).val.toNat; rw [h3]; decide))
    (fun _ _ h => h.elim) (fun _ => trivial) (fun _ h => h.elim) (fun h => h.elim)

/-- `Writer::read_up_to` mutated to fail when fewer than `len` bytes are available, as
`read_at` does: it asks the size through the public `size`. -/
def readUpToExact (s : Writer Blob Append) (off : U64) (len : Usize)
    (b : commonware_runtime.iobuf.buf.IoBufMut) :
    M (Future (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize))) := do
  let n ← Writer.size s
  if n.toNat < off.toNat + len.val.toNat then pure (pure (.Err .BlobInsufficientLength))
  else Writer.read_up_to s off len b

/-- `Writer::read_up_to` mutated to make room for `len` bytes: it reads into a new buffer of
capacity `len` in place of the caller's, so it never panics at the index. -/
def readUpToRoomy (s : Writer Blob Append) (off : U64) (len : Usize)
    (_b : commonware_runtime.iobuf.buf.IoBufMut) :
    M (Future (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize))) := do
  let b ← commonware_runtime.iobuf.buf.IoBufMut.with_capacity len
  Writer.read_up_to s off len b

/-- `Sealed::read_up_to` mutated as `readUpToExact`. -/
def sealedReadUpToExact (x : sealed.Sealed Blob) (off : U64) (len : Usize)
    (b : commonware_runtime.iobuf.buf.IoBufMut) :
    M (Future (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize))) := do
  let n ← sealed.Sealed.size x
  if n.toNat < off.toNat + len.val.toNat then pure (pure (.Err .BlobInsufficientLength))
  else sealed.Sealed.read_up_to x off len b

/-- `Sealed::read_up_to` mutated as `readUpToRoomy`. -/
def sealedReadUpToRoomy (x : sealed.Sealed Blob) (off : U64) (len : Usize)
    (_b : commonware_runtime.iobuf.buf.IoBufMut) :
    M (Future (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize))) := do
  let b ← commonware_runtime.iobuf.buf.IoBufMut.with_capacity len
  sealed.Sealed.read_up_to x off len b

/-- The operations of the generated writer with `readUpToExact`. -/
noncomputable def upToExactOps : Ops := { realOps with readUpTo := readUpToExact }

/-- The operations of the generated writer with `readUpToRoomy`. -/
noncomputable def upToRoomyOps : Ops := { realOps with readUpTo := readUpToRoomy }

/-- The operations of the generated writer with `sealedReadUpToExact`. -/
noncomputable def sealedUpToExactOps : Ops :=
  { realOps with sealedReadUpTo := sealedReadUpToExact }

/-- The operations of the generated writer with `sealedReadUpToRoomy`. -/
noncomputable def sealedUpToRoomyOps : Ops :=
  { realOps with sealedReadUpTo := sealedReadUpToRoomy }

theorem upToExact_chk :
    runOk (scenUpTo upToExactOps 5) exW1 (fun a _ => decide (a = some none)) = true := by
  decide +kernel

theorem upToRoomy_chk :
    runOk (scenUpTo upToRoomyOps 0) exW1 (fun a _ => decide (a = some (some 2))) = true := by
  decide +kernel

theorem sealedUpToExact_chk :
    runOk (scenSealedUpTo sealedUpToExactOps 5) exW1 (fun a _ => decide (a = some none)) =
      true := by
  decide +kernel

theorem sealedUpToRoomy_chk :
    runOk (scenSealedUpTo sealedUpToRoomyOps 0) exW1
      (fun a _ => decide (a = some (some 2))) = true := by
  decide +kernel

/-- No instance of the interface accepts a read_up_to that fails when fewer than `len` bytes are
available: the clause says the read of up to five bytes returns the two there are. -/
theorem readUpToExact_no_spec (sp : Spec ops) (hops : ops = upToExactOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenUpTo_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk upToExact_chk
  unfold wp at h
  rw [hr] at h
  exact absurd (h none (of_decide_eq_true ha)) (by decide)

/-- No instance of the interface accepts a read_up_to that makes room for the bytes: the clause
says a read into a buffer of capacity zero panics. -/
theorem readUpToRoomy_no_spec (sp : Spec ops) (hops : ops = upToRoomyOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenUpToSmall_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk upToRoomy_chk
  unfold wp at h
  rw [hr] at h
  exact h (some 2) (of_decide_eq_true ha)

/-- No instance of the interface accepts a sealed read_up_to that fails when fewer than `len`
bytes are available. -/
theorem sealedReadUpToExact_no_spec (sp : Spec ops) (hops : ops = sealedUpToExactOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenSealedUpTo_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk sealedUpToExact_chk
  unfold wp at h
  rw [hr] at h
  exact absurd (h none (of_decide_eq_true ha)) (by decide)

/-- No instance of the interface accepts a sealed read_up_to that makes room for the bytes. -/
theorem sealedReadUpToRoomy_no_spec (sp : Spec ops) (hops : ops = sealedUpToRoomyOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  have h := scenSealedUpToSmall_wp sp rfl hc (load_empty sp rfl hc rfl)
  obtain ⟨a, w', hr, ha⟩ := result_of_chk sealedUpToRoomy_chk
  unfold wp at h
  rw [hr] at h
  exact h (some 2) (of_decide_eq_true ha)

end upTo

end Commonware.Proofs.Interface.Paged.Real

#interface_statements_refused
  Commonware.Proofs.Interface.Paged.Real.readAtViaView
  Commonware.Proofs.Interface.Paged.Real.readAtViaChunks
  Commonware.Proofs.Interface.Paged.Real.readAtViaMatch
  Commonware.Proofs.Interface.Paged.Real.readAtViaFields
  Commonware.Proofs.Interface.Paged.Real.readAtViaIter

/-! ## The statements of the paged interface name no private code -/

#interface_statements
  Commonware.Proofs.Interface.PagedSpec
  Commonware.Proofs.Interface.PagedReal
  Commonware.Proofs.Interface.Paged.Real.recover_premises
