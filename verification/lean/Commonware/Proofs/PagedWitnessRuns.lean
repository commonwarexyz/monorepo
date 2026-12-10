import Commonware.Proofs.Interface.PagedMutants

/-!
# Runs of the paged example, computed by the kernel

The runs on which `Interface/PagedWitness.lean` meets the premises of the paged statements: the
generated functions on the example (`exW1`: one empty blob file, the cache `exCache 0` of page
size 8, an oracle that answers 0 forever). Each `_chk` theorem is a run the kernel computed. The
scenario programs take the cache and the read options as arguments, so that a statement can name
them without naming how the example cache is built.

```text
 run                  calls                                        what it returns
 exOpen_chk           Recovery::open                               Ok
 exTrim_chk           open, recoverable_prefix_len, truncate       a recovery handle
 exRecover_chk        the recovery calls                           Ok
 exStarted_chk        the recovery calls, start_sync               a writer
 exSnap_chk           the recovery calls, try_snapshot             a writer and a sealed handle
 exReplay_chk         the recovery calls, try_snapshot,            a replay
                      Sealed::replay
 exNewRun_open        Storage::open in a new run on a crash state  Ok (by reopen_ok: the kernel
                      of exW1 with the memory of exW1              does not reduce String.all)
 ex_healthy           the example run of ex_run_ok                 healthy: zeros, finite misses
 exSealAbort_chk      Writer::seal of the recovered writer, its    a crash: the clone of the blob's
                      blob's count at isize::MAX + 1 (exCrowd)     Arc aborts
```

The wrong recoveries at the end (an open, a scan or a truncate that returns an error, aborts,
panics or never returns on a healthy run) are refused by `open_healthy`, `scan_healthy` and
`truncate_healthy` on this example.
-/

namespace Commonware.Prog

variable {α : Type}

/-- A run that returns from a tree runs the same polls in every larger tree. -/
theorem misses_eq_of_le_run {p q : Prog α} (h : p.le q) {w : World} {a : α} {w' : World}
    (hr : p.run w = .ok a w') : q.misses w = p.misses w := by
  induction h generalizing w with
  | div _ => simp at hr
  | ret _ => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | op e k k' _ ih =>
    rw [run_op] at hr
    simp only [misses]
    cases hx : w.exec e with
    | next r w1 =>
      rw [hx] at hr
      simp only [ih r hr]
    | crash w1 => rfl
    | hang => rfl
  | mark _ _ _ _ ih => exact ih hr

end Commonware.Prog

namespace M

variable {α : Type}

/-- A run that returns within some fuel misses a bounded number of polls at every fuel. -/
theorem misses_bounded {m : M α} {w : World} {n0 : Nat} {a : α} {w' : World}
    (h : m.run n0 w = .ok a w') : ∃ B, ∀ n, (m.tree n).misses w ≤ B :=
  ⟨(m.tree n0).misses w, fun n => by
    rcases Nat.le_total n n0 with hn | hn
    · exact Commonware.Prog.misses_le_of_le (m.mono_le hn) w
    · exact Nat.le_of_eq (Commonware.Prog.misses_eq_of_le_run (m.mono_le hn) h)⟩

end M

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Metadata.Real (bytesAt)
open Commonware.Proofs.PagedInv (handles CountKept held_rest syncRel_rest dataOf)
open Commonware.Proofs.PagedClient (Live)

/-! ## The scenario programs -/

/-- Whether a call returned Ok. -/
def okR {α : Type} : RRes α → Bool
  | .Ok _ => true
  | .Err _ => false

/-- `Recovery::open`, `recoverable_prefix_len` from 0 and `Recovery::truncate` to its result on
the example's empty blob, with cache `cr` and read options `o`: the recovery handle that
truncate returns, if every call returned Ok. -/
def exTrim (ops : Ops) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions) :
    M (Option (Writer Blob Recovering)) := do
  match ← call (ops.open ⟨0⟩ 0 0 cr) with
  | .Err _ => pure none
  | .Ok r =>
    match ← call (ops.scan r 0 exBuf o) with
    | .Err _ => pure none
    | .Ok k =>
      match ← call (ops.truncate r k) with
      | .Err _ => pure none
      | .Ok r' => pure (some r')

/-- `Writer::start_sync` after the recovery calls on the example's empty blob, with cache `cr`
and read options `o`: the writer it returns. -/
def exStarted (ops : Ops) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions) :
    M (Option (Writer Blob Append)) := do
  match ← Spec.recoverRun ops ⟨0⟩ 0 0 cr exBuf o with
  | .Err _ => pure none
  | .Ok s =>
    match ← call (ops.startSync s) with
    | .Err _ => pure none
    | .Ok x => pure (some x.1)

/-- `Writer::try_snapshot` after the recovery calls on the example's empty blob, with cache
`cr` and read options `o`: the writer and the sealed handle. -/
def exSnap (ops : Ops) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions) :
    M (Option (Writer Blob Append × sealed.Sealed Blob)) := do
  match ← Spec.recoverRun ops ⟨0⟩ 0 0 cr exBuf o with
  | .Err _ => pure none
  | .Ok s =>
    match ← ops.trySnapshot s with
    | none => pure none
    | some x => pure (some (s, x))

/-- `Sealed::replay` of the sealed handle that `try_snapshot` returns after the recovery calls on
the example's empty blob, with cache `cr` and read options `o`: the replay. -/
def exReplay (ops : Ops) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions) :
    M (Option (read.Replay Blob)) := do
  match ← exSnap ops cr o with
  | none => pure none
  | some (_, x) =>
    match ← ops.sealedReplay x exBuf o with
    | .Err _ => pure none
    | .Ok y => pure (some y)

/-! ## The runs -/

theorem exOpen_chk :
    runOk (call (realOps.open ⟨0⟩ 0 0 (exCache ⟨0⟩))) exW1 (fun r _ => okR r) = true := by
  decide +kernel

theorem exTrim_chk :
    runOk (exTrim realOps (exCache ⟨0⟩) exOpts) exW1 (fun r _ => r.isSome) = true := by
  decide +kernel

theorem exRecover_chk :
    runOk (Spec.recoverRun realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts) exW1
      (fun r _ => okR r) = true := by
  decide +kernel

theorem exStarted_chk :
    runOk (exStarted realOps (exCache ⟨0⟩) exOpts) exW1 (fun r _ => r.isSome) = true := by
  decide +kernel

theorem exSnap_chk :
    runOk (exSnap realOps (exCache ⟨0⟩) exOpts) exW1 (fun r _ => r.isSome) = true := by
  decide +kernel

theorem exReplay_chk :
    runOk (exReplay realOps (exCache ⟨0⟩) exOpts) exW1 (fun r _ => r.isSome) = true := by
  decide +kernel

/-- The new run of the example: a reboot of the crash state `cutDisk exW1`, whose caller holds
the memory of `exW1` (the id counter of its cache among it). -/
def exNewRun : World := rebootMem (cutDisk exW1) (fun _ => 0) exW1.cells exW1.weak exW1.views

/-- The blob of the example in the new run: its file, whose open leaves version 0 and holds no
lease. -/
theorem exNewRun_file : ∃ id f, exNewRun.disk.find ⟨exName.partition, exName.name⟩ = some (id, f) ∧
    f.version = some 0 ∧ f.lease ≠ .held := by
  have h : (exNewRun.disk.find ⟨exName.partition, exName.name⟩).all
      (fun x => decide (x.2.version = some 0) && !decide (x.2.lease = .held)) = true ∧
      (exNewRun.disk.find ⟨exName.partition, exName.name⟩).isSome = true := by
    decide +kernel
  obtain ⟨hall, hsome⟩ := h
  obtain ⟨⟨id, f⟩, hf⟩ := Option.isSome_iff_exists.mp hsome
  rw [hf] at hall
  simp only [Option.all_some, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true',
    decide_eq_false_iff_not] at hall
  exact ⟨id, f, hf, hall.1, hall.2⟩

/-- `Storage::open` of the example's blob in the new run returns Ok: the blob is known and no
open holds it (`reopen_ok`), and the oracle injects no failure. -/
theorem exNewRun_open : ∃ (b : Blob) (size : U64) (w' : World),
    (call (commonware_runtime.Storage.«open» (default : Storage) exName.partition
      exName.name)).result exNewRun = .ok (.Ok (b, size)) w' := by
  have he : call (commonware_runtime.Storage.«open» (default : Storage) exName.partition
      exName.name) = openFut (default : Storage) exName.partition exName.name := by
    unfold call; rw [storage_open, pure_bind]
  obtain ⟨id, f, hfind, hver, hlease⟩ := exNewRun_file
  have hv : validPartition exName.partition = true := by simp [exName, validPartition]
  have hn : namesFit exName.partition (some exName.name) = true := by
    first | decide | rfl | simp [exName, namesFit]
  have h : wp (openFut (default : Storage) exName.partition exName.name)
      { ok := fun r _ => okR r = true } exNewRun := by
    rw [wp_openFut rfl ⟨by simp [exNewRun, rebootMem, reboot],
      by simp [exNewRun, rebootMem, reboot]⟩]
    have h0 : exNewRun.tape exNewRun.pos = 0 := rfl
    simp only [h0, Nat.zero_ne_one, ↓reduceIte]
    intro r hr
    have hc := reopen_ok exNewRun.disk exName.partition exName.name 0 0
      (exNewRun.disk.mark (.open exName.partition exName.name 0 0)) []
      (fun j => exNewRun.tape (exNewRun.pos + 1 + j)) id f 0 hfind hver (Nat.le_refl _)
      (Nat.le_refl _) hlease hv hn rfl
    unfold World.completion at hr
    rw [h0, show World.fateOf 0 = none from rfl, hc] at hr
    injection hr with hr'
    rw [← hr']
    rfl
  rw [he]
  unfold wp at h
  revert h
  cases hm : (openFut (default : Storage) exName.partition exName.name).result exNewRun with
  | ok r w' =>
    intro h
    cases r with
    | Ok x => exact ⟨x.1, x.2, w', rfl⟩
    | Err e => simp [Post.holds, okR] at h
  | _ => intro h; simp [Post.holds] at h

/-- The tape of the example answers 0 from its position on. -/
theorem exW1_zeros : exW1.Zeros := by
  obtain ⟨⟨m, vs, he⟩, -, -⟩ := exW1_counter.2
  intro i
  rw [he]
  rfl

/-- The run of the example is healthy: its oracle answers 0 forever, and the run returns within
the fuel the kernel computed it with, so its polls miss a bounded number of times. -/
theorem ex_healthy : (Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
    [.append #[1, 2, 3], .sync]).Healthy exW1 := by
  have h := ex_run_ok
  revert h
  cases hr : (Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts
    [.append #[1, 2, 3], .sync]).run 100 exW1 with
  | ok r w' => exact fun _ => M.healthy_of_zeros exW1_zeros (M.misses_bounded hr)
  | _ => intro h; simp [okOf] at h

/-! ## A seal that aborts -/

/-- `isize::MAX + 1` references. -/
def crowd : Usize := ⟨(9223372036854775808 : UInt64)⟩

/-- A live writer stays live when the count cell of its blob holds another positive count: no
invariant of the writer reads the count beyond its being at least one. -/
theorem live_setCount {s : Writer Blob Append} {w : World} {nm : BlobName} {A S : Bytes}
    (h : Live s w nm A S) (n : Usize) (hn : 1 ≤ n.val.toNat) (l : LockState) :
    Live s (w.setCell s.blob.strong.id ⟨Cell.enc n, l⟩) nm A S := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hb : Buf.Bufs w (handles s) := hi.shape.tip.bufs
  have hk : Buf.Keeps (Buf.foot w (handles s)) w (w.setCell s.blob.strong.id ⟨Cell.enc n, l⟩) :=
    PagedSealed.keeps_setCell hi.out _
  have hrest := PagedSeal.rest_setCell w s.blob.strong.id ⟨Cell.enc n, l⟩
  have hcnt : CountKept s w (w.setCell s.blob.strong.id ⟨Cell.enc n, l⟩) := fun ha ho => by
    obtain ⟨n0, l0, h0, -⟩ := ha
    exact ⟨⟨n, l, h0.setCell n l, hn⟩, by rw [Buf.foot_keeps hb hk]; exact ho⟩
  refine ⟨⟨g, hi.frame hk (held_rest hi.held hrest) (syncRel_rest hi.rel hrest) hcnt, hnm, hfull,
    ?_, hS⟩, h.small, h.fits⟩
  unfold dataOf
  rw [(hi.shape.frame hk).2]
  exact hA

/-- The writer the example's recovery returns, and its world. -/
noncomputable def exRecovered : Option (Writer Blob Append × World) :=
  match (Spec.recoverRun realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts).run 100 exW1 with
  | .ok (.Ok s) w => some (s, w)
  | _ => none

/-- That world, with `isize::MAX + 1` references to the writer's blob. -/
def exCrowd (p : Writer Blob Append × World) : World :=
  p.2.setCell p.1.blob.strong.id ⟨Cell.enc crowd, .free⟩

/-- Whether an outcome is a crash. -/
def crashOf {α : Type} (o : Outcome α) : Bool :=
  match o with
  | .crash _ => true
  | _ => false

theorem exSealAbort_chk : (match exRecovered with
    | some p => crashOf ((call (realOps.«seal» p.1)).run 100 (exCrowd p))
    | none => false) = true := by
  decide +kernel

theorem exRecovered_spec : ∃ s w1, exRecovered = some (s, w1) ∧
    (Spec.recoverRun realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts).result exW1 = .ok (.Ok s) w1 := by
  have h : exRecovered.isSome = true := by decide +kernel
  unfold exRecovered at h ⊢
  revert h
  cases hr : (Spec.recoverRun realOps ⟨0⟩ 0 0 (exCache ⟨0⟩) exBuf exOpts).run 100 exW1 with
  | ok r w1 =>
    cases r with
    | Ok s =>
      intro _
      exact ⟨s, w1, rfl, by
        rw [M.result_eq_run _ _ 100 (by rw [hr]; exact fun h => nomatch h), hr]⟩
    | Err e => intro h; simp at h
  | _ => intro h; simp at h


/-! ## Wrong recoveries are refused

A recovery call that returns an error, aborts or never returns where the generated code returns
Ok meets no instance: `open_healthy` and `scan_healthy` refuse it, on the example (an empty
blob, a cache the instance accepts, an oracle that answers 0). Each wrong call below runs no
request, so its run there is healthy.

```text
 wrong call       in place of                  on a healthy run            refused by
 openErr          Recovery::open               Err, nothing done           open_healthy
 openLateAbort    Recovery::open               its future aborts           open_healthy
 openLateDiv      Recovery::open               its future never returns    open_healthy
 scanErr          recoverable_prefix_len       Err, nothing read           scan_healthy
 scanLateAbort    recoverable_prefix_len       its future aborts           scan_healthy
 scanLateDiv      recoverable_prefix_len       its future never returns    scan_healthy
```
-/

section wrongRecovery

/-- `Recovery::open` that returns an error and does nothing. -/
def openErr (_b : Blob) (_size : U64) (_cap : Usize) (_cr : cache.CacheRef) :
    M (Future (RRes (Writer Blob Recovering))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Recovery::open` whose future aborts the process. -/
def openLateAbort (_b : Blob) (_size : U64) (_cap : Usize) (_cr : cache.CacheRef) :
    M (Future (RRes (Writer Blob Recovering))) :=
  pure M.abort

/-- `Recovery::open` whose future never returns. -/
def openLateDiv (_b : Blob) (_size : U64) (_cap : Usize) (_cr : cache.CacheRef) :
    M (Future (RRes (Writer Blob Recovering))) :=
  pure M.div

/-- `recoverable_prefix_len` that returns an error and reads nothing. -/
def scanErr (_r : Writer Blob Recovering) (_proven : U64) (_buf : core.num.nonzero.NonZero Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes U64)) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `recoverable_prefix_len` whose future aborts the process. -/
def scanLateAbort (_r : Writer Blob Recovering) (_proven : U64)
    (_buf : core.num.nonzero.NonZero Usize) (_o : commonware_runtime.ReadOptions) :
    M (Future (RRes U64)) :=
  pure M.abort

/-- `recoverable_prefix_len` whose future never returns. -/
def scanLateDiv (_r : Writer Blob Recovering) (_proven : U64)
    (_buf : core.num.nonzero.NonZero Usize) (_o : commonware_runtime.ReadOptions) :
    M (Future (RRes U64)) :=
  pure M.div

/-- `Recovery::truncate` that returns an error and does nothing. -/
def truncateErr (_r : Writer Blob Recovering) (_size : U64) :
    M (Future (RRes (Writer Blob Recovering))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Recovery::truncate` whose future aborts the process. -/
def truncateLateAbort (_r : Writer Blob Recovering) (_size : U64) :
    M (Future (RRes (Writer Blob Recovering))) :=
  pure M.abort

/-- `Recovery::truncate` whose future never returns. -/
def truncateLateDiv (_r : Writer Blob Recovering) (_size : U64) :
    M (Future (RRes (Writer Blob Recovering))) :=
  pure M.div

/-- `Recovery::truncate` whose future panics. -/
def truncateLatePanic (_r : Writer Blob Recovering) (_size : U64) :
    M (Future (RRes (Writer Blob Recovering))) :=
  pure M.panic

/-- `Recovery::truncate` that returns an error for a size below 8 bytes, a page of the
example's cache, and runs the generated function otherwise. -/
noncomputable def truncateErrShort (r : Writer Blob Recovering) (size : U64) :
    M (Future (RRes (Writer Blob Recovering))) :=
  if size.toNat < 8 then pure (pure (.Err .BlobInsufficientLength)) else realOps.truncate r size

/-- `Recovery::truncate` that aborts the process for a size below 8 bytes and runs the
generated function otherwise. -/
noncomputable def truncateAbortShort (r : Writer Blob Recovering) (size : U64) :
    M (Future (RRes (Writer Blob Recovering))) :=
  if size.toNat < 8 then pure M.abort else realOps.truncate r size

/-- The operations of the generated writer with `openErr`. -/
noncomputable def openErrOps : Ops := { realOps with «open» := openErr }
/-- The operations of the generated writer with `openLateAbort`. -/
noncomputable def openLateAbortOps : Ops := { realOps with «open» := openLateAbort }
/-- The operations of the generated writer with `openLateDiv`. -/
noncomputable def openLateDivOps : Ops := { realOps with «open» := openLateDiv }
/-- The operations of the generated writer with `scanErr`. -/
noncomputable def scanErrOps : Ops := { realOps with scan := scanErr }
/-- The operations of the generated writer with `scanLateAbort`. -/
noncomputable def scanLateAbortOps : Ops := { realOps with scan := scanLateAbort }
/-- The operations of the generated writer with `scanLateDiv`. -/
noncomputable def scanLateDivOps : Ops := { realOps with scan := scanLateDiv }
/-- The operations of the generated writer with `truncateErr`. -/
noncomputable def truncateErrOps : Ops := { realOps with truncate := truncateErr }
/-- The operations of the generated writer with `truncateLateAbort`. -/
noncomputable def truncateLateAbortOps : Ops := { realOps with truncate := truncateLateAbort }
/-- The operations of the generated writer with `truncateLateDiv`. -/
noncomputable def truncateLateDivOps : Ops := { realOps with truncate := truncateLateDiv }
/-- The operations of the generated writer with `truncateLatePanic`. -/
noncomputable def truncateLatePanicOps : Ops := { realOps with truncate := truncateLatePanic }
/-- The operations of the generated writer with `truncateErrShort`. -/
noncomputable def truncateErrShortOps : Ops := { realOps with truncate := truncateErrShort }
/-- The operations of the generated writer with `truncateAbortShort`. -/
noncomputable def truncateAbortShortOps : Ops := { realOps with truncate := truncateAbortShort }

variable {ops : Ops}

/-- An open of the example that runs no request and returns no Ok refutes every instance that
accepts the example's cache. -/
theorem open_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1)
    (hH : (call (ops.open ⟨0⟩ 0 0 (exCache ⟨0⟩))).Healthy exW1)
    (hbad : ¬ wp (call (ops.open ⟨0⟩ 0 0 (exCache ⟨0⟩)))
      (okWith fun r w' => sp.Opened exName ps8.val.toNat #[] r w') exW1) : False :=
  hbad (sp.open_healthy exName #[] ⟨0⟩ 0 exW1 0 (exCache ⟨0⟩) ps8 exW1_fresh hc
    (by rw [hps]; exact ex_pageSize) (by decide) (by unfold fileMax dataOffset; decide) hH)

/-- The handle the generated `Recovery::open` of the example returns is `Opened`, under every
instance whose open is the generated one and that accepts the example's cache. -/
theorem exists_opened (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hop : ops.open = realOps.open) (hc : sp.CacheOk (exCache ⟨0⟩) exW1) :
    ∃ r w, sp.Opened exName ps8.val.toNat #[] r w := by
  obtain ⟨a, w', hres, ha⟩ := result_of_chk exOpen_chk
  rw [← hop] at hres
  have hq := wp_ok_of_result (sp.open_spec exName #[] ⟨0⟩ 0 exW1 0 (exCache ⟨0⟩) ps8 exW1_fresh
    hc (by rw [hps]; exact ex_pageSize) (by decide) (by unfold fileMax dataOffset; decide)).1 hres
  cases a with
  | Ok r => exact ⟨r, w', hq⟩
  | Err e => simp [okR] at ha

/-- A scan that runs no request and returns no Ok from the example's open refutes every
instance that accepts the example's cache. -/
theorem scan_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hop : ops.open = realOps.open) (hc : sp.CacheOk (exCache ⟨0⟩) exW1)
    (hbad : ∀ r w, (call (ops.scan r 0 exBuf exOpts)).Healthy w ∧
      ¬ wp (call (ops.scan r 0 exBuf exOpts))
        (okWith fun k w' => sp.Opened exName ps8.val.toNat #[] r w' ∧
          k.toNat = (sp.load ps8.val.toNat #[]).size) w) : False := by
  obtain ⟨r, w, hO⟩ := exists_opened sp hps hop hc
  exact (hbad r w).2 (sp.scan_healthy exName _ #[] r w exBuf exOpts hO (hbad r w).1)

/-- No instance accepts a `Recovery::open` that returns an error on a healthy run. -/
theorem openErr_no_spec (sp : Spec ops) (hops : ops = openErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine open_refutes sp rfl hc ?_ ?_
  · simp only [call, openErrOps, openErr, pure_bind]
    exact M.healthy_pure _ _
  · intro h
    simp only [openErrOps, openErr, call, pure_bind, wp_pure] at h
    obtain ⟨x, hx, -⟩ := h
    cases hx

/-- No instance accepts a `Recovery::open` whose future aborts the process. -/
theorem openLateAbort_no_spec (sp : Spec ops) (hops : ops = openLateAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine open_refutes sp rfl hc ?_ ?_
  · simp only [call, openLateAbortOps, openLateAbort, pure_bind]
    exact M.healthy_abort _
  · intro h
    simp only [openLateAbortOps, openLateAbort, call, pure_bind] at h
    rw [wp_abort] at h
    exact h

/-- No instance accepts a `Recovery::open` whose future never returns. -/
theorem openLateDiv_no_spec (sp : Spec ops) (hops : ops = openLateDivOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine open_refutes sp rfl hc ?_ ?_
  · simp only [call, openLateDivOps, openLateDiv, pure_bind]
    exact M.healthy_div _
  · intro h
    simp only [openLateDivOps, openLateDiv, call, pure_bind] at h
    rw [wp_div] at h
    exact h

/-- No instance accepts a `recoverable_prefix_len` that returns an error on a healthy run. -/
theorem scanErr_no_spec (sp : Spec ops) (hops : ops = scanErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine scan_refutes sp rfl rfl hc fun r w => ⟨?_, fun h => ?_⟩
  · simp only [call, scanErrOps, scanErr, pure_bind]
    exact M.healthy_pure _ _
  · simp only [scanErrOps, scanErr, call, pure_bind, wp_pure] at h
    obtain ⟨x, hx, -⟩ := h
    cases hx

/-- No instance accepts a `recoverable_prefix_len` whose future aborts the process. -/
theorem scanLateAbort_no_spec (sp : Spec ops) (hops : ops = scanLateAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine scan_refutes sp rfl rfl hc fun r w => ⟨?_, fun h => ?_⟩
  · simp only [call, scanLateAbortOps, scanLateAbort, pure_bind]
    exact M.healthy_abort _
  · simp only [scanLateAbortOps, scanLateAbort, call, pure_bind] at h
    rw [wp_abort] at h
    exact h

/-- No instance accepts a `recoverable_prefix_len` whose future never returns. -/
theorem scanLateDiv_no_spec (sp : Spec ops) (hops : ops = scanLateDivOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine scan_refutes sp rfl rfl hc fun r w => ⟨?_, fun h => ?_⟩
  · simp only [call, scanLateDivOps, scanLateDiv, pure_bind]
    exact M.healthy_div _
  · simp only [scanLateDivOps, scanLateDiv, call, pure_bind] at h
    rw [wp_div] at h
    exact h

/-- Under every instance the bytes recovery keeps of no byte are fewer than a page of 8:
`load_pages`. -/
theorem load_empty_lt (sp : Spec ops) : (sp.load ps8.val.toNat #[]).size < 8 := by
  have h := sp.load_pages ps8.val.toNat #[] (by decide)
  have h8 : ps8.val.toNat = 8 := rfl
  have h0 : (#[] : Bytes).size = 0 := rfl
  rw [h0] at h
  rw [h8] at h ⊢
  omega

/-- A truncate to the scanned length of the example's open that returns no Ok on a healthy run
refutes every instance that accepts the example's cache. The scanned length is that of the bytes
recovery keeps of the empty blob: fewer than 8, under every instance. -/
theorem truncate_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hop : ops.open = realOps.open) (hc : sp.CacheOk (exCache ⟨0⟩) exW1)
    (hbad : ∀ r w (k : U64), k.toNat < 8 → (call (ops.truncate r k)).Healthy w ∧
      ¬ wp (call (ops.truncate r k))
        (okWith fun r' w' => sp.Trimmed ⟨exName, ps8.val.toNat, sp.load ps8.val.toNat #[],
          sp.load ps8.val.toNat #[]⟩ r' w') w) : False := by
  obtain ⟨r, w, hO⟩ := exists_opened sp hps hop hc
  have hlt := load_empty_lt sp
  have hk : ((sp.load ps8.val.toNat #[]).size.toUInt64).toNat =
      (sp.load ps8.val.toNat #[]).size :=
    Commonware.Proofs.PagedRead.toNat_toUInt64 (by omega)
  obtain ⟨hH, hn⟩ := hbad r w _ (by rw [hk]; exact hlt)
  exact hn (sp.truncate_healthy exName _ #[] r w _ hO hk hH)

/-- No instance accepts a `Recovery::truncate` that returns an error on a healthy run. -/
theorem truncateErr_no_spec (sp : Spec ops) (hops : ops = truncateErrOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine truncate_refutes sp rfl rfl hc fun r w k _ => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateErrOps, truncateErr, pure_bind]
    exact M.healthy_pure _ _
  · simp only [truncateErrOps, truncateErr, call, pure_bind, wp_pure] at h
    obtain ⟨x, hx, -⟩ := h
    cases hx

/-- No instance accepts a `Recovery::truncate` whose future aborts the process. -/
theorem truncateLateAbort_no_spec (sp : Spec ops) (hops : ops = truncateLateAbortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine truncate_refutes sp rfl rfl hc fun r w k _ => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateLateAbortOps, truncateLateAbort, pure_bind]
    exact M.healthy_abort _
  · simp only [truncateLateAbortOps, truncateLateAbort, call, pure_bind] at h
    rw [wp_abort] at h
    exact h

/-- No instance accepts a `Recovery::truncate` whose future never returns. -/
theorem truncateLateDiv_no_spec (sp : Spec ops) (hops : ops = truncateLateDivOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine truncate_refutes sp rfl rfl hc fun r w k _ => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateLateDivOps, truncateLateDiv, pure_bind]
    exact M.healthy_div _
  · simp only [truncateLateDivOps, truncateLateDiv, call, pure_bind] at h
    rw [wp_div] at h
    exact h

/-- No instance accepts a `Recovery::truncate` whose future panics. -/
theorem truncateLatePanic_no_spec (sp : Spec ops) (hops : ops = truncateLatePanicOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine truncate_refutes sp rfl rfl hc fun r w k _ => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateLatePanicOps, truncateLatePanic, pure_bind]
    exact M.healthy_panic _
  · simp only [truncateLatePanicOps, truncateLatePanic, call, pure_bind] at h
    rw [wp_panic] at h
    exact h

/-- No instance accepts a `Recovery::truncate` that returns an error for a target inside the
first page: the scanned length of the example is one. -/
theorem truncateErrShort_no_spec (sp : Spec ops) (hops : ops = truncateErrShortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine truncate_refutes sp rfl rfl hc fun r w k hk => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateErrShortOps, truncateErrShort, hk, ite_true, pure_bind]
    exact M.healthy_pure _ _
  · simp only [truncateErrShortOps, truncateErrShort, hk, ite_true, call, pure_bind,
      wp_pure] at h
    obtain ⟨x, hx, -⟩ := h
    cases hx

/-- No instance accepts a `Recovery::truncate` that aborts the process for a target inside the
first page. -/
theorem truncateAbortShort_no_spec (sp : Spec ops) (hops : ops = truncateAbortShortOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  refine truncate_refutes sp rfl rfl hc fun r w k hk => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateAbortShortOps, truncateAbortShort, hk, ite_true, pure_bind]
    exact M.healthy_abort _
  · simp only [truncateAbortShortOps, truncateAbortShort, hk, ite_true, call, pure_bind] at h
    rw [wp_abort] at h
    exact h

end wrongRecovery

/-! ## Handles that fail on a healthy run are refused

CLASS: a promise of a returned value on a healthy run that no clause states. `start_sync` and
`seal` return a completion handle. A handle that always fails meets `startSyncAwait_spec` and
`sealAwait_spec` (an error keeps the synced bytes), and the clauses `startSyncAwait_healthy` and
`sealAwait_healthy` refuse it: after the example's recovery, start_sync or seal and the await of
the handle run no failed request and return an error. The runs are computed by the kernel.

```text
 wrong call       in place of          its handle          refused by
 startSyncErrH    Writer::start_sync   ready with Closed   startSyncAwait_healthy
 sealErrH         Writer::seal         ready with Closed   sealAwait_healthy
```
-/

section errHandle

/-- A completion handle that is ready with an error: its await returns `Err(Closed)`. -/
def errHandle : commonware_runtime.utils.handle.Handle Unit :=
  ⟨commonware_runtime.utils.handle.Handle.readyFut (.Err .Closed)⟩

/-- `Writer::start_sync` that returns `errHandle` in place of its completion handle. The flush
and the writer are those of the generated start_sync. -/
noncomputable def startSyncErrH (s : Writer Blob Append) :
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit))) := do
  let f ← realOps.startSync s
  pure (f >>= fun r => pure (match r with
    | .Ok x => .Ok (x.1, errHandle)
    | .Err e => .Err e))

/-- The operations of the generated writer with `startSyncErrH`. -/
noncomputable def errStartOps : Ops := { realOps with startSync := startSyncErrH }

/-- `Writer::seal` that returns `errHandle` in place of its completion handle. The sealed handle
is the one the generated seal returns. -/
noncomputable def sealErrH (s : Writer Blob Append) :
    M (Future (RRes (sealed.Sealed Blob × commonware_runtime.utils.handle.Handle Unit))) := do
  let f ← realOps.«seal» s
  pure (f >>= fun r => pure (match r with
    | .Ok x => .Ok (x.1, errHandle)
    | .Err e => .Err e))

/-- The operations of the generated writer with `sealErrH`. -/
noncomputable def errSealOps : Ops := { realOps with «seal» := sealErrH }

/-- Whether the run of `m` from `w` with fuel 100 returns an error. -/
def runErrs (m : M (RRes Unit)) (w : World) : Bool :=
  match m.run 100 w with
  | .ok (.Err _) _ => true
  | _ => false

/-- The example's recovery, then `startSyncErrH` and the await of its handle: an error. -/
theorem errStart_chk :
    runErrs (afterRecovery errStartOps (.Ok ()) fun s => Spec.startAwait errStartOps s)
      exW1 = true := by
  decide +kernel

/-- The example's recovery, then `sealErrH` and the await of its handle: an error. -/
theorem errSeal_chk :
    runErrs (afterRecovery errSealOps (.Ok ()) fun s => Spec.sealAwait errSealOps s)
      exW1 = true := by
  decide +kernel

variable {ops : Ops}

/-- A client whose run after the example's recovery returns an error refutes every instance
that accepts the example's cache and says that the client returns Ok on a healthy run from a
writer with no failed sync: the run from the example is healthy (its oracle answers 0 forever,
and it returns within the fuel), and recovery returns such a writer (`recover_healthy`). -/
theorem err_refutes (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) (k : Writer Blob Append → M (RRes Unit))
    (hk : ∀ a s w, sp.Unfailed a s w → wph (k s) (okWith fun _ _ => True) w)
    (he : runErrs (afterRecovery ops (.Ok ()) k) exW1 = true) : False := by
  have hr := sp.recover_healthy (nm := exName) (c := #[]) (cap := 0) (p := ps8) exBuf exOpts
    exW1_fresh hc (by rw [hps]; exact ex_pageSize) (by decide)
    (by unfold fileMax dataOffset; decide)
  have h : wph (afterRecovery ops (.Ok ()) k) (okWith fun _ _ => True) exW1 := by
    unfold afterRecovery
    refine wph_bind (wph_mono hr (fun r w' hr' => ?_) id (fun _ h => h) id)
    obtain ⟨s, rfl, hu⟩ := hr'
    dsimp only [Post.bindH]
    exact hk _ s w' hu
  unfold runErrs at he
  revert he
  cases hm : (afterRecovery ops (.Ok ()) k).run 100 exW1 with
  | ok r w' =>
    cases r with
    | Err e =>
      intro _
      have hw := h (M.healthy_of_zeros exW1_zeros (M.misses_bounded hm))
      unfold wp at hw
      rw [M.result_eq_run _ _ 100 (by rw [hm]; exact fun h => nomatch h), hm] at hw
      simp [Post.holds, okWith] at hw
    | Ok _ => intro h; simp at h
  | _ => intro h; simp at h

/-- No instance that accepts the example's cache accepts a start_sync whose handle fails on a
healthy run. -/
theorem startSyncErrH_no_spec (sp : Spec ops) (hops : ops = errStartOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  exact err_refutes sp rfl hc _ (fun a s w h => sp.startSyncAwait_healthy a s w h) errStart_chk

/-- No instance that accepts the example's cache accepts a seal whose handle fails on a healthy
run. -/
theorem sealErrH_no_spec (sp : Spec ops) (hops : ops = errSealOps)
    (hc : sp.CacheOk (exCache ⟨0⟩) exW1) : False := by
  subst hops
  exact err_refutes sp rfl hc _ (fun a s w h => sp.sealAwait_healthy a s w h) errSeal_chk

end errHandle

end Commonware.Proofs.Interface.Paged.Real
