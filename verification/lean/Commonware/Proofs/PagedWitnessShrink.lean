import Commonware.Proofs.PagedWitnessRuns

/-!
# A truncate that shrinks, and wrong truncates that fail only there

`truncate_healthy` says that `Recovery::truncate` to the scanned length returns Ok on a healthy
run. On the empty blob of `PagedWitnessRuns` the scanned length is the size of the handle, so
truncate only syncs there. On the blob `exC2` it shrinks:

```text
 exC2, page size 8: pages of 8 logical bytes and 12 bytes of checksum records
   page 0    20 zero bytes                        no record covers its bytes
   page 1    8 zero bytes, a record of 8 bytes    full and valid
             with their CRC-32C, an empty record
 Recovery::open                  keeps both pages, the blob ends at a validated page:
                                 Writer::size of the handle is at least 16
 recoverable_prefix_len from 0   stops at page 0: 0
 Recovery::truncate 0            a target below the size of the handle: it shrinks
```

The runs read pages, which the kernel cannot compute (the model leaves `Glue.readCapacity`
open), so they are proved on a healthy oracle, which `M.healthy_exists` gives for every run:
the generated open and scan return Ok there (`open_healthy` and `scan_healthy` of
`realSpec`), with the values above (`PagedAlways.wpv_open`, `validData`).

Each wrong truncate below runs the generated function, except when the target is below
`Writer::size` of the handle. Each has no instance that accepts the cache of the example
whatever the oracle answers:

```text
 wrong call              target below the size of the handle    refused by
 truncateErrIfShrink     Err, nothing done                      truncate_healthy
 truncateAbortIfShrink   its future aborts                      truncate_healthy
 truncatePanicIfShrink   its future panics                      truncate_healthy
 truncateDivIfShrink     its future never returns               truncate_healthy
 truncateKeepIfShrink    Ok with the handle as it was           truncate_healthy, into_spec,
                                                                size_spec
```
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Paged
open Commonware.Proofs.PagedOpen (exWorld exFile exWorld_held)
open Commonware.Proofs.PagedInv (psOf cpOf)
open Commonware.Proofs.PagedSession (validData)

/-! ## The blob of a shrink -/

/-- The second page of `exC2`: 8 zero bytes, a checksum record of 8 bytes with their CRC-32C,
and an empty record. -/
def exPage1 : Bytes :=
  Array.replicate 8 0 ++ slotBytes 8 (Std.crc32 (Array.replicate 8 0)) ++ slotBytes 0 0

/-- Two pages of 8: the first is 20 zero bytes, whose records cover none of its bytes, the
second is full and valid. -/
def exC2 : Bytes := Array.replicate 20 0 ++ exPage1

theorem exC2_size : exC2.size = 40 := by
  decide +kernel

/-- The scan from 0 stops at the first page: recovery keeps no byte of `exC2`. -/
theorem exC2_load : (validData 8 exC2).size = 0 := by
  decide +kernel

/-- `Recovery::open` keeps both pages of `exC2` as full pages. -/
theorem exC2_openCp : PagedOpen.openCp 8 exC2 = 2 := by
  decide +kernel

/-- The world of the example on a blob with bytes `c`: one blob file under `exName`, an idle
storage, an oracle that answers 0, after `Atomic::new(0)` made the id counter of the cache. -/
def exWc (c : Bytes) : World :=
  match (Commonware.Sync.Weak.new (0 : U64)).run 4 (exWorld exName c [] .empty []) with
  | .ok _ w => w
  | _ => exWorld exName c [] .empty []

theorem exWc_result (c : Bytes) :
    (Commonware.Sync.Weak.new (0 : U64)).result (exWorld exName c [] .empty []) =
      .ok ⟨0⟩ (exWc c) := by
  have hrun : (Commonware.Sync.Weak.new (0 : U64)).run 4 (exWorld exName c [] .empty []) =
      .ok ⟨0⟩ (exWc c) := rfl
  rw [M.result_eq_run _ _ 4 (by rw [hrun]; exact fun h => nomatch h)]
  exact hrun

/-- `Atomic::new(0)` made a weak counter holding 0 at location 0, and changed only the weak
memory, the views and the oracle position. -/
theorem exWc_counter (c : Bytes) :
    (exWc c).WeakCounter 0 (0 : U64) ∧
      World.WeakStep 0 (exWorld exName c [] .empty []) (exWc c) := by
  have h := Commonware.Sync.Weak.wp_new_weakCounter (w := exWorld exName c [] .empty []) (0 : U64)
    (Q := ⟨fun a w => a = ⟨0⟩ → w.WeakCounter 0 (0 : U64) ∧
      World.WeakStep 0 (exWorld exName c [] .empty []) w, False, fun _ => False, False⟩)
    fun w' hc hs _ => ⟨hc, hs⟩
  unfold wp at h
  rw [exWc_result] at h
  exact h rfl

/-- The handle of the blob is a fresh handle on its bytes, whatever the oracle answers. -/
theorem exWc_fresh (c : Bytes) (size : U64) (hs : size.toNat = c.size) (τ : Nat → Nat) :
    Fresh exName c ⟨0⟩ size ((exWc c).withTape τ) := by
  obtain ⟨⟨m, vs, he⟩, -, -⟩ := (exWc_counter c).2
  have hh := exWorld_held exName c [] .empty []
  rw [he]
  exact ⟨rfl, ⟨hh.fresh.done, hh.fresh.pending⟩, hh.wf, ⟨exFile exName c, hh.plain.handle,
    hh.plain.held, hh.plain.name, hh.plain.settled, hh.plain.committed, rfl, rfl⟩, hs⟩

/-- The generated writer accepts the cache of the example on the blob, whatever the oracle
answers. -/
theorem exWc_cache (c : Bytes) (τ : Nat → Nat) :
    CacheOkC (exCache ⟨0⟩) ((exWc c).withTape τ) :=
  ⟨0, (exWc_counter c).1⟩

/-! ## The handle and the scanned length -/

/-- `Recovery::open` of the blob of `exC2` and `recoverable_prefix_len` from 0 on the handle it
returns, with cache `cr` and read options `o`: the handle and the scanned length, if both
returned Ok. -/
def exShrinkScan (ops : Ops) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions) :
    M (Option (Writer Blob Recovering × U64)) := do
  match ← call (ops.open ⟨0⟩ 40 0 cr) with
  | .Err _ => pure none
  | .Ok r =>
    match ← call (ops.scan r 0 exBuf o) with
    | .Err _ => pure none
    | .Ok k => pure (some (r, k))

/-! ## A target below the size of the handle -/

section shrink

variable {ops : Ops}

/-- The premises of `truncate_healthy` with a target below the size of the handle. Under every
instance whose open, scan and page size are the generated ones and that accepts the cache of the
example on the blob of `exC2` whatever the oracle answers: some recovery handle is `Opened` on
the blob with the bytes `exC2`, the length `k` of the bytes recovery keeps of them is the
scanned length, and `Writer::size` of the handle returns more than `k`. The handle and `k`
are what the generated open and scan return on a healthy oracle. -/
theorem exists_shrink
    (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hop : ops.open = realOps.open) (hsc : ops.scan = realOps.scan)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exC2).withTape τ)) :
    ∃ (r : Writer Blob Recovering) (w : World) (k v : U64),
      sp.Opened exName ps8.val.toNat exC2 r w ∧ k.toNat = (sp.load ps8.val.toNat exC2).size ∧
      Writer.size r = pure v ∧ k.toNat < v.toNat := by
  -- A healthy oracle for the open and the scan.
  obtain ⟨τ, hH⟩ := M.healthy_exists (exShrinkScan realOps (exCache ⟨0⟩) exOpts) (exWc exC2)
  have hsz : (40 : U64).toNat = exC2.size := by rw [exC2_size]; rfl
  have hf := exWc_fresh exC2 40 hsz τ
  have hroom : exC2.size + (ps8.val.toNat + 12) + dataOffset ≤ fileMax := by
    rw [exC2_size]; unfold fileMax dataOffset; decide
  have hp : ops.pageSize (exCache ⟨0⟩) = pure ps8 := by rw [hps]; exact ex_pageSize
  -- The open: Ok on the healthy run, Opened under sp, and a handle that keeps both pages.
  have hO1 := realSpec.open_healthy exName exC2 ⟨0⟩ 40 _ 0 (exCache ⟨0⟩) ps8 hf
    (exWc_cache exC2 τ) ex_pageSize (by decide) hroom
  have hO2 := (sp.open_spec exName exC2 ⟨0⟩ 40 _ 0 (exCache ⟨0⟩) ps8 hf (hc τ) hp (by decide)
    hroom).1
  rw [hop] at hO2
  obtain ⟨hidle, hfresh, hwf, ⟨f, hh, hle, hn, hl, ht, hlog, hdur⟩, hsize⟩ := hf
  have hheld : PagedSync.Held (⟨0⟩ : Blob).id f exName ((exWc exC2).withTape τ) :=
    ⟨hfresh, hwf, ⟨hh, hn, hl, ht, hle⟩⟩
  have hO3 : wp (call (realOps.open ⟨0⟩ 40 0 (exCache ⟨0⟩)))
      (PagedOpen.openPost ⟨0⟩ exName (exCache ⟨0⟩) f.durable 0) ((exWc exC2).withTape τ) :=
    (PagedAlways.wpv_open hidle hheld hlog 40 (by rw [hdur]; exact hsize) 0 (exCache ⟨0⟩)
      (by decide) (by decide)
      (by rw [hdur, exC2_size]; unfold fileMax dataOffset; decide) (exWc_counter exC2).1).1
  unfold exShrinkScan at hH
  have h1 := hO1 (M.Healthy.left hH)
  unfold wp at h1 hO2 hO3
  cases hres : (call (realOps.open ⟨0⟩ 40 0 (exCache ⟨0⟩))).result ((exWc exC2).withTape τ) with
  | ok a w1 =>
    rw [hres] at h1 hO2 hO3
    simp only [Post.holds] at h1 hO2 hO3
    obtain ⟨r, rfl, hR⟩ := h1
    have hS : sp.Opened exName ps8.val.toNat exC2 r w1 := hO2
    have hop' : PagedOpen.Opened ⟨0⟩ exName (exCache ⟨0⟩) f.durable r w1 := hO3.1
    -- The scan: Ok with the length of what recovery keeps, 0.
    have hs1 := realSpec.scan_healthy exName ps8.val.toNat exC2 r w1 exBuf exOpts hR
      (M.Healthy.left (M.Healthy.right (m := call (realOps.open ⟨0⟩ 40 0 (exCache ⟨0⟩))) hH hres))
    have hs2 := (sp.scan_spec exName ps8.val.toNat exC2 r w1 exBuf exOpts hS).1
    rw [hsc] at hs2
    unfold wp at hs1 hs2
    cases hres2 : (call (realOps.scan r 0 exBuf exOpts)).result w1 with
    | ok n w2 =>
      rw [hres2] at hs1 hs2
      simp only [Post.holds] at hs1 hs2
      obtain ⟨k, rfl, -, hk0⟩ := hs1
      obtain ⟨hS2, hk⟩ := hs2
      -- The size of the handle: at least its two full pages.
      obtain ⟨v, hv, hvs⟩ := PagedShrink.size_eq_sizeOf hop'.shape hR.1.1.small hR.1.1.fits
      refine ⟨r, w2, k, v, hS2, hk k rfl, hv, ?_⟩
      have hps8 : psOf r = 8 := hR.1.2
      have hcp : cpOf r = 2 := by
        rw [hop'.cp, hps8, hdur]
        exact exC2_openCp
      have hge : cpOf r * psOf r ≤ PagedInv.sizeOf r := by
        unfold PagedInv.sizeOf
        exact Nat.le_add_right _ _
      have hl0 : (realSpec.load ps8.val.toNat exC2).size = 0 := exC2_load
      rw [hcp, hps8] at hge
      omega
    | panic => rw [hres2] at hs1; exact False.elim hs1
    | ub => rw [hres2] at hs1; exact False.elim hs1
    | crash w' => rw [hres2] at hs1; exact False.elim hs1
    | div => rw [hres2] at hs1; exact False.elim hs1
  | panic => rw [hres] at h1; exact False.elim h1
  | ub => rw [hres] at h1; exact False.elim h1
  | crash w' => rw [hres] at h1; exact False.elim h1
  | div => rw [hres] at h1; exact False.elim h1

/-- A truncate of a handle on `exC2` that returns no Ok on a healthy run when the target is
below the size of the handle refutes every instance whose open, scan and page size are the
generated ones and that accepts the cache of the example whatever the oracle answers. -/
theorem shrink_refutes
    (sp : Spec ops) (hps : ops.pageSize = realOps.pageSize)
    (hop : ops.open = realOps.open) (hsc : ops.scan = realOps.scan)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exC2).withTape τ))
    (hbad : ∀ r w (k v : U64), Writer.size r = pure v → k.toNat < v.toNat →
      (call (ops.truncate r k)).Healthy w ∧
      ¬ wp (call (ops.truncate r k))
        (okWith fun r' w' => sp.Trimmed ⟨exName, ps8.val.toNat, sp.load ps8.val.toNat exC2,
          sp.load ps8.val.toNat exC2⟩ r' w') w) : False := by
  obtain ⟨r, w, k, v, hO, hk, hv, hlt⟩ := exists_shrink sp hps hop hsc hc
  obtain ⟨hH, hn⟩ := hbad r w k v hv hlt
  exact hn (sp.truncate_healthy exName _ exC2 r w k hO hk hH)

end shrink

/-! ## Wrong truncates that fail only when they shrink -/

section wrongShrink

/-- `Recovery::truncate` that returns an error when the target is below `Writer::size` of the
handle, and runs the generated function otherwise. -/
noncomputable def truncateErrIfShrink (r : Writer Blob Recovering) (size : U64) :
    M (Future (RRes (Writer Blob Recovering))) := do
  let n ← Writer.size r
  if size.toNat < n.toNat then pure (pure (.Err .BlobInsufficientLength))
  else realOps.truncate r size

/-- `Recovery::truncate` whose future aborts the process when the target is below
`Writer::size` of the handle, and the generated function otherwise. -/
noncomputable def truncateAbortIfShrink (r : Writer Blob Recovering) (size : U64) :
    M (Future (RRes (Writer Blob Recovering))) := do
  let n ← Writer.size r
  if size.toNat < n.toNat then pure M.abort else realOps.truncate r size

/-- `Recovery::truncate` whose future panics when the target is below `Writer::size` of
the handle, and the generated function otherwise. -/
noncomputable def truncatePanicIfShrink (r : Writer Blob Recovering) (size : U64) :
    M (Future (RRes (Writer Blob Recovering))) := do
  let n ← Writer.size r
  if size.toNat < n.toNat then pure M.panic else realOps.truncate r size

/-- `Recovery::truncate` whose future never returns when the target is below
`Writer::size` of the handle, and the generated function otherwise. -/
noncomputable def truncateDivIfShrink (r : Writer Blob Recovering) (size : U64) :
    M (Future (RRes (Writer Blob Recovering))) := do
  let n ← Writer.size r
  if size.toNat < n.toNat then pure M.div else realOps.truncate r size

/-- `Recovery::truncate` that returns Ok with the handle as it was, no byte removed and
nothing synced, when the target is below `Writer::size` of the handle, and runs the generated
function otherwise. -/
noncomputable def truncateKeepIfShrink (r : Writer Blob Recovering) (size : U64) :
    M (Future (RRes (Writer Blob Recovering))) := do
  let n ← Writer.size r
  if size.toNat < n.toNat then pure (pure (.Ok r)) else realOps.truncate r size

/-- The operations of the generated writer with `truncateErrIfShrink`. -/
noncomputable def truncateErrIfShrinkOps : Ops := { realOps with truncate := truncateErrIfShrink }
/-- The operations of the generated writer with `truncateAbortIfShrink`. -/
noncomputable def truncateAbortIfShrinkOps : Ops :=
  { realOps with truncate := truncateAbortIfShrink }
/-- The operations of the generated writer with `truncatePanicIfShrink`. -/
noncomputable def truncatePanicIfShrinkOps : Ops :=
  { realOps with truncate := truncatePanicIfShrink }
/-- The operations of the generated writer with `truncateDivIfShrink`. -/
noncomputable def truncateDivIfShrinkOps : Ops := { realOps with truncate := truncateDivIfShrink }
/-- The operations of the generated writer with `truncateKeepIfShrink`. -/
noncomputable def truncateKeepIfShrinkOps : Ops :=
  { realOps with truncate := truncateKeepIfShrink }

variable {ops : Ops}

/-- No instance that accepts the cache of the example accepts a `Recovery::truncate` that
returns an error when it would shrink. -/
theorem truncateErrIfShrink_no_spec
    (sp : Spec ops) (hops : ops = truncateErrIfShrinkOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exC2).withTape τ)) : False := by
  subst hops
  refine shrink_refutes sp rfl rfl rfl hc fun r w k v hv hlt => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateErrIfShrinkOps, truncateErrIfShrink, hv, pure_bind, hlt, ite_true]
    exact M.healthy_pure _ _
  · simp only [truncateErrIfShrinkOps, truncateErrIfShrink, call, hv, pure_bind, hlt, ite_true,
      wp_pure] at h
    obtain ⟨x, hx, -⟩ := h
    cases hx

/-- No instance that accepts the cache of the example accepts a `Recovery::truncate` whose
future aborts the process when it would shrink. -/
theorem truncateAbortIfShrink_no_spec
    (sp : Spec ops) (hops : ops = truncateAbortIfShrinkOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exC2).withTape τ)) : False := by
  subst hops
  refine shrink_refutes sp rfl rfl rfl hc fun r w k v hv hlt => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateAbortIfShrinkOps, truncateAbortIfShrink, hv, pure_bind, hlt,
      ite_true]
    exact M.healthy_abort _
  · simp only [truncateAbortIfShrinkOps, truncateAbortIfShrink, call, hv, pure_bind, hlt,
      ite_true] at h
    rw [wp_abort] at h
    exact h

/-- No instance that accepts the cache of the example accepts a `Recovery::truncate` whose
future panics when it would shrink. -/
theorem truncatePanicIfShrink_no_spec
    (sp : Spec ops) (hops : ops = truncatePanicIfShrinkOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exC2).withTape τ)) : False := by
  subst hops
  refine shrink_refutes sp rfl rfl rfl hc fun r w k v hv hlt => ⟨?_, fun h => ?_⟩
  · simp only [call, truncatePanicIfShrinkOps, truncatePanicIfShrink, hv, pure_bind, hlt,
      ite_true]
    exact M.healthy_panic _
  · simp only [truncatePanicIfShrinkOps, truncatePanicIfShrink, call, hv, pure_bind, hlt,
      ite_true] at h
    rw [wp_panic] at h
    exact h

/-- No instance that accepts the cache of the example accepts a `Recovery::truncate` whose
future never returns when it would shrink. -/
theorem truncateDivIfShrink_no_spec
    (sp : Spec ops) (hops : ops = truncateDivIfShrinkOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exC2).withTape τ)) : False := by
  subst hops
  refine shrink_refutes sp rfl rfl rfl hc fun r w k v hv hlt => ⟨?_, fun h => ?_⟩
  · simp only [call, truncateDivIfShrinkOps, truncateDivIfShrink, hv, pure_bind, hlt, ite_true]
    exact M.healthy_div _
  · simp only [truncateDivIfShrinkOps, truncateDivIfShrink, call, hv, pure_bind, hlt,
      ite_true] at h
    rw [wp_div] at h
    exact h

/-- No instance that accepts the cache of the example accepts a `Recovery::truncate` that
returns Ok with the handle as it was when it would shrink. `truncate_healthy` makes the handle
`Trimmed` with the bytes recovery keeps, so the writer `From<Recovery>` makes of it stands
for them (`into_spec`) and its size is their length (`size_spec`): the scanned length. But
`From<Recovery>` keeps the size of the handle, which is above it. -/
theorem truncateKeepIfShrink_no_spec
    (sp : Spec ops) (hops : ops = truncateKeepIfShrinkOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exC2).withTape τ)) : False := by
  subst hops
  obtain ⟨r, w, k, v, hO, hk, hv, hlt⟩ := exists_shrink sp rfl rfl rfl hc
  have hH : (call (truncateKeepIfShrinkOps.truncate r k)).Healthy w := by
    simp only [call, truncateKeepIfShrinkOps, truncateKeepIfShrink, hv, pure_bind, hlt, ite_true]
    exact M.healthy_pure _ _
  have h := sp.truncate_healthy exName _ exC2 r w k hO hk hH
  simp only [truncateKeepIfShrinkOps, truncateKeepIfShrink, call, hv, pure_bind, hlt, ite_true,
    wp_pure] at h
  obtain ⟨x, hx, hT⟩ := h
  cases hx
  obtain ⟨s, he, hU⟩ := sp.into_spec _ r w hT
  obtain ⟨v', hv', hv's⟩ := sp.size_spec _ s w (sp.unfailed_rep _ _ _ hU)
  -- From<Recovery> keeps the size of the handle.
  have hs : s = PagedOpen.toAppend r := pure_inj (he.symm.trans (PagedOpen.from_eq r))
  subst hs
  have hsz : Writer.size (PagedOpen.toAppend r) = Writer.size r := rfl
  have hvv : v' = v := pure_inj (hv'.symm.trans (hsz.trans hv))
  subst hvv
  simp only at hv's
  omega

end wrongShrink

end Commonware.Proofs.Interface.Paged.Real
