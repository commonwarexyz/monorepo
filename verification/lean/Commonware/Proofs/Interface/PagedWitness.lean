import Commonware.Proofs.PagedWitnessShrink

/-!
# The premises of the paged statements hold at real runs

A statement whose premises no run of the code meets says nothing. Each premise of a statement of
the paged interface is met by a run of the generated functions on the example (`exW1`: one empty
blob file, a page cache of page size 8, an oracle that answers 0 forever), computed by the
kernel, and the relation of the instance holds of what that run returns (`Witnessed`).
`recover_runs`, `script_then_reboot_real`, `prefix_then_reboot_real` and
`open_script_healthy_real` each claim an instance at the generated functions that is witnessed,
and their statements under it.

```text
 premise                    asked by                           met by the run of the example
 Fresh, CacheOk, pageSize   open_spec, recover, recoverRun     exW1, its cache exCache 0
 Rep                        the writer clauses                 recovery, append [1, 2, 3], sync
 Opened                     scan_spec, truncate_spec,          Recovery::open
                            scan_healthy, truncate_healthy
 Opened, a target below     truncate_healthy, where truncate   Recovery::open and the scan of a
 the size of the handle     shrinks                            blob whose first page no record
                                                               covers, on a healthy oracle
                                                               (proved: exists_shrink)
 Trimmed                    into_spec                          open, recoverable_prefix_len,
                                                               truncate to its result
 Unfailed                   call_healthy, seal_healthy,        the recovery calls
                            trySnapshot_unfailed,
                            snapshot_unfailed
 Started                    waitStarted_spec                   the recovery calls, start_sync
 Both, SRep                 appendSealed_spec, both_rep,       the recovery calls, try_snapshot
                            the clauses of the sealed handle
 M.Healthy                  open_script_healthy_real           the example: no answer fails a
                                                               request, a poll misses finitely
 CacheOk in a new run       CrashThenReboot                    Storage::open on a reboot of a
                                                               crash state, whose caller holds
                                                               the memory of exW1: Ok
```

The scope premises (`ScriptOk`, the ranges of the reads, the room of the file) are arithmetic on
the view: the view of the example, `[1, 2, 3]` in pages of 8, meets each of them.

The witness of each paged headline of `Proofs/Headlines.lean`:

```text
 headline                         witness of its premises
 realSpec                         recover_runs
 open_script_healthy_real         open_script_healthy_premises_real
 script_then_reboot_real          script_reboot_premises_real
 prefix_then_reboot_real          prefix_reboot_premises_real (synced bytes [1, 2, 3]),
                                  pipelined_reboot_premises_real (the same bytes, made
                                  durable by start_sync and then wait_for_sync)
 recover_runs                     none needed: it has no premise
 reboot_no_cache (finding)        none needed: it has no premise, its instance is witnessed
 seal_aborts (finding)            none needed: it has no premise, it exhibits the run
 Buf.Real.realSpec (buffers)      Buf.Real.own_witness (Interface/BufMutants.lean)
 truncate_healthy, shrinking      truncate_shrink_premises_real
```

The clauses of `realSpec` by group: the theorems that meet their premises at the generated
code, and the files whose theorems refuse wrong implementations at every instance:

```text
 clauses                              premises met by                 wrong ones refused in
 open_spec, scan_spec, truncate_spec, recover_runs, exists_opened,    PagedWitnessRuns,
 into_spec, open_healthy,             exists_shrink                   PagedWitnessShrink
 scan_healthy, truncate_healthy
 the writer calls, seal, try_snapshot recover_runs, recover_premises, PagedMutants
 and snapshot, the sealed reads       exists_unfailed
 newCache_spec, the cache premise     newCache_recover_example        PagedNewCacheWitness
 readRange_spec, readRange_healthy,   readRange_premises,             PagedReadWitness,
 readPast_spec                        readPast_premises,              PagedReadLoneWitness,
                                      readRange_runs                  PagedReadInflight
 readTail_spec, readTail_healthy,     readTail_premises,              PagedReadTailWitness,
 readTailPast_spec,                   readTailPast_premises,          PagedReadTailAbort,
 readTailTorn_spec                    readTailTorn_premise,           PagedReadInflight
                                      readTail_runs,
                                      readTail_cross_runs
```
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Metadata.Real (bytesAt)

/-! ## The relations of an instance at the runs of the example -/

section runs

variable {ops : Ops} (sp : Spec ops) {w : World} {cr : cache.CacheRef}
  (o : commonware_runtime.ReadOptions)

/-- From a fresh handle on the empty blob and a cache the instance accepts: the recovery handle
that the open, scan and truncate of the example return is `Trimmed` with the recovered view. -/
theorem exTrim_wp (hf : Fresh exName #[] ⟨0⟩ 0 w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure ps8) :
    wp (exTrim ops cr o) (onOk fun r w' => ∀ r', r = some r' →
      sp.Trimmed (sp.recovered exName ps8.val.toNat #[]) r' w') w := by
  unfold exTrim
  rw [wp_bind]
  refine wp_mono (sp.open_spec exName #[] ⟨0⟩ 0 w 0 cr ps8 hf hc hp (by decide)
    (by unfold fileMax dataOffset; decide)).1 (fun r w1 hr => ?_)
    (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    dsimp only
    rw [wp_pure]
    intro r' h
    cases h
  | Ok x =>
    dsimp only
    rw [wp_bind]
    refine wp_mono (sp.scan_spec exName _ #[] x w1 exBuf o hr).1 (fun n w2 hn => ?_)
      (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
    obtain ⟨hO, hk⟩ := hn
    rw [Post.bind_ok]
    cases n with
    | Err e =>
      dsimp only
      rw [wp_pure]
      intro r' h
      cases h
    | Ok k =>
      dsimp only
      rw [wp_bind]
      refine wp_mono (sp.truncate_spec exName _ #[] x w2 k hO (hk k rfl)).1
        (fun t w3 ht => ?_) (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
      rw [Post.bind_ok]
      cases t with
      | Err e =>
        dsimp only
        rw [wp_pure]
        intro r' h
        cases h
      | Ok y =>
        dsimp only
        rw [wp_pure]
        intro r' h
        cases h
        exact ht

/-- From a fresh handle on the empty blob and a cache the instance accepts: the writer that
`Writer::start_sync` returns after the recovery calls is `Started` with the recovered view. -/
theorem exStarted_wp (hf : Fresh exName #[] ⟨0⟩ 0 w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure ps8) :
    wp (exStarted ops cr o) (onOk fun r w' => ∀ s', r = some s' →
      sp.Started (sp.recovered exName ps8.val.toNat #[]) s' w') w := by
  unfold exStarted
  rw [wp_bind]
  refine wp_mono (sp.recoverRun_spec (nm := exName) (c := #[]) (cap := 0) (p := ps8) exBuf o hf
    hc hp (by decide) (by unfold fileMax dataOffset; decide)).1 (fun r w1 hr => ?_)
    (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    dsimp only
    rw [wp_pure]
    intro s' h
    cases h
  | Ok s =>
    dsimp only
    rw [wp_bind]
    refine wp_mono (sp.startSync_spec _ s w1 (sp.unfailed_rep _ _ _ hr)).1 (fun r w2 hr2 => ?_)
      (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
    rw [Post.bind_ok]
    cases r with
    | Err e =>
      dsimp only
      rw [wp_pure]
      intro s' h
      cases h
    | Ok x =>
      dsimp only
      rw [wp_pure]
      intro s' h
      cases h
      exact hr2

/-- From a fresh handle on the empty blob and a cache the instance accepts: after the recovery
calls, `Writer::try_snapshot` returns a sealed handle that the caller holds apart from the writer
(`Both`), standing for the recovered bytes. -/
theorem exSnap_wp (hf : Fresh exName #[] ⟨0⟩ 0 w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure ps8) :
    wp (exSnap ops cr o) (onOk fun r w' => ∀ s' x, r = some (s', x) →
      sp.Both (sp.recovered exName ps8.val.toNat #[]) s'
        ⟨ps8.val.toNat, sp.load ps8.val.toNat #[]⟩ x w') w := by
  unfold exSnap
  rw [wp_bind]
  refine wp_mono (sp.recoverRun_spec (nm := exName) (c := #[]) (cap := 0) (p := ps8) exBuf o hf
    hc hp (by decide) (by unfold fileMax dataOffset; decide)).1 (fun r w1 hr => ?_)
    (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
  rw [Post.bind_ok]
  cases r with
  | Err e =>
    dsimp only
    rw [wp_pure]
    intro s' x h
    cases h
  | Ok s =>
    dsimp only
    rw [wp_bind]
    refine wp_mono (sp.trySnapshot_spec _ s w1 (sp.unfailed_rep _ _ _ hr)).1
      (fun r w2 hr2 => ?_) (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
    rw [Post.bind_ok]
    obtain ⟨⟨x, hx, hboth⟩, -⟩ := hr2
    subst hx
    dsimp only
    rw [wp_pure]
    intro s' x' h
    cases h
    exact hboth

/-- From a fresh handle on the empty blob and a cache the instance accepts: after the recovery
calls and `Writer::try_snapshot`, `Sealed::replay` of the sealed handle returns a replay that
stands for the recovered bytes at position 0, nothing buffered, not exhausted (`RRep`). -/
theorem exReplay_wp (hf : Fresh exName #[] ⟨0⟩ 0 w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure ps8) :
    wp (exReplay ops cr o) (onOk fun r w' => ∀ y, r = some y →
      sp.RRep ⟨sp.load ps8.val.toNat #[], 0, 0, false⟩ y w') w := by
  unfold exReplay
  rw [wp_bind]
  refine wp_mono (exSnap_wp sp o hf hc hp) (fun r w1 hr => ?_) (fun h => h)
    (fun _ _ => trivial) (fun h => h)
  rw [Post.bind_ok]
  cases r with
  | none =>
    dsimp only
    rw [wp_pure]
    intro y h
    cases h
  | some sx =>
    obtain ⟨s', x⟩ := sx
    dsimp only
    obtain ⟨hrep, hsrep⟩ := sp.both_rep _ _ _ _ _ (hr s' x rfl)
    have hwf : w1.disk.WellFormed := (sp.rep_safe _ _ _ hrep).2.2.1.disk
    have hsz := sp.load_pages ps8.val.toNat #[] (by decide)
    have hfit : (ps8.val.toNat + 12) *
        (((sp.load ps8.val.toNat #[]).size + ps8.val.toNat - 1) / ps8.val.toNat) < 2 ^ 64 := by
      have h8 : ps8.val.toNat = 8 := rfl
      rw [h8] at hsz ⊢
      simp only [Array.size_empty] at hsz
      omega
    rw [wp_bind]
    refine wp_mono (sp.sealedReplay_spec _ x w1 exBuf o hsrep hwf) (fun r w2 hr2 => ?_)
      (fun h => h.elim) (fun _ _ => trivial) (fun h => h.elim)
    rw [Post.bind_ok]
    obtain ⟨-, -, hok, -⟩ := hr2
    obtain ⟨y, rfl, hy⟩ := hok hfit
    dsimp only
    rw [wp_pure]
    intro y' h
    cases h
    exact hy

end runs

/--
The relations of instance `sp` hold of real runs of its operations, which at `realOps` are the
generated functions. On some world `w`
with a fresh handle on one empty blob (`Fresh`), a cache `cr` of page size 8 that `sp` accepts
and read options `o`:

- the recovery calls, `append [1, 2, 3]` and `sync` return Ok, and the writer stands for
  `[1, 2, 3]`, all synced (`Rep`);
- `Recovery::open` returns Ok with a handle that is `Opened`;
- open, `recoverable_prefix_len` and truncate to its result return a handle that is `Trimmed`;
- the recovery calls return a writer with no failed sync (`Unfailed`);
- `start_sync` after them returns a writer whose started sync covers its bytes (`Started`);
- `try_snapshot` after them returns a sealed handle held apart from the writer (`Both`);
- `Sealed::replay` of that handle returns a replay of its bytes at position 0 (`RRep`);
- the run of the recovery calls, `append` and `sync` is healthy (`M.Healthy`);
- in a new run on any disk whose caller holds the memory of `w`, every world `Storage::open`
  returns accepts the cache, and in the new run on the crash state `cutDisk w` of `w`,
  `Storage::open` of the blob returns Ok.
-/
def Witnessed {ops : Ops} (sp : Spec ops) : Prop :=
  ∃ (w : World) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions),
    Fresh exName #[] ⟨0⟩ 0 w ∧ sp.CacheOk cr w ∧ ops.pageSize cr = pure ps8 ∧
    (∃ s w', (Spec.openThenScript ops ⟨0⟩ 0 0 cr exBuf o
        [.append #[1, 2, 3], .sync]).result w = .ok (.Ok s) w' ∧
      sp.Rep ⟨exName, 8, #[1, 2, 3], #[1, 2, 3]⟩ s w') ∧
    (∃ r w', (call (ops.open ⟨0⟩ 0 0 cr)).result w = .ok (.Ok r) w' ∧
      sp.Opened exName ps8.val.toNat #[] r w') ∧
    (∃ r w', (exTrim ops cr o).result w = .ok (some r) w' ∧
      sp.Trimmed (sp.recovered exName ps8.val.toNat #[]) r w') ∧
    (∃ s w', (Spec.recoverRun ops ⟨0⟩ 0 0 cr exBuf o).result w = .ok (.Ok s) w' ∧
      sp.Unfailed (sp.recovered exName ps8.val.toNat #[]) s w') ∧
    (∃ s w', (exStarted ops cr o).result w = .ok (some s) w' ∧
      sp.Started (sp.recovered exName ps8.val.toNat #[]) s w') ∧
    (∃ s x w', (exSnap ops cr o).result w = .ok (some (s, x)) w' ∧
      sp.Both (sp.recovered exName ps8.val.toNat #[]) s
        ⟨ps8.val.toNat, sp.load ps8.val.toNat #[]⟩ x w') ∧
    (∃ y w', (exReplay ops cr o).result w = .ok (some y) w' ∧
      sp.RRep ⟨sp.load ps8.val.toNat #[], 0, 0, false⟩ y w') ∧
    (Spec.openThenScript ops ⟨0⟩ 0 0 cr exBuf o [.append #[1, 2, 3], .sync]).Healthy w ∧
    (∀ (d : Disk) (tape : Nat → Nat) (st : Storage) (nm : BlobName),
      wp (call (commonware_runtime.Storage.«open» st nm.partition nm.name))
        { ok := fun _ w' => sp.CacheOk cr w', crash := fun _ => True }
        (rebootMem d tape w.cells w.weak w.views)) ∧
    crashStates w (cutDisk w) ∧
    (∃ (b : Blob) (size : U64) (w' : World),
      (call (commonware_runtime.Storage.«open» (default : Storage) exName.partition
        exName.name)).result (rebootMem (cutDisk w) (fun _ => 0) w.cells w.weak w.views) =
        .ok (.Ok (b, size)) w')

/-- The run of the example under `realSpec`: recovery, `append [1, 2, 3]`, `sync`. -/
private theorem realSpec_runs
    : ∃ s w', (Spec.openThenScript realOps ⟨0⟩ 0 0 (exCache ⟨0⟩)
    exBuf exOpts [.append #[1, 2, 3], .sync]).result exW1 = .ok (.Ok s) w' ∧
    realSpec.Rep ⟨exName, 8, #[1, 2, 3], #[1, 2, 3]⟩ s w' := by
  obtain ⟨s, w', hres⟩ := ex_result
  have hq : ScriptOk (realSpec.recovered exName ps8.val.toNat #[])
      [.append #[1, 2, 3], .sync] := by
    refine ⟨?_, trivial⟩
    show (PagedSession.validData 8 #[]).size % 8 + 3 < 8
    rw [ex_load]
    decide
  have h := realSpec.open_script_then_open (cap := 0) exBuf exOpts exW1_fresh exW1_cache
    ex_pageSize (by decide) (by unfold fileMax dataOffset; decide) _ hq
  have hw := h.1
  unfold wp at hw
  rw [hres] at hw
  refine ⟨s, w', hres, ?_⟩
  have hv : (realSpec.recovered exName ps8.val.toNat #[]).final [.append #[1, 2, 3], .sync] =
      ⟨exName, 8, #[1, 2, 3], #[1, 2, 3]⟩ := by
    show (⟨exName, 8, PagedSession.validData 8 #[] ++ #[1, 2, 3],
      PagedSession.validData 8 #[] ++ #[1, 2, 3]⟩ : View) = _
    rw [ex_load]
    rfl
  rw [← hv]
  exact hw

/-- The instance at the generated functions is witnessed, on the example. -/
private theorem realSpec_witnessed
    : Witnessed realSpec := by
  have hroom : (#[] : Bytes).size + (ps8.val.toNat + 12) + dataOffset ≤ fileMax := by
    unfold fileMax dataOffset; decide
  refine ⟨exW1, exCache ⟨0⟩, exOpts, exW1_fresh, exW1_cache, ex_pageSize, realSpec_runs, ?_, ?_,
    ?_, ?_, ?_, ?_, ex_healthy, ?_, cutDisk_crash exW1, exNewRun_open⟩
  · obtain ⟨a, w', hres, ha⟩ := result_of_chk exOpen_chk
    have hq := wp_ok_of_result (realSpec.open_spec exName #[] ⟨0⟩ 0 exW1 0 (exCache ⟨0⟩) ps8
      exW1_fresh exW1_cache ex_pageSize (by decide) hroom).1 hres
    cases a with
    | Ok r => exact ⟨r, w', hres, hq⟩
    | Err e => simp [okR] at ha
  · obtain ⟨a, w', hres, ha⟩ := result_of_chk exTrim_chk
    have hq := wp_ok_of_result (exTrim_wp realSpec exOpts exW1_fresh exW1_cache ex_pageSize) hres
    obtain ⟨r, rfl⟩ := Option.isSome_iff_exists.mp ha
    exact ⟨r, w', hres, hq r rfl⟩
  · obtain ⟨a, w', hres, ha⟩ := result_of_chk exRecover_chk
    have hq := wp_ok_of_result (realSpec.recoverRun_spec (nm := exName) (c := #[]) (cap := 0)
      (p := ps8) exBuf exOpts exW1_fresh exW1_cache ex_pageSize (by decide) hroom).1 hres
    cases a with
    | Ok s => exact ⟨s, w', hres, hq⟩
    | Err e => simp [okR] at ha
  · obtain ⟨a, w', hres, ha⟩ := result_of_chk exStarted_chk
    have hq := wp_ok_of_result
      (exStarted_wp realSpec exOpts exW1_fresh exW1_cache ex_pageSize) hres
    obtain ⟨s, rfl⟩ := Option.isSome_iff_exists.mp ha
    exact ⟨s, w', hres, hq s rfl⟩
  · obtain ⟨a, w', hres, ha⟩ := result_of_chk exSnap_chk
    have hq := wp_ok_of_result (exSnap_wp realSpec exOpts exW1_fresh exW1_cache ex_pageSize) hres
    obtain ⟨⟨s, x⟩, rfl⟩ := Option.isSome_iff_exists.mp ha
    exact ⟨s, x, w', hres, hq s x rfl⟩
  · obtain ⟨a, w', hres, ha⟩ := result_of_chk exReplay_chk
    have hq := wp_ok_of_result
      (exReplay_wp realSpec exOpts exW1_fresh exW1_cache ex_pageSize) hres
    obtain ⟨y, rfl⟩ := Option.isSome_iff_exists.mp ha
    exact ⟨y, w', hres, hq y rfl⟩
  · intro d tape st nm
    refine wp_mono (open_keeps_mem rfl ⟨by simp [rebootMem, reboot], by simp [rebootMem, reboot]⟩
      st nm) (fun _ w' h => ?_) id (fun _ _ => trivial) id
    obtain ⟨-, hw, hv⟩ := h
    exact ⟨0, exW1_counter.1.congr hw hv⟩

/-! ## The statements -/

/--
The clauses are not met vacuously: some instance of the interface at the generated functions has
each of its relations hold of a value a real run of the generated code returns (`Witnessed`).
On a disk that holds one empty blob, with the handle `Storage::open` returns on it (`Fresh`), a
page cache of page size 8 that the instance accepts and some read options: the recovery calls,
then `append [1, 2, 3]` and `sync`, return Ok, and the writer they return stands for the view
whose bytes and synced bytes are `[1, 2, 3]`. `Recovery::open`, the recovery calls up to
truncate, the recovery calls, `start_sync` and `try_snapshot` after them return values that are
`Opened`, `Trimmed`, `Unfailed`, `Started` and `Both`. The run is healthy. A new run on a
crash state whose caller holds the memory of the first run accepts the cache, and its
`Storage::open` returns Ok.

Premises: none. The instance is `realSpec`. The cache is the one `Atomic::new(0)` made the id
counter of, built from its fields: the kernel cannot run the generated `CacheRef::new`, whose
page table has as many buckets as the hash group of the target decides (`Std.HashTable.target`
is uninterpreted). Its lock of the page table names no cell, and no run takes it.
Outcome of each run, computed by the kernel: Ok, so no Err, panic, crash or divergence. Every
other run is the subject of `script_then_reboot_real`. The blob is empty because a run that
reads the blob cannot be computed: the model leaves the capacity of the buffer a read returns
open (`Glue.readCapacity`, fixed by the contract only from below), and the theorems cover every
capacity.
-/
theorem recover_runs
    : ∃ sp : Spec realOps, Witnessed sp :=
  ⟨realSpec, realSpec_witnessed⟩

/--
Some instance of the interface at the generated functions is witnessed (`recover_runs`), and
under it, from an openable disk: the recovery calls from the handle `Storage::open` returned, a
script of writer calls, a crash at any point, then a new run on the crash state, whose caller
builds its memory (the page cache among it) and then runs `Storage::open` and the recovery calls
again (`open_script_then_reboot`, whose premises and outcomes it takes: a fresh handle on durable
bytes `c`, a cache the instance accepts, a capacity that fits `u64` with a page, two pages of
room past `c`, a script in scope from the recovered view. Ok: the writer stands for the view at
the end of the script. Err: every crash state is one of a point of the script or of the
recovery. Panic, divergence: never. In every visited world: every crash state recovers bytes
that start with the synced bytes of a point of the script, and a new run on it recovers them).
That says no more than the bytes synced before the script (`Spec.View.synced_trace_iff`): the
bytes of each prefix that returned Ok are kept by `prefix_then_reboot_real`.
-/
theorem script_then_reboot_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∀ {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w : World} {cap : Usize}
      {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
      (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions),
      Fresh nm c b size w → sp.CacheOk cr w → realOps.pageSize cr = pure p →
      cap.val.toNat + p.val.toNat ≤ 2 ^ 64 →
      c.size + 2 * (p.val.toNat + 12) + dataOffset ≤ fileMax → ∀ q : List Call,
      ScriptOk (sp.recovered nm p.val.toNat c) q →
      wpv (CrashThenReboot sp nm p.val.toNat ((sp.recovered nm p.val.toNat c).trace q))
        (Spec.openThenScript realOps b size cap cr buf o q)
        (sp.scriptPost (sp.recovered nm p.val.toNat c) q) w :=
  ⟨realSpec, realSpec_witnessed, fun buf o hf hc hp hcap hroom q hq =>
    open_script_then_reboot realSpec buf o hf hc hp hcap hroom q hq⟩

/--
The generated writer returns Ok on a healthy run: some instance of the interface at the
generated functions is witnessed (`recover_runs`: its example run is healthy and its recovery
calls return Ok), and under it, from an openable disk, on a run of the recovery calls and a
script on which every storage request succeeds (`M.Healthy`): the recovery calls return a
writer, every call of the script returns Ok, and the writer at its end stands for the view at
the end of the script with no failed sync (`Spec.open_script_healthy`, whose premises it takes:
a fresh handle, a cache the instance accepts, a capacity that fits `u64` with a page, a page of
room, a script in scope). Err, panic, crash, divergence: never on a healthy run.
-/
theorem open_script_healthy_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∀ {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w : World} {cap : Usize}
      {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
      (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions),
      Fresh nm c b size w → sp.CacheOk cr w → realOps.pageSize cr = pure p →
      cap.val.toNat + p.val.toNat ≤ 2 ^ 64 →
      c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax → ∀ q : List Call,
      ScriptOk (sp.recovered nm p.val.toNat c) q →
      wph (Spec.openThenScript realOps b size cap cr buf o q)
        (okWith fun s' w'' => sp.Unfailed ((sp.recovered nm p.val.toNat c).final q) s' w'') w :=
  ⟨realSpec, realSpec_witnessed, fun buf o hf hc hp hcap hroom q hq =>
    realSpec.open_script_healthy buf o hf hc hp hcap hroom q hq⟩

/-- The script of the example, in scope from the view the example's recovery leaves. -/
private theorem ex_scriptOk
    : ScriptOk (realSpec.recovered exName ps8.val.toNat #[])
    [.append #[1, 2, 3], .sync] := by
  refine ⟨?_, trivial⟩
  show (PagedSession.validData 8 #[]).size % 8 + 3 < 8
  rw [ex_load]
  decide

/--
The premises of `open_script_healthy_real` hold at the generated functions. Under the witnessed
instance (`recover_runs`): a fresh handle on a blob, a cache the instance accepts of page size 8,
a capacity of 0, which fits `u64` with a page, a page of room past the blob, a script in scope
from the recovered view (`append [1, 2, 3]`, `sync`), and a run of the recovery calls and that
script on which every storage request succeeds (`M.Healthy`). The run is the example's, which
the kernel computes.
-/
theorem open_script_healthy_premises_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∃ (w : World) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions) (q : List Call),
      Fresh exName #[] ⟨0⟩ 0 w ∧ sp.CacheOk cr w ∧ realOps.pageSize cr = pure ps8 ∧
      (0 : Usize).val.toNat + ps8.val.toNat ≤ 2 ^ 64 ∧
      (#[] : Bytes).size + (ps8.val.toNat + 12) + dataOffset ≤ fileMax ∧
      ScriptOk (sp.recovered exName ps8.val.toNat #[]) q ∧
      (Spec.openThenScript realOps ⟨0⟩ 0 0 cr exBuf o q).Healthy w :=
  ⟨realSpec, realSpec_witnessed, exW1, exCache ⟨0⟩, exOpts, [.append #[1, 2, 3], .sync],
    exW1_fresh, exW1_cache, ex_pageSize, by decide, by unfold fileMax dataOffset; decide,
    ex_scriptOk, ex_healthy⟩

/--
The premises of `script_then_reboot_real` hold at the generated functions. Under the witnessed
instance (`recover_runs`): a fresh handle on a blob, a cache the instance accepts of page size 8,
a capacity of 0, two pages of room past the blob, and a script in scope from the recovered view
(`append [1, 2, 3]`, `sync`). The example's run returns Ok (`recover_runs`).
-/
theorem script_reboot_premises_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∃ (w : World) (cr : cache.CacheRef) (q : List Call),
      Fresh exName #[] ⟨0⟩ 0 w ∧ sp.CacheOk cr w ∧ realOps.pageSize cr = pure ps8 ∧
      (0 : Usize).val.toNat + ps8.val.toNat ≤ 2 ^ 64 ∧
      (#[] : Bytes).size + 2 * (ps8.val.toNat + 12) + dataOffset ≤ fileMax ∧
      ScriptOk (sp.recovered exName ps8.val.toNat #[]) q :=
  ⟨realSpec, realSpec_witnessed, exW1, exCache ⟨0⟩, [.append #[1, 2, 3], .sync],
    exW1_fresh, exW1_cache, ex_pageSize, by decide, by unfold fileMax dataOffset; decide,
    ex_scriptOk⟩

/--
The end-to-end statement at every prefix of a script, at the generated writer: some instance of
the interface at the generated functions is witnessed (`recover_runs`), and under it, from an
openable disk: the recovery calls from the handle `Storage::open` returned and a script
`q1 ++ q2` of writer calls. Once the recovery calls and `q1` returned Ok, a crash anywhere in
`q2`, then a new run on the crash state whose caller builds its memory and runs
`Storage::open` and the recovery calls again, gives back bytes that start with the bytes synced
at the end of `q1`, counting a sync that `start_sync` started and `wait_for_sync` then awaited
(`View.finalS`). So every sync of `q1` that returned Ok is kept through every later call,
including one that fails (`open_prefix_then_reboot`, whose premises and outcomes it takes: those
of `script_then_reboot_real` for the script `q1 ++ q2`, and the run of `q1` returned Ok with the
writer `s1` in world `w1`, from which the run of `q1 ++ q2` goes on with `q2`:
`Spec.openThenScript_append`. The writer `s1` stands for the view at the end of `q1`. Ok, Err,
panic, divergence of `q2`: as in `script_then_reboot_real`. In every world the run of `q2`
passes through, `w1` and the world of an Err among them: every crash state recovers bytes that
start with the synced bytes at the end of `q1`, and a new run on it recovers them). The premises
hold at a run whose synced bytes are not empty (`prefix_reboot_premises_real`). A lower bound:
no premise on the checksum.
-/
theorem prefix_then_reboot_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∀ {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w : World} {cap : Usize}
      {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
      (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions),
      Fresh nm c b size w → sp.CacheOk cr w → realOps.pageSize cr = pure p →
      cap.val.toNat + p.val.toNat ≤ 2 ^ 64 →
      c.size + 2 * (p.val.toNat + 12) + dataOffset ≤ fileMax → ∀ q1 q2 : List Call,
      ScriptOk (sp.recovered nm p.val.toNat c) (q1 ++ q2) →
      ∀ {s1 : Writer Blob Append} {w1 : World},
      (Spec.openThenScript realOps b size cap cr buf o q1).result w = .ok (.Ok s1) w1 →
      sp.Rep ((sp.recovered nm p.val.toNat c).finalS q1) s1 w1 ∧
      wpv (CrashThenReboot sp nm p.val.toNat [(sp.recovered nm p.val.toNat c).finalS q1])
        (Spec.runScript realOps q2 s1)
        (sp.scriptPost ((sp.recovered nm p.val.toNat c).finalS q1) q2) w1 :=
  ⟨realSpec, realSpec_witnessed,
    fun {_ _ _ _ _ _ _ _} buf o hf hc hp hcap hroom q1 q2 hq {_ _} hr =>
      open_prefix_then_reboot realSpec buf o hf hc hp hcap hroom q1 q2 hq hr⟩

/--
The premises of `prefix_then_reboot_real` hold at the generated functions, on a run whose synced
bytes are not empty. Under the witnessed instance (`recover_runs`): a fresh handle on a blob, a
cache the instance accepts of page size 8, a capacity of 0, two pages of room past the blob, the
script `append [1, 2, 3]`, `sync`, `append [4]`, `sync` in scope from the recovered view, and
the recovery calls and its prefix `append [1, 2, 3]`, `sync` return Ok, as the kernel computes
(`recover_runs`). The synced bytes at the end of that prefix are `[1, 2, 3]`: in every world of
the rest, a crash state recovers bytes that start with `[1, 2, 3]`.
-/
theorem prefix_reboot_premises_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∃ (w : World) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions)
      (q1 q2 : List Call) (s1 : Writer Blob Append) (w1 : World),
      Fresh exName #[] ⟨0⟩ 0 w ∧ sp.CacheOk cr w ∧ realOps.pageSize cr = pure ps8 ∧
      (0 : Usize).val.toNat + ps8.val.toNat ≤ 2 ^ 64 ∧
      (#[] : Bytes).size + 2 * (ps8.val.toNat + 12) + dataOffset ≤ fileMax ∧
      ScriptOk (sp.recovered exName ps8.val.toNat #[]) (q1 ++ q2) ∧
      (Spec.openThenScript realOps ⟨0⟩ 0 0 cr exBuf o q1).result w = .ok (.Ok s1) w1 ∧
      ((sp.recovered exName ps8.val.toNat #[]).finalS q1).synced = #[1, 2, 3] := by
  obtain ⟨s, w', hres, -⟩ := realSpec_runs
  refine ⟨realSpec, realSpec_witnessed, exW1, exCache ⟨0⟩, exOpts, [.append #[1, 2, 3], .sync],
    [.append #[4], .sync], s, w', exW1_fresh, exW1_cache, ex_pageSize, by decide,
    by unfold fileMax dataOffset; decide, ⟨?_, ?_, trivial⟩, hres, ?_⟩
  · show (PagedSession.validData 8 #[]).size % 8 + 3 < 8
    rw [ex_load]
    decide
  · show (PagedSession.validData 8 #[] ++ #[1, 2, 3]).size % 8 + 1 < 8
    rw [ex_load]
    decide
  · show PagedSession.validData 8 #[] ++ #[1, 2, 3] = #[1, 2, 3]
    rw [ex_load]
    rfl

/--
The premises of `prefix_then_reboot_real` hold on a script that makes its bytes durable with
`start_sync` and then `wait_for_sync` (`pipeScript`): under the witnessed instance
(`recover_runs`), from the example's fresh handle, the recovery calls and `append [1, 2, 3]`,
`start_sync`, `wait_for_sync` return Ok, as the kernel computes (`exPipe_run_ok`). The view at
the end of that prefix counts the awaited sync: its synced bytes are `[1, 2, 3]`, where
`View.final`, which counts `sync` only, has none.
-/
theorem pipelined_reboot_premises_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∃ (w : World) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions)
      (q1 : List Call) (s1 : Writer Blob Append) (w1 : World),
      Fresh exName #[] ⟨0⟩ 0 w ∧ sp.CacheOk cr w ∧ realOps.pageSize cr = pure ps8 ∧
      ScriptOk (sp.recovered exName ps8.val.toNat #[]) q1 ∧
      (Spec.openThenScript realOps ⟨0⟩ 0 0 cr exBuf o q1).result w = .ok (.Ok s1) w1 ∧
      ((sp.recovered exName ps8.val.toNat #[]).finalS q1).synced = #[1, 2, 3] ∧
      ((sp.recovered exName ps8.val.toNat #[]).final q1).synced = #[] := by
  obtain ⟨s, w', hres⟩ := result_of_okOf exPipe_run_ok
  refine ⟨realSpec, realSpec_witnessed, exW1, exCache ⟨0⟩, exOpts, pipeScript, s, w',
    exW1_fresh, exW1_cache, ex_pageSize, ⟨?_, trivial⟩, hres, ?_, ex_load⟩
  · show (PagedSession.validData 8 #[]).size % 8 + 3 < 8
    rw [ex_load]
    decide
  · show PagedSession.validData 8 #[] ++ #[1, 2, 3] = #[1, 2, 3]
    rw [ex_load]
    rfl

/--
The premises of `truncate_healthy` hold at the generated functions with a target below the size
of the handle, where truncate shrinks. Under the witnessed instance (`recover_runs`): a recovery
handle that is `Opened` on a blob with the bytes `exC2` (two pages of 8, the first covered by no
checksum record, the second full and valid), a target `k` that is the length of the bytes
recovery keeps of them, as the scan returns it, and `Writer::size` of the handle above `k`. The
handle and `k` are what the generated `Recovery::open` and `recoverable_prefix_len` return on a
healthy oracle (`exists_shrink`). So `truncate_healthy` speaks of its shrinking branch too: a
truncate that returns an error, aborts, panics, never returns or keeps the handle there has no
instance (`PagedWitnessShrink`).
-/
theorem truncate_shrink_premises_real
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∃ (r : Writer Blob Recovering) (w : World) (k v : U64),
      sp.Opened exName ps8.val.toNat exC2 r w ∧ k.toNat = (sp.load ps8.val.toNat exC2).size ∧
      Writer.size r = pure v ∧ k.toNat < v.toNat :=
  ⟨realSpec, realSpec_witnessed, exists_shrink realSpec rfl rfl rfl (exWc_cache exC2)⟩

/--
FINDING: a new run whose caller built nothing accepts no cache. Under the witnessed instance
(`recover_runs`), no cache meets `CacheOk` in a reboot of any disk, nor in any world that
`Storage::open` returns there: the id counter of a cache is an atomic of the weak memory, which
a reboot starts empty and `Storage::open` keeps. A statement that asks for the cache of a new
run in the world `Storage::open` returns on `reboot d tape` asks a premise no run meets, so the
new run of `CrashThenReboot` is `rebootMem`: the caller's memory, built before `Storage::open`.
-/
theorem reboot_no_cache
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∀ (d : Disk) (tape : Nat → Nat) (st : Storage) (nm : BlobName) (cr : cache.CacheRef),
      ¬ sp.CacheOk cr (reboot d tape) ∧
      wp (call (commonware_runtime.Storage.«open» st nm.partition nm.name))
        { ok := fun _ w' => ¬ sp.CacheOk cr w', crash := fun _ => True } (reboot d tape) :=
  ⟨realSpec, realSpec_witnessed, fun d tape st nm cr =>
    ⟨cacheOk_empty_weak cr rfl,
      wp_mono (open_keeps_mem rfl (World.fresh_reboot d tape) st nm)
        (fun _ _ h => cacheOk_empty_weak cr h.2.1) id (fun _ _ => trivial) id⟩⟩

/--
FINDING, the least crash of `seal_spec` that no storage request causes: some instance of the
interface at the generated functions is witnessed (`recover_runs`), and under it a writer that
stands for a view (`Rep`), and has no failed sync, whose `Writer::seal` crashes. The writer is
the one the example's recovery returns, in the world where the count of its blob's `Arc` is
`isize::MAX + 1`: the writer and `isize::MAX` other references (sealed handles of `snapshot` or
`try_snapshot`, replays) share the blob, for example leaked by `mem::forget`. `sealed_handle`
clones the `Arc` and `Arc::clone` aborts above `isize::MAX`. Such a writer is not `Unfailed`:
the writer recovery returns and the calls of a script keep shares its blob with no other handle,
and from it `seal_healthy` says Ok. The run of seal is computed by the kernel.
-/
theorem seal_aborts
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∃ (a : View) (s : Writer Blob Append) (w w' : World), sp.Rep a s w ∧ ¬ sp.Unfailed a s w ∧
      (call (realOps.«seal» s)).result w = .crash w' := by
  refine ⟨realSpec, realSpec_witnessed, ?_⟩
  obtain ⟨s, w1, hrec, hres⟩ := exRecovered_spec
  have hu := wp_ok_of_result (realSpec.recoverRun_spec (nm := exName) (c := #[]) (cap := 0)
    (p := ps8) exBuf exOpts exW1_fresh exW1_cache ex_pageSize (by decide)
    (by unfold fileMax dataOffset; decide)).1 hres
  obtain ⟨⟨hl, hps⟩, -, -⟩ := hu
  have hcrowd : realSpec.Rep (realSpec.recovered exName ps8.val.toNat #[]) s (exCrowd (s, w1)) :=
    ⟨live_setCount hl crowd (by decide) .free, hps⟩
  have hnot : ¬ realSpec.Unfailed (realSpec.recovered exName ps8.val.toNat #[]) s
      (exCrowd (s, w1)) := by
    rintro ⟨-, -, l, hl1⟩
    obtain ⟨g, hi, -⟩ := hl.inv
    obtain ⟨n0, l0, h0, -⟩ := hi.alive
    have hc : (exCrowd (s, w1)).Holds s.blob.strong.id crowd .free := h0.setCell crowd .free
    exact absurd (hc.unique hl1).1 (by decide)
  have hchk := exSealAbort_chk
  rw [hrec] at hchk
  dsimp only at hchk
  revert hchk
  cases hr : (call (realOps.«seal» s)).run 100 (exCrowd (s, w1)) with
  | crash w' =>
    exact fun _ => ⟨_, s, _, w', hcrowd, hnot,
      by rw [M.result_eq_run _ _ 100 (by rw [hr]; exact fun h => nomatch h), hr]⟩
  | _ => intro h; simp [crashOf] at h

/--
FINDING: recovery can return bytes that no call appended. Some instance of the interface at the
generated functions is witnessed (`recover_runs`), and under it, on a disk with one empty blob and
the handle `Storage::open` returns on it (`Fresh`): the recovery calls, `append eColl` and
`start_sync` return Ok, and a crash state of the world they return in recovers (`load`) seven
zero bytes, which do not start `eColl`. `start_sync` wrote the page without the SYNC option, and
`Blob::write_at` says: "After a crash, a write without either guarantee may be torn: any subset
of its bytes may be durable". The crash kept the CRC record of that write and none of the bytes
it covers, and the CRC-32C of the seven bytes `eColl` is that of seven zero bytes (`eColl_crc`).

So no statement bounds the recovered bytes by the appended ones without a premise on the
checksum: no crash state holds a page whose CRC slot verifies over bytes that the write did not
put there (a CRC-32C coincidence on a torn page write). The crash statements of the interface
give a lower bound only. The script is in the scope of `ScriptOk` and the run is computed by the
kernel.
-/
theorem torn_page_coincidence
    : ∃ sp : Spec realOps, Witnessed sp ∧
    ∃ (w0 : World) (cr : cache.CacheRef) (o : commonware_runtime.ReadOptions),
      Fresh exName #[] ⟨0⟩ 0 w0 ∧ sp.CacheOk cr w0 ∧ realOps.pageSize cr = pure ps8 ∧
      ∃ (s : Writer Blob Append) (w : World) (d : Disk),
        (Spec.openThenScript realOps ⟨0⟩ 0 0 cr exBuf o [.append eColl, .startSync]).result w0 =
          .ok (.Ok s) w ∧
        crashStates w d ∧ sp.load ps8.val.toNat (bytesAt d exName) = zeros7 ∧
        ¬ zeros7.toList <+: eColl.toList := by
  refine ⟨realSpec, realSpec_witnessed, exW1, exCache ⟨0⟩, exOpts, exW1_fresh, exW1_cache,
    ex_pageSize, ?_⟩
  obtain ⟨r, w, hres, hok⟩ := result_of_chk coll_chk
  cases r with
  | Ok s =>
    simp only [collOk, Bool.true_and, beq_iff_eq] at hok
    exact ⟨s, w, slotDisk w, hres, slotDisk_crash w, hok, by decide⟩
  | Err e => simp [collOk] at hok

end Commonware.Proofs.Interface.Paged.Real

/-! ## The statements of this file name no private code -/

#interface_statements
  Commonware.Proofs.Interface.Paged.Real.Witnessed
  Commonware.Proofs.Interface.Paged.Real.recover_runs
  Commonware.Proofs.Interface.Paged.Real.script_then_reboot_real
  Commonware.Proofs.Interface.Paged.Real.open_script_healthy_real
  Commonware.Proofs.Interface.Paged.Real.open_script_healthy_premises_real
  Commonware.Proofs.Interface.Paged.Real.script_reboot_premises_real
  Commonware.Proofs.Interface.Paged.Real.prefix_then_reboot_real
  Commonware.Proofs.Interface.Paged.Real.prefix_reboot_premises_real
  Commonware.Proofs.Interface.Paged.Real.truncate_shrink_premises_real
  Commonware.Proofs.Interface.Paged.Real.reboot_no_cache
  Commonware.Proofs.Interface.Paged.Real.seal_aborts
  Commonware.Proofs.Interface.Paged.Real.torn_page_coincidence
  Commonware.Proofs.Interface.Paged.Real.exTrim_wp
  Commonware.Proofs.Interface.Paged.Real.exStarted_wp
  Commonware.Proofs.Interface.Paged.Real.exSnap_wp
  Commonware.Proofs.Interface.Paged.Real.exReplay_wp
