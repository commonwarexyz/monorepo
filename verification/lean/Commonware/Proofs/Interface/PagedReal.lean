import Commonware.Proofs.PagedRealHealthy
import Commonware.Proofs.PagedReadRangeReal
import Commonware.Proofs.PagedReadTailReal
import Commonware.Proofs.PagedNewCache
import Commonware.Proofs.PagedReplayReal
import Commonware.Proofs.PagedHandleAwait

/-!
# The generated paged writer meets its interface

`realSpec` is the instance of `Spec` (`Interface/PagedSpec.lean`) at the generated public
functions of `buffer::paged::Writer` and `Sealed` on the model storage. Its fields and clauses
come from `PagedRealClauses.lean`, `PagedSnapshot.lean`, `PagedHandleAwait.lean`,
`PagedRealHealthy.lean`, `PagedReadRangeReal.lean` and `PagedReadTailReal.lean`. Every declaration of this file is a
statement: it names the public functions (through `realOps`), the instance and the vocabulary of
the interface, never a field of the writer or a predicate of the proofs.

```text
 statement                 what it says
 realSpec                  the clauses of Spec hold at the generated functions
 rebootMem                 the world of a new run on a crash state once its caller built its
                           memory: the page cache, whose id counter is an atomic of the weak
                           memory, is built before the recovery calls
 reboot_fresh              a new run on a crash state: Storage::open keeps the caller's memory
                           and returns a fresh handle on the bytes the crash state shows
 crashThenReboot_of_open   under every instance of Spec: a crash state the recovery keeps, then
                           a new run (Storage::open, the recovery calls) keeps it too
 script_then_reboot_rep    under every instance: a script from any writer that stands for a
                           view, a crash anywhere, a new run
 open_script_then_reboot   under every instance: from an openable disk, the recovery calls, a
                           script, a crash anywhere, a new run
 open_prefix_then_reboot   the same for a script q1 ++ q2 whose prefix returned Ok: a crash in
                           q2 keeps the synced bytes at the end of q1
```

Each statement names the public functions (through `realOps`), `Storage::open`, the clauses and
the vocabulary of the interface, never the instance `realSpec`: what an instance holds is its
own business. An instance at the generated functions is only claimed, never assumed: the
statements about every instance are stated at any operations, and `Interface/PagedWitness.lean`
claims one whose relations hold of real runs (`Witnessed`), with the statements under it. The
recovery from a fresh handle and a script with a crash and the recovery after it are
`Spec.recover` and `Spec.script_then_open`, at every instance.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call wpv_withV)
open Commonware.Proofs.Metadata.Real (bytesAt)

/-! ## The instance -/

/--
The generated paged writer on the model storage meets the interface of
`Interface/PagedSpec.lean`, for every world and every oracle.

Its choices: `Rep` is `Live` (less than one page buffered: a limit of the proofs), `Started`
adds that every buffered byte reached the blob and the sync state is not `Dirty`, `Unfailed`
adds that a stored reply of the sync state is Ok and that the writer holds the only reference to
its blob (`Sole`), `Opened` and `Trimmed` that the handle holds the only reference, `Opened`
that the sync state is not `Pending` and `Trimmed` that it is `Clean`, `load` is the longest
prefix of valid pages (`validData`), `CacheOk` is a weak counter at the place of the cache's id
counter, which `CacheRef::new` makes with `Atomic::new` (`newCache_clause`).
-/
noncomputable def realSpec : Spec realOps where
  Rep := RealRep
  Opened := RealOpenedS
  Trimmed := RealTrimmedC
  load := PagedSession.validData
  CacheOk := CacheOkC
  SRep := RealSRep
  Both := RealBoth
  Started := RealStarted
  Unfailed := RealUnfailed
  RRep := RealRRep
  rep_safe := rep_clause
  open_spec := open_clause_s
  scan_spec := scan_clause_s
  truncate_spec := truncate_clause_c
  into_spec := into_unfailed_clause
  append_spec := append_clause
  tryAppend_spec := tryAppend_clause
  size_spec := size_clause
  needsSync_spec := needsSync_clause
  read_spec := read_clause
  tryRead_spec := tryRead_clause
  readAt_spec := readAt_clause
  readUpTo_spec := readUpTo_clause
  readUpToSmall_spec := readUpToSmall_clause
  sync_spec := sync_clause
  startSync_spec := startSync_clause
  started_rep := started_clause
  started_keep _ _ _ _ h h' := ⟨h', h.2⟩
  startSyncAwait_spec := startAwait_clause
  waitStarted_spec := waitStarted_clause
  waitForSync_spec := waitForSync_clause
  trySnapshot_spec := trySnapshot_clause
  snapshot_spec := snapshot_clause
  both_rep := both_clause
  appendSealed_spec := appendSealed_clause
  seal_spec := seal_clause
  sealAwait_spec := sealAwait_clause
  sealedSize_spec := sealedSize_clause
  sealedRead_spec := sealedRead_clause
  sealedTryRead_spec := sealedTryRead_clause
  sealedReadAt_spec := sealedReadAt_clause
  sealedReadAtPast_spec := sealedReadAtPast_clause
  sealedReadUpTo_spec := sealedReadUpTo_clause
  sealedReadUpToSmall_spec := sealedReadUpToSmall_clause
  rrep_safe := rrep_clause
  sealedReplay_spec := sealedReplay_clause
  replaySeek_spec := replaySeek_clause
  replayEnsure_spec := replayEnsure_clause
  replayBlobSize_spec := replayBlobSize_clause
  replayIsExhausted_spec := replayIsExhausted_clause
  replayRemaining_spec := replayRemaining_clause
  replayChunk_spec := replayChunk_clause
  replayAdvance_spec := replayAdvance_clause
  cacheOk_exists := cacheOk_exists_clause
  newCache_spec := newCache_clause
  load_pages := load_pages_clause
  recover_shows _ _ _ _ _ _ _ _ buf o hf hc hp hcap hroom :=
    recoverRun_showsAtMost buf o hf hc hp hcap hroom
  script_shows _ _ _ _ p h hp hB hs := script_showsAtMost h p hp hB hs
  unfailed_rep := unfailed_rep_clause
  unfailed_tape a s w τ h := unfailed_tape_clause a s w τ h
  call_healthy := call_healthy_clause
  seal_healthy := seal_healthy_clause
  startSyncAwait_healthy := startAwait_healthy_clause
  sealAwait_healthy := sealAwait_healthy_clause
  trySnapshot_unfailed := trySnapshot_unfailed_clause
  snapshot_unfailed := snapshot_unfailed_clause
  open_healthy := open_healthy_clause
  scan_healthy := scan_healthy_clause
  truncate_healthy := truncate_healthy_clause
  readRange_spec := readRange_clause
  readRange_healthy := readRange_healthy_clause
  readPast_spec := readPast_clause
  readTail_spec := readTail_clause
  readTail_healthy := readTail_healthy_clause
  readTailPast_spec := readTailPast_clause
  readTailTorn_spec := readTailTorn_clause

/-! ## A new run on a crash state -/

/-- The world of a new run on disk `d` with oracle `tape`, once its caller built the memory
`cells`, `weak`, `views` before `Storage::open`: the page cache among it, whose id counter is
an atomic of the weak memory. `reboot` holds no memory, and a world whose weak memory is empty
accepts no cache at the generated writer (`cacheOk_empty_weak`). -/
def rebootMem (d : Disk) (tape : Nat → Nat) (cells : List CellSlot)
    (weak : Commonware.Weak.Mem Commonware.Val) (views : Commonware.Weak.Views) : World :=
  { reboot d tape with cells := cells, weak := weak, views := views }

/-- A crash state of a new run is one of the reboot: the caller's memory holds no request. -/
theorem crashStates_rebootMem {d d2 : Disk} {tape : Nat → Nat} {cells : List CellSlot}
    {weak : Commonware.Weak.Mem Commonware.Val} {views : Commonware.Weak.Views} :
    crashStates (rebootMem d tape cells weak views) d2 ↔ crashStates (reboot d tape) d2 :=
  Iff.rfl

/-- In a new run on a crash state `d` of a world with a well formed disk, whose caller built the
memory `cells`, `weak`, `views`, `Storage::open` of the name `nm` keeps the bytes `d` shows
under `nm` in every crash state and the caller's memory, and returns, if Ok, a fresh handle on
those bytes (when their length fits `u64`). -/
theorem reboot_fresh {w0 : World} {d : Disk} (hwf : w0.disk.WellFormed) (hc : crashStates w0 d)
    (tape : Nat → Nat) (cells : List CellSlot) (weak : Commonware.Weak.Mem Commonware.Val)
    (views : Commonware.Weak.Views) (st : Storage) (nm : BlobName) :
    wp (call (commonware_runtime.Storage.«open» st nm.partition nm.name))
      { ok := fun r w' => (∀ d', crashStates w' d' → bytesAt d' nm = bytesAt d nm) ∧
          (w'.cells = cells ∧ w'.weak = weak ∧ w'.views = views) ∧
          ∀ (b : Blob) size, r = .Ok (b, size) → (bytesAt d nm).size < 2 ^ 64 →
            Fresh nm (bytesAt d nm) b size w'
        crash := fun w' => ∀ d', crashStates w' d' → bytesAt d' nm = bytesAt d nm }
      (rebootMem d tape cells weak views) := by
  have hready : Metadata.Real.Ready (rebootMem d tape cells weak views) :=
    ⟨rfl, ⟨by simp [rebootMem, reboot], by simp [rebootMem, reboot]⟩,
      (hwf.crashStates hc).reboot⟩
  have hopen := PagedClient.wp_open_named hready st nm (· = bytesAt d nm)
    fun d2 hd2 => by rw [PagedClient.reboot_bytes hc tape (crashStates_rebootMem.mp hd2)]
  have hkeep := open_keeps_mem hready.idle hready.fresh st nm
  have he : call (commonware_runtime.Storage.«open» st nm.partition nm.name) =
      openFut st nm.partition nm.name := by unfold call; rw [storage_open, pure_bind]
  rw [he] at hkeep ⊢
  refine wp_mono (Buf.wp_and hopen hkeep) ?_ (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  rintro r w' ⟨⟨hc', hr⟩, hmem⟩
  refine ⟨hc', hmem, fun b size hbs hlt => ?_⟩
  obtain ⟨f, hheld, hidle, hlog, hsz, hdur⟩ := hr b size hbs
  refine ⟨hidle, hheld.fresh, hheld.wf, ⟨f, hheld.plain.handle, hheld.plain.held,
    hheld.plain.name, hheld.plain.settled, hheld.plain.committed, hlog, hdur⟩, ?_⟩
  rw [hsz, hdur]
  exact Nat.mod_eq_of_lt hlt

/-! ## The statements at every instance -/

/-- A crash at world `v`, then a new run on the crash state, under instance `sp`. For every crash
state `d`, with `X` the bytes recovery keeps of what `d` shows under `nm` (`sp.load`): some view
of `bs` has synced bytes that `X` starts with, and in the new run, whose caller built any memory
first (`rebootMem`: the page cache among it), `Storage::open` of `nm` keeps the bytes `d` shows
under `nm` in every crash state and returns, if Ok, a handle from which the recovery calls return
a writer that holds `X`, all synced (`RecoverChain`). The new run takes from its caller only
what the caller chooses: its memory, a cache the instance accepts, of page size `ps`, and a
capacity that fits `u64` with a page. -/
def CrashThenReboot {ops : Ops} (sp : Spec ops) (nm : BlobName) (ps : Nat) (bs : List View)
    (v : World) : Prop :=
  ∀ d, crashStates v d →
    (∃ b ∈ bs, b.synced.toList <+: (sp.load ps (bytesAt d nm)).toList) ∧
    ∀ (tape : Nat → Nat) (cells : List CellSlot) (weak : Commonware.Weak.Mem Commonware.Val)
      (views : Commonware.Weak.Views) (st : Storage),
      wp (call (commonware_runtime.Storage.«open» st nm.partition nm.name))
        { ok := fun r w' => (∀ d', crashStates w' d' → bytesAt d' nm = bytesAt d nm) ∧
            ∀ (b : Blob) size, r = .Ok (b, size) →
            ∀ cap cr (p : core.num.nonzero.NonZero U16) buf o, sp.CacheOk cr w' →
              ops.pageSize cr = pure p → p.val.toNat = ps →
              cap.val.toNat + ps ≤ 2 ^ 64 →
              sp.RecoverChain nm ps (bytesAt d nm) b size cap cr buf o w'
          crash := fun w' => ∀ d', crashStates w' d' → bytesAt d' nm = bytesAt d nm }
        (rebootMem d tape cells weak views)

/-- Under every instance `sp`: a world with a well formed disk where a crash and the recovery
from a fresh handle keep bytes that start with a synced view of `bs`, and where every crash
state shows at most `B` bytes under `nm` with room for one more page within the file limit, is
a world where a crash and a new run on it do. -/
theorem crashThenReboot_of_open {ops : Ops} (sp : Spec ops) {nm : BlobName} {ps : Nat}
    {bs : List View} {v : World} {B : Nat} (hwf : v.disk.WellFormed)
    (hv : sp.CrashThenOpen nm ps bs v) (hB : ∀ d, crashStates v d → (bytesAt d nm).size ≤ B)
    (hroom : B + (ps + 12) + dataOffset ≤ fileMax) : CrashThenReboot sp nm ps bs v := by
  intro d hd
  obtain ⟨hpre, hrec⟩ := hv hwf d hd
  have hroomd : (bytesAt d nm).size + (ps + 12) + dataOffset ≤ fileMax := by
    have := hB d hd
    omega
  refine ⟨hpre, fun tape cells weak views st => ?_⟩
  refine wp_mono (reboot_fresh hwf hd tape cells weak views st nm) ?_ id (fun _ h => h) id
  rintro r w' ⟨hc', -, hr⟩
  refine ⟨hc', fun b size hbs cap cr q buf o hcache hq hqe hcap => ?_⟩
  have hlt : (bytesAt d nm).size < 2 ^ 64 := by
    unfold fileMax dataOffset at hroomd
    omega
  exact hrec w' b size cap cr q buf o (hr b size hbs hlt) hcache hq hqe hcap hroomd

/--
A script of writer calls on any writer that stands for a view, a crash at any point, then a new
run on the crash state: `Storage::open` of the blob's name and the recovery calls, under every
instance `sp`.

Premises: the writer stands for view `a` (`sp.Rep a s w`), the scope of the script
(`ScriptOk`), and a length `B` with room for one more page within the file limit, at least as
long as every crash state of `w` shows under the blob's name and as the page after the whole
pages of `a` (`(|bytes| / ps + 1) * (ps + 12)` physical bytes).
- Ok: the writer stands for the view at the end of the script.
- Err (a call failed and dropped the writer): every crash state is a crash state of a point
  of the script.
- panic, divergence: never.
- In every world the run passes through, for every crash state `d`, with `X` the bytes
  recovery keeps of what `d` shows under the blob's name: `X` starts with the synced bytes of
  some point of the script, and in a new run on `d` `Storage::open` keeps those bytes in every
  crash state and returns, if Ok, a handle from which the recovery calls return, if all are Ok,
  a writer that holds `X`, all of it synced. The new run's cache (`CacheOk`) is its premise.
-/
theorem script_then_reboot_rep {ops : Ops} (sp : Spec ops) {a : View} {s : Writer Blob Append}
    {w : World} {B : Nat} (h : sp.Rep a s w) (p : List Call) (hp : ScriptOk a p)
    (hB : ∀ d, crashStates w d → (bytesAt d a.name).size ≤ B)
    (hpg : (a.bytes.size / a.ps + 1) * (a.ps + 12) ≤ B)
    (hroom : B + (a.ps + 12) + dataOffset ≤ fileMax) :
    wpv (CrashThenReboot sp a.name a.ps (a.trace p)) (Spec.runScript ops p s)
      (sp.scriptPost a p) w := by
  have hs := sp.script_then_open h p hp
  have hwf := always_wellFormed (Spec.runScript ops p s) (sp.rep_safe a s w h).2.2.1.disk
  have hA := sp.script_shows a s w B p h hp hpg hB
  exact ⟨hs.1, fun v hv => crashThenReboot_of_open sp (hwf v hv) (hs.2 v hv) (hA v hv) hroom⟩

/-- From an openable disk with a page of room, under every instance `sp`: in every world the
recovery calls and a script in scope pass through, every crash state shows at most one page more
than the durable bytes `c` under `nm` (`recover_shows`, `script_shows`, `load_pages`). -/
theorem open_script_shows {ops : Ops} (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob}
    {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom1 : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) (q : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) q) :
    (Spec.openThenScript ops b size cap cr buf o q).Always
      (ShowsAtMost nm (c.size + (p.val.toNat + 12))) w := by
  have hR := sp.recover_shows nm c b size w cap cr p buf o hf hc hp hcap hroom1
  have hW := (sp.recoverRun_spec buf o hf hc hp hcap hroom1).1
  unfold Spec.openThenScript
  refine M.always_bind.mpr ⟨hR, fun r w' hres => ?_⟩
  have hs' := hR.result_ok hres
  have hr := wp_ok_of_result hW hres
  cases r with
  | Err e => exact M.always_pure.mpr hs'
  | Ok s =>
    have hpos : 0 < p.val.toNat :=
      Nat.pos_of_ne_zero fun h => p.ne (UInt16.toNat_inj.mp (by rw [h]; rfl))
    have hlp := sp.load_pages p.val.toNat c hpos
    refine sp.script_shows _ s w' _ q (sp.unfailed_rep _ _ _ hr) hq ?_ hs'
    show ((sp.load p.val.toNat c).size / p.val.toNat + 1) * (p.val.toNat + 12) ≤
      c.size + (p.val.toNat + 12)
    rw [Nat.add_mul, Nat.one_mul]
    omega

/--
From an openable disk, under every instance `sp`: the recovery calls from the handle
`Storage::open` returned, a script of writer calls on the writer they return, a crash at any
point, then a new run on the crash state: `Storage::open` and the recovery calls again.

Premises: `b` is a fresh handle on the blob `nm` whose durable bytes are `c` (`Fresh`: what
`Storage::open` returns, `reboot_fresh`, with `size` the length of `c`), the instance accepts
the cache `cr` (the cache `CacheRef::new` returns does, `newCache_spec`), `cr` has page size
`p`, the capacity plus a page fits `u64`, and `c` plus two pages fits the file limit. The script
stays in scope from the recovered view `a = sp.recovered nm ps c`, whose bytes and synced bytes
are the bytes recovery keeps of `c` (`ScriptOk`: no append completes a page, reads in the page
that holds the end of the bytes).
- Ok: the writer stands for the view at the end of the script.
- Err (a call of the recovery or of the script failed and dropped its writer): every crash
  state is a crash state of a point of the script or of the recovery.
- panic, divergence: never.
- In every world the run passes through, for every crash state `d`, with `X` the bytes
  recovery keeps of what `d` shows under `nm`: `X` starts with the synced bytes of some point
  of the script (the recovered view is its first point), and in a new run on `d` `Storage::open`
  keeps those bytes in every crash state and returns, if Ok, a handle from which the recovery
  calls return, if all are Ok, a writer that holds `X`, all of it synced. The new run needs
  only its cache and a capacity: its room is derived. Every crash state of the run is at most
  one page longer than `c` (`recover_shows`, `script_shows`, `load_pages`), so the second page
  of room in the premise is the room of the new run.
-/
theorem open_script_then_reboot {ops : Ops} (sp : Spec ops) {nm : BlobName} {c : Bytes}
    {b : Blob} {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + 2 * (p.val.toNat + 12) + dataOffset ≤ fileMax) (q : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) q) :
    wpv (CrashThenReboot sp nm p.val.toNat ((sp.recovered nm p.val.toNat c).trace q))
      (Spec.openThenScript ops b size cap cr buf o q)
      (sp.scriptPost (sp.recovered nm p.val.toNat c) q) w := by
  have hroom1 : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax := by omega
  have hs := sp.open_script_then_open buf o hf hc hp hcap hroom1 q hq
  have hwf := always_wellFormed (Spec.openThenScript ops b size cap cr buf o q) hf.wf
  have hA := open_script_shows sp buf o hf hc hp hcap hroom1 q hq
  exact ⟨hs.1, fun v hv => crashThenReboot_of_open sp (hwf v hv) (hs.2 v hv) (hA v hv)
    (by omega)⟩

/--
From an openable disk, at every prefix of a script, under every instance `sp`: the recovery
calls from the handle `Storage::open` returned and a script `q1 ++ q2` on the writer they return.
Once the recovery calls and `q1` returned Ok, a crash anywhere in `q2`, then a new run on the
crash state (`Storage::open` and the recovery calls again), gives back bytes that start with the
bytes synced at the end of `q1`. So every sync of `q1` that returned Ok is kept through every
later call, including one that fails.

Premises: those of `open_script_then_reboot` for the script `q1 ++ q2`, and the recovery calls and
`q1` returned Ok with the writer `s1` in world `w1` (`Spec.openThenScript_append`: the run of
`q1 ++ q2` goes on with `q2` from there).
- The writer `s1` stands for `b := r.final q1`, `r` the recovered view `sp.recovered nm ps c`.
- Ok of `q2`: the writer stands for the view at the end of the script.
- Err of `q2` (a call failed and dropped the writer), panic, divergence: as in `Spec.script`.
  The world of an Err is one the run passes through.
- In every world the run of `q2` from `s1` passes through, `w1` among them, for every crash
  state `d`, with `X` the bytes recovery keeps of what `d` shows under `nm`: `X` starts with
  `b.synced`, and in a new run on `d` `Storage::open` keeps those bytes in every crash state and
  returns, if Ok, a handle from which the recovery calls return, if all are Ok, a writer that
  holds `X`, all of it synced (`CrashThenReboot`).
-/
theorem open_prefix_then_reboot {ops : Ops} (sp : Spec ops) {nm : BlobName} {c : Bytes}
    {b : Blob} {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + 2 * (p.val.toNat + 12) + dataOffset ≤ fileMax) (q1 q2 : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) (q1 ++ q2)) {s1 : Writer Blob Append}
    {w1 : World}
    (hr : (Spec.openThenScript ops b size cap cr buf o q1).result w = .ok (.Ok s1) w1) :
    sp.Rep ((sp.recovered nm p.val.toNat c).finalS q1) s1 w1 ∧
      wpv (CrashThenReboot sp nm p.val.toNat [(sp.recovered nm p.val.toNat c).finalS q1])
        (Spec.runScript ops q2 s1)
        (sp.scriptPost ((sp.recovered nm p.val.toNat c).finalS q1) q2) w1 := by
  have hroom1 : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax := by omega
  obtain ⟨hrep, hs⟩ := sp.open_prefix_then_open buf o hf hc hp hcap hroom1 q1 q2 hq hr
  have hwf := always_wellFormed (Spec.runScript ops q2 s1) (sp.rep_safe _ _ _ hrep).2.2.1.disk
  -- The run of `q2` goes on from the run of `q1`: its crash states are those of the script.
  have hA : (Spec.runScript ops q2 s1).Always (ShowsAtMost nm (c.size + (p.val.toNat + 12)))
      w1 := by
    have h := open_script_shows sp buf o hf hc hp hcap hroom1 (q1 ++ q2) hq
    rw [Spec.openThenScript_append] at h
    exact (M.always_bind.mp h).2 _ _ hr
  exact ⟨hrep, hs.1, fun v hv => crashThenReboot_of_open sp (hwf v hv) (hs.2 v hv) (hA v hv)
    (by omega)⟩

end Commonware.Proofs.Interface.Paged.Real
