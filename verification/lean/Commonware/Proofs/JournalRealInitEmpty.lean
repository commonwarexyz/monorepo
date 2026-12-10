import Commonware.Proofs.JournalRealInitHealthy
import Commonware.Proofs.JournalRealHealthy
import Commonware.Proofs.FixedJournalNewRun
import Commonware.Proofs.FixedJournalR3RepairAnchor
import Commonware.Proofs.FixedJournalR3RepairSteps

/-!
# `Journal::init` on an empty storage, on a healthy run

The liveness half of the clause `init_empty` of the journal interface (`Spec`,
`Interface/JournalSpec.lean`): `Journal::init` in a new run on a storage with no blob returns
Ok on every healthy run (`M.Healthy`, `Runtime/Healthy.lean`). The steps that do not touch the
checkpoint store are in `JournalRealInitHealthy.lean`. Here they compose with it:

```text
 lemma                      program                         on a healthy run
 checkpoint_open_wph_facts  Checkpoint::open, no file        Ok: a live idle store of no
                                                             entry, the other partitions
                                                             still missing, the caller's
                                                             weak memory
 persist_wph                Checkpoint::persist              Ok: the puts, then the sync of
                                                             the store (store_sync_wph)
 repair_wph_empty           Recovery::repair_to, no blob     Ok: persist(ipb, 0, 0), nothing
                                                             removed, no tail repaired
 publish_wph_empty          Recovery::publish, no blob       Ok: repair_to, then blob 0 of
                                                             the blob partition opened
 inner_init_wph_empty       Inner::init                      Ok
 init_empty_wph             Journal::init (awaited)          Ok, for every NextRunR
```

Each step hands the next the world facts it needs from the `wp` laws of the step
(`checkpoint_open_all`, `persist_safe`, `persist_files`, `persist_weakCounter`), joined with
its healthy run by `wph_and_wp`.

The safety half of `init_empty` (on every run, an Ok result stands for the empty view,
`RealRep`) and the clause itself are in `JournalRealInitEmptyOk.lean`.
-/

namespace Commonware.Proofs.Journal.HealthyInit

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Std.Collections Commonware.Std.CollectionsLaws Commonware.Std.BTreeMapModel
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells)

/-! ## `Checkpoint::persist` -/

/--
`Checkpoint::persist` (checkpoint.rs) on a healthy run: Ok. It stages the boundary and the
watermark (`persistS`), then syncs the store, which returns Ok (`store_sync_wph`).

Premises: a live store that holds no started sync, nothing in flight, room for a commit, and
staged entries under the keys of the checkpoint (so the entries fit one page).
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem persist_wph
    (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hl : (storeContract 0).Live cp.metadata w)
    (hq : (storeContract 0).inflight cp.metadata w = none) (hi : w.pending = [])
    (hr : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hk : CpKeys ((storeContract 0).abs cp.metadata).staged) :
    wph (Checkpoint.persist.closure_0 cp ipb b wm) { ok := fun r _ => ∃ cp', r = .Ok cp' } w := by
  have hv : (storeContract 0).Valid cp.metadata := (storeContract 0).valid_of_live _ _ hl
  have hst := staged_persistS (storeContract 0) cp ipb b wm
  rw [wph_congr_erase (persist_erase (storeContract 0) cp _ _ _ hv),
    wph_congr_erase (sync_closure_erase (storeContract 0) _)]
  refine wph_bind (wph_mono (Journal.Model.store_sync_wph _ w (hst.2.1 w hl)
    (Journal.Model.quiet_persistS _ _ _ hq) hi (by rw [hst.1 hv]; exact hr)
    (FixedJournal.Real.fits_persist_la hl hk _ _ _)) ?_ False.elim (fun _ h => h.elim)
    False.elim)
  rintro r w' ⟨s', rfl⟩
  dsimp only [Post.bindH]
  exact wph_pure ⟨_, rfl⟩

/-! ## The positions of a journal of no item -/

theorem umin_zero (b : U64) : umin (0 : U64) b = 0 := by
  apply u64_ext
  rw [toInt_umin, show RInt.toInt (0 : U64) = 0 from rfl]
  have := toInt_nonneg b
  omega

theorem blobOf_zero (n : U64) : blobOf (0 : U64) n = 0 := by
  apply u64_ext
  rw [toInt_blobOf, show RInt.toInt (0 : U64) = 0 from rfl, Int.zero_ediv]

theorem firstPos_zero (n : U64) : firstPos (0 : U64) n = .Ok 0 := by
  have h : RInt.toInt (0 : U64) * RInt.toInt n ≤ U64MAX := by
    rw [show RInt.toInt (0 : U64) = 0 from rfl, Int.zero_mul]
    omega
  obtain ⟨s, hs, hv⟩ := firstPos_ok h
  rw [hs]
  congr 1
  apply u64_ext
  rw [hv, show RInt.toInt (0 : U64) = 0 from rfl, Int.zero_mul]

theorem firstIn_zero (n : U64) : firstIn (0 : U64) 0 n = .Ok 0 := by
  unfold firstIn
  rw [firstPos_zero]
  congr 1

theorem sub_zero_zero : U64.sub (0 : U64) 0 = pure 0 := by
  show (RInt.check (RInt.toInt (0 : U64) - RInt.toInt (0 : U64)) : M U64) = pure 0
  rw [show RInt.toInt (0 : U64) = 0 from rfl]
  rfl

theorem isMultiple_zero (n : U64) : isMultiple 0 n = true := by
  unfold isMultiple
  split <;> simp

/-! ## `Recovery::repair_to` with no blob -/

variable {A : Type} [commonware_codec.codec.FixedSize A]

/--
`Recovery::repair_to` (fixed.rs) without a size bound on a recovery of no blob, on a healthy
run: Ok. The retained size is 0, the checkpoint holds no watermark, so it persists the
boundary 0 and the watermark 0 (`persist_wph`), then no blob is removed and no tail is
repaired. The returned recovery keeps the configuration, the partition, the bound flag, no
pending writer and the bounds `0..0`, and its checkpoint is one that the persist returned:
every fact `Q` that the persist leaves of its result holds of it.

Premises: bounds `0..0`, no pending writer, no discarded blob, watermark 0, items per blob that
are not zero, items of nonzero size, a live store with no started sync, nothing in flight, room
for a commit, staged entries under the keys of the checkpoint and no staged watermark, and the
fact `Q` of the persist.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem repair_wph_empty
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) {w : World}
    (hb : r.bounds = ⟨0, 0⟩) (hp : r.pending = ⟨[]⟩) (hd : r.discarded = #[])
    (hwm : r.watermark = 0) (hipb : RInt.toInt r.cfg.items_per_blob.val ≠ 0)
    (hl : (storeContract 0).Live r.checkpoint.metadata w)
    (hq : (storeContract 0).inflight r.checkpoint.metadata w = none) (hi : w.pending = [])
    (hr : 0 < ((storeContract 0).abs r.checkpoint.metadata).headroom)
    (hk : CpKeys ((storeContract 0).abs r.checkpoint.metadata).staged)
    (hw0 : wmOf ((storeContract 0).abs r.checkpoint.metadata).staged = none)
    {Q : Checkpoint Storage → World → Prop}
    (hQ : wp (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val 0 0)
      { ok := fun res w' => ∀ cp', res = .Ok cp' → Q cp' w', panic := True,
        crash := fun _ => True, div := True } w) :
    wph (Recovery.repair_to.closure_0 r 18446744073709551615)
      { ok := fun res w' => ∃ r', res = .Ok r' ∧ r'.cfg = r.cfg ∧ r'.partition = r.partition ∧
          r'.bounded = r.bounded ∧ r'.pending = ⟨[]⟩ ∧ r'.bounds = ⟨0, 0⟩ ∧
          Q r'.checkpoint w' } w := by
  have hv : (storeContract 0).Valid r.checkpoint.metadata := (storeContract 0).valid_of_live _ _ hl
  unfold Recovery.repair_to.closure_0
  extract_lets bb302 bb300 ttrue self3 msz t6 t7 t11 t16 bb265 bb257 bb200 bb136 bb129 bb72 bb64
    tfalse tg1 tg2 bb34 t43 jp jp2
  simp only [M.onDrops_pure_bind, wph_onDrops]
  simp only [self3, ttrue, msz, t6, t7, t11, t16, t43, ord_min_eq, pure_bind, hb]
  -- The retained size is 0: no prune error, tail blob 0, first item 0, no byte.
  have hlt : U64.lt (0 : U64) 0 = false := by decide
  simp only [umin_zero, hwm, hlt, Bool.false_eq_true, core.num.nonzero.NonZero.get,
    pure_bind, position_to_blob_eq _ _ hipb, blobOf_zero, first_in_blob_eq, firstIn_zero,
    FixedRecovery.branch_ok, sub_zero_zero, items_to_bytes_eq hA, firstPos_zero,
    is_multiple_eq, isMultiple_zero, core.bool.Bool.then_some_eq,
    watermark_eq (storeContract 0) _ hv, hw0, optNe_eq, ne_eq, reduceCtorEq, not_false_eq_true,
    decide_true, ↓reduceIte]
  -- The checkpoint holds no watermark: persist(ipb, 0, 0).
  simp only [bb34, tfalse, ttrue, persist_call, pure_bind,
    Metadata.Real.Healthy.wph_withDrops_bind, Future.await]
  refine wph_bind (wph_mono (wph_and_wp hQ (persist_wph r.checkpoint _ _ _ hl hq hi hr hk)) ?_
    (fun h => h.2.elim) (fun _ h => h.2.elim) (fun h => h.2.elim))
  rintro res w₃ ⟨hQ₃, cp', rfl⟩
  dsimp only [Post.bindH]
  simp only [FixedRecovery.branch_ok, pure_bind]
  -- No blob to remove, no writer above the tail, no tail to repair.
  simp only [bb64, beq_self_eq_true, ↓reduceIte, hd, alloc.vec.Vec.is_empty, Array.size_empty,
    pure_bind, hp, keys_eq]
  refine wph_bind (wph_of_wp (Commonware.Std.IterLaws.wp_any pureNext_keys
    (fun b => U64.gt b 0) _ (fun _ => rfl) _ fun it' => ?_))
  dsimp only [Post.bindH]
  simp only [keyList, List.map_nil, List.any_nil, Bool.false_eq_true, ↓reduceIte, bb136]
  refine wph_rustLoop_once ?_
  simp only [pop_eq, Array.back?_empty, Array.pop_empty, pure_bind, bind_assoc, bind_pure]
  refine wph_rustLoop_once ?_
  simp only [(last_key_value_eq _).1, List.getLast?_nil, pure_bind, bb200,
    alloc.collections.btree.map.BTreeMap.remove_eq, removeEntry, bb265, bb302]
  exact wph_pure ⟨_, rfl, rfl, rfl, rfl, rfl, rfl, hQ₃ cp' rfl⟩

/-! ## `Recovery::publish` with no blob -/

/-- A live store with no started sync is idle. -/
theorem liveIdle_of_quiet
    {s : Store} {w : World} (hl : (storeContract 0).Live s w)
    (hq : (storeContract 0).inflight s w = none) : LiveIdle s w := by
  have hq' : s._0.state.pending = none := by
    have hin : inflightIn s w = none := hq
    simp only [inflightIn, inflightAt] at hin
    cases hpe : s._0.state.pending with
    | none => rfl
    | some x => simp [hpe] at hin
  exact ((storeContract_live_iff 0 s w).mp hl).1.idle_of_none hq'

/--
What `persist(ipb, 0, 0)` leaves on every run that returns a checkpoint: a live store with no
started sync whose staged watermark is 0, every name of another partition `q` resolving as
before, and the weak counter `id` as before.
-/
theorem persist_facts
    (cp : Checkpoint Storage) (ipb : U64) {w : World} {q : String}
    (hl : (storeContract 0).Live cp.metadata w)
    (hr : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hk : CpKeys ((storeContract 0).abs cp.metadata).staged)
    (hq : q ≠ ((storeContract 0).abs cp.metadata).home.partition)
    {id : Nat} {x : U64} (hid : w.WeakCounter id x) :
    wp (Checkpoint.persist.closure_0 cp ipb 0 0)
      { ok := fun res w' => ∀ cp', res = .Ok cp' →
          (storeContract 0).Live cp'.metadata w' ∧
          (storeContract 0).inflight cp'.metadata w' = none ∧
          wmOf ((storeContract 0).abs cp'.metadata).staged = some 0 ∧
          (∀ nm : Bytes, w'.disk.find ⟨q, nm⟩ = w.disk.find ⟨q, nm⟩) ∧ w'.WeakCounter id x
        panic := True, crash := fun _ => True, div := True } w := by
  have hfit := FixedJournal.Real.fits_persist_la hl hk ipb 0 0
  refine wp_mono (wp_and (wp_and (persist_safe (storeContract 0) cp ipb 0 0 hl hr hfit)
    (R3R.persist_files (n := 0) hq cp ipb 0 0 hl rfl hr hfit))
    (R3R.persist_weakCounter (n := 0) cp ipb 0 0 hl hr hfit hid)) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  rintro res w' ⟨⟨hs, hF⟩, hW⟩ cp' rfl
  obtain ⟨hl', hst', -, hq', -, -⟩ := hs
  refine ⟨hl', hq', ?_, fun nm => hF.find rfl, hW⟩
  rw [hst']
  simp [persisted, wmOf, u64Of_setKey_same]

/--
`Recovery::publish` (fixed.rs) without a size bound of a recovery of no blob, on a healthy run:
Ok. `repair_to` persists the watermark 0 (`repair_wph_empty`), `Writable::recover` opens blob
0 of the blob partition with no pending writer (`recover_empty_wph`), the open is unbounded so
nothing more is committed, and `Inner::from_blobs` finds the watermark it expects.

Premises: those of `repair_wph_empty`, an unbounded recovery, a blob partition apart from the
store's, valid, of at most 255 bytes and holding no blob 0, a write buffer that fits once
rounded to whole pages, and the weak counter of the page cache.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem publish_wph_empty
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) {w : World}
    (hb : r.bounds = ⟨0, 0⟩) (hp : r.pending = ⟨[]⟩) (hd : r.discarded = #[])
    (hwm : r.watermark = 0) (hub : r.bounded = false)
    (hipb : RInt.toInt r.cfg.items_per_blob.val ≠ 0)
    (hl : (storeContract 0).Live r.checkpoint.metadata w)
    (hq : (storeContract 0).inflight r.checkpoint.metadata w = none) (hi : w.pending = [])
    (hr : 0 < ((storeContract 0).abs r.checkpoint.metadata).headroom)
    (hk : CpKeys ((storeContract 0).abs r.checkpoint.metadata).staged)
    (hw0 : wmOf ((storeContract 0).abs r.checkpoint.metadata).staged = none)
    (hhome : r.partition.name ≠ ((storeContract 0).abs r.checkpoint.metadata).home.partition)
    (hvb : validPartition r.partition.name = true) (hnb : r.partition.name.utf8ByteSize ≤ 255)
    (hfree : w.disk.find ⟨r.partition.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = none)
    (hcap : PagedTip.nextMul (PagedTip.un r.partition.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf r.partition.page_cache).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (PagedOpen.OpenEnv.counter r.partition.page_cache).id x) :
    wph (Recovery.publish.closure_0 r 18446744073709551615)
      { ok := fun res _ => ∃ j, res = .Ok j } w := by
  have hQ := persist_facts r.checkpoint r.cfg.items_per_blob.val hl hr hk hhome hid
  unfold Recovery.publish.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wph_onDrops, R3Pub.repair_to_call, pure_bind,
    Metadata.Real.Healthy.wph_withDrops_bind, Future.await]
  refine wph_bind (wph_mono (repair_wph_empty hA r hb hp hd hwm hipb hl hq hi hr hk hw0 hQ) ?_
    False.elim (fun _ h => h.elim) False.elim)
  rintro res w₃ ⟨r', rfl, hcfg, hpart, hbdd, hpend, hbnds, hl₃, hq₃, hwm₃, hfind₃, hid₃⟩
  dsimp only [Post.bindH]
  have hipb' : RInt.toInt r'.cfg.items_per_blob.val ≠ 0 := by rw [hcfg]; exact hipb
  have hidle₃ := liveIdle_of_quiet hl₃ hq₃
  simp only [core.ops.try_trait.Try.branch, pure_bind, core.num.nonzero.NonZero.get, hbnds,
    position_to_blob_eq _ _ hipb', blobOf_zero, hpend, R3Pub.recover_call,
    Metadata.Real.Healthy.wph_withDrops_bind]
  refine wph_bind (wph_mono (recover_empty_wph r'.partition hidle₃.idle hidle₃.fresh
    (by rw [hpart]; exact hvb) (by rw [hpart]; exact hnb) (by rw [hpart, hfind₃]; exact hfree)
    (by rw [hpart]; exact hcap)
    (x := x) (by rw [hpart]; exact hid₃)) ?_ False.elim (fun _ h => h.elim) False.elim)
  rintro res w₄ ⟨blobs, rfl⟩
  dsimp only [Post.bindH]
  have hnb : ¬ r'.bounded = true := by rw [hbdd, hub]; decide
  have hcfgd : core.mem.drop_glue r'.cfg = pure () := PagedInv.PathEnv.drop_cache r'.cfg.page_cache
  simp only [pure_bind]
  rw [ite_eq_right_of_eq_false _ _ (eq_false hnb)]
  rw [R3Pub.from_blobs_eq (n := 0) blobs r'.checkpoint _ _
    ((storeContract 0).valid_of_live _ _ hl₃) hwm₃]
  simp only [pure_bind, hcfgd]
  exact wph_pure ⟨_, rfl⟩

/-! ## `Checkpoint::open` on an empty storage -/

/-- `Checkpoint::open` (checkpoint.rs) from a world at rest whose disk holds no file, on a
healthy run: Ok. It is `Metadata::init` of `{p}-metadata` (`init_empty_h_of`). Premises:
nothing in flight, a fresh and well formed world, no file, a valid name of at most 255 bytes. -/
theorem checkpoint_open_wph_empty (ctx : Storage) (p : String) {w : World} (hr : Ready w)
    (hf0 : w.disk.files = []) (hv : validPartition (p ++ "-metadata") = true)
    (hn : (p ++ "-metadata").utf8ByteSize ≤ 255) :
    wph (Checkpoint.«open».closure_0 ctx p) { ok := fun r _ => ∃ cp, r = .Ok cp } w := by
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops, Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_metadata, core.hint.must_use, pure_bind,
    Future.await, commonware_storage.metadata.storage.Metadata.init]
  refine wph_bind (wph_mono (Metadata.Real.Healthy.init_empty_h_of ctx
    { partition := p ++ "-metadata", codec_config := () } hr hf0 hv hn) ?_ id (fun _ h => h) id)
  rintro r w1 ⟨s, rfl⟩
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind]
  exact wph_pure ⟨_, rfl⟩

/-- The reboot of an empty storage is its own crash state. -/
theorem crash_empty_self (τ : Nat → Nat) : crashStates (reboot Disk.empty τ) Disk.empty :=
  (Disk.crashStates_nil _ _).mpr ⟨fun _ _ => Cut.none, fun _ => 0, fun _ => false, [], rfl⟩

/--
`Checkpoint::open` in a new run on an empty storage, on a healthy run: Ok with a live store
that holds no started sync, stages no entry, has room for two commits and the configuration
`{p}-metadata`, in a world where every other partition is still missing and holds no name, with
the weak memory and the views of the caller.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem checkpoint_open_wph_facts
    {G : LawsW.Geom} (ctx : Storage) (p : String)
    (tape : Nat → Nat) (cs : R3Reboot.CallerMem) (hv : validPartition p = true)
    (hn : p.utf8ByteSize ≤ 246) (hpart : G.part ≠ (R3Pub.homeOf p).partition) :
    wph (Checkpoint.«open».closure_0 ctx p)
      { ok := fun r w' => ∃ cp, r = .Ok cp ∧ (storeContract 0).Live cp.metadata w' ∧
          (storeContract 0).inflight cp.metadata w' = none ∧
          ((storeContract 0).abs cp.metadata).staged = noEntries ∧
          ((storeContract 0).abs cp.metadata).home = R3Pub.homeOf p ∧
          2 ≤ ((storeContract 0).abs cp.metadata).headroom ∧
          (∀ q, q ≠ (R3Pub.homeOf p).partition → ∀ nm : Bytes,
            w'.disk.find ⟨q, nm⟩ = none ∧ w'.disk.hasPartition q = false) ∧
          w'.weak = cs.weak ∧ w'.views = cs.views } (rebootCells Disk.empty tape cs) := by
  have hwf : Disk.empty.WellFormed := Disk.WellFormed.empty
  have hf0 : (rebootCells Disk.empty tape cs).disk.files = [] := by
    simp [rebootCells, reboot, Disk.reboot, Disk.mapFiles, Disk.empty]
  have ho : (storeContract 2).Openable (R3Pub.homeOf p) (rebootCells Disk.empty tape cs) :=
    R3Reboot.reboot_openable (crash_empty_self tape)
      (Interface.Journal.Real.storeD_nil hwf rfl _) tape cs
  have hrest : Journal.Model.Rest (R3Pub.homeOf p) (rebootCells Disk.empty tape cs) :=
    R3Main.rest_reboot hwf tape cs
  have hall := R3Pub.checkpoint_open_all (n := 2) (lo := 0) hpart ctx _ ho hrest
  have hh := checkpoint_open_wph_empty ctx p (w := rebootCells Disk.empty tape cs)
    ⟨rfl, R3Reboot.fresh_rebootCells _ _ _, hwf.reboot⟩ hf0 (validPartition_metadata hv)
    (by rw [size_metadata]; omega)
  refine wph_mono (wph_and_wp hall hh) ?_ (fun h => h.2.elim) (fun _ h => h.2.elim)
    (fun h => h.2.elim)
  rintro res w' ⟨⟨⟨⟨⟨hopened, hrm⟩, -, hfr, -, hweak, hviews⟩, -⟩, -⟩, cp, rfl⟩
  obtain ⟨hlive, hhome, hidle, -, d₀, hd₀, hstaged⟩ := hopened
  have hf : d₀.files = [] := Interface.Metadata.Real.files_of_reboot_empty (τ := tape) hd₀
  refine ⟨cp, rfl, hlive, hidle, ?_, hhome, hrm cp rfl, fun q hq nm => ?_, hweak, hviews⟩
  · show ((storeContract 2).abs cp.metadata).staged = noEntries
    rw [hstaged]
    exact Interface.Metadata.Real.durableOf_of_nil hf
  · have hF := hfr q hq
    rw [hF.find rfl, hF.hasPartition]
    simp [rebootCells, reboot, Disk.reboot, Disk.mapFiles, Disk.empty, Disk.find, Disk.lookup,
      Disk.hasPartition, Disk.names]

/-! ## `Inner::init` and `Journal::init` on an empty storage -/

/--
`Inner::init` (fixed.rs) in a new run on an empty storage, on a healthy run: Ok.
`Checkpoint::open` opens a store of no entry (`checkpoint_open_wph_facts`), `Recovery::open`
finds no blob (`recovery_open_wph_empty`) and `publish` persists the watermark 0 and opens
blob 0 (`publish_wph_empty`).

Premises: a valid partition name of at most 246 bytes (`{p}-metadata` has nine bytes more), a
write buffer that fits once rounded to whole pages, the weak counter of the page cache in the
caller's memory, items of nonzero size.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem inner_init_wph_empty
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : commonware_storage.journal.contiguous.fixed.Config)
    (tape : Nat → Nat) (cs : R3Reboot.CallerMem) (hv : validPartition cfg.partition = true)
    (hn : cfg.partition.utf8ByteSize ≤ 246)
    (hcap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat < 2 ^ 64) {x : U64}
    (hid : (rebootCells Disk.empty tape cs).WeakCounter
      (PagedOpen.OpenEnv.counter cfg.page_cache).id x) :
    wph (Inner.init.closure_0 (A := A) ctx cfg) { ok := fun r _ => ∃ j, r = .Ok j }
      (rebootCells Disk.empty tape cs) := by
  obtain ⟨ctx', hc⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "meta" = pure ctx' :=
    ⟨ctx, R3Pub.child_meta ctx⟩
  have hipb : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
    intro h0
    apply cfg.items_per_blob.ne
    apply u64_ext
    rw [h0]
    rfl
  have hne := R3Open.partNames_holds cfg.partition
  unfold Inner.init.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wph_onDrops, Metadata.Real.Healthy.wph_withDrops_bind, hc,
    core.ops.deref.Deref.deref, pure_bind, open_call, Future.await]
  refine wph_bind (wph_mono (checkpoint_open_wph_facts
    (G := Interface.Journal.Real.geomOf (A := A) cfg) ctx'
    cfg.partition tape cs hv hn hne.1) ?_
    False.elim (fun _ h => h.elim) False.elim)
  rintro res w₁ ⟨cp, rfl, hl₁, hq₁, hst₁, hhome₁, hroom₁, hpart₁, hweak₁, hviews₁⟩
  dsimp only [Post.bindH]
  simp only [core.ops.try_trait.Try.branch, pure_bind, R3Pub.recovery_open_call,
    Metadata.Real.Healthy.wph_withDrops_bind]
  have hidle₁ := liveIdle_of_quiet hl₁ hq₁
  have hv₁ : (storeContract 0).Valid cp.metadata := (storeContract 0).valid_of_live _ _ hl₁
  refine wph_bind (wph_mono (recovery_open_wph_empty 0 ctx cfg cp hv₁ (by rw [hst₁]; rfl)
    (by rw [hst₁]; rfl) (by rw [hst₁]; rfl) hA hidle₁.idle hidle₁.fresh hv
    (validPartition_blobs hv) (by rw [size_blobs]; omega)
    (hpart₁ cfg.partition hne.2 (Commonware.Std.beBytes 8 (0 : U64).toNat)).2
    (hpart₁ (cfg.partition ++ "-blobs") hne.1 (Commonware.Std.beBytes 8 (0 : U64).toNat)).2) ?_
    False.elim (fun _ h => h.elim)
    False.elim)
  rintro res w₂ ⟨r, rfl, hcfg, hcp, hpend, hdisc, hbnds, hwm, hbdd, hpn, hpc, hpw, rfl⟩
  dsimp only [Post.bindH]
  simp only [pure_bind, R3Pub.publish_call, Metadata.Real.Healthy.wph_withDrops_bind]
  -- The world after the two scans of `Recovery::open`.
  have hd₂ : ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))).disk =
      w₁.disk := by rw [after_scan_disk, after_scan_disk]
  have hidle₂ : LiveIdle cp.metadata
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    hidle₁.congr hd₂ hidle₁.idle ((hidle₁.fresh.after _).after _) rfl
  have hl₂ : (storeContract 0).Live cp.metadata
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    (storeContract_live_iff 0 _ _).mpr
      ⟨.inl hidle₂, by rw [hd₂]; exact ((storeContract_live_iff 0 _ _).mp hl₁).2⟩
  refine wph_bind (wph_mono (publish_wph_empty hA r hbnds hpend hdisc hwm hbdd
    (by rw [hcfg]; exact hipb) (by rw [hcp]; exact hl₂)
    (by rw [hcp]; exact Interface.Journal.Real.quiet_world hq₁) hidle₂.idle
    (by rw [hcp]; omega) (by rw [hcp, hst₁]; exact cpKeys_noEntries)
    (by rw [hcp, hst₁]; rfl) (by rw [hcp, hhome₁, hpn]; exact hne.1)
    (by rw [hpn]; exact validPartition_blobs hv) (by rw [hpn, size_blobs]; omega)
    (by rw [hpn, hd₂]; exact (hpart₁ _ hne.1 _).1)
    (by rw [hpw, hpc]; exact hcap) (x := x)
    (by rw [hpc]; exact hid.congr hweak₁ hviews₁)) ?_ False.elim (fun _ h => h.elim)
    False.elim)
  rintro res w₃ ⟨j, rfl⟩
  dsimp only [Post.bindH]
  exact wph_pure ⟨_, rfl⟩

/-! ## A partition prefix over 246 bytes -/

/-- `Checkpoint::open` (checkpoint.rs) on a healthy run returns an error when `{p}-metadata`
has more than 255 bytes: it is `Metadata::init` of that partition (`init_refused_h`).
Premises: nothing in flight, a fresh and well formed world, a valid prefix of more than 246
bytes. -/
theorem checkpoint_open_refused (ctx : Storage) (p : String) {w : World} (hr : Ready w)
    (hv : validPartition p = true) (hn : 246 < p.utf8ByteSize) :
    wph (Checkpoint.«open».closure_0 ctx p) { ok := fun r _ => ∃ e, r = .Err e } w := by
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops, Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_metadata, core.hint.must_use, pure_bind,
    Future.await, commonware_storage.metadata.storage.Metadata.init]
  refine wph_bind (wph_mono (Metadata.Real.Healthy.init_refused_h ctx
    { partition := p ++ "-metadata", codec_config := () } hr (validPartition_metadata hv)
    (by rw [size_metadata]; omega)) ?_ id (fun _ h => h) id)
  rintro r w1 ⟨e, rfl⟩
  simp only [Post.bindH, FixedRecovery.branch_err, pure_bind,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
  exact wph_pure ⟨_, rfl⟩

/--
`Inner::init` (fixed.rs) on a healthy run returns an error when the partition prefix has
valid characters and more than 246 bytes: its first step, `Checkpoint::open`, opens
`{p}-metadata`, which has more than 255 bytes (`checkpoint_open_refused`).

Premises: nothing in flight, a fresh and well formed world, a valid prefix of more than 246
bytes.
- Ok: never on a healthy run. Err: always there. Panic, crash, divergence: never there.
-/
theorem inner_init_refused
    (ctx : Storage) (cfg : commonware_storage.journal.contiguous.fixed.Config) {w : World}
    (hr : Ready w) (hv : validPartition cfg.partition = true)
    (hn : 246 < cfg.partition.utf8ByteSize) :
    wph (Inner.init.closure_0 (A := A) ctx cfg) { ok := fun r _ => ∃ e, r = .Err e } w := by
  obtain ⟨ctx', hc⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "meta" = pure ctx' :=
    ⟨ctx, R3Pub.child_meta ctx⟩
  unfold Inner.init.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wph_onDrops, Metadata.Real.Healthy.wph_withDrops_bind, hc,
    core.ops.deref.Deref.deref, pure_bind, open_call, Future.await]
  refine wph_bind (wph_mono (checkpoint_open_refused ctx' cfg.partition hr hv hn) ?_ id
    (fun _ h => h) id)
  rintro res w₁ ⟨e, rfl⟩
  simp only [Post.bindH, FixedRecovery.branch_err, pure_bind,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
  exact wph_pure ⟨_, rfl⟩

end Commonware.Proofs.Journal.HealthyInit

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3Pub (JCfg)
open commonware_storage.journal.contiguous.fixed (Journal)

variable {A : Type} [commonware_codec.codec.FixedSize A]
variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/--
`Journal::init` in a new run on an empty storage returns Ok on every healthy run: the liveness
half of the clause `init_empty` of `Spec` at `realOps` (`inner_init_wph_empty`, then the box).

Premises: a new run on an empty storage (`NextRunR`: the caller's memory holds the counter of
the page cache and `init` accepts the configuration), items of nonzero size.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem init_empty_wph
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : JCfg) (w : World) (h : NextRunR cfg .empty w) :
    wph (call ((realOps (A := A)).init ctx cfg)) { ok := fun r _ => ∃ s, r = .Ok s } w := by
  obtain ⟨⟨tape, cs, rfl⟩, ⟨x, hx⟩, hv, hn, hcap⟩ := h
  have hc : call ((realOps (A := A)).init ctx cfg) = Journal.init.closure_0 ctx cfg := by
    simp only [call, realOps, Journal.init, pure_bind]
  rw [hc, wph_congr_erase (init_body ctx cfg)]
  refine wph_bind (wph_mono (Journal.HealthyInit.inner_init_wph_empty hA ctx cfg tape cs hv hn
    hcap hx) ?_ False.elim (fun _ h => h.elim) False.elim)
  rintro r w' ⟨j, rfl⟩
  dsimp only [Post.bindH]
  exact wph_pure ⟨_, rfl⟩

/--
`Journal::init` returns an error on every healthy run when the partition prefix has valid
characters and more than 246 bytes: it opens `{partition}-metadata` first, nine bytes longer,
and "A partition name can have at most 255 bytes" (`Storage`). So the bound of `CfgOk` is
exact: the name `letters 246` of 247 bytes is refused (`init_letters246_refused`), and that of
246 bytes meets `CfgOk` (`cfgOk_letters245`).

Premises: nothing in flight, a fresh and well formed world, a valid prefix of more than 246
bytes.
- Ok: never on a healthy run. Err: always there. Panic, crash, divergence: never there.
-/
theorem init_refused_wph
    (ctx : Storage) (cfg : JCfg) {w : World} (hr : Metadata.Real.Ready w)
    (hv : validPartition cfg.partition = true) (hn : 246 < cfg.partition.utf8ByteSize) :
    wph (call ((realOps (A := A)).init ctx cfg)) { ok := fun r _ => ∃ e, r = .Err e } w := by
  have hc : call ((realOps (A := A)).init ctx cfg) = Journal.init.closure_0 ctx cfg := by
    simp only [call, realOps, Journal.init, pure_bind]
  rw [hc, wph_congr_erase (init_body ctx cfg)]
  refine wph_bind (wph_mono (Journal.HealthyInit.inner_init_refused ctx cfg hr hv hn) ?_ id
    (fun _ h => h) id)
  rintro r w' ⟨e, rfl⟩
  dsimp only [Post.bindH]
  exact wph_pure ⟨_, rfl⟩

/-- `Journal::init` with the valid partition prefix of 247 bytes `letters 246` returns an
error on every healthy run. -/
theorem init_letters246_refused
    (ctx : Storage) (cfg : JCfg) (hp : cfg.partition = letters 246) {w : World}
    (hr : Metadata.Real.Ready w) :
    wph (call ((realOps (A := A)).init ctx cfg)) { ok := fun r _ => ∃ e, r = .Err e } w :=
  init_refused_wph ctx cfg hr (by rw [hp]; exact letters_valid 246)
    (by rw [hp, letters_size]; decide)

end Commonware.Proofs.Interface.Journal.Real
