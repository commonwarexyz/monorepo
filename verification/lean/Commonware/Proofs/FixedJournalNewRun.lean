import Commonware.Proofs.JournalRealClauses

/-!
# The world of a new run of the journal

A new run starts from the reboot of a crash state: no request in flight and no memory
(`reboot`). Before `Journal::init` the caller builds what the configuration names: the page
cache, whose id counter is an atomic of the weak memory (`PagedOpen.OpenEnv.counter`). The world
of that call is `rebootCells d tape cs`: the disk and the oracle of the reboot, with the cells,
the weak memory and the views `cs` of the caller.

```text
 memory of the world of the call   counter of the page cache   premise OpenBytes
 empty weak memory                 none                        false (openBytes_empty_weak)
 the caller's memory               a weak counter              NextRunR holds
```

`NextRunR cfg d w` is the new run of the interface (`Spec.NextRun`): `w` is such a world, its
weak memory holds the counter of the page cache of `cfg`, and `Journal::init` accepts `cfg`
(`CfgOk`). It reads no answer of the oracle (`nextRunR_tape`). A new run on an empty storage
exists for a page cache of page size 64 whose counter `Atomic::new` made (`fresh_run_clause`).
Every disk has a new run with the configuration of a handle (`nextRun_rep_clause`): a handle
carries `CfgOk` of its configuration (`RepI.cfg_ok`), and the memory of the caller holds the
counter that `Atomic::new(0)` makes at the location the page cache names (`memAt`).

The configurations `Journal::init` accepts, and the least configuration it does not accept:

```text
 condition                                  outside it, on every healthy run of init
 the partition name is valid (Storage docs)  an error: partition ""
 the write buffer rounded up to whole        a panic in Writer::new (adjusted_capacity):
 pages fits usize                            page size 64, write buffer 2^64 - 63
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.FixedJournal
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg)
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells CallerMem)

/-- With a weak memory that holds no location, the world of a new run meets no premise
`OpenBytes` of the recovery theorems (`R3Main.journal_recovery_always`): the open draws page ids
from the counter of the page cache, an atomic of the weak memory. Those theorems say nothing of
such a world. -/
theorem openBytes_empty_weak {A : Type} [commonware_codec.codec.FixedSize A] {n : Nat}
    {G : Geom} {lo : Nat} {home : commonware_storage.metadata.Config Unit} {cfg : JCfg}
    {e : Commonware.Proofs.Checkpoint.CpEntries} (d : Disk) (tape : Nat → Nat)
    (cells : List CellSlot) (vs : Commonware.Weak.Views) :
    ¬ R3Open.OpenBytes (A := A) n G lo home cfg e
      (rebootCells d tape ⟨cells, Commonware.Weak.Mem.empty, vs⟩) := by
  intro h
  obtain ⟨x, l, hl, -⟩ := h.cnt
  simp [rebootCells, reboot, Commonware.Weak.Mem.loc, Commonware.Weak.Mem.empty] at hl

/-- `w` is the world of a new run on disk `d` once the caller built the page cache of `cfg`: a
reboot of `d` with the caller's memory (`rebootCells`), whose weak memory holds the id counter
of that page cache, for a configuration that `Journal::init` accepts (`CfgOk`,
`JournalRealClauses.lean`). It says nothing of the oracle. -/
def NextRunR (cfg : JCfg) (d : Disk) (w : World) : Prop :=
  (∃ tape cs, w = rebootCells d tape cs) ∧
    (∃ x : U64, w.WeakCounter (PagedOpen.OpenEnv.counter cfg.page_cache).id x) ∧ CfgOk cfg

/-- The clause `nextRun_tape`: a new run reads no answer of the oracle. -/
theorem nextRunR_tape (cfg : JCfg) (d : Disk) (w : World) (τ : Nat → Nat)
    (h : NextRunR cfg d w) : NextRunR cfg d (w.withTape τ) := by
  obtain ⟨⟨tape, cs, rfl⟩, ⟨x, hx⟩, hc⟩ := h
  exact ⟨⟨τ, cs, rfl⟩, ⟨x, hx⟩, hc⟩

/-- `Atomic::new(0)` on the reboot of an empty storage returns a handle whose location holds
the counter 0. -/
theorem counter_runs_empty : ∃ c : Commonware.Sync.Atomic U64 × World,
    (Commonware.Sync.Weak.new (0 : U64)).result (reboot Disk.empty fun _ => 0) = .ok c.1 c.2 ∧
      c.2.WeakCounter c.1.id (0 : U64) := by
  have h : wp (Commonware.Sync.Weak.new (0 : U64))
      { ok := fun a w' => w'.WeakCounter a.id (0 : U64) } (reboot Disk.empty fun _ => 0) :=
    Commonware.Sync.Weak.wp_new_weakCounter (0 : U64) fun _ hc _ => hc
  obtain ⟨a, w', hr, hc⟩ := exists_result_of_wp h
  exact ⟨(a, w'), hr, hc⟩

/-- The handle and the world that `Atomic::new(0)` returns on the reboot of an empty storage. -/
noncomputable def freshCounter : Commonware.Sync.Atomic U64 × World :=
  Classical.choose counter_runs_empty

/-- A configuration of three items per blob whose page cache has page size 64 and the id
counter `freshCounter`. `CacheRef::new` is not generated: the handle is built from its fields,
and its lock of the page table names cell 0. -/
noncomputable def freshCfg : JCfg where
  partition := "j"
  items_per_blob := ⟨3, by decide⟩
  page_cache := { page_size := ⟨64, by decide⟩, next_id := freshCounter.1, cache := ⟨0⟩ }
  write_buffer := ⟨1, by decide⟩
  replay_buffer := ⟨1, by decide⟩

/-- The world of a new run on an empty storage once `Atomic::new(0)` made that counter. -/
noncomputable def freshWorld : World :=
  rebootCells Disk.empty (fun _ => 0)
    ⟨freshCounter.2.cells, freshCounter.2.weak, freshCounter.2.views⟩

/-- `Journal::init` accepts `freshCfg`: the name "j" is valid and has one byte, and a write
buffer of one byte rounds up to one page of 64 bytes. -/
theorem freshCfg_ok : CfgOk freshCfg := by
  refine ⟨by simp [freshCfg, validPartition], by decide, ?_⟩
  have hps : psOfCfg freshCfg = 64 := rfl
  rw [hps]
  decide

/-- The name bound of `CfgOk` is met at 246 bytes: `freshCfg` under the valid prefix
`letters 245`. One byte more and `Journal::init` returns an error on every healthy run
(`init_letters246_refused`). -/
theorem cfgOk_letters245 : CfgOk { freshCfg with partition := letters 245 } := by
  refine ⟨letters_valid 245, by simp [letters_size], ?_⟩
  have hps : psOfCfg { freshCfg with partition := letters 245 } = 64 := rfl
  rw [hps]
  decide

theorem fresh_nextRun : NextRunR freshCfg Disk.empty freshWorld :=
  ⟨⟨_, _, rfl⟩, ⟨0, (Classical.choose_spec counter_runs_empty).2⟩, freshCfg_ok⟩

/-- The clause `fresh_run`: a new run on an empty storage exists for `freshCfg`, and a journal
of at most one item from position 0 takes an append on the fast path there. -/
theorem fresh_run_clause : ∃ (_ctx : Storage) (cfg : JCfg) (w : World),
    NextRunR cfg .empty w ∧
      ∀ a : View U64 JCfg, a.cfg = cfg → a.start = 0 → a.size ≤ 1 → AppendFits a := by
  refine ⟨⟨⟩, freshCfg, freshWorld, fresh_nextRun, fun a hc hs hz => ?_⟩
  have hps : psOfCfg a.cfg = 64 := by rw [hc]; rfl
  have hipb : a.cfg.items_per_blob.val.toNat = 3 := by rw [hc]; rfl
  have hlo : loOf a.cfg a.start = 0 := by
    unfold loOf
    rw [hs, Nat.zero_div]
  refine ⟨by omega, ?_, ?_⟩
  · rw [hlo, hipb]
    omega
  · rw [hps, hlo, hipb]
    have h01 : a.size = 0 ∨ a.size = 1 := by omega
    rcases h01 with h | h <;> rw [h] <;> decide


/-- The memory of a caller that made the id counter of a page cache at location `id` of its
weak memory: the location holds what `Atomic::new(0)` made in `freshWorld`, with the views of
that world. -/
noncomputable def memAt (id : Nat) : CallerMem :=
  ⟨freshCounter.2.cells,
    { freshCounter.2.weak with
      locs := List.replicate id none ++ [freshCounter.2.weak.loc freshCounter.1.id] },
    freshCounter.2.views⟩

/-- The new run on any disk with the memory `memAt id` holds a counter at location `id`. -/
theorem memAt_counter (d : Disk) (tape : Nat → Nat) (id : Nat) :
    (rebootCells d tape (memAt id)).WeakCounter id (0 : U64) := by
  obtain ⟨l, hl, h1, h2, h3⟩ := (Classical.choose_spec counter_runs_empty).2
  refine ⟨l, ?_, h1, h2, h3⟩
  have hl' : freshCounter.2.weak.loc freshCounter.1.id = some l := hl
  simpa [rebootCells, memAt, Commonware.Weak.Mem.loc] using hl'

/-- The clause `nextRun_rep`: every disk has a new run with the configuration of a handle. The
handle's configuration is one that `Journal::init` accepts (`RepI.cfg_ok`), and the memory of
the caller holds the id counter of its page cache (`memAt`). -/
theorem nextRun_rep_clause
    {A : Type} [commonware_codec.codec.FixedSize A] (a : View A JCfg)
    (s : commonware_storage.journal.contiguous.fixed.Journal Storage A) (w : World)
    (h : RealRep a s w) (d : Disk) : ∃ w', NextRunR a.cfg d w' :=
  ⟨rebootCells d (fun _ => 0) (memAt (PagedOpen.OpenEnv.counter a.cfg.page_cache).id),
    ⟨_, _, rfl⟩, ⟨0, memAt_counter d _ _⟩, RepI.cfg_ok h⟩

/-! ## The premises of the recovery hold of a new run on an empty storage -/

/-- The memory of the caller in `freshWorld`: what `Atomic::new(0)` left. -/
noncomputable def freshMem : CallerMem :=
  ⟨freshCounter.2.cells, freshCounter.2.weak, freshCounter.2.views⟩

/-- The reboot of an empty storage has a crash state. -/
theorem crash_of_empty (τ : Nat → Nat) : ∃ d, crashStates (reboot Disk.empty τ) d :=
  ⟨_, (Disk.crashStates_nil _ _).mpr ⟨fun _ _ => Cut.none, fun _ => 0, fun _ => false, [], rfl⟩⟩

/-- A disk with no file meets the store part of the reboot predicate, with room for two
commits. -/
theorem storeD_nil {d : Disk} (hwf : d.WellFormed) (hf : d.files = []) (part : String) :
    R3Reboot.StoreD 2 part d := by
  refine ⟨hwf, fun i _ => ?_, fun i _ => ?_, ?_,
    Commonware.Proofs.Interface.Metadata.Real.opens_of_nil hf⟩
  · rw [Commonware.Proofs.Interface.Metadata.Real.copyBytes_of_nil hf]
    decide
  · rw [Commonware.Proofs.Interface.Metadata.Real.copyBytes_of_nil hf, Scope.copyOf_empty rfl]
    decide
  · rw [Commonware.Proofs.Interface.Metadata.Real.durableOf_of_nil hf]
    exact fun _ h => absurd rfl h

/--
The premises of the recovery theorems (`R3Main.journal_recovery_always`, `init_handle`) hold of
a new run on every crash state of an empty storage, with the configuration `freshCfg` and the
memory `freshMem` that holds the id counter of its page cache: the store part and the journal
part of the reboot predicate (`RebootWith`), and the layout, the empty blob partitions and the
counter of `OpenBytes`. So those theorems say something of a real world.
-/
theorem newRun_empty_premises {d : Disk} (hd : crashStates (reboot Disk.empty fun _ => 0) d) :
    R3Reboot.RebootWith (LawsW.Backed (geomOf (A := U64) freshCfg) 0) 2
        (R3Pub.homeOf freshCfg.partition).partition d ∧
      R3Open.OpenBytes (A := U64) 2 (geomOf (A := U64) freshCfg) 0
        (R3Pub.homeOf freshCfg.partition) freshCfg
        (Commonware.Proofs.Metadata.Real.durableOf (R3Pub.homeOf freshCfg.partition).partition d)
        (rebootCells d (fun _ => 0) freshMem) := by
  have hf : d.files = [] := Commonware.Proofs.Interface.Metadata.Real.files_of_reboot_empty hd
  have he : Commonware.Proofs.Metadata.Real.durableOf (R3Pub.homeOf freshCfg.partition).partition d
      = fun _ => none := Commonware.Proofs.Interface.Metadata.Real.durableOf_of_nil hf
  have hwf : d.WellFormed := (Disk.WellFormed.empty.reboot).crashStates hd
  have hrf : (rebootCells d (fun _ => 0) freshMem).disk.files = [] := by
    simp [rebootCells, reboot, Disk.reboot, Disk.mapFiles, hf]
  refine ⟨⟨storeD_nil hwf hf _, ?_, .inl ⟨0, ?_, ?_⟩⟩, ?_⟩
  · rw [he]
    intro t ht
    simp [Checkpoint.clearOf, Checkpoint.u64Of] at ht
  · rw [he]
    intro x hx
    simp [Checkpoint.wmOf, Checkpoint.u64Of] at hx
  · intro b _ hb
    simp at hb
  · rw [he]
    refine
      { part := rfl
        key := fun x => by simp [geomOf]; rfl
        per_blob := rfl
        per_blob_pos := by decide
        item := rfl
        item_pos := by decide
        page := rfl
        page_pos := by decide
        cap := by decide
        legacy_empty := by simp [Disk.names, hrf]
        names := by simp [Disk.names, hrf]
        clean := fun j f nm h => by simp [hrf] at h
        room := fun k => ⟨by decide, fun j f h => by simp [hrf] at h⟩
        present := fun k hk => by simp [Checkpoint.wmOf, Checkpoint.u64Of, R3Open.bk] at hk
        pf := fun k _ j f hl => by have := hl.file; simp [hrf] at this
        cnt := ⟨0, (Classical.choose_spec counter_runs_empty).2⟩
        keys := fun _ h => absurd rfl h
        clear_wm := fun t ht => by simp [Checkpoint.clearOf, Checkpoint.u64Of] at ht
        lo_wm := .inl (by simp [Checkpoint.wmOf, Checkpoint.u64Of])
        hint_al := fun h hh => by simp [Checkpoint.hintOf, Checkpoint.u64Of] at hh
        clear_al := fun t ht => by simp [Checkpoint.clearOf, Checkpoint.u64Of] at ht
        lo_linked := fun k j f hl => by have := hl.file; simp [hrf] at this }

/-- Every premise of `R3Main.journal_recovery_always` holds at once: a crash state of an empty
storage that meets the reboot predicate, and the new run on it with the configuration
`freshCfg` and the memory `freshMem` that meets `OpenBytes`. -/
theorem recovery_premises_witness : ∃ (w₀ : World) (d : Disk), crashStates w₀ d ∧
    R3Reboot.RebootWith (LawsW.Backed (geomOf (A := U64) freshCfg) 0) 2
      (R3Pub.homeOf freshCfg.partition).partition d ∧
    R3Open.OpenBytes (A := U64) 2 (geomOf (A := U64) freshCfg) 0
      (R3Pub.homeOf freshCfg.partition) freshCfg
      (Commonware.Proofs.Metadata.Real.durableOf (R3Pub.homeOf freshCfg.partition).partition d)
      (rebootCells d (fun _ => 0) freshMem) := by
  obtain ⟨d, hd⟩ := crash_of_empty (fun _ => 0)
  exact ⟨_, d, hd, newRun_empty_premises hd⟩

end Commonware.Proofs.Interface.Journal.Real
