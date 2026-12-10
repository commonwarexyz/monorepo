import Commonware.Proofs.Interface.MetadataReal
import Commonware.Proofs.MetadataRealExamples
import Commonware.Proofs.MetadataRealCutInside

/-!
# The interface clauses can fail: mutated implementations

Two kinds of test. The first sections take one clause of `realSpec` (`Interface/MetadataReal.lean`)
and show it false when a mutated function stands in for the generated one, at the relations of
`realSpec`. The handle is `liveStore` of `MetadataRealExamples.lean`: live over two empty copies,
in `liveWorld`. The last section (`noInstance`) is stronger: no instance of `Created` or `Spec`
admits the mutated store, whatever relations the instance picks.

```text
 mutant     in place of               what it does                 clause it breaks
 getBad     Metadata::get             returns no entry             get_spec
 putBad     Metadata::put             drops the new value          put_spec
 syncBad    Metadata::sync            returns Ok, writes nothing   sync_spec, script
```
-/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)

/-! ## A handle that stands for a view -/

theorem wf_world0 : world0.disk.WellFormed := by
  refine ⟨?_, linksAgree_world0, ?_⟩
  · intro i j f g n hf hg hfn hgn
    have hi : i < 2 := by
      have := (List.getElem?_eq_some_iff.mp hf).1
      simpa [world0] using this
    have hj : j < 2 := by
      have := (List.getElem?_eq_some_iff.mp hg).1
      simpa [world0] using this
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;>
      rcases (by omega : j = 0 ∨ j = 1) with rfl | rfl <;>
      simp [world0, file0] at hf hg <;> subst hf <;> subst hg <;>
      simp only [Option.some.injEq] at hfn hgn <;> rw [← hfn] at hgn <;>
      simp [nameOf] at hgn
  · intro i f hf hv
    have hmem : f = file0 0 ∨ f = file0 1 := by
      have := List.mem_of_getElem? hf
      simpa [world0] using this
    rcases hmem with rfl | rfl <;> simp [file0] at hv

theorem tame_liveWorld : Tame liveWorld := by
  have hd : liveWorld.disk = world0.disk := liveWorld_stays.1
  refine Tame.of_pending_nil ?_ liveStore_idle.idle
  rw [hd]
  exact wf_world0

/-- The configuration of `liveStore`. -/
noncomputable def cfg0 : Config Unit := ⟨liveStore._0.partition, ()⟩

/-- The entries a reopen loads from a disk whose two copies are empty. -/
theorem durable_empty {d : Disk} {part : String} (h0 : copyBytes d part 0 = #[])
    (h1 : copyBytes d part 1 = #[]) (k : U64) : durableOf part d k = none := by
  simp [durableOf, h0, h1, copyOf, image, pick, insertAll, Std.Collections.lookup]

/-- Every crash state of `liveWorld` shows two empty copies of the store. -/
theorem liveWorld_copies {d : Disk} (hd : crashStates liveWorld d) (i : Nat) (hi : i < 2) :
    copyBytes d liveStore._0.partition i = #[] := by
  rw [liveStore_idle.copyBytes_crash hd hi, liveStore_copies i hi]

/-- The view of `liveStore`: no entry staged, none synced, room for one commit. -/
noncomputable def view0 : View U64 V64 Unit := ⟨cfg0, stagedOf liveStore._0, fun _ => none, 1⟩

theorem rep_view0 : RealRep view0 liveStore liveWorld := by
  refine ⟨liveStore_idle, rfl, rfl, liveStore_live.2.1, tame_liveWorld,
    fun d hd => ⟨?_, ?_⟩⟩
  · exact liveStore_idle.opens d hd
  · funext k
    exact durable_empty (liveWorld_copies hd 0 (by decide))
      (liveWorld_copies hd 1 (by decide)) k

/-- `rep_view0` at the relation of the instance. -/
theorem rep_view0D : RealRepD view0 liveStore liveWorld := .inl rep_view0

/-- `liveStore` stages no entry. -/
theorem staged_liveStore (k : U64) : stagedOf liveStore._0 k = none := by
  simp [stagedOf, liveStore, Std.Collections.lookup]

/-- The relation of `realSpec` holds of a handle built by hand. A handle that `Metadata::init`
returns: `init_empty_rep` (MetadataRealClauses.lean). -/
theorem realSpec_inhabited
    : ∃ a s w, realSpec.Rep a s w :=
  ⟨view0, liveStore, liveWorld, rep_view0D⟩


/-! ## The mutants -/

/-- The view after `put 0 v` on `liveStore` has one entry. -/
theorem fits_one (v : V64) : Fits240 ((view0.step (.put 0 v)).map) := by
  refine ⟨[0], by decide, fun k hk => ?_⟩
  by_cases h : k = 0
  · simp [h]
  · exfalso
    apply hk
    simp only [View.step, view0]
    rw [Commonware.Proofs.Metadata.setKey_other _ _ _ _ h]
    exact staged_liveStore k

/-- A crash state of `liveWorld` loads no entry. -/
theorem liveWorld_crash_none {d : Disk} (hd : crashStates liveWorld d) (k : U64) :
    durableAt cfg0 d k = none :=
  durable_empty (liveWorld_copies hd 0 (by decide)) (liveWorld_copies hd 1 (by decide)) k

theorem exists_crash_liveWorld : ∃ d, crashStates liveWorld d := by
  obtain ⟨d, hd⟩ := crashed_exists liveWorld.disk
  exact ⟨d, (crashStates_idle liveStore_idle.idle _).mpr hd⟩

/-- Metadata::get mutated: it returns no entry. -/
def getBad (_s : Store) (_k : U64) : M (Option V64) := pure none

/-- The get clause is false for `getBad`. -/
theorem getBad_breaks_get (v : V64) :
    ¬ ∀ (a : View U64 V64 Unit) s w k, realSpec.Rep a s w → getBad s k = pure (a.map k) := by
  intro h
  obtain ⟨s1, -, h1⟩ := realSpec.put_spec view0 liveStore liveWorld 0 v rep_view0D
  have he := congrArg (fun m => M.result m liveWorld) (h _ s1 liveWorld 0 h1)
  simp [getBad, View.step] at he

/-- Metadata::put mutated: it returns the previous entry and the old handle. -/
def putBad (s : Store) (k : U64) (_v : V64) : M (Option V64 × Store) :=
  pure (stagedOf s._0 k, s)

/-- The put clause is false for `putBad`. -/
theorem putBad_breaks_put (v : V64) :
    ¬ ∀ (a : View U64 V64 Unit) s w k v, realSpec.Rep a s w →
      ∃ s', putBad s k v = pure (a.map k, s') ∧ realSpec.Rep (a.step (.put k v)) s' w := by
  intro h
  obtain ⟨s', he, hr⟩ := h view0 liveStore liveWorld 0 v rep_view0D
  have he' := congrArg (fun m => M.result m liveWorld) he
  simp only [putBad] at he'
  have hs : s' = liveStore := by
    simp at he'
    exact he'.2.symm
  subst hs
  have h0 := congrFun hr.staged 0
  simp [View.step, staged_liveStore] at h0

/-- Metadata::sync mutated: it returns Ok and writes nothing. -/
def syncBad (s : Store) : M (Future (core.result.Result Store MError)) := pure (pure (.Ok s))

/-- The sync clause is false for `syncBad`. -/
theorem syncBad_breaks_sync (v : V64) :
    ¬ ∀ (a : View U64 V64 Unit) s w, realSpec.Rep a s w → realSpec.Fits a.map →
      0 < a.room →
      wpv (SafeAt (CommitCrash realSpec.Opens realSpec.load realSpec.Cut a (realSpec.Torn s w)
          (realSpec.TornCut s w)))
        (call (syncBad s)) (syncPost realSpec.Rep realSpec.Opens realSpec.load realSpec.Cut a
          (realSpec.Torn s w) (realSpec.TornCut s w)) w := by
  intro h
  obtain ⟨s1, -, h1⟩ := realSpec.put_spec view0 liveStore liveWorld 0 v rep_view0D
  have hw := h _ s1 liveWorld h1 (fits_one v) (by simp [View.step, view0])
  have hp : call (syncBad s1) = pure (.Ok s1) := rfl
  rw [hp, wpv_pure] at hw
  obtain ⟨hrep, -⟩ := hw
  obtain ⟨d, hd⟩ := exists_crash_liveWorld
  have h2 := (hrep.reopens.2 d hd).2
  have h3 := congrFun h2 0
  change durableAt cfg0 d 0 = _ at h3
  rw [liveWorld_crash_none hd 0] at h3
  simp [View.step] at h3

/-- The operations of the generated store with `syncBad` in place of `Metadata::sync`. -/
noncomputable def badOps : PubOps Store Storage U64 V64 Unit :=
  { realPubOps Storage U64 V64 Unit with sync := syncBad }

/-- The script theorem is false for `badOps`: put one entry, sync, and the synced entries are
not the staged ones. -/
theorem syncBad_breaks_script (v : V64) :
    ¬ ∀ (a : View U64 V64 Unit) s w, realSpec.Rep a s w →
      ScriptOk realSpec.Fits a [.put 0 v, .sync] →
      wpv (realSpec.ScriptCrash a [.put 0 v, .sync]) (badOps.runScript [.put 0 v, .sync] s)
        (realSpec.scriptPost a [.put 0 v, .sync]) w := by
  intro h
  have hok : ScriptOk realSpec.Fits view0 [.put 0 v, .sync] :=
    ⟨fits_one v, by simp [View.step, view0], trivial⟩
  have hw := h view0 liveStore liveWorld rep_view0D hok
  obtain ⟨s1, he, h1⟩ := realSpec.put_spec view0 liveStore liveWorld 0 v rep_view0D
  have hrun : badOps.runScript [.put 0 v, .sync] liveStore = pure (.Ok s1) := by
    show (realPubOps Storage U64 V64 Unit).put liveStore 0 v >>= _ = _
    rw [he]
    rfl
  rw [hrun, wpv_pure] at hw
  obtain ⟨hrep, -⟩ := hw
  obtain ⟨d, hd⟩ := exists_crash_liveWorld
  have h2 := (hrep.reopens.2 d hd).2
  have h3 := congrFun h2 0
  change durableAt cfg0 d 0 = _ at h3
  rw [liveWorld_crash_none hd 0] at h3
  simp [View.final, View.step] at h3


/-! ## Mutants of the remaining pub methods -/

/-- The view after `put 0 v` on `liveStore` holds `v` at key 0. -/
theorem step_put_zero (v : V64) : (view0.step (.put 0 v)).map 0 = some v := by
  simp [View.step, Commonware.Proofs.Metadata.setKey]

/-- A handle of a view stages the entries of the view. -/
theorem staged_of_rep
    {a : View U64 V64 Unit} {s : Store} {w : World} (h : realSpec.Rep a s w)
    (k : U64) : stagedOf s._0 k = a.map k :=
  congrFun h.staged k

/-- Every crash state of `liveWorld` loads no entry, so no handle there has synced entries. -/
theorem no_synced_liveWorld
    {a : View U64 V64 Unit} {s : Store} (hc : a.cfg = cfg0)
    (h : realSpec.Rep a s liveWorld) (k : U64) : a.synced k = none := by
  obtain ⟨d, hd⟩ := exists_crash_liveWorld
  have h2 := congrFun (h.reopens.2 d hd).2 k
  change durableAt a.cfg d k = _ at h2
  rw [hc] at h2
  rw [liveWorld_crash_none hd k] at h2
  exact h2.symm

/-- Metadata::init mutated: it returns a handle that stages an entry the disk does not hold. -/
noncomputable def initBad (v : V64) (_ctx : Storage) (_cfg : Config Unit) :
    M (Future (core.result.Result Store MError)) :=
  pure (pure (.Ok (putS liveStore 0 v)))

/-- The init clause is false for `initBad`: on a world whose disk holds no entry, the handle it
returns stages one. -/
theorem initBad_breaks_init
    (v : V64) (ctx : Storage) :
    ¬ ∀ cfg (w : World), w.pending = [] → w.Fresh → w.disk.WellFormed →
      CrashSafe (realSpec.Opens cfg) w →
      wpv (SafeAt (InitCrash realSpec.Cut cfg w)) (call (initBad v ctx cfg))
        (initPost realSpec.Rep realSpec.load realSpec.Cut realSpec.roomOf cfg w) w := by
  intro h
  obtain ⟨hl, -, -, -, ht, hc⟩ := rep_view0
  have hw := h cfg0 liveWorld hl.idle hl.fresh ht.disk (fun d hd => (hc d hd).1)
  have hp : call (initBad v ctx cfg0) = pure (.Ok (putS liveStore 0 v)) := rfl
  rw [hp, wpv_pure] at hw
  obtain ⟨⟨d, hd, hrep⟩, -⟩ := hw
  have h0 := staged_of_rep hrep 0
  rw [staged_of_rep (.inl (rep_putS view0 liveStore liveWorld 0 v rep_view0)) 0,
    step_put_zero] at h0
  change some v = durableAt cfg0 d 0 at h0
  rw [liveWorld_crash_none hd 0] at h0
  cases h0

/-- Metadata::clear mutated: it keeps the entries. -/
def clearBad (s : Store) : M (Unit × Store) := pure ((), s)

/-- The clear clause is false for `clearBad`. -/
theorem clearBad_breaks_clear (v : V64) :
    ¬ ∀ (a : View U64 V64 Unit) s w, realSpec.Rep a s w →
      ∃ s', clearBad s = pure ((), s') ∧ realSpec.Rep (a.step .clear) s' w := by
  intro h
  obtain ⟨s1, -, h1⟩ := realSpec.put_spec view0 liveStore liveWorld 0 v rep_view0D
  obtain ⟨s', he, hr⟩ := h _ s1 liveWorld h1
  have he' := congrArg (fun m => M.result m liveWorld) he
  simp only [clearBad] at he'
  have hs : s' = s1 := by simp at he'; exact he'.symm
  subst hs
  have h0 := staged_of_rep hr 0
  rw [staged_of_rep h1 0, step_put_zero] at h0
  simp [View.step] at h0

/-- Metadata::get_mut mutated: a write through the reference is lost. -/
def getMutBad (s : Store) (k : U64) : M (Option V64 × (V64 → M Store) × Store) :=
  pure (stagedOf s._0 k, fun _ => pure s, s)

/-- The get_mut clause is false for `getMutBad`. -/
theorem getMutBad_breaks_get_mut :
    ¬ ∀ (a : View U64 V64 Unit) s w k, realSpec.Rep a s w →
      ∃ wb s', getMutBad s k = pure (a.map k, wb, s') ∧ realSpec.Rep a s' w ∧
        ∀ x v, a.map k = some x →
          ∃ s'', wb v = pure s'' ∧ realSpec.Rep (a.step (.put k v)) s'' w := by
  intro h
  obtain ⟨s1, -, h1⟩ := realSpec.put_spec view0 liveStore liveWorld 0 ⟨0⟩ rep_view0D
  obtain ⟨wb, s', he, -, hw⟩ := h _ s1 liveWorld 0 h1
  have he' := congrArg (fun m => M.result m liveWorld) he
  simp only [getMutBad] at he'
  simp at he'
  obtain ⟨-, hwb, -⟩ := he'
  obtain ⟨s'', hw', hr⟩ := hw ⟨0⟩ ⟨1⟩ (step_put_zero _)
  rw [← hwb] at hw'
  have hw'' := congrArg (fun m => M.result m liveWorld) hw'
  simp at hw''
  subst hw''
  have h0 := staged_of_rep hr 0
  rw [staged_of_rep h1 0, step_put_zero] at h0
  simp [View.step, Commonware.Proofs.Metadata.setKey] at h0

/-- Metadata::put_sync mutated: it stages the value and returns Ok without a commit. -/
def putSyncBad (s : Store) (k : U64) (v : V64) : M (Future (core.result.Result Store MError)) :=
  pure (pure (.Ok (putS s k v)))

/-- The put_sync clause is false for `putSyncBad`. -/
theorem putSyncBad_breaks_put_sync (v : V64) :
    ¬ ∀ (a : View U64 V64 Unit) s w k v, realSpec.Rep a s w →
      realSpec.Fits (Commonware.Proofs.Metadata.setKey a.map k (some v)) → 0 < a.room →
      wpv (SafeAt (CommitCrash realSpec.Opens realSpec.load realSpec.Cut (a.step (.put k v))
          (TornAfter realSpec.Rep realSpec.Torn (a.step (.put k v)))
          (TornAfter realSpec.Rep realSpec.TornCut (a.step (.put k v)))))
        (call (putSyncBad s k v))
        (syncPost realSpec.Rep realSpec.Opens realSpec.load realSpec.Cut (a.step (.put k v))
          (TornAfter realSpec.Rep realSpec.Torn (a.step (.put k v)))
          (TornAfter realSpec.Rep realSpec.TornCut (a.step (.put k v)))) w := by
  intro h
  have hw := h view0 liveStore liveWorld 0 v rep_view0D (fits_one v) (by simp [view0])
  have hp : call (putSyncBad liveStore 0 v) = pure (.Ok (putS liveStore 0 v)) := rfl
  rw [hp, wpv_pure] at hw
  obtain ⟨hrep, -⟩ := hw
  have h0 := no_synced_liveWorld rfl hrep 0
  simp [View.step, Commonware.Proofs.Metadata.setKey] at h0

/-- Metadata::upsert mutated: it stores the default and never runs the closure. -/
def upsertBad (s : Store) (k : U64) (_f : Commonware.Std.Callable (V64 → M (Unit × V64))) :
    M (Unit × Store) :=
  pure ((), putS s k ⟨0⟩)

/-- The upsert clause is false for `upsertBad`. -/
theorem upsertBad_breaks_upsert :
    ¬ ∀ (a : View U64 V64 Unit) s w k (g : V64 → V64) (d : M Unit), realSpec.Rep a s w →
      ∃ s', upsertBad s k ⟨fun x => pure ((), g x), d⟩ = pure ((), s') ∧
        realSpec.Rep (a.step (.put k (g ((a.map k).getD realSpec.dflt)))) s' w := by
  intro h
  obtain ⟨s', he, hr⟩ := h view0 liveStore liveWorld 0 (fun _ => ⟨1⟩) (pure ()) rep_view0D
  have he' := congrArg (fun m => M.result m liveWorld) he
  simp only [upsertBad] at he'
  have hs : s' = putS liveStore 0 ⟨0⟩ := by simp at he'; exact he'.symm
  subst hs
  have h1 := rep_putSD rep_view0D 0 ⟨0⟩
  have h0 := staged_of_rep hr 0
  rw [staged_of_rep h1 0, step_put_zero] at h0
  simp [View.step, Commonware.Proofs.Metadata.setKey] at h0

/-- Metadata::upsert_sync mutated: it returns Ok and writes nothing. -/
def upsertSyncBad (s : Store) (k : U64) (_f : Commonware.Std.Callable (V64 → M (Unit × V64))) :
    M (Future (core.result.Result Store MError)) :=
  pure (pure (.Ok (putS s k ⟨0⟩)))

/-- The upsert_sync clause is false for `upsertSyncBad`. -/
theorem upsertSyncBad_breaks_upsert_sync :
    ¬ ∀ (a : View U64 V64 Unit) s w k (g : V64 → V64) (d : M Unit), realSpec.Rep a s w →
      realSpec.Fits (Commonware.Proofs.Metadata.setKey a.map k
        (some (g ((a.map k).getD realSpec.dflt)))) → 0 < a.room →
      wpv (SafeAt (CommitCrash realSpec.Opens realSpec.load realSpec.Cut
          (a.step (.put k (g ((a.map k).getD realSpec.dflt))))
          (TornAfter realSpec.Rep realSpec.Torn
            (a.step (.put k (g ((a.map k).getD realSpec.dflt)))))
          (TornAfter realSpec.Rep realSpec.TornCut
            (a.step (.put k (g ((a.map k).getD realSpec.dflt)))))))
        (call (upsertSyncBad s k ⟨fun x => pure ((), g x), d⟩))
        (syncPost realSpec.Rep realSpec.Opens realSpec.load realSpec.Cut
          (a.step (.put k (g ((a.map k).getD realSpec.dflt))))
          (TornAfter realSpec.Rep realSpec.Torn
            (a.step (.put k (g ((a.map k).getD realSpec.dflt)))))
          (TornAfter realSpec.Rep realSpec.TornCut
            (a.step (.put k (g ((a.map k).getD realSpec.dflt)))))) w := by
  intro h
  have hw := h view0 liveStore liveWorld 0 (fun _ => ⟨0⟩) (pure ()) rep_view0D
    (fits_one ⟨0⟩)
    (by simp [view0])
  have hp : call (upsertSyncBad liveStore 0
      ⟨fun x => pure ((), (fun _ => (⟨0⟩ : V64)) x), pure ()⟩) =
      pure (.Ok (putS liveStore 0 ⟨0⟩)) := rfl
  rw [hp, wpv_pure] at hw
  obtain ⟨hrep, -⟩ := hw
  have h0 := no_synced_liveWorld rfl hrep 0
  simp [View.step, Commonware.Proofs.Metadata.setKey] at h0

/-- Metadata::keys mutated: an iterator over no key. -/
def keysBad (_s : Store) : M (alloc.collections.btree.map.Keys U64 V64) := pure ⟨[]⟩

/-- The keys clause is false for `keysBad`. -/
theorem keysBad_breaks_keys (v : V64) :
    ¬ ∀ (a : View U64 V64 Unit) s w, realSpec.Rep a s w →
      ∃ l, keysBad s = pure ⟨l⟩ ∧ l.Nodup ∧ ∀ k, k ∈ l ↔ a.map k ≠ none := by
  intro h
  obtain ⟨s1, -, h1⟩ := realSpec.put_spec view0 liveStore liveWorld 0 v rep_view0D
  obtain ⟨l, he, -, hl⟩ := h _ s1 liveWorld h1
  have he' := congrArg (fun m => M.result m liveWorld) he
  simp only [keysBad] at he'
  have hl0 : l = [] := by simp at he'; exact he'
  subst hl0
  have := (hl 0).mpr (by rw [step_put_zero]; simp)
  simp at this


/-! ## Wrong stores that no instance admits

Each theorem below takes an instance of `Created` or `Spec` at a set of operations with one
wrong function and derives `False`, whatever `Rep`, `load`, `Opens`, `Torn` and `Cut` the
instance picks. The anchor `init_empty` gives a handle that a run of `init` returns
(`Created.fresh_handle`), and the clauses about that handle refuse the wrong function. The
mutants above are refuted only at the relations of `realSpec`.

```text
 store            what is wrong                                  refused through
 initErr          init returns an error at once                  init_empty
 syncErr          sync returns an error at once                  sync_ok
 removeKeep       remove returns the entry and keeps it          remove_spec, get_spec
 oneCopy          sync writes one copy in place: a tear of the    sync_spec, torn_crc,
                  only copy of the last commit reopens to        reboot_spec, init_spec,
                  neither commit (any such store)                get_spec
 putOtherOps      put stores another value than it is given      put_spec, get_spec
 retainNoneOps    retain drops the entries the predicate keeps   retain_spec, get_spec
 initMissOps      after a commit and a crash, init drops a key   sync_ok, init_ok, get_spec
 syncDiv          sync never returns                             sync_ok
 syncAbort        sync aborts the process                        sync_ok
 putSyncErr       put_sync returns an error at once              put_sync_ok
 upsertSyncDiv    upsert_sync never returns                      upsert_sync_ok
 initDiv          init never returns                             init_empty
 destroyErr       destroy returns an error at once               destroy_ok
 startSyncNoop    start_sync writes nothing and hands back a     start_sync_spec,
                  ready handle                                   await_spec, rep_safe
 startSyncErr     start_sync returns an error at once            start_sync_ok
 startSyncDiv     start_sync never returns                       start_sync_ok
 startSyncAbort   start_sync aborts the process                  start_sync_ok
 startSyncFailed  start_sync returns Ok and a handle that        start_sync_ok
                  reports an error (Handle::ready(Err))
 startSyncStuck   start_sync returns Ok and a handle that        start_sync_ok
                  never completes
```
-/

section noInstance

variable {S' H' E' K' V' C' : Type} [DecidableEq K']

/-- Two pure computations are equal only with the same value. -/
theorem pure_inj {α : Type} {a b : α} (h : (pure a : M α) = pure b) : a = b := by
  have h1 := congrArg (fun m => M.result m World.init) h
  simp only [M.result_pure, Outcome.ok.injEq] at h1
  exact h1.1

/-- Metadata::init mutated: it returns an error at once (`initAlwaysErr`). -/
def initErr (e : MError) (_ctx : E') (_cfg : Config C') :
    M (Future (core.result.Result S' MError)) :=
  pure (pure (.Err e))

/-- No instance of `Created` has an `init` that returns an error at once. -/
theorem initErr_no_created {ops : PubOps S' E' K' V' C'} (sp : Created ops) (e : MError)
    (hi : ops.init = initErr e) : False := by
  obtain ⟨ctx, cfg, hv⟩ := sp.fresh_run
  have h := sp.init_empty ctx cfg (fun _ => 0) hv.1 hv.2
  rw [hi] at h
  have hc : call (initErr e ctx cfg : M (Future (core.result.Result S' MError))) =
      pure (.Err e) := pure_bind _ _
  rw [hc, wp_pure] at h
  exact h (M.healthy_pure _ _)

/-- Metadata::sync mutated: it returns an error at once (`syncAlwaysErr`). -/
def syncErr (e : MError) (_s : S') : M (Future (core.result.Result S' MError)) :=
  pure (pure (.Err e))

/-- No instance of `Spec` has a `sync` that returns an error at once: put one entry on the
fresh handle and sync it on a healthy machine. -/
theorem syncErr_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (e : MError) (k : K')
    (hs : ops.sync = syncErr e) : False := by
  obtain ⟨-, -, -, s, w, -, -, a, -, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  obtain ⟨s1, -, h1⟩ := sp.put_spec a s w k sp.dflt hrep
  have hf : sp.Fits (a.step (.put k sp.dflt)).map := by
    show sp.Fits (setKey a.map k (some sp.dflt))
    rw [hmap]
    exact sp.fits_one k sp.dflt
  have ho := sp.sync_ok _ s1 w h1 hf (by simp only [View.step]; omega)
  rw [hs] at ho
  have hc : call (syncErr e s1) = pure (.Err e) := pure_bind _ _
  rw [hc, wp_pure] at ho
  obtain ⟨t, ht⟩ := ho (M.healthy_pure _ _)
  cases ht

/-- Metadata::remove mutated: it returns the entry and keeps it. -/
def removeKeep (ops : PubOps S' E' K' V' C') (s : S') (k : K') : M (Option V' × S') :=
  ops.get s k >>= fun x => pure (x, s)

/-- No instance of `Created` has a `remove` that keeps the key: after a put, the handle that
remove returns is the one put returned, and `get` on it cannot return both the value and no
entry. -/
theorem removeKeep_no_created {ops : PubOps S' E' K' V' C'} (sp : Created ops) (k : K')
    (hr : ∀ s k, ops.remove s k = removeKeep ops s k) : False := by
  obtain ⟨-, -, -, s, w, -, -, a, -, -, -, -, hrep⟩ := sp.fresh_handle
  obtain ⟨s1, -, h1⟩ := sp.put_spec a s w k sp.dflt hrep
  obtain ⟨s2, he, h2⟩ := sp.remove_spec _ s1 w k h1
  have hg1 := sp.get_spec _ s1 w k h1
  rw [hr, removeKeep, hg1, pure_bind] at he
  have hs : s1 = s2 := (Prod.mk.inj (pure_inj he)).2
  subst hs
  have hg2 := sp.get_spec _ s1 w k h2
  rw [hg1] at hg2
  have h3 := pure_inj hg2
  simp [View.step, setKey] at h3

/-- No instance of `Safety` has a sync that can leave a disk on which no blob ends in its own
CRC-32C and which reopens to entries of neither the last completed commit nor this one. A sync
that writes one copy in place is such a store: a torn write over the only copy of the last commit,
beside an empty blob, reopens to no entry. -/
theorem oneCopy_no_safety {ops : PubOps S' E' K' V' C'} (sp : Safety ops)
    {a : View K' V' C'} {s : S'} {w w' : World} {d : Disk} {m : Entries K' V'}
    (h : sp.Rep a s w) (hf : sp.Fits a.map) (hr : 0 < a.room)
    (hvis : (call (ops.sync s)).Visits w w') (hd : crashStates w' d)
    (hno : ∀ n ∈ blobNames, ¬ CrcEnds (blobBytes d a.cfg.partition n))
    (ctx : E') (τ : Nat → Nat) {s' : S'} {w'' : World}
    (hinit : (call (ops.init ctx a.cfg)).result (reboot d τ) = .ok (.Ok s') w'')
    (hget : ∀ k, ops.get s' k = pure (m k)) (hm1 : m ≠ a.synced) (hm2 : m ≠ a.map) :
    False := by
  obtain ⟨ht, hc⟩ := (sp.sync_spec a s w h hf hr).always w' hvis
  have hreopen : ∀ x, Reopens sp.Opens sp.load a.cfg x d → m = x := by
    rintro x ⟨hop, hl⟩
    obtain ⟨hwf, hrb⟩ := sp.reboot_spec a.cfg w' d τ ht hd hop
    have hi := (sp.init_spec ctx a.cfg (reboot d τ) rfl (World.fresh_reboot d τ) hwf
      fun d' hd' => (hrb d' hd').1).wp
    obtain ⟨d0, hd0, hrep⟩ := wp_ok_of_result hi hinit
    have hl0 : sp.load a.cfg d0 = x := (hrb d0 hd0).2.1.trans hl
    funext k
    have hg := sp.get_spec _ s' w'' k hrep
    rw [hget k] at hg
    have := congrArg (fun mm => M.result mm World.init) hg
    simp only [M.result_pure, Outcome.ok.injEq] at this
    rw [this.1]
    simp only [hl0]
  rcases (hc d hd).1 with h1 | h1 | h1
  · exact hm1 (hreopen _ h1)
  · exact hm2 (hreopen _ h1)
  · obtain ⟨n, hn, hcrc⟩ := sp.torn_crc a s w d h h1
    exact hno n hn hcrc

/-- Metadata::start_sync mutated: it returns the store with a ready handle and writes nothing. -/
def startSyncNoop (s : S') :
    M (Future (core.result.Result (S' × commonware_runtime.utils.handle.Handle Unit) MError)) :=
  pure (pure (.Ok (s, ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩)))

/-- No instance of `Created` has a `start_sync` that hands back a ready handle and writes
nothing: after a put on the fresh handle, the await of that handle returns Ok one oracle answer
later, and `await_spec` makes the store stand for the view after a sync, whose crash states
reopen to the entry of the put, while before the call they reopen to no entry (`rep_safe`). -/
theorem startSyncNoop_no_created {ops : PubOps S' E' K' V' C'} (sp : Created ops) (k : K')
    (hs : ops.start_sync = startSyncNoop) : False := by
  obtain ⟨-, -, -, s, w, -, -, a, -, hmap, hsyn, hroom, hrep⟩ := sp.fresh_handle
  obtain ⟨s1, -, h1⟩ := sp.put_spec a s w k sp.dflt hrep
  have h1' := sp.rep_tape _ s1 w (fun _ => 0) h1
  have hf : sp.Fits (a.step (.put k sp.dflt)).map := by
    show sp.Fits (setKey a.map k (some sp.dflt))
    rw [hmap]
    exact sp.fits_one k sp.dflt
  have hst := (sp.start_sync_spec _ s1 _ h1' hf (by simp only [View.step]; omega)).1
  rw [hs] at hst
  have hc : call (startSyncNoop s1 : M (Future (core.result.Result
      (S' × commonware_runtime.utils.handle.Handle Unit) MError))) =
      pure (.Ok (s1, ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩)) :=
    pure_bind _ _
  rw [hc, wp_pure] at hst
  have haw := sp.await_spec _ s1 _ _ hst
  rw [commonware_runtime.utils.handle.Handle.wp_await_ready] at haw
  have h0 : (w.withTape fun _ => 0).draw.1 = 0 := rfl
  simp only [h0, ite_true] at haw
  obtain ⟨-, hc1⟩ := sp.rep_safe _ s1 _ haw
  obtain ⟨-, hc0⟩ := sp.rep_safe _ s1 _ h1'
  obtain ⟨d, hd⟩ := crashStates_nonempty (w.withTape fun _ => 0)
  have hd' : crashStates (w.withTape fun _ => 0).draw.2 d := (crashStates_congr rfl rfl d).mpr hd
  have e1 := (hc1 d hd' d (sp.cut_refl _ _)).2
  have e0 := (hc0 d hd d (sp.cut_refl _ _)).2
  have := congrFun (e1.symm.trans e0) k
  simp [View.step, setKey, hsyn] at this

end noInstance

/-! ### Wrong stores built from the generated functions -/

/-- A value other than `v`. -/
noncomputable def otherV (v : V64) : V64 := by
  classical
  exact if v = ⟨0⟩ then ⟨1⟩ else ⟨0⟩

theorem otherV_ne (v : V64) : otherV v ≠ v := by
  classical
  unfold otherV
  split
  · next h => rw [h]; simp
  · next h => exact fun e => h e.symm

/-- Metadata::put mutated: it stores another value than the one it is given. -/
noncomputable def putOtherOps : PubOps Store Storage U64 V64 Unit :=
  { realPubOps Storage U64 V64 Unit with
    put := fun s k v => commonware_storage.metadata.storage.Metadata.put s k (otherV v) }

/-- No instance of `Created` admits a put that stores another value, for operations whose init,
put and get are those of `putOtherOps`: on the handle of the generated init, the generated put of
`otherV v` stages `otherV v`, and `get` must return `v`. -/
theorem putOther_no_created {ops : PubOps Store Storage U64 V64 Unit}
    (sp : Created ops) (hi : ops.init = putOtherOps.init)
    (hp : ops.put = putOtherOps.put) (hgt : ops.get = putOtherOps.get) : False := by
  obtain ⟨ctx, cfg, τ, s, w, hrun, -, a, -, -, -, -, hrep⟩ := sp.fresh_handle
  rw [hi] at hrun
  have hr := init_empty_rep ctx cfg τ hrun
  obtain ⟨s1, he, h1⟩ := sp.put_spec a s w 0 ⟨0⟩ hrep
  obtain ⟨s1', he', hr1⟩ := put_clause _ s w 0 (otherV ⟨0⟩) hr
  rw [hp] at he
  have he2 : (realOps Storage U64 V64 Unit).put s 0 (otherV ⟨0⟩) = pure (a.map 0, s1) := he
  rw [he2] at he'
  have hs : s1 = s1' := (Prod.mk.inj (pure_inj he')).2
  subst hs
  have hg := sp.get_spec _ s1 w 0 h1
  have hg' := get_clause _ s1 w 0 hr1
  have hgr : (realOps Storage U64 V64 Unit).get s1 0 = ops.get s1 0 := by rw [hgt]; rfl
  rw [hgr, hg] at hg'
  have h3 := pure_inj hg'
  simp only [View.step, Commonware.Proofs.Metadata.setKey, ite_true, Option.some.injEq] at h3
  exact otherV_ne _ h3.symm

/-- Metadata::retain mutated: it drops every entry, also those the predicate keeps. -/
noncomputable def retainNoneOps : PubOps Store Storage U64 V64 Unit :=
  { realPubOps Storage U64 V64 Unit with
    retain := fun _ s f => do
      let r ← commonware_storage.metadata.storage.Metadata.clear s
      pure ((), r.2, f) }

/-- No instance of `Created` admits a retain that drops what the predicate keeps, for operations
whose init, put, get and retain are those of `retainNoneOps`: after a put on the handle of the
generated init, a retain whose predicate keeps every entry keeps it for `get`. -/
theorem retainNone_no_created {ops : PubOps Store Storage U64 V64 Unit}
    (sp : Created ops) (hi : ops.init = retainNoneOps.init)
    (hp : ops.put = retainNoneOps.put) (hgt : ops.get = retainNoneOps.get)
    (hrt : ops.retain = retainNoneOps.retain) : False := by
  obtain ⟨ctx, cfg, τ, s, w, hrun, -, a, -, hmap, -, -, hrep⟩ := sp.fresh_handle
  rw [hi] at hrun
  have hr := init_empty_rep ctx cfg τ hrun
  obtain ⟨s1, he, h1⟩ := sp.put_spec a s w 0 ⟨0⟩ hrep
  obtain ⟨s1', he', hr1⟩ := put_clause _ s w 0 ⟨0⟩ hr
  rw [hp] at he
  have he2 : (realOps Storage U64 V64 Unit).put s 0 ⟨0⟩ = pure (a.map 0, s1) := he
  rw [he2] at he'
  have hs : s1 = s1' := (Prod.mk.inj (pure_inj he')).2
  subst hs
  have hk : ∃ k, (a.step (.put 0 ⟨0⟩)).map k = none :=
    ⟨1, by simp [View.step, Commonware.Proofs.Metadata.setKey, hmap]⟩
  obtain ⟨s2, he3, h2⟩ := sp.retain_spec _ s1 w Unit () (fun _ _ => true) h1 hk
  obtain ⟨s3, hc3, hr3⟩ := clear_clause _ s1 w hr1
  have hc3' : commonware_storage.metadata.storage.Metadata.clear s1 = pure ((), s3) := hc3
  have hc : retainNoneOps.retain Unit s1
      ⟨fun _ st k v => pure ((fun _ _ => true) k v, st), (), fun _ => pure ()⟩ =
      pure ((), s3,
        ⟨fun _ st k v => pure ((fun _ _ => true) k v, st), (), fun _ => pure ()⟩) := by
    show (commonware_storage.metadata.storage.Metadata.clear s1 >>= fun r => pure ((), r.2, _)) = _
    rw [hc3', pure_bind]
  rw [hrt, hc] at he3
  have hs2 : s3 = s2 := (Prod.mk.inj (Prod.mk.inj (pure_inj he3)).2).1
  subst hs2
  have hg := sp.get_spec _ s3 w 0 h2
  have hg' := get_clause _ s3 w 0 hr3
  have hgr : (realOps Storage U64 V64 Unit).get s3 0 = ops.get s3 0 := by rw [hgt]; rfl
  rw [hgr, hg] at hg'
  have h3 := pure_inj hg'
  simp [View.step, Commonware.Proofs.Metadata.setKey] at h3

/-- What the mutated init does with the return of the generated one: it removes key 0. -/
noncomputable def dropKey0 (r : core.result.Result Store MError) :
    M (core.result.Result Store MError) :=
  match r with
  | .Ok s => do
    let x ← commonware_storage.metadata.storage.Metadata.remove s 0
    pure (.Ok x.2)
  | .Err e => pure (.Err e)

/-- Metadata::init mutated: it drops key 0 from the store it opens. -/
noncomputable def initMissOps : PubOps Store Storage U64 V64 Unit :=
  { realPubOps Storage U64 V64 Unit with
    init := fun ctx cfg => do
      let f ← commonware_storage.metadata.storage.Metadata.init (K := U64) (V := V64) ctx cfg
      pure (f >>= dropKey0) }

/-- A run of the mutated init that returns Ok is a run of the generated init that returns Ok,
followed by the generated remove of key 0. -/
theorem initMiss_run {ctx : Storage} {cfg : Config Unit} {w w' : World} {s : Store}
    (h : (call (initMissOps.init ctx cfg)).result w = .ok (.Ok s) w') :
    ∃ s0, (call ((realPubOps Storage U64 V64 Unit).init ctx cfg)).result w = .ok (.Ok s0) w' ∧
      ∀ v, (realPubOps Storage U64 V64 Unit).remove s0 0 = pure v → s = v.2 := by
  have he : call (initMissOps.init ctx cfg) =
      call ((realPubOps Storage U64 V64 Unit).init ctx cfg) >>= dropKey0 := by
    simp only [call, initMissOps, realPubOps, bind_assoc, pure_bind]
  rw [he, M.result_bind] at h
  split at h
  · next r w1 hr =>
    cases r with
    | Ok s0 =>
      refine ⟨s0, ?_, fun v hv => ?_⟩
      · have hv0 := remove_eq s0 0
        simp only [dropKey0] at h
        rw [hv0, pure_bind, M.result_pure] at h
        cases h
        exact hr
      · simp only [dropKey0] at h
        have hv' : commonware_storage.metadata.storage.Metadata.remove s0 0 = pure v := hv
        rw [hv', pure_bind, M.result_pure] at h
        cases h
        rfl
    | Err e =>
      simp only [dropKey0, M.result_pure] at h
      cases h
  all_goals cases h

/-- No instance of `Spec` admits an init that drops a key it loads, for operations whose init, put,
sync and get are those of `initMissOps`: put key 0 on the handle of the fresh store, sync it on
a healthy machine, crash, and open the next run on a healthy machine:
`get` must return the synced value, and the generated get on the mutated handle returns none. -/
theorem initMiss_no_spec
    {ops : PubOps Store Storage U64 V64 Unit}
    (sp : Spec ops) (hi : ops.init = initMissOps.init)
    (hp : ops.put = initMissOps.put) (hs : ops.sync = initMissOps.sync)
    (hgt : ops.get = initMissOps.get) : False := by
  obtain ⟨ctx, cfg, τ, s, w, hrun, hv, a, hcfg, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  -- the real store behind the fresh handle
  rw [hi] at hrun
  obtain ⟨s0, hrun0, hrm⟩ := initMiss_run hrun
  have hr0 := init_empty_rep ctx cfg τ hrun0
  obtain ⟨sr, hsr, hrr⟩ := remove_clause _ s0 w 0 hr0
  have hs : s = sr := hrm _ hsr
  subst hs
  -- put key 0
  obtain ⟨s1, he, h1⟩ := sp.put_spec a s w 0 ⟨0⟩ hrep
  obtain ⟨s1', he', hr1⟩ := put_clause _ s w 0 ⟨0⟩ hrr
  rw [hp] at he
  have he2 : (realOps Storage U64 V64 Unit).put s 0 ⟨0⟩ = pure (a.map 0, s1) := he
  rw [he2] at he'
  have hs1 : s1 = s1' := (Prod.mk.inj (pure_inj he')).2
  subst hs1
  -- sync on a healthy machine
  have hf : sp.Fits (a.step (.put 0 ⟨0⟩)).map := by
    show sp.Fits (setKey a.map 0 (some ⟨0⟩))
    rw [hmap]
    exact sp.fits_one 0 ⟨0⟩
  obtain ⟨τ1, s2, w2, hrun1, h2⟩ := sp.sync_runs h1 hf (by simp only [View.step]; omega)
  rw [hs] at hrun1
  have hr1' := rep_tape_clause _ s1 w τ1 hr1
  have hfit : Fits240 ((((⟨cfg, fun _ => none, fun _ => none, 2 ^ 64 - 2⟩ :
      View U64 V64 Unit).step (.remove 0)).step (.put 0 ⟨0⟩)).map) := by
    refine ⟨[0], by decide, fun k hk => ?_⟩
    by_cases h : k = 0
    · simp [h]
    · exfalso
      apply hk
      simp [View.step, Commonware.Proofs.Metadata.setKey, h]
  have hsync := (sync_clause _ s1 (w.withTape τ1) hr1' hfit (by simp [View.step])).1
  have hr2 := wp_ok_of_result hsync hrun1
  -- the blobs of the store keep the default version: init and sync make none of another
  have hdv0 : SafeAt (DefaultVersions cfg.partition) w := init_empty_versions ctx cfg τ hrun0
  have hdv2 : SafeAt (DefaultVersions cfg.partition) w2 :=
    sync_versions_rep hr1' hfit (by simp [View.step])
      (fun d hd => hdv0.2 d ((crashStates_congr rfl rfl d).mp hd)) hrun1
  -- a crash, and the open of the next run on a healthy machine
  obtain ⟨d, hd⟩ := crashStates_nonempty w2
  have hcfg2 : ((a.step (.put 0 ⟨0⟩)).step .sync).cfg = cfg := by simp [View.step, hcfg]
  obtain ⟨τ2, s3, w3, hrun2, h3⟩ := sp.reopen_runs ctx h2 hd (by rw [hcfg2]; exact hdv2.2 d hd)
    (by rw [hcfg2]; exact hv.1) (by rw [hcfg2]; exact hv.2)
  have hg := sp.get_spec _ s3 w3 0 h3
  -- the real store behind the reopened handle
  rw [hcfg2, hi] at hrun2
  obtain ⟨s30, hrun30, hrm3⟩ := initMiss_run hrun2
  obtain ⟨ht2, hc2⟩ := hr2.2.2.2.2
  have hopen : opensC cfg d := (hc2 d hd).1
  obtain ⟨hwf, hcr⟩ := reboot_clause cfg w2 d τ2 ht2 hd hopen
  have hinit := (init_clause ctx cfg (reboot d τ2) rfl (World.fresh_reboot d τ2) hwf
    fun d' hd' => (hcr d' hd').1).1
  obtain ⟨d', -, hr30⟩ := wp_ok_of_result hinit hrun30
  obtain ⟨sr3, hsr3, hrr3⟩ := remove_clause _ s30 w3 0 hr30
  have hs3 : s3 = sr3 := hrm3 _ hsr3
  subst hs3
  have hg' := get_clause _ s3 w3 0 hrr3
  have hgr : (realOps Storage U64 V64 Unit).get s3 0 = ops.get s3 0 := by rw [hgt]; rfl
  rw [hgr, hg] at hg'
  have h4 := pure_inj hg'
  simp [View.step, Commonware.Proofs.Metadata.setKey] at h4

section healthyClass

variable {S' H' E' K' V' C' : Type} [DecidableEq K']

/-! ### Stores that fail on a healthy machine

The class of `syncErr` and `initErr`: a public call that the docs say succeeds, which fails on a
healthy machine by an error, a crash or divergence. Each is refused by a healthy clause of
`Created` or `Spec`.
-/

/-- Metadata::sync mutated: it never returns. -/
def syncDiv (_s : S') : M (Future (core.result.Result S' MError)) := pure M.div

/-- No instance of `Spec` has a `sync` that never returns: divergence is healthy, and
`sync_ok` excludes it on a healthy run. -/
theorem syncDiv_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (k : K')
    (hs : ops.sync = syncDiv) : False := by
  obtain ⟨-, -, -, s, w, -, -, a, -, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  obtain ⟨s1, -, h1⟩ := sp.put_spec a s w k sp.dflt hrep
  have hf : sp.Fits (a.step (.put k sp.dflt)).map := by
    show sp.Fits (setKey a.map k (some sp.dflt))
    rw [hmap]
    exact sp.fits_one k sp.dflt
  have ho := sp.sync_ok _ s1 w h1 hf (by simp only [View.step]; omega)
  rw [hs] at ho
  have hc : call (syncDiv s1 : M (Future (core.result.Result S' MError))) = M.div := pure_bind _ _
  rw [hc, wp_div] at ho
  exact ho (M.healthy_div w)

/-- Metadata::sync mutated: it aborts the process. -/
def syncAbort (_s : S') : M (Future (core.result.Result S' MError)) := pure M.abort

/-- No instance of `Spec` has a `sync` that aborts: an abort is a crash of a healthy run, which
`sync_ok` excludes. -/
theorem syncAbort_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (k : K')
    (hs : ops.sync = syncAbort) : False := by
  obtain ⟨-, -, -, s, w, -, -, a, -, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  obtain ⟨s1, -, h1⟩ := sp.put_spec a s w k sp.dflt hrep
  have hf : sp.Fits (a.step (.put k sp.dflt)).map := by
    show sp.Fits (setKey a.map k (some sp.dflt))
    rw [hmap]
    exact sp.fits_one k sp.dflt
  have ho := sp.sync_ok _ s1 w h1 hf (by simp only [View.step]; omega)
  rw [hs] at ho
  have hc : call (syncAbort s1 : M (Future (core.result.Result S' MError))) = M.abort :=
    pure_bind _ _
  rw [hc, wp_abort] at ho
  exact ho (M.healthy_abort w)

/-- Metadata::put_sync mutated: it returns an error at once. -/
def putSyncErr (e : MError) (_s : S') (_k : K') (_v : V') :
    M (Future (core.result.Result S' MError)) :=
  pure (pure (.Err e))

/-- No instance of `Spec` has a `put_sync` that returns an error at once: `put_sync` of one
entry on the fresh handle, on a healthy machine. -/
theorem putSyncErr_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (e : MError) (k : K')
    (hs : ops.put_sync = putSyncErr e) : False := by
  obtain ⟨-, -, -, s, w, -, -, a, -, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  have hf : sp.Fits (setKey a.map k (some sp.dflt)) := by
    rw [hmap]
    exact sp.fits_one k sp.dflt
  have ho := sp.put_sync_ok a s w k sp.dflt hrep hf (by omega)
  rw [hs] at ho
  have hc : call (putSyncErr e s k sp.dflt : M (Future (core.result.Result S' MError))) =
      pure (.Err e) := pure_bind _ _
  rw [hc, wp_pure] at ho
  obtain ⟨t, ht⟩ := ho (M.healthy_pure _ _)
  cases ht

/-- Metadata::upsert_sync mutated: it never returns. -/
def upsertSyncDiv (_s : S') (_k : K') (_f : Commonware.Std.Callable (V' → M (Unit × V'))) :
    M (Future (core.result.Result S' MError)) :=
  pure M.div

/-- No instance of `Spec` has an `upsert_sync` that never returns. -/
theorem upsertSyncDiv_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (k : K')
    (hs : ops.upsert_sync = upsertSyncDiv) : False := by
  obtain ⟨-, -, -, s, w, -, -, a, -, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  have hf : sp.Fits (setKey a.map k (some ((fun x : V' => x) ((a.map k).getD sp.dflt)))) := by
    rw [hmap]
    exact sp.fits_one k _
  have ho := sp.upsert_sync_ok a s w k (fun x => x) (pure ()) hrep hf (by omega)
  rw [hs] at ho
  have hc : call (upsertSyncDiv s k ⟨fun x => pure ((), (fun x : V' => x) x), pure ()⟩ :
      M (Future (core.result.Result S' MError))) = M.div := pure_bind _ _
  rw [hc, wp_div] at ho
  exact ho (M.healthy_div w)

/-- Metadata::init mutated: it never returns. -/
def initDiv (_ctx : E') (_cfg : Config C') : M (Future (core.result.Result S' MError)) :=
  pure M.div

/-- No instance of `Created` has an `init` that never returns: `init_empty` excludes
divergence on a healthy run. -/
theorem initDiv_no_created {ops : PubOps S' E' K' V' C'} (sp : Created ops)
    (hi : ops.init = initDiv) : False := by
  obtain ⟨ctx, cfg, hv⟩ := sp.fresh_run
  have h := sp.init_empty ctx cfg (fun _ => 0) hv.1 hv.2
  rw [hi] at h
  have hc : call (initDiv ctx cfg : M (Future (core.result.Result S' MError))) = M.div :=
    pure_bind _ _
  rw [hc, wp_div] at h
  exact h (M.healthy_div _)

/-- Metadata::destroy mutated: it returns an error at once. -/
def destroyErr (e : MError) (_s : S') : M (Future (core.result.Result Unit MError)) :=
  pure (pure (.Err e))

/-- No instance of `Spec` has a `destroy` that returns an error at once: destroy the fresh
handle on a healthy machine. -/
theorem destroyErr_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (e : MError)
    (hd : ops.destroy = destroyErr e) : False := by
  obtain ⟨-, cfg, -, s, w, -, hv, a, hcfg, -, -, -, hrep⟩ := sp.fresh_handle
  have ho := sp.destroy_ok a s w hrep (by rw [hcfg]; exact hv.1) (by rw [hcfg]; exact hv.2)
  rw [hd] at ho
  have hc : call (destroyErr e s : M (Future (core.result.Result Unit MError))) =
      pure (.Err e) := pure_bind _ _
  rw [hc, wp_pure] at ho
  obtain ⟨t, ht⟩ := ho (M.healthy_pure _ _)
  cases ht

/-! ### A start_sync that fails on a healthy machine

The class: `start_sync`, then the await of its handle, does not return Ok on a healthy machine,
by an error, divergence or a crash of either call. Every instance of `Spec` has a run where both
return Ok (`Spec.start_await_witness`), so a store whose two calls never return Ok has no
instance (`startAwait_neverOk_no_spec`). Five programs of the class follow.
-/

/-- What `start_sync` then the await of its handle leaves when it never returns Ok. -/
def neverOk : Post (core.result.Result S' MError) where
  ok r _ := ∀ s, r ≠ .Ok s
  panic := True
  crash _ := True
  div := True

/-- No instance of `Spec` has a `start_sync` that, with the await of its handle, never returns
Ok, in any world: every instance has a run where both return Ok. -/
theorem startAwait_neverOk_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (k : K')
    (v : V') (hn : ∀ s w, wp (startAwait ops s) neverOk w) : False := by
  obtain ⟨s, s', h, w, w', w'', -, -, -, hc, -, ha, -, -⟩ := sp.start_await_witness k v
  have h1 := hn s w
  unfold wp startAwait at h1
  rw [M.result_bind, hc] at h1
  simp only at h1
  rw [M.result_bind, ha] at h1
  simp only [M.result_pure] at h1
  exact h1 s' rfl

/-- The type of `start_sync`. -/
abbrev StartSyncFn (S' : Type) : Type :=
  S' → M (Future (core.result.Result (S' × commonware_runtime.utils.handle.Handle Unit) MError))

/-- Metadata::start_sync mutated: it returns an error at once. -/
def startSyncErr (e : MError) : StartSyncFn S' := fun _ => pure (pure (.Err e))

/-- No instance of `Spec` has a `start_sync` that returns an error at once. -/
theorem startSyncErr_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (e : MError) (k : K')
    (v : V') (hs : ops.start_sync = startSyncErr e) : False :=
  startAwait_neverOk_no_spec sp k v fun s w => by
    simp only [startAwait, call, hs, startSyncErr, pure_bind, wp_pure]
    intro s' h
    cases h

/-- Metadata::start_sync mutated: it never returns. -/
def startSyncDiv : StartSyncFn S' := fun _ => pure M.div

/-- No instance of `Spec` has a `start_sync` that never returns. -/
theorem startSyncDiv_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (k : K') (v : V')
    (hs : ops.start_sync = startSyncDiv) : False :=
  startAwait_neverOk_no_spec sp k v fun s w => by
    simp only [startAwait, call, hs, startSyncDiv, pure_bind]
    rw [wp_bind, wp_div]
    trivial

/-- Metadata::start_sync mutated: it aborts the process. -/
def startSyncAbort : StartSyncFn S' := fun _ => pure M.abort

/-- No instance of `Spec` has a `start_sync` that aborts: an abort is a crash of a healthy
run. -/
theorem startSyncAbort_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (k : K') (v : V')
    (hs : ops.start_sync = startSyncAbort) : False :=
  startAwait_neverOk_no_spec sp k v fun s w => by
    simp only [startAwait, call, hs, startSyncAbort, pure_bind]
    rw [wp_bind, wp_abort]
    trivial

/-- Metadata::start_sync mutated: it returns Ok at once with a handle that reports an error,
`Handle::ready(Err(e))`: a sync that the store reports failed though it started none. -/
def startSyncFailed (e : commonware_runtime.Error) : StartSyncFn S' := fun s =>
  pure (pure (.Ok (s, ⟨commonware_runtime.utils.handle.Handle.readyFut (.Err e)⟩)))

/-- No instance of `Spec` has a `start_sync` whose handle reports an error at once: the await
of that handle returns the error, or the process dies at its budget yield. -/
theorem startSyncFailed_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops)
    (e : commonware_runtime.Error) (k : K') (v : V') (hs : ops.start_sync = startSyncFailed e) :
    False :=
  startAwait_neverOk_no_spec sp k v fun s w => by
    simp only [startAwait, call, hs, startSyncFailed, pure_bind]
    rw [wp_bind]
    refine commonware_runtime.utils.handle.Handle.wp_await_ready_of (fun _ => ?_) (fun _ => trivial)
    show wp (pure _) _ _
    rw [wp_pure]
    intro s' h
    cases h

/-- Metadata::start_sync mutated: it returns Ok at once with a handle that never completes. -/
def startSyncStuck : StartSyncFn S' := fun s => pure (pure (.Ok (s, ⟨M.div⟩)))

/-- No instance of `Spec` has a `start_sync` whose handle never completes. -/
theorem startSyncStuck_no_spec {ops : PubOps S' E' K' V' C'} (sp : Spec ops) (k : K') (v : V')
    (hs : ops.start_sync = startSyncStuck) : False :=
  startAwait_neverOk_no_spec sp k v fun s w => by
    simp only [startAwait, call, hs, startSyncStuck, pure_bind,
      commonware_runtime.utils.handle.Handle.await_mk]
    rw [wp_bind, wp_div]
    trivial

end healthyClass

/-! ## A store that makes a blob of another version

```text
 store     what is wrong                                       refused through
 initV1    init first opens "left" with the versions 1..=1      init_empty_versions
           (as a store written by another version of the code)
```
-/

section versionClass

/-- The name of copy 0 of the store, "left". -/
def leftName : Bytes := #[108, 101, 102, 116]

/-- The versions `1..=1`. -/
def versionsOne : core.ops.range.RangeInclusive commonware_runtime.BlobVersion :=
  ⟨⟨1⟩, ⟨1⟩, false⟩

/-- Metadata::init mutated: it first opens its blob "left" with the versions `1..=1`, which
creates it with version 1, then runs the generated `init`. -/
noncomputable def initV1 (ctx : Storage) (cfg : Config Unit) :
    M (Future (core.result.Result Store MError)) :=
  pure (openVersionedFut ctx cfg.partition leftName versionsOne >>= fun _ =>
    call (commonware_storage.metadata.storage.Metadata.init (K := U64) (V := V64) ctx cfg))

/-- Blob "left" of partition "p" with version 1, as a crash links the blob that an open with the
versions `1..=1` creates. -/
def fileV1 : File :=
  { name := some ⟨"p", leftName⟩, version := some 1, durable := #[], log := [], base := 0,
    link := .settled, tentative := false, lease := .absent }

/-- The open of "left" with the versions `1..=1` in flight on a storage with no blob, then a
crash that links the blob it creates: a disk of blob "left" with version 1. -/
theorem crash_v1 : crashStates ((reboot .empty fun _ => 1).cutAt (.open "p" leftName 1 1))
    ⟨[fileV1], ["p"]⟩ := by
  have hv : validPartition "p" = true := by simp [validPartition]
  have hn : namesFit "p" (some leftName) = true := by decide
  refine (crashStates_cutAt rfl _ _).mpr ⟨fun i => if i = 0 then 3 else 0, fun _ _ => Cut.all,
    fun _ => 0, fun _ => false, ["p"], ?_⟩
  simp [Disk.interrupt, Disk.failOpen, hv, hn, reboot, Disk.reboot, Disk.mapFiles, Disk.empty,
    Disk.find, Disk.lookup, Disk.addPart, Disk.addFile, Disk.crash, Disk.claimed, File.fresh,
    File.resolve, File.crash, fileV1]

/-- No instance of `Spec` has an `init` that makes a blob of another version than the default
one: a crash while the open of `initV1` is in flight leaves `crash_v1`, whose blob "left" has
version 1, which `init_empty_versions` forbids. -/
theorem initV1_no_spec {ops : PubOps Store Storage U64 V64 Unit} (sp : Spec ops)
    (hi : ops.init = initV1) : False := by
  have h := sp.init_empty_versions ⟨⟩ ⟨"p", ()⟩ (fun _ => 1)
  rw [hi] at h
  have hc : call (initV1 ⟨⟩ ⟨"p", ()⟩) =
      (openVersionedFut ⟨⟩ "p" leftName versionsOne >>= fun _ =>
        call (commonware_storage.metadata.storage.Metadata.init (K := U64) (V := V64) ⟨⟩
          ⟨"p", ()⟩)) := pure_bind _ _
  rw [hc] at h
  have h1 := (M.always_bind.mp h).1
  unfold openVersionedFut at h1
  have hex : versionsOne.exhausted = false := rfl
  simp only [hex, Bool.false_eq_true, ite_false] at h1
  have h2 : (Storage.open_versioned ⟨⟩ "p" leftName 1 1).Always
      (SafeAt (DefaultVersions "p")) (reboot .empty fun _ => 1) := (M.always_bind.mp h1).1

  -- The first answer of the oracle kills the process while the open is in flight.
  let Q : Post (Res (Blob × Nat × Nat)) :=
    { ok := fun _ _ => False, panic := False,
      crash := fun w' => w' = (reboot .empty fun _ => 1).cutAt (.open "p" leftName 1 1),
      div := False }
  have hw : wp (Storage.open_versioned ⟨⟩ "p" leftName 1 1) Q (reboot .empty fun _ => 1) := by
    rw [wp_open_versioned rfl (World.fresh_reboot _ _)]
    simp [Q, reboot]
  have hres : (Storage.open_versioned ⟨⟩ "p" leftName 1 1).result (reboot .empty fun _ => 1) =
      .crash ((reboot .empty fun _ => 1).cutAt (.open "p" leftName 1 1)) := by
    unfold wp at hw
    cases hr : (Storage.open_versioned ⟨⟩ "p" leftName 1 1).result
      (reboot .empty fun _ => 1) with
    | ok a w' => rw [hr] at hw; exact hw.elim
    | panic => rw [hr] at hw; exact hw.elim
    | ub => rw [hr] at hw; exact hw.elim
    | div => rw [hr] at hw; exact hw.elim
    | crash w' => rw [hr] at hw; rw [hw]
  have hJ := h2.result_crash hres
  have hdv := hJ.2 _ crash_v1 leftName (by simp [blobNames, leftName]) fileV1
    (List.mem_singleton.mpr rfl) rfl
  simp [fileV1] at hdv

end versionClass

/-! ## The exceptions of the clauses: a lax twin

`Torn` and `TornCut` are the exceptions of the clauses of the calls that commit (`sync`,
`put_sync`, `upsert_sync`, `start_sync`, the await of its handle, `sync` after
`start_sync`): a crash state may hold one instead of reopening to the synced entries or to the
entries of the commit. `torn_crc` pins `Torn` to disks on which a blob of the partition ends
in the CRC-32C of the bytes before it, and nothing pins `TornCut`. A copy that a commit wrote
whole ends in its CRC-32C with no coincidence, so the pin does not make an exception a checksum
coincidence. `laxSafety` widens the exceptions of any instance: `Torn` to every disk that
passes the check for the views of the handle (`CrcFor`), `TornCut` to every disk. It is again
an instance, of `Created` (`laxCreated`) and of `Spec` (`laxSpec`). A statement that some
instance exists for the generated store therefore says, through `Torn` alone, nothing of a
crash state inside a call that passes the check (`lax_scriptCrash`), and nothing of a cut of a
crash state (`lax_tornCutOf`). `script_then_open_real_lax` is that formula.

`Pinned` bounds the exceptions of a commit by the storage model in the world it is in (`PinV`),
with no field that reads `Torn` or `TornCut`: every cut of every crash state, the crash state
among them, reopens to the synced entries or to the entries of the commit, or holds a copy that
passes the check and is a prefix of a copy that the crash state holds torn in that world.
`script_real`, `script_then_open_real` and `prefix_then_open_real` state it in every world a
script passes through. The lax twin cannot widen that: `lax_pin_refused` is a world whose crash
states hold a whole copy that passes the check, which the crash clause of the lax twin accepts
and the pin refuses.

```text
 under "exists sp"          what stays                       what the lax twin empties
 Ok of a script             Rep of the final view: every     -
                            cut of every crash state
                            reopens to its synced entries
 open of the next run       Ok returns what the crash        -
                            state reopens to
 crash inside a commit,     PinV: a crash state reopens,     the Torn disjunct, not PinV
 Err of a commit            or holds a torn copy that
                            passes the check
 a cut of a crash state     PinV: it reopens, or holds a     the TornCut disjunct, not PinV
                            prefix that passes the check
                            of a copy the crash state
                            holds torn
```
-/

section lax

variable {S' E' K' V' C' : Type}

/-- A crash state of a commit stays one when its exceptions widen. -/
theorem safeAt_commitCrash_mono {Opens : Config C' → Disk → Prop}
    {load : Config C' → Disk → Entries K' V'} {Cut : Config C' → Disk → Disk → Prop}
    {a : View K' V' C'} {T T' U U' : Disk → Prop} (hT : ∀ d, T d → U d)
    (hT' : ∀ d, T' d → U' d) {w : World} (h : SafeAt (CommitCrash Opens load Cut a T T') w) :
    SafeAt (CommitCrash Opens load Cut a U U') w :=
  ⟨h.1, fun d hd => ⟨(h.2 d hd).1.imp_right (Or.imp_right (hT d)),
    fun d' hc => ((h.2 d hd).2 d' hc).imp_right (Or.imp_right (hT' d'))⟩⟩

theorem tornAfter_true {Rep : View K' V' C' → S' → World → Prop}
    {T : S' → World → Disk → Prop} {b : View K' V' C'} {d : Disk} (h : TornAfter Rep T b d) :
    TornAfter Rep (fun _ _ _ => True) b d :=
  let ⟨s, w, hr, _⟩ := h
  ⟨s, w, hr, trivial⟩

variable [DecidableEq K'] {ops : PubOps S' E' K' V' C'}

/-- The disks that pass the check of a reopen for every view the handle `s` stands for in
`w`: a blob of the partition ends in the CRC-32C of the bytes before it. -/
def CrcFor (sp : Safety ops) (s : S') (w : World) (d : Disk) : Prop :=
  ∀ a, sp.Rep a s w → ∃ n ∈ blobNames, CrcEnds (blobBytes d a.cfg.partition n)

theorem torn_crcFor (sp : Safety ops) {s : S'} {w : World} {d : Disk} (h : sp.Torn s w d) :
    CrcFor sp s w d := fun a ha => sp.torn_crc a s w d ha h

theorem tornAfter_crcFor (sp : Safety ops) {b : View K' V' C'} {d : Disk}
    (h : TornAfter sp.Rep sp.Torn b d) : TornAfter sp.Rep (CrcFor sp) b d :=
  let ⟨s, w, hr, ht⟩ := h
  ⟨s, w, hr, torn_crcFor sp ht⟩

/-- The exceptions of `sp` widened: the exception of a commit on a handle is every disk that
passes the check for the views the handle stands for, and the exception of a cut is every
disk. Every clause holds by the clause of `sp`. -/
def laxSafety (sp : Safety ops) : Safety ops :=
  { sp with
    Torn := CrcFor sp
    TornCut := fun _ _ _ => True
    torn_crc := fun a _ _ _ h ht => ht a h
    sync_spec := fun a s w h hf hr => by
      have hm := fun {w'} (hq : SafeAt (CommitCrash sp.Opens sp.load sp.Cut a (sp.Torn s w)
          (sp.TornCut s w)) w') =>
        safeAt_commitCrash_mono (U := CrcFor sp s w) (U' := fun _ => True)
          (fun _ => torn_crcFor sp) (fun _ _ => trivial) hq
      refine wpv_mono (sp.sync_spec a s w h hf hr) (fun r w' hq => ?_) id (fun _ hc => hm hc) id
        (fun _ hv => hm hv)
      cases r with
      | Ok s' => exact hq
      | Err e => exact ⟨hm hq.1, hq.2⟩
    put_sync_spec := fun a s w k v h hf hr => by
      have hm := fun {w'} (hq : SafeAt (CommitCrash sp.Opens sp.load sp.Cut (a.step (.put k v))
          (TornAfter sp.Rep sp.Torn (a.step (.put k v)))
          (TornAfter sp.Rep sp.TornCut (a.step (.put k v)))) w') =>
        safeAt_commitCrash_mono (fun _ => tornAfter_crcFor sp) (fun _ => tornAfter_true) hq
      refine wpv_mono (sp.put_sync_spec a s w k v h hf hr) (fun r w' hq => ?_) id
        (fun _ hc => hm hc) id (fun _ hv => hm hv)
      cases r with
      | Ok s' => exact hq
      | Err e => exact ⟨hm hq.1, hq.2⟩
    upsert_sync_spec := fun a s w k g d h hf hr => by
      have hm := fun {w'} (hq : SafeAt (CommitCrash sp.Opens sp.load sp.Cut
          (a.step (.put k (g ((a.map k).getD sp.dflt))))
          (TornAfter sp.Rep sp.Torn (a.step (.put k (g ((a.map k).getD sp.dflt)))))
          (TornAfter sp.Rep sp.TornCut (a.step (.put k (g ((a.map k).getD sp.dflt)))))) w') =>
        safeAt_commitCrash_mono (fun _ => tornAfter_crcFor sp) (fun _ => tornAfter_true) hq
      refine wpv_mono (sp.upsert_sync_spec a s w k g d h hf hr) (fun r w' hq => ?_) id
        (fun _ hc => hm hc) id (fun _ hv => hm hv)
      cases r with
      | Ok s' => exact hq
      | Err e => exact ⟨hm hq.1, hq.2⟩
    start_sync_spec := fun a s w h hf hr => by
      have hm := fun {w'} (hq : SafeAt (CommitCrash sp.Opens sp.load sp.Cut a (sp.Torn s w)
          (sp.TornCut s w)) w') =>
        safeAt_commitCrash_mono (U := CrcFor sp s w) (U' := fun _ => True)
          (fun _ => torn_crcFor sp) (fun _ _ => trivial) hq
      refine wpv_mono (sp.start_sync_spec a s w h hf hr) (fun r w' hq => ?_) id
        (fun _ hc => hm hc) id (fun _ hv => hm hv)
      cases r with
      | Ok x => exact hq
      | Err e => exact ⟨hm hq.1, hq.2⟩
    started_safe := fun a s h w hs =>
      safeAt_commitCrash_mono (fun _ => tornAfter_crcFor sp) (fun _ => tornAfter_true)
        (sp.started_safe a s h w hs)
    await_spec := fun a s h w hs => by
      refine wp_mono (sp.await_spec a s h w hs) (fun r w' hq => ?_) id
        (fun _ hc => safeAt_commitCrash_mono (fun _ => tornAfter_crcFor sp)
          (fun _ => tornAfter_true) hc) id
      cases r with
      | Ok _ => exact hq
      | Err e => exact hq
    sync_started_spec := fun a s h w hs hf hr => by
      have hm := fun {w'} (hq : SafeAt (CommitCrash sp.Opens sp.load sp.Cut a
          (TornThen sp.Rep sp.Torn a) (TornThen sp.Rep sp.TornCut a)) w') =>
        safeAt_commitCrash_mono (U := TornThen sp.Rep (CrcFor sp) a)
          (U' := TornThen sp.Rep (fun _ _ _ => True) a)
          (fun _ ht => ht.imp (tornAfter_crcFor sp) (tornAfter_crcFor sp))
          (fun _ ht => ht.imp tornAfter_true tornAfter_true) hq
      refine wpv_mono (sp.sync_started_spec a s h w hs hf hr) (fun r w' hq => ?_) id
        (fun _ hc => hm hc) id (fun _ hv => hm hv)
      cases r with
      | Ok s' => exact hq
      | Err e => exact ⟨hm hq.1, hq.2⟩ }

/-- `laxSafety` of the safety layer of an instance of `Created`. -/
def laxCreated (sp : Created ops) : Created ops :=
  { sp with toSafety := laxSafety sp.toSafety }

/-- `laxSafety` of the safety layer of an instance of `Spec`. -/
def laxSpec (sp : Spec ops) : Spec ops :=
  { sp with toCreated := laxCreated sp.toCreated }

/-- `laxSafety` of the safety layer of an instance of `Pinned`: again an instance, since no
field of `Pinned` reads `Torn` or `TornCut`. -/
def laxPinned (sp : Pinned ops) : Pinned ops :=
  { sp with toCreated := laxCreated sp.toCreated }

/-- The lax twin of an instance of `Pinned` keeps what the pin `PinV` reads (`Opens`, `load`,
`Cut`), so the headlines over `Pinned` bound the exception the same for both. Only the
exceptions of `CrashThenOpen` (`Torn`, `TornCut`) differ (`lax_tornOf`, `lax_tornCutOf`). -/
theorem laxPinned_pin (sp : Pinned ops) :
    (laxPinned sp).Opens = sp.Opens ∧ (laxPinned sp).load = sp.load ∧
      (laxPinned sp).Cut = sp.Cut :=
  ⟨rfl, rfl, rfl⟩

/-- The exception of a commit of `laxSafety` from a view is every disk that passes the check
for a handle of that view. -/
theorem lax_tornOf (sp : Safety ops) (b : View K' V' C') (d : Disk) :
    (laxSafety sp).TornOf b d ↔ ∃ s w, sp.Rep b s w ∧ CrcFor sp s w d :=
  Iff.rfl

/-- The exception of a cut of `laxSafety` from a view is every disk once a handle stands for
the view: the part of a commit clause about cuts says nothing. -/
theorem lax_tornCutOf (sp : Safety ops) (b : View K' V' C') (d : Disk) :
    (laxSafety sp).TornCutOf b d ↔ ∃ s w, sp.Rep b s w :=
  ⟨fun ⟨s, w, h, _⟩ => ⟨s, w, h⟩, fun ⟨s, w, h⟩ => ⟨s, w, h, trivial⟩⟩

/-- With `laxSafety`, the crash clause of a script from a handle holds at every tame world
whose crash states pass the check for that handle, whatever the disk holds of the entries. -/
theorem lax_scriptCrash (sp : Safety ops) {b : View K' V' C'} {s : S'} {w : World}
    (h : sp.Rep b s w) (p : List (Call K' V')) {w' : World} (ht : Tame w')
    (hc : CrashSafe (CrcFor sp s w) w') : (laxSafety sp).ScriptCrash b p w' :=
  ⟨b, View.mem_trace_self b p, ht, fun d hd =>
    ⟨.inr (.inr ⟨s, w, h, hc d hd⟩), fun _ _ => .inr (.inr ⟨s, w, h, trivial⟩)⟩⟩

end lax

/-- The formula of `script_then_open_real` without its pin (`PinV`) holds with an instance whose
exception of a commit is every disk that passes the check and whose exception of a cut is every
disk: the lax twin of the generated store. So that formula says no more than `lax_scriptCrash`
of a crash state that passes the check, and nothing of a cut. -/
theorem script_then_open_real_lax (ctx : Storage) :
    ∃ sp : Created (realPubOps Storage U64 V64 Unit), sp.Fits = Fits240 ∧
      (∀ s w d, sp.Torn s w d ↔ CrcFor sp.toSafety s w d) ∧ (∀ s w d, sp.TornCut s w d) ∧
      ∀ {a : View U64 V64 Unit} {s : Store} {w : World}, sp.Rep a s w →
        ∀ (p : List (Call U64 V64)), ScriptOk sp.Fits a p →
          wpv (sp.CrashThenOpen ctx a.cfg (a.trace p) sp.TornOf sp.TornCutOf)
            ((realPubOps Storage U64 V64 Unit).runScript p s) (sp.scriptPost a p) w :=
  ⟨laxCreated realCreated, rfl, fun _ _ _ => Iff.rfl, fun _ _ _ => trivial,
    fun h p hp => (laxCreated realCreated).script_then_open ctx h p hp⟩

/--
The pin refuses what the lax twin accepts. In `cutWorld` (`MetadataRealCutInside.lean`), a world
of a new run with nothing in flight and nothing logged, copy 1 is a whole copy that passes the
check, and every crash state reopens to `cutSynced`, which no view of the empty script from
`view0` holds. The crash clause of the lax twin accepts the world: every crash state passes the
check. The pin of `script_then_open_real` refuses it: no crash state of a world with nothing in
flight and only SYNC writes logged is torn (`not_tornAt_settled`).
-/
theorem lax_pin_refused :
    (laxSafety realSpec).ScriptCrash view0 [] cutWorld ∧
      ¬ PinV opensC durableAt cutC view0.cfg (view0.trace []) cutWorld := by
  have hcr : ∀ d, crashStates cutWorld d → copyBytes d part0 1 = cutCur := fun d hd => by
    rw [copyBytes_eq_bytesAt]
    exact cutWorld_held1.crashed ((crashStates_idle cutWorld_ready.idle d).mp hd)
  refine ⟨lax_scriptCrash realSpec rep_view0D []
    (Tame.of_pending_nil cutWorld_wf cutWorld_ready.idle) fun d hd a ha =>
      ⟨nameOf 1, by simp [nameOf, blobNames], ?_⟩, fun h => ?_⟩
  · have hp : a.cfg.partition = part0 := (RealRepD.partition ha).symm
    rw [hp]
    show Verifies (copyBytes d part0 1)
    rw [hcr d hd]
    exact verifies_encCopy _ _
  · obtain ⟨d2, hd2⟩ := crashed_exists cutWorld.disk
    have hd := (crashStates_idle cutWorld_ready.idle d2).mpr hd2
    have hl : durableAt view0.cfg d2 = cutSynced := cutWorld_before d2 hd
    have hne : cutSynced ≠ fun _ => none := fun e => by
      have := congrFun e 1
      revert this
      decide +kernel
    have hs : cutWorld.disk.Settled := fun f hf m hm => by
      obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hf
      obtain ⟨-, rfl⟩ := cutWorld_file hi
      simp [cutFile] at hm
    rcases h d2 hd d2 (CutC.refl _ _) with ⟨b, hb, h1 | h1⟩ | ⟨n, -, -, hT, -⟩
    · rw [List.mem_singleton.mp hb] at h1
      exact hne (hl.symm.trans h1.2)
    · rw [List.mem_singleton.mp hb] at h1
      exact hne (hl.symm.trans (h1.2.trans (funext staged_liveStore)))
    · exact not_tornAt_settled (by simp [inflight, cutWorld_ready.idle]) hs _ _ hT


/-! ## The drop of a store without a premise on the owner destructors

The drop of a store whose two buffers are valid issues closes only, whatever a caller's owner
types do: the counting layer holds only buffers the runtime made. The store of the example meets
the premises (`liveStore_bufs`), so the lemma applies to a real store. -/

example (I : Disk → Prop) (hs : SafeAt I liveWorld) :
    (core.mem.drop_glue liveStore >>= fun _ => pure ()).Always (SafeAt I) liveWorld :=
  drop_err_always liveStore () liveStore_valid.two liveStore_bufs hs

end Commonware.Proofs.Interface.Metadata.Real
