import Commonware.Proofs.JournalRealClauses
import Commonware.Proofs.MetadataRealPin
import Commonware.Proofs.FixedJournalCopyPin

/-!
# The torn checkpoint copy of the fixed journal, at the world of the crash

`TornR j w` names a crash state that shows a torn image of the commit of the checkpoint that
`Inner::sync` from world `w` makes, whose CRC-32C verifies by coincidence. A crash statement that
excuses such a state must name the world of the crash. Here: in every world `Inner::sync` passes
through, a crash state that shows that image holds a copy of the checkpoint that passes the
check of a reopen and that no whole crash of that world leaves (`CopyTornIn`, the units of
`Runtime/TornUnit.lean`).

```text
 phase                        the copies of a crash state      why the pin holds there
 blob sync, await, their      those of a crash state of w      no crash state shows the image:
 error exits                                                   the target holds the old copy
 Checkpoint::persist          the commit of the store          sync_pin_real of the store
 exit after a failed persist  as the persist left them         a close at rest keeps a torn
                                                               unit, a buffer release cells only
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Buf (CellBlind)
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub (TornView)
open Commonware.Proofs.FixedJournal.R3Always (syncStore StopD start_sync_always calm_await
  always_then tame_of_rest)
open Commonware.Proofs.Durability (mark_durable_eq)
open Commonware.Proofs.TryJoinAll (within_dropAll)
open Commonware.Proofs.Journal.Model (Rest SyncReady start_sync_call start_sync_spec await_spec
  exit_always)
open commonware_runtime.utils.buffer.paged.writer (Writer)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/-- An exit of a journal method at rest that drops the blob set when `f1` and not the
checkpoint: every world it passes through keeps a predicate that reads the disk and the requests
in flight only and that a close in an idle world keeps. The drops release valid buffers and
close blobs only (`Journal.Model.exit_always_gen`).

Premises: a world at rest, the blob set holds its counts and can drop when it drops
(`WritableHeld`), and `V` at the start. Outcomes: the claim covers every visited world of every
outcome. -/
theorem exit_blobs_held {α : Type} {home : Config Unit} (blobs : Writable Storage)
    (cp : Checkpoint Storage) (ret : α) (f1 : Bool) {V : World → Prop}
    (hV : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending → V v → V v')
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v')
    {w : World} (hr : FixedJournal.RealOps.RestJ (fun _ => False) home w)
    (hb : f1 = true → Journal.Model.WritableHeld blobs w) (hw : V w) :
    (do
      let _ ← core.mem.drop_glue_if f1 blobs
      let _ ← core.mem.drop_glue_if false cp
      pure ret).Always V w := by
  have hB : CellBlind V := fun v v' hd hp _ _ _ _ h => hV v v' hd hp h
  have hq : ∀ {β : Type} (m : M β) (w' : World), m.NoIssue →
      V w' ∧ w'.pending = [] → m.Always (fun v => V v ∧ v.pending = []) w' :=
    fun _ _ hm hv => PagedAlways.always_of_noIssue_stable (stable_quiet_idle hV) hm hv
  have hkst : ∀ fp, Buf.StaysStable fp (fun v => V v ∧ v.pending = []) :=
    fun _ v v' hst hv => ⟨hV v v' hst.1 hst.2.1 hv.1, hst.2.1 ▸ hv.2⟩
  have hcl : ∀ (b : Blob) (w' : World), V w' ∧ w'.pending = [] →
      b.close.Always (fun v => V v ∧ v.pending = []) w' :=
    fun b _ hv => M.Within.always (stable_closeEff hB hC) (close_within b) hv
  exact (Journal.Model.exit_always_gen hq hkst hcl blobs cp ret f1 false hr
    (fun h => ⟨hb h, fun h' => nomatch h'⟩) (fun h => nomatch h) (fun h => nomatch h)
    ⟨hw, hr.rest.idle⟩).mono fun _ h => h.1

/-! ## `Inner::sync` -/

section sync

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/-- A crash state with the checkpoint copies of a crash state of the world of a ready journal
shows no torn image of the commit of its sync: the target holds the old copy there
(`Live.not_collision`). -/
theorem stopD_not_tornR {j : Inner Storage A} {k : U64} {w : World} {d : Disk}
    (hr : SyncReady G lo home j k w) (h : StopD G lo home k w d) : ¬ TornR j w d := by
  intro ht
  obtain ⟨⟨d₀, hd₀, he⟩, -⟩ := h
  have hst := staged_persistS (storeContract 0) j.checkpoint j.perBlob j.bounds.start
    j.bounds.«end»
  have hp := R3Pub.home_staged (n := 0) hst ((storeContract 0).valid_of_live _ _ hr.live)
    hr.home
  have hv : TornView (syncStore j) w (copiesView home.partition d) :=
    (R3Pub.tornView_iff (n := 0) hp).mpr ht
  rw [he] at hv
  have ht₀ : tornAt (syncStore j) w d₀ := (R3Pub.tornView_iff (n := 0) hp).mp hv
  exact (hst.2.1 w hr.live).1.not_collision hd₀ ((tornAt_iff _ w d₀).mp ht₀)

/--
`Inner::sync` from a world at rest, in every world it passes through, also a run that never
returns: every crash state that shows a torn image of the commit of its checkpoint (`TornR`)
holds a copy of the checkpoint that passes the check of a reopen and that no whole crash of that
world leaves (`CopyTornIn`).

Premises: `SyncReady` (a world at rest, a usable store with room, a blob set that holds
`bounds.end` in its tail blob). Outcomes: the claim covers every visited world of every outcome
(ok, panic, crash, divergence).
-/
theorem sync_pinR
    (j : Inner Storage A) (k : U64) {w : World} (hr : SyncReady G lo home j k w) :
    (Inner.sync.closure_0 j).Always (CopyPin (TornR j w) home.partition) w := by
  have h2 : j.checkpoint.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  have hpre : ∀ v, SafeAt (StopD G lo home k w) v → CopyPin (TornR j w) home.partition v :=
    fun v hv d hd ht => absurd ht (stopD_not_tornR hr (hv.2 d hd))
  have hS := start_sync_always hr.part j.blobs j.bounds.«end» hr.rest hr.holds
  have hSS := start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest hr.holds
    j.checkpoint.metadata hr.apart
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, M.always_withDrops_bind, M.onDrop_pure_bind, M.always_onDrop,
    start_sync_call, pure_bind]
  refine M.always_bind.mpr ⟨hS.mono hpre, fun r w₁ hr₁ => ?_⟩
  have hv₁ := hS.result_ok hr₁
  obtain ⟨-, hres⟩ := wp_ok_of_result hSS hr₁
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact (exit_always _ _ _ false true hrest₁ (fun h => nomatch h) (fun _ => h2)
      (fun _ => by rw [List.append_nil]; exact hbuf₁) hv₁).mono hpre
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.always_withDrops_bind]
    have hA₂ := calm_await hres _ _ hv₁
    refine M.always_bind.mpr ⟨hA₂.mono hpre, fun r₂ w₂ hr₂ => ?_⟩
    have hv₂ := hA₂.result_ok hr₂
    have hpost := wp_ok_of_result (await_spec hres) hr₂
    cases r₂ with
    | Err e =>
      obtain ⟨-, -, hrest₂, -, -, -, hwh₂, hap₂⟩ := hpost
      simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact (exit_always _ _ _ true true hrest₂ (fun _ => ⟨hwh₂, fun _ => hap₂.out⟩)
        (fun _ => h2) (fun _ => by rw [List.append_nil]; exact bufs_left hap₂.bufs) hv₂).mono
        hpre
    | Ok u =>
      cases u
      obtain ⟨hkept₂, hkeep₂, hrest₂, -, -, hholds, -, hap₂⟩ := hpost
      have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
        (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
      have hfit := FixedJournal.Real.fits_persist_la hlive₂ hr.keys j.perBlob j.bounds.start
        j.bounds.«end»
      have hpf := Journal.Model.persist_frame j.checkpoint j.perBlob j.bounds.start
        j.bounds.«end» (bufs_left hr.apart.bufs) hkeep₂
      have hps := R3Pub.home_staged (n := 0) (staged_persistS (storeContract 0) j.checkpoint
        j.perBlob j.bounds.start j.bounds.«end»)
        ((storeContract 0).valid_of_live _ _ hlive₂) hr.home
      have hW := Journal.wp_and (R3Pub.persist_both_safe (n := 0) (lo := lo) hr.part
        j.checkpoint j.perBlob j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂)
        (R3Pub.persist_holds (n := 0) hr.part j.checkpoint j.perBlob j.bounds.start
          j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂ (hholds rfl) hap₂)
      -- The pin of the commit names the world it starts in. The buffers of the copies of the
      -- store are those of the world of the call, so its exception is the same there.
      have hA : (Checkpoint.persist.closure_0 j.checkpoint j.perBlob j.bounds.start
          j.bounds.«end»).Always (CopyPin (TornR j w) home.partition) w₂ := by
        refine (persist_pinR j.checkpoint j.perBlob j.bounds.start j.bounds.«end» hlive₂
          hr.room hr.keys (tame_of_rest hrest₂)).mono fun v hv d hd ht => ?_
        have hv' : TornView (syncStore j) w (copiesView home.partition d) :=
          (R3Pub.tornView_iff (n := 0) hps).mpr ht
        have h3 := hv d hd ((R3Pub.tornView_iff (n := 0) hps).mp
          ((R3Pub.tornView_frame hpf.1 hpf.2).mpr hv'))
        rwa [hps] at h3
      simp only [pure_bind, mark_durable_eq, core.num.nonzero.NonZero.get, persist_call,
        Future.await]
      rw [M.always_withDrops_bind]
      refine always_then hA hW ?_
      rintro r₃ w₃ ⟨⟨-, hrest₃⟩, hholds₃, -⟩ hv₃
      cases r₃ with
      | Ok cp' =>
        simp only [pure_bind]
        exact M.always_pure.mpr hv₃
      | Err e =>
        simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from]
        exact exit_blobs_held _ _ _ _ (copyPin_congr _ _) (copyPin_close _ _) hrest₃
          (fun _ => hholds₃.held) hv₃

end sync

end Commonware.Proofs.Interface.Journal.Real
