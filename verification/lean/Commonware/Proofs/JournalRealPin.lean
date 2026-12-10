import Commonware.Proofs.JournalRealClauses
import Commonware.Proofs.MetadataRealPin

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

/-! ## A torn unit across closes at rest -/

/-- A torn unit reads the disk and the requests in flight only. -/
theorem tornAt_congr {v v' : World} (hd : v'.disk = v.disk) (hp : v'.pending = v.pending)
    {u : CheckedUnit} {d : Disk} : TornAt v' u d ↔ TornAt v u d := by
  have hc : ∀ x, crashStates v' x ↔ crashStates v x := fun x => by
    simp only [Runtime.crashStates, inflight, hd, hp]
  have hw : ∀ e, wholeCrashes v' u e ↔ wholeCrashes v u e := fun e => by
    simp only [wholeCrashes, inflight, hd, hp]
  exact ⟨fun h => ⟨(hc d).mp h.1, fun e he => h.2 e ((hw e).mpr he)⟩,
    fun h => ⟨(hc d).mpr h.1, fun e he => h.2 e ((hw e).mp he)⟩⟩

/-- A close in an idle world keeps a torn unit: it changes the lease of one file only, so the
whole crashes and their logs stay. -/
theorem tornAt_close {v v' : World} {t id : Nat} {u : CheckedUnit} {d : Disk}
    (hi : v.pending = []) (hx : v.exec (.issue (.close id)) = .next t v')
    (h : TornAt v u d) (hd : crashStates v' d) : TornAt v' u d := by
  rw [World.exec_close_idle hi id] at hx
  cases hx
  refine ⟨hd, fun e he => h.2 e ?_⟩
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, he, hcov, hres⟩ := he
  have ho : order = [] := by
    have : (inflight (v.closed id)).map (·.1) = [] := by
      simp [inflight, World.closed, hi]
    rw [this] at hperm
    exact List.Perm.eq_nil hperm
  subst ho
  have hdisk : ∀ cuts pick bare parts, (v.closed id).disk.crash cuts pick bare parts =
      v.disk.crash cuts pick bare parts := by
    intro cuts pick bare parts
    simp only [World.closed_disk, Disk.completeClose]
    split
    · rename_i f hf
      split
      · exact crash_setLease hf _ _ _ _ _
      · rfl
    · rfl
  have hlog : ∀ i k, (v.closed id).disk.logAt i k = v.disk.logAt i k := by
    intro i k
    simp only [World.closed_disk, Disk.completeClose]
    split
    · rename_i f hf
      split
      · simp only [Disk.logAt, Disk.setFile]
        by_cases hik : i = id
        · subst hik
          rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp hf).1, hf]
          rfl
        · rw [List.getElem?_set_ne (Ne.symm hik)]
      · rfl
    · rfl
  have he' : e = (Disk.interruptAllWhole [] choices v.disk).crash cuts pick bare parts := by
    rw [he]
    exact hdisk cuts pick bare parts
  refine ⟨[], choices, cuts, pick, bare, parts, by simp [inflight, hi], hwhole, he', ?_, ?_⟩
  · intro i k off b hl hk hc hov
    exact hcov i k off b hl (by rw [Disk.interruptAllWhole, hlog]; exact hk) hc hov
  · intro i k len hl hk hc hre
    obtain ⟨k', off, b, sy, h1, h2, h3, h4⟩ :=
      hres i k len hl (by rw [Disk.interruptAllWhole, hlog]; exact hk) hc hre
    refine ⟨k', off, b, sy, ?_, h2, h3, ?_⟩
    · rw [Disk.interruptAllWhole, ← hlog]; exact h1
    · rcases h4 with h4 | h4
      · exact .inl h4
      · exact .inr fun k'' off' b' sy' h5 h6 h7 =>
          h4 k'' off' b' sy' h5 h6 (by rw [Disk.interruptAllWhole, hlog]; exact h7)

/-- The pin of an exception at world `v`: every crash state of `v` on which `T` holds has a copy
of the store in partition `part` that passes the check of a reopen and that no whole crash of
`v` leaves. -/
def CopyPin (T : Disk → Prop) (part : String) (v : World) : Prop :=
  ∀ d, crashStates v d → T d → Interface.Metadata.CopyTornIn part v d

theorem copyPin_cellBlind (T : Disk → Prop) (part : String) : CellBlind (CopyPin T part) := by
  intro v v' hd hp _ _ _ _ h d hd' ht
  have hc : crashStates v d := by
    simpa only [Runtime.crashStates, inflight, hd, hp] using hd'
  obtain ⟨n, hn, hcrc, htn⟩ := h d hc ht
  exact ⟨n, hn, hcrc, (tornAt_congr hd hp).mpr htn⟩

theorem copyPin_close (T : Disk → Prop) (part : String) :
    ∀ (v : World) t v' (id : Nat), v.pending = [] → v.exec (.issue (.close id)) = .next t v' →
      CopyPin T part v → CopyPin T part v' := by
  intro v t v' id hi hx h d hd ht
  have hx' := hx
  rw [World.exec_close_idle hi id] at hx'
  cases hx'
  have hd0 : crashStates v d :=
    (crashStates_after_close hi id d).mp ((World.crashStates_closed v id d).mp hd)
  obtain ⟨n, hn, hcrc, htn⟩ := h d hd0 ht
  exact ⟨n, hn, hcrc, tornAt_close hi hx htn hd⟩

/-! ## The drops of an exit at rest: closes and buffer releases -/

/-- An effect of a destructor at rest: a buffer effect or the close of a blob. -/
def CloseEff (e : Eff) : Prop := Buf.BufEff e ∨ ∃ id, e = .issue (.close id)

/-- A predicate blind to cells that a close in an idle world keeps, together with idleness, is
kept by every effect of a destructor. -/
theorem stable_closeEff {V : World → Prop} (hV : CellBlind V)
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v') :
    World.Stable CloseEff (fun v => V v ∧ v.pending = []) := by
  have hB := Buf.stable_bufEff (cellBlind_idle hV)
  constructor
  · rintro e (he | ⟨id, rfl⟩) v r v' hv hx
    · exact hB.next e he v r v' hv hx
    · exact idleClose hC v r v' id hx hv
  · rintro e (he | ⟨id, rfl⟩) v v' hv hx
    · exact hB.crash e he v v' hv hx
    · rw [World.exec_close_idle hv.2 id] at hx
      exact nomatch hx

/-- `Blob::close`: one close. -/
theorem close_within (b : Blob) : (core.mem.drop_glue b).Within CloseEff := by
  have hm : b.close = (do let _ ← M.issue (.close b.id); pure ()) := by simp only [Blob.close]
  show b.close.Within CloseEff
  rw [hm]
  exact M.Within.bind (M.within_issue (.inr ⟨b.id, rfl⟩)) fun _ => M.within_pure ()

/-- The drop of a counted `Arc` of a blob handle: a step on its count, then a close. -/
theorem arcBlob_within (a : Std.Arc Blob) : (core.mem.drop_glue a).Within CloseEff := by
  rw [Std.Arc.drop_glue_eq]
  exact Std.Arc.within_drop a (fun _ => .inl trivial) (close_within a.val)

/-- The drop of a writer: its blob handle, then its tip buffer. -/
theorem writer_within [LawProof.OwnerDropsRun RawBytes.callerOwners] {Phase : Type}
    (x : Writer Blob Phase) :
    (core.mem.drop_glue x).Within CloseEff := by
  rw [PagedInv.drop_writer_eq]
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact arcBlob_within x.blob
  · exact (PagedTip.Laws.within_drop _).mono fun e he => .inl he

/-- The drop of a sealed blob: a step on its count, and at the last reference its blob handle
and its partial page. -/
theorem sealed_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (x : Sealed Blob) :
    (core.mem.drop_glue x).Within CloseEff := by
  show (core.mem.drop_glue x.inner).Within CloseEff
  rw [Std.Arc.drop_glue_eq]
  refine Std.Arc.within_drop x.inner (fun _ => .inl trivial) ?_
  show (M.dropParts [core.mem.drop_glue x.inner.val.blob,
    core.mem.drop_glue x.inner.val.partial_page]).Within CloseEff
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact arcBlob_within x.inner.val.blob
  · generalize x.inner.val.partial_page = pp
    cases pp with
    | none => exact M.within_pure ()
    | some p => exact (Buf.drop_buf_within p).mono fun e he => .inl he

/-- The generated destructor of a `Writable`: the tail writer, the sealed blobs and their
snapshot issue closes and buffer effects only. -/
theorem writable_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : Writable Storage) :
    (core.mem.drop_glue b).Within CloseEff := by
  show (M.dropParts [core.mem.drop_glue b.partition, core.mem.drop_glue b.tail,
    core.mem.drop_glue b.sealed, core.mem.drop_glue b.sealed_snapshot]).Within CloseEff
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl | rfl | rfl
  · rw [Journal.Model.partition_glue]
    exact M.within_pure ()
  · exact writer_within b.tail
  · change (Std.dropSlice b.sealed.toList).Within CloseEff
    exact Std.within_dropSlice fun x _ => sealed_within x
  · generalize b.sealed_snapshot = sn
    cases sn with
    | none => exact M.within_pure ()
    | some a =>
      show (core.mem.drop_glue a).Within CloseEff
      rw [Std.Arc.drop_glue_eq]
      refine Std.Arc.within_drop a (fun _ => .inl trivial) ?_
      change (Std.dropSlice a.val.toList).Within CloseEff
      exact Std.within_dropSlice fun x _ => sealed_within x

/-- An exit of a journal method that drops the blob set when `f1` and not the checkpoint: every
world it passes through keeps a predicate blind to cells that a close in an idle world keeps,
from an idle start. -/
theorem exit_blobs_always [LawProof.OwnerDropsRun RawBytes.callerOwners] {α : Type}
    (blobs : Writable Storage) (cp : Checkpoint Storage)
    (ret : α) (f1 : Bool) {V : World → Prop} (hV : CellBlind V)
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v')
    {w : World} (hw : V w) (hi : w.pending = []) :
    (do
      let _ ← core.mem.drop_glue_if f1 blobs
      let _ ← core.mem.drop_glue_if false cp
      pure ret).Always V w := by
  have hm : (do
      let _ ← core.mem.drop_glue_if f1 blobs
      let _ ← core.mem.drop_glue_if false cp
      pure ret).Within CloseEff := by
    refine M.Within.bind ?_ fun _ => M.Within.bind (M.within_pure ()) fun _ => M.within_pure _
    cases f1 with
    | false => exact M.within_pure ()
    | true => exact writable_within blobs
  exact (M.Within.always (stable_closeEff hV hC) hm ⟨hw, hi⟩).mono fun _ h => h.1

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
`Checkpoint::persist` in every visited world: a crash state that shows a torn image of its
commit holds a copy of the store torn in that world (`sync_pin_real`).

Premises: a usable store with room for one commit and the keys 1, 2 and 3, a tame world.
Outcomes: the claim covers every visited world of every outcome.
-/
theorem persist_pinR (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : (storeContract 0).Live cp.metadata w)
    (hroom : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hkeys : CpKeys ((storeContract 0).abs cp.metadata).staged) (ht : Tame w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always
      (CopyPin (tornAt (persistS (storeContract 0) cp ipb b wm).metadata w)
        (persistS (storeContract 0) cp ipb b wm).metadata._0.partition) w := by
  have hfit := FixedJournal.Real.fits_persist_la hlive hkeys ipb b wm
  have hst := staged_persistS (storeContract 0) cp ipb b wm
  have habs := hst.1 ((storeContract 0).valid_of_live _ _ hlive)
  have hl' := hst.2.1 w hlive
  have hroom' : 0 < ((storeContract 0).abs
      (persistS (storeContract 0) cp ipb b wm).metadata).headroom := by
    rw [habs]; exact hroom
  have h := sync_pin_real _ w hl'.1 hroom' hfit ht
  rw [persist_body (storeContract 0) _ _ _ _ ((storeContract 0).valid_of_live _ _ hlive),
    M.always_onDrop, M.always_congr_erase (Proofs.Checkpoint.sync_closure_erase realContract _)]
  exact M.always_bind.mpr ⟨h, fun r w1 hr => M.always_pure.mpr (h.result_ok hr)⟩

/--
`Inner::sync` from a world at rest, in every world it passes through, also a run that never
returns: every crash state that shows a torn image of the commit of its checkpoint (`TornR`)
holds a copy of the checkpoint that passes the check of a reopen and that no whole crash of that
world leaves (`CopyTornIn`).

Premises: `SyncReady` (a world at rest, a usable store with room, a blob set that holds
`bounds.end` in its tail blob). Outcomes: the claim covers every visited world of every outcome
(ok, panic, crash, divergence).
-/
theorem sync_pinR [LawProof.OwnerDropsRun RawBytes.callerOwners]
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
      rintro r₃ w₃ ⟨⟨-, hrest₃⟩, -, -⟩ hv₃
      cases r₃ with
      | Ok cp' =>
        simp only [pure_bind]
        exact M.always_pure.mpr hv₃
      | Err e =>
        simp only [pure_bind, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from]
        exact exit_blobs_always _ _ _ _ (copyPin_cellBlind _ _) (copyPin_close _ _) hv₃
          hrest₃.rest.idle

end sync

end Commonware.Proofs.Interface.Journal.Real
