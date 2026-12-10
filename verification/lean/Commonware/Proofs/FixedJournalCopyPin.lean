import Commonware.Proofs.FixedJournalR3RepairAnchor
import Commonware.Proofs.MetadataRealPin
import Commonware.Proofs.PagedWriterClient

/-!
# A checkpoint copy torn at the world of the crash, across the steps of the fixed journal

`CopyPin T part v` says that every crash state of world `v` on which `T` holds has a copy of the
store in partition `part` that passes the check of a reopen and that no whole crash of `v`
leaves (`CopyTornIn`, the units of `Runtime/TornUnit.lean`). It reads the disk and the
requests in flight only, so the steps that keep it are those that change neither, a close in an
idle world, and the commit that `Checkpoint::persist` makes:

```text
 step                                   lemma
 a buffer effect, a step on a cell      copyPin_cellBlind
 a close in an idle world               copyPin_close, stable_closeEff
 the drop of a writer, a sealed blob,   writer_within, sealed_within, writable_within
 a blob set: closes and buffers only
 Checkpoint::persist                    persist_pinR (sync_pin_real of the store)
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Buf (CellBlind)
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open commonware_runtime.utils.buffer.paged.writer (Writer)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.journal.contiguous.fixed (Recovery)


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

/-- `CopyPin` reads the disk and the requests in flight only. -/
theorem copyPin_congr (T : Disk → Prop) (part : String) :
    ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
      CopyPin T part v → CopyPin T part v' := by
  intro v v' hd hp h d hd' ht
  have hc : crashStates v d := by
    simpa only [Runtime.crashStates, inflight, hd, hp] using hd'
  obtain ⟨n, hn, hcrc, htn⟩ := h d hc ht
  exact ⟨n, hn, hcrc, (tornAt_congr hd hp).mpr htn⟩

theorem copyPin_cellBlind (T : Disk → Prop) (part : String) : CellBlind (CopyPin T part) :=
  fun v v' hd hp _ _ _ _ h => copyPin_congr T part v v' hd hp h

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

/-- A predicate that reads the disk and the requests in flight only holds, together with
idleness, across every effect other than an issue: an idle world has no request to complete. -/
theorem stable_quiet_idle {V : World → Prop}
    (hV : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending → V v → V v') :
    World.Stable (fun e => ∀ r, e ≠ .issue r) (fun v => V v ∧ v.pending = []) := by
  have hc : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
      V v ∧ v.pending = [] → V v' ∧ v'.pending = [] :=
    fun v v' hd hp h => ⟨hV v v' hd hp h.1, hp ▸ h.2⟩
  have hs : ∀ (v : World) i fate, V v ∧ v.pending = [] →
      V (v.completeAt i fate) ∧ (v.completeAt i fate).pending = [] := by
    intro v i fate h
    have he : v.completeAt i fate = v := by simp [World.completeAt, h.2]
    rw [he]
    exact h
  exact ⟨fun _ he _ _ _ hw hx => exec_preserves_next _ hc hs he hx hw,
    fun _ he _ _ hw hx => exec_preserves_crash _ hc hs he hx hw⟩


/-! ## `Checkpoint::persist` -/

/--
`Checkpoint::persist` in every visited world: a crash state that shows a torn image of its
commit holds a copy of the store torn in that world (`sync_pin_real`).

Premises: a usable store with room for one commit, a commit that fits, a tame world.
Outcomes: the claim covers every visited world of every outcome.
-/
theorem persist_pinS (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : (storeContract 0).Live cp.metadata w)
    (hroom : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hfit : (storeContract 0).Fits (persistS (storeContract 0) cp ipb b wm).metadata)
    (ht : Tame w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always
      (CopyPin (tornAt (persistS (storeContract 0) cp ipb b wm).metadata w)
        (persistS (storeContract 0) cp ipb b wm).metadata._0.partition) w := by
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

/-- `persist_pinS` for a store whose staged entries have the keys of a checkpoint: the commit
then fits (`fits_persist_la`). -/
theorem persist_pinR (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : (storeContract 0).Live cp.metadata w)
    (hroom : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hkeys : CpKeys ((storeContract 0).abs cp.metadata).staged) (ht : Tame w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always
      (CopyPin (tornAt (persistS (storeContract 0) cp ipb b wm).metadata w)
        (persistS (storeContract 0) cp ipb b wm).metadata._0.partition) w :=
  persist_pinS cp ipb b wm hlive hroom (FixedJournal.Real.fits_persist_la hlive hkeys ipb b wm) ht

/-! ## A unit every crash state shows alike -/

/-- In a world with nothing pending, a unit that every crash state shows alike is torn in no
crash state: the crash that cuts every logged mutation off is whole. -/
theorem not_tornAt_of_agree {w : World} (hp : w.pending = []) {u : CheckedUnit} {d : Disk}
    (hag : ∀ e, crashStates w e → u.bytes e = u.bytes d) : ¬ TornAt w u d := by
  rintro ⟨⟨order, choices, cuts, pick, bare, parts, hperm, rfl⟩, hne⟩
  have hi : (inflight w).map (·.1) = [] := by simp [inflight, hp]
  rw [hi] at hperm
  have ho : order = [] := List.Perm.eq_nil hperm
  subst ho
  have hno : ¬ Cut.none = Cut.all := fun h => by
    have := congrArg (fun c : Cut => c.1 0) h
    simp [Cut.none, Cut.all] at this
  have hwh : wholeCrashes w u ((Disk.interruptAllWhole [] choices w.disk).crash
      (fun _ _ => Cut.none) pick bare parts) :=
    ⟨[], choices, fun _ _ => Cut.none, pick, bare, parts, by simp [hi], fun _ _ => .inr rfl,
      rfl, fun _ _ _ _ _ _ hc _ => absurd hc hno, fun _ _ _ _ _ hc _ => absurd hc hno⟩
  exact hne _ hwh (hag _ ⟨[], choices, fun _ _ => Cut.none, pick, bare, parts, by simp [hi], rfl⟩)

/-! ## The exits of `repair_to` -/

/-- A footprint holds of a program without its marks. -/
theorem _root_.Commonware.Prog.Within.erase {α : Type} {A : Eff → Prop} {p : Prog α}
    (h : p.Within A) : p.erase.Within A := by
  induction h with
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e _ he ih
  | mark _ _ _ _ ih => exact ih

/-- A footprint holds of a computation without its marks. -/
theorem _root_.Commonware.M.Within.erase {α : Type} {A : Eff → Prop} {m : M α}
    (h : m.Within A) : m.erase.Within A := fun n => (h n).erase

/-- An effect that issues no request, or the close of a blob. -/
def QuietCloseEff (e : Eff) : Prop := (∀ r, e ≠ .issue r) ∨ ∃ id, e = .issue (.close id)

/-- Every effect of a destructor at rest issues no request or closes a blob. -/
theorem quietClose_of_closeEff {e : Eff} (h : CloseEff e) : QuietCloseEff e := by
  rcases h with h | h
  · exact .inl fun r he => by subst he; exact h
  · exact .inr h

/-- A predicate that reads the disk and the requests in flight only and that a close in an idle
world keeps holds, together with idleness, across every effect of `QuietCloseEff`. -/
theorem stable_quietClose {V : World → Prop}
    (hV : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending → V v → V v')
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v') :
    World.Stable QuietCloseEff (fun v => V v ∧ v.pending = []) := by
  have hQ := stable_quiet_idle hV
  constructor
  · rintro e (he | ⟨id, rfl⟩) v r v' hv hx
    · exact hQ.next e he v r v' hv hx
    · exact idleClose hC v r v' id hx hv
  · rintro e (he | ⟨id, rfl⟩) v v' hv hx
    · exact hQ.crash e he v v' hv hx
    · rw [World.exec_close_idle hv.2 id] at hx
      exact nomatch hx

/-- The drops of an exit of `repair_to` (`R3R.exit_m`): the context, the configuration and
the blob partition drop without effect, the checkpoint closes the blobs of its store and
releases their buffers, and each recovered writer gives back its blob handle and its tip. -/
theorem exit_within [LawProof.OwnerDropsRun RawBytes.callerOwners] {A : Type}
    (ret : core.result.Result (Recovery Storage A) JError) (self : Recovery Storage A)
    (f1 f2 f3 f4 f5 : Bool) :
    (do
      let _ ← core.mem.drop_glue_if f1 self.context
      let _ ← core.mem.drop_glue_if f2 self.cfg
      let _ ← core.mem.drop_glue_if f3 self.checkpoint
      let _ ← core.mem.drop_glue_if f4 self.partition
      let _ ← core.mem.drop_glue_if f5 self.pending
      pure ret).Within QuietCloseEff := by
  rw [R3Pub.drop_glue_if_pure (x := self.context) rfl, R3Pub.drop_glue_if_pure (x := self.cfg) rfl,
    R3Pub.drop_glue_if_pure (Commonware.Proofs.Journal.Model.partition_glue self.partition),
    pure_bind, pure_bind]
  simp only [pure_bind]
  refine M.Within.bind ?_ fun _ => M.Within.bind ?_ fun _ => M.within_pure _
  · cases f3
    · exact M.within_pure _
    · show (core.mem.drop_glue self.checkpoint.metadata).Within _
      rw [drop_glue_store_wraps]
      exact (within_dropWraps _ (fun _ _ => .inr ⟨_, rfl⟩) (fun _ => .inl fun _ h => nomatch h)
        fun e he => .inl fun r hr => by subst hr; exact he).erase
  · cases f5
    · exact M.within_pure _
    · show (Commonware.Std.dropSlice self.pending.entries).Within _
      refine Commonware.Std.within_dropSlice fun kv _ => ?_
      show (M.dropParts [core.mem.drop_glue kv.1, core.mem.drop_glue kv.2]).Within _
      refine M.within_dropParts fun c hc => ?_
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl
      · exact M.within_pure _
      · exact (writer_within kv.2).mono fun _ h => quietClose_of_closeEff h

end Commonware.Proofs.Interface.Journal.Real

/-! ## What a step of `repair_to` keeps at every oracle tape -/

namespace Commonware.Proofs.FixedJournal.R3MainAlways

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real
open Commonware.Proofs.FixedJournal.R3R
open Commonware.Proofs.FixedRecovery (Wr)

variable {n : Nat}

section tape

variable {w : World} (τ : Nat → Nat)

/-- The invariant of a paged writer does not read the oracle. -/
theorem inv_withTape {Phase : Type} {s} {g} (h : PagedInv.Inv (Phase := Phase) s w g) :
    PagedInv.Inv s (w.withTape τ) g :=
  h.frame (Buf.keeps_of_cells rfl)
    ⟨⟨h.held.fresh.done, h.held.fresh.pending⟩, h.held.wf, h.held.plain⟩
    (PagedClient.syncRel_withTape h.rel τ) (PagedInv.CountKept.of_cells rfl)

/-- Writers apart, the buffers of the store and their cells do not read the oracle. -/
theorem wApart_withTape {l : List (U64 × Wr Storage)} (h : WApart l w) :
    WApart l (w.withTape τ) :=
  h.of_cellsOut (Buf.CellsOut.of_cells rfl) (outsideW_nil l w)

/-- The store contract's `Live` does not read the oracle. -/
theorem storeLive_withTape
    {s : Store} (h : (storeContract n).Live s w) (hf : w.Fresh) :
    (storeContract n).Live s (w.withTape τ) :=
  ⟨Metadata.Real.Live.congr h.1 rfl rfl ⟨hf.done, hf.pending⟩ rfl fun _ => rfl, h.2⟩

end tape

end Commonware.Proofs.FixedJournal.R3MainAlways

/-! ## A crash invariant at every oracle tape -/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue

/-- Every world a run passes through from a world with a well formed disk has a well formed
disk: an effect changes the disk only through `Disk.complete` (`Glue.stable_wellFormed`). -/
theorem always_wf {α : Type} (m : M α) {w : World} (h : w.disk.WellFormed) :
    M.Always m (fun v => v.disk.WellFormed) w :=
  M.Within.always (A := fun _ => True)
    ⟨fun e _ w _ w' hw hx => by
        have h' := Glue.stable_wellFormed e w hw
        rw [hx] at h'
        exact h',
      fun e _ w w' hw hx => by
        have h' := Glue.stable_wellFormed e w hw
        rw [hx] at h'
        exact h'⟩
    (M.within_true m) h

/--
A `wp` fact at every oracle tape whose return and crash clauses keep a crash invariant gives the
invariant in every world the run passes through. A death at a visited world leaves crash states
that a run with some tape reaches at a return or a crash (`M.crashSafe_of_wp`).

Premises: the fact at every tape, with no panic and no divergence, and a well formed disk at the
start. Outcome: every crash state of every visited world meets `I`.
-/
theorem always_of_tapes {α : Type} {m : M α} {I : Disk → Prop} {w : World}
    {R : (Nat → Nat) → World → Prop}
    (hwp : ∀ τ, wp m { ok := fun _ w' => R τ w', crash := R τ } (w.withTape τ))
    (hR : ∀ τ w', R τ w' → CrashSafe I w') (hwf : w.disk.WellFormed) :
    M.Always m (CrashSafe I) w := fun v hvis =>
  let ⟨_, hv⟩ := hvis
  M.crashSafe_of_wp (Q := { ok := fun _ w' => CrashSafe I w', crash := CrashSafe I })
    (fun τ => wp_mono (hwp τ) (fun _ w' h => hR τ w' h) id (fun w' h => hR τ w' h) id)
    (fun _ _ h => h) (fun _ h => h) id id hv (always_wf m hwf v hvis)

end Commonware.Proofs.FixedJournal.R3Pub
