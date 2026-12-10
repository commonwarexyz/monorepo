import Commonware.Proofs.FixedJournalR3RecoverWalk

/-!
# What `repair_to` and `Recovery::open` need does not read the oracle

`R3R.repairLaw_model` and `R3Open.openLaw_model` state their claims where a run stops. Both calls
return or die at a step, so a death between two of their waits leaves the crash states of the
run of some oracle tape (`R3Pub.always_of_tapes`). That needs their premises and their
exceptions at every tape: none of them reads the oracle. `repairLaw_model_always` lifts
`repair_to` to every visited world, `R3Pub.publish_spec` and `R3Pub.init_spec` use these facts.

```text
 lemma                what does not read the oracle
 inv_withTape         the invariant of a paged writer
 wApart_withTape      writers apart from the store's buffers
 storeLive_withTape   the store contract's Live
 copiesOf_withTape    the copies a live store shows
 repTorn_withTape     the exception of the commit of repair_to
 openTorn_withTape    the exception of the finish_clear commit of Recovery::open
 readyM_withTape      the precondition of repair_to
 cpOpened_withTape    what Checkpoint::open leaves for Recovery::open
```
-/

namespace Commonware.Proofs.FixedJournal.R3TornDisk

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.R3Pub
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

variable {n : Nat}

/-- Staging `persist` keeps the target of the next commit and the bytes of the copies. -/
theorem persistS_copies
    (cp : Checkpoint Storage) (ipb b wm : U64) (w : World) :
    tgt (persistS (storeContract n) cp ipb b wm).metadata._0 = tgt cp.metadata._0 ∧
      copiesOf w (persistS (storeContract n) cp ipb b wm).metadata._0 =
        copiesOf w cp.metadata._0 := by
  have hput : ∀ (s : Store) k v, tgt ((storeContract n).putS s k v)._0 = tgt s._0 ∧
      copiesOf w ((storeContract n).putS s k v)._0 = copiesOf w s._0 :=
    fun s k v => ⟨tgt_putS s k v, copiesOf_congr (putS_copy_data s k v)⟩
  have hrem : ∀ (s : Store) k, tgt ((storeContract n).removeS s k)._0 = tgt s._0 ∧
      copiesOf w ((storeContract n).removeS s k)._0 = copiesOf w s._0 := by
    intro s k
    show tgt (removeS s k)._0 = _ ∧ copiesOf w (removeS s k)._0 = _
    simp only [removeS]
    split <;> exact ⟨rfl, rfl⟩
  have hh : tgt (hintS (storeContract n) cp ipb b).metadata._0 = tgt cp.metadata._0 ∧
      copiesOf w (hintS (storeContract n) cp ipb b).metadata._0 = copiesOf w cp.metadata._0 := by
    unfold hintS
    by_cases hm : isMultiple b ipb = true
    · simp only [hm, ite_true]
      split
      · exact hrem _ _
      · exact ⟨rfl, rfl⟩
    · simp only [hm, Bool.false_eq_true, ite_false]
      split
      · exact hput _ _ _
      · exact ⟨rfl, rfl⟩
  unfold persistS wmS
  split
  · obtain ⟨h1, h2⟩ := hput (hintS (storeContract n) cp ipb b).metadata 3 ⟨wm⟩
    exact ⟨h1.trans hh.1, h2.trans hh.2⟩
  · exact hh

/-- Staging `finish_clear` keeps the bytes of the copies: it removes the clear intent and stages
`persist`. -/
theorem finishS_copies
    (cp : Checkpoint Storage) (ipb t : U64) (w : World) :
    copiesOf w (finishS (storeContract n) cp ipb t).metadata._0 = copiesOf w cp.metadata._0 := by
  unfold finishS
  rw [(persistS_copies (n := n) _ _ _ _ w).2]
  show copiesOf w (removeS cp.metadata 2)._0 = _
  simp only [removeS]
  split <;> rfl

end Commonware.Proofs.FixedJournal.R3TornDisk

namespace Commonware.Proofs.FixedJournal.R3MainAlways

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W Commonware.Proofs.FixedJournal.R3R
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model (Backed Holds SyncReady SyncCrc TailAt Knows)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.metadata (Config)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## What does not read the oracle -/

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

/-- A live store handle shows the same copies with every oracle tape. -/
theorem copiesOf_withTape
    {s : Store} (h : (storeContract n).Live s w) {i : Nat} (hi : i < 2) :
    copiesOf (w.withTape τ) s._0 i = copiesOf w s._0 i :=
  ((Metadata.Real.Live.shows h.1).frame (w' := w.withTape τ) (Buf.keeps_of_cells rfl)).copiesOf hi

/-- The exception of a commit reads the two copies of its handle only. -/
theorem tornView_congr {s : Store} {w w' : World}
    (he : ∀ i, i < 2 → copiesOf w' s._0 i = copiesOf w s._0 i) (c : Bytes × Bytes) :
    R3Pub.TornView s w' c ↔ R3Pub.TornView s w c := by
  have ht := tgt_lt_two s._0
  simp only [R3Pub.TornView, oldBytes, he _ ht, he _ (by omega : 1 - tgt s._0 < 2)]

/-- The exception of the commit of `repair_to` does not read the oracle. -/
theorem repTorn_withTape
    [commonware_codec.codec.FixedSize A] {r : Recovery Storage A}
    {ms : U64} (h : (storeContract n).Live r.checkpoint.metadata w) (c : Bytes × Bytes) :
    R3Pub.RepTorn n r ms (w.withTape τ) c ↔ R3Pub.RepTorn n r ms w c :=
  tornView_congr (fun i hi => by
    rw [(R3TornDisk.persistS_copies (n := n) _ _ _ _ (w.withTape τ)).2,
      (R3TornDisk.persistS_copies (n := n) _ _ _ _ w).2]
    exact copiesOf_withTape τ h hi) c

/-- The precondition of `repair_to` does not read the oracle. -/
theorem readyM_withTape
    [commonware_codec.codec.FixedSize A] {r : Recovery Storage A}
    {ms : U64} (h : ReadyM n G lo home r ms w) : ReadyM n G lo home r ms (w.withTape τ) := by
  obtain ⟨H, hr⟩ := h
  have hrest := hr.rest
  refine ⟨H, { hr with
    live := storeLive_withTape τ hr.live hrest.rest.fresh
    rest := ⟨⟨hrest.rest.idle, ⟨hrest.rest.fresh.done, hrest.rest.fresh.pending⟩,
      hrest.rest.links⟩, hrest.wf, hrest.homeIn, hrest.outOf⟩
    writers := fun x hx => ?_
    anchor := fun h1 h2 h3 => ?_
    counts := wApart_withTape τ hr.counts
    store_bufs := (Buf.frame (w' := w.withTape τ) hr.store_bufs (Buf.keeps_of_cells rfl)).1
    store_apart := fun x hx => by
      simp only [Buf.foot_of_cells (w := w) (w' := w.withTape τ) rfl]
      exact hr.store_apart x hx }⟩
  · obtain ⟨hH, g, ht⟩ := hr.writers x hx
    exact ⟨hH, g, ⟨inv_withTape τ ht.att.inv, ht.att.nm_eq, ht.att.ps_eq, ht.att.small,
      ht.att.fits, ht.att.quiet⟩, ht.full, ht.last, ht.dur⟩
  · have ha := hr.anchor h1 h2 h3
    exact ⟨ha.ps0, ha.cap, ha.room, ha.cnt⟩

/-- What `Checkpoint::open` leaves for `Recovery::open` does not read the oracle. -/
theorem cpOpened_withTape
    {cp : Checkpoint Storage} (h : R3Pub.CpOpened n home cp w)
    (hf : w.Fresh) : R3Pub.CpOpened n home cp (w.withTape τ) where
  live := storeLive_withTape τ h.live hf
  home_eq := h.home_eq
  idle := by
    have h' : inflightAt cp.metadata (copiesOf w cp.metadata._0) = none := h.idle
    show inflightAt cp.metadata (copiesOf (w.withTape τ) cp.metadata._0) = none
    unfold inflightAt at h' ⊢
    split at h' <;> simp_all
  settled := h.settled
  room := h.room

/-- The exception of the `finish_clear` commit of `Recovery::open` reads the copies of its
handle only, which a live checkpoint store shows with every oracle tape. -/
theorem openTorn_withTape
    {cfg : R3Pub.JCfg} {cp : Checkpoint Storage}
    (h : (storeContract n).Live cp.metadata w) (c : Bytes × Bytes) :
    R3Pub.OpenTorn n cfg cp (w.withTape τ) c ↔ R3Pub.OpenTorn n cfg cp w c := by
  unfold R3Pub.OpenTorn
  refine exists_congr fun t => and_congr_right fun _ => tornView_congr (fun i hi => ?_) c
  rw [R3TornDisk.finishS_copies, R3TornDisk.finishS_copies]
  exact copiesOf_withTape τ h hi

end tape

/-! ## `repair_to` -/

/--
`Recovery::repair_to`, the generated `Recovery.repair_to.closure_0`: wherever it stops, and
at a death at any point, every crash state reopens the checkpoint store with a durable
watermark at most a position its blobs back, except the torn image of its commit.

Premises: those of `R3R.repairLaw_model`. An item size that is not zero. `ReadyM`, which
requires a start that is not inside the tail blob (`RepairReadyM.aligned`). `Safe` in the
world of the call: the size clause of its reopen premise, each copy shorter than 2^63 bytes,
holds on every crash state of a reachable disk (`opens_iff_of_sizeOk`). No checksum proviso.
Outcomes. Ok or Err: some position is at least the durable watermark of every crash state and
is backed by every crash state, except a crash state that shows a torn image of the commit
that verifies and is chosen at reopen, and every crash state, exempt or not, backs the
retained size (`SafeOr RepTorn` above it), so no backing below the retained size was lost.
Ok: `Safe`, `RepairDone`, and when the open of the tail blob had what it needs at the start
(`OpenTail`), it still has. Panic: never. Crash: the same as Err. Divergence: never. A
death at any point, also between two waits: each crash state of each visited world reopens
the store with a durable watermark at most some position it backs, or shows that torn image
(`RepTorn` of the world of the call), and backs the retained size and every position up to
it that every crash state of the world of the call backed. There the position is chosen for
each crash state, the retained size is common to all.
-/
theorem repairLaw_model_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [commonware_codec.codec.FixedSize A]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) (r : Recovery Storage A)
    (max_size : U64) {w : World} (hr : ReadyM n G lo home r max_size w)
    (hs : R3Pub.Safe n G lo home w) :
    wp (Recovery.repair_to.closure_0 r max_size)
      { ok := fun res w' => (R3Pub.SafeOr n G lo home (R3Pub.RepTorn n r max_size w)
            (repairSize r max_size) w' ∧
            BackedKeptBelow (Backed G lo) (repairSize r max_size) w w') ∧
          ∀ r', res = .Ok r' →
            R3Pub.Safe n G lo home w' ∧ R3Pub.RepairDone n G lo home r max_size r' w' ∧
            (OpenTail G r.partition r.pending
                (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) w →
              OpenTail G r'.partition r'.pending
                (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) w')
        crash := fun w' => R3Pub.SafeOr n G lo home (R3Pub.RepTorn n r max_size w)
            (repairSize r max_size) w' ∧
          BackedKeptBelow (Backed G lo) (repairSize r max_size) w w' } w ∧
    M.Always (Recovery.repair_to.closure_0 r max_size)
      (CrashSafe (fun d =>
        (∃ b : U64, Backed G lo d b ∧
          ((Opens home.partition d ∧ WmLe (R3Pub.dur n home d) b) ∨
            R3Pub.RepTorn n r max_size w (copiesView home.partition d))) ∧
        Backed G lo d (repairSize r max_size) ∧
        ∀ k : U64, RInt.toInt k ≤ RInt.toInt (repairSize r max_size) →
          CrashSafe (fun d' => Backed G lo d' k) w → Backed G lo d k)) w := by
  have hlaw := repairLaw_model (A := A) (n := n) (G := G) (lo := lo) (home := home) hA
  obtain ⟨H, hr'⟩ := id hr
  refine ⟨hlaw r max_size w hr hs, R3Pub.always_of_tapes
    (fun τ => wp_mono (hlaw r max_size _ (readyM_withTape τ hr) hs) (fun _ _ h => h.1) id
      (fun _ h => h) id) ?_ hr'.rest.wf⟩
  rintro τ w' ⟨⟨⟨b, hwm, hbk⟩, hop, hfl⟩, hkb⟩ d hd
  have hT := fun c => (repTorn_withTape τ hr'.live (ms := max_size) c).mp
  refine ⟨⟨b, hbk d hd, ?_⟩, hfl d hd, fun k hk hw => hkb k hk hw d hd⟩
  rcases hop d hd with ho | ho
  · rcases hwm d hd with h1 | h1
    · exact .inl ⟨ho, h1⟩
    · exact .inr (hT _ h1)
  · exact .inr (hT _ ho)

end Commonware.Proofs.FixedJournal.R3MainAlways
