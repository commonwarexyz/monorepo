import Commonware.Proofs.FixedJournalR3PubBusy

/-!
# `Recovery::sync` at the model storage, with its error exit while syncs are in flight

`recovery_sync_order` and `recovery_sync_safe`: ordering claim (a) of `Recovery::sync`
(FixedJournalR3PubSync.lean has the parts). When `sync_pending` returns an error, the requests
of the syncs that `try_join_all` dropped may be in flight while the fields of the recovery drop.
`busy_exit` (FixedJournalR3PubBusy.lean) is the law of those drops from a tame world. This file
shows the world tame there and the buffers of the checkpoint store as the drops need them:

```text
 needed at the error exit         from
 well formed disk                 the error post of sync_pending
 a pending write names a handle   the error post: the request goes through the blob handle of a
   of this run                      writer of the map, which is a handle of this run at the call
                                    (WrOf), and every effect keeps that (liveIds_stable)
 checkpoint buffers valid, apart  kept from the call: sync_pending changes only the drop cells of
   from the writers' drop cells     the writers, which are apart from them (RecSyncReady)
```
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Journal.Model (Rest Backed Holds)
open Commonware.Proofs.PagedInv (PathEnv)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## Handles of this run -/

/-- The blob handle of every writer of the map `p` is a handle of this run. -/
def LiveIds (p : FixedRecovery.Pending Storage) (w : World) : Prop :=
  ∀ i, handleIds p.entries i → (w.disk.handle? i).isSome

/-- Every completion keeps a handle a handle of this run. -/
theorem diskStable_liveIds (p : FixedRecovery.Pending Storage) :
    Glue.DiskStable fun d => ∀ i, handleIds p.entries i → (d.handle? i).isSome := by
  intro d req mark fate inflight choice h i hi
  obtain ⟨f, hf⟩ := Option.isSome_iff_exists.mp (h i hi)
  obtain ⟨f', hf', -⟩ := (d.complete_evolves req mark fate inflight choice).handle hf
  rw [hf']
  rfl

/-- Every effect keeps `LiveIds`: when it returns and when the process dies at it. -/
theorem liveIds_stable (p : FixedRecovery.Pending Storage) :
    World.Stable (fun _ => True) (LiveIds p) := by
  have h := Glue.stable_of_diskStable (diskStable_liveIds p)
  constructor
  · intro e _ w r w' hw hx
    have := h e w hw
    rw [hx] at this
    exact this
  · intro e _ w w' hw hx
    have := h e w hw
    rw [hx] at this
    exact this

section sync

variable [PathEnv]

/-- At the call of `Recovery::sync` every writer of the map holds a handle of this run. -/
theorem liveIds_start
    {r : Recovery Storage A} {k : U64} {w : World}
    (hr : RecSyncReady n G lo home r k w) : LiveIds r.pending w := by
  rintro i ⟨x, hx, rfl⟩
  obtain ⟨D, ⟨g, hinv, -⟩, -⟩ := hr.pend.writers x hx
  rw [hinv.held.plain.handle]
  rfl

omit [PathEnv] in
/-- The world after the error exit of `sync_pending` is tame: its disk is well formed, and every
pending write goes through the blob handle of a writer of the map, a handle of this run. -/
theorem tame_of_busy {p : FixedRecovery.Pending Storage} {w : World}
    (hwf : w.disk.WellFormed)
    (hbusy : ∀ q ∈ w.pending,
      q.req.Inside fun i => handleIds p.entries i ∧ NotIn home.partition w.disk i)
    (hlive : LiveIds p w) : Tame w := by
  refine ⟨hwf, fun q hq id hlog => hlive id ?_⟩
  have hin := hbusy q hq
  revert hin hlog
  cases q.req <;> simp [Request.logs?, Request.Inside]
  rintro rfl h _
  exact h

/--
`Recovery::sync` persists the end as watermark only after every recovered blob is durable.

Premises: `RecSyncReady`, every crash state of the starting world reopens the checkpoint
store, and the class `PathEnv`. The generated `try_join_all` of the sync futures of
`sync_pending` is `syncJoinLaw`. The error exit of `sync_pending`, while a dropped sync is in
flight, is `busy_exit` from a tame world. No checksum proviso. Not covered: a call after
`Recovery::append` left an item in a tip (`RecSyncReady.flushed` excludes it), as in the rebuild
of the offsets of the contiguous variable journal (variable.rs 1399, 2176).
Outcomes. Ok or Err: `RecSyncOrder` holds, so every crash state has CRC-valid pages for
every item below `k`, shows old checkpoint entries, the committed ones, or what a torn image
of the commit that verifies shows, shows entries that are not old only if every crash state
has CRC-valid pages below `bounds.end`, and reopens the store unless it shows the torn image.
Panic: excluded. Crash: `RecSyncOrder` in the world of the crash. Div: not excluded, the
await of the join of the sync futures is a poll loop that the model can run forever
(`syncJoinLaw` is partial).
-/
theorem recovery_sync_order [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (r : Recovery Storage A) {k : U64} {w : World}
    (hr : RecSyncReady n G lo home r k w)
    (hop : CrashSafe (Opens home.partition) w) :
    wp (Recovery.sync.closure_0 r)
      { orderPost (fun w' => RecSyncOrder n G lo home r k w w') with div := True } w := by
  have hquiet : ∀ w₂ w₃, RecSyncOrder n G lo home r k w w₂ →
      QuietStep home (Backed G lo) w₂ w₃ → RecSyncOrder n G lo home r k w w₃ :=
    fun _ _ h h' => h.step h'
  unfold Recovery.sync.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wp_onDrops, Recovery.sync_pending, pure_bind, wp_bind, wp_await]
  refine wp_mono (wp_and_stable (liveIds_stable r.pending) (liveIds_start hr)
      (sync_pending_spec (n := n) r k r.bounds.«end» hr.rest hr.part hr.pend hr.flushed hr.writers
        hr.count)) ?_
    False.elim ?_ id
  · rintro ⟨res, r'⟩ w₁ ⟨⟨hold₁, hk₁, hres, ⟨p', hp', hheld₁, hin₁⟩, hcells₁⟩, hlive₁⟩
    dsimp only at hp'
    subst hp'
    cases res with
    | Err e =>
      obtain ⟨hbusy, hwf⟩ := hres
      have hkeep : Buf.Keeps (Buf.foot w ((storeContract n).handles r.checkpoint.metadata))
          w w₁ :=
        ⟨hcells₁.1, fun c hc => hcells₁.2 c (Buf.foot_lt hr.bufs c hc) fun hm => hr.apart c hm hc⟩
      have hfoot₁ := Buf.foot_keeps hr.bufs hkeep
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      exact busy_exit { r with pending := p' } _ true true true true true
        (fun w' => RecSyncOrder n G lo home r k w w') hquiet (tame_of_busy hwf hbusy hlive₁)
        (CommitOrder.of_old hop hk₁ hold₁) (fun _ => hheld₁)
        (fun _ => ⟨hr.live.1.valid.two, (Buf.frame hr.bufs hkeep).1, fun _ c hc hm => by
          have hm' : c ∈ Buf.foot w₁ ((storeContract n).handles r.checkpoint.metadata) := hm
          rw [hfoot₁] at hm'
          exact hr.apart c (hin₁ c hc) hm'⟩) _ (fun _ h => h) (fun _ h => h)
    | Ok u =>
      cases u
      obtain ⟨hkept₁, hrest₁, hback₁⟩ := hres
      have hkeep : Buf.Keeps (Buf.foot w ((storeContract n).handles r.checkpoint.metadata))
          w w₁ :=
        ⟨hcells₁.1, fun c hc => hcells₁.2 c (Buf.foot_lt hr.bufs c hc) fun hm => hr.apart c hm hc⟩
      have hlive₁ : (storeContract n).Live r.checkpoint.metadata w₁ :=
        (hkept₁.liveRest hr.live hr.home_eq hr.rest.rest hrest₁.rest hkeep).1
      have hpf := Journal.Model.persist_frame r.checkpoint r.cfg.items_per_blob.val
        r.bounds.start r.bounds.«end» hr.bufs hkeep
      have hfoot₁ := Buf.foot_keeps hr.bufs hkeep
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.num.nonzero.NonZero.get, persist_call', wp_bind, wp_withDrops, wp_await]
      have hopens := opens_persist (n := n) r.checkpoint r.cfg.items_per_blob.val r.bounds.start
        r.bounds.«end» hlive₁ hr.room hr.fits hr.home_eq (hkept₁.2.copies_opens hop)
      have hps := home_staged (staged_persistS (storeContract n) r.checkpoint
        r.cfg.items_per_blob.val r.bounds.start r.bounds.«end»)
        ((storeContract n).valid_of_live _ _ hlive₁) hr.home_eq
      refine wp_mono (wp_and (wp_and (persist_both_safe (lo := lo) hr.part r.checkpoint
        r.cfg.items_per_blob.val r.bounds.start r.bounds.«end» hlive₁ hr.home_eq hr.room
        hr.fits hrest₁) hopens) (persist_cells r.checkpoint r.cfg.items_per_blob.val
        r.bounds.start r.bounds.«end» hlive₁ hr.room hr.fits (Buf.frame hr.bufs hkeep).1)) ?_
        (fun h => h.1.1.1.1.elim) ?_ (fun h => h.1.1.1.1.elim)
      · rintro r₃ w₃ ⟨⟨⟨⟨hcommit, hframe⟩, hrest₃⟩, hop₃⟩, hcells₃⟩
        cases r₃ with
        | Ok cp' =>
          simp only [Post.bind_ok, pure_bind, wp_pure]
          refine CommitOrder.of_commit hkept₁.2 hk₁ hback₁ ((OldOrNew.of_new ?_).orBad _) hframe
            fun d hd => .inl (hop₃ d hd)
          have hnew := hcommit.2.2.2.2.2
          rw [durableOf_home hr.home_eq] at hnew
          exact hnew
        | Err e =>
          have hcommit' :=
            (oldOrNewOr_home hr.home_eq hps hcommit).mono fun _ h => (tornView_frame hpf.1 hpf.2).mp h
          simp only [Post.bind_ok, pure_bind,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
          exact rec_exit { r with pending := p' } _ true true false true true
            (fun w' => RecSyncOrder n G lo home r k w w') hquiet hrest₃
            (CommitOrder.of_commit hkept₁.2 hk₁ hback₁ hcommit' hframe
              fun d hd => opensOr_tornView (hop₃ d hd) hps hpf.1 hpf.2)
            (fun _ => (hheld₁.keep hcells₃ fun c hc hm => by
              rw [hfoot₁] at hm; exact hr.apart c (hin₁ c hc) hm).1) (by intro h; cases h) _
            (fun _ h => h) (fun _ h => h)
      · rintro w₃ ⟨⟨⟨⟨hcommit, hframe⟩, -⟩, hop₃⟩, -⟩
        have hcommit' :=
          (oldOrNewOr_home hr.home_eq hps hcommit).mono fun _ h => (tornView_frame hpf.1 hpf.2).mp h
        exact CommitOrder.of_commit hkept₁.2 hk₁ hback₁ hcommit' hframe
          fun d hd => opensOr_tornView (hop₃ d hd) hps hpf.1 hpf.2
  · rintro w₁ ⟨⟨hold₁, hk₁⟩, -⟩
    exact CommitOrder.of_old hop hk₁ hold₁

/--
`Recovery::sync` keeps the checkpoint a safe under-estimate of the bytes on disk.

Premises: `RecSyncReady`, every crash state of the starting world shows a durable watermark
of at most `k` and reopens the checkpoint store, and the class `PathEnv`. Not covered: a call
after `Recovery::append` left an item in a tip (as `recovery_sync_order`).
Outcomes. Ok or Err: some position is at least the durable watermark of every crash state
and every item below it lies in CRC-valid pages of its blob in every crash state, and every
crash state reopens the store, except a crash state that shows a torn image of the commit
that verifies, and every crash state, exempt or not, backs `k` (`SafeOr` above `k`). Panic:
excluded. Crash: the same in the world of the crash. Div: not excluded (`syncJoinLaw` is
partial).
-/
theorem recovery_sync_safe [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (r : Recovery Storage A) {k : U64} {w : World}
    (hr : RecSyncReady n G lo home r k w)
    (hwm : CrashSafe (fun d => WmLe (dur n home d) k) w)
    (hop : CrashSafe (Opens home.partition) w) :
    wp (Recovery.sync.closure_0 r)
      { orderPost (fun w' => SafeOr n G lo home (TornView (recSyncStore n r) w) k w')
        with div := True } w :=
  wp_mono (recovery_sync_order r hr hop)
    (fun _ _ h => CommitOrder.safe hwm (wmOf_persisted _ _ _ _) h) id
    (fun _ h => CommitOrder.safe hwm (wmOf_persisted _ _ _ _) h) id

end sync

end Commonware.Proofs.FixedJournal.R3Pub
