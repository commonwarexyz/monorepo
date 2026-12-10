import Commonware.Proofs.JournalFields
import Commonware.Proofs.FixedJournalR3PubModel
import Commonware.Proofs.FixedJournalR3Live
import Commonware.Proofs.FixedJournalR3RebootStore
import Commonware.Proofs.FixedJournalR3RebootRecover
import Commonware.Proofs.FixedJournalR3LiveAlways
import Commonware.Proofs.FixedJournalR3RecoverWalk

/-!
# The fixed journal at the model storage: what the generated code keeps

In every crash state of every world the fixed journal stops in, the checkpoint store reopens
and the durable checkpoint never claims an item whose bytes are not on disk in pages that pass
the CRC check, except a crash state that shows a checkpoint copy that verifies only by a
checksum collision or a stopped reset of a copy (both named in each statement).

Every theorem is about a generated function (`storage/src/journal/contiguous/fixed.rs`)
at the model storage `Storage`, with the generated checkpoint store `storeContract n`.

```text
 JCrash n G lo home T d   crash predicate on disk d: the checkpoint store reopens and some
                          p >= the durable watermark has every item below p in CRC-valid
                          pages of the blobs (LawsW.Backed) or a recorded clear bounds the
                          watermark, or the two checkpoint copies of d satisfy T (the
                          exceptions of the statement): then nothing is claimed of d
 JCrashAbove .. T p d     d backs the floor p, exempt or not, and meets JCrash
 JSafeOr n G lo home T p w  every crash state of w backs one position b and the floor p,
                          exempt or not, and meets JCrash with b as its position or a
                          recorded clear, or its copies satisfy T
 floor                    a position every crash state backed before the step: k for sync,
                          the durable watermark of the rebooted disk for recovery (floorOf),
                          the retained size for repair_to and publish
 RebootWith Bk n part d   reboot predicate: the store part StoreD (copies fit, room for n
                          commits, well formed, keys 1 2 3) and the journal part JournalD
                          (ClearWm, and SafeW or a recorded clear) for the backing Bk
 SyncReady G lo home j k  live invariant: world at rest, usable store with room, the blob
                          set holds bounds.end in its tail blob and knows k durable. The
                          statements also ask that every crash state of the starting world
                          reopens the store (Opens), which every outcome gives back
 TornView s w c           copies c: the target copy is a torn image of the commit of handle
                          s that verifies, the other copy the one s keeps in w
 StopView part w c        copies c: a copy cut by a stopped reset of a crash state of w
 InitTorn n home ctx      StopView, or a torn image that verifies of the finish_clear
   cfg w                  commit of Recovery::open (OpenTorn) or of the commit of
                          repair_to (RepTorn), on the checkpoint and the recovery that
                          this run of init from w returns
```

Theorems. No panic in every row. No divergence in every row but `journal_recovery`, which
is partial where `Writable::recover` is: the await of its join of sync handles may poll forever.

```text
 theorem              code (fixed.rs)        Ok                   Err          crash
 journal_recovery     Inner::init 1024       JSafeOr InitTorn     JSafeOr      JSafeOr
                      Checkpoint::open,      above floorOf,       InitTorn     InitTorn
                      Recovery::open (both   Safe, Recovered:
                      paths), publish,       end >= loaded wm,
                      repair_to              items below end on
                                             disk, clear done
 sync_model           Inner::sync 1269       SyncOrderT, SyncDone SyncOrderT   SyncOrderT
 sync_safe_model      Inner::sync awaited    SafeOr TornView k    SafeOr       SafeOr
 journal_commit       Inner::commit 1257     Model.Safe, next     Model.Safe   Model.Safe
                                             SyncReady at end
 journal_commit_      Inner::commit 1257     another store of     nothing      nothing
 others                                      home apart from the
                                             blobs stays live
 recovery_sync_safe   Recovery::sync 862     SafeOr TornView      SafeOr       SafeOr
 (R3PubSync)
 publish_spec         Recovery::publish 955  PubKept, Published   PubKept      PubKept
 (R3PubModel)
 staged_commit_reboot Checkpoint::sync,      Reboot               Reboot or    Reboot or
 stage_clear_reboot   stage_clear, persist,                       Torn         Torn in
 persist_reboot       finish_clear                                             every
 finish_clear_reboot  (checkpoint.rs 86-161)                                   visited
 (R3RebootStore)                                                               world
 rebootWith_of_invD   pure: JCrash with StoreD and ClearWm gives the reboot predicate
```

The crash column of `sync_model`, `sync_safe_model`, `journal_commit`, the four commits and
`journal_recovery` holds in every world the run passes through, also a run that never returns
(`wpv`): `SyncD`, `JCrashAbove` up to `TornView` above `k`, a store that reopens with a durable
watermark of at most `k` and `k` backed, `Reboot` or `Torn`, and for recovery `JCrashAbove` up
to `InitTorn` above the floor (`journal_recovery_always`). Every visited world of a run from a
well formed disk has a well formed disk (`always_wellFormed`). `R3MainAlways` lifts
`R3R.repairLaw_model` and `Journal.Model.sync_safe` to a death at any point by the runs of every
oracle tape (`crashSafe_of_tapes`).

`Inner::start_sync` (fixed.rs 1240) is not proved: only the await of a handle that is ready
(`R3Live.ready_handle_await_model`). It overlaps a store commit with a pending blob sync, and
the store contract speaks about idle worlds only.

Assumptions: none. The join of the sync futures of `sync_pending` (fixed.rs 856) is a theorem
(`syncJoinLaw`, FixedJournalR3PubJoinPoll.lean).

`Supervisor::child` is the runtime model, not a premise: its two calls return the handle itself
(`R3Pub.child_meta`, `R3Pub.child_blobs`, from `Runtime.Storage.child`).

`Writable::recover` (blobs.rs 220) with the error exit of `publish` (fixed.rs 955) is walked on
the generated code by `R3Pub.recoverThen_wpv`, which `publish_spec` and `init_spec` use. Its
`wp` part is the law `RecoverLaw` (`R3Pub.recoverLaw_of_debug`).

The frame of `Metadata::init` is not assumed: `Metadata.Real.initFrame_store` proves it for a
blob partition other than the partition of the store. The names `{p}-blobs` and
`{p}-metadata` (blobs.rs 172, checkpoint.rs 57) differ: `R3Open.partNames_holds` computes both
`format!` texts.

The commits are not assumed: the store part of `Reboot` after each commit is
`Metadata.Real.storeClosed_commit` and `storeClosed_commit_always`, at the generated
`Checkpoint::sync`.

`Recovery::open` and `repair_to` are not assumed: `R3Open.openLaw_model` walks the generated
code of both paths of the open (the recovery path and the completion of a staged clear) and
`R3R.repairLaw_model` the repair, with the paged writer footprints `PagedLocal.pagedLocal`.
What the open needs is stated on the bytes of the disk recovery starts from and on the cells
the caller created (`R3Open.OpenBytes`): a reboot has no cell, so the id counter of the page
cache comes from the caller (`R3Open.openBytes_reboot`), and `journal_recovery` starts from
`rebootCells`. `[PathEnv]` is an empty class.

Restrictions. The backing `LawsW.Backed G lo` counts blob bytes from the first item of blob
`lo`, so every statement here holds only for a journal whose start is blob aligned
(`R3Reboot.backed_midblob` shows it fails at a mid-blob start). The same restriction appears
in `R3Open.OpenBytes`: a watermark of zero or at least the first item of blob `lo`, a
blob-aligned boundary, and a clear target that is blob aligned and at most that item.
`Model.Holds` speaks about the tail blob only and asks that no sync of a predecessor blob is
pending. Every statement starts
in a world at rest (nothing pending). `Inner::commit` and `Inner::sync` are stated at
`storeContract 0`, which agrees with `storeContract n` on every field they use.

Back to the reboot predicate. `journal_recovery` ends in `JCrashAbove`. The reboot predicate of
the next recovery also needs the store part `StoreD` and `ClearWm` in every crash state. The
commits keep `StoreD` (`staged_commit_reboot`) and so does `Checkpoint::open` up to a stopped
reset (`Metadata.Real.storeClosed_open`, in every visited world `storeClosed_open_always`).
The walks of `Recovery::open` and of `repair_to` do not carry `StoreD` and do not expose
`ClearWm` yet. `rebootWith_of_invD` closes the loop from those parts.
-/

namespace Commonware.Proofs.FixedJournal.R3Main

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub
open Commonware.Proofs.FixedJournal.R3Reboot (StoreD ClearWm RebootWith JournalD SafeW
  viewStable_backed reboot_openable start_of_reboot rebootCells fresh_rebootCells)
open Commonware.Proofs.Journal.Model (Rest Backed Holds SyncReady SyncDone syncEntries)
open Commonware.Proofs.PagedInv (PathEnv)
open Commonware.Proofs.FixedJournal.R3Always (syncStore SyncD StopD sync_always commit_always)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## The crash predicate and the reboot predicate -/

/--
The crash predicate of the journal on disk `d`, up to the exceptions `T`: the checkpoint
store reopens, and some position at least the durable watermark has the bytes of every item
below it in pages of the blobs that pass the CRC check, or the checkpoint records a clear with
the watermark at most its target. Or the two checkpoint copies of `d` itself satisfy `T`.
-/
abbrev JCrash
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (T : Bytes × Bytes → Prop)
    (d : Disk) : Prop :=
  InvDOr n G lo home T d

/--
The crash predicate of the journal on disk `d` above the floor `p`: `d` backs `p`, exempt or
not, and meets `JCrash` up to `T`. The per-disk form of `JSafeOr`: at a death between two
waits each crash state comes from a run of its own, so its own position stands for the one
position of `JSafeOr`, and the floor, named from the world before the step, is common.
-/
abbrev JCrashAbove
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (T : Bytes × Bytes → Prop) (p : U64) (d : Disk) : Prop :=
  Backed G lo d p ∧ JCrash n G lo home T d

/-- The checkpoint is a safe under-estimate up to `T`: every crash state meets `JCrash` above
the floor. -/
theorem SafeOr.jCrash
    {T : Bytes × Bytes → Prop} {p : U64} {w : World}
    (h : SafeOr n G lo home T p w) : CrashSafe (JCrashAbove n G lo home T p) w := by
  obtain ⟨⟨b, hwm, hbk⟩, hop, hp⟩ := h
  intro d hd
  refine ⟨hp d hd, ?_⟩
  rcases hop d hd with ho | ho
  · rcases hwm d hd with h1 | h1
    · exact .inl ⟨ho, .inl ⟨b, h1, hbk d hd⟩⟩
    · exact .inr h1
  · exact .inr ho

/-- `JSafeOr` gives `JCrashAbove` in every crash state. -/
theorem JSafeOr.jCrash
    {T : Bytes × Bytes → Prop} {p : U64} {w : World}
    (h : JSafeOr n G lo home T p w) : CrashSafe (JCrashAbove n G lo home T p) w :=
  fun d hd => ⟨h.2 d hd, h.invDOr d hd⟩

/--
The crash predicate, the store part and a recorded clear that bounds the watermark give the
reboot predicate with the blob-aligned backing: what the next recovery starts from.
-/
theorem rebootWith_of_invD
    {d : Disk} (hs : StoreD n home.partition d)
    (hc : ClearWm (durableOf home.partition d)) (hi : InvD n G lo home d) :
    RebootWith (Backed G lo) n home.partition d := by
  refine ⟨hs, hc, ?_⟩
  rcases hi.2 with ⟨b, hwm, hbk⟩ | ⟨t, ht, -⟩
  · exact .inl ⟨b, hwm, hbk⟩
  · exact .inr ⟨t, ht⟩

/-- A reboot of a well formed disk is at rest for every journal, with any cells. -/
theorem rest_reboot {d : Disk} (hwf : d.WellFormed) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem) :
    Rest home (rebootCells d tape cs) :=
  ⟨⟨rfl, fresh_rebootCells d tape cs, hwf.reboot.links⟩, hwf.reboot, fun _ h => h.elim⟩

/-! ## `Inner::sync` without a checksum proviso -/

/-- Ordering claim (a) of `Inner::sync` between the world `w` of the call and a world `w'` it
stops in, up to a torn image of its commit that verifies. -/
abbrev SyncOrderT
    (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage A) (k : U64)
    (w w' : World) : Prop :=
  CommitOrder 0 G lo home (syncEntries j) j.bounds.«end» k (TornView (syncStore j) w) w w'

/-- The postcondition of `Inner::sync`: `SyncOrderT` wherever the call stops, `SyncDone` after
Ok. No panic, no divergence. -/
def syncPostT
    (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage A) (k : U64)
    (w : World) : Post (core.result.Result (Inner Storage A) JError) where
  ok r w' := SyncOrderT G lo home j k w w' ∧ ∀ j', r = .Ok j' → SyncDone G lo home j j' w'
  crash w' := SyncOrderT G lo home j k w w'

/-- The outcomes of `sync_model`, without the statement about every visited world. -/
theorem sync_model_wp
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hop : CrashSafe (Opens home.partition) w) :
    wp (Inner.sync.closure_0 j) (syncPostT G lo home j k w) w := by
  have hquiet : ∀ w₂ w₃, SyncOrderT G lo home j k w w₂ →
      QuietStep home (Backed G lo) w₂ w₃ → SyncOrderT G lo home j k w w₃ :=
    fun _ _ h h' => h.step h'
  have hexit : ∀ (e : JError) (w' : World), SyncOrderT G lo home j k w w' →
      SyncOrderT G lo home j k w w' ∧ ∀ j', (core.result.Result.Err e :
        core.result.Result (Inner Storage A) JError) = .Ok j' → SyncDone G lo home j j' w' :=
    fun _ _ h => ⟨h, fun _ hj => nomatch hj⟩
  have h2 : j.checkpoint.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, wp_withDrops, M.onDrop_pure_bind,
    wp_onDrop, wp_withDrop, Journal.Model.start_sync_call, pure_bind, wp_bind, wp_await]
  refine wp_mono (Journal.Model.start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest
    hr.holds j.checkpoint.metadata hr.apart) ?_ False.elim ?_ False.elim
  · rintro r w₁ ⟨hk₁, hres⟩
    cases r with
    | Err e =>
      obtain ⟨hold₁, hrest₁, hbuf₁⟩ := hres
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      exact Journal.Model.exit_drops _ _ _ false true (fun w' => SyncOrderT G lo home j k w w')
        hquiet hrest₁ (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩)
        (CommitOrder.of_old hop hk₁ hold₁) _ (hexit _) (fun _ h => h)
    | Ok x =>
      obtain ⟨blobs', hd⟩ := x
      have hdq := hres.drop
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrop,
        wp_withDrops]
      refine wp_mono (Journal.Model.await_spec hres) ?_ False.elim ?_ False.elim
      · rintro r₂ w₂ ⟨hkept₂, hkeep₂, hrest₂, hk₂, hback, hholds, hwh₂, hap₂⟩
        cases r₂ with
        | Err e =>
          simp only [Post.bind_ok, pure_bind, hdq,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            commonware_storage.journal.Error.From_commonware_runtime_Error.from]
          exact Journal.Model.exit_drops _ _ _ true true (fun w' => SyncOrderT G lo home j k w w')
            hquiet hrest₂ (fun _ => hwh₂)
            (fun _ => ⟨h2, Real.bufs_left hap₂.bufs, fun _ => hap₂.out⟩)
            (CommitOrder.of_old hop hk₂ hkept₂.2) _ (hexit _) (fun _ h => h)
        | Ok u =>
          cases u
          have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
            (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
          have hpf := Journal.Model.persist_frame j.checkpoint j.perBlob j.bounds.start
            j.bounds.«end» (bufs_left hr.apart.bufs) hkeep₂
          have hback₂ := hback rfl
          have hfit := FixedJournal.Real.fits_persist_la hlive₂ hr.keys j.perBlob
            j.bounds.start j.bounds.«end»
          have hkeep := persist_holds (n := 0) hr.part j.checkpoint j.perBlob
            j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂ (hholds rfl) hap₂
          simp only [Post.bind_ok, pure_bind, hdq, mark_durable_eq,
            core.num.nonzero.NonZero.get, persist_call, wp_bind, wp_withDrop, wp_withDrops,
            wp_await]
          have hopens := opens_persist (n := 0) j.checkpoint j.perBlob j.bounds.start
            j.bounds.«end» hlive₂ hr.room hfit hr.home (hkept₂.2.copies_opens hop)
          have hps := home_staged (n := 0) (staged_persistS (storeContract 0) j.checkpoint
            j.perBlob j.bounds.start j.bounds.«end»)
            ((storeContract 0).valid_of_live _ _ hlive₂) hr.home
          refine wp_mono (Journal.wp_and (Journal.wp_and (persist_both_safe (n := 0) (lo := lo)
            hr.part j.checkpoint j.perBlob j.bounds.start j.bounds.«end» hlive₂ hr.home
            hr.room hfit hrest₂) hkeep) hopens) ?_ (fun h => h.1.1.1.1.elim) ?_
            (fun h => h.1.1.1.1.elim)
          · rintro r₃ w₃ ⟨⟨⟨⟨hcommit, hframe⟩, hrest₃⟩, hholds₃, hap₃⟩, hop₃⟩
            have hop₃' : CrashSafe (fun d => Opens home.partition d ∨
                TornView (syncStore j) w (copiesView home.partition d)) w₃ := by
              cases r₃ with
              | Ok _ => exact fun d hd => .inl (hop₃ d hd)
              | Err _ => exact fun d hd => opensOr_tornView (hop₃ d hd) hps hpf.1 hpf.2
            have hafter : OldOrNewOr (dur 0 home) w₂ w₃ (syncEntries j)
                (fun d => TornView (syncStore j) w (copiesView home.partition d)) →
                SyncOrderT G lo home j k w w₃ := fun h =>
              CommitOrder.of_commit hkept₂.2 hk₂ hback₂ h hframe hop₃'
            cases r₃ with
            | Ok cp' =>
              have hnew : CrashSafe (fun d => (storeContract 0).durable home d =
                  syncEntries j) w₃ := by
                have hnew := hcommit.2.2.2.2.2
                rw [durableOf_home hr.home] at hnew
                exact hnew
              simp only [Post.bind_ok, pure_bind, wp_pure]
              refine ⟨hafter ((OldOrNew.of_new hnew).orBad _), fun j' hj => ?_⟩
              cases hj
              exact ⟨rfl, hrest₃, hcommit.1, hcommit.2.2.1.trans hr.home, hcommit.2.1,
                hcommit.2.2.2.2.1, hholds₃, hnew, hframe _ hback₂, hap₃ cp' rfl, hop₃, rfl,
                hcommit.2.2.2.1⟩
            | Err e =>
              simp only [Post.bind_ok, pure_bind,
                core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
              have hc :=
                (oldOrNewOr_home hr.home hps hcommit).mono fun _ h => (tornView_frame hpf.1 hpf.2).mp h
              exact Journal.Model.exit_drops _ _ _ _ _ (fun w' => SyncOrderT G lo home j k w w')
                hquiet hrest₃ (fun _ => hholds₃.held) (by intro h; cases h) (hafter hc) _
                (hexit _) (fun _ h => h)
          · rintro w₃ ⟨⟨⟨⟨hcommit, hframe⟩, -⟩, -⟩, hop₃⟩
            have hc :=
              (oldOrNewOr_home hr.home hps hcommit).mono fun _ h => (tornView_frame hpf.1 hpf.2).mp h
            exact CommitOrder.of_commit hkept₂.2 hk₂ hback₂ hc hframe
              fun d hd => opensOr_tornView (hop₃ d hd) hps hpf.1 hpf.2
      · rintro w₂ ⟨hold₂, hk₂⟩
        exact CommitOrder.of_old hop hk₂ hold₂
  · rintro w₁ ⟨hold₁, hk₁⟩
    exact CommitOrder.of_old hop hk₁ hold₁

/--
From a world at rest, `Inner::sync` persists the end as watermark only after the blob sync it
describes completed, also in every world the run passes through. There is no checksum premise:
the one exception is a crash state whose target checkpoint copy is a torn image of the commit
that passes the CRC, is neither copy and is chosen at reopen (it wins the version race or does
not decode), with the other copy as the store kept it (`TornView` of its own copies). It still
backs `k`. A reopen of it may fail with `Error::Corruption`,
panic, or load entries no commit wrote with any watermark, so there the watermark and the
reopen are not claimed (`R3TornDisk.worst_disks_fail`: no other disk is exempt).

Premises: `SyncReady` (a world at rest, a usable checkpoint store with room, a blob set that
holds `bounds.end` in its tail blob and knows `k` durable), every crash state of the starting
world reopens the checkpoint store, and the class `PathEnv` (no field). The size clause of
the reopen premise, each copy shorter than 2^63 bytes, holds on every crash state of a
reachable disk (`opens_iff_of_sizeOk`).
Outcomes. Ok j': `SyncOrderT` and `SyncDone`: every crash state shows the committed entries
and backs `bounds.end`, the world is at rest, the store is usable. Err: `SyncOrderT`: every
crash state backs `k` and shows old entries, the committed ones, or a torn image of the commit
that verifies, entries that are not old only if every crash state backs `bounds.end`, and
reopens the store unless it shows that torn image. Panic: never. Crash: `SyncOrderT`, and in
every world the run passes through, also when it never returns, every crash state backs `k`
and shows entries a crash state of the call showed, or backs `bounds.end` and shows the
committed entries or that torn image, and reopens the store unless it shows that torn image
(`SyncD`). Divergence: never.
-/
theorem sync_model
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hop : CrashSafe (Opens home.partition) w) :
    wpv (SafeAt (SyncD G lo home j k w)) (Inner.sync.closure_0 j) (syncPostT G lo home j k w)
      w :=
  wpv_of_wp (sync_model_wp j k hr hop) (sync_always j k hr hop)

/-- `SyncD` gives the journal crash predicate above the floor `k` up to the torn image of the
commit, when every durable watermark of the world of the call was at most `k`. -/
theorem syncD_jCrash
    {j : Inner Storage A} {k : U64} {w : World}
    (hwm : CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) k) w) {d : Disk}
    (h : SyncD G lo home j k w d) : JCrashAbove 0 G lo home (TornView (syncStore j) w) k d := by
  refine ⟨h.1, ?_⟩
  obtain ⟨hk, ho, hop | ht⟩ := h
  rotate_left
  · exact .inr ht
  rcases ho with ⟨d₀, hd₀, he⟩ | ⟨he, hn | ht⟩
  · refine .inl ⟨hop, .inl ⟨k, ?_, hk⟩⟩
    show Journal.WmLe (dur 0 home d) k
    rw [he]
    exact hwm d₀ hd₀
  · refine .inl ⟨hop, .inl ⟨j.bounds.«end», ?_, he⟩⟩
    show Journal.WmLe (dur 0 home d) j.bounds.«end»
    rw [hn]
    intro x hx
    simp only [syncEntries, wmOf_persisted, Option.some.injEq] at hx
    subst hx
    exact Int.le_refl _
  · exact .inr ht

/--
From a world at rest with a single tail blob and a blob-aligned start, the awaited
`Inner::sync` keeps the journal crash predicate in every crash state wherever it stops, also
in every world the run passes through, and every crash state keeps the items below `k`, the
position the journal knew durable before the call. There is no checksum premise: the one
exception is a crash state whose target checkpoint copy is a torn image of the commit that
passes the CRC, is neither copy and is chosen at reopen (it wins the version race or does not
decode), with the other copy as the store kept it (`TornView` of its own copies). It still
backs `k` and the position of `SafeOr`. A reopen of it may fail with `Error::Corruption`,
panic, or load entries no commit wrote with any watermark, so there the watermark and the
reopen are not claimed (`R3TornDisk.worst_disks_fail`: no other disk is exempt).

Premises: `SyncReady`, and every crash state of the starting world shows a durable watermark
of at most `k` and reopens the checkpoint store. The size clause of the reopen premise, each
copy shorter than 2^63 bytes, holds on every crash state of a reachable disk
(`opens_iff_of_sizeOk`).
Outcomes. Ok or Err: every crash state reopens the checkpoint store, and some position is at
least the durable watermark of every crash state and is backed by every crash state, except a
crash state that shows a torn image of the commit that verifies, and every crash state,
exempt or not, backs `k` (`SafeOr` above `k`). Panic: never. Crash: the same, and in every
world the run passes through, also when it never returns, every crash state backs `k` and
meets `JCrash` up to that torn image (`JCrashAbove`). Divergence: never.
-/
theorem sync_safe_model
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w)
    (hwm : CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) k) w)
    (hop : CrashSafe (Opens home.partition) w) :
    wpv (SafeAt (JCrashAbove 0 G lo home (TornView (syncStore j) w) k))
      (do let fut ← Inner.sync j; Future.await fut)
      { ok := fun _ w' => SafeOr 0 G lo home (TornView (syncStore j) w) k w',
        crash := fun w' => SafeOr 0 G lo home (TornView (syncStore j) w) k w' } w := by
  rw [Journal.Model.sync_call, pure_bind]
  have h := sync_model j k hr hop
  refine ⟨?_, h.2.mono fun _ hv => hv.mono fun _ hd => syncD_jCrash hwm hd⟩
  rw [wp_await]
  exact wp_mono h.1 (fun _ _ h => h.1.safe hwm (wmOf_persisted _ _ _ _)) id
    (fun _ h => h.safe hwm (wmOf_persisted _ _ _ _)) id

/-! ## `Inner::commit` -/

section commit

variable [PathEnv]

/--
From a world at rest with a single tail blob and a blob-aligned start, the awaited
`Inner::commit` keeps the journal crash predicate wherever it stops, and on Ok hands to the
next operation a journal that is ready for it.

Premises: `SyncReady` for `k`, `k` at most `bounds.end`, and every crash state of the starting
world shows a durable watermark of at most `k` and reopens the checkpoint store. The size
clause of the reopen premise, each copy shorter than 2^63 bytes, holds on every crash state of
a reachable disk (`opens_iff_of_sizeOk`). Outcomes. Ok
j': the checkpoint is a safe under-estimate and the store reopens in every crash state
(`Model.Safe`), `j'` is `SyncReady` for `bounds.end`, and every durable watermark is at most
`bounds.end`. Err: `Model.Safe`. Panic: never. Crash: `Model.Safe`, and in every world the
run passes through, also when it never returns, every crash state reopens the store, shows a
durable watermark of at most `k` and backs `k`. Divergence: never. `Inner::commit` commits
no checkpoint, so no torn image arises. Every other checkpoint store of `home` whose buffers lie
apart from the blob set stays usable on Ok (`journal_commit_others`).
-/
theorem journal_commit
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hle : RInt.toInt k ≤ RInt.toInt j.bounds.«end»)
    (hwm : CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) k) w)
    (hop : CrashSafe (Opens home.partition) w) :
    wpv (SafeAt fun d => Opens home.partition d ∧
        Journal.WmLe ((storeContract 0).durable home d) k ∧ Backed G lo d k)
      (do let fut ← Inner.commit j; Future.await fut)
      { ok := fun r w' => Journal.Model.Safe G lo home w' ∧ ∀ j', r = .Ok j' →
          SyncReady G lo home j' j.bounds.«end» w' ∧
          CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) j.bounds.«end») w'
        crash := fun w' => Journal.Model.Safe G lo home w' } w := by
  rw [R3Live.commit_call, pure_bind]
  refine ⟨?_, (commit_always j k hr.rest hr.part hr.holds hr.apart
    hr.live.1.valid.two).mono fun _ hv => hv.mono fun d hd => ⟨?_, ?_, hd.2⟩⟩
  rotate_left
  · obtain ⟨⟨d₀, hd₀, he⟩, -⟩ := hd
    exact (opens_copies he).mpr (hop d₀ hd₀)
  · obtain ⟨⟨d₀, hd₀, he⟩, -⟩ := hd
    have hdur : (storeContract 0).durable home d = (storeContract 0).durable home d₀ :=
      durableOf_copies he
    rw [hdur]
    exact hwm d₀ hd₀
  rw [wp_await]
  refine wp_mono (R3Live.commit_model j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two) ?_
    id
    (fun _ h => R3Live.commitPost_safe hwm hop h.1 h.2) False.elim
  intro r w' h
  refine ⟨R3Live.commitPost_safe hwm hop h.1 h.2.1, fun j' hj => ?_⟩
  subst hj
  exact ⟨R3Live.commit_ready hr h, R3Live.commit_wm hwm hle h⟩

/--
From a world at rest, the awaited `Inner::commit` keeps usable every other checkpoint store of
`home` whose buffers lie apart from the blob set of the journal: the commit writes the cells of
the blob set only.

Premises: those of `journal_commit` (`SyncReady`), and a store `s` that is live in the world of
the call, opened with `home`, with buffers valid with the tip of the tail and reaching no count
cell and no cell of the tip or the pages of the blob set (`Model.Apart s j.blobs w`).
Outcomes. Ok: `s` is live and its two copy buffers show the bytes they showed at the call
(`HomeKept.liveRest`: the objects of the partition of `home`, the stored replies, old crash
copies and the cells of the buffers of `s` are kept). Err: nothing claimed of `s`. Panic:
never. Crash: nothing claimed of `s` (`journal_commit` states the crash states). Divergence:
never.

The only store of `home` that Rust code can hold next to the journal is the journal's own
checkpoint: `Inner` owns it, and a second open of its copies replies `BlobAlreadyOpen` while
its handles live. `SyncReady` carries `Apart` for it (`hr.apart`).
-/
theorem journal_commit_others
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (s : Store) (hls : (storeContract 0).Live s w)
    (hhs : ((storeContract 0).abs s).home = home)
    (haps : Commonware.Proofs.Journal.Model.Apart s j.blobs w) :
    wp (do let fut ← Inner.commit j; Future.await fut)
      { ok := fun r w' => ∀ j', r = .Ok j' → (storeContract 0).Live s w' ∧
          ∀ i, i < 2 → copiesOf w' s._0 i = copiesOf w s._0 i
        crash := fun _ => True } w := by
  rw [R3Live.commit_call, pure_bind, wp_await]
  refine wp_mono (Journal.wp_and
      (R3Live.commit_model j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two)
      (R3Live.commit_keeps j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two s haps)) ?_
    (fun h => h.1) (fun _ _ => trivial) (fun h => h.1)
  rintro r w' ⟨⟨-, -, hok⟩, hkeep⟩ j' hj
  obtain ⟨-, hrest, hkept, -⟩ := hok j' hj
  exact hkept.liveRest hls hhs hr.rest.rest hrest.rest (hkeep j' hj)

end commit

/-! ## Every visited world -/

/-- Every world a run passes through from a world with a well formed disk has a well formed
disk: an effect changes the disk only through `Disk.complete`, which keeps it well formed
(`Glue.stable_wellFormed`). -/
theorem always_wellFormed {α : Type} (m : M α) {w : World} (h : w.disk.WellFormed) :
    M.Always m (fun v => v.disk.WellFormed) w :=
  R3Pub.always_wf m h

/--
`M.crashSafe_of_wp` with a postcondition for each oracle tape. A death at a world `v` that
a run from `w` passes through leaves crash states that each meet the invariant of a tape
whose answers below `v.pos` are those of the run (`Prog.death_covered`).

Premises: `wp m (Q τ)` from `w` with each tape `τ`, `Q τ` implies `CrashSafe (I τ)` at Ok
and at a crash and accepts no panic and no divergence. The disk of `v` is well formed.
Outcome: each crash state of `v` meets `I τ` for such a tape `τ`.
-/
theorem crashSafe_of_tapes {α : Type} {m : M α} {Q : (Nat → Nat) → Post α}
    {I : (Nat → Nat) → Disk → Prop} {w v : World} {k : Nat}
    (hwp : ∀ τ, wp m (Q τ) (w.withTape τ))
    (hok : ∀ τ a w', (Q τ).ok a w' → CrashSafe (I τ) w')
    (hcrash : ∀ τ w', (Q τ).crash w' → CrashSafe (I τ) w')
    (hpanic : ∀ τ, ¬ (Q τ).panic) (hdiv : ∀ τ, ¬ (Q τ).div)
    (hv : (m.tree k).Visits w v) (hwf : v.disk.WellFormed) {d : Disk}
    (hd : crashStates v d) : ∃ τ, (∀ j, j < v.pos → τ j = w.tape j) ∧ I τ d := by
  let τ0 := zeroFrom w.tape v.pos
  have hnd : m.result (w.withTape τ0) ≠ .div := by
    intro h
    have := hwp τ0
    rw [wp_def, h] at this
    exact hdiv τ0 this
  obtain ⟨N, hN⟩ : ∃ N, m.run N (w.withTape τ0) ≠ .div := by
    refine Classical.byContradiction fun hall => hnd ?_
    exact M.result_eq_div m _ fun i => Classical.byContradiction fun hi => hall ⟨i, hi⟩
  have hvN : (m.tree (max k N)).Visits w v := hv.le (m.mono_le (Nat.le_max_left k N))
  have hNN : m.run (max k N) (w.withTape τ0) ≠ .div := by
    rw [M.run_stable m _ (Nat.le_max_right k N) hN]
    exact hN
  have hres : ∀ τ (o : Outcome α), m.run (max k N) (w.withTape τ) = o → o ≠ .div →
      (Q τ).holds o := fun τ o ho hno => by
    have := hwp τ
    rw [wp_def, M.result_eq_run m _ (max k N) (by rw [ho]; exact hno), ho] at this
    exact this
  have hτ0 : ∀ j, j < v.pos → τ0 j = w.tape j := fun j hj => by
    simp only [τ0, zeroFrom, hj, if_true]
  rcases Prog.death_covered hvN hwf hd with ⟨τ, hτ, w', hc, hcs⟩ | hrest
  · exact ⟨τ, hτ, hcrash τ w' (hres τ _ hc (by simp)) d hcs⟩
  · refine ⟨τ0, hτ0, ?_⟩
    have hNN' : (m.tree (max k N)).run (w.withTape τ0) ≠ .div := hNN
    have hQ : (Q τ0).holds ((m.tree (max k N)).run (w.withTape τ0)) := hres τ0 _ rfl hNN
    revert hrest hQ hNN'
    cases (m.tree (max k N)).run (w.withTape τ0) with
    | ok a w' => exact fun hrest _ hQ => hok τ0 a w' hQ d hrest
    | crash w' => exact fun hrest _ hQ => hcrash τ0 w' hQ d hrest
    | panic => exact fun _ _ hQ => absurd hQ (hpanic τ0)
    | ub => exact fun _ _ hQ => hQ.elim
    | div => exact fun _ h _ => absurd rfl h

/-! ## Recovery after a crash -/

section recovery

variable [PathEnv] [commonware_codec.codec.FixedSize A]

omit [PathEnv] in
/-- `R3Open.OpenBytes` reads the disk and the cells, not the oracle: it holds with every tape. -/
theorem openBytes_withTape {cfg : JCfg} {e : CpEntries} {w : World}
    (h : R3Open.OpenBytes (A := A) n G lo home cfg e w) (τ : Nat → Nat) :
    R3Open.OpenBytes (A := A) n G lo home cfg e (w.withTape τ) :=
  { h with }

/--
For a journal whose start is blob aligned: `Inner::init` on the reboot of a crash state that
meets the reboot predicate, with the weak counter the caller created, keeps the journal crash
predicate in every crash state of every world its run passes through, also a run that never
returns, and wherever it stops, and on Ok returns the recovered journal (recovery after a crash
at any point).

Premises. `d` is a crash state of some world and meets the reboot predicate with the
blob-aligned backing `LawsW.Backed G lo` (`RebootWith`). Room for two commits (`2 <= n`).
Items have a nonzero size. The run starts on the reboot of `d` with the cells `cs` the caller
created (`rebootCells`), and that world meets `R3Open.OpenBytes` for the entries `d` shows:
the bytes of the blobs, the id counter of the page cache in `cs`, and the restrictions of the
blob-aligned start. A reboot without cells never meets it (`R3Open.openBytes_reboot`).
No assumed statement about other code: `Supervisor::child` is the runtime model
(`R3Pub.child_meta`). The `Debug` text that the error exit of `Writable::recover` formats comes
from the model of core::fmt. `Writable::recover` with the error exit of `publish` is walked on
the generated code (`R3Pub.recoverThen_wpv`), from
the premises the generated walks of `Recovery::open` and `repair_to` hand on: writers that can
drop one after another and lie outside the store's buffers, a tail writer that holds exactly
the items below the retained size or no tail writer and no such item, a world where the open
of the tail blob can run and finds no byte (`R3R.OpenTail`), the layout of `OpenBytes` that
names blob `x` by its eight byte name, and ascending keys of the map. The law needs each of
those premises (`R3Pub.recoverLawNoCounter_false`, `R3Pub.recoverLawTailed_false_of_openBytes`). The
names `{p}-blobs`, `{p}-metadata` and `p`
are distinct (`R3Open.partNames_holds`). `Metadata::init` keeps the blobs and the cells
(`initFrame_store`). `Recovery::open` and `repair_to` are the generated walks
(`R3Open.openLaw_model`, `R3R.repairLaw_model`). No checksum proviso, no reset proviso.
Outcomes. Ok j: `JSafeOr` up to `InitTorn` (as Err), the checkpoint is a safe
under-estimate, and `Recovered`: the end is at or above the watermark that `d` shows, every
crash state has CRC-valid pages for every item below the end, the tail writer holds the items
of the tail blob, an interrupted clear is complete. Err: `JSafeOr`: every crash state, exempt
or not, has CRC-valid pages for every item below the floor (the durable watermark `d` shows,
zero when `d` records a clear, `floorOf`) and below one position `b`, and meets `JCrash` at
`b` up to a stopped reset of a copy of the store or a torn image that verifies and is chosen
at reopen of the `finish_clear` commit of `Recovery::open` or of the commit of `repair_to`,
on the checkpoint and the recovery that this run's own `Checkpoint::open` and
`Recovery::open` return (`InitTorn`). Panic: never. Crash: the same as Err in the world of
the crash. Divergence: allowed, where `Writable::recover` diverges (the await of
`try_join_all` over the sync handles of the seals polls a handle whose sync the oracle never
completes forever). Partial: no outcome is claimed of a run that diverges.
Every visited world, also of a run that diverges: every crash state backs the floor and meets
`JCrash` up to `InitTorn` (`JCrashAbove`), so a death at any point, also between two waits,
leaves such crash states. There the position of `JCrash` is chosen for each crash state, the
floor is common to all. `Checkpoint::open` owes it by its `wpv` facts, `Recovery::open` and
`repair_to` by the runs of every oracle tape (both return or die at a step), `Writable::recover`
by its walk (`R3Pub.recoverThen_wpv`), whose join reads tickets only.
`R3TornDisk.initTorn_tapes_worst_disks`: the exception `InitTorn` covers neither worst disk.
-/
theorem journal_recovery_always [LawProof.OwnerDropsRun RawBytes.callerOwners] (cfg : JCfg)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w₀ : World}
    {d : Disk} (hd : crashStates w₀ d)
    (hreb : RebootWith (Backed G lo) n (homeOf cfg.partition).partition d) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem)
    (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg
      (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs)) :
    wpv (CrashSafe (JCrashAbove n G lo (homeOf cfg.partition)
        (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg (rebootCells d tape cs))
        (floorOf (durableOf (homeOf cfg.partition).partition d))))
      (Inner.init.closure_0 (A := A) ctx cfg)
      (initPost n G lo (homeOf cfg.partition) ctx cfg
        (floorOf (durableOf (homeOf cfg.partition).partition d)) (rebootCells d tape cs))
      (rebootCells d tape cs) := by
  have he : CrashSafe (fun d2 => dur n (homeOf cfg.partition) d2 =
      durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs) := fun d2 hd2 => by
    show (storeContract n).durable _ d2 = _
    rw [R3Reboot.durable_store, (R3Reboot.sameView_reboot (tape := tape) hd hd2).durable]
  exact init_spec cfg hA hn ctx
    (reboot_openable hd hreb.1 tape cs)
    (rest_reboot hreb.1.wf tape cs) (start_of_reboot (viewStable_backed G lo) hd hreb tape cs)
    (openBytes_withTape hbytes tape) he

/--
`journal_recovery_always` where a run stops: `Inner::init` on the reboot of a crash state that
meets the reboot predicate keeps the journal crash predicate wherever it stops, and on Ok
returns the recovered journal.

Premises: those of `journal_recovery_always`.
Outcomes. Ok j: `JSafeOr` up to `InitTorn`, `Safe`, and `Recovered`. Err: `JSafeOr` up to
`InitTorn`. Panic: never. Crash: as Err. Divergence: allowed, where `Writable::recover`
diverges.
-/
theorem journal_recovery [LawProof.OwnerDropsRun RawBytes.callerOwners] (cfg : JCfg)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w₀ : World}
    {d : Disk} (hd : crashStates w₀ d)
    (hreb : RebootWith (Backed G lo) n (homeOf cfg.partition).partition d) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem)
    (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg
      (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs)) :
    wp (Inner.init.closure_0 (A := A) ctx cfg)
      (initPost n G lo (homeOf cfg.partition) ctx cfg
        (floorOf (durableOf (homeOf cfg.partition).partition d)) (rebootCells d tape cs))
      (rebootCells d tape cs) :=
  (journal_recovery_always cfg hA hn ctx hd hreb tape cs hbytes).1

end recovery

end Commonware.Proofs.FixedJournal.R3Main
