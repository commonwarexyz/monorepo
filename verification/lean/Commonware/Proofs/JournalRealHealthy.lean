import Commonware.Proofs.JournalRealClauses
import Commonware.Proofs.MetadataRealSyncHealthy
import Commonware.Proofs.PagedWriterHealthy

/-!
# Healthy runs of the sync path of the generated journal

The clauses `sync_ok` and `commit_ok` of the journal interface (`Spec`,
`Interface/JournalSpec.lean`) say that on a healthy run (`M.Healthy`, `Runtime/Healthy.lean`)
`Mutable::sync` and `Mutable::commit` return Ok. The journal's sync path is the paged writer's:
its healthy twins (`wph_completion`, `wph_waitPending`, `wph_wait_for_sync`, `wph_await_ready`,
`wph_await_handle`, `flush_partial_wph`, `wph_sync`, `wph_start_sync`) are in
`PagedWriterHealthy.lean`. Here they compose along the generated journal functions:

```text
 lemma               program                       on a healthy run
 start_sync_wph      Writable::start_sync          Ok, the new tail stores no failed sync
 commit_wph          Inner::commit                 Ok
 sync_wph            Inner::sync                   Ok, when the sync of the store is
 commit_ok_clause    Journal::commit (awaited)     Ok: the clause commit_ok
 sync_ok_of          Journal::sync (awaited)       Ok: the clause sync_ok, when the sync of
                                                   the store is
```

Each takes `NoFailSt` of the tail: a failure an earlier sync stored would be returned by the
wait at the start of the call. A handle of the interface holds none (`RepI.tail_ok`).

`Inner::sync` ends in `Checkpoint::persist`, the sync of the checkpoint store. That it returns
Ok on a healthy run is a fact about the code of `Metadata`, the premise `hM` of `sync_wph` and
`sync_ok_of` in the words of its contract: a live store that holds no started sync
(`RepI.cp_quiet`), in a world with no request in flight, with room for a commit and entries
that fit one, syncs Ok on every healthy run. `store_sync_wph` proves it from the healthy sync
of the generated `Metadata::sync` (`sync_wph_idle`), and `sync_ok_clause` is the clause
`sync_ok`.
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.metadata (Config)

/-- The cleanups an await owes are marks: they change no healthy run. -/
theorem wph_withDrops_bind {α β : Type} (cs : List (M Unit)) (m : M α) (f : α → M β)
    (Q : Post β) (w : World) : wph (M.withDrops cs m >>= f) Q w ↔ wph (m >>= f) Q w :=
  wph_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) Q w

variable {G : Geom} {lo : Nat} {home : Config Unit}

/--
`Writable::start_sync` on a healthy run: the wait for the tail's earlier sync and the start of
its next one both return Ok.

Premises: those of `start_sync_spec`, and no failed sync stored in the tail (`NoFailSt`).
- Ok: always on a healthy run, with a tail whose sync state stores no failed sync.
- Err, panic, crash, divergence: never there.
-/
theorem start_sync_wph
    (hpart : G.part ≠ home.partition) (blobs : Writable Storage)
    (n k : U64) {w : World} (hr : Rest home w) (hh : Holds G lo blobs n k w)
    (hnf : NoFailSt blobs.tail.sync_state w) :
    wph (Writable.start_sync.closure_0 blobs)
      { ok := fun r w' => ∃ x, r = .Ok x ∧ NoFailSt x.1.tail.sync_state w' } w := by
  obtain ⟨hpred, hfit, hsm, -, -, -, g, t, hk⟩ := hh
  have hb := t.outside hpart
  unfold Writable.start_sync.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, Writer.wait_for_sync,
    Writer.start_sync, pure_bind, Future.await]
  rw [wph_onDrop, wph_withDrops_bind]
  -- The wait for the tail's earlier sync: Ok with the waited state and the tail's invariant.
  let Qw : Post (RRes (Writer Blob Append)) :=
    { ok := fun r w₁ => ∀ s₁, r = .Ok s₁ →
        ∃ g₁, TailAt G lo s₁ g₁ n w₁ ∧ Synced G lo s₁ g₁ k ∧ FrameOf home w w₁
      crash := fun _ => True }
  have hw : wp (Writer.wait_for_sync.closure_0 blobs.tail) Qw w :=
    wait_tail hr t hk (FrameOf.refl hr) Qw (fun _ _ => trivial)
      (fun _ _ _ _ _ s₁ hs => by cases hs)
      (fun w₁ g₁ t₁ hs₁ hF₁ _ s₁ hs => by
        cases hs
        exact ⟨g₁, t₁, hs₁, hF₁⟩)
  refine wph_bind (wph_mono (wph_and_wp hw
    (PagedInv.wph_wait_for_sync blobs.tail t.inv.held t.inv.rel hnf)) ?_ (fun h => h.2)
    (fun _ h => h.2) (fun h => h.2))
  rintro r w₁ ⟨hq, rfl⟩
  obtain ⟨g₁, t₁, hs₁, hF₁⟩ := hq _ rfl
  dsimp only [Post.bindH]
  simp only [core.ops.try_trait.Try.branch, pure_bind]
  rw [wph_withDrops_bind]
  -- The start of the next sync: Ok with a tail whose state stores no failed sync.
  let Qs : Post (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit)) :=
    { ok := fun _ _ => True, crash := fun _ => True }
  have hs : wp (Writer.start_sync.closure_0
      { blobs.tail with sync_state := waited blobs.tail.sync_state }) Qs w₁ :=
    start_tail hr t₁ hb hk.1 hs₁ hfit hsm hF₁ Qs (fun _ _ => trivial)
      (fun _ _ _ _ _ => trivial) (fun _ _ _ _ _ _ _ _ _ _ _ _ _ _ => trivial)
  refine wph_bind (wph_mono (wph_and_wp hs (PagedInv.wph_start_sync _ g₁ t₁.inv hsm hfit
    (noFailSt_waited _ _))) ?_ (fun h => h.2) (fun _ h => h.2) (fun h => h.2))
  rintro r₂ w₂ ⟨-, x, rfl, hnf₂⟩
  dsimp only [Post.bindH]
  simp only [pure_bind, hpred, core.clone.Clone.clone,
    commonware_runtime.utils.handle.Handle.from_future_eq]
  exact wph_pure ⟨_, rfl, hnf₂⟩

/--
`Inner::commit` on a healthy run: Ok. The start of the blob sync returns Ok
(`start_sync_wph`), and the await of its handle returns Ok (`wph_await_handle`): a sync in
flight completes without injected failure, a stored reply is Ok by `NoFailSt`.

Premises: those of `commit_model`, and no failed sync stored in the tail (`NoFailSt`).
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem commit_wph
    {A : Type} (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (hnf : NoFailSt j.blobs.tail.sync_state w) :
    wph (Inner.commit.closure_0 j) { ok := fun r _ => ∃ j', r = .Ok j' } w := by
  unfold Inner.commit.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, start_sync_call, pure_bind,
    Future.await]
  rw [wph_onDrop, wph_withDrops_bind]
  refine wph_bind (wph_mono (wph_and_wp
    (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh j.checkpoint.metadata hap)
    (start_sync_wph hpart j.blobs j.bounds.«end» k hr hh hnf)) ?_ (fun h => h.2)
    (fun _ h => h.2) (fun h => h.2))
  rintro r w₁ ⟨⟨-, hres⟩, x, rfl, hnf₁⟩
  obtain ⟨blobs', hdl⟩ := x
  obtain ⟨-, -, -, ⟨-, -, -, -, -, -, g, t, -⟩, -, ⟨hd, hho, rfl⟩, -⟩ := hres
  dsimp only [Post.bindH]
  simp only [core.ops.try_trait.Try.branch, pure_bind]
  rw [wph_withDrops_bind]
  refine wph_bind (wph_mono (PagedSync.wph_await_handle hho t.inv.held t.inv.rel hnf₁) ?_ id
    (fun _ h => h) id)
  rintro r₂ w₂ rfl
  dsimp only [Post.bindH]
  simp only [pure_bind, mark_durable_eq]
  exact wph_pure ⟨_, rfl⟩

/-- A put stages entries and keeps a store that holds no started sync. -/
theorem quiet_putS
    {s : Store} {w : World} (k : U64) (v : V64)
    (h : (storeContract 0).inflight s w = none) :
    (storeContract 0).inflight ((storeContract 0).putS s k v) w = none := by
  revert h
  show inflightIn s w = none → inflightIn (putS s k v) w = none
  simp only [inflightIn, inflightAt, putS_pending, ite_eq_right_iff, reduceCtorEq, imp_false]
  exact id

/-- A remove stages entries and keeps a store that holds no started sync. -/
theorem quiet_removeS
    {s : Store} {w : World} (k : U64)
    (h : (storeContract 0).inflight s w = none) :
    (storeContract 0).inflight ((storeContract 0).removeS s k) w = none := by
  revert h
  show inflightIn s w = none → inflightIn (removeS s k) w = none
  simp only [inflightIn, inflightAt, removeS_pending, ite_eq_right_iff, reduceCtorEq, imp_false]
  exact id

/-- The store that `persist` syncs holds no started sync when the checkpoint's store did not. -/
theorem quiet_persistS
    {cp : commonware_storage.journal.contiguous.checkpoint.Checkpoint Storage}
    {w : World} (ipb b wm : U64) (h : (storeContract 0).inflight cp.metadata w = none) :
    (storeContract 0).inflight (persistS (storeContract 0) cp ipb b wm).metadata w = none := by
  have hh : (storeContract 0).inflight (hintS (storeContract 0) cp ipb b).metadata w = none := by
    unfold hintS
    split
    · split
      · exact quiet_removeS 1 h
      · exact h
    · split
      · exact quiet_putS 1 ⟨b⟩ h
      · exact h
  unfold persistS wmS
  split
  · exact quiet_putS 3 ⟨wm⟩ hh
  · exact hh

/--
The sync of the checkpoint store on a healthy run: Ok. It is `Metadata::sync` of a live store
that holds no started sync, so idle (`Live.idle_of_none`), whose healthy run returns Ok
(`sync_wph_idle`) and never panics or diverges (`sync_safe` of the contract). The premise `hM`
of `sync_wph` and `sync_ok_of`.

Premises: a live store with no started sync, room for a commit, entries that fit one page.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem store_sync_wph
    (s : Store) (w : World) (hl : (storeContract 0).Live s w)
    (hq : (storeContract 0).inflight s w = none) (_hi : w.pending = [])
    (hr : 0 < ((storeContract 0).abs s).headroom) (hf : (storeContract 0).Fits s) :
    wph ((storeContract 0).syncF s) { ok := fun r _ => ∃ s', r = .Ok s' } w := by
  have hq' : s._0.state.pending = none := by
    have hin : inflightIn s w = none := hq
    simp only [inflightIn, inflightAt] at hin
    cases hpe : s._0.state.pending with
    | none => rfl
    | some x => simp [hpe] at hin
  have hidle : LiveIdle s w := ((storeContract_live_iff 0 s w).mp hl).1.idle_of_none hq'
  have hsm : Small s._0 := hf
  have hr' : 0 < (absOf s).headroom := hr
  refine wph_mono (wph_and_wp ((storeContract 0).sync_safe s w hl hr hf)
    (Metadata.Real.Healthy.sync_wph_idle s w hidle hsm hr')) ?_ (fun h => h.1) (fun _ h => h.2)
    (fun h => h.1)
  rintro r w' ⟨-, h⟩
  exact h

/--
`Inner::sync` on a healthy run: Ok. The blob sync is that of `Inner::commit`
(`start_sync_wph`, `wph_await_handle`), then `Checkpoint::persist` stages the boundary and the
watermark and syncs the store, which returns Ok by `hM`.

Premises: those of `sync_model`, no failed sync stored in the tail (`NoFailSt`), a checkpoint
store that holds no started sync, and `hM`: on every healthy run from a world with no request in
flight, the sync of a live store that holds no started sync, with room for a commit and entries
that fit one, returns Ok.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem sync_wph
    {A : Type} (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hnf : NoFailSt j.blobs.tail.sync_state w)
    (hq : (storeContract 0).inflight j.checkpoint.metadata w = none)
    (hM : ∀ (s : Store) (w : World), (storeContract 0).Live s w →
      (storeContract 0).inflight s w = none → w.pending = [] →
      0 < ((storeContract 0).abs s).headroom → (storeContract 0).Fits s →
      wph ((storeContract 0).syncF s) { ok := fun r _ => ∃ s', r = .Ok s' } w) :
    wph (Inner.sync.closure_0 j) { ok := fun r _ => ∃ j', r = .Ok j' } w := by
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, start_sync_call, pure_bind, Future.await]
  rw [wph_onDrop, wph_withDrops_bind]
  -- The start of the blob sync: Ok, with the facts of `start_sync_spec`.
  refine wph_bind (wph_mono (wph_and_wp
    (start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest hr.holds j.checkpoint.metadata
      hr.apart)
    (start_sync_wph hr.part j.blobs j.bounds.«end» k hr.rest hr.holds hnf)) ?_ (fun h => h.2)
    (fun _ h => h.2) (fun h => h.2))
  rintro r w₁ ⟨⟨hk₁, hres⟩, x, rfl, hnf₁⟩
  obtain ⟨blobs', hdl⟩ := x
  have hres' := hres
  obtain ⟨-, -, -, ⟨-, -, -, -, -, -, g, t, -⟩, -, ⟨hd, hho, rfl⟩, -⟩ := hres'
  dsimp only [Post.bindH]
  simp only [core.ops.try_trait.Try.branch, pure_bind]
  rw [wph_withDrops_bind]
  -- The await of the blob sync: Ok, with the facts of `await_spec`.
  refine wph_bind (wph_mono (wph_and_wp (await_spec hres)
    (PagedSync.wph_await_handle hho t.inv.held t.inv.rel hnf₁)) ?_ (fun h => h.2)
    (fun _ h => h.2) (fun h => h.2))
  rintro r₂ w₂ ⟨hp₂, rfl⟩
  obtain ⟨hkept₂, hkeep₂, hrest₂, -, -, -, -, -⟩ := hp₂
  have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
    (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
  have hv : (storeContract 0).Valid j.checkpoint.metadata :=
    (storeContract 0).valid_of_live _ _ hlive₂
  dsimp only [Post.bindH]
  simp only [pure_bind, mark_durable_eq, core.num.nonzero.NonZero.get, persist_call]
  rw [wph_withDrops_bind]
  -- The persist of the watermark: the staging, then the sync of the store by `hM`.
  have hst := staged_persistS (storeContract 0) j.checkpoint j.items_per_blob.val j.bounds.start
    j.bounds.«end»
  refine wph_bind ?_
  rw [wph_congr_erase (persist_erase (storeContract 0) j.checkpoint _ _ _ hv),
    wph_congr_erase (sync_closure_erase (storeContract 0) _)]
  refine wph_bind (wph_mono (hM _ w₂ (hst.2.1 w₂ hlive₂)
    (quiet_persistS _ _ _ (Commonware.Proofs.Interface.Journal.Real.quiet_world hq))
    hrest₂.rest.idle (by rw [hst.1 hv]; exact hr.room)
    (FixedJournal.Real.fits_persist_la hlive₂ hr.keys _ _ _)) ?_ False.elim
    (fun _ h => h.elim) False.elim)
  rintro r₃ w₃ ⟨s₃, rfl⟩
  dsimp only [Post.bindH]
  refine wph_pure ?_
  dsimp only [Post.bindH]
  simp only [pure_bind]
  exact wph_pure ⟨_, rfl⟩

end Commonware.Proofs.Journal.Model

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3Pub (JCfg)
open Commonware.Proofs.Journal.Model (Rest Holds SyncReady)
open commonware_storage.journal.contiguous.fixed (Inner Journal)

/-- A call whose healthy runs all return Ok, and that reaches no undefined behaviour, meets the
liveness post `okPost`: an error, a crash or divergence only where the run is not healthy. -/
theorem okPost_of_wph {T : Type} {m : M (core.result.Result T JError)} {Q : Post _} {w : World}
    (hq : wp m Q w) (hh : wph m { ok := fun r _ => ∃ t, r = .Ok t } w) :
    wp m (okPost (M.Healthy m w)) w := by
  by_cases hH : M.Healthy m w
  · have h1 := hh hH
    unfold wp at h1 ⊢
    cases hm : m.result w with
    | ok r w' => rw [hm] at h1; exact fun _ => h1
    | panic => rw [hm] at h1; exact h1.elim
    | ub => rw [hm] at h1; exact h1.elim
    | crash w' => rw [hm] at h1; exact h1.elim
    | div => rw [hm] at h1; exact h1.elim
  · unfold wp at hq ⊢
    cases hm : m.result w with
    | ok r w' => exact fun h => absurd h hH
    | panic => trivial
    | ub => rw [hm] at hq; exact hq.elim
    | crash w' => exact hH
    | div => exact hH

variable {A : Type} [commonware_codec.codec.FixedSize A]
variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

section commit

variable [PagedInv.PathEnv]

/--
`Mutable::commit` of the generated journal on a healthy machine: Ok. The clause `commit_ok` of
`Spec` at `realOps`.

Premises: the handle stands for view `a` (`RealRep`).
- Ok: on every healthy run (`commit_wph`). Err, crash, divergence: only on a run that is not
  healthy. Panic: never (`commit_clause`).
-/
theorem commit_ok_clause
    (a : View A JCfg) (s : Journal Storage A) (w : World)
    (h : RealRep a s w) :
    wp (call ((realOps (A := A)).commit s))
      (okPost (M.Healthy (call ((realOps (A := A)).commit s)) w)) w := by
  have hI : RepI a s._0 w := h
  obtain ⟨k, -, hready, -⟩ := hI.ready
  have hwph : wph (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r))
      { ok := fun r _ => ∃ t, r = .Ok t } w := by
    refine wph_bind (wph_mono (Journal.Model.commit_wph s._0 k hready.rest hready.part
      hready.holds hready.apart hI.tail_ok.noFail) ?_ id (fun _ h => h) id)
    rintro r w' ⟨j', rfl⟩
    exact wph_pure ⟨_, rfl⟩
  have hc : call ((realOps (A := A)).commit s) = Journal.commit.closure_0 s := by
    simp only [call, realOps, Journal.commit, pure_bind]
  have he : (Journal.commit.closure_0 s).erase =
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [commit_body, M.erase_onDrop]
  rw [hc]
  exact okPost_of_wph (commit_clause (T := fun _ _ => False) a s w h).1
    ((wph_congr_erase he _ _).mpr hwph)

end commit

/--
`Mutable::sync` of the generated journal on a healthy machine: Ok, when the sync of the
checkpoint store returns Ok on a healthy run (`hM`, the premise of `sync_wph`). With `hM` a
theorem about the code of `Metadata`, this is the clause `sync_ok` of `Spec` at `realOps`.

Premises: `hM`, the handle stands for view `a` (`RealRep`), and a sync is left (`0 < a.room`).
- Ok: on every healthy run (`sync_wph`). Err, crash, divergence: only on a run that is not
  healthy. Panic: never (`sync_clause`).
-/
theorem sync_ok_of
    (hM : ∀ (s : Store) (w : World), (storeContract 0).Live s w →
      (storeContract 0).inflight s w = none → w.pending = [] →
      0 < ((storeContract 0).abs s).headroom → (storeContract 0).Fits s →
      wph ((storeContract 0).syncF s) { ok := fun r _ => ∃ s', r = .Ok s' } w)
    (a : View A JCfg) (s : Journal Storage A) (w : World) (h : RealRep a s w)
    (hr : 0 < a.room) :
    wp (call ((realOps (A := A)).sync s))
      (okPost (M.Healthy (call ((realOps (A := A)).sync s)) w)) w := by
  have hI : RepI a s._0 w := h
  obtain ⟨k, -, hready, -⟩ := hI.ready
  have hwph : wph (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r))
      { ok := fun r _ => ∃ t, r = .Ok t } w := by
    refine wph_bind (wph_mono (Journal.Model.sync_wph s._0 k hready hI.tail_ok.noFail
      hI.cp_quiet hM) ?_ id (fun _ h => h) id)
    rintro r w' ⟨j', rfl⟩
    exact wph_pure ⟨_, rfl⟩
  have hc : call ((realOps (A := A)).sync s) = Journal.sync.closure_0 s := by
    simp only [call, realOps, Journal.sync, pure_bind]
  have he : (Journal.sync.closure_0 s).erase =
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [sync_body, M.erase_onDrop]
  rw [hc]
  exact okPost_of_wph (sync_clause a s w h hr).1 ((wph_congr_erase he _ _).mpr hwph)

/--
`Mutable::sync` of the generated journal on a healthy machine: Ok. The clause `sync_ok` of
`Spec` at `realOps`: `sync_ok_of` with the healthy sync of the checkpoint store
(`store_sync_wph`).

Premises: the handle stands for view `a` (`RealRep`), and a sync is left (`0 < a.room`).
- Ok: on every healthy run. Err, crash, divergence: only on a run that is not healthy.
  Panic: never (`sync_clause`).
-/
theorem sync_ok_clause
    (a : View A JCfg) (s : Journal Storage A) (w : World) (h : RealRep a s w)
    (hr : 0 < a.room) :
    wp (call ((realOps (A := A)).sync s))
      (okPost (M.Healthy (call ((realOps (A := A)).sync s)) w)) w :=
  sync_ok_of Journal.Model.store_sync_wph a s w h hr

end Commonware.Proofs.Interface.Journal.Real
