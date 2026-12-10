import Commonware.Proofs.FixedJournalR3Main
import Commonware.Proofs.PagedWriterHealthy

/-!
# No failed sync stays in the tail of a ready journal

`Journal::sync` and `Journal::commit` start a sync of the tail blob and await the handle that
`Writable::start_sync` returns. The tail writer keeps the completion of that sync in its sync
state (`Pending`) until the next call waits for it. A stored failure makes that wait return the
failure, also on a healthy machine. An await that returned Ok stored an Ok reply
(`await_tailOk`), so after `Inner::commit` and `Inner::sync` return Ok the tail holds no failed
sync (`commit_tailOk`, `sync_tailOk`):

```text
 sync state of the tail   TailOk s w
 Clean, Dirty             always
 Pending c                the reply of the ticket of c is stored in w and is Ok
```

No effect changes a stored reply (`replies_stable`), so `TailOk` holds in every later world
(`TailOk.later`).
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.metadata (Config)

/-- The sync state `s` of a tail writer holds no failed sync in `w`: the ticket of a `Pending`
state has its reply stored, and the reply is Ok. -/
def TailOk (s : SyncState) (w : World) : Prop :=
  ∀ c, s = .Pending c →
    ∃ t, c = PagedSync.completionOf t ∧ w.reply? t = some (.unit (.Ok ()))

variable {s : SyncState} {w w' : World}

/-- A state that is not `Pending` holds no failed sync. -/
theorem tailOk_of_ne (h : ∀ c, s ≠ .Pending c) (w : World) : TailOk s w :=
  fun c hc => absurd hc (h c)

/-- `TailOk` holds in every world that keeps the stored replies. -/
theorem TailOk.later (h : TailOk s w)
    (hrep : ∀ t x, w.reply? t = some x → w'.reply? t = some x) : TailOk s w' := fun c hc => by
  obtain ⟨t, ht, hr⟩ := h c hc
  exact ⟨t, ht, hrep t _ hr⟩

/-- `TailOk` does not read the oracle. -/
theorem TailOk.withTape (h : TailOk s w) (τ : Nat → Nat) : TailOk s (w.withTape τ) :=
  fun c hc => h c hc

/-- No failed sync is stored: the premise of the healthy twins of the writer's sync path. -/
theorem TailOk.noFail (h : TailOk s w) : NoFailSt s w := by
  intro t r hs hr
  obtain ⟨t', ht', hr'⟩ := h _ hs
  have htt : t = t' := PagedSync.completionOf_inj ht'
  subst htt
  rw [hr] at hr'
  simpa using hr'

variable {G : Geom} {lo : Nat} {home : Config Unit}

/-- The await of the handle `Writable::start_sync` returned: when it returns Ok, the tail of the
returned blob set holds no failed sync. A clean tail returned a ready handle. The handle of a
started sync is the completion of its ticket, whose Ok await stored an Ok reply
(`wp_completion_okReply`). Never a panic or divergence. A crash: nothing claimed. -/
theorem await_tailOk
    {st : Store} {blobs : Writable Storage}
    {h : commonware_runtime.utils.handle.Handle Unit} {n k : U64} {w₀ : World}
    (hs : SyncOf G lo home st blobs h n k w₀ w) :
    wp (commonware_runtime.utils.handle.Handle.await h)
      { ok := fun r w' => r = .Ok () → TailOk blobs.tail.sync_state w'
        crash := fun _ => True } w := by
  have ha := await_spec hs
  obtain ⟨-, -, -, ⟨-, -, -, -, -, -, g, t, -⟩, -, ⟨hd, hh, rfl⟩, -⟩ := hs
  have hrel := t.inv.rel
  cases hst : blobs.tail.sync_state with
  | Dirty =>
    rw [hst] at hh
    exact hh.elim
  | Clean =>
    exact wp_mono ha (fun _ _ _ _ => tailOk_of_ne (fun c hc => by cases hc) _) id
      (fun _ _ => trivial) id
  | Pending c =>
    rw [hst] at hh hrel
    have hh' : hd = ⟨c._0.fut⟩ := hh
    subst hh'
    rw [commonware_runtime.utils.handle.Handle.await_mk, wp_onDrop]
    refine wp_mono (wp_completion_okReply t.inv.held hrel) ?_ id (fun _ _ => trivial) id
    intro r w' hr hok c' hc'
    cases hc'
    exact hr hok

/-- The post of a call on a journal state that returns, on Ok, a state whose tail holds no failed
sync. Every other outcome: nothing claimed. -/
def tailOkPost {A : Type} : Post (core.result.Result
    (commonware_storage.journal.contiguous.fixed.Inner Storage A) JError) where
  ok r w' := ∀ j', r = .Ok j' → TailOk j'.blobs.tail.sync_state w'
  panic := True
  crash _ := True
  div := True

end Commonware.Proofs.Journal.Model

namespace Commonware.Proofs.FixedJournal.R3Live

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.metadata (Config)

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/--
`Inner::commit` at the model storage leaves no failed sync in the tail of the state it returns:
the await of the handle of its sync returned Ok.

Premises: those of `commit_model`.
Outcomes. Ok j': `TailOk` of the tail of `j'`. Err, panic, crash, divergence: nothing claimed
here (`commit_model` states them).
-/
theorem commit_tailOk
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) :
    wp (Inner.commit.closure_0 j) tailOkPost w := by
  have hquiet : ∀ w₂ w₃ : World, True → QuietStep home (Backed G lo) w₂ w₃ → True :=
    fun _ _ _ _ => trivial
  unfold Inner.commit.closure_0
  simp only [M.onDrops_singleton, wp_withDrops, M.onDrop_pure_bind, wp_onDrop, start_sync_call,
    pure_bind, wp_bind, wp_await]
  refine wp_mono (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh j.checkpoint.metadata hap)
    ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w₁ ⟨-, hres⟩
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact exit_drops _ _ _ false true (fun _ => True) hquiet hrest₁
      (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩) trivial _
      (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrops]
    refine wp_mono (Journal.wp_and (await_spec hres) (await_tailOk hres)) ?_ (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    rintro r₂ w₂ ⟨⟨-, -, hrest₂, -, -, -, hwh₂, hap₂⟩, htok⟩
    cases r₂ with
    | Err e =>
      simp only [Post.bind_ok, pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact exit_drops _ _ _ true true (fun _ => True) hquiet hrest₂ (fun _ => hwh₂)
        (fun _ => ⟨h2, bufs_left hap₂.bufs, fun _ => hap₂.out⟩) trivial _
        (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
    | Ok u =>
      cases u
      simp only [Post.bind_ok, pure_bind, mark_durable_eq, wp_pure]
      intro j' hj
      cases hj
      exact htok rfl

end Commonware.Proofs.FixedJournal.R3Live

namespace Commonware.Proofs.FixedJournal.R3Main

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub
open Commonware.Proofs.Journal.Model
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.metadata (Config)

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/--
`Inner::sync` at the model storage leaves no failed sync in the tail of the state it returns:
the await of the handle of its blob sync returned Ok, and the commit of the checkpoint that
follows changes no stored reply.

Premises: those of `sync_model`.
Outcomes. Ok j': `TailOk` of the tail of `j'`. Err, panic, crash, divergence: nothing claimed
here (`sync_model` states them).
-/
theorem sync_tailOk
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) :
    wp (Inner.sync.closure_0 j) tailOkPost w := by
  have hquiet : ∀ w₂ w₃ : World, True → QuietStep home (Backed G lo) w₂ w₃ → True :=
    fun _ _ _ _ => trivial
  have h2 : j.checkpoint.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, wp_withDrops, M.onDrop_pure_bind, wp_onDrop,
    Journal.Model.start_sync_call, pure_bind, wp_bind, wp_await]
  refine wp_mono (Journal.Model.start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest
    hr.holds j.checkpoint.metadata hr.apart) ?_ (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)
  rintro r w₁ ⟨-, hres⟩
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact Journal.Model.exit_drops _ _ _ false true (fun _ => True) hquiet hrest₁
      (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩) trivial _
      (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrops]
    refine wp_mono (Journal.wp_and (Journal.Model.await_spec hres) (await_tailOk hres)) ?_
      (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
    rintro r₂ w₂ ⟨⟨hkept₂, hkeep₂, hrest₂, -, -, hholds, hwh₂, hap₂⟩, htok⟩
    cases r₂ with
    | Err e =>
      simp only [Post.bind_ok, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact Journal.Model.exit_drops _ _ _ true true (fun _ => True) hquiet hrest₂
        (fun _ => hwh₂) (fun _ => ⟨h2, bufs_left hap₂.bufs, fun _ => hap₂.out⟩) trivial _
        (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
    | Ok u =>
      cases u
      have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
        (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
      have hfit := FixedJournal.Real.fits_persist_la hlive₂ hr.keys j.perBlob
        j.bounds.start j.bounds.«end»
      have hkeep := persist_holds (n := 0) hr.part j.checkpoint j.perBlob
        j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂ (hholds rfl) hap₂
      simp only [Post.bind_ok, pure_bind, mark_durable_eq, core.num.nonzero.NonZero.get,
        persist_call, wp_bind, wp_withDrops, wp_await]
      have hok₂ := htok rfl
      refine wp_mono (wp_and_stable (Journal.Model.replies_stable w₂) (fun _ _ h => h)
        (Journal.wp_and (persist_both_safe (n := 0) (lo := lo) hr.part j.checkpoint j.perBlob
          j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂) hkeep)) ?_
        (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      rintro r₃ w₃ ⟨⟨⟨-, hrest₃⟩, hholds₃, -⟩, hrep₃⟩
      cases r₃ with
      | Ok cp' =>
        simp only [Post.bind_ok, pure_bind, wp_pure]
        intro j' hj
        cases hj
        exact hok₂.later hrep₃
      | Err e =>
        simp only [Post.bind_ok, pure_bind,
          core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
        exact Journal.Model.exit_drops _ _ _ _ _ (fun _ => True) hquiet hrest₃
          (fun _ => hholds₃.held) (by intro h; cases h) trivial _
          (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)

end Commonware.Proofs.FixedJournal.R3Main
