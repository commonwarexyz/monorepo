import Commonware.Proofs.Glue.JournalModelSync
import Commonware.Proofs.CheckpointAsync

/-!
# `Inner::commit` and `Inner::start_sync` at the model storage

Restrictions of every statement here: a world at rest at the call (nothing pending), a blob
set whose tail blob holds the items and has no pending predecessor sync (`Model.Holds`), the
backing `LawsW.Backed` (a blob-aligned start), and the store at `storeContract 0`, which
agrees with `storeContract n` on every field used here (`Live`, `abs`, `durable`, `syncF`).

The live operations of `storage/src/journal/contiguous/fixed.rs` on their generated bodies, at
the model storage `Storage`, with the checkpoint store of the contract of
`Proofs/Glue/JournalModelSync.lean`. No hypothesis about the blob set or the store: the laws
are the theorems of `Proofs/Glue/JournalModel.lean`.

```text
 commit        blobs.start_sync, await the handle, barrier.mark_durable(end)
 start_sync    start_data_sync: blobs.start_sync, barrier.record(end, completion)
               barrier.boundary(): one poll of the completion
               start_watermark_sync(min(size, boundary)): a started checkpoint commit
```
-/

namespace Commonware.Proofs.FixedJournal.R3Live

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.PagedInv (PathEnv)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## `Inner::commit` -/

/--
What `Inner::commit` leaves, between the world `w` of the call and a world it stops in.
Wherever it stops every crash state backs `k` and shows old checkpoint copies. On Ok every
crash state backs `bounds.end`, the world is at rest, the objects of the partition of `home`,
the stored replies and the cells the buffers of the checkpoint store read are kept (so its
handle stays usable: `commit_ready`), the returned blob set knows every item below
`bounds.end` durable, and only the blobs and the barrier changed: the barrier is marked
durable at `bounds.end`.
-/
def commitPost
    [PathEnv] (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage A) (k : U64)
    (w : World) : Post (core.result.Result (Inner Storage A) JError) where
  ok r w' := CrashSafe (fun d => Backed G lo d k) w' ∧ Old (copiesView home.partition) w w' ∧
    ∀ j', r = .Ok j' →
      CrashSafe (fun d => Backed G lo d j.bounds.«end») w' ∧ Rest home w' ∧
      HomeKept 0 home w w' ∧
      Buf.Keeps (Buf.foot w ((storeContract 0).handles j.checkpoint.metadata)) w w' ∧
      Holds G lo j'.blobs j.bounds.«end» j.bounds.«end» w' ∧
      j'.checkpoint = j.checkpoint ∧ j'.bounds = j.bounds ∧
      j'.items_per_blob = j.items_per_blob ∧
      j'.barrier = ⟨maxU64 j.barrier.boundary j.bounds.«end»,
        keepAbove j.bounds.«end» j.barrier.pending⟩ ∧
      Apart j'.checkpoint.metadata j'.blobs w'
  crash w' := CrashSafe (fun d => Backed G lo d k) w' ∧ Old (copiesView home.partition) w w'

/-- Before the barrier is marked: the backing of `k` and old checkpoint copies, no Ok yet. -/
def CommitPre (G : Geom) (lo : Nat) (home : Config Unit) (k : U64) (w w' : World) : Prop :=
  CrashSafe (fun d => Backed G lo d k) w' ∧ Old (copiesView home.partition) w w'

theorem CommitPre.step {k : U64} {w w₂ w₃ : World} (h : CommitPre G lo home k w w₂)
    (hs : QuietStep home (Backed G lo) w₂ w₃) : CommitPre G lo home k w w₃ :=
  ⟨hs.2 _ h.1, Old.trans h.2 hs.1⟩

/-! ## `Inner::start_sync`: the ordering claim -/

/--
Ordering claim of `start_sync` between the world `w` of the call and a world `w'` it stops
in. Every crash state backs `k`. Either every crash state shows old checkpoint entries, or
for one position `m` every crash state shows old entries or `staged` with watermark `m`, and
every crash state backs `m`: a crash state shows a new watermark only if every crash state
backs it.
-/
def WmOrder
    (G : Geom) (lo : Nat) (home : Config Unit) (staged : CpEntries) (k : U64)
    (w w' : World) : Prop :=
  CrashSafe (fun d => Backed G lo d k) w' ∧
    (Old ((storeContract 0).durable home) w w' ∨
      ∃ m : U64, OldOrNew ((storeContract 0).durable home) w w' (raised staged m) ∧
        CrashSafe (fun d => Backed G lo d m) w')

/-- Before anything is staged: the backing of `k` and old entries. -/
theorem WmOrder.of_old
    {staged : CpEntries} {k : U64} {w w' : World}
    (hk : CrashSafe (fun d => Backed G lo d k) w')
    (ho : Old ((storeContract 0).durable home) w w') :
    WmOrder G lo home staged k w w' :=
  ⟨hk, Or.inl ho⟩

/-- The ordering claim survives a later step that writes nothing. -/
theorem WmOrder.step
    {staged : CpEntries} {k : U64} {w w₂ w₃ : World}
    (h : WmOrder G lo home staged k w w₂)
    (hs : QuietStep home (Backed G lo) w₂ w₃) :
    WmOrder G lo home staged k w w₃ := by
  refine ⟨hs.2 _ h.1, ?_⟩
  rcases h.2 with hold | ⟨m, hon, hb⟩
  · exact Or.inl (Old.trans hold hs.old)
  · exact Or.inr ⟨m, oldOrNew_then_old hon hs.old, hs.2 _ hb⟩

/-- The ordering claim survives an earlier step that shows old entries. -/
theorem WmOrder.after
    {staged : CpEntries} {k : U64} {w w₁ w₂ : World}
    (h₁ : Old ((storeContract 0).durable home) w w₁) (h : WmOrder G lo home staged k w₁ w₂) :
    WmOrder G lo home staged k w w₂ := by
  refine ⟨h.1, ?_⟩
  rcases h.2 with hold | ⟨m, hon, hb⟩
  · exact Or.inl (Old.trans h₁ hold)
  · exact Or.inr ⟨m, oldOrNew_of_old_then h₁ hon, hb⟩

/-- The ordering claim keeps the checkpoint a safe under-estimate when the durable watermark
was at most `k`. `WmOrder` does not say that the store reopens: a started commit of the
store can leave a torn image. So the reopen of every crash state of `w'` is a premise. -/
theorem WmOrder.safe
    {staged : CpEntries} {k : U64} {w w' : World}
    (hwm : CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) k) w)
    (h : WmOrder G lo home staged k w w') (hop : CrashSafe (Opens home.partition) w') :
    Journal.Model.Safe G lo home w' := by
  refine ⟨?_, hop⟩
  rcases h.2 with hold | ⟨m, hon, hb⟩
  · exact ⟨k, Old.crashSafe (P := fun e => Journal.WmLe e k) hold hwm, h.1⟩
  · have hnew : wmOf (raised staged m) = some m := wmOf_raised _ _
    by_cases hle : RInt.toInt k ≤ RInt.toInt m
    · refine ⟨m, ?_, hb⟩
      refine OldOrNew.crashSafe (P := fun e => Journal.WmLe e m) hon
        (fun d hd => (hwm d hd).mono hle) ?_
      intro x hx
      rw [hnew] at hx
      cases hx
      exact Int.le_refl _
    · refine ⟨k, ?_, h.1⟩
      refine OldOrNew.crashSafe (P := fun e => Journal.WmLe e k) hon hwm ?_
      intro x hx
      rw [hnew] at hx
      cases hx
      omega

section walk

variable [PathEnv]

omit [PathEnv] in
/-- Calling `Inner::commit` runs nothing. -/
theorem commit_call (j : Inner Storage A) :
    Inner.commit j = pure (Inner.commit.closure_0 j) := rfl

/--
`Inner::commit` at the model storage, on its generated body. Every crash state backs `k` and
shows old checkpoint entries wherever the call stops. On Ok every crash state also backs every
item below `bounds.end` (CRC-valid pages of the blobs of `G`), the world is at rest, and the
barrier is marked durable at `bounds.end`, and the returned blob set knows every item below
`bounds.end` durable, so the next operation can start (`commit_ready`).

Premises: a world at rest, the blob partition is not the store partition, the blob set holds
every item below `bounds.end` and knows every item below `k` durable, and `PathEnv`.
Outcomes. Ok or Err: `commitPost`. Panic: never. Crash: backing of `k` and old entries.
Div: never (the call terminates).
-/
theorem commit_model
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) :
    wp (Inner.commit.closure_0 j) (commitPost G lo home j k w) w := by
  have hquiet : ∀ w₂ w₃, CommitPre G lo home k w w₂ →
      QuietStep home (Backed G lo) w₂ w₃ → CommitPre G lo home k w w₃ :=
    fun _ _ h h' => h.step h'
  unfold Inner.commit.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, wp_withDrops, M.onDrop_pure_bind,
    wp_onDrop, wp_withDrop, start_sync_call, pure_bind, wp_bind,
    wp_await]
  refine wp_mono (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh j.checkpoint.metadata hap)
    ?_ False.elim ?_ False.elim
  · rintro r w₁ ⟨hk₁, hres⟩
    cases r with
    | Err e =>
      obtain ⟨hold₁, hrest₁, hbuf₁⟩ := hres
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      exact exit_drops _ _ _ false true (CommitPre G lo home k w) hquiet hrest₁
        (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩) ⟨hk₁, hold₁⟩ _
        (fun _ h => ⟨h.1, h.2, fun j' hj => by cases hj⟩) (fun _ h => h)
    | Ok x =>
      obtain ⟨blobs', hd⟩ := x
      have hdq := hres.drop
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrops]
      refine wp_mono (await_spec hres) ?_ False.elim ?_ False.elim
      · rintro r₂ w₂ ⟨hkept₂, hkeep₂, hrest₂, hk₂, hback, hheld, hwh₂, hap₂⟩
        cases r₂ with
        | Err e =>
          simp only [Post.bind_ok, pure_bind, hdq,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            commonware_storage.journal.Error.From_commonware_runtime_Error.from]
          exact exit_drops _ _ _ true true (CommitPre G lo home k w) hquiet hrest₂ (fun _ => hwh₂)
            (fun _ => ⟨h2, bufs_left hap₂.bufs, fun _ => hap₂.out⟩) ⟨hk₂, hkept₂.2⟩ _
            (fun _ h => ⟨h.1, h.2, fun j' hj => by cases hj⟩) (fun _ h => h)
        | Ok u =>
          cases u
          simp only [Post.bind_ok, pure_bind, hdq, mark_durable_eq, wp_pure]
          refine ⟨hk₂, hkept₂.2, fun j' hj => ?_⟩
          cases hj
          exact ⟨hback rfl, hrest₂, hkept₂, hkeep₂, hheld rfl, rfl, rfl, rfl, rfl, hap₂⟩
      · rintro w₂ ⟨hold₂, hk₂⟩
        exact ⟨hk₂, hold₂⟩
  · rintro w₁ ⟨hold₁, hk₁⟩
    exact ⟨hk₁, hold₁⟩

omit [PathEnv] in
/-- The post of `commit` keeps the checkpoint a safe under-estimate when the durable
watermark was at most `k`. -/
theorem commitPost_safe {k : U64} {w w' : World}
    (hwm : CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) k) w)
    (hop : CrashSafe (Opens home.partition) w)
    (hk : CrashSafe (fun d => Backed G lo d k) w')
    (ho : Old (copiesView home.partition) w w') :
    Journal.Model.Safe G lo home w' :=
  ⟨⟨k, Old.crashSafe (P := fun e => Journal.WmLe e k) ho.copies_durable hwm, hk⟩,
    ho.copies_opens hop⟩

/--
The awaited `Inner::commit` at the model storage keeps the checkpoint a safe under-estimate
of the blobs: in every crash state of every world it stops in, some position is at least the
durable watermark and is backed.

Premises: those of `commit_model`, every crash state of the start shows a durable watermark
of at most `k` and reopens the checkpoint store. Outcomes. Ok or Err: `Safe`. Panic: never.
Crash: `Safe`. Div: never.
-/
theorem commit_safe
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2)
    (hwm : CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) k) w)
    (hop : CrashSafe (Opens home.partition) w) :
    wp (do let fut ← Inner.commit j; Future.await fut)
      { ok := fun _ w' => Journal.Model.Safe G lo home w',
        crash := fun w' => Journal.Model.Safe G lo home w' } w := by
  rw [commit_call, pure_bind, wp_await]
  exact wp_mono (commit_model j k hr hpart hh hap h2)
    (fun _ _ h => commitPost_safe hwm hop h.1 h.2.1)
    id (fun _ h => commitPost_safe hwm hop h.1 h.2) False.elim

/-! ## The handle that `start_sync` returns -/

/--
What the handle of `start_sync` is when the staged watermark already covers the request: the
watermark handle is ready, so the returned handle is the data handle. It resolves when the
data sync does, whatever became of the earlier advance that staged the watermark. Ok of
this handle does not say that the staged watermark is durable. The inline comment in
`Inner::start_sync` ("Completion requires both the data and the selected watermark to be
durable") does not hold in this case. The public docs of `Journal::start_sync` do.

The async block owes the drops of both handles until its first poll and the drop of the
watermark handle while it awaits the data handle. Premise: the data handle drops without
effect: its future owes nothing where it stands, as the handle of a started sync
(`SyncOf.drop`). Then every one of those drops runs nothing, and the block is the await of
the data handle in scopes that owe nothing, then, after Ok, the await of the ready watermark
handle, whose budget check can yield once.
-/
theorem start_sync_handle_ready (data : Handle Unit) (hq0 : M.cancel data.fut = pure ()) :
    Inner.start_sync.closure_0.closure_0 (E := Storage) (A := A) data readyOk =
      M.onDrops [pure (), pure ()]
        (do
          let r ← M.withDrops [pure ()] (commonware_runtime.utils.handle.Handle.await data)
          match r with
          | .Ok () => M.withDrops [pure ()] (commonware_runtime.utils.handle.Handle.await readyOk)
          | .Err e => pure (.Err e)) := by
  have hq : commonware_runtime.utils.handle.Handle.drop data = pure () := hq0
  have hr : commonware_runtime.utils.handle.Handle.drop readyOk = pure () :=
    commonware_runtime.utils.handle.Handle.drop_ready_quiet _
  unfold Inner.start_sync.closure_0.closure_0
  simp only [hq, hr, seqRight_eq_bind, pure_bind, ite_true]
  rw [M.onDrops_pure_bind]
  refine congrArg (M.onDrops [pure (), pure ()]) ?_
  congr 1
  funext r
  cases r with
  | Ok u =>
    cases u
    simp only [core.ops.try_trait.Try.branch, pure_bind, bind_pure, ite_self]
  | Err e =>
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]

/--
Awaiting the handle of `start_sync` when the staged watermark already covered the request,
at the model storage. The watermark handle is ready, so the await is the await of the data
handle, then the budget check of the ready handle, which can yield once: the post of
`await_spec` holds there too (`awaitPost_skip`). Ok says every crash state backs every item
below `n`. It does not say that the staged watermark is durable.

Premises: the data handle completes a sync that covers `n` (`SyncOf`), and `PathEnv`.
Outcomes. Ok or Err: `awaitPost`. Panic: never. Crash: old entries and the backing of `k`.
Div: never (`awaitPost` has the default `div := False`).
-/
theorem ready_handle_await_model
    {st : Store} {blobs : Writable Storage} {data : Handle Unit}
    {n k : U64} {w₀ w : World} (hs : SyncOf G lo home st blobs data n k w₀ w) :
    wp (commonware_runtime.utils.handle.Handle.await
        ⟨Inner.start_sync.closure_0.closure_0 (E := Storage) (A := A) data readyOk⟩)
      (awaitPost G lo home st blobs n k w₀) w := by
  rw [commonware_runtime.utils.handle.Handle.await_mk, start_sync_handle_ready data hs.drop,
    wp_onDrops, wp_bind, wp_withDrops]
  refine wp_mono (await_spec hs) (fun r w' hq => ?_) id (fun _ h => h) id
  simp only [Post.bind_ok]
  cases r with
  | Ok u =>
    cases u
    rw [wp_withDrops]
    exact commonware_runtime.utils.handle.Handle.wp_await_ready_of
      (fun j => (awaitPost_skip hq j).1) (fun j => (awaitPost_skip hq j).2)
  | Err e => rw [wp_pure]; exact hq

/-! ## Chaining: what `commit` hands to the next operation -/

/--
After `commit` returns Ok, the journal is ready for `Inner::sync` or another `commit`, with
every item below `bounds.end` known durable. `commitPost` re-establishes every field of
`SyncReady`, so the operations chain.
-/
theorem commit_ready
    {j j' : Inner Storage A} {k : U64} {w w' : World}
    (hr : SyncReady G lo home j k w) (hpost : (commitPost G lo home j k w).ok (.Ok j') w') :
    SyncReady G lo home j' j.bounds.«end» w' := by
  obtain ⟨-, -, hok⟩ := hpost
  obtain ⟨-, hrest, hkept, hkeep, hh', hcp, hbd, -, -, hap'⟩ := hok j' rfl
  refine ⟨hrest, hr.part, ?_, ?_, ?_, ?_, ?_, hap'⟩
  · rw [hcp]
    exact (hkept.liveRest hr.live hr.home hr.rest.rest hrest.rest hkeep).1
  · rw [hcp]
    exact hr.home
  · rw [hcp]
    exact hr.room
  · rw [hcp]
    exact hr.keys
  · rw [hbd]
    exact hh'

/-- After `commit` returns Ok, every crash state shows a durable watermark of at most
`bounds.end`, when it showed one of at most `k` before and `k` is at most `bounds.end`. -/
theorem commit_wm
    {j j' : Inner Storage A} {k : U64} {w w' : World}
    (hwm : CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) k) w)
    (hle : RInt.toInt k ≤ RInt.toInt j.bounds.«end»)
    (hpost : (commitPost G lo home j k w).ok (.Ok j') w') :
    CrashSafe (fun d => Journal.WmLe ((storeContract 0).durable home d) j.bounds.«end») w' :=
  Old.crashSafe (P := fun e => Journal.WmLe e j.bounds.«end») hpost.2.1.copies_durable
    (fun d hd => (hwm d hd).mono hle)

omit [PathEnv] in
/--
`Inner::commit` writes no cell of a checkpoint store whose buffers lie apart from its blob set:
on Ok the cells the buffers of such a store read in the world of the call are kept.

Premises: those of `commit_model`, and a store `st` whose buffers are valid with the tip of the
tail and reach no count cell and no cell of the tip or the pages of the blob set
(`Apart st j.blobs w`).
Outcomes. Ok: `Buf.Keeps` of the buffer cells of `st` from `w`. Err: nothing claimed. Panic,
crash, divergence: nothing claimed here (`commit_model` states them).
-/
theorem commit_keeps
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) (st : Store)
    (haps : Apart st j.blobs w) :
    wp (Inner.commit.closure_0 j)
      { ok := fun r w' => ∀ j', r = .Ok j' →
          Buf.Keeps (Buf.foot w ((storeContract 0).handles st)) w w'
        panic := True, crash := fun _ => True, div := True } w := by
  have hquiet : ∀ w₂ w₃, CommitPre G lo home k w w₂ →
      QuietStep home (Backed G lo) w₂ w₃ → CommitPre G lo home k w w₃ :=
    fun _ _ h h' => h.step h'
  unfold Inner.commit.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, wp_withDrops, M.onDrop_pure_bind,
    wp_onDrop, wp_withDrop, start_sync_call, pure_bind, wp_bind, wp_await]
  refine wp_mono (Journal.wp_and
      (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh j.checkpoint.metadata hap)
      (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh st haps)) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  rintro r w₁ ⟨⟨hk₁, hres⟩, -, hres'⟩
  cases r with
  | Err e =>
    obtain ⟨hold₁, hrest₁, hbuf₁⟩ := hres
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact exit_drops _ _ _ false true (CommitPre G lo home k w) hquiet hrest₁
      (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩) ⟨hk₁, hold₁⟩ _
      (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrop,
      wp_withDrops]
    refine wp_mono (Journal.wp_and (await_spec hres) (await_spec hres')) ?_ (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    rintro r₂ w₂ ⟨⟨hkept₂, -, hrest₂, hk₂, -, -, hwh₂, hap₂⟩, -, hkeepS, -⟩
    cases r₂ with
    | Err e =>
      simp only [Post.bind_ok, pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact exit_drops _ _ _ true true (CommitPre G lo home k w) hquiet hrest₂ (fun _ => hwh₂)
        (fun _ => ⟨h2, bufs_left hap₂.bufs, fun _ => hap₂.out⟩) ⟨hk₂, hkept₂.2⟩ _
        (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
    | Ok u =>
      cases u
      simp only [Post.bind_ok, pure_bind, mark_durable_eq, wp_pure]
      exact fun _ _ => hkeepS

end walk

end Commonware.Proofs.FixedJournal.R3Live
