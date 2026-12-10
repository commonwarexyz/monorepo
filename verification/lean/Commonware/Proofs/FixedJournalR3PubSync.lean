import Commonware.Proofs.FixedJournalR3PubJoinPoll

/-!
# `Recovery::sync` at the model storage

`Recovery::sync` of `storage/src/journal/contiguous/fixed.rs` on its generated body, at the
model storage `Storage` with the checkpoint store of `storeContract n`:

```text
 sync_pending            first half: pendingSyncs_of_join, from syncJoinLaw (the generated
                         try_join_all of the sync futures of flushed writers),
                         then BTreeMap::extend (Std)
 checkpoint.persist      the commit of the store, with its frame on the blobs
 error exits             the destructors of the fields of the recovery, from a world at rest
                         (rec_exit). After a failed sync_pending, with syncs in flight:
                         busy_exit from a tame world (FixedJournalR3PubSyncExit.lean)
```

Ordering claim (a): the end is persisted as watermark only after every recovered blob is
durable (`recovery_sync_order`), and the checkpoint stays a safe under-estimate of the bytes
on disk (`recovery_sync_safe`). Both are in FixedJournalR3PubSyncExit.lean, after the busy
destructors they need. There is no blob set bundle: the destructors and the commit
are theorems at the model storage.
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
  {Bk : Disk → U64 → Prop}

/-! ## Destructors at the model storage -/

/-- A destructor that writes nothing, at the model storage with `storeContract n`: a quiet
step from a world at rest into a world at rest, and a quiet step at a crash inside it. -/
abbrev QuietM (home : Config Unit) (Bk : Disk → U64 → Prop) (m : M Unit) : Prop :=
  QuietDrop home Bk (Rest home) m

/-- The drop of the storage handle does nothing. -/
theorem quiet_ctx (x : Storage) : QuietM home Bk (core.mem.drop_glue x) := Model.quiet_ctx x

/-- The drop of a blob handle is a close, which adds no crash state. -/
theorem quiet_blob (x : SBlob Storage) : QuietM home Bk (core.mem.drop_glue x) :=
  Model.quiet_blob x

/-- The destructor of a recovering writer gives back one reference of the `Arc` of its blob
handle, the blob closing at the release of the last one, then releases its tip. Premises: the
count cell holds a reference, and the handles of the tip are valid, do not reach the count cell
and reach cells of `cs` only. -/
theorem quiet_wr (wr : Wr Storage) (cs : List Nat) :
    Model.QuietOn home Bk (fun w => wr.blob.Alive w ∧ Buf.Bufs w (PagedInv.handles wr) ∧
        wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr) ∧
        ∀ c ∈ Buf.foot w (PagedInv.handles wr), c ∈ cs)
      (wr.blob.strong.id :: cs) (core.mem.drop_glue wr) :=
  quiet_drop_wr Model.quiet_blob (fun _ _ _ hr hs => hr.stays hs) wr cs

/-- The destructor of the recovered writers drops each in key order. Premises: they can drop one
after another (`DropW`), and `cs` holds the cells their drops change. -/
theorem quiet_pending (m : FixedRecovery.Pending Storage) (cs : List Nat) :
    Model.QuietOn home Bk (fun w => DropW (m.entries.map (·.2)) w ∧
        ∀ c ∈ dropCells (m.entries.map (·.2)) w, c ∈ cs) cs (core.mem.drop_glue m) :=
  Model.quiet_pending m cs

/-- The generated destructor of a `Writable` (`Model.drop_writable`). Premises: it holds its
counts and can drop (`Model.WritableHeld`), and `cs` holds the cells its tip and its pages
reach. -/
theorem quiet_writable (blobs : Writable Storage) (cs : List Nat) :
    Model.QuietOn home Bk
      (fun w => Model.WritableHeld blobs w ∧ ∀ c ∈ Model.dropFoot blobs w, c ∈ cs)
      (Model.writableCells blobs ++ cs) (core.mem.drop_glue blobs) :=
  Model.drop_writable blobs cs

section cache

variable [PathEnv]

/-- The drop of a page cache handle runs nothing (`PathEnv.drop_cache`). -/
theorem quiet_cache (c : Cache) : QuietM home Bk (core.mem.drop_glue c) := Model.quiet_cache c

/-- The destructor of a journal configuration drops its page cache handle. -/
theorem quiet_cfg (cfg : JCfg) : QuietM home Bk (core.mem.drop_glue cfg) :=
  quiet_cache cfg.page_cache

/-- The destructor of a blob partition handle: the context and the page cache handle. -/
theorem quiet_partition (p : Partition Storage) : QuietM home Bk (core.mem.drop_glue p) :=
  Steps.bind quietSeq (quiet_ctx p.context) fun _ => quiet_cache p.page_cache

/--
The error exit of a recovery method at the model storage: the fields of the recovery that
are still owned drop. A world predicate that quiet steps keep holds wherever the exit stops.
It starts in a world at rest.

Premises: writers that drop can drop one after another (`DropW`). A checkpoint that drops has
two copies whose buffers are valid, and when writers drop after it, none of the cells their
drops change (count cells and the cells of their tips) is a cell of those buffers.
-/
theorem rec_exit (r : Recovery Storage A) {β : Type} (ret : β) (f1 f2 f3 f4 f5 : Bool)
    (P : World → Prop)
    (hP : ∀ w₂ w₃, P w₂ → QuietStep home Bk w₂ w₃ → P w₃)
    {w₁ : World} (hr : Rest home w₁) (h : P w₁)
    (hpend : f5 = true → DropW (r.pending.entries.map (·.2)) w₁)
    (hcp : f3 = true → r.checkpoint.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w₁ (bufsOf r.checkpoint.metadata._0) ∧ (f5 = true →
        ∀ c ∈ dropCells (r.pending.entries.map (·.2)) w₁,
          c ∉ Buf.foot w₁ (bufsOf r.checkpoint.metadata._0)))
    (Q : Post β) (hok : ∀ w', P w' → Q.ok ret w') (hcrash : ∀ w', P w' → Q.crash w') :
    wp (do
      let _ ← core.mem.drop_glue_if f1 r.context
      let _ ← core.mem.drop_glue_if f2 r.cfg
      let _ ← core.mem.drop_glue_if f3 r.checkpoint
      let _ ← core.mem.drop_glue_if f4 r.partition
      let _ ← core.mem.drop_glue_if f5 r.pending
      pure ret) Q w₁ :=
  by
  rw [drop_glue_if_pure (x := r.context) rfl, drop_glue_if_pure (x := r.cfg) rfl,
    drop_glue_if_pure (Model.partition_glue r.partition), pure_bind, pure_bind]
  simp only [pure_bind]
  have hfin : ∀ w₂, Rest home w₂ → P w₂ → (f5 = true → DropW (r.pending.entries.map (·.2)) w₂) →
      wp (do let _ ← core.mem.drop_glue_if f5 r.pending; pure ret) Q w₂ :=
    fun w₂ hr₂ h₂ hp₂ => Model.drop_if_then_on
      (quiet_pending r.pending (dropCells (r.pending.entries.map (·.2)) w₂)) f5 _ Q P hP hr₂
      (fun h5 => ⟨hp₂ h5, fun _ h => h⟩) h₂ hcrash fun w₃ _ h₃ _ => by rw [wp_pure]; exact hok w₃ h₃
  cases f3 with
  | false =>
    rw [show core.mem.drop_glue_if false r.checkpoint = pure () from rfl, pure_bind]
    exact hfin w₁ hr h hpend
  | true =>
    obtain ⟨h2, hb, hout⟩ := hcp rfl
    exact Model.drop_if_then_on (Model.drop_checkpoint r.checkpoint h2 _) true _ Q P hP hr
      (fun _ => ⟨hb, rfl⟩) h hcrash fun w₂ hr₂ h₂ hc₂ =>
        hfin w₂ hr₂ h₂ fun h5 => ((hpend h5).keep hc₂ fun c hc hm => hout h5 c hc hm).1

end cache

/-! ## `sync_pending` -/

/--
Two computations that start with the same step. A fact about the first, for a postcondition
`QS`, gives a fact about the second when the continuations compare after every step.
-/
theorem wp_bind_mono {α β γ : Type} {m : M α} {k : α → M β} {k' : α → M γ} {QS : Post β}
    {Q : Post γ} {w : World} (h : wp (m >>= k) QS w)
    (hk : ∀ a w₁, wp (k a) QS w₁ → wp (k' a) Q w₁) (hp : QS.panic → Q.panic)
    (hc : ∀ w', QS.crash w' → Q.crash w') (hd : QS.div → Q.div) : wp (m >>= k') Q w := by
  rw [wp_bind] at h ⊢
  exact wp_mono h hk hp hc hd

section sync

variable [PathEnv]

/-- What `sync_pending` returns: `syncAllPost` for the recovery with another map of
writers. Wherever it stops every crash state backs `k` and shows old checkpoint copies. Ok is
at rest with the store usable, and every crash state backs `e`. An error leaves the requests
of the dropped syncs in flight, each through a blob handle of a writer of `r.pending` on an
object outside the partition of the store, on a well formed disk. The writers of the map
returned can drop one after another (`DropW`), and their drops change only cells the drops of
the writers of `r.pending` change in `w`. Of the cells of `w` only those cells changed. -/
def pendingPost (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (r : Recovery Storage A)
    (k e : U64) (w : World) : Post (core.result.Result Unit JError × Recovery Storage A) where
  ok x w' := Old (copiesView home.partition) w w' ∧ CrashSafe (fun d => Backed G lo d k) w' ∧
    (match x.1 with
      | .Ok _ => HomeKept n home w w' ∧ Rest home w' ∧ CrashSafe (fun d => Backed G lo d e) w'
      | .Err _ => (∀ q ∈ w'.pending,
            q.req.Inside fun i => handleIds r.pending.entries i ∧ NotIn home.partition w'.disk i) ∧
          w'.disk.WellFormed) ∧
    (∃ p', x.2 = { r with pending := p' } ∧ DropW (p'.entries.map (·.2)) w' ∧
        ∀ c ∈ dropCells (p'.entries.map (·.2)) w', c ∈ dropCells (r.pending.entries.map (·.2)) w) ∧
    Buf.CellsOut (dropCells (r.pending.entries.map (·.2)) w) w w'
  crash w' := Old (copiesView home.partition) w w' ∧ CrashSafe (fun d => Backed G lo d k) w'

omit [PathEnv] in
/-- An insert of a key that the entries do not hold adds one entry and keeps the others. -/
theorem insertEntry_perm {K V : Type} [Ord K] (k : K) (v : V) :
    ∀ es : List (K × V), (Commonware.Std.Collections.insertEntry k v es).1 = none →
      (Commonware.Std.Collections.insertEntry k v es).2.Perm ((k, v) :: es)
  | [], _ => List.Perm.refl _
  | (k', v') :: t, h => by
    unfold Commonware.Std.Collections.insertEntry at h ⊢
    cases hc : compare k k' with
    | lt => simp only [hc]; exact List.Perm.refl _
    | eq => simp only [hc] at h; cases h
    | gt =>
      simp only [hc] at h ⊢
      exact ((insertEntry_perm k v t h).cons (k', v')).trans (List.Perm.swap _ _ _)

omit [PathEnv] in
/-- Inserting fresh items keeps every entry and adds the items. -/
theorem insertAll_perm {K V : Type} [Ord K] :
    ∀ (xs es : List (K × V)), Commonware.Std.Collections.Fresh es xs →
      (Commonware.Std.Collections.insertAll es xs).Perm (es ++ xs)
  | [], es, _ => by simp [Commonware.Std.Collections.insertAll]
  | kv :: t, es, h => by
    obtain ⟨h1, h2⟩ := h
    show (Commonware.Std.Collections.insertAll
      (Commonware.Std.Collections.insertEntry kv.1 kv.2 es).2 t).Perm (es ++ kv :: t)
    refine (insertAll_perm t _ h2).trans
      (((insertEntry_perm kv.1 kv.2 es h1).append_right t).trans ?_)
    exact List.perm_middle.symm

omit [PathEnv] in
/--
`Recovery::sync_pending` on its generated body at the model storage. Wherever it stops every
crash state backs `k` and shows old checkpoint copies. It changes only the map of writers,
whose writers hold their counts on every return. Ok: at rest, the store usable, and every
crash state backs `e`. Err: the requests of the syncs that `try_join_all` dropped may be in
flight. It does not panic. Partial: the await of the generated `try_join_all` is a poll loop
that the model can run forever (`syncJoinLaw`).
Premises: every writer of the map flushed (`Flushed`: a restriction, see `RecSyncReady`), the
writers are apart (`PendApart`), and fewer than `2^64` of them. The first half is
`pendingSyncs_of_join`.
`BTreeMap::extend` is the Std body (`extend_eq_of_fresh`): the joined writers have fresh
keys, so it drops nothing. For every `lent`, the drops of the caller that a drop of the future
runs: a run never runs them.
-/
theorem sync_pending_spec [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (r : Recovery Storage A) (k e : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hp : Pend G lo r.pending k e w)
    (hfl : ∀ x ∈ r.pending.entries, PagedInv.Flushed x.2) (ha : PendApart r.pending w)
    (hlen : r.pending.entries.length < 2 ^ 64) {lent : List (Recovery Storage A → M Unit)} :
    wp (Recovery.sync_pending.closure_0 r lent) { pendingPost n G lo home r k e w with div := True }
      w := by
  have h : wp (pendingSyncs A r.pending) _ w :=
    pendingSyncs_of_join (n := n) (lo := lo) r.pending k e w hr hpart hp hfl ha hlen
  unfold pendingSyncs at h
  unfold Recovery.sync_pending.closure_0
  rw [M.onDrops_pure_bind, wp_onDrops]
  dsimp only
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  intro t6 w₁ h
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  intro v1 w₂ h
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  intro t5 w₃ h
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  intro v2 w₄ h
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  rintro ⟨futs, t43⟩ w₅ h
  dsimp only at h ⊢
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  intro v3 w₆ h
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  intro joined w₇ h
  rw [wp_withDrops_bind]
  refine wp_bind_mono h ?_ False.elim (fun _ h => h) id
  intro res w₈ h
  rw [wp_pure] at h
  obtain ⟨hold, hk, hres, hheld', hin, hcells⟩ := h
  cases res with
  | Ok v =>
    obtain ⟨hhome, hrest, hback', hfresh⟩ := hres
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      alloc.collections.btree.map.BTreeMap.extend_eq_of_fresh v3 v hfresh, wp_pure]
    have hperm : ((Commonware.Std.Collections.insertAll v3.entries v.toList).map (·.2)).Perm
        (v3.entries.map (·.2) ++ syncedWriters (.Ok v)) := by
      rw [syncedWriters, ← List.map_append]
      exact (insertAll_perm _ _ hfresh).map _
    exact ⟨hold, hk, ⟨hhome, hrest, hback'⟩,
      ⟨_, rfl, hheld'.perm hperm.symm, fun c hc => hin c (dropCells_sub
        (fun y hy => ⟨y, hperm.mem_iff.mp hy, rfl, rfl⟩) c hc)⟩, hcells⟩
  | Err e =>
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
      commonware_storage.journal.Error.From_commonware_runtime_Error.from, wp_pure]
    simp only [syncedWriters, List.append_nil] at hheld' hin
    exact ⟨hold, hk, hres, ⟨v3, rfl, hheld', hin⟩, hcells⟩

/-! ## `Recovery::sync` -/

/--
What a caller of `Recovery::sync` must hold at the model storage. The world is at rest and
the blob partition is not the partition of the store. The checkpoint store is usable, was
opened with `home` and has room for one commit. The writers hold every item below
`bounds.end` and every crash state backs `k` (`Pend`), every buffered byte of each reached
its blob (`Flushed`, as `Tailed` gives through `Sealable`), and the map has fewer than
`2^64` entries. `Flushed` restricts the callers covered: it holds of the writers
`open_recovery`, `truncate` and the sync of a completed blob leave, and fails once
`Recovery::append` (fixed.rs 742) leaves an item in a tip, as the rebuild of the offsets of
the contiguous variable journal does before it calls `sync` (variable.rs 1399, 2176). `fits`
is the proviso of the store contract for the one commit of `persist`: the entries fit one page
of the store. The writers
are apart (`PendApart`: they hold their counts, their tips are valid, no count cell is a cell
of a tip buffer, two tips reach no common cell, keys and blob handles distinct), the store's
buffers are valid, and no cell the drop of a writer changes (its count cell and the cells of
its tip) is a cell of the store's buffers.
-/
structure RecSyncReady
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (r : Recovery Storage A) (k : U64) (w : World) : Prop where
  rest : Rest home w
  part : G.part ≠ home.partition
  live : (storeContract n).Live r.checkpoint.metadata w
  home_eq : ((storeContract n).abs r.checkpoint.metadata).home = home
  room : 0 < ((storeContract n).abs r.checkpoint.metadata).headroom
  pend : Pend G lo r.pending k r.bounds.«end» w
  flushed : ∀ x ∈ r.pending.entries, PagedInv.Flushed x.2
  count : r.pending.entries.length < 2 ^ 64
  fits : (storeContract n).Fits (persistS (storeContract n) r.checkpoint
    r.cfg.items_per_blob.val r.bounds.start r.bounds.«end»).metadata
  writers : PendApart r.pending w
  bufs : Buf.Bufs w ((storeContract n).handles r.checkpoint.metadata)
  apart : ∀ c ∈ dropCells (r.pending.entries.map (·.2)) w,
    c ∉ Buf.foot w ((storeContract n).handles r.checkpoint.metadata)

/-- The checkpoint entries `Recovery::sync` commits: the boundary and the end as watermark. -/
noncomputable def recSyncEntries
    (n : Nat) (r : Recovery Storage A) : CpEntries :=
  persisted ((storeContract n).abs r.checkpoint.metadata).staged r.cfg.items_per_blob.val
    r.bounds.start r.bounds.«end»

/-- The store handle whose commit `Recovery::sync` makes: the checkpoint of `r` with the
boundary and the end staged as watermark. -/
noncomputable def recSyncStore
    (n : Nat) (r : Recovery Storage A) : Store :=
  (persistS (storeContract n) r.checkpoint r.cfg.items_per_blob.val r.bounds.start
    r.bounds.«end»).metadata

/-- Ordering claim (a) for `Recovery::sync` between the world `w` of the call and a world
`w'` it stops in: `CommitOrder` for the entries it commits and `bounds.end`, up to the
copies of a torn image of its commit that verifies, over the copies the store keeps in `w`. -/
abbrev RecSyncOrder
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (r : Recovery Storage A) (k : U64) (w w' : World) : Prop :=
  CommitOrder n G lo home (recSyncEntries n r) r.bounds.«end» k
    (TornView (recSyncStore n r) w) w w'

omit [PathEnv] in
/--
`Checkpoint::persist` with its blob frame, from a world at rest, with no checksum proviso.
Ok: the commit post of the store. Err and crash: every crash state shows old entries, the
committed ones, or the torn image of this commit that verifies. No backing of the blob
partition is lost, and a return is at rest.
-/
theorem persist_both_safe
    (hpart : G.part ≠ home.partition) (cp : Checkpoint Storage)
    (ipb b wm : U64) {w : World} (hlive : (storeContract n).Live cp.metadata w)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hr : Rest home w) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (Post.and (Post.and (commitPostSafe (storeContract n) cp w
        (persisted ((storeContract n).abs cp.metadata).staged ipb b wm)
          ((storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w))
        (framePost _ (Backed G lo) w)) (restPost _ (Rest home))) w := by
  refine wp_and (wp_and (persist_safe (storeContract n) cp ipb b wm hlive hroom hfit) ?_) ?_
  · rw [persist_eq (storeContract n) _ _ _ _ ((storeContract n).valid_of_live _ _ hlive)]
    exact commit_frame (Model.syncFrame (lo := lo) hpart)
      (staged_persistS (storeContract n) cp ipb b wm) hlive hhome hroom hfit
  · rw [persist_eq (storeContract n) _ _ _ _ ((storeContract n).valid_of_live _ _ hlive)]
    exact commit_rest (Model.commitRest home) (staged_persistS (storeContract n) cp ipb b wm)
      hlive hhome hroom hfit hr

omit [PathEnv] in
/-- The error and crash clause of a commit of `cp` with no proviso, read with the view of
`home`: old, new, or the copies of the torn image of the commit of handle `s` from `w`. -/
theorem oldOrNewOr_home
    {cp : Checkpoint Storage} {s : Store} {w w' : World} {new : CpEntries}
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hs : s._0.partition = home.partition)
    (h : OldOrNewOr (Checkpoint.durableOf (storeContract n) cp) w w' new
      ((storeContract n).Torn s w)) :
    OldOrNewOr (dur n home) w w' new fun d => TornView s w (copiesView home.partition d) := by
  rw [durableOf_home hhome] at h
  exact h.mono fun _ ht => tornView_of ht hs

omit [PathEnv] in
/-- `Checkpoint::persist` changes, of the cells of `w`, only cells of the store's buffers,
on every return. Premises: those of the commit in `persist_both_safe`, and the store's
buffers are valid. -/
theorem persist_cells
    (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      { ok := fun _ w' => Buf.CellsOut (Buf.foot w ((storeContract n).handles cp.metadata)) w w',
        panic := True, crash := fun _ => True, div := True } w := by
  have hs := staged_persistS (storeContract n) cp ipb b wm
  have hv := (storeContract n).valid_of_live _ _ hlive
  have hh := Model.handles_persistS (n := n) cp ipb b wm
  rw [persist_eq (storeContract n) _ _ _ _ hv, sync_closure_eq (storeContract n), wp_bind]
  have h := (storeContract n).sync_bufs _ w [] (hs.2.1 w hlive) (by rw [hs.1 hv]; exact hroom)
    hfit (by rw [hh, List.append_nil]; exact hb)
  refine wp_mono h ?_ id (fun _ _ => trivial) id
  intro r w' hr'
  simp only [Post.bind_ok, wp_pure]
  rw [← hh]
  exact hr'.2.2.2.1

omit [PathEnv] in
theorem persist_call' (cp : Checkpoint Storage) (ipb b wm : U64) :
    Checkpoint.persist cp ipb b wm = pure (Checkpoint.persist.closure_0 cp ipb b wm) := rfl


end sync

end Commonware.Proofs.FixedJournal.R3Pub
