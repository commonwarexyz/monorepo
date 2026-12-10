import Commonware.Proofs.JournalFields
import Commonware.Proofs.Glue.JournalModelFrame
import Commonware.Proofs.FixedJournalLawsRealFrame
import Commonware.Proofs.Durability
import Commonware.Proofs.MetadataRealCheckpointAlways

/-!
# `Inner::sync` at the model storage: the watermark is persisted after its blob sync

`Inner::sync` of `storage/src/journal/contiguous/fixed.rs`, extracted, run on the model
storage with the generated checkpoint store and the generated blob set. No hypothesis
stands for either of them.

```text
 w at rest, SyncReady: store usable, blob set holds bounds.end and knows k durable
   blobs.start_sync().await?        Model.start_sync_spec    old entries, k backed
   handle.await?                    Model.await_spec         store usable again, at rest
                                                             Ok: every crash state backs end
   barrier.mark_durable(end)        no effect
   checkpoint.persist(.., end)      one commit of the store  entries old or new, backing kept
                                    Model.commit_holds_cp    the blob set is left alone
 every error exit                   drop_writable, drop_checkpoint: blobs closed, nothing written
```

So in every world the call stops in, at a return or at a crash (`SyncOrder`):

- every crash state backs `k`,
- every crash state shows old checkpoint entries or the ones with watermark `bounds.end`,
- a crash state can show new entries only if every crash state backs `bounds.end`,
- every crash state reopens the checkpoint store, if every crash state of the world of the
  call did: the commit rewrites one copy and keeps the other (`opens_persist`).

`Backed G lo d n` is a statement about bytes: the pages of blob `lo` that hold the items
below `n` are on disk `d` under the name of the blob and validate. With `lo` the tail
blob it says nothing about sealed blobs.

`sync_safe` is the consequence in the operation shape of DESIGN.md section 7: the durable
watermark stays at or below a backed position in every crash state. After Ok the returned
journal is ready for the next call (`SyncDone.ready`), so calls of `Inner::sync` chain.
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom NamedHas BlobBacked)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/-! ## The backing is local to the blob partition -/

/-- A fact about the object linked under a name of partition `P` depends on `P` only. -/
theorem namedHas_localTo {P : String} {key : Bytes} (Q : Bytes → Prop) :
    Disk.LocalTo P (NamedHas ⟨P, key⟩ Q) := by
  rintro d d' hs ⟨id, g, hg, hn, hq⟩
  exact ⟨id, g, hs.left id g hg (Or.inl ⟨_, hn, rfl⟩), hn, hq⟩

/-- The backing of the blobs of a journal depends on its blob partition only. -/
theorem backed_localTo (G : Geom) (lo : Nat) (n : U64) :
    Disk.LocalTo G.part fun d => Backed G lo d n :=
  fun d d' hs h b hb hlt => namedHas_localTo _ d d' hs (h b hb hlt)

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## The commit of a checkpoint at the model storage -/

/-- The frame of a checkpoint commit on the blobs: the backing is local to the blob
partition, which is not the partition of the store. -/
theorem syncFrame (hpart : G.part ≠ home.partition) :
    SyncFrame (storeContract 0) home (Backed G lo) :=
  syncFrame_la home hpart (backed_localTo G lo)

/-- A checkpoint commit hands back a world at rest. -/
theorem commitRest
    (home : Config Unit) : CommitRest (storeContract 0) home (Rest home) :=
  commitRest_la (fun _ => False) home

/-! ## What a caller of `Inner::sync` holds -/

section ready


/--
What a caller of `Inner::sync` must hold at the model storage.

- `rest`: nothing is pending, tickets are fresh, the disk is well formed.
- `part`: the blob partition is not the partition of the checkpoint store.
- `live`, `home`, `room`: the checkpoint store is usable, was opened with `home` and has
  room for one commit.
- `keys`: the store stages only the three keys of a checkpoint, so a commit fits one page.
- `holds`: the blob set holds every item below `bounds.end` in its tail blob and knows
  every item below `k` durable (`Holds`).
- `apart`: the store's buffers and the tail's are valid together, and the count cells of the
  blob set are no cells of the store's buffers (`Apart`).
-/
structure SyncReady
    (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage A) (k : U64)
    (w : World) : Prop where
  rest : Rest home w
  part : G.part ≠ home.partition
  live : (storeContract 0).Live j.checkpoint.metadata w
  home : ((storeContract 0).abs j.checkpoint.metadata).home = home
  room : 0 < ((storeContract 0).abs j.checkpoint.metadata).headroom
  keys : CpKeys ((storeContract 0).abs j.checkpoint.metadata).staged
  holds : Holds G lo j.blobs j.bounds.«end» k w
  apart : Apart j.checkpoint.metadata j.blobs w

end ready

/--
The CRC proviso of the one commit of `Inner::sync`: no crash disk holds a torn image of the
copy that the commit of `persist` writes that verifies, is neither the old nor the new copy and
is chosen at reopen (`tornAt`). It guards "old or new
entries, never a mix" when the commit fails or the process dies inside it. It is a statement
about the bytes of one commit and no theorem gives it for CRC-32. `w` is the world of the
call, whose copies the commit replaces.
-/
def SyncCrc
    (j : Inner Storage A) (w : World) : Prop :=
  (storeContract 0).Crc
    (persistS (storeContract 0) j.checkpoint j.perBlob j.bounds.start j.bounds.«end»).metadata
    w

/-- The checkpoint entries `Inner::sync` commits: the boundary and `bounds.end` as
watermark. -/
noncomputable def syncEntries
    (j : Inner Storage A) : CpEntries :=
  persisted ((storeContract 0).abs j.checkpoint.metadata).staged j.perBlob j.bounds.start
    j.bounds.«end»

/--
Ordering claim (a) between the world `w` of the call and a world `w'` it stops in. Every
crash state backs `k`, the position the blob set knew durable. Every crash state shows old
checkpoint entries or `syncEntries`. A crash state can show entries that are not old only
if every crash state backs `bounds.end`: the watermark is persisted only after the blob sync
it describes completed. And every crash state reopens the checkpoint store.
-/
def SyncOrder
    (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage A) (k : U64)
    (w w' : World) : Prop :=
  CrashSafe (fun d => Backed G lo d k) w' ∧
    OldOrNew ((storeContract 0).durable home) w w' (syncEntries j) ∧
    (Old ((storeContract 0).durable home) w w' ∨
      CrashSafe (fun d => Backed G lo d j.bounds.«end») w') ∧
    CrashSafe (Opens home.partition) w'

section done


/--
What an Ok return of `Inner::sync` adds, for the returned journal `j'` in the world `w'`.

- `bounds`, `rest`: the bounds are unchanged and the world is at rest.
- `live`, `home_eq`, `staged`, `room`: the checkpoint store is usable, is the store of `home`,
  stages the committed entries and used at most one commit of its room.
- `holds`: the blob set holds every item below `bounds.end` and knows all of them durable.
- `durable`, `backed`: every crash state shows the committed entries, whose watermark is
  `bounds.end`, and backs `bounds.end`.
- `apart`: the store and the blob set are apart (`Apart`).
- `opens`: every crash state reopens the checkpoint store.
- `ipb`: the items per blob are unchanged.
- `quiet`: the store holds no started sync, so its next sync starts from rest.
-/
structure SyncDone
    (G : Geom) (lo : Nat) (home : Config Unit) (j j' : Inner Storage A)
    (w' : World) : Prop where
  bounds : j'.bounds = j.bounds
  rest : Rest home w'
  live : (storeContract 0).Live j'.checkpoint.metadata w'
  home_eq : ((storeContract 0).abs j'.checkpoint.metadata).home = home
  staged : ((storeContract 0).abs j'.checkpoint.metadata).staged = syncEntries j
  room : ((storeContract 0).abs j.checkpoint.metadata).headroom ≤
    ((storeContract 0).abs j'.checkpoint.metadata).headroom + 1
  holds : Holds G lo j'.blobs j.bounds.«end» j.bounds.«end» w'
  durable : CrashSafe (fun d => (storeContract 0).durable home d = syncEntries j) w'
  backed : CrashSafe (fun d => Backed G lo d j.bounds.«end») w'
  apart : Apart j'.checkpoint.metadata j'.blobs w'
  opens : CrashSafe (Opens home.partition) w'
  ipb : j'.items_per_blob = j.items_per_blob
  quiet : (storeContract 0).inflight j'.checkpoint.metadata w' = none

end done

/-- Before the commit: the backing of `k` and old checkpoint copies. -/
theorem SyncOrder.of_old
    {j : Inner Storage A} {k : U64} {w w' : World}
    (hop : CrashSafe (Opens home.partition) w)
    (hk : CrashSafe (fun d => Backed G lo d k) w') (ho : Old (copiesView home.partition) w w') :
    SyncOrder G lo home j k w w' :=
  ⟨hk, ho.copies_durable.oldOrNew _, Or.inl ho.copies_durable, ho.copies_opens hop⟩

/-- The ordering claim survives a later step that writes nothing. -/
theorem SyncOrder.step
    {j : Inner Storage A} {k : U64} {w w₂ w₃ : World}
    (h : SyncOrder G lo home j k w w₂) (hs : QuietStep home (Backed G lo) w₂ w₃) :
    SyncOrder G lo home j k w w₃ := by
  refine ⟨hs.2 _ h.1, oldOrNew_then_old h.2.1 hs.old, ?_, hs.1.copies_opens h.2.2.2⟩
  rcases h.2.2.1 with hold | hback
  · exact Or.inl (Old.trans hold hs.old)
  · exact Or.inr (hs.2 _ hback)

/-! ## Staging keeps the store's buffers -/

/-- A mark of a modified key changes no copy's buffer. -/
theorem data_markAt (a : Array Wrap) (i j : Nat) (k : U64) :
    ((markAt a i k).getD j noCopy).data = (a.getD j noCopy).data := by
  unfold markAt
  split
  · rename_i h
    by_cases hij : i = j
    · subst hij
      simp [Array.getD, h, mark]
    · simp [Array.getD, Array.getElem_set, hij]
  · rfl

/-- `put` changes no copy's buffer. -/
theorem bufsOf_putS (s : Store) (k : U64) (v : V64) : bufsOf (putS s k v)._0 = bufsOf s._0 := by
  simp only [putS]
  split
  · simp only [bufsOf, copy]
    rw [data_markAt, data_markAt, data_markAt, data_markAt]
  · rfl

/-- `remove` changes no copy's buffer. -/
theorem bufsOf_removeS (s : Store) (k : U64) : bufsOf (removeS s k)._0 = bufsOf s._0 := by
  simp only [removeS]
  split <;> rfl

/-- The staging of `persist` keeps the store's buffers. -/
theorem handles_persistS
    {n : Nat} (cp : Checkpoint Storage) (ipb b wm : U64) :
    (storeContract n).handles (persistS (storeContract n) cp ipb b wm).metadata =
      (storeContract n).handles cp.metadata := by
  show bufsOf (persistS (storeContract n) cp ipb b wm).metadata._0 = bufsOf cp.metadata._0
  have hh : bufsOf (hintS (storeContract n) cp ipb b).metadata._0 = bufsOf cp.metadata._0 := by
    unfold hintS
    split
    · split
      · exact bufsOf_removeS _ _
      · rfl
    · split
      · exact bufsOf_putS _ _ _
      · rfl
  unfold persistS wmS
  split
  · exact (bufsOf_putS _ _ _).trans hh
  · exact hh

theorem start_sync_call (blobs : Writable Storage) :
    Writable.start_sync blobs = pure (Writable.start_sync.closure_0 blobs) := rfl

/-- Calling `Inner::sync` runs nothing. -/
theorem sync_call (j : Inner Storage A) : Inner.sync j = pure (Inner.sync.closure_0 j) := rfl

section walk


/-- The postcondition of ordering claim (a): `SyncOrder` wherever the call stops, and
`SyncDone` after Ok. The call does not panic and does not diverge. -/
def syncPost
    (G : Geom) (lo : Nat) (home : Config Unit) (j : Inner Storage A) (k : U64)
    (w : World) : Post (core.result.Result (Inner Storage A) JError) where
  ok r w' := SyncOrder G lo home j k w w' ∧ ∀ j', r = .Ok j' → SyncDone G lo home j j' w'
  crash w' := SyncOrder G lo home j k w w'

/--
The error exit of a journal method at the model storage: the parts of the journal that are
still owned drop, the blob set first. A world predicate that quiet steps keep holds wherever
the exit stops.

Premises: a blob set that drops holds its counts and can drop (`WritableHeld`). A checkpoint
that drops has two copies whose buffers are valid, and when the blob set drops before it, none
of the count cells of the blob set and none of the cells its tip and its pages reach is a cell
of those buffers.
-/
theorem exit_drops
    (blobs : Writable Storage) (cp : Checkpoint Storage)
    (ret : core.result.Result (Inner Storage A) JError) (f1 f2 : Bool) (P : World → Prop)
    (hP : ∀ w₂ w₃, P w₂ → QuietStep home (Backed G lo) w₂ w₃ → P w₃) {w₁ : World}
    (hr : Rest home w₁) (hb : f1 = true → WritableHeld blobs w₁)
    (hcp : f2 = true → cp.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w₁ ((storeContract 0).handles cp.metadata) ∧
      (f1 = true → ∀ c ∈ writableCells blobs ++ dropFoot blobs w₁,
        c ∉ Buf.foot w₁ ((storeContract 0).handles cp.metadata)))
    (h : P w₁) (Q : Post (core.result.Result (Inner Storage A) JError))
    (hok : ∀ w', P w' → Q.ok ret w') (hcrash : ∀ w', P w' → Q.crash w') :
    wp (do
      let _ ← core.mem.drop_glue_if f1 blobs
      let _ ← core.mem.drop_glue_if f2 cp
      pure ret) Q w₁ := by
  have hfin : ∀ w₂, Rest home w₂ → P w₂ → (f2 = true → cp.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w₂ ((storeContract 0).handles cp.metadata)) →
      wp (do let _ ← core.mem.drop_glue_if f2 cp; pure ret) Q w₂ := by
    intro w₂ hr₂ h₂ hc₂
    cases f2 with
    | false =>
      rw [show core.mem.drop_glue_if false cp = pure () from rfl, pure_bind, wp_pure]
      exact hok w₂ h₂
    | true =>
      obtain ⟨h2, hbc⟩ := hc₂ rfl
      exact drop_if_then_on (drop_checkpoint cp h2 _) true _ Q P hP hr₂ (fun _ => ⟨hbc, rfl⟩) h₂
        hcrash fun w₃ _ h₃ _ => by rw [wp_pure]; exact hok w₃ h₃
  cases f1 with
  | false =>
    rw [show core.mem.drop_glue_if false blobs = pure () from rfl, pure_bind]
    exact hfin w₁ hr h fun hf => ⟨(hcp hf).1, (hcp hf).2.1⟩
  | true =>
    refine drop_if_then_on (drop_writable blobs (dropFoot blobs w₁)) true _ Q P hP hr
      (fun hf => ⟨hb hf, fun _ h => h⟩) h hcrash fun w₂ hr₂ h₂ hc₂ => hfin w₂ hr₂ h₂ fun hf => ?_
    obtain ⟨h2, hbc, hout⟩ := hcp hf
    exact ⟨h2, (Buf.frame hbc ⟨hc₂.1, fun c hc => hc₂.2 c (Buf.foot_lt hbc c hc)
      fun hm => hout rfl c hm hc⟩).1⟩

/-- The checkpoint that `persist` stages has the buffers of `cp` (`handles_persistS`): their
validity and a run that kept their cells carry over. -/
theorem persist_frame
    {n : Nat} (cp : Checkpoint Storage) (ipb b wm : U64) {w w' : World}
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata))
    (hk : Buf.Keeps (Buf.foot w ((storeContract n).handles cp.metadata)) w w') :
    Buf.Bufs w (bufsOf (persistS (storeContract n) cp ipb b wm).metadata._0 ++ []) ∧
    Buf.Keeps (Buf.foot w (bufsOf (persistS (storeContract n) cp ipb b wm).metadata._0 ++ []))
      w w' := by
  have hhx := handles_persistS (n := n) cp ipb b wm
  rw [List.append_nil]
  exact ⟨(congrArg (Buf.Bufs w) hhx).mpr hb,
    (congrArg (fun hs => Buf.Keeps (Buf.foot w hs) w w') hhx).mpr hk⟩

/--
In every world the generated `Inner::sync` stops in, a crash state shows the new watermark
only if every crash state has the bytes of every item below it in valid pages of the tail
blob.

Premises: `SyncReady` (a world at rest, a usable checkpoint store with room, a blob set that
holds `bounds.end` and knows `k` durable), the CRC proviso `SyncCrc` of the one commit, and
every crash state of the starting world reopens the checkpoint store.

Outcomes. Ok or Err: `SyncOrder`, and after Ok `SyncDone`: every crash state shows the
committed entries and backs `bounds.end`, the world is at rest, the store is usable. Panic:
never. Crash: `SyncOrder`. Divergence: never.
-/
theorem sync_order
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hcrc : SyncCrc j w)
    (hop : CrashSafe (Opens home.partition) w) :
    wp (Inner.sync.closure_0 j) (syncPost G lo home j k w) w := by
  have hquiet : ∀ w₂ w₃, SyncOrder G lo home j k w w₂ →
      QuietStep home (Backed G lo) w₂ w₃ → SyncOrder G lo home j k w w₃ :=
    fun _ _ h h' => h.step h'
  have hexit : ∀ (e : JError) (w' : World), SyncOrder G lo home j k w w' →
      SyncOrder G lo home j k w w' ∧ ∀ j', (core.result.Result.Err e :
        core.result.Result (Inner Storage A) JError) = .Ok j' → SyncDone G lo home j j' w' :=
    fun _ _ h => ⟨h, fun _ hj => nomatch hj⟩
  have h2 : j.checkpoint.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, wp_withDrops, M.onDrop_pure_bind,
    wp_onDrop, wp_withDrop, start_sync_call, pure_bind, wp_bind,
    wp_await]
  refine wp_mono (start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest hr.holds
    j.checkpoint.metadata hr.apart) ?_ False.elim ?_ False.elim
  · rintro r w₁ ⟨hk₁, hres⟩
    cases r with
    | Err e =>
      obtain ⟨hold₁, hrest₁, hbuf₁⟩ := hres
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      exact exit_drops _ _ _ _ _ (fun w' => SyncOrder G lo home j k w w') hquiet hrest₁
        (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩)
        (SyncOrder.of_old hop hk₁ hold₁) _ (hexit _) (fun _ h => h)
    | Ok x =>
      obtain ⟨blobs', hd⟩ := x
      have hdq := hres.drop
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrops]
      refine wp_mono (await_spec hres) ?_ False.elim ?_ False.elim
      · rintro r₂ w₂ ⟨hkept₂, hkeep₂, hrest₂, hk₂, hback, hholds, hheld₂, hap₂⟩
        cases r₂ with
        | Err e =>
          simp only [Post.bind_ok, pure_bind, hdq,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            commonware_storage.journal.Error.From_commonware_runtime_Error.from]
          exact exit_drops _ _ _ _ _ (fun w' => SyncOrder G lo home j k w w') hquiet hrest₂
            (fun _ => hheld₂) (fun _ => ⟨h2, bufs_left hap₂.bufs, fun _ => hap₂.out⟩)
            (SyncOrder.of_old hop hk₂ hkept₂.2) _ (hexit _) (fun _ h => h)
        | Ok u =>
          cases u
          have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
            (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
          have hback₂ := hback rfl
          have hfit := FixedJournal.Real.fits_persist_la hlive₂ hr.keys j.perBlob
            j.bounds.start j.bounds.«end»
          have hkeep : wp (Checkpoint.persist.closure_0 j.checkpoint j.perBlob
              j.bounds.start j.bounds.«end»)
              { ok := fun r w' => Holds G lo blobs' j.bounds.«end» j.bounds.«end» w' ∧
                  ∀ c, r = .Ok c → Apart c.metadata blobs' w',
                panic := True, crash := fun _ => True, div := True } w₂ := by
            rw [persist_eq (storeContract 0) _ _ _ _ ((storeContract 0).valid_of_live _ _ hlive₂)]
            exact commit_holds_cp hr.part (staged_persistS (storeContract 0) j.checkpoint
              j.perBlob j.bounds.start j.bounds.«end») hlive₂ hr.home hr.room hfit
              hrest₂ (hholds rfl) (hap₂.congr (handles_persistS _ _ _ _))
          simp only [Post.bind_ok, pure_bind, hdq, mark_durable_eq,
            core.num.nonzero.NonZero.get, persist_call, wp_bind, wp_withDrops, wp_await]
          have hpf := persist_frame j.checkpoint j.perBlob j.bounds.start
            j.bounds.«end» (bufs_left hr.apart.bufs) hkeep₂
          have hcrc₂ : (storeContract 0).Crc (persistS (storeContract 0) j.checkpoint
              j.perBlob j.bounds.start j.bounds.«end»).metadata w₂ :=
            (storeCrc_frame 0 hpf.1 hpf.2).mpr hcrc
          have hopens := opens_persist (n := 0) j.checkpoint j.perBlob j.bounds.start
            j.bounds.«end» hlive₂ hr.room hfit hr.home (hkept₂.2.copies_opens hop)
          refine wp_mono (wp_and (wp_and (persist_both (syncFrame (lo := lo) hr.part)
            (commitRest home) j.checkpoint j.perBlob j.bounds.start j.bounds.«end»
            hlive₂ hr.home hr.room hfit hrest₂) hkeep) hopens) ?_ (fun h => h.1.1.1.1.elim) ?_
            (fun h => h.1.1.1.1.elim)
          · rintro r₃ w₃ ⟨⟨⟨⟨hcommit, hframe⟩, hrest₃⟩, hholds₃⟩, hop₃⟩
            have hop₃' : CrashSafe (Opens home.partition) w₃ := by
              cases r₃ with
              | Ok _ => exact hop₃
              | Err _ => exact fun d hd => (hop₃ d hd).resolve_right fun ht => hcrc₂ d ht
            have hafter : OldOrNew ((storeContract 0).durable home) w₂ w₃ (syncEntries j) →
                SyncOrder G lo home j k w w₃ := fun h =>
              ⟨hframe _ hk₂, oldOrNew_of_old_then hkept₂.old h, Or.inr (hframe _ hback₂), hop₃'⟩
            cases r₃ with
            | Ok cp' =>
              have hnew : CrashSafe (fun d => (storeContract 0).durable home d = syncEntries j) w₃ := by
                have hnew := hcommit.2.2.2.2.2
                rw [durableOf_home hr.home] at hnew
                exact hnew
              simp only [Post.bind_ok, pure_bind, wp_pure]
              refine ⟨hafter (OldOrNew.of_new hnew), fun j' hj => ?_⟩
              cases hj
              exact ⟨rfl, hrest₃, hcommit.1, hcommit.2.2.1.trans hr.home, hcommit.2.1,
                hcommit.2.2.2.2.1, hholds₃.1, hnew, hframe _ hback₂, hholds₃.2 _ rfl, hop₃, rfl,
                hcommit.2.2.2.1⟩
            | Err e =>
              have hcommit' : OldOrNew ((storeContract 0).durable home) w₂ w₃ (syncEntries j) := by
                have := hcommit
                simp only [Checkpoint.commitPost, durableOf_home hr.home] at this
                exact this hcrc₂
              simp only [Post.bind_ok, pure_bind,
                core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
              exact exit_drops _ _ _ _ _ (fun w' => SyncOrder G lo home j k w w') hquiet
                hrest₃ (fun _ => hholds₃.1.held) (by intro h; cases h) (hafter hcommit') _
                (hexit _) (fun _ h => h)
          · rintro w₃ ⟨⟨⟨⟨hcommit, hframe⟩, -⟩, -⟩, hop₃⟩
            have hcommit' : OldOrNew ((storeContract 0).durable home) w₂ w₃ (syncEntries j) := by
              have := hcommit
              simp only [Checkpoint.commitPost, durableOf_home hr.home] at this
              exact this hcrc₂
            exact ⟨hframe _ hk₂, oldOrNew_of_old_then hkept₂.old hcommit', Or.inr (hframe _ hback₂),
              fun d hd => (hop₃ d hd).resolve_right fun ht => hcrc₂ d ht⟩
      · rintro w₂ ⟨hold₂, hk₂⟩
        exact SyncOrder.of_old hop hk₂ hold₂
  · rintro w₁ ⟨hold₁, hk₁⟩
    exact SyncOrder.of_old hop hk₁ hold₁

/-! ## The checkpoint stays a safe under-estimate -/

/--
The checkpoint is a safe under-estimate of the blobs in every crash state: some position is
at least every durable watermark and is backed by every crash state. `checkpoint.rs`:
"recovery may find more durable data than the checkpoint claims, never less." And every
crash state reopens the checkpoint store: `Metadata::init` does not return
`Error::Corruption` (`Opens`), so the durable watermark is what a reopen loads.
-/
def Safe
    (G : Geom) (lo : Nat) (home : Config Unit) (w : World) : Prop :=
  (∃ b : U64, CrashSafe (fun d => WmLe ((storeContract 0).durable home d) b) w ∧
    CrashSafe (fun d => Backed G lo d b) w) ∧ CrashSafe (Opens home.partition) w

/-- A ready journal whose durable watermark is at most `k` is a safe under-estimate. -/
theorem SyncReady.safe
    {j : Inner Storage A} {k : U64} {w : World}
    (hr : SyncReady G lo home j k w)
    (hwm : CrashSafe (fun d => WmLe ((storeContract 0).durable home d) k) w)
    (hop : CrashSafe (Opens home.partition) w) : Safe G lo home w :=
  ⟨⟨k, hwm, holds_backed hr.holds⟩, hop⟩

/-- The ordering claim keeps the checkpoint a safe under-estimate, when the watermark was at
most the position `k` that the blob set knew durable. -/
theorem SyncOrder.safe
    {j : Inner Storage A} {k : U64} {w w' : World}
    (hwm : CrashSafe (fun d => WmLe ((storeContract 0).durable home d) k) w)
    (h : SyncOrder G lo home j k w w') : Safe G lo home w' := by
  have hnew : wmOf (syncEntries j) = some j.bounds.«end» := wmOf_persisted _ _ _ _
  refine ⟨?_, h.2.2.2⟩
  rcases h.2.2.1 with hold | hback
  · exact ⟨k, Old.crashSafe (P := fun e => WmLe e k) hold hwm, h.1⟩
  · by_cases hle : RInt.toInt k ≤ RInt.toInt j.bounds.«end»
    · refine ⟨j.bounds.«end», ?_, hback⟩
      refine OldOrNew.crashSafe (P := fun e => WmLe e j.bounds.«end») h.2.1
        (fun d hd => (hwm d hd).mono hle) ?_
      intro n hn
      rw [hnew] at hn
      cases hn
      exact Int.le_refl _
    · refine ⟨k, ?_, h.1⟩
      refine OldOrNew.crashSafe (P := fun e => WmLe e k) h.2.1 hwm ?_
      intro n hn
      rw [hnew] at hn
      cases hn
      omega

/--
After the generated `Inner::sync`, awaited, on the model storage, in every crash state the
checkpoint store reopens, its durable watermark is at or below a position whose items are on
disk in valid pages of the tail blob, and the items below `k`, the position the blob set
knew durable before the call, are still on disk, wherever the call stopped.

Premises: `SyncReady`, the CRC proviso `SyncCrc` of the one commit, a durable watermark of
at most `k` in every crash state of the starting world, and every crash state of the
starting world reopens the checkpoint store (with `SyncReady` the last two make the starting
world `Safe`: `SyncReady.safe`). No hypothesis stands for the checkpoint store or for the
blob set: both are the generated code.

Outcomes. Ok or Err: `Safe` in the world of the return, and every crash state backs `k`.
Panic: never. Crash: the same in the world of the crash. Divergence: never. A death between
two waits: `R3MainAlways.sync_safe_always`.

It covers a call from a world with nothing pending, so no other task has a request in
flight. The backing is that of the tail blob.
-/
theorem sync_safe
    (j : Inner Storage A) (k : U64) {w : World} (hr : SyncReady G lo home j k w)
    (hcrc : SyncCrc j w) (hwm : CrashSafe (fun d => WmLe ((storeContract 0).durable home d) k) w)
    (hop : CrashSafe (Opens home.partition) w) :
    wp (do let fut ← Inner.sync j; Future.await fut)
      { ok := fun _ w' => Safe G lo home w' ∧ CrashSafe (fun d => Backed G lo d k) w',
        crash := fun w' => Safe G lo home w' ∧ CrashSafe (fun d => Backed G lo d k) w' } w := by
  rw [sync_call, pure_bind, wp_await]
  exact wp_mono (sync_order j k hr hcrc hop) (fun _ _ h => ⟨h.1.safe hwm, h.1.1⟩) id
    (fun _ h => ⟨h.safe hwm, h.1⟩) id

/--
After an Ok return of `Inner::sync` the returned journal is ready for the next call, with
every item below `bounds.end` known durable, and the durable watermark is `bounds.end` in
every crash state. With the reopen of every crash state that `SyncOrder` gives, `sync_order`
and `sync_safe` apply again.

Premises: the blob partition is not the partition of the store, the checkpoint staged only
the three keys of a checkpoint before the call and had room for two commits.
-/
theorem SyncDone.ready
    {j j' : Inner Storage A} {w' : World} (hd : SyncDone G lo home j j' w')
    (hpart : G.part ≠ home.partition)
    (hkeys : CpKeys ((storeContract 0).abs j.checkpoint.metadata).staged)
    (hroom : 1 < ((storeContract 0).abs j.checkpoint.metadata).headroom) :
    SyncReady G lo home j' j.bounds.«end» w' ∧
      CrashSafe (fun d => WmLe ((storeContract 0).durable home d) j.bounds.«end») w' := by
  refine ⟨⟨hd.rest, hpart, hd.live, hd.home_eq, ?_, ?_, ?_, hd.apart⟩, fun d hc => ?_⟩
  · have := hd.room
    omega
  · rw [hd.staged]
    exact hkeys.persisted _ _ _
  · rw [hd.bounds]
    exact hd.holds
  · show WmLe ((storeContract 0).durable home d) j.bounds.«end»
    rw [hd.durable d hc]
    intro n hn
    rw [show wmOf (syncEntries j) = some j.bounds.«end» from wmOf_persisted _ _ _ _] at hn
    cases hn
    exact Int.le_refl _

end walk

end Commonware.Proofs.Journal.Model
