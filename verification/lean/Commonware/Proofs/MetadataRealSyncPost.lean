import Commonware.Proofs.MetadataRealSyncPlan
import Commonware.Proofs.MetadataRealCollision

/-!
# The ends of a commit against the post of `sync`

```text
 the commit stops                     what `sync` owes               lemma
 landed, handle s' committed          the Ok clause of syncPostU      sync_ok
 crash at a cut, torn states only     the crash clause                cut_post
 error, torn states only              the Err clause after the drop   fail_post
```

A torn state is a crash of the disk before the commit with a log on the target blob that is
within the commit log (`Allowed`). Such a state shows the entries of the copy at the cursor
or the staged entries, or it shows the collision on the target blob (`CollisionOn`). No
lemma here has a premise about the checksum.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Std.Collections (lookup)

variable {s : Store} {w v : World}

/-! ## Ok -/

/-- A commit that landed has landed in every world that differs only in cells and the oracle
position. -/
theorem Landed.stays {b : Bytes} {v' : World} {fp : List Nat} (hd : Landed s w v b)
    (hst : Buf.Stays fp v v') : Landed s w v' b := by
  obtain ⟨hdisk, hpend, hdone, hnext, -⟩ := hst
  refine ⟨by rw [hpend]; exact hd.idle, ⟨by rw [hdone, hnext]; exact hd.fresh.done,
    by rw [hpend, hnext]; exact hd.fresh.pending⟩, ?_⟩
  rw [hdisk]; exact hd.file

/-- After the commit landed, the committed handle is live and idle in the new world. -/
theorem Landed.live {s' : InnerS} (hl : LiveIdle s w) (hd : Landed s w v (newBytes s._0))
    (hc : Committed v s._0 s' (copiesOf w s._0 (cur s._0)) none) : LiveIdle ⟨s'⟩ v := by
  obtain ⟨f, g, hf, hdisk, hn, hlk, ht, hle, hvis, hp, hz⟩ := hd.file
  obtain ⟨ft, hft⟩ := hl.copies (tgt s._0) (tgt_lt_two _)
  obtain ⟨fc, hfc⟩ := hl.copies (cur s._0) hl.valid.cursor
  cases hf.symm.trans hft.file
  have hne := hl.cur_ne_tgt
  have htgt : HoldsCopy v.disk s._0.partition (tgt s._0) (copy s' (tgt s._0))
      (copiesOf v s' (tgt s._0)) g := by
    refine ⟨?_, hn.trans hft.name, hlk.trans hft.link, ht.trans hft.tentative,
      hle.trans hft.held, ?_, hvis.trans hc.data.symm, hp, by rw [hc.data]; exact hz⟩
    · rw [hc.blob, hdisk]
      exact Disk.files_setFile_self hf
    · intro j g' hj hg'
      rw [hc.blob] at hj
      rw [hdisk, Disk.files_setFile_of_ne hj] at hg'
      exact hft.alone j g' hj hg'
  have hkb : copiesOf v s' (cur s._0) = copiesOf w s._0 (cur s._0) := hc.kept_bytes
  have hcur : HoldsCopy v.disk s._0.partition (cur s._0) (copy s' (cur s._0))
      (copiesOf v s' (cur s._0)) fc := by
    rw [hkb, hc.kept]
    refine ⟨?_, hfc.name, hfc.link, hfc.tentative, hfc.held, ?_, hfc.bytes, hfc.pinned,
      hfc.last⟩
    · rw [hdisk, Disk.files_setFile_of_ne hne]
      exact hfc.file
    · intro j g' hj hg'
      by_cases hjt : j = tid s._0
      · subst hjt
        rw [hdisk, Disk.files_setFile_self hf] at hg'
        cases hg'
        rw [hn, hlk]
        exact hfc.alone _ f hj hf
      · rw [hdisk, Disk.files_setFile_of_ne hjt] at hg'
        exact hfc.alone j g' hj hg'
  refine ⟨hc.valid, hd.idle, hd.fresh, by rw [hc.pending]; rfl, fun i hi => ?_, hc.shows⟩
  show ∃ f, HoldsCopy v.disk s'.partition i (copy s' i) (copiesOf v s' i) f
  rw [hc.partition]
  rcases hl.valid.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩
  · rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h | h
    · exact ⟨fc, by rw [Nat.lt_one_iff.mp h, ← h0]; exact hcur⟩
    · exact ⟨g, by rw [h, ← h1]; exact htgt⟩
  · rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h | h
    · exact ⟨g, by rw [Nat.lt_one_iff.mp h, ← h0]; exact htgt⟩
    · exact ⟨fc, by rw [h, ← h1]; exact hcur⟩

/-- The Ok clause of `sync`: the committed handle is live, and every crash state shows the
staged entries. -/
theorem sync_ok {s' : InnerS} {kb : Bytes} (hl : LiveIdle s w) (hc : Committed v s._0 s' kb none)
    (hl' : LiveIdle ⟨s'⟩ v) : (syncPostU s w).ok (.Ok ⟨s'⟩) v := by
  refine ⟨hl', hc.map, hc.partition, ?_, fun d hd => ?_⟩
  · simp only [absOf, hc.next]
    omega
  · have h := hl'.durable hd
    simp only [hc.partition, hc.cursor, entriesOf, hc.data, hl.valid.copyOf_new] at h
    exact h

/-! ## Crash and error -/

/-- Every crash state of `v` shows the entries of the copy at the cursor or the staged
entries, or shows the collision on the target blob. -/
def Shows (w : World) (s : InnerS) (v : World) : Prop :=
  ∀ d, crashStates v d → OldNew w s d ∨ CollisionOn w s d

/-- Each torn state of the commit shows old or new entries, or is itself a disk with the
collision on the target blob. -/
theorem CrashOf.shows (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0)) :
    Shows w s._0 v := fun d hd =>
  let ⟨_, ha, hc⟩ := h d hd
  (hl.mid ha).crashed_or hl.valid hc

/-- The entries of the copy at the cursor are what every crash state before the commit
shows. -/
theorem Shows.oldOrNewOr (hl : LiveIdle s w) (h : Shows w s._0 v) :
    OldOrNewOr (durableOf s._0.partition) w v (stagedOf s._0) (CollisionOn w s._0) := by
  intro d hd
  obtain ⟨d0, hd0⟩ := hl.crashState
  rcases h d hd with (h | h) | h
  · exact .inl ⟨d0, hd0, by rw [h, hl.durable hd0]⟩
  · exact .inr (.inl h)
  · exact .inr (.inr h)

/-- The crash clause of `sync` at a world with torn states only. -/
theorem cut_post (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0)) :
    (syncPostU s w).crash v := (h.shows hl).oldOrNewOr hl

/-- What is left of `sync` once the handle the commit returned is dropped: hand the store
back, or convert the error and drop the store, which closes its two blob handles and releases
their buffers. -/
def afterCommit (x : RRes SyncHandle × InnerS) : M (core.result.Result Store MError) :=
  match x.1 with
  | .Ok _ => pure (.Ok ⟨x.2⟩)
  | .Err e => do
    core.mem.drop_glue (⟨x.2⟩ : Store)
    pure (.Err (.Runtime e))

/-- What is left of `sync` after the commit returned: `Inner::sync` drops the handle the
commit returned (storage.rs:360), then `afterCommit`. -/
def afterSync (x : RRes SyncHandle × InnerS) : M (core.result.Result Store MError) := do
  match x.1 with
  | .Ok hd => commonware_runtime.utils.handle.Handle.drop hd
  | .Err _ => pure ()
  afterCommit x

/-- The ready handle of a commit that started no sync drops without effect. -/
theorem afterSync_ready (s' : InnerS) :
    afterSync (.Ok readyHandle, s') = afterCommit (.Ok readyHandle, s') := by
  simp only [afterSync, readyHandle, commonware_runtime.utils.handle.Handle.drop_ready_quiet,
    pure_bind]

/-- After an error there is no handle to drop. -/
theorem afterSync_err (e : commonware_runtime.Error) (s' : InnerS) :
    afterSync (.Err e, s') = afterCommit (.Err e, s') := by
  simp only [afterSync]

/-- A commit in a world that buffer code leaves is the same commit. -/
theorem Commit.stays {l : List Mutation} {fp : List Nat} {v' : World} (hc : Commit s w v l)
    (hst : Buf.Stays fp v v') : Commit s w v' l :=
  ⟨by rw [hst.2.1]; exact hc.idle,
    ⟨by rw [hst.2.2.1, hst.2.2.2.1]; exact hc.fresh.done,
      by rw [hst.2.1, hst.2.2.2.1]; exact hc.fresh.pending⟩,
    by rw [hst.1]; exact hc.disk⟩

/-! ## Any post that accepts the ends of a commit -/

/--
What a post `Q` of `sync` on the idle handle `s` in world `w` must accept: the handle back
in `w` when nothing needs writing, the committed handle live and idle when the commit
landed, and an error in a world with torn states only and nothing in flight, or a crash in a
world with torn states only.
-/
structure SyncEnds (s : Store) (w : World) (Q : Post (core.result.Result Store MError)) :
    Prop where
  skip : planOf s._0 = .skip → Q.ok (.Ok s) w
  ok : ∀ s' v, Committed v s._0 s' (copiesOf w s._0 (cur s._0)) none → LiveIdle ⟨s'⟩ v →
    Q.ok (.Ok ⟨s'⟩) v
  err : ∀ (e : commonware_runtime.Error) v, v.pending = [] → CrashOf s w v (Allowed w s._0) →
    Q.ok (.Err (.Runtime e)) v
  crash : ∀ v, CrashOf s w v (Allowed w s._0) → Q.crash v

/--
The Err clause of `sync` when the commit failed in an idle world with torn states only. The
drop of the store closes blob handles, which changes no crash state, and releases the buffers
of the copies, which changes cells only, so it does not matter which handles the failed commit
left in the store. Each close completes before the next, so nothing is in flight when the
error returns.

Premises: the store `s'` the commit left has two copies whose buffers are valid in `v`.
-/
theorem fail_post_of {Q : Post (core.result.Result Store MError)} (hQ : SyncEnds s w Q)
    {l : List Mutation} (hc : Commit s w v l) (ha : Allowed w s._0 l)
    (e : commonware_runtime.Error) (s' : InnerS) (h2 : s'.state.blobs.size = 2)
    (hb : Buf.Bufs v (bufsOf s' ++ [])) : wp (afterCommit (.Err e, s')) Q v := by
  simp only [afterCommit]
  rw [wp_bind]
  refine wp_drop_store_idle ⟨s'⟩ h2 hc.idle hc.fresh hb _ fun v' hv' => ?_
  have h : CrashOf s w v' (Allowed w s._0) := fun d hd =>
    (hc.crashOf.mono fun l' hl' => hl' ▸ ha) d ((hv' d).mp hd)
  exact ⟨fun hi _ _ _ _ => by simp only [Post.bind_ok, wp_pure]; exact hQ.err e v' hi h,
    hQ.crash v' h⟩

/-- The post `Q`, and after an error nothing is in flight: every request the call issued has
completed. -/
def errIdle {α E : Type} (Q : Post (core.result.Result α E)) : Post (core.result.Result α E) :=
  { Q with ok := fun r w' => Q.ok r w' ∧ ∀ e, r = .Err e → w'.pending = [] }

/-- A post that accepts the ends of a commit still does when it also asks for nothing in flight
after an error. -/
theorem SyncEnds.errIdle {Q : Post (core.result.Result Store MError)} (hQ : SyncEnds s w Q) :
    SyncEnds s w (errIdle Q) where
  skip hp := ⟨hQ.skip hp, fun _ h => nomatch h⟩
  ok s' v hc hl := ⟨hQ.ok s' v hc hl, fun _ h => nomatch h⟩
  err e v hi h := ⟨hQ.err e v hi h, fun _ _ => hi⟩
  crash v h := hQ.crash v h

/-- The post `syncPostU` accepts the ends of a commit. -/
theorem syncEnds_u (hl : LiveIdle s w) : SyncEnds s w (syncPostU s w) where
  skip hp := by
    refine ⟨hl, rfl, rfl, Nat.le_succ _, fun d hd => ?_⟩
    show durableOf s._0.partition d = stagedOf s._0
    rw [hl.durable hd, hl.valid.plan_skip hp]
    rfl
  ok s' v hc hl' := sync_ok hl hc hl'
  err _ _ _ h := cut_post hl h
  crash _ h := cut_post hl h

/-- `fail_post_of` at `syncPostU`. -/
theorem fail_post (hl : LiveIdle s w) {l : List Mutation} (hc : Commit s w v l)
    (ha : Allowed w s._0 l) (e : commonware_runtime.Error) (s' : InnerS)
    (h2 : s'.state.blobs.size = 2) (hb : Buf.Bufs v (bufsOf s' ++ [])) :
    wp (afterCommit (.Err e, s')) (syncPostU s w) v :=
  fail_post_of (syncEnds_u hl) hc ha e s' h2 hb

end Commonware.Proofs.Metadata.Real
