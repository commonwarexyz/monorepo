import Commonware.Proofs.FixedJournalLawsRealOps
import Commonware.Proofs.FixedJournalLawsFrameRoom
import Commonware.Proofs.FixedJournalSteps
import Commonware.Proofs.MetadataRealInitMain

/-!
# A commit and an open of the checkpoint store return in a world at rest

`CommitRest` (`FixedJournalEnv.lean`) is a hypothesis on a store contract. Here it is a
theorem at `storeContract N`, the contract of the extracted store at the model storage, for
every `N` and the world predicate `RestJ J home`, and so is the same fact for an open
(`init_kept`, `open_ok_rest`).

```text
 part of RestJ            why it holds when the call returns
 well formed disk, J      every run keeps them                      stable_kept
 linksAgree, fresh        every run keeps them                      stable_linksAgree, stable_fresh
 nothing pending, sync    every request of sync is awaited at once  sync_calm
 nothing pending, init    Ok: the handle is live and idle           init_safe
                          Err: nothing pending                      init_safe
```

`sync_calm` follows the proof of the frame of a commit (`MetadataRealFrame.lean`): the
rule of `write_next_version` reduces a commit to its storage requests, and each request is
issued and awaited (`Calm`). It holds from every live handle, also one with a started sync.
`sync_calm_rest` adds a predicate of the disk that every request other than an open keeps:
a commit opens no blob.
-/

namespace Commonware.Proofs.FixedJournal.RealOps

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner Metadata)

/-! ## Computations that await every request they issue -/

/-- A disk predicate that the completion of every request other than an open keeps. A
commit issues writes, resizes, syncs and closes only. -/
def KeptByBlobOps (I : Disk → Prop) : Prop :=
  ∀ (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat) (inflight : List Request)
    (choice : Nat → Nat), (∀ p n vlo vhi, req ≠ .open p n vlo vhi) → I d →
    I (d.complete req mark fate inflight choice).2.1

theorem keptByBlobOps_true : KeptByBlobOps fun _ => True := fun _ _ _ _ _ _ _ _ => trivial

/-- The world a computation returns in has nothing pending, fresh tickets and a disk with
`I`. Nothing is said about a run that dies, panics or diverges. -/
def calmPost (I : Disk → Prop) (α : Type) : Post α where
  ok _ w' := w'.pending = [] ∧ w'.Fresh ∧ I w'.disk
  panic := True
  crash _ := True
  div := True

/-- From a world with nothing pending, fresh tickets and a disk with `I` the computation
returns in such a world. -/
def Calm {α : Type} (I : Disk → Prop) (m : M α) : Prop :=
  ∀ w : World, w.pending = [] → w.Fresh → I w.disk → wp m (calmPost I α) w

variable {I : Disk → Prop}

theorem calm_pure {α : Type} (a : α) : Calm I (pure a : M α) := by
  intro w hi hf hd
  rw [wp_pure]
  exact ⟨hi, hf, hd⟩

theorem Calm.bind {α β : Type} {m : M α} {k : α → M β} (hm : Calm I m)
    (hk : ∀ a, Calm I (k a)) : Calm I (m >>= k) := by
  intro w hi hf hd
  rw [wp_bind]
  exact wp_mono (hm w hi hf hd) (fun a w' h => hk a w' h.1 h.2.1 h.2.2) (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)

/-- A request with a unit reply that is issued and awaited at once, when it is no open and no
close (a close takes effect at its issue). -/
theorem calm_issueUnit (hI : KeptByBlobOps I) (req : Request)
    (hreq : ∀ p n vlo vhi, req ≠ .open p n vlo vhi) (hr : req.instant = false := by rfl) :
    Calm I (do awaitUnit (← M.issue req)) := by
  intro w hi hf hd
  rw [wp_issue_awaitUnit hi hf req _ hr]
  split
  · trivial
  · split
    · trivial
    · split
      · exact ⟨hi, hf.after req, hI _ req _ _ _ _ hreq hd⟩
      · trivial

theorem calm_close (hI : KeptByBlobOps I) (b : Blob) : Calm I b.close := by
  intro w hi hf hd
  rw [wp_close hi hf]
  exact ⟨hi, hf.closed _, hI w.disk (.close b.id) 0 none [] (fun _ => 0)
    (fun _ _ _ _ h => by cases h) hd⟩

/-- The drop of wrappers whose buffers are valid, from a world with nothing pending, fresh
tickets and a disk with `I`: each close takes effect at once, and the release of a buffer
changes cells only. It returns in such a world. -/
theorem calm_dropWraps (hI : KeptByBlobOps I) (l : List Wrap) {w : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs w (dataOf l ++ hs)) (hi : w.pending = []) (hf : w.Fresh) (hd : I w.disk) :
    wp (dropWraps l) (calmPost I Unit) w := by
  rw [wp_def, result_dropWraps l hb, ← wp_def]
  induction l generalizing w with
  | nil =>
    simp only [Commonware.Std.dropAll]
    rw [wp_pure]
    exact ⟨hi, hf, hd⟩
  | cons wr rest ih =>
    simp only [Commonware.Std.dropAll]
    rw [wp_bind]
    refine wp_drop_wrap wr hi hf hb _ ?_
    intro v' hst hb' _ _
    have hd' : I (w.closed wr.blob.id).disk :=
      hI _ (.close wr.blob.id) 0 none [] (fun _ => 0) (fun _ _ _ _ h => by cases h) hd
    exact ih hb' (by rw [hst.2.1, World.closed_pending, hi]) (fresh_stays (hf.closed _) hst)
      (by rw [hst.1]; exact hd')

/-- The drop of a store with two copies whose buffers are valid, then a return, from a world
with nothing pending, fresh tickets and a disk with `I`: it returns in such a world. -/
theorem calm_drop_store (hI : KeptByBlobOps I) {β : Type} (s : Store) (x : β) {w : World}
    (h2 : s._0.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf s._0 ++ []))
    (hi : w.pending = []) (hf : w.Fresh) (hd : I w.disk) :
    wp (core.mem.drop_glue s >>= fun _ => pure x) (calmPost I β) w := by
  rw [drop_glue_store_wraps, wp_bind, wp_erase]
  rw [← dataOf_blobs h2] at hb
  refine wp_mono (calm_dropWraps hI _ hb hi hf hd) ?_ (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)
  intro _ w' h
  simp only [Post.bind_ok, wp_pure]
  exact h

theorem calm_writeFut (hI : KeptByBlobOps I) (b : Blob) (off : U64) (bytes : Bytes)
    (sync : Bool) : Calm I (writeFut b off bytes sync) :=
  Calm.bind (by rw [Blob.write_at]; exact calm_issueUnit hI _ fun _ _ _ _ h => by cases h)
    fun _ => calm_pure _

theorem calm_resizeFut (hI : KeptByBlobOps I) (b : Blob) (len : U64) :
    Calm I (resizeFut b len) :=
  Calm.bind (by rw [Blob.resize]; exact calm_issueUnit hI _ fun _ _ _ _ h => by cases h)
    fun _ => calm_pure _

theorem calm_syncFut (hI : KeptByBlobOps I) (b : Blob) : Calm I (syncFut b) :=
  Calm.bind (by rw [Blob.sync]; exact calm_issueUnit hI _ fun _ _ _ _ h => by cases h)
    fun _ => calm_pure _

theorem calm_wholeOps (hI : KeptByBlobOps I) (b : Blob) (bytes : Bytes) :
    Calm I (wholeOps b bytes false) := by
  unfold wholeOps
  refine (calm_writeFut hI b _ _ _).bind fun r => ?_
  cases r with
  | Err e => exact calm_pure _
  | Ok _ => exact calm_pure _

theorem calm_shrinkOps (hI : KeptByBlobOps I) (b : Blob) (bytes : Bytes) :
    Calm I (shrinkOps b bytes false) := by
  unfold shrinkOps
  refine (calm_writeFut hI b _ _ _).bind fun r => ?_
  cases r with
  | Err e => exact calm_pure _
  | Ok _ =>
    refine (calm_resizeFut hI b _).bind fun r => ?_
    cases r with
    | Err e => exact calm_pure _
    | Ok _ =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      refine (calm_syncFut hI b).bind fun r => ?_
      cases r with
      | Err e => exact calm_pure _
      | Ok _ => exact calm_pure _

/-! ## A commit returns in a world with nothing pending -/

/-- `sync` on an idle handle returns in a world with nothing pending, fresh tickets and a
disk with `I`. -/
theorem sync_calm_idle (hI : KeptByBlobOps I) (hw : WriteRule) {s : Store}
    {v : World} (hl : LiveIdle s v) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hd : I v.disk) : wp (Metadata.sync.closure_0 s) (calmPost I _) v := by
  refine sync_reduce s hl.quiet v _ ?_
  refine hw s._0 false v _ hl hfit ?_ ?_
  · simp only [absOf] at hroom
    omega
  · have hops : ∀ m : M (RRes (Option SyncHandle)), Calm I m →
        (∀ w1, Buf.Stays (Buf.foot v (bufsOf s._0)) v w1 → True) ∧ ∀ w1,
        Aside (bufsOf s._0) [.mut (copy s._0 (cur s._0)).data] v w1 →
        wp m (commitPost [] v s._0 ((calmPost I _).bind afterCommit))
          w1 := by
      intro m hm
      refine ⟨fun _ _ => trivial, fun w1 ha => ?_⟩
      refine wp_mono (hm w1 (by rw [ha.pending]; exact hl.idle) (ha.fresh hl.fresh)
        (by rw [ha.disk]; exact hd)) ?_ id (fun _ h => h) id
      intro r w' hr
      cases r with
      | Ok sy =>
        rintro s' w'' ⟨_, hd', hp', hdo', hn', -⟩ _ _ _ _ _ _
        simp only [Post.bind_ok, afterCommit, wp_pure]
        exact ⟨by rw [hp']; exact hr.1, ⟨by rw [hdo', hn']; exact hr.2.1.done,
          by rw [hp', hn']; exact hr.2.1.pending⟩, by rw [hd']; exact hr.2.2⟩
      | Err e =>
        rintro s' w'' ⟨_, hst⟩ hsb hb _ _ _ _
        simp only [Post.bind_ok, afterCommit]
        exact calm_drop_store hI ⟨s'⟩ _ (hsb.two hl.valid.two) hb (by rw [hst.2.1]; exact hr.1)
          (fresh_stays hr.2.1 hst) (by rw [hst.1]; exact hr.2.2)
    cases planOf s._0 with
    | skip =>
      simp only [Post.bind_ok, afterSync_ready, afterCommit, wp_pure]
      exact ⟨hl.idle, hl.fresh, hd⟩
    | whole bytes =>
      exact ⟨fun _ _ => trivial, fun w1 ha => wp_commitPost_bind (wholeOps_noSync _ _ _)
        ((hops _ (calm_wholeOps hI _ _)).2 w1 ha) afterSync_ready afterSync_err⟩
    | shrink bytes =>
      exact ⟨fun _ _ => trivial, fun w1 ha => wp_commitPost_bind (shrinkOps_noSync _ _ _)
        ((hops _ (calm_shrinkOps hI _ _)).2 w1 ha) afterSync_ready afterSync_err⟩

/--
`Metadata::sync` on a live handle with room for one more version, on a store that fits one
blob page, at the model storage: when it returns, with Ok or with an error, nothing is
pending and tickets are fresh. A started sync is awaited first. Nothing is said about a run
that dies.
-/
theorem sync_calm (hw : WriteRule) {s : Store} {w : World} (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hfit : Small s._0) :
    wp (Metadata.sync.closure_0 s) (calmPost (fun _ => True) _) w := by
  cases hp : s._0.state.pending with
  | none =>
    exact sync_calm_idle keptByBlobOps_true hw (hl.idle_of_none hp) hroom hfit trivial
  | some c =>
    rw [sync_some hp]
    refine hl.wp_completion hp _ _ (fun w' hi _ _ _ => ?_) (fun e w' hx _ _ => ?_)
      (fun _ _ => trivial)
    · exact sync_calm_idle keptByBlobOps_true hw hi hroom hfit trivial
    · show wp (core.mem.drop_glue s >>= fun _ =>
        pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e)))
        (calmPost _ _) w'
      exact calm_drop_store keptByBlobOps_true s _ hx.bufs.1 hx.bufs.2 hx.idle.1 hx.idle.2
        trivial

/--
`sync_calm` from a world with nothing pending, with a disk predicate `I` that every request
other than an open keeps: the world it returns in also has a disk with `I`. A commit opens
no blob.
-/
theorem sync_calm_rest (hI : KeptByBlobOps I) (hw : WriteRule) {s : Store}
    {w : World} (hl : Live s w) (hidle : w.pending = []) (hroom : 0 < (absOf s).headroom)
    (hfit : Small s._0) (hd : I w.disk) :
    wp (Metadata.sync.closure_0 s) (calmPost I _) w := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact sync_calm_idle hI hw hi hroom hfit hd
  · have := hb.inflight
    simp [hidle] at this
  · rw [sync_some hx.started.stored, hx.wp_completion]
    split
    · trivial
    · show wp (core.mem.drop_glue s >>= fun _ => pure (core.result.Result.Err
        (commonware_storage.metadata.Error.Runtime (ofModel e)))) (calmPost _ _) (w.skip 1)
      exact calm_drop_store hI s _ hx.skip.started.valid.two hx.skip.started.shows.bufs
        hx.skip.idle hx.skip.started.fresh hd

variable {N : Nat} {J : Nat → Prop} {home : Config Unit}

/--
`CommitRest` at the extracted store on the model storage: a commit of a live handle with
room for one more version, on a store that fits one blob page, returns in a world at rest,
with Ok or with an error. It has no hypothesis.
-/
theorem commitRest_la
    (J : Nat → Prop) (home : Config Unit) :
    CommitRest (storeContract N) home (RestJ J home) := by
  intro s w hl _ hroom hfit hr
  have h := wp_with_stable (stable_kept J home) hr.kept
    (wp_with_stable stable_linksAgree hl.2
      (sync_calm writeRule hl.1
        hroom hfit))
  refine wp_mono h ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨⟨⟨hi, hf, -⟩, hla⟩, hk⟩
  exact RestJ.of_kept ⟨hi, hf, hla⟩ hk

/-! ## An open returns in a world at rest -/

/-- The parts of a world at rest that an open keeps wherever it stops, and the post of the
real open. -/
theorem init_kept
    (ctx : Storage) (cfg : Config Unit) {w : World}
    (ho : realContract.Openable cfg w) (hr : RestJ J home w) :
    wp (realContract.initF ctx cfg)
      { ok := fun r w' => (initPostSafe cfg w).ok r w' ∧ w'.Fresh ∧ w'.disk.linksAgree ∧
          Kept J home w'
        panic := True, crash := fun _ => True, div := True } w := by
  have h := wp_with_stable (stable_kept J home) hr.kept
    (wp_with_stable stable_linksAgree hr.rest.links
      (wp_with_stable stable_fresh hr.rest.fresh
        (init_safe ctx cfg w ho)))
  refine wp_mono h ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨⟨⟨hp, hf⟩, hla⟩, hk⟩
  exact ⟨hp, hf, hla, hk⟩

/--
An open of the extracted store on the model storage that returns a handle returns it in a
world at rest, with no hypothesis. It assumes a world that admits
an open and is at rest.
-/
theorem open_ok_rest
    (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : realContract.Openable cfg w) (hr : RestJ J home w) :
    wp (realContract.initF ctx cfg)
      { ok := fun r w' => ∀ s, r = .Ok s → RestJ J home w', panic := True,
        crash := fun _ => True, div := True } w := by
  refine wp_mono (init_kept ctx cfg ho hr) ?_ id (fun _ h => h) id
  rintro r w' ⟨hp, hf, hla, hk⟩ s rfl
  exact RestJ.of_kept ⟨hp.1.idle, hf, hla⟩ hk

end Commonware.Proofs.FixedJournal.RealOps
