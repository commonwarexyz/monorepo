import Commonware.Proofs.Glue.JournalModel
import Commonware.Proofs.FixedJournalLawsRealOpsRest

/-!
# The blob set of a fixed journal at the model storage: a checkpoint commit keeps it

A commit of the checkpoint store sends requests to the two blobs of the store only. The tail
blob of the journal is an object of another partition, so the commit leaves it alone.

```text
 w at rest       Holds blobs n k w        the store is live, opened with home
   commit        requests on the two store blobs       frame of G.part   sync_framed
 w' at rest      the tail file is the same object      Framed.handle
                 every stored reply is kept            replies_stable
                 Holds blobs n k w'                    with the same ghost
```

`Holds` reads the world through the handle of the tail blob, the pending list and the stored
reply of a started sync. All three are the same after the commit, so every clause carries.
Nothing is claimed for a commit that dies, panics or diverges.
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/-! ## Moving the invariant of the tail to another world at rest -/

/-- Every effect keeps every reply that is stored in `w0`, also at a crash. -/
theorem replies_stable (w₀ : World) :
    World.Stable (fun _ => True) fun w => ∀ t x, w₀.reply? t = some x → w.reply? t = some x where
  next e _ w r w' hw hx t x h := (World.reply_stable t x).next e trivial w r w' (hw t x h) hx
  crash e _ w w' hw hx t x h := (World.reply_stable t x).crash e trivial w w' (hw t x h) hx

section moved

variable {w w' : World}

/-- What a sync state says about an idle world it says about every idle world that keeps
the stored replies. -/
theorem syncRel_moved {id : Nat} {f : File} {st : SyncState} (h : SyncRel id f w st)
    (hi : w.pending = []) (hi' : w'.pending = [])
    (hrep : ∀ t x, w.reply? t = some x → w'.reply? t = some x) : SyncRel id f w' st := by
  cases h with
  | clean _ hpin => exact .clean hi' hpin
  | dirty _ => exact .dirty hi'
  | busy t hb _ =>
    rw [hi] at hb
    cases hb
  | done t r _ hr hne hlog => exact .done t r hi' (hrep _ _ hr) hne hlog

variable {G : Geom} {lo : Nat}

/--
The invariant of a paged writer moves from an idle world to a world at rest that has the
same object behind the handle of the blob, keeps the stored replies, keeps the cells of the
tip's handles (`hk`) and keeps the count of the blob's `Arc` live outside the tip's footprint
(`CountKept`). The ghost is the same.
-/
theorem inv_moved {Phase : Type} {s : Writer Blob Phase} {g : Ghost} (h : Inv s w g)
    (hi : w.pending = []) (hi' : w'.pending = []) (hfr : w'.Fresh) (hwf : w'.disk.WellFormed)
    (hh : w'.disk.handle? s.blob.val.id = w.disk.handle? s.blob.val.id)
    (hrep : ∀ t x, w.reply? t = some x → w'.reply? t = some x)
    (hk : Buf.Keeps (Buf.foot w (PagedInv.handles s)) w w') (hcnt : CountKept s w w') :
    Inv s w' g :=
  h.frame hk ⟨hfr, hwf, by rw [hh]; exact h.held.plain.handle, h.held.plain.name,
      h.held.plain.settled, h.held.plain.committed, h.held.plain.held⟩
    (syncRel_moved h.rel hi hi' hrep) hcnt

/-- `Holds` moves from a world at rest to a world at rest that has the same object behind
the handle of the tail blob, keeps the stored replies, changed only cells of `fp`, which holds
no count cell of the blob set and no cell its tip or its pages reach, and spared the tail's
buffers. -/
theorem Holds.moved {home : Config Unit} {blobs : Writable Storage} {n k : U64}
    {fp : List Nat} (hh : Holds G lo blobs n k w) (hr : Rest home w) (hr' : Rest home w')
    (hsame : w'.disk.handle? blobs.tail.blob.val.id = w.disk.handle? blobs.tail.blob.val.id)
    (hrep : ∀ t x, w.reply? t = some x → w'.reply? t = some x)
    (hc : Buf.CellsOut fp w w') (hfp : ∀ c ∈ writableCells blobs, c ∉ fp)
    (hfd : ∀ c ∈ dropFoot blobs w, c ∉ fp)
    (hsp : Buf.Spared (handles blobs.tail) w w') : Holds G lo blobs n k w' := by
  obtain ⟨hp, hfit, hsm, hhist, hout, hta, g, t, hk⟩ := hh
  have hcnt : CountKept blobs.tail w w' := fun ha ho =>
    ⟨alive_of_cellsOut ha hc (hfp _ List.mem_cons_self), by
      rw [hsp.foot t.inv.shape.tip.bufs]; exact ho⟩
  have hkt : Buf.Keeps (Buf.foot w (PagedInv.handles blobs.tail)) w w' :=
    ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt t.inv.shape.tip.bufs c hm)
      (hfd c (List.mem_append_left _ hm))⟩
  refine ⟨hp, hfit, hsm, (hhist.keep hc (fun c hc' => hfp c (List.mem_cons_of_mem _ hc'))
    fun c hc' => hfd c (List.mem_append_right _ hc')).1, hout,
    hta.keep t.inv.shape.tip.bufs hhist.pages hc hfd rfl rfl rfl rfl,
    g, ⟨inv_moved t.inv hr.rest.idle hr'.rest.idle hr'.rest.fresh hr'.wf hsame hrep hkt hcnt,
      t.full, t.name, t.ps, t.size, t.n_le⟩, hk.1, ?_⟩
  rcases hk.2 with hs | hq
  · exact Or.inl hs
  · exact Or.inr ⟨hr'.rest.idle, hq.2.1, hq.2.2.1, hq.2.2.2⟩

end moved

/-! ## The commit -/

variable {G : Geom} {lo : Nat} {home : Config Unit}


/--
A commit of the checkpoint store keeps the blob set: if it returns, with Ok or with an
error, the blob set meets `Holds` with the same positions, and after Ok the returned store
and the blob set are apart. Nothing is said when the commit dies.

It assumes that the blob partition is not the partition of the store, a live store handle
opened with `home` with room for one commit that fits, a world at rest, `Holds`, and that the
store and the blob set are apart (`Apart`).
-/
theorem commit_holds
    (hpart : G.part ≠ home.partition) (s : Store) {w : World}
    (hl : (storeContract 0).Live s w) (hhome : ((storeContract 0).abs s).home = home)
    (hroom : 0 < ((storeContract 0).abs s).headroom) (hfit : (storeContract 0).Fits s) (hr : Rest home w)
    {blobs : Writable Storage} {n k : U64} (hh : Holds G lo blobs n k w) (hap : Apart s blobs w) :
    wp ((storeContract 0).syncF s)
      { ok := fun r w' => Holds G lo blobs n k w' ∧ ∀ s', r = .Ok s' → Apart s' blobs w',
        panic := True, crash := fun _ => True, div := True } w := by
  have hq : G.part ≠ s._0.partition := by
    subst hhome
    exact hpart
  obtain ⟨hX, hf⟩ := hl.1.framed hl.2 hq
  have hframe := sync_framed writeRule hl.1 hroom hfit hX hf
  have hrest := commitRest_la (fun _ => False) home s w hl hhome hroom hfit hr
  have hbufs := (storeContract 0).sync_bufs s w (handles blobs.tail) hl hroom hfit hap.bufs
  refine wp_mono (wp_and_stable (replies_stable w) (fun _ _ h => h)
    (wp_and (wp_and hframe hrest) hbufs)) ?_ (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)
  rintro r w' ⟨⟨⟨hf', hr'⟩, hbw, hsp, -, hco, hff⟩, hrep'⟩
  obtain ⟨-, -, -, hhist, -, -, g, t, -⟩ := id hh
  have hp := t.inv.held.plain
  have hin : w.disk.partIdx G.part blobs.tail.blob.val.id :=
    ⟨g.f, hp.file, Or.inl ⟨g.nm, hp.name, by rw [t.name]⟩⟩
  refine ⟨hh.moved hr hr' (hf'.handle hin) hrep' hco hap.cells hap.feet hsp, fun s' hs' => ?_⟩
  subst hs'
  have hfe := feet_keep t.inv.shape.tip.bufs hhist.pages hco hap.feet
  have hdf : dropFoot blobs w' = dropFoot blobs w := by unfold dropFoot; rw [hfe.1, hfe.2]
  refine ⟨hbw, fun c hc => hff.not_mem (hap.cells c hc) (hh.held.lt c hc), fun c hc => ?_⟩
  rw [hdf] at hc
  exact hff.not_mem (hap.feet c hc) (dropFoot_lt t.inv.shape.tip.bufs hhist.pages c hc)

/--
A checkpoint method that stages and then syncs keeps the blob set: if it returns, the blob
set meets `Holds` with the same positions, and after Ok the returned checkpoint's store and the
blob set are apart. Same premises as `commit_holds`, for the checkpoint `cp` before staging and
`cp'` after it.
-/
theorem commit_holds_cp
    (hpart : G.part ≠ home.partition) {cp cp' : Checkpoint Storage}
    {new : CpEntries} (hs : Staged (storeContract 0) cp cp' new) {w : World}
    (hlive : (storeContract 0).Live cp.metadata w)
    (hhome : ((storeContract 0).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract 0).abs cp.metadata).headroom) (hfit : (storeContract 0).Fits cp'.metadata)
    (hr : Rest home w) {blobs : Writable Storage} {n k : U64} (hh : Holds G lo blobs n k w)
    (hap : Apart cp'.metadata blobs w) :
    wp (Checkpoint.sync.closure_0 cp')
      { ok := fun r w' => Holds G lo blobs n k w' ∧ ∀ c, r = .Ok c → Apart c.metadata blobs w',
        panic := True, crash := fun _ => True, div := True } w := by
  rw [sync_closure_eq (storeContract 0), wp_bind]
  have habs := hs.1 ((storeContract 0).valid_of_live _ _ hlive)
  have h := commit_holds hpart cp'.metadata (hs.2.1 w hlive) (by rw [habs]; exact hhome)
    (by rw [habs]; exact hroom) hfit hr hh hap
  refine wp_mono h ?_ id ?_ id
  · intro r w' hr'
    simp only [Post.bind_ok, wp_pure]
    refine ⟨hr'.1, fun c hc => ?_⟩
    cases r with
    | Ok m => cases hc; exact hr'.2 m rfl
    | Err e => cases hc
  · intro w' h
    exact h

end Commonware.Proofs.Journal.Model
