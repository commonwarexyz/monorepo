import Commonware.Proofs.MetadataRealLive
import Commonware.Proofs.MetadataRealWrite
import Commonware.Runtime.WorldFrameLaws

/-!
# A commit of the real store keeps what other partitions know

`sync` sends requests to the two blobs of the store only. Both are files named in the
partition of the store, so their indexes are outside the fence of every other partition `q`.
The frame invariant of `q` holds wherever the call stops, and with it every crash invariant
that is local to `q`.

```text
 sync s
   await the kept completion     ticket reads only            busy or failed handle
     Err   drop s                close blobs[0], blobs[1]
     Ok    sync (quietS s)
   write_next_version            skip, wholeOps or shrinkOps on blobs[target]   WriteRule
     Err   drop s                close blobs[0], blobs[1]
```

No footprint of the generated `write_next_version` is needed: `WriteRule` reduces it to the
small programs of its plan, and those are within the footprint. A footprint gives the frame
where the code has a meaning (`wpd_frame`). That the code has a meaning comes from the walk
of `sync_real`: `WriteRule` runs with its post and the frame at once.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)

/-- The frame invariant of `q` holds wherever the computation stops. -/
abbrev framePost {α : Type} (q : String) (X : Nat → Prop) (d0 : Disk) : Post α :=
  { ok := fun _ w' => Framed q X d0 w', panic := True,
    crash := fun w' => Framed q X d0 w', div := True }

/-! ## The blobs of the store are outside the fence -/

/-- A file named in partition `part` is an object of no other partition. -/
theorem Named.not_partIdx {d : Disk} {part : String} {i id : Nat} {f : File}
    (h : Named d part i id f) {q : String} (hq : q ≠ part) : ¬ d.partIdx q id := by
  rintro ⟨g, hg, hin⟩
  rw [h.file] at hg
  cases hg
  rcases hin with ⟨n, hn, hp⟩ | ⟨n, hln, -⟩
  · rw [h.name] at hn
    cases hn
    exact hq hp.symm
  · rw [h.link] at hln
    cases hln

/-- No blob handle of the store is behind the fence `X`. -/
def BlobsOut (X : Nat → Prop) (s : InnerS) : Prop :=
  ∀ wr ∈ s.state.blobs.toList, ¬ X wr.blob.id

variable {X : Nat → Prop}

/-- The blob handles of a valid store are its two copies. -/
theorem blobsOut_iff {s : InnerS} {cb : Copies} (hv : ValidAt s cb) :
    BlobsOut X s ↔ ∀ i, i < 2 → ¬ X (copy s i).blob.id := by
  obtain ⟨b0, b1, hb⟩ := blobs_two s hv
  have h0 : copy s 0 = b0 := by simp [copy, hb]
  have h1 : copy s 1 = b1 := by simp [copy, hb]
  constructor
  · intro h i hi
    apply h
    rw [hb]
    match i, hi with
    | 0, _ => simp [h0]
    | 1, _ => simp [h1]
  · intro h wr hwr
    rw [hb] at hwr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hwr
    rcases hwr with rfl | rfl
    · rw [← h0]
      exact h 0 (by decide)
    · rw [← h1]
      exact h 1 (by decide)

/-- After an error the dropped store has the same blob handles. -/
theorem BlobsOut.sameBlobs {s s' : InnerS} (h : BlobsOut X s) (hs : SameBlobs s s') :
    BlobsOut X s' := by
  intro wr hwr
  have hm : wr.blob ∈ s.state.blobs.toList.map (·.blob) := by
    rw [← hs]
    exact List.mem_map_of_mem hwr
  obtain ⟨wr0, h0, he⟩ := List.mem_map.mp hm
  rw [← he]
  exact h wr0 h0

theorem BlobsOut.quietI {s : InnerS} (h : BlobsOut X s) : BlobsOut X (quietI s) := h


/-! ## The small programs of a commit are within the footprint -/

variable {q : String}

theorem outside_writeFut {b : Blob} (hb : ¬ X b.id) (off : U64) (bytes : Bytes) (sync : Bool) :
    (writeFut b off bytes sync).Within (Outside q X) :=
  (outside_write_at hb _ _ _).bind fun _ => M.within_pure _

theorem outside_resizeFut {b : Blob} (hb : ¬ X b.id) (len : U64) :
    (resizeFut b len).Within (Outside q X) :=
  (outside_resize hb _).bind fun _ => M.within_pure _

theorem outside_syncFut {b : Blob} (hb : ¬ X b.id) : (syncFut b).Within (Outside q X) :=
  (outside_sync hb).bind fun _ => M.within_pure _

theorem outside_syncOps {b : Blob} (hb : ¬ X b.id) (pipelined : Bool) :
    (syncOps b pipelined).Within (Outside q X) := by
  unfold syncOps
  cases pipelined
  · exact M.within_pure _
  · exact ((outside_start_sync hb).bind fun _ => M.within_pure _).bind fun _ => M.within_pure _

theorem outside_wholeOps {b : Blob} (hb : ¬ X b.id) (bytes : Bytes) (pipelined : Bool) :
    (wholeOps b bytes pipelined).Within (Outside q X) := by
  unfold wholeOps
  refine (outside_writeFut hb _ _ _).bind fun r => ?_
  cases r with
  | Err e => exact M.within_pure _
  | Ok _ => exact outside_syncOps hb _

theorem outside_shrinkOps {b : Blob} (hb : ¬ X b.id) (bytes : Bytes) (pipelined : Bool) :
    (shrinkOps b bytes pipelined).Within (Outside q X) := by
  unfold shrinkOps
  refine (outside_writeFut hb _ _ _).bind fun r => ?_
  cases r with
  | Err e => exact M.within_pure _
  | Ok _ =>
    refine (outside_resizeFut hb _).bind fun r => ?_
    cases r with
    | Err e => exact M.within_pure _
    | Ok _ =>
      cases pipelined
      · simp only [Bool.false_eq_true, ↓reduceIte]
        refine (outside_syncFut hb).bind fun r => ?_
        cases r with
        | Err e => exact M.within_pure _
        | Ok _ => exact M.within_pure _
      · simp only [↓reduceIte]
        exact outside_syncOps hb _


/-! ## The commit on an idle handle -/

variable {d0 : Disk}

/-- `S` at a return and at a crash. -/
abbrev keepPost {α : Type} (S : World → Prop) : Post α :=
  { ok := fun _ w' => S w', panic := True, crash := fun w' => S w', div := True }

/-- The post of `sync_idle` and a world predicate `S`. -/
abbrev syncKeepPost (s : Store) (v : World) (S : World → Prop) :
    Post (core.result.Result Store MError) :=
  { ok := fun r w' => (syncPostU s v).ok r w' ∧ S w', panic := False,
    crash := fun w' => (syncPostU s v).crash w' ∧ S w', div := False }

/--
What the commit leaves for `afterCommit`: a `wp` fact of the post of `sync_idle`, and `S` where
the code has a meaning.
-/
abbrev commitKeepPost (s : Store) (v : World) (S : World → Prop) :
    Post (RRes SyncHandle × InnerS) :=
  { ok := fun x w' => wp (afterCommit x) (syncPostU s v) w' ∧ wpd (afterCommit x) (keepPost S) w',
    panic := False, crash := fun w' => (syncPostU s v).crash w' ∧ S w', div := False }

/-- `Q`, and `V` where the computation returns and where it dies. -/
abbrev finalPost {α : Type} (Q : Post α) (V : World → Prop) : Post α where
  ok a w' := Q.ok a w' ∧ V w'
  panic := Q.panic
  crash w' := Q.crash w' ∧ V w'
  div := Q.div

/-- `V` where the computation returns and where it dies, from `wpv`. -/
theorem wpv.final {α : Type} {V : World → Prop} {m : M α} {Q : Post α} {w : World}
    (h : wpv V m Q w) : wp m (finalPost Q V) w := by
  obtain ⟨h1, h2⟩ := h
  unfold wp at h1 ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at h1; exact ⟨h1, h2.result_ok hr⟩
  | crash w' => rw [hr] at h1; exact ⟨h1, h2.result_crash hr⟩
  | panic => rw [hr] at h1; exact h1
  | div => rw [hr] at h1; exact h1
  | ub => rw [hr] at h1; exact h1

/-- A predicate of the disk and the pending requests is kept by buffer code. -/
theorem framed_staysStable (fp : List Nat) : Buf.StaysStable fp (Framed q X d0) := by
  intro w w' hst h
  obtain ⟨hd, hp, -⟩ := hst
  exact ⟨h.base, by rw [hd]; exact h.fenced, by rw [hd]; exact h.kept, by rw [hd]; exact h.parts,
    by rw [hp]; exact h.pending⟩

/--
The drop of wrappers whose buffers are valid keeps every world predicate `S` that buffer code
keeps and that the closes of their blobs keep: in every world it passes through. A close changes
no cell, so the buffers of the rest stay valid, and so does the release of one buffer
(`wpd_drop_wrap`).
-/
theorem dropWraps_keeps {S : World → Prop} (hSS : BufStable S) (l : List Wrap)
    (hcl : ∀ wr ∈ l, ∀ v, S v → wr.blob.close.Always S v) {w : World}
    (hb : Buf.Bufs w (dataOf l)) (hs : S w) : (dropWraps l).Always S w := by
  refine Commonware.Std.always_dropSlice_of_noPanic ?_
    (dropAll_wraps_ne_panic l (hs := []) (by rw [List.append_nil]; exact hb))
  induction l generalizing w with
  | nil => exact M.always_pure.mpr hs
  | cons wr rest ih =>
    have hb0 : Buf.Bufs w (.mut wr.data :: dataOf rest) := hb
    have hc := hcl wr (List.mem_cons_self ..) w hs
    have hd : (core.mem.drop_glue wr).Always S w := by
      rw [drop_glue_wrapper]
      refine M.always_bind.mpr ⟨hc, fun _ w1 hr => ?_⟩
      have hcells : w1.cells = w.cells :=
        (M.Within.always (noCell_stable w.cells) (noCell_close _) rfl).result_ok hr
      obtain ⟨hb1, -⟩ := Buf.frame hb0 (Buf.keeps_of_cells hcells)
      exact M.always_erase.mpr ((Buf.drop_mut_always wr.data hb1).mono fun v hst =>
        hSS w1 [.mut wr.data] w1 v hst (hc.result_ok hr))
    refine M.always_bind.mpr ⟨hd, fun _ w2 hr => ?_⟩
    have hf := wpd_drop_wrap wr hb0 (by rw [hr]; exact fun h => nomatch h)
    rw [hr] at hf
    exact ih (fun wr' h' => hcl wr' (List.mem_cons_of_mem _ h')) hf.1 (hd.result_ok hr)

/-- `dropWraps_keeps` for the drop of a store whose buffers are valid, then a return. -/
theorem dropStore_keeps {S : World → Prop} (hSS : BufStable S) {α : Type} (s : InnerS) (a : α)
    (hcl : ∀ wr ∈ s.state.blobs.toList, ∀ v, S v → wr.blob.close.Always S v) {w : World}
    (h2 : s.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf s ++ [])) (hs : S w) :
    (core.mem.drop_glue (⟨s⟩ : Store) >>= fun _ => pure a).Always S w := by
  rw [drop_glue_store_wraps]
  have hb' : Buf.Bufs w (dataOf s.state.blobs.toList) := by
    rw [dataOf_blobs h2]
    simpa only [List.append_nil] using hb
  have hd := M.always_erase.mpr (dropWraps_keeps hSS _ hcl hb' hs)
  exact M.always_bind.mpr ⟨hd, fun _ _ hr => M.always_pure.mpr (hd.result_ok hr)⟩

/--
`sync` on an idle handle keeps every world predicate `S` that the effects of a footprint keep
and buffer code keeps, when the programs of its plan and the closes of its blob handles are
within the footprint: in every world it passes through, so at a return and at a crash.
`writeRuleV` gives `S` in the worlds of the buffer calls, the footprint in those of the
requests and of the closes. After an error the store drops: the buffers of its copies are valid
there (`commitPost`), so their release keeps `S` (`dropStore_keeps`).
-/
theorem sync_keeps_idle {A : Eff → Prop} {S : World → Prop} (hS : World.Stable A S)
    (hSS : BufStable S)
    {s : Store} {v : World} (hl : LiveIdle s v)
    (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hwhole : (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false).Within A)
    (hshrink : (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false).Within A)
    (hclose : ∀ s' : InnerS, SameBlobs s._0 s' → ∀ wr ∈ s'.state.blobs.toList,
      wr.blob.close.Within A)
    (hv : S v) :
    wp (Metadata.sync.closure_0 s) (syncKeepPost s v S) v := by
  have hQ := syncEnds_u hl
  have hafterOk : ∀ h s' w', S w' → (afterCommit (.Ok h, s')).Always S w' :=
    fun _ _ _ hw' => M.Within.always hS (M.within_pure _) hw'
  have hafterErr : ∀ e s' w', SameBlobs s._0 s' → Buf.Bufs w' (bufsOf s' ++ []) → S w' →
      (afterCommit (.Err e, s')).Always S w' := fun _ s' _ hsb hb hw' => by
    show (core.mem.drop_glue (⟨s'⟩ : Store) >>= fun _ => pure _).Always S _
    exact dropStore_keeps hSS s' _ (fun wr hwr _ hv => M.Within.always hS (hclose s' hsb wr hwr) hv)
      (hsb.two hl.valid.two) hb hw'
  have lift : ∀ r w', (opsPost s v).ok r w' → S w' →
      (commitPost [] v s._0 ((syncPostU s v).bindV S afterCommit)).ok
        r w' := by
    intro r w' h hw'
    cases r with
    | Ok sy =>
      rintro s' w'' ⟨hs, hst⟩ hc hb hk hu ho hfo
      exact ⟨h s' w'' ⟨hs, hst⟩ hc hb hk hu ho hfo, hafterOk _ _ _ (hSS _ _ _ _ hst hw')⟩
    | Err e =>
      rintro s' w'' ⟨hs, hst⟩ hs' hb hk hu ho hfo
      exact ⟨h s' w'' ⟨hs, hst⟩ hs' hb hk hu ho hfo,
        hafterErr _ _ _ hs' hb (hSS _ _ _ _ hst hw')⟩
  have h : wpv S (Metadata.sync.closure_0 s) (syncPostU s v) v := by
    refine sync_reduce_v s hl.quiet v _ _ ?_
    refine writeRuleV _ s._0 false v _ hl.valid hl.shows hfit hl.quiet ?_ hSS hv ?_
    · simp only [absOf] at hroom
      omega
    · cases hp : planOf s._0 with
      | skip =>
        simp only [Post.bindV_ok, afterSync_ready, afterCommit, wpv_pure]
        exact ⟨hQ.skip hp, hv⟩
      | whole bytes =>
        obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
        refine ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha hV1 => ?_⟩
        have hc := Commit.of_aside hl ha
        exact wpv_commitPost_bindV (wholeOps_noSync _ _ _) (wpv_mono_v ⟨whole_ops_of hl hQ hsz hc,
          M.Within.always hS hwhole hV1⟩ (fun r w' h hv => lift r w' h hv) id (fun _ => id) id)
          afterSync_ready afterSync_err
      | shrink bytes =>
        obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
        refine ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha hV1 => ?_⟩
        have hc := Commit.of_aside hl ha
        exact wpv_commitPost_bindV (shrinkOps_noSync _ _ _) (wpv_mono_v ⟨shrink_ops_of hl hQ hlt hc,
          M.Within.always hS hshrink hV1⟩ (fun r w' h hv => lift r w' h hv) id (fun _ => id) id)
          afterSync_ready afterSync_err
  exact wp_mono (wpv.final h) (fun _ _ h => h) (fun h => h) (fun _ h => h) (fun h => h)

/--
`sync` on an idle handle keeps the frame invariant of every fence that leaves out the two blob
handles of the store, wherever it stops.
-/
theorem sync_frame_idle (_hw : WriteRule) {s : Store} {v : World}
    (hl : LiveIdle s v) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hX : BlobsOut X s._0) (hf : Framed q X d0 v) :
    wp (Metadata.sync.closure_0 s) (framePost q X d0) v := by
  have hT : ¬ X (copy s._0 (tgt s._0)).blob.id :=
    (blobsOut_iff hl.valid).mp hX _ (tgt_lt_two _)
  exact wp_mono (sync_keeps_idle (framed_stable q X d0) (fun _ _ => framed_staysStable _) hl
    hroom hfit
    (outside_wholeOps hT _ _) (outside_shrinkOps hT _ _)
    (fun _ hs' wr hwr => outside_close (hX.sameBlobs hs' wr hwr)) hf)
    (fun _ _ h => h.2) (fun h => h.elim) (fun _ h => h.2) (fun h => h.elim)


/-! ## The kept completion -/

/-- The completion a live handle keeps is the handle of a started sync. -/
theorem Live.completion {s : Store} {w : World} {c : Completion} (hl : Live s w)
    (hc : s._0.state.pending = some c) : ∃ t, c = completionOf t := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · rw [hi.quiet] at hc
    cases hc
  · rw [hb.started.stored] at hc
    exact ⟨t, (Option.some.inj hc).symm⟩
  · rw [hx.started.stored] at hc
    exact ⟨t, (Option.some.inj hc).symm⟩

/-- The await of a kept completion reads a ticket and issues nothing. -/
theorem outside_completion (t : Nat) : (completionOf t).fut.Within (Outside q X) :=
  within_outside_of_ticketOnly (syncHandle_ticketOnly t)

/-- What the frame proof needs from the await of the kept completion: after Ok the handle
without its completion is idle, after an error the started sync failed. -/
def awaitPost (s : Store) : Post (RRes Unit) where
  ok r w' := match r with
    | .Ok _ => LiveIdle (quietS s) w'
    | .Err _ => LiveFailed s w'
  panic := True
  crash _ := True
  div := True

/--
`sync` on a live handle keeps every world predicate `S` that the effects of a footprint keep
and buffer code keeps, when the await of a kept completion, the programs of the plan and the
closes of the blob handles are within the footprint: wherever it stops, at a return and at a
crash. The drop after a failed started sync has a meaning by `wp_drop_store`, and the buffers
of the copies are valid there, so their release keeps `S` (`dropStore_keeps`).
-/
theorem sync_keeps {A : Eff → Prop} {S : World → Prop} (hS : World.Stable A S)
    (hSS : BufStable S)
    {s : Store} {w : World} (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hwhole : (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false).Within A)
    (hshrink : (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) false).Within A)
    (hclose : ∀ s' : InnerS, SameBlobs s._0 s' → ∀ wr ∈ s'.state.blobs.toList,
      wr.blob.close.Within A)
    (hcomp : ∀ t, (completionOf t).fut.Within A)
    (hv : S w) :
    wp (Metadata.sync.closure_0 s) (keepPost S) w := by
  cases hp : s._0.state.pending with
  | none =>
    exact wp_mono (sync_keeps_idle hS hSS (hl.idle_of_none hp) hroom hfit hwhole hshrink hclose hv)
      (fun _ _ h => h.2) (fun h => h.elim) (fun _ h => h.2) (fun h => h.elim)
  | some c =>
    obtain ⟨t, rfl⟩ := hl.completion hp
    rw [sync_some hp, wp_bind]
    have hc : wp (completionOf t).fut (awaitPost s) w := by
      have h := hl.wp_completion hp pure (awaitPost s)
        (fun _ hi _ _ _ => by rw [wp_pure]; exact hi)
        (fun _ _ hx _ _ => by rw [wp_pure]; exact hx)
        (fun _ _ => trivial)
      rwa [bind_pure] at h
    refine wp_mono (wp_and_within hS (hcomp t) hv hc) ?_ id (fun _ h => h.2) id
    rintro r w' ⟨hr, hsw⟩
    cases r with
    | Ok _ =>
      exact wp_mono (sync_keeps_idle hS hSS hr hroom hfit hwhole hshrink hclose hsw)
        (fun _ _ h => h.2) (fun h => h.elim) (fun _ h => h.2) (fun h => h.elim)
    | Err e =>

      -- The drop of the store: `wp_drop_store` rules UB out, the release of its valid
      -- buffers keeps `S`.
      have hd : wp (core.mem.drop_glue s >>= fun _ =>
          pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e) :
            core.result.Result Store MError))
          { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True } w' := by
        rw [wp_bind]
        exact wp_drop_store s hr.bufs.1 hr.idle.1 hr.idle.2 hr.bufs.2 _ fun _ _ =>
          ⟨by simp only [Post.bind_ok, wp_pure], trivial⟩
      have ha := dropStore_keeps hSS s._0
        (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e) :
          core.result.Result Store MError)
        (fun wr hwr _ hv => M.Within.always hS (hclose s._0 rfl wr hwr) hv) hr.bufs.1 hr.bufs.2 hsw
      exact wp_mono (wpv.final ⟨hd, ha⟩) (fun _ _ h => h.2) (fun _ => trivial) (fun _ h => h.2)
        (fun _ => trivial)

/--
`sync` on a live handle keeps the frame invariant of every fence that leaves out the two blob
handles of the store, wherever it stops. A kept completion is awaited first, which issues
nothing.
-/
theorem sync_framed (_hw : WriteRule) {s : Store} {w : World}
    (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hX : BlobsOut X s._0) (hf : Framed q X d0 w) :
    wp (Metadata.sync.closure_0 s) (framePost q X d0) w := by
  have hT : ¬ X (copy s._0 (tgt s._0)).blob.id :=
    (blobsOut_iff hl.valid).mp hX _ (tgt_lt_two _)
  exact sync_keeps (framed_stable q X d0) (fun _ _ => framed_staysStable _) hl hroom hfit
    (outside_wholeOps hT _ _)
    (outside_shrinkOps hT _ _) (fun _ hs' wr hwr => outside_close (hX.sameBlobs hs' wr hwr))
    outside_completion hf


/-! ## The fence of another partition in a live world -/

/-- The two blob handles of a started store are objects of its partition only. -/
theorem Started.blobsOut {s : Store} {w : World} {t : Nat} {f : File} (h : Started s w t f)
    (hq : q ≠ s._0.partition) : BlobsOut (w.disk.partIdx q) s._0 := by
  refine (blobsOut_iff h.valid).mpr fun i hi => ?_
  by_cases hic : i = cur s._0
  · subst hic
    exact h.mine.named.not_partIdx hq
  · have hit : i = tgt s._0 := by
      rcases h.valid.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩ <;> omega
    subst hit
    obtain ⟨g, hg⟩ := h.other
    exact hg.named.not_partIdx hq

/--
In a live world the objects of another partition fence it and leave out the two blob handles
of the store. The world is framed by its own disk: a started sync in flight is a request on
a blob of the store, outside the fence.
-/
theorem Live.framed {s : Store} {w : World} (hl : Live s w) (hla : w.disk.linksAgree)
    (hq : q ≠ s._0.partition) :
    BlobsOut (w.disk.partIdx q) s._0 ∧ Framed q (w.disk.partIdx q) w.disk w := by
  have hv := hl.valid
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · refine ⟨(blobsOut_iff hv).mpr fun i hi' => ?_,
      Framed.of_idle (Disk.fenced_partIdx hla q) hi.idle⟩
    obtain ⟨g, hg, -⟩ := hi.named i hi'
    exact hg.not_partIdx hq
  · have hX := hb.started.blobsOut hq
    refine ⟨hX, Framed.init (Disk.fenced_partIdx hla q) fun p hp => ?_⟩
    rw [hb.inflight, List.mem_singleton] at hp
    subst hp
    exact (blobsOut_iff hv).mp hX _ hv.cursor
  · exact ⟨hx.started.blobsOut hq, Framed.of_idle (Disk.fenced_partIdx hla q) hx.idle⟩

/-! ## The frame of a commit -/

/--
A commit of the real store keeps every crash invariant of another partition. Wherever `sync`
on a live handle stops, at its return, at an error or at a crash, a crash invariant that is
local to a partition other than that of the store and held before still holds. This is the
field `sync_frame` of the contract.
-/
theorem sync_frame_real
    (hw : WriteRule) (s : Store) (w : World) (q : String)
    (I : Disk → Prop) (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hla : w.disk.linksAgree) (hq : q ≠ s._0.partition) (hI : Disk.LocalTo q I)
    (hs : CrashSafe I w) :
    wp (commonware_storage.metadata.storage.Metadata.sync.closure_0 s)
      { ok := fun _ w' => CrashSafe I w', panic := True, crash := fun w' => CrashSafe I w',
        div := True } w := by
  obtain ⟨hX, hf⟩ := hl.framed hla hq
  exact wp_mono (sync_framed hw hl hroom hfit hX hf) (fun _ _ h => hf.crashSafe h hI hs) id
    (fun _ h => hf.crashSafe h hI hs) id

end Commonware.Proofs.Metadata.Real
