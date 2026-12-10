import Commonware.Proofs.MetadataRealFrame
import Commonware.Proofs.MetadataRealStartRun
import Commonware.Proofs.MetadataRealWaitRun
import Commonware.Proofs.MetadataRealLiveDestroy

/-!
# The buffer frame of the real store

A caller may hold buffer handles `hs` next to a store, for example the paged writers of a
journal. One fact keeps them apart: the handles of all owners are valid together,
`Bufs w (bufsOf s._0 ++ hs)`. Each method of the store keeps that fact and leaves the other
handles alone (`bufsPost`):

```text
 Bufs w (own ++ hs)  --method-->  Bufs w' (out r ++ hs)
                                  Spared hs w w', Unmoved hs w w'
                                  CellsOut (foot w own) w w'
                                  FootFrom (foot w own) w w' (out r)
 own = bufsOf s._0, the buffers of the two copies.
 out r: those of the store a result holds, none when the store was dropped.
```

The commit of `sync` and `start_sync` gets the frame from `writeRuleV`, whose `commitPost`
carries the cells of the commit. The requests and the await of a kept completion perform no
cell operation. The drop of the store changes only cells of the buffers of its copies
(`wpd_drop_store`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_storage.metadata.storage (Inner Metadata)

/-! ## Steps without cell operations -/

/-- The await of the completion of a started sync performs no cell operation. This rests on a
model fact: the sync handle is a ticket (`tickets` of `verification/targets.toml`, the `Shared`
stub of TRUST.md group (d2)).

The Rust handle is a `Shared` future. The await consumes it, and its drop releases one
reference of the shared state, which writes the count cell of that state. -/
theorem noCell_completion (t : Nat) : (completionOf t).fut.Within NoCell :=
  M.Within.mono (fun e he => by cases e <;> first | trivial | exact absurd he id)
    (syncHandle_ticketOnly t)

/-! ## Frames of steps -/

/-- No cell of `w` was lost. -/
theorem keeps_nil {w w' : World} (h : w.cells.length ≤ w'.cells.length) :
    Keeps (foot w []) w w' :=
  ⟨h, fun i hi => by rw [foot_nil] at hi; exact absurd hi List.not_mem_nil⟩

/-- The handles a store result holds: those of the store of an `Ok`, none for an `Err`. -/
noncomputable abbrev storeOut : core.result.Result Store MError → List Handle :=
  resOwn fun s => bufsOf s._0

/-- The five clauses of a frame. -/
abbrev FrameOk (hs : List Handle) (w : World) (own out : List Handle) (w' : World) : Prop :=
  Bufs w' (out ++ hs) ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
    CellsOut (foot w own) w w' ∧ FootFrom (foot w own) w w' out

/-- A step that changes no cell, with the handles of the start or none at its return. -/
theorem frame_of_cells {own hs out : List Handle} {w w' : World} (hb : Bufs w (own ++ hs))
    (hc : w'.cells = w.cells) (hout : out = own ∨ out = []) : FrameOk hs w own out w' := by
  have hk : Keeps (foot w (own ++ hs)) w w' := keeps_of_cells hc
  obtain ⟨hb', hu⟩ := Buf.frame hb hk
  refine ⟨?_, spared_of_keeps (keeps_of_cells hc), fun x hx => hu x (List.mem_append_right _ hx),
    CellsOut.of_cells hc, ?_⟩
  · rcases hout with rfl | rfl
    · exact hb'
    · exact bufs_right hb'
  · rcases hout with rfl | rfl
    · intro c hcm
      rw [foot_of_cells (hs := out) hc] at hcm
      exact .inl hcm
    · exact FootFrom.nil _ _ _

/-- The store was dropped after steps that spared the handles `hs`, kept their bytes and the
cells outside `own`. The drop released buffers `dr` that reach those cells or new ones. -/
theorem frame_drop {own hs dr : List Handle} {w w1 w2 : World}
    (hk : Spared hs w w1) (hu : Unmoved hs w w1) (ho : CellsOut (foot w own) w w1)
    (hfo : FootFrom (foot w own) w w1 dr) (hd : (dropFrame (α := Unit) hs w1 dr).ok () w2) :
    FrameOk hs w own [] w2 :=
  ⟨hd.1, hk.trans (spared_of_keeps hd.2.1), fun x hx => (hd.2.2.1 x hx).trans (hu x hx),
    ho.step hfo hd.2.2.2, FootFrom.nil _ _ _⟩

/-- A step that changes no cell, then a step with its frame. -/
theorem frame_pre {own hs out : List Handle} {w w1 w2 : World} (hb : Bufs w (own ++ hs))
    (hc : w1.cells = w.cells) (h : FrameOk hs w1 own out w2) : FrameOk hs w own out w2 := by
  have hf : ∀ l : List Handle, foot w1 l = foot w l := fun _ => foot_of_cells hc
  obtain ⟨hb2, hk2, hu2, ho2, hf2⟩ := h
  have hu1 := (Buf.frame (bufs_right hb) (keeps_of_cells hc)).2
  refine ⟨hb2, (spared_of_keeps (keeps_of_cells hc)).trans hk2,
    fun x hx => (hu2 x hx).trans (hu1 x hx), ?_, fun c hcm => ?_⟩
  · rw [hf] at ho2
    exact (CellsOut.of_cells hc).trans ho2 fun _ _ hm => hm
  · rw [hf] at hf2
    rcases hf2 c hcm with h1 | h1
    · exact .inl h1
    · rw [hc] at h1; exact .inr h1

/-! ## The commit -/

section commit

variable {s : Store} {v : World} {hs : List Handle}

/-- The frame of the error path after a commit: the store the commit left is dropped. -/
theorem err_frame {β : Type} {out : β → List Handle} {s' : InnerS}
    {x : MError} {w' : World} {Q : Post (core.result.Result β MError)}
    (h2 : s'.state.blobs.size = 2) (hb : Bufs w' (bufsOf s' ++ hs)) (hk : Spared hs v w')
    (hu : Unmoved hs v w') (ho : CellsOut (foot v (bufsOf s._0)) v w')
    (hfo : FootFrom (foot v (bufsOf s._0)) v w' (bufsOf s'))
    (hw : wp (core.mem.drop_glue (⟨s'⟩ : Store) >>= fun _ => pure (.Err x)) Q w') :
    wp (core.mem.drop_glue (⟨s'⟩ : Store) >>= fun _ => pure (.Err x))
      (bufsPost hs v (bufsOf s._0) (resOwn out)) w' := by
  rw [wp_bind] at hw ⊢
  refine wp_mono (wp_and_wpd hw (wpd_drop_store ⟨s'⟩ h2 hb))
    ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro _ w'' ⟨-, hd⟩
  simp only [Post.bind_ok, wp_pure]
  exact frame_drop hk hu ho hfo hd

/-- The requests of a plan perform no cell operation. With what follows the commit, an
`Ok` that returns the committed store and an `Err` that drops it, they keep the frame. -/
theorem ops_frame {β : Type} {out : β → List Handle}
    {after : RRes SyncHandle × InnerS → M (core.result.Result β MError)}
    {Q : Post (core.result.Result β MError)} (hb : Bufs v (bufsOf s._0 ++ hs))
    (hok : ∀ h s', ∃ b, after (.Ok h, s') = pure (.Ok b) ∧ out b = bufsOf s')
    (herr : ∀ e s', ∃ x, after (.Err e, s') =
      (core.mem.drop_glue (⟨s'⟩ : Store) >>= fun _ => pure (.Err x)))
    (h2 : s._0.state.blobs.size = 2)
    {m : M (RRes (Option SyncHandle))} {w1 : World} (hm : m.Within NoCell)
    (hw : wp m (commitPost [] v s._0 (Q.bind after)) w1) :
    wp m (commitPost hs v s._0
      ((bufsPost hs v (bufsOf s._0) (resOwn out)).bindV (fun _ => True) after)) w1 := by
  refine wp_mono (wp_and_wpd hw (wpd_within (noCell_stable w1.cells) hm rfl)) ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨hsem, -⟩
  cases r with
  | Ok sy =>
    rintro s' w'' - - hb' hk' hu' ho hfo
    obtain ⟨b, hb1, hb2⟩ := hok (handleOf sy) s'
    simp only [Post.bindV_ok, hb1, wpv_pure]
    refine ⟨⟨?_, hk', hu', ho, ?_⟩, trivial⟩
    · show Bufs w'' (out b ++ hs); rw [hb2]; exact hb'
    · show FootFrom _ _ _ (out b); rw [hb2]; exact hfo
  | Err e =>
    rintro s' w'' hst hsb hbe hk hu ho hfo
    obtain ⟨x, hx⟩ := herr e s'
    have h1 := hsem s' w'' hst hsb (by rw [List.append_nil]; exact bufs_left hbe)
      (spared_of_keeps (keeps_nil ho.1)) (fun _ h => nomatch h) ho hfo
    simp only [Post.bind_ok, Post.bindV_ok, hx] at h1 ⊢
    exact wpv_true (err_frame (hsb.two h2) hbe hk hu ho hfo h1)

end commit

/-! ## `sync` and `start_sync` -/

section methods

variable {s : Store} {v w : World} {hs : List Handle}

/-- `sync` on an idle handle with room for one more version, whose store fits one blob page,
next to the handles `hs` of other owners. -/
theorem sync_bufs_idle (hl : LiveIdle s v) (hroom : 0 < (absOf s).headroom)
    (hfit : Small s._0) (hb : Bufs v (bufsOf s._0 ++ hs)) :
    wp (Metadata.sync.closure_0 s) (bufsPost hs v (bufsOf s._0) storeOut) v := by
  have hQ := syncEnds_u hl
  have hok : ∀ h s', ∃ b, afterCommit (.Ok h, s') = pure (.Ok b) ∧
      (fun x : Store => bufsOf x._0) b = bufsOf s' := fun _ s' => ⟨⟨s'⟩, rfl, rfl⟩
  have herr : ∀ e s', ∃ x, afterCommit (.Err e, s') =
      (core.mem.drop_glue (⟨s'⟩ : Store) >>= fun _ => pure (.Err x)) :=
    fun e _ => ⟨.Runtime e, rfl⟩
  refine (sync_reduce_v s hl.quiet v (fun _ => True) _ ?_).wp
  refine writeRuleV _ s._0 false v _ hl.valid (bufShows_of_bufs hb) hfit hl.quiet ?_
    (fun _ _ _ _ _ _ => trivial) trivial ?_
  · simp only [absOf] at hroom
    omega
  · cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bindV_ok, afterSync_ready, afterCommit, wpv_pure]
      exact ⟨frame_of_cells hb rfl (.inl rfl), trivial⟩
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      exact ⟨fun _ _ => trivial, fun w1 ha _ =>
        wpv_true (wp_commitPost_bindV (wholeOps_noSync _ _ _)
        (ops_frame hb hok herr hl.valid.two (noCell_wholeOps _ _ _)
        (whole_ops_of hl hQ hsz (Commit.of_aside hl ha))) afterSync_ready afterSync_err)⟩
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      exact ⟨fun _ _ => trivial, fun w1 ha _ =>
        wpv_true (wp_commitPost_bindV (shrinkOps_noSync _ _ _)
        (ops_frame hb hok herr hl.valid.two (noCell_shrinkOps _ _ _)
        (shrink_ops_of hl hQ hlt (Commit.of_aside hl ha))) afterSync_ready afterSync_err)⟩

/-- `start_sync` on an idle handle with room for one more version, whose store fits one blob
page, next to the handles `hs` of other owners. -/
theorem start_bufs_idle (hl : LiveIdle s v) (hroom : 0 < (absOf s).headroom)
    (hfit : Small s._0) (hb : Bufs v (bufsOf s._0 ++ hs)) :
    wp (Metadata.start_sync.closure_0 s)
      (bufsPost hs v (bufsOf s._0) (resOwn fun x => bufsOf x.1._0)) v := by
  have hok : ∀ h s', ∃ b, afterStart (.Ok h, s') = pure (.Ok b) ∧
      (fun x : Store × SyncHandle => bufsOf x.1._0) b = bufsOf s' :=
    fun h s' => ⟨(⟨s'⟩, h), rfl, rfl⟩
  have herr : ∀ e s', ∃ x, afterStart (.Err e, s') =
      (core.mem.drop_glue (⟨s'⟩ : Store) >>= fun _ => pure (.Err x)) :=
    fun e _ => ⟨.Runtime e, rfl⟩
  refine (start_reduce_v s hl.quiet v (fun _ => True) _ ?_).wp
  refine writeRuleV _ s._0 true v _ hl.valid (bufShows_of_bufs hb) hfit hl.quiet ?_
    (fun _ _ _ _ _ _ => trivial) trivial ?_
  · simp only [absOf] at hroom
    omega
  · cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bindV_ok, afterStart, wpv_pure]
      exact ⟨frame_of_cells hb rfl (.inl rfl), trivial⟩
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      exact ⟨fun _ _ => trivial, fun w1 ha _ =>
        wpv_true (ops_frame hb hok herr hl.valid.two (noCell_wholeOps _ _ _)
        (start_whole_ops hl hsz (Commit.of_aside hl ha)))⟩
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      exact ⟨fun _ _ => trivial, fun w1 ha _ =>
        wpv_true (ops_frame hb hok herr hl.valid.two (noCell_shrinkOps _ _ _)
        (start_shrink_ops hl hlt (Commit.of_aside hl ha)))⟩

/-- The await of the kept completion of a live handle changes no cell. After Ok the handle
without its completion is idle, after an error it holds a failed sync. -/
theorem await_cells (hl : Live s w) {t : Nat}
    (hp : s._0.state.pending = some (completionOf t)) :
    wp (completionOf t).fut
      { ok := fun r w' => (awaitPost s).ok r w' ∧ w'.cells = w.cells
        panic := True, crash := fun _ => True, div := True } w := by
  have hc : wp (completionOf t).fut (awaitPost s) w := by
    have h := hl.wp_completion hp pure (awaitPost s)
      (fun _ hi _ _ _ => by rw [wp_pure]; exact hi) (fun _ _ hx _ _ => by rw [wp_pure]; exact hx)
      (fun _ _ => trivial)
    rwa [bind_pure] at h
  exact wp_mono (wp_and_wpd hc (wpd_within (noCell_stable w.cells) (noCell_completion t) rfl))
    (fun _ _ h => h) (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)

/-- The drop of a store after a failed started sync, then its error: only cells of the buffers
of the copies change. -/
theorem drop_frame {β : Type} {out : β → List Handle} (hb : Bufs w (bufsOf s._0 ++ hs))
    {w' : World} (hx : LiveFailed s w') (hc : w'.cells = w.cells) (x : MError) :
    wp (core.mem.drop_glue s >>= fun _ => pure (.Err x : core.result.Result β MError))
      (bufsPost hs w (bufsOf s._0) (resOwn out)) w' := by
  have hb' : Bufs w' (bufsOf s._0 ++ hs) := (Buf.frame hb (keeps_of_cells hc)).1
  rw [wp_bind]
  refine wp_mono (wp_and_wpd (wp_drop_store s hx.bufs.1 hx.idle.1 hx.idle.2 hx.bufs.2
      { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True }
      fun _ _ => ⟨trivial, trivial⟩)
    (wpd_drop_store s hx.bufs.1 hb')) ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro _ w'' ⟨-, hd⟩
  simp only [Post.bind_ok, wp_pure]
  exact frame_drop (spared_of_keeps (keeps_of_cells hc))
    (Buf.frame (bufs_right hb) (keeps_of_cells hc)).2 (CellsOut.of_cells hc)
    (fun c hcm => .inl (by rwa [foot_of_cells hc] at hcm)) hd

/-- The frame of `sync` (`bufsPost`): on a live handle with room for one more version,
whose store fits one blob page, next to the handles `hs` of other owners that are valid
together with the buffers of the copies. A kept completion is awaited first.

- Ok: the returned store's buffers and `hs` are valid together, `hs` keep their cells and
  bytes, no other cell of the start world than those of the copies' buffers changed, and the
  returned buffers reach those cells or new ones.
- Err: the store was dropped. The same with no buffer of the store.
- Panic, crash, divergence: nothing is said here (`sync_safe` says it). -/
theorem sync_bufs (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hb : Bufs w (bufsOf s._0 ++ hs)) :
    wp (Metadata.sync.closure_0 s) (bufsPost hs w (bufsOf s._0) storeOut) w := by
  cases hp : s._0.state.pending with
  | none => exact sync_bufs_idle (hl.idle_of_none hp) hroom hfit hb
  | some c =>
    obtain ⟨t, rfl⟩ := hl.completion hp
    rw [sync_some hp, wp_bind]
    refine wp_mono (await_cells hl hp) ?_ (fun _ => trivial) (fun _ _ => trivial)
      (fun _ => trivial)
    rintro r w' ⟨hr, hc⟩
    cases r with
    | Ok _ =>
      have hb' : Bufs w' (bufsOf (quietS s)._0 ++ hs) := (Buf.frame hb (keeps_of_cells hc)).1
      exact wp_mono (sync_bufs_idle hr hroom hfit hb') (fun _ _ h => frame_pre hb hc h)
        id (fun _ => id) id
    | Err e => exact drop_frame hb hr hc _

/-- The frame of `start_sync`, as `sync_bufs`: the store of an `Ok` holds the buffers. -/
theorem start_bufs (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (hb : Bufs w (bufsOf s._0 ++ hs)) :
    wp (Metadata.start_sync.closure_0 s)
      (bufsPost hs w (bufsOf s._0) (resOwn fun x => bufsOf x.1._0)) w := by
  cases hp : s._0.state.pending with
  | none => exact start_bufs_idle (hl.idle_of_none hp) hroom hfit hb
  | some c =>
    obtain ⟨t, rfl⟩ := hl.completion hp
    rw [start_sync_some hp, wp_bind]
    refine wp_mono (await_cells hl hp) ?_ (fun _ => trivial) (fun _ _ => trivial)
      (fun _ => trivial)
    rintro r w' ⟨hr, hc⟩
    cases r with
    | Ok _ =>
      have hb' : Bufs w' (bufsOf (quietS s)._0 ++ hs) := (Buf.frame hb (keeps_of_cells hc)).1
      exact wp_mono (start_bufs_idle hr hroom hfit hb') (fun _ _ h => frame_pre hb hc h)
        id (fun _ => id) id
    | Err e => exact drop_frame hb hr hc _

/-- `wait_for_pending` on a live handle, with the drops `lent` of the caller that lent it the
state, performs no cell operation when those perform none. This rests on the model fact of
`noCell_completion`: the sync handle is a ticket. -/
theorem noCell_wait_for_pending_lent {lent : List (InnerS → M Unit)} (hl : Live s w)
    (hlent : ∀ e ∈ lent, ∀ x, (e x).Within NoCell) :
    (Inner.wait_for_pending.closure_0 s._0 lent).Within NoCell := by
  cases hp : s._0.state.pending with
  | none => rw [wait_for_pending_none hp]; exact M.within_onDrops_nil (M.within_pure _)
  | some c =>
    obtain ⟨t, rfl⟩ := hl.completion hp
    rw [wait_for_pending_some hp]
    exact M.within_onDrops_nil
      ((M.within_withDrops (M.forall_within_map hlent _) (noCell_completion t)).bind fun r => by
        cases r <;> exact M.within_pure _)

/-- `wait_for_pending` on a live handle performs no cell operation. This is the future that
`Metadata::wait_for_sync` awaits: it owns nothing that it lends, so a drop of the future drops
no part of the store. This rests on the model fact of `noCell_completion`: the sync handle is a
ticket. -/
theorem noCell_wait_for_pending (hl : Live s w) :
    (Inner.wait_for_pending.closure_0 s._0).Within NoCell :=
  noCell_wait_for_pending_lent hl fun _ h => nomatch h

/-- The frame of `wait_for_sync`: on a live handle next to the handles `hs` of other owners,
no cell changes, and the store comes back with the same buffers on `Ok` and on `Err`.
Panic, crash and divergence: nothing is said here (`wait_spec` says it). -/
theorem wait_bufs (hl : Live s w) (hb : Bufs w (bufsOf s._0 ++ hs)) :
    wp (Metadata.wait_for_sync.closure_0 s)
      (bufsPost hs w (bufsOf s._0) fun x => bufsOf x.2._0) w := by
  rw [wait_for_sync_eq, wp_onDrops, wp_bind]
  have hw := wp_wait_for_pending (lent := []) hl
    { ok := fun r _ => r.2 = s._0 ∨ r.2 = quietI s._0, panic := True, crash := fun _ => True,
      div := True } (fun _ _ _ _ => .inr rfl) (fun _ _ _ _ _ => .inl rfl) (fun _ _ => trivial)
  refine wp_mono (wp_and_wpd hw (wpd_within (noCell_stable w.cells)
    (noCell_wait_for_pending hl) rfl)) ?_ (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)
  rintro ⟨r1, r2⟩ w' ⟨hr, hc⟩
  have hbo : bufsOf r2 = bufsOf s._0 := by
    rcases hr with h | h <;> (simp only at h; rw [h]) <;> rfl
  cases r1 with
  | Ok u =>
    simp only [Post.bind_ok, wp_pure]
    exact frame_of_cells hb hc (.inl hbo)
  | Err e =>
    simp only [Post.bind_ok, wp_pure]
    exact frame_of_cells hb hc (.inl hbo)

/-- A remove request performs no cell operation. -/
theorem noCell_removeFut (st : Storage) (p : String) (nm : Option (Array U8)) :
    (removeFut st p nm).Within NoCell := by
  unfold removeFut Runtime.Storage.remove
  exact ((M.within_issue (A := NoCell) trivial).bind fun _ => within_awaitUnit trivial).bind
    fun _ => M.within_pure _

theorem noCell_branch {T E : Type} (r : core.result.Result T E) :
    (core.ops.try_trait.Try.branch r).Within NoCell := by
  cases r <;> exact M.within_pure _

theorem noCell_fromResidual {T : Type} (b : core.result.Result Empty commonware_runtime.Error) :
    (core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T MError)
      (R := core.result.Result Empty commonware_runtime.Error) b).Within NoCell := by
  rcases b with ⟨⟨⟩⟩ | e
  exact M.within_pure _

theorem noCell_usize_sub (a b : Usize) : (Usize.sub a b).Within NoCell :=
  M.within_ite _ (M.within_pure _) M.within_panic

theorem noCell_index_usize {T : Type} (a : Array T) (i : Usize) :
    (core.slice.index_usize a i).Within NoCell := by
  unfold core.slice.index_usize
  split
  · exact M.within_pure _
  · exact M.within_panic

/-- The scope of an await is only marks: where it has a meaning, it means its awaitee. -/
theorem wpd_withDrop {α : Type} (c : M Unit) (m : M α) (Q : Post α) (v : World) :
    wpd (M.withDrop c m) Q v ↔ wpd m Q v :=
  wpd_congr_erase (M.erase_withDrop c m) Q v

/-- A frame survives a step that changes no cell. -/
theorem FrameOk.of_cells {own out : List Handle} {w1 w2 : World} (h : FrameOk hs w own out w1)
    (hc : w2.cells = w1.cells) : FrameOk hs w own out w2 := by
  obtain ⟨hb, hk, hu, ho, hf⟩ := h
  have hk1 : Keeps (foot w1 (out ++ hs)) w1 w2 := keeps_of_cells hc
  obtain ⟨hb2, hu2⟩ := Buf.frame hb hk1
  refine ⟨hb2, hk.trans (spared_of_keeps (Buf.keeps_mono hk1 (Buf.foot_mono fun x hx =>
    List.mem_append_right _ hx))), fun x hx => (hu2 x (List.mem_append_right _ hx)).trans (hu x hx),
    ho.trans (CellsOut.of_cells hc) fun _ _ h => h, fun c hcm => ?_⟩
  rw [foot_of_cells hc] at hcm
  rcases hf c hcm with h1 | h1
  · exact .inl h1
  · exact .inr h1

/--
The frame of `destroy` where it has a meaning, on a live handle next to the handles `hs` of
other owners. `wait_for_pending` and the removes perform no cell operation. The store drops its
two wrappers once, either with its state on an early error or as `drop(blobs)` (storage.rs:604):
each closes its blob and releases its buffer (`wpd_dropWraps`).

- Ok, Err: `hs` are valid, spared and show their bytes, only cells of the copies' buffers
  changed, and the result holds no buffer.
- Undefined behaviour: nothing is said (`wpd`). `destroy_real` rules it out.
-/
theorem wpd_destroy (hl : Live s w) (hb : Bufs w (bufsOf s._0 ++ hs)) :
    wpd (Metadata.destroy.closure_0 s) (bufsPost hs w (bufsOf s._0) fun _ => []) w := by
  have h2 := hl.valid.two
  simp only [Metadata.destroy.closure_0, Inner.destroy, Inner.destroy.closure_0, pure_bind,
    bind_assoc, Future.await, M.onDrop_pure_bind, M.onDrops_pure_bind, Inner.wait_for_pending,
    bind_pure]
  rw [wpd_onDrops, wpd_onDrops, wpd_bind]

  -- `wait_for_pending`: no cell changes, and the state it returns has the store's wrappers.
  -- A run does not see the drop of the store that the future runs when it is dropped.
  refine wpd_mono (wpd_and (wpd_of_wp (wp_wait_for_pending hl
    { ok := fun r _ => r.2 = quietI s._0 ∨ r.2 = s._0, panic := True, crash := fun _ => True,
      div := True } (fun _ _ _ _ => .inl rfl) (fun _ _ _ _ _ => .inr rfl) (fun _ _ => trivial)))
    ((wpd_congr_erase (wait_for_pending_erase _ _ _) _ _).mp
    (wpd_within (noCell_stable w.cells) (noCell_wait_for_pending hl) rfl))) ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro ⟨r1, r2⟩ w1 ⟨hr2, hc1⟩
  have hbl : dataOf r2.state.blobs.toList = bufsOf s._0 := by
    rcases hr2 with h | h <;> (simp only at h; rw [h]) <;> exact dataOf_blobs h2
  have hb1 : Bufs w1 (dataOf r2.state.blobs.toList ++ hs) := by
    rw [hbl]; exact (Buf.frame hb (keeps_of_cells hc1)).1
  have hdrop : ∀ w2, (dropFrame (α := Unit) hs w1 (dataOf r2.state.blobs.toList)).ok () w2 →
      FrameOk hs w (bufsOf s._0) [] w2 := fun w2 hd => by
    rw [hbl] at hd
    exact frame_drop (spared_of_keeps (keeps_of_cells hc1))
      (Buf.frame (bufs_right hb) (keeps_of_cells hc1)).2 (CellsOut.of_cells hc1)
      (fun c hcm => .inl (by rwa [foot_of_cells hc1] at hcm)) hd
  cases r1 with
  | Err e =>

    -- An early error drops the state, whose wrappers release the buffers.
    simp only [core.ops.try_trait.Try.branch, pure_bind, core.mem.drop_glue_if, ite_true,
      drop_glue_context, drop_glue_map, drop_glue_blobs_wraps]
    rw [show core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result Unit MError)
      (R := core.result.Result Empty commonware_runtime.Error) (.Err e) = pure (.Err (.Runtime e))
      from rfl, pure_bind, wpd_bind]
    refine wpd_mono (wpd_dropWraps _ hb1) (fun _ w2 hd => ?_) (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    show wpd _ _ w2
    rw [wpd_pure]
    exact hdrop w2 hd
  | Ok u =>

    -- `drop(blobs)`: the wrappers release the buffers.
    simp only [core.ops.try_trait.Try.branch, pure_bind]
    rw [drop_glue_blobs_wraps, wpd_bind]
    refine wpd_mono (wpd_dropWraps _ hb1) (fun _ w2 hd => ?_) (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    have hF := hdrop w2 hd
    show wpd _ _ w2
    rw [wpd_bind]
    refine wpd_mono (wpd_within (noCell_stable w2.cells) (noCell_usize_sub _ _) rfl)
      (fun t230 w3 hc3 => ?_) (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
    show wpd _ _ w3
    rw [show core.iter.traits.collect.IntoIterator.into_iter (Self := Array Usize)
      #[t230, r2.state.cursor] = pure ⟨[t230, r2.state.cursor]⟩ from rfl, pure_bind]

    -- The removes: the drop flag of the state stays cleared, and no cell changes.
    refine wpd_rustLoop (fun st v => st.2.2 = false ∧ v.cells = w2.cells) trivial ?_
      ⟨rfl, hc3⟩
    rintro ⟨x, it, f1⟩ v ⟨hf, hcv⟩
    simp only at hf
    subst hf
    refine wpd_mono (wpd_until (A := NoCell) (B := fun _ => False)
      (P := fun r => ∀ st', r = .inl st' → st'.2.2 = false)
      (noCell_stable v.cells) (fun _ h => h.elim) ?_ rfl) ?_ (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    · simp only [core.mem.drop_glue_if, drop_glue_context, drop_glue_map,
        Bool.false_eq_true, ite_false, pure_bind, seqRight_eq_bind, storage_remove]
      repeat' (first
        | exact M.until_pure _ (fun _ h => by cases h; rfl)
        | exact M.until_pure _ (fun _ h => nomatch h)
        | refine M.until_withDrops ?_ ?_
        | exact M.forall_within_nil
        | refine M.forall_within_cons ?_ ?_
        | refine M.Until.bind (M.Within.until ?_) fun _ _ => ?_
        | exact M.within_pure _
        | exact M.within_massert _
        | exact noCell_index_usize _ _
        | exact noCell_removeFut _ _ _
        | exact M.within_unreachable
        | refine M.within_withDrops ?_ ?_
        | exact noCell_fromResidual _
        | split)
    · rintro r v' ⟨hP, hcv'⟩
      cases r with
      | inl st' => exact ⟨hP st' rfl, hcv'.trans hcv⟩
      | inr res => exact hF.of_cells (hcv'.trans hcv)

/-- The frame of `destroy`: on a live handle next to the handles `hs` of other owners, only
cells of the copies' buffers change, and the store holds no buffer after it returns.

- Ok, Err: `hs` are valid, spared and show their bytes, of the cells of the start only those
  of the copies' buffers changed, and the result holds no buffer.
- Panic, crash, divergence: nothing is said here (`destroy_real` says it). -/
theorem destroy_bufs (hl : Live s w) (hb : Bufs w (bufsOf s._0 ++ hs)) :
    wp (Metadata.destroy.closure_0 s) (bufsPost hs w (bufsOf s._0) fun _ => []) w :=
  wp_mono (wp_and_wpd (destroy_real s w hl) (wpd_destroy hl hb)) (fun _ _ h => h.2)
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)

end methods

end Commonware.Proofs.Metadata.Real
