import Commonware.Proofs.PagedWriterFootOps
import Commonware.Proofs.PagedViewLaws
import Commonware.Glue.Destructors

/-!
# The frame of the paged writer's methods

A caller may hold buffer handles `hs` next to a writer, for example the checkpoint store and
the other writers of a journal. One fact keeps them apart: the handles of all owners are valid
together, `Bufs w (handles s ++ hs)`. Each method of the writer keeps that fact and leaves
the other handles alone. At every return the caller's handles are valid together with the
handles of what the call returns, they are spared (their cells but shared reference counts
are unchanged: a call that drops or clones a buffer moves the count of its record, which a
handle of `hs` may share) and they show the same bytes.

```text
 Bufs w (own ++ hs)  --method-->  Bufs w' (out r ++ hs)
                                  Spared hs w w'                  hs keep their cells, but
                                                                  shared counts
                                  Unmoved hs w w'                 and their bytes
                                  CellsOut (cs ++ foot w own) w w'
                                                                  no other cell of w changed
                                  FootFrom (foot w own) w w' (out r)
                                                                  out r reaches own's cells
                                                                  or new cells
 own: the writer's handles at the call. out r: those of the writer of an Ok, none for an Err
 (the writer was dropped). cs: the cells the call may change that own does not reach
```

The writer holds its blob handle in a counted `Arc` (Std/Arc.lean), which its sealed handles
and readers share. Dropping the writer releases one reference: an update of the count cell,
and at the release of the last reference the close of the blob.

```text
 drop_glue s     count cell c of s.blob     the blob s.blob.val
                 n -> n - 1                 n = 1: Blob.close
```

So a method that may drop the writer names `c` in `cs`, and its frame takes the premise
that the caller's handles do not reach `c`. No frame without `c` holds
(`drop_frame_needs_count`), and no footprint without its update bounds the drop
(`drop_writer_not_blobIo`).

A frame says nothing about panic, crash and divergence. The method's own contract states
them, and `Buf.wp_and` joins the two facts about one call. A crash ends all buffer memory, so
no frame is stated there. Every statement is about the generated code at the real
destructor of the blob handle, `Blob.close`.
-/

namespace Commonware.Proofs.PagedFrame

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedFoot (BlobIo)
open Commonware.Proofs.PagedTip (un)

/-- What a writer method that starts with the handles `own` leaves of the handles `hs` the
caller holds: at a return `a` they are valid together with the handles `out a` of the
result, are spared and show the same bytes. Of the cells of `w` only cells of `cs` and of
the footprint of `own` changed, and the handles of the result reach the cells of `own` or
new cells. -/
def framePost {α : Type} (hs : List Handle) (w : World) (own : List Handle) (cs : List Nat)
    (out : α → List Handle) : Post α where
  ok a w' := Bufs w' (out a ++ hs) ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
    CellsOut (cs ++ foot w own) w w' ∧ FootFrom (foot w own) w w' (out a)
  panic := True
  crash _ := True
  div := True

/-- The handles a result holds: those of the value of an `Ok`, none for an `Err`. -/
def okHandles {α : Type} (own : α → List Handle) : RRes α → List Handle
  | .Ok a => own a
  | .Err _ => []

/-! ## Steps that keep every cell but the count cell -/

section io

variable {Phase : Type}

/-- The effects of work on blob `id` that holds no buffer and of the drop of a handle of the
`Arc` around it: `BlobIo id` and updates of the count cell `c`. -/
def CountIo (id c : Nat) (e : Eff) : Prop := BlobIo id e ∨ ∃ u, e = .cell (.upd c u)

/-- An update of a cell keeps the number of cells. -/
theorem upd_step_length {c : Nat} {u : CellUpd} {cs cs' : List CellSlot}
    {r : (CellOp.upd c u).Resp} (h : (CellOp.upd c u).step cs = some (r, cs')) :
    cs'.length = cs.length := by
  simp only [CellOp.step] at h
  split at h
  · simp only [Option.some.injEq, Prod.mk.injEq] at h
    rw [← h.2]
  · split at h
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.2]
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.2, List.length_set]

/-- An update of a cell changes no other cell. -/
theorem upd_step_other {c j : Nat} {u : CellUpd} {cs cs' : List CellSlot}
    {r : (CellOp.upd c u).Resp} (h : (CellOp.upd c u).step cs = some (r, cs')) (hj : c ≠ j) :
    cs'[j]? = cs[j]? := by
  simp only [CellOp.step] at h
  split at h
  · simp only [Option.some.injEq, Prod.mk.injEq] at h
    rw [← h.2]
  · split at h
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.2]
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.2, List.getElem?_set_ne hj]

/-- Every effect of `CountIo id c` keeps the cells of `w` other than `c` and loses none. -/
theorem stable_countIo (id c : Nat) (w : World) :
    World.Stable (CountIo id c) (fun w' => CellsOut [c] w w') := by
  refine ⟨fun e he w₁ r w₂ hw hx => ?_, fun e he w₁ w₂ hw hx => ?_⟩
  · rcases he with hb | ⟨u, rfl⟩
    · have hcells : w₂.cells = w₁.cells :=
        World.exec_cells (fun c' hc' => by rw [hc'] at hb; exact hb) hx
      exact ⟨hcells ▸ hw.1, fun j hj hn => by rw [hcells]; exact hw.2 j hj hn⟩
    · obtain ⟨cs, hs, rfl⟩ := World.exec_cell_next hx
      have hlen := upd_step_length hs
      refine ⟨by show w.cells.length ≤ cs.length; rw [hlen]; exact hw.1, fun j hj hn => ?_⟩
      have hne : c ≠ j := fun h' => hn (List.mem_singleton.mpr h'.symm)
      show cs[j]? = _
      rw [upd_step_other hs hne]
      exact hw.2 j hj hn
  · rcases he with hb | ⟨u, rfl⟩
    · have hcells := World.exec_crash_cells hx
      exact ⟨hcells ▸ hw.1, fun j hj hn => by rw [hcells]; exact hw.2 j hj hn⟩
    · exact absurd hx (World.exec_cell_ne_crash _ _ _)

/--
A computation on one blob that holds no buffer and may drop a handle of the `Arc` around it
keeps every cell but the count cell `c`: to prove a postcondition it is enough to prove it
for worlds that keep the cells of the start but `c`, at a return and at a crash.
-/
theorem wp_cellsBut {α : Type} {id c : Nat} {m : M α} (hm : m.Within (CountIo id c))
    {Q : Post α} {w : World}
    (h : wp m { ok := fun a w' => CellsOut [c] w w' → Q.ok a w', panic := Q.panic,
                crash := fun w' => CellsOut [c] w w' → Q.crash w', div := Q.div } w) :
    wp m Q w :=
  wp_mono (wp_and_within (stable_countIo id c w) hm (CellsOut.refl [c] w) h)
    (fun _ _ h' => h'.1 h'.2) (fun h' => h') (fun _ h' => h'.1 h'.2) (fun h' => h')

/-- A `wp` fact whose postcondition admits no panic, crash or divergence: the call returns. -/
theorem wp_ok_exists {α : Type} {m : M α} {Q : Post α} {w : World} (h : wp m Q w)
    (hp : ¬ Q.panic) (hc : ∀ w', ¬ Q.crash w') (hd : ¬ Q.div) : ∃ a w', Q.ok a w' := by
  unfold wp at h
  cases hm : m.result w with
  | ok a w' => rw [hm] at h; exact ⟨a, w', h⟩
  | panic => rw [hm] at h; exact absurd h hp
  | ub => rw [hm] at h; exact h.elim
  | crash w' => rw [hm] at h; exact absurd h (hc w')
  | div => rw [hm] at h; exact absurd h hd

/-- The cells of `hs` are among the cells of `own ++ hs`. -/
theorem keeps_right {own hs : List Handle} {w w' : World}
    (hk : Keeps (foot w (own ++ hs)) w w') : Keeps (foot w hs) w w' :=
  keeps_mono hk (foot_mono fun _ hx => List.mem_append_right _ hx)

/-- A step that keeps every cell keeps the frame of a result that holds the same handles,
or none. -/
theorem frame_of_cells {own own' hs : List Handle} {w w' : World} (hb : Bufs w (own ++ hs))
    (hc : w'.cells = w.cells) (hown : own' = own ∨ own' = []) :
    Bufs w' (own' ++ hs) ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
      CellsOut (foot w own) w w' ∧ FootFrom (foot w own) w w' own' := by
  have hk : Keeps (foot w (own ++ hs)) w w' := keeps_of_cells hc
  obtain ⟨hb', hu⟩ := Buf.frame hb hk
  refine ⟨?_, spared_of_keeps (keeps_right hk), fun x hx => hu x (List.mem_append_right _ hx),
    CellsOut.of_cells hc, ?_⟩
  · rcases hown with rfl | rfl
    · exact hb'
    · exact PagedTip.Laws.forget_all hb'
  · rcases hown with rfl | rfl
    · intro c hcm
      rw [foot_of_cells (hs := own') hc] at hcm
      exact Or.inl hcm
    · intro c hcm
      rw [foot_nil] at hcm
      exact absurd hcm (List.not_mem_nil)

/-- A step that changes no cell that existed keeps the frame of a result that holds the same
handles. -/
theorem frame_of_stays {own hs : List Handle} {w w' : World} (hb : Bufs w (own ++ hs))
    (hst : Stays [] w w') :
    Bufs w' (own ++ hs) ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
      CellsOut (foot w own) w w' ∧ FootFrom (foot w own) w w' own := by
  have hk : Keeps (foot w (own ++ hs)) w w' :=
    PagedTip.Laws.keeps_of_stays_nil (stays_foot_nil.mpr hst) hb
  obtain ⟨hb', hu⟩ := Buf.frame hb hk
  have hko : Keeps (foot w own) w w' :=
    keeps_mono hk (foot_mono fun _ hx => List.mem_append_left _ hx)
  have hbo : Bufs w own := PagedTip.Laws.bufs_sub hb (List.sublist_append_left _ _)
  refine ⟨hb', spared_of_keeps (keeps_right hk), fun x hx => hu x (List.mem_append_right _ hx),
    (CellsOut.of_stays hst).mono (fun _ h => nomatch h), fun c hcm => ?_⟩
  rw [foot_keeps hbo hko] at hcm
  exact Or.inl hcm

/-- A step that keeps every cell of `w` but `c`, which the handles of the result and of the
caller do not reach, keeps the frame of a result that holds the same handles, or none. -/
theorem frame_of_but {own own' hs : List Handle} {w w' : World} {c : Nat}
    (hb : Bufs w (own ++ hs)) (hcw : CellsOut [c] w w') (hown : own' = own ∨ own' = [])
    (hno : c ∉ foot w (own' ++ hs)) :
    Bufs w' (own' ++ hs) ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
      CellsOut (c :: foot w own) w w' ∧ FootFrom (foot w own) w w' own' := by
  have hb' : Bufs w (own' ++ hs) := by
    rcases hown with rfl | rfl
    · exact hb
    · exact PagedTip.Laws.forget_all hb
  have hk : Keeps (foot w (own' ++ hs)) w w' :=
    ⟨hcw.1, fun i hi => hcw.2 i (foot_lt hb' i hi) fun hm => hno (by
      rw [List.mem_singleton] at hm; subst hm; exact hi)⟩
  obtain ⟨hb'', hu⟩ := Buf.frame hb' hk
  refine ⟨hb'', spared_of_keeps (keeps_right hk), fun x hx => hu x (List.mem_append_right _ hx),
    hcw.mono fun x hx => by rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..,
    ?_⟩
  rcases hown with rfl | rfl
  · have hbo : Bufs w own' := PagedTip.Laws.forget_all (Buf.perm hb List.perm_append_comm)
    intro x hx
    rw [foot_keeps hbo (keeps_mono hk (foot_mono fun _ h => List.mem_append_left _ h))] at hx
    exact .inl hx
  · exact FootFrom.nil _ _ _

/-- Dropping a writer at `Blob.close`: one update of the count cell of its blob's `Arc`,
and at the release of the last reference the close of the blob, then the drop of the tip
buffer, which performs buffer cell operations and draws only. -/
theorem within_drop_writer [LawProof.OwnerDropsRun RawBytes.callerOwners] (x : Writer Blob Phase) :
    (core.mem.drop_glue x).Within
      (fun e => CountIo x.blob.val.id x.blob.strong.id e ∨ BufEff e) := by
  rw [PagedInv.drop_writer_eq]
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · rw [Std.Arc.drop_glue_eq]
    refine (Std.Arc.within_drop x.blob (fun u => .inr ⟨u, rfl⟩) ?_).mono fun _ h => .inl h
    show (Blob.close x.blob.val).Within _
    exact (((M.within_issue (A := BlobIo x.blob.val.id) (r := .close x.blob.val.id) rfl).bind
      fun _ => M.within_pure ()).mono fun _ h => .inl h)
  · exact (PagedTip.Laws.within_drop _).mono fun _ h => .inr h

/-- The drop of a writer is no work on its blob alone: its first effect updates the count
cell of the blob's `Arc`, which `BlobIo` excludes. -/
theorem drop_writer_not_blobIo (x : Writer Blob Phase) :
    ¬ (core.mem.drop_glue x).Within (BlobIo x.blob.val.id) := by
  intro h
  have h0 := h 0
  rw [PagedInv.drop_writer_eq, Std.Arc.drop_glue_eq] at h0
  simp only [Std.Arc.drop, Std.Count.release, Sync.Atomic.fetch_sub, M.cell, M.tree_bind,
    M.tree_lift] at h0
  cases h0 with
  | op _ _ he _ => exact he

/-- `wait_for_sync` at `Blob.close`: no cell operation but, on an error, the drop of the
writer. -/
theorem within_wait_for_sync [LawProof.OwnerDropsRun RawBytes.callerOwners] (s : Writer Blob Phase)
    (hst : ∀ c, s.sync_state = SyncState.Pending c → ∃ t, c = completionOf t) :
    (Writer.wait_for_sync.closure_0 s).Within
      (fun e => CountIo s.blob.val.id s.blob.strong.id e ∨ BufEff e) := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  refine M.within_onDrop (within_drop_writer s) ((PagedFoot.within_waitPending_lent
    (fun _ h => .inl (.inl h)) hst fun e he x => by
      rw [List.mem_singleton] at he
      subst he
      exact within_drop_writer { s with sync_state := x }).bind fun x => ?_)
  cases x.1 with
  | Err e => exact (within_drop_writer _).bind fun _ => M.within_pure _
  | Ok _ => exact M.within_pure _

/--
The frame of `Writer::wait_for_sync`: the handles `hs` the caller holds next to the writer
stay valid with the writer's handles, are spared and keep their bytes. Of the cells of `w`
at most the count cell of the blob's `Arc` changed: an error drops the writer.

Premises: `Inv s w g` (it puts the count cell outside the writer's handles), the handles of
`s` and `hs` are valid together (`hb`), and `hs` do not reach the count cell (`hc`).
Outcomes.
- ok: `Ok s'` holds the handles of `s` (only the sync state changed) and `Bufs w'
  (handles s' ++ hs)`. `Err`: the writer was dropped, `Bufs w' hs`. In both `hs` are
  spared and show the same bytes, and only the count cell and the writer's cells may differ.
- panic, crash, div: not restricted here. `wait_for_sync_spec` says it never panics and
  ends.
-/
theorem wait_for_sync_frame {s : Writer Blob Phase} {w : World} {g : Ghost}
    {hs : List Handle} (hinv : Inv s w g) (hb : Bufs w (handles s ++ hs))
    (hc : s.blob.strong.id ∉ foot w hs) :
    wp (Writer.wait_for_sync.closure_0 s)
      (framePost hs w (handles s) [s.blob.strong.id] (okHandles handles)) w := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  rw [wp_onDrop, wp_bind,
    (waitPending_unwLe_nil _ _).wp_eq (waitPending_noPanic hinv.held hinv.rel)]
  refine PagedFoot.wp_cells (PagedFoot.within_waitPending_io (id := s.blob.val.id)
    (PagedFoot.tkOk_of_rel hinv.rel)) (wp_waitPending hinv.held hinv.rel _
    (fun _ _ _ => trivial) (fun e w' hi' hh' _ hcl' => ?_) (fun w1 _ _ _ _ hcl => ?_))
  · -- An error drops the writer: the count cell and the tip's cells may change.
    rw [Post.bind_ok]
    show wp (core.mem.drop_glue { s with sync_state := s.sync_state } >>=
      fun _ => pure (core.result.Result.Err e)) _ w'
    rw [wp_bind]
    have hk : Keeps (foot w (handles s ++ hs)) w w' := keeps_of_cells hcl'
    have hout : s.blob.strong.id ∉ foot w' (handles s ++ hs) := by
      rw [foot_of_cells hcl']; exact fun hm => (foot_append _ hm).elim hinv.out hc
    refine wp_drop_writer_with (I := fun _ => True) blobDropSafe_close _ hi' hh'.fresh hh'.wf
      (fun _ _ => trivial) (CountKept.of_cells hcl' hinv.alive hinv.out).1 (Buf.frame hb hk).1
      hout _ (fun w'' _ hc'' hb'' hsp'' hu'' => ?_) fun _ _ => trivial
    rw [Post.bind_ok, wp_pure]
    have hfo : foot w' (handles s) = foot w (handles s) := foot_of_cells hcl'
    refine ⟨hb'', (spared_of_keeps (keeps_right hk)).trans hsp'',
      fun x hx => (hu'' x hx).trans ((Buf.frame hb hk).2 x (List.mem_append_right _ hx)),
      (CellsOut.of_cells hcl').trans (by rw [hfo] at hc''; exact hc'') fun _ _ h => h,
      FootFrom.nil _ _ _⟩
  · -- The wait changed no cell.
    rw [Post.bind_ok]
    show wp (pure (core.result.Result.Ok { s with sync_state := waited s.sync_state })) _ w1
    rw [wp_pure]
    obtain ⟨h1, h2, h3, h4, h5⟩ := frame_of_cells hb hcl (Or.inl rfl)
    exact ⟨h1, h2, h3, h4.mono fun _ h => List.mem_append_right _ h, h5⟩

/--
The frame of dropping a writer (its drop glue at `Blob.close`): the handles `hs` the caller
holds stay valid, are spared and keep their bytes. Of the cells of `w` at most the count
cell of the blob's `Arc` and the writer's cells changed.

Premises: the world is idle, fresh and well formed (the premises of `blobDropSafe_close`),
the count cell holds a reference (`ha`: the caller holds the writer), the handles of `s`
and `hs` are valid together (`hb`), and neither the writer's handles (`ho`, `Inv.out`)
nor `hs` (`hc`) reach the count cell.
Outcomes.
- ok: `Bufs w' hs`, `hs` spared and showing the same bytes.
- panic, crash, div: not restricted here. `wp_drop_writer` says the drop never panics and
  adds no crash state.
-/
theorem drop_frame (s : Writer Blob Phase) {w : World} {hs : List Handle} (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) (ha : s.blob.Alive w)
    (hb : Bufs w (handles s ++ hs)) (ho : s.blob.strong.id ∉ foot w (handles s))
    (hc : s.blob.strong.id ∉ foot w hs) :
    wp (core.mem.drop_glue s) (framePost hs w (handles s) [s.blob.strong.id] fun _ => []) w :=
  wp_drop_writer_with (I := fun _ => True) blobDropSafe_close s hi hf hwf (fun _ _ => trivial) ha
    hb (fun hm => (foot_append _ hm).elim ho hc) _
    (fun _ _ hc' hb' hsp hu => ⟨hb', hsp, hu, hc', FootFrom.nil _ _ _⟩) fun _ _ => trivial

/--
No frame of the drop without the count cell holds: from a count of 2 or more, the drop of a
writer whose count cell its handles do not reach returns in a world where that cell holds one
less, so `CellsOut (foot w (handles s))` fails.

Premises: the count cell holds `n` with `2 <= n`, and the writer's handles do not reach it.
-/
theorem drop_frame_needs_count (s : Writer Blob Phase) {w : World} {hs : List Handle}
    {n : Usize} {l : LockState} (hh : w.Holds s.blob.strong.id n l) (h2 : 2 ≤ n.val.toNat)
    (hb : Bufs w (handles s)) (hno : s.blob.strong.id ∉ foot w (handles s)) :
    ¬ wp (core.mem.drop_glue s) (framePost hs w (handles s) [] fun _ => []) w := by
  intro h
  have harc : ∀ Q : Post Unit, wp (core.mem.drop_glue s.blob) Q w ↔
      Q.ok () (w.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.down n), l⟩) := fun Q => by
    rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds s.blob hh]
    simp only [show n.val.toNat ≠ 0 by omega, show n.val.toNat ≠ 1 by omega, ite_false]
  have hne : (core.mem.drop_glue s.blob).result w ≠ .panic := fun hp => by
    have hw := (harc { ok := fun _ _ => True }).mpr trivial
    rw [wp_def, hp] at hw
    exact hw
  rw [PagedInv.drop_writer_eq, wp_def, M.result_dropParts_cons _ _ w hne, ← wp_def, wp_bind,
    harc] at h
  simp only [Post.bind_ok] at h
  rw [M.dropParts_single, wp_erase] at h
  -- The count step changed only the count cell, so the tip is valid after it, and the drop
  -- of the tip keeps the count cell, which it does not reach.
  have hlt := lt_of_holds hh
  have hk : Keeps (foot w (handles s)) w
      (w.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.down n), l⟩) :=
    ⟨by simp [World.setCell], fun c hc =>
      List.getElem?_set_ne fun he => hno (by rw [he]; exact hc)⟩
  have hb₁ := (Buf.frame hb hk).1
  obtain ⟨_, w₂, ⟨-, -, -, hcells, -⟩, -, -, -, hst⟩ :=
    wp_ok_exists (Buf.wp_and h (PagedTip.Laws.wp_drop (hs := []) hb₁)) (fun h => h.2)
      (fun _ h => h.2) (fun h => h.2)
  have hslot := hcells.2 _ hlt (by simpa using hno)
  have hfe : foot (w.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.down n), l⟩) (handles s) =
      foot w (handles s) := foot_keeps hb hk
  have hslot₂ := hst.2.2.2.2.2.2.2.2.2.2 s.blob.strong.id (by simpa [World.setCell] using hlt)
    (by show s.blob.strong.id ∉ foot _ (handles s); rw [hfe]; exact hno)
  have hdown : (w.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.down n), l⟩).Holds
      s.blob.strong.id (Std.Count.down n) l := PagedFoot.holds_setCell hh
  have hsame : w.Holds s.blob.strong.id (Std.Count.down n) l := by
    show w.cells[s.blob.strong.id]? = _
    rw [← hslot, hslot₂]; exact hdown
  have hv := congrArg (fun v => (Cell.dec (T := Usize) v).map (·.val.toNat))
    (Option.some.inj (hsame.symm.trans hh) |> congrArg CellSlot.value)
  simp only [Cell.dec_enc, Option.map_some, Option.some.injEq] at hv
  rw [Std.Count.down_toNat (by omega)] at hv
  omega

end io

/-! ## Steps that write buffer memory -/

section buf

variable {Phase : Type}

/--
The frame of `Writer::read_into` for a range inside the tail of the tip buffer: no cell that
existed changes, so the handles `hs` the caller holds next to the writer stay valid with the
writer's, are spared and keep their bytes.

Premises: those of `PagedView.Laws.writer_read_into_buffered` (the tip invariant, the slice
has at most `isize::MAX` bytes, the buffer end fits `u64`, the range is within the buffered
offsets and starts in the tail), and the
handles of `s` and `hs` are valid together (`hb`).
Outcomes.
- ok: `Bufs w' (handles s ++ hs)` (the writer is borrowed), `hs` spared, `hs` show
  the same bytes.
- panic, crash, div: not restricted here. `writer_read_into_buffered` says none happens.
-/
theorem read_frame {s : Writer Blob Phase} {w : World} {hs : List Handle} (hsh : Shape s w)
    (buf : Array U8) (offset : U64) (hbuf : buf.size ≤ Raw.isizeMax)
    (hsz : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64)
    (hlo : s.buffer.offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ s.buffer.offset.toNat + un s.buffer.len)
    (hchunk : (PagedTip.Laws.prefixBytes w s.buffer).size ≤
      offset.toNat - s.buffer.offset.toNat)
    (hb : Bufs w (handles s ++ hs)) :
    wp (Writer.read_into.closure_0 s buf offset)
      (framePost hs w (handles s) [] fun _ => handles s) w :=
  wp_mono (PagedView.Laws.writer_read_into_buffered s hsh.tip buf offset hbuf hsz hlo hend
      hchunk)
    (fun _ _ hr => frame_of_stays hb hr.1)
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)

end buf

end Commonware.Proofs.PagedFrame
