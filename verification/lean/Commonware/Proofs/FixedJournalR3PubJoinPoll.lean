import Commonware.Core.PollMarks
import Commonware.Proofs.PagedWriterScanJournal
import Commonware.Proofs.FixedJournalR3PubJoinRely

/-!
# The join of the sync futures: every poll and every drop, and the law

`joinSyncs_of_rely` (FixedJournalR3PubJoinRely.lean) proves `joinPost` from what each sync future
does. This file proves that over the generated body of the sync future of a flushed writer with
less than one page buffered, and with it `SyncJoinLaw` (`syncJoinLaw`).

Such a writer has no flush work (`workB_flushed`), so its sync future is five scopes that owe
the drop of the writer around the work of `SyncState::sync` on its state (`syncFut_flushed`):

```text
 state in w0            first poll                         stops at              rest
 Clean                  returns Ok, no effect              never                 spent
 Dirty                  issues the sync of its blob        the wait of ticket t  restD x t
 Pending (completion t) reads the reply stored in w0       the wait of ticket t  restP x t
```

A poll of a rest stops again with the same rest, returns the writer clean after an Ok reply, or
drops the writer and returns the error (`core_restD`, `core_restP`). The claim on a pending
future (`SyncClaim`) names the rest and, for `Dirty`, the started sync (`SyncTicket`). Every
poll and every drop stays within the effects of its entry, so `joinFlight_stable` and the
rely of the other entries hold around it (`hpoll_of_core`). A drop of a pending future or of a
returned value drops the writer in a tame world with other syncs in flight
(`wp_drop_writer_tame`): only the count cell of the entry changes, a close of its blob leaves
nothing in flight.

The poll laws through the scope marks of generated code are in Core/PollMarks.lean.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open commonware_storage.metadata (Config)
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Journal.Model (Rest)
open Commonware.Proofs.TryJoinAll (elemPollPost elemDropPost OwesNothing)
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged.writer (Writer)
open commonware_storage.journal.contiguous.fixed (Recovery)
open Commonware.Proofs.PagedInv (syncW workB psOf SmallTip Flushed Shape)
open Commonware.Proofs.PagedSync (syncSt waitPending cleanB)
open Commonware.Proofs.PagedTip (un)

/-! ## The sync future of a flushed writer, unfolded -/

section unfold

variable {Phase : Type}

/-- A flushed writer with less than one page buffered has no flush work. -/
theorem workB_flushed {s : Writer Blob Phase} {w : World} (hsh : Shape s w) (hsm : SmallTip s)
    (hfl : Flushed s) : workB s true = false := by
  rw [PagedInv.workB_small hsh hsm, Bool.true_and]
  by_cases h0 : un s.buffer.len = 0
  · have hz : s.buffer.len = 0 := PagedTip.un_inj (by rw [h0]; rfl)
    simp [PagedBuild.dirtyB, hz]
  · obtain ⟨a, ha, hal⟩ := hfl h0
    have he : (RInt.cast a.len : Usize) = s.buffer.len := PagedTip.un_inj (by
      rw [← hal]; exact Commonware.Proofs.Paged.toNat_cast_U16_Usize a.len)
    simp [PagedBuild.dirtyB, ha, U16.toUsize, he]

/-- With no flush work, `flush_internal` returns `Ok false` and the writer as it is, with no
effect. -/
theorem flush_nowork (s : Writer Blob Phase) (hps : 0 < psOf s) (wpp sync : Bool)
    (lent : List (Writer Blob Phase → M Unit)) (hw : workB s wpp = false) :
    Writer.flush_internal.closure_0 s wpp sync lent = M.onDrops [] (pure (.Ok false, s)) := by
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, PagedInv.has_flush_work_eq s wpp hps, pure_bind, hw,
    M.unwinding_pure]
  rfl

end unfold

/-- The map of the result of `writer.sync()` to the pair with its key (fixed.rs 855). -/
abbrev pairK (A : Type) (k : U64) : Wr Storage → M (U64 × Wr Storage) :=
  Recovery.sync_pending.closure_0.closure_1.closure_0.closure_0 (E := Storage) (A := A) k

/-- The sync future of the entry `x`: `Writer::sync` of its writer, mapped to the pair with its
key, owing the drop of the writer until its first poll. -/
theorem syncFut_eq (A : Type) (x : U64 × Wr Storage) :
    syncFut A x = M.onDrop (core.mem.drop_glue x.2)
      (syncW x.2 >>= fun r => core.result.Result.map r (pairK A x.1)) := by
  unfold syncFut Recovery.sync_pending.closure_0.closure_1.closure_0
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, Writer.sync, pure_bind, Future.await,
    M.onDrop_pure_bind]
  exact congrArg _ (congrArg (· >>= _) (PagedInv.sync_writer_eq x.2))

/-! ## The drop of a writer while other syncs are in flight -/

section drop

variable {Phase : Type}

/-- The destructor of a tip buffer works on buffer memory and never stops a poll: the drops of
its prefix and of its tail. -/
theorem within_tip_run [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : commonware_runtime.utils.buffer.paged.tip.Buffer) :
    (core.mem.drop_glue b).Within Buf.BufRunEff := by
  show (M.dropParts [core.mem.drop_glue b.«prefix», core.mem.drop_glue b.tail]).Within _
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact Buf.drop_bufs_within_run _
  · exact Buf.drop_mut_within_run _

/-- A cell write keeps the world tame and its crash states. -/
theorem shrinks_setCell {w : World} (h : Tame w) (i : Nat) (c : CellSlot) :
    Runtime.Shrinks w (w.setCell i c) :=
  ⟨Tame.congr (w := w) (w' := w.setCell i c) rfl rfl h,
    fun d hd => by rwa [ArcBlob.crashStates_setCell] at hd⟩

/-- `Blob::close` in a tame world keeps the world tame with no new crash state, and every cell. -/
theorem wp_close_cells (b : Blob) {w : World} (h : Tame w) :
    wp (Blob.close b) { ok := fun _ w' => Runtime.Shrinks w w' ∧ w'.cells = w.cells,
                        crash := fun w' => Runtime.Shrinks w w' } w := by
  have hw : (Blob.close b).Within fun e => ∀ c, e ≠ .cell c :=
    (M.within_issue (r := .close b.id) fun _ h => nomatch h).bind fun _ => M.within_pure ()
  exact wp_mono (wp_and_within (PagedFoot.stable_cells (fun c h => h c rfl) w.cells) hw rfl
    (wp_close_tame b h)) (fun _ _ h => h) id (fun _ h => h.1) id

/--
The drop of a writer in a tame world, whatever is in flight: one reference less on the counted
`Arc` of its blob handle, whose release from 1 closes the blob, then the drop of the tip
buffer. Wherever it stops the world is tame with no crash state the start did not have. Of the
cells only the count cell and the cells the tip reaches change.
Premises: the count cell holds a reference (`Std.Arc.Alive`), the handles of the tip are valid
and do not reach the count cell.
Outcomes: Ok as said. Panic: never. Crash: as said. Divergence: never.
-/
theorem wp_drop_writer_tame (x : Writer Blob Phase) {w : World} (ht : Tame w)
    (ha : x.blob.Alive w) (hb : Buf.Bufs w (PagedInv.handles x))
    (hout : x.blob.strong.id ∉ Buf.foot w (PagedInv.handles x)) (Q : Post Unit)
    (hok : ∀ w', Runtime.Shrinks w w' →
      Buf.CellsOut (x.blob.strong.id :: Buf.foot w (PagedInv.handles x)) w w' → Q.ok () w')
    (hcrash : ∀ w', Runtime.Shrinks w w' → Q.crash w') :
    wp (core.mem.drop_glue x) Q w := by
  refine PagedInv.wp_drop_writer_seq x ?_
  rw [Std.Arc.drop_glue_eq]
  have hset : ∀ c : CellSlot,
      Buf.CellsOut [x.blob.strong.id] w (w.setCell x.blob.strong.id c) :=
    fun c => ⟨by simp [World.setCell], fun _ _ hj =>
      List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩
  have htip : ∀ w₁, Runtime.Shrinks w w₁ → Buf.CellsOut [x.blob.strong.id] w w₁ →
      wp (core.mem.drop_glue x.buffer) Q w₁ := by
    intro w₁ hs₁ hc₁
    have hk : Buf.Keeps (Buf.foot w (PagedInv.handles x)) w w₁ :=
      ⟨hc₁.1, fun c hc => hc₁.2 c (Buf.foot_lt hb c hc) fun hm => by
        rw [List.mem_singleton] at hm; exact hout (hm ▸ hc)⟩
    have hb₁ := (Buf.frame hb hk).1
    have hfe : Buf.foot w₁ (PagedInv.handles x) = Buf.foot w (PagedInv.handles x) :=
      Buf.foot_keeps hb hk
    refine wp_mono (PagedTip.Laws.wp_drop (hs := []) hb₁) (fun _ w₂ h => ?_) False.elim
      (fun _ => False.elim) False.elim
    obtain ⟨-, -, -, hst⟩ := h
    have hst' : Buf.Stays (Buf.foot w (PagedInv.handles x)) w₁ w₂ := by
      rw [← hfe]; exact hst
    have hsh : Runtime.Shrinks w₁ w₂ :=
      ⟨Tame.congr hst'.1 hst'.2.1 hs₁.1,
        PagedInv.crashSafe_of_stays (I := fun d => crashStates w₁ d) (fun _ h => h) hst'⟩
    exact hok w₂ (hs₁.trans hsh) ((hc₁.mono fun c hc => by simp at hc; simp [hc]).trans
      (Buf.CellsOut.of_stays hst') fun c _ hc => List.mem_cons_of_mem _ hc)
  refine Std.Arc.wp_drop_alive x.blob ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · refine wp_mono (wp_close_cells x.blob.val (shrinks_setCell ht _ _).1) (fun _ w' h => ?_)
      False.elim (fun w' h => hcrash w' ((shrinks_setCell ht _ _).trans h)) False.elim
    exact htip w' ((shrinks_setCell ht _ _).trans h.1)
      ((hset _).trans (Buf.CellsOut.of_cells (fp := []) h.2) fun _ _ hm => by cases hm)
  · exact htip _ (shrinks_setCell ht _ _) (hset _)

end drop

/-! ## The body of the sync future of a flushed writer -/

/-- The result a sync future returns. -/
abbrev SRes : Type := core.result.Result (U64 × Wr Storage) RErr

/-- The cleanup the sync future owes inside `SyncState::sync`: the drop of the writer with the
sync state the callee holds there (the `lent` of `Writer::sync`). -/
abbrev lentW (s : Wr Storage) (st : SyncState) : M Unit :=
  core.mem.drop_glue { s with sync_state := st }

/-- What `Writer::sync` and the sync future do with the result of `SyncState::sync`: an error
drops the writer, Ok returns it clean with the flushed page durable, and the key is paired. -/
def afterSt (A : Type) (x : U64 × Wr Storage) (y : core.result.Result Unit RErr × SyncState) :
    Future SRes :=
  (match y.1 with
    | .Err e => do core.mem.drop_glue { x.2 with sync_state := y.2 }; pure (.Err e)
    | .Ok _ => pure (.Ok { x.2 with
        sync_state := y.2
        durable_page_state := x.2.partial_page_state })) >>= fun r =>
    core.result.Result.map r (pairK A x.1)

/-- The sync future of a flushed writer with less than one page buffered: behind the scopes of
the sync future, of `Writer::sync`, of the empty flush, of `SyncState::sync` and of
`wait_for_pending`, the work of `SyncState::sync` on the state, then `afterSt`. A panic of
an awaited future there runs the drop of the writer with the state the callee holds (`lentW`),
then goes on. -/
theorem syncFut_flushed (A : Type) (x : U64 × Wr Storage) {w : World} (hsh : Shape x.2 w)
    (hsm : SmallTip x.2) (hfl : Flushed x.2) :
    syncFut A x = M.onDrop (core.mem.drop_glue x.2) (M.onDrop (core.mem.drop_glue x.2)
      (M.onDrops [] (M.onDrops [] (M.onDrops []
        ((match x.2.sync_state with
          | .Pending c => do
            let r ← M.unwinding [lentW x.2 x.2.sync_state]
              (M.withDrops [lentW x.2 x.2.sync_state] (M.onDrops [] c._0.fut))
            match r with
            | .Ok _ => pure (core.result.Result.Ok (), SyncState.Clean)
            | .Err e => pure (.Err e, x.2.sync_state)
          | st => pure (.Ok (), st)) >>= fun z =>
          (match z.1 with
            | .Err e => pure (.Err e, z.2)
            | .Ok _ =>
              if cleanB z.2 then pure (.Ok (), z.2)
              else do
                let r ← M.unwinding [lentW x.2 z.2]
                  (M.withDrops [lentW x.2 z.2] (Glue.syncFut x.2.blob.val))
                match r with
                | .Err e => pure (.Err e, z.2)
                | .Ok _ => pure (.Ok (), SyncState.Clean)) >>= afterSt A x))))) := by
  rw [syncFut_eq, PagedInv.syncW,
    flush_nowork x.2 hsh.ps_pos true true _ (workB_flushed hsh hsm hfl)]
  simp only [M.onDrop_bind, M.onDrops_bind, pure_bind, bind_assoc, syncSt, waitPending,
    ArcBlob.sync_eq, blob_sync, pure_bind, List.map_cons, List.map_nil, M.unwinding_pure]
  obtain ⟨k, s⟩ := x
  dsimp only
  cases hs : s.sync_state <;> rfl

/-! ## The rests of a sync future -/

/-- The finished scopes of the sync future and of `Writer::sync` in front of a rest: each owed the
drop of the writer until its first poll. -/
def behind {β : Type} (x : U64 × Wr Storage) (f : Future β) : Future β :=
  M.withDrop (core.mem.drop_glue x.2) (pure ()) >>= fun _ =>
    M.withDrop (core.mem.drop_glue x.2) (pure ()) >>= fun _ => f

/-- A post whose rests are mapped by `k` after a poll that stopped. -/
def restMap {β : Type} (Q : Post (Option β × Future β)) (k : Future β → Future β) :
    Post (Option β × Future β) :=
  { Q with ok := fun y w' => Q.ok (y.1, M.mapRest k y) w' }

theorem markChain_behind (x : U64 × Wr Storage) :
    M.MarkChain (M.withDrop (core.mem.drop_glue x.2) (pure ()) >>= fun _ =>
      M.withDrop (core.mem.drop_glue x.2) (pure ())) (M.withDrop (core.mem.drop_glue x.2) (pure ())
        >>= fun _ => M.withDrop (core.mem.drop_glue x.2) (pure ())) :=
  (M.markChain_pure.withDrop _).bind (M.markChain_pure.withDrop _)

theorem behind_eq {β : Type} (x : U64 × Wr Storage) (f : Future β) :
    behind x f = (M.withDrop (core.mem.drop_glue x.2) (pure ()) >>= fun _ =>
      M.withDrop (core.mem.drop_glue x.2) (pure ())) >>= fun _ => f := by
  rw [behind, bind_assoc]

/-- Two maps of the rest of a poll in a row are one. -/
theorem mapRest_mapRest {β : Type} (k₁ k₂ : Future β → Future β) (y : Option β × Future β) :
    M.mapRest k₂ (y.1, M.mapRest k₁ y) = M.mapRest (fun f => k₂ (k₁ f)) y := by
  obtain ⟨o, f⟩ := y
  cases o <;> rfl

/-- A poll passes the finished scopes in front of a rest. -/
theorem wp_poll_behind {β : Type} (x : U64 × Wr Storage) (f : Future β)
    (Q : Post (Option β × Future β)) (w : World) :
    wp (Future.poll (behind x f)) Q w = wp (Future.poll f) (restMap Q (behind x)) w := by
  rw [behind_eq, Future.poll, M.pollOnce_markChain_bind (markChain_behind x), M.wp_poll_mapRest]
  simp only [restMap, ← behind_eq]

/-- A drop of a rest behind the finished scopes runs what the rest owes. -/
theorem cancel_behind {β : Type} (x : U64 × Wr Storage) (f : Future β) :
    M.cancel (behind x f) = M.cancel f := by
  rw [behind_eq]
  exact M.cancel_balanced_bind (markChain_behind x)
    (M.Balanced.bind (M.markChain_pure.withDrop _)
      (M.Balanced.withDrop M.markChain_pure M.balanced_pure _)
      (M.Balanced.withDrop M.markChain_pure M.balanced_pure _)) f

/--
A poll of a scope around a chain of marks and a `wait`: a scheduling draw that is not 0, or no reply
after the completions the oracle schedules, stops the poll with the same future. A reply goes on
inside the scope and the chain.
-/
theorem wp_poll_scope_wait {α β : Type} {s s' : M Unit} (hs : M.MarkChain s s') (c : M Unit)
    (t : Nat) (h : Reply → M α) (g : α → Future β) (Q : Post (Option β × Future β)) (w : World) :
    wp (Future.poll (M.withDrop c (s >>= fun _ => M.wait t >>= h) >>= g)) Q w =
      if w.draw.1 = 0 then
        match (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply => wp (Future.poll (M.withDrop c (s' >>= fun _ => h reply) >>= g)) Q
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
        | none => Q.ok (none, M.withDrop c (s' >>= fun _ => M.wait t >>= h) >>= g)
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
      else Q.ok (none, M.withDrop c (s' >>= fun _ => M.wait t >>= h) >>= g) w.draw.2 := by
  have hs' : M.MarkChain s' s' := fun n => (hs n).noHeres
  simp only [Future.poll, M.pollOnce_withDrop_bind, bind_assoc, M.pollOnce_markChain_bind hs,
    M.pollOnce_markChain_bind hs', pure_bind, mapRest_mapRest, M.wp_poll_mapRest]
  rw [wp_poll_wait_bind]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
    | some reply => rfl
    | none => simp only [M.mapRest_none, M.withDrop_bind_eq, bind_assoc]
  · simp only [hd, ↓reduceIte, M.mapRest_none, M.withDrop_bind_eq, bind_assoc]

/-- A poll of a scope around a chain of marks and a value: the poll of what follows, with the
rest behind the finished scope. -/
theorem wp_poll_scope_pure {α β : Type} {s s' : M Unit} (hs : M.MarkChain s s') (c : M Unit)
    (v : α) (g : α → Future β) (Q : Post (Option β × Future β)) (w : World) :
    wp (Future.poll (M.withDrop c (s >>= fun _ => pure v) >>= g)) Q w =
      wp (Future.poll (g v)) (restMap Q fun f =>
        M.pushDrop c >>= fun _ => s' >>= fun _ => M.popDrop >>= fun _ => f) w := by
  simp only [Future.poll, M.pollOnce_withDrop_bind, bind_assoc, M.pollOnce_markChain_bind hs,
    pure_bind, M.pollOnce_markChain_bind M.markChain_popDrop, mapRest_mapRest, M.wp_poll_mapRest]
  rfl

/-- A drop of a rest that stopped at a `wait` inside a scope and a balanced chain runs the cleanup
of the scope: the cleanup without its marks. -/
theorem cancel_scope_wait {α β : Type} {s : M Unit} (hs : M.MarkChain s s) (hb : M.Balanced s)
    (c : M Unit) (t : Nat) (h : Reply → M α) (g : α → Future β) :
    M.cancel (M.withDrop c (s >>= fun _ => M.wait t >>= h) >>= g) = c.erase := by
  rw [M.withDrop_bind_eq]
  simp only [bind_assoc]
  exact M.cancel_pushDrop_op_bind c hs hb (.wait t) _

/-! ## The three states of a flushed writer -/

/-- The writer `Writer::sync` returns after Ok: clean, with the flushed partial page durable. -/
abbrev cleanW (s : Wr Storage) : Wr Storage :=
  { s with sync_state := .Clean, durable_page_state := s.partial_page_state }

/-- What the sync future does after the blob sync of a `Dirty` state. -/
def KD (A : Type) (x : U64 × Wr Storage) (r : core.result.Result Unit RErr) : Future SRes :=
  (match r with
    | .Err e => pure (.Err e, SyncState.Dirty)
    | .Ok _ => pure (.Ok (), SyncState.Clean)) >>= afterSt A x

/-- What the sync future does after the await of the completion a `Pending` state stores. -/
def KP (A : Type) (x : U64 × Wr Storage) (c : commonware_runtime.utils.buffer.Completion)
    (r : core.result.Result Unit RErr) : Future SRes :=
  (match r with
    | .Ok _ => pure (.Ok (), SyncState.Clean)
    | .Err e => pure (.Err e, SyncState.Pending c)) >>= afterSt A x

/-- The sync future of a writer in the state `Dirty`, stopped at the wait of the blob sync
with ticket `t`. A panic of the conversion of the reply drops the writer first. -/
def restD (A : Type) (x : U64 × Wr Storage) (t : Nat) : Future SRes :=
  behind x (M.withDrop (lentW x.2 .Dirty) (pure () >>= fun _ => M.wait t >>= fun r =>
    M.unwinding [lentW x.2 .Dirty] (PagedSync.replyTail r)) >>= KD A x)

/-- The sync future of a writer in the state `Pending` with the completion of ticket `t`,
stopped at the wait of that ticket. A panic of the conversion of the reply drops the writer
first. -/
def restP (A : Type) (x : U64 × Wr Storage) (t : Nat) : Future SRes :=
  behind x (M.withDrop (lentW x.2 (.Pending (PagedSync.completionOf t)))
    (pure () >>= fun _ => M.wait t >>= fun r =>
      M.unwinding [lentW x.2 (.Pending (PagedSync.completionOf t))] (PagedSync.replyTail r))
    >>= KP A x (PagedSync.completionOf t))

theorem afterSt_ok (A : Type) (x : U64 × Wr Storage) (u : Unit) :
    afterSt A x (.Ok u, .Clean) = pure (.Ok (x.1, cleanW x.2)) := by
  simp [afterSt, core.result.Result.map]
  rfl

theorem afterSt_err (A : Type) (x : U64 × Wr Storage) (e : RErr) (st : SyncState) :
    afterSt A x (.Err e, st) =
      (core.mem.drop_glue { x.2 with sync_state := st } >>= fun _ => pure (.Err e)) := by
  simp [afterSt, core.result.Result.map]

/-- The future of `Blob::sync` on the model blob: the issue of the sync, then the wait of its
ticket and the conversion of the reply. -/
theorem glue_syncFut_eq (b : Blob) :
    Glue.syncFut b = M.issue (.sync b.id) >>= fun t => M.wait t >>= PagedSync.replyTail := by
  have h : ∀ t, (M.wait t >>= PagedSync.replyTail) = (syncHandle t).fut := fun t =>
    (PagedSync.handle_fut t).symm
  simp only [h]
  unfold Glue.syncFut Blob.sync
  simp only [bind_assoc]
  rfl

/-- The future a `Pending` state stores for the sync of ticket `t`: the wait of the ticket and
the conversion of the reply. -/
theorem completion_fut_eq (t : Nat) :
    (PagedSync.completionOf t)._0.fut = M.wait t >>= PagedSync.replyTail := by
  exact PagedSync.handle_fut t

section states

variable (A : Type) (x : U64 × Wr Storage) {w : World} (hsh : Shape x.2 w) (hsm : SmallTip x.2)
  (hfl : Flushed x.2)
include hsh hsm hfl

/-- The sync future of a clean writer returns Ok at once. -/
theorem syncFut_clean (hst : x.2.sync_state = .Clean) :
    syncFut A x = M.onDrop (core.mem.drop_glue x.2) (M.onDrop (core.mem.drop_glue x.2)
      (M.onDrops [] (M.onDrops [] (M.onDrops [] (pure (.Ok (x.1, cleanW x.2))))))) := by
  rw [syncFut_flushed A x hsh hsm hfl]
  simp only [hst, pure_bind, cleanB, ↓reduceIte, afterSt_ok]

/-- The sync future of a writer in the state `Dirty` issues one blob sync and awaits it. A
panic there drops the writer first. -/
theorem syncFut_dirty (hst : x.2.sync_state = .Dirty) :
    syncFut A x = M.onDrop (core.mem.drop_glue x.2) (M.onDrop (core.mem.drop_glue x.2)
      (M.onDrops [] (M.onDrops [] (M.onDrops []
        (M.unwinding [lentW x.2 .Dirty] (M.withDrop (lentW x.2 .Dirty)
          (M.issue (.sync x.2.blob.val.id) >>= fun t =>
            pure () >>= fun _ => M.wait t >>= PagedSync.replyTail)) >>= KD A x))))) := by
  rw [syncFut_flushed A x hsh hsm hfl]
  simp only [hst, pure_bind, cleanB, Bool.false_eq_true, ↓reduceIte, M.withDrops_singleton,
    glue_syncFut_eq, bind_assoc]
  rfl

/-- The sync future of a writer in the state `Pending` awaits the completion it stores. A
panic there drops the writer first. -/
theorem syncFut_pending {t : Nat} (hst : x.2.sync_state = .Pending (PagedSync.completionOf t)) :
    syncFut A x = M.onDrop (core.mem.drop_glue x.2) (M.onDrop (core.mem.drop_glue x.2)
      (M.onDrops [] (M.onDrops [] (M.onDrops []
        (M.unwinding [lentW x.2 (.Pending (PagedSync.completionOf t))]
          (M.withDrop (lentW x.2 (.Pending (PagedSync.completionOf t)))
            (M.onDrops [] (M.wait t >>= PagedSync.replyTail)))
          >>= KP A x (PagedSync.completionOf t)))))) := by
  rw [syncFut_flushed A x hsh hsm hfl]
  simp only [hst, M.withDrops_singleton, completion_fut_eq, bind_assoc]
  congr 5
  congr 1
  funext r
  cases r <;> simp [KP, cleanB]

end states

/-! ## One poll of a sync future -/

/-- A poll passes the scopes of the sync future, of `Writer::sync`, of the empty flush, of
`SyncState::sync` and of `wait_for_pending`: a rest stays behind the two finished scopes that
owe the drop of the writer. -/
theorem wp_poll_scopes (x : U64 × Wr Storage) (B : Future SRes)
    (Q : Post (Option SRes × Future SRes)) (w : World) :
    wp (Future.poll (M.onDrop (core.mem.drop_glue x.2) (M.onDrop (core.mem.drop_glue x.2)
      (M.onDrops [] (M.onDrops [] (M.onDrops [] B)))))) Q w =
      wp (Future.poll B) (restMap Q (behind x)) w := by
  simp only [Future.poll, M.pollOnce_onDrop, M.pollOnce_onDrops, bind_assoc, pure_bind,
    mapRest_mapRest, M.wp_poll_mapRest, M.withDrops_nil]
  rfl

/-- Every cleanup a writer owes runs no `wait`, `lock`, `rlock`, `yield` or `sleep`: one update of
the count cell, maybe the close of the blob, and the drop of the tip, which runs nothing. -/
theorem within_drop_runs [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Wr Storage) : (core.mem.drop_glue s).Within Eff.PollRuns := by
  rw [PagedInv.drop_writer_eq]
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · rw [Std.Arc.drop_glue_eq]
    refine Std.Arc.within_drop s.blob (fun _ => ⟨fun _ h => (nomatch h),
      fun _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩, fun h => (nomatch h),
        fun h => (nomatch h)⟩) ?_
    show (Blob.close s.blob.val).Within _
    exact (M.within_issue (r := .close s.blob.val.id) ⟨fun _ h => (nomatch h),
      fun _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩, fun h => (nomatch h),
        fun h => (nomatch h)⟩).bind fun _ =>
        M.within_pure ()
  · exact (within_tip_run _).mono fun e he => ⟨fun t h => by subst h; exact he.1,
      he.2, fun h => by subst h; exact he.1, fun h => by subst h; exact he.1⟩

/-- The cleanup a sync future owes inside `SyncState::sync` never stops a poll: the premise of
`M.pollOnce_unwinding` holds at the generated drop of the writer. -/
theorem lent_runs [LawProof.OwnerDropsRun RawBytes.callerOwners] (s : Wr Storage)
    (st : SyncState) : ∀ c ∈ [lentW s st], c.Within Eff.PollRuns := by
  intro c hc
  rw [List.mem_singleton] at hc
  subst hc
  exact within_drop_runs _

section polls

variable (A : Type) (x : U64 × Wr Storage)

/-- One poll of a rest of a `Dirty` writer at the wait of its blob sync. -/
theorem wp_poll_restD (t : Nat) (Q : Post (Option SRes × Future SRes)) (w : World) :
    wp (Future.poll (restD A x t)) Q w =
      if w.draw.1 = 0 then
        match (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply => wp (Future.poll (M.withDrop (lentW x.2 .Dirty)
            (pure () >>= fun _ => M.unwinding [lentW x.2 .Dirty] (PagedSync.replyTail reply))
            >>= KD A x)) (restMap Q (behind x))
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
        | none => Q.ok (none, restD A x t)
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
      else Q.ok (none, restD A x t) w.draw.2 := by
  rw [restD, wp_poll_behind, wp_poll_scope_wait M.markChain_pure]
  rfl

/-- One poll of a rest of a `Pending` writer at the wait of its stored completion. -/
theorem wp_poll_restP (t : Nat) (Q : Post (Option SRes × Future SRes)) (w : World) :
    wp (Future.poll (restP A x t)) Q w =
      if w.draw.1 = 0 then
        match (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply => wp (Future.poll
            (M.withDrop (lentW x.2 (.Pending (PagedSync.completionOf t)))
            (pure () >>= fun _ =>
              M.unwinding [lentW x.2 (.Pending (PagedSync.completionOf t))]
                (PagedSync.replyTail reply))
            >>= KP A x (PagedSync.completionOf t))) (restMap Q (behind x))
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
        | none => Q.ok (none, restP A x t)
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
      else Q.ok (none, restP A x t) w.draw.2 := by
  rw [restP, wp_poll_behind, wp_poll_scope_wait M.markChain_pure]
  rfl

variable {w : World} (hsh : Shape x.2 w) (hsm : SmallTip x.2) (hfl : Flushed x.2)
include hsh hsm hfl

/-- The first poll of the sync future of a clean writer returns Ok, with no effect. -/
theorem wp_poll_syncFut_clean (hst : x.2.sync_state = .Clean)
    (Q : Post (Option SRes × Future SRes)) (w' : World) :
    wp (Future.poll (syncFut A x)) Q w' =
      Q.ok (some (.Ok (x.1, cleanW x.2)), M.unreachable) w' := by
  rw [syncFut_clean A x hsh hsm hfl hst, wp_poll_scopes, wp_poll_pure]
  rfl

/-- The first poll of the sync future of a `Dirty` writer issues the blob sync, then polls as
the rest at its wait. -/
theorem wp_poll_syncFut_dirty (hst : x.2.sync_state = .Dirty)
    (Q : Post (Option SRes × Future SRes)) (w' : World) :
    wp (Future.poll (syncFut A x)) Q w' = match w'.exec (.issue (.sync x.2.blob.val.id)) with
      | .next t w'' => wp (Future.poll (restD A x t)) Q w''
      | .crash w'' => Q.crash w''
      | .hang => Q.div := by
  have hu : M.unwinding [lentW x.2 .Dirty] (M.issue (.sync x.2.blob.val.id) >>= fun t =>
      pure () >>= fun _ => M.wait t >>= PagedSync.replyTail) =
      M.lift (.op (.issue (.sync x.2.blob.val.id)) .ret) >>= fun t => pure () >>= fun _ =>
        M.wait t >>= fun r => M.unwinding [lentW x.2 .Dirty] (PagedSync.replyTail r) :=
    M.ext fun _ => rfl
  rw [syncFut_dirty A x hsh hsm hfl hst, wp_poll_scopes, M.unwinding_withDrop, hu]
  rw [wp_poll_withDrop_op_bind (lentW x.2 .Dirty) (.issue (.sync x.2.blob.val.id)) _ _ _
    (fun _ h => nomatch h) (fun _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩)
    (fun h => nomatch h)]
  cases hx : w'.exec (.issue (.sync x.2.blob.val.id)) with
  | next t w'' => simp only [restD, wp_poll_behind]
  | crash w'' => rfl
  | hang => rfl

/-- The first poll of the sync future of a `Pending` writer polls as the rest at the wait of
its stored completion. -/
theorem wp_poll_syncFut_pending {t : Nat}
    (hst : x.2.sync_state = .Pending (PagedSync.completionOf t))
    (Q : Post (Option SRes × Future SRes)) (w' : World) :
    wp (Future.poll (syncFut A x)) Q w' = wp (Future.poll (restP A x t)) Q w' := by
  rw [syncFut_pending A x hsh hsm hfl hst, wp_poll_scopes, restP, wp_poll_behind]
  have h1 : M.unwinding [lentW x.2 (.Pending (PagedSync.completionOf t))]
      (M.onDrops [] (M.wait t >>= PagedSync.replyTail)) =
      M.mark .here >>= fun _ => M.wait t >>= fun r =>
        M.unwinding [lentW x.2 (.Pending (PagedSync.completionOf t))] (PagedSync.replyTail r) :=
    M.ext fun _ => rfl
  rw [M.unwinding_withDrop, h1, wp_poll_scope_wait M.markChain_here,
    wp_poll_scope_wait M.markChain_pure]

end polls

/-! ## The reply of the awaited ticket -/

section replies

variable (A : Type) (x : U64 × Wr Storage) (Q : Post (Option SRes × Future SRes)) (w : World)

/-- The post of a poll after the drop of the writer on an error path. -/
def errPost (e : RErr) : Post Unit :=
  { ok := fun _ w' => Q.ok (some (.Err e), M.unreachable) w', panic := Q.panic,
    crash := Q.crash, div := Q.div }

/-- An Ok reply to the blob sync of a `Dirty` writer: the poll returns the writer clean. -/
theorem wp_poll_replyD_ok (k : Future SRes → Future SRes) :
    wp (Future.poll (M.withDrop (lentW x.2 .Dirty) (pure () >>= fun _ =>
      M.unwinding [lentW x.2 .Dirty] (PagedSync.replyTail (.unit (.Ok ()))))
      >>= KD A x)) (restMap Q k) w =
      Q.ok (some (.Ok (x.1, cleanW x.2)), M.unreachable) w := by
  rw [PagedSync.replyTail_ok, M.unwinding_pure, wp_poll_scope_pure M.markChain_pure]
  simp only [KD, pure_bind, afterSt_ok, wp_poll_pure]
  rfl

/-- An error reply to the blob sync of a `Dirty` writer: the poll drops the writer and returns
the error. -/
theorem wp_poll_replyD_err [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (k : Future SRes → Future SRes) {e : Error} (he : e ≠ .invalidHandle) :
    wp (Future.poll (M.withDrop (lentW x.2 .Dirty) (pure () >>= fun _ =>
      M.unwinding [lentW x.2 .Dirty] (PagedSync.replyTail (.unit (.Err e))))
      >>= KD A x)) (restMap Q k) w =
      wp (core.mem.drop_glue { x.2 with sync_state := .Dirty }) (errPost Q (ofModel e)) w := by
  rw [PagedSync.replyTail_err he, M.unwinding_pure, wp_poll_scope_pure M.markChain_pure]
  simp only [KD, pure_bind, afterSt_err]
  rw [wp_poll_bind_pure (within_drop_runs _)]
  rfl

/-- An Ok reply stored for the completion of a `Pending` writer: the poll returns the writer
clean. -/
theorem wp_poll_replyP_ok (t : Nat) (k : Future SRes → Future SRes) :
    wp (Future.poll (M.withDrop (lentW x.2 (.Pending (PagedSync.completionOf t)))
      (pure () >>= fun _ => M.unwinding [lentW x.2 (.Pending (PagedSync.completionOf t))]
        (PagedSync.replyTail (.unit (.Ok ()))))
      >>= KP A x (PagedSync.completionOf t))) (restMap Q k) w =
      Q.ok (some (.Ok (x.1, cleanW x.2)), M.unreachable) w := by
  rw [PagedSync.replyTail_ok, M.unwinding_pure, wp_poll_scope_pure M.markChain_pure]
  simp only [KP, pure_bind, afterSt_ok, wp_poll_pure]
  rfl

/-- An error reply stored for the completion of a `Pending` writer: the poll drops the writer
and returns the error. -/
theorem wp_poll_replyP_err [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (t : Nat) (k : Future SRes → Future SRes) {e : Error}
    (he : e ≠ .invalidHandle) :
    wp (Future.poll (M.withDrop (lentW x.2 (.Pending (PagedSync.completionOf t)))
      (pure () >>= fun _ => M.unwinding [lentW x.2 (.Pending (PagedSync.completionOf t))]
        (PagedSync.replyTail (.unit (.Err e))))
      >>= KP A x (PagedSync.completionOf t))) (restMap Q k) w =
      wp (core.mem.drop_glue { x.2 with sync_state := .Pending (PagedSync.completionOf t) })
        (errPost Q (ofModel e)) w := by
  rw [PagedSync.replyTail_err he, M.unwinding_pure, wp_poll_scope_pure M.markChain_pure]
  simp only [KP, pure_bind, afterSt_err]
  rw [wp_poll_bind_pure (within_drop_runs _)]
  rfl

end replies

/-! ## The claim on a pending sync future -/

/-- A pending request of a world after a draw and completions in the background was pending
before them. -/
theorem pending_background_sub (allow : Pending → Bool) (budget : Nat) :
    ∀ (w : World), ∀ q ∈ (w.background allow budget).pending, q ∈ w.pending := by
  intro w
  have h : PendingAll (fun q => q ∈ w.pending) w := fun q hq => hq
  suffices hs : ∀ budget (v : World), PendingAll (fun q => q ∈ w.pending) v →
      PendingAll (fun q => q ∈ w.pending) (v.background allow budget) from hs budget w h
  intro budget
  induction budget with
  | zero => intro v hv; exact hv
  | succ k ih =>
    intro v hv
    unfold World.background
    simp only
    split
    · exact hv
    · split
      · exact hv
      · exact ih _ (PendingAll.completeAt (w := v.draw.2.draw.2) hv _ _)

/-- A spent future owes nothing. -/
theorem owesNothing_unreachable {β : Type} : OwesNothing (M.unreachable : Future β) := by
  intro Q w
  rw [show M.cancel (M.unreachable : Future β) = pure () from M.ext fun _ => rfl, wp_pure]

/-- A live handle of a blob object: its file with a lease. -/
theorem handle_of_file {d : Disk} {j : Nat} {f : File} (hf : d.files[j]? = some f)
    (hl : f.lease ≠ .absent) : d.handle? j = some f := by
  unfold Disk.handle?
  simp [hf, hl]

/--
The claim on the pending sync future of entry `i` of `xs` in the world `w`, by where it waits.
The drop cells of the entry keep the slots they have in `w0`, and the future is one of: unpolled,
with no sync of its blob in flight; the rest of a `Pending` writer at the wait of the completion
it stores, with no sync of its blob in flight; the rest of a `Dirty` writer at the wait of its
blob sync with ticket `t`, a started sync of the bytes the blob shows in `w0`, every sync of its
blob in flight being that one.
-/
def SyncClaim (A : Type) (xs : List (U64 × Wr Storage)) (w0 : World) (i : Nat)
    (f : Future SRes) (w : World) : Prop :=
  ∃ x, xs[i]? = some x ∧
    (∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?) ∧
    ((f = syncFut A x ∧ ∀ q ∈ w.pending, q.req ≠ .sync x.2.blob.val.id) ∨
      (∃ t, x.2.sync_state = .Pending (PagedSync.completionOf t) ∧ f = restP A x t ∧
        ∀ q ∈ w.pending, q.req ≠ .sync x.2.blob.val.id) ∨
      (∃ t f0, x.2.sync_state = .Dirty ∧ f = restD A x t ∧
        w0.disk.handle? x.2.blob.val.id = some f0 ∧
        SyncTicket t x.2.blob.val.id f0.count f0.visible w ∧
        ∀ q ∈ w.pending, q.req = .sync x.2.blob.val.id → q.ticket = t))

section claims

variable {n : Nat} {G : Geom} {home : Config Unit} {A : Type} {xs : List (U64 × Wr Storage)}
  {w0 : World}

/-- The claim survives the steps of the other futures (`JoinRl`). -/
theorem SyncClaim.rely {i : Nat} {f : Future SRes} {w w' : World} (h : SyncClaim A xs w0 i f w)
    (hr : JoinRl w0 xs i w w') : SyncClaim A xs w0 i f w' := by
  obtain ⟨x, hx, hc, hf⟩ := h
  have hR := hr x hx
  refine ⟨x, hx, fun c hc' hlt => (hR.cells c hc' hlt).trans (hc c hc' hlt), ?_⟩
  rcases hf with ⟨hf, hn⟩ | ⟨t, hst, hf, hn⟩ | ⟨t, f0, hst, hf, h0, ht, hqt⟩
  · exact .inl ⟨hf, fun q hq he => hn q (hR.syncs q hq he) he⟩
  · exact .inr (.inl ⟨t, hst, hf, fun q hq he => hn q (hR.syncs q hq he) he⟩)
  · exact .inr (.inr ⟨t, f0, hst, hf, h0, hR.tickets t _ _ ht,
      fun q hq he => hqt q (hR.syncs q hq he) he⟩)

/-- The unpolled sync future meets the claim in the world of the call, at rest. -/
theorem SyncClaim.start (hr : Rest home w0) {i : Nat} {x : U64 × Wr Storage}
    (hx : xs[i]? = some x) : SyncClaim A xs w0 i (syncFut A x) w0 :=
  ⟨x, hx, fun _ _ _ => rfl, .inl ⟨rfl, fun q hq => by rw [hr.rest.idle] at hq; cases hq⟩⟩

/-- What one poll of the sync future of entry `i`, started in `w`, guarantees by itself: of the
cells of `wb` only drop cells of the entry change, and in a world of `JoinFlight` a pending rest
meets `SyncClaim`, an Ok value meets `JoinOut` and a returned future owes nothing. It never
panics. -/
def corePost (G : Geom) (home : Config Unit) (A : Type) (xs : List (U64 × Wr Storage))
    (w0 : World) (i : Nat) (x : U64 × Wr Storage) (wb : World) :
    Post (Option SRes × Future SRes) where
  ok r w' := Buf.CellsOut (dropCells [x.2] w0) wb w' ∧ (JoinFlight home xs w0 w' →
    match r.1 with
    | none => SyncClaim A xs w0 i r.2 w'
    | some (.Ok v) => OwesNothing r.2 ∧ JoinOut G xs w0 i v w'
    | some (.Err _) => OwesNothing r.2)
  panic := False
  crash _ := True
  div := True

/-- The effects of the join poll their waits and locks. -/
theorem joinEff_pollsLocks (x : U64 × Wr Storage) : Eff.PollsLocks (JoinEff [x]) := by
  unfold Eff.PollsLocks
  simp [JoinEff]

/--
One poll of the sync future of entry `i` meets `elemPollPost` from what it guarantees by itself
(`corePost`): `joinFlight_stable` gives all of `JoinInv` but the cells and the crash post,
`wp_othersFlight` and `Rely.of_step` the steps of the others.
Premises: the writers apart and outside the partition of the store in `w0`, `JoinInv` in `w`, the
future within the effects of the entry.
-/
theorem hpoll_of_core (ha : PendApart ⟨xs⟩ w0)
    (h0 : ∀ j, handleIds xs j → NotIn home.partition w0.disk j) {i : Nat}
    {x : U64 × Wr Storage} (hx : xs[i]? = some x) {f : Future SRes} {w : World}
    (hJ : JoinInv home xs w0 w) (hW : f.Within (JoinEff [x]))
    (h : wp (Future.poll f) (corePost G home A xs w0 i x w) w) :
    wp (Future.poll f) (elemPollPost (SyncClaim A xs w0) (JoinOut G xs w0) (JoinRl w0 xs)
      (JoinInv home xs w0) (fun (_ : RErr) (_ : World) => True) False
      (joinPost n G home xs w0).crash i w) w := by
  have hpw : (Future.poll f).Within (JoinEff [x]) :=
    M.Within.pollOnce (fun _ _ => ⟨trivial, trivial⟩) (joinEff_pollsLocks x) hW
  have h1 := wp_and_within (joinFlight_stable h0)
    (hpw.mono fun _ he => JoinEff.of_mem (List.mem_of_getElem? hx) he) hJ.flight h
  have h2 := wp_othersFlight ha hJ hx hpw h1
  refine wp_mono h2 (fun r w' hr => ?_) id (fun w' hc => ?_) (fun _ => trivial)
  · obtain ⟨⟨⟨hc, hm⟩, hfl⟩, hrf⟩ := hr
    refine ⟨hfl.joinInv (hJ.cells.trans hc fun c _ hc' => ?_),
      fun j hj y hy => Rely.of_step ha hx hJ.cells.1 hc hrf j hj y hy, ?_⟩
    · exact List.mem_flatMap.mpr ⟨x.2, List.mem_map_of_mem (List.mem_of_getElem? hx),
        by simpa [dropCells] using hc'⟩
    · have hm' := hm hfl
      obtain ⟨o, rest⟩ := r
      rcases o with _ | (v | e)
      · exact hm'
      · exact hm'
      · exact ⟨hm', trivial⟩
  · obtain ⟨⟨_, hfl⟩, _⟩ := hc
    exact ⟨fun d hd => ⟨d, hfl.shrinks.2 d hd, rfl⟩, fun _ _ hb d hd => hb d (hfl.shrinks.2 d hd)⟩

end claims

/-! ## One poll of a sync future, by state -/

/-- What the join knows of entry `x` from the world `w0` of the call: the invariant of its writer
for the ghost `g`, full pages below the tip, the name of its blob, the page size of the layout,
less than one page buffered, all of it flushed, and the writer of its blob (`WrOf`). -/
structure EntryOk (G : Geom) (w0 : World) (x : U64 × Wr Storage) (g : PagedInv.Ghost) :
    Prop where
  inv : PagedInv.Inv x.2 w0 g
  full : PagedInv.AllFull x.2 g.f.visible
  nm : g.nm = ⟨G.part, G.key x.1.toNat⟩
  ps : psOf x.2 = G.ps
  small : SmallTip x.2
  flushed : Flushed x.2
  wrof : ∃ D, WrOf G x.1.toNat x.2 D w0

section cores

variable {n : Nat} {G : Geom} {home : Config Unit} {A : Type} {xs : List (U64 × Wr Storage)}
  {w0 : World} {x : U64 × Wr Storage} {g : PagedInv.Ghost}

/-- The blob of the entry is backed to the size of its writer in every crash state of a world of
`JoinFlight` where its handle holds durably the bytes it showed in `w0`, with nothing logged. -/
theorem backed_of_durable (he : EntryOk G w0 x g) {w : World} (hfl : JoinFlight home xs w0 w)
    {f : File} (hf : w.disk.handle? x.2.blob.val.id = some f) (hd : f.durable = g.f.visible)
    (hl : f.log = []) :
    CrashSafe (BlobBacked G.ps ⟨G.part, G.key x.1.toNat⟩ (PagedInv.sizeOf x.2)) w := by
  have hp0 := he.inv.held.plain
  obtain ⟨f', hf', hk⟩ := hfl.files _ _ hp0.file
  have hff : f' = f := by
    have := (Disk.handle?_some hf).1
    rw [hf'] at this
    cases this
    rfl
  subst hff
  intro d hdc
  have hc := (hfl.crashStates_iff d).mp hdc
  have hall := (PagedSync.crashed_fileIn hf' (by rw [hk.name, hp0.name])
    (by rw [hk.link, hp0.settled]) (by rw [hk.tentative, hp0.committed])
    (P := fun c => Commonware.Proofs.PagedJournal.ValidPrefix G.ps c (PagedInv.sizeOf x.2))).mpr
    (fun c hc' => by
      unfold PagedSync.Cuts at hc'
      rw [hl, crashContents_nil] at hc'
      rw [hc', hd, ← he.ps]
      exact PagedScan.validPrefix_size he.inv he.full he.flushed) d hc
  rw [← he.nm]
  exact BlobBacked.of_fileIn hall

/-- Cells that change only in `fp` from a world change only there from every world with the same
cells. -/
theorem cellsOut_congr {fp : List Nat} {w₁ w₂ w' : World} (h : w₁.cells = w₂.cells)
    (hc : Buf.CellsOut fp w₁ w') : Buf.CellsOut fp w₂ w' := by
  unfold Buf.CellsOut at *
  rw [← h]
  exact hc

/-- The count cell of the entry is alive in a world whose drop cells of the entry are as in
`w0`. -/
theorem alive_of_cells (he : EntryOk G w0 x g) {w : World}
    (hc : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?) :
    x.2.blob.Alive w := by
  obtain ⟨k, l, hh, h1⟩ := he.inv.alive
  have hlt : x.2.blob.strong.id < w0.cells.length := by
    rcases Nat.lt_or_ge x.2.blob.strong.id w0.cells.length with h | h
    · exact h
    · have : w0.cells[x.2.blob.strong.id]? = none := List.getElem?_eq_none h
      unfold World.Holds at hh
      rw [this] at hh
      cases hh
  refine ⟨k, l, ?_, h1⟩
  unfold World.Holds at hh ⊢
  rw [hc _ (by simp [dropCells]) hlt, hh]

/-- The tip of the entry in a world whose drop cells of the entry are as in `w0`: its handles are
valid there, reach the cells they reach in `w0`, and not the count cell. -/
theorem tip_at (ha : PendApart ⟨xs⟩ w0) (hxm : x ∈ xs) {w : World}
    (hlen : w0.cells.length ≤ w.cells.length)
    (hc : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?) :
    Buf.Bufs w (PagedInv.handles x.2) ∧
      Buf.foot w (PagedInv.handles x.2) = Buf.foot w0 (PagedInv.handles x.2) ∧
      x.2.blob.strong.id ∉ Buf.foot w (PagedInv.handles x.2) := by
  have hb0 := ha.bufs x hxm
  have hk : Buf.Keeps (Buf.foot w0 (PagedInv.handles x.2)) w0 w :=
    ⟨hlen, fun c hc' => hc c (by simp [dropCells, hc']) (Buf.foot_lt hb0 c hc')⟩
  have hfe := Buf.foot_keeps hb0 hk
  exact ⟨(Buf.frame hb0 hk).1, hfe, by rw [hfe]; exact ha.out x hxm x hxm⟩

/-- One poll of the rest of a `Dirty` writer at the wait of its blob sync with ticket `t`, in a
world `w` with the cells of `wb`: it stops there, returns the writer clean after an Ok reply, or
drops it and returns the error after an error reply. -/
theorem core_restD [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (he : EntryOk G w0 x g) (ha : PendApart ⟨xs⟩ w0) {i : Nat}
    (hx : xs[i]? = some x) (hst : x.2.sync_state = .Dirty) {t : Nat} {wb w : World}
    (hJ : JoinInv home xs w0 w)
    (hcb : w.cells = wb.cells)
    (hc : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?)
    (ht : SyncTicket t x.2.blob.val.id g.f.count g.f.visible w)
    (hq : ∀ q ∈ w.pending, q.req = .sync x.2.blob.val.id → q.ticket = t) :
    wp (Future.poll (restD A x t)) (corePost G home A xs w0 i x wb) w := by
  have h0f : w0.disk.handle? x.2.blob.val.id = some g.f := he.inv.held.plain.handle
  have hstop : ∀ w', w'.cells = w.cells →
      SyncTicket t x.2.blob.val.id g.f.count g.f.visible w' →
      (∀ q ∈ w'.pending, q ∈ w.pending) →
      (corePost G home A xs w0 i x wb).ok (none, restD A x t) w' := by
    intro w' hcw ht' hsub
    refine ⟨Buf.CellsOut.of_cells (hcw.trans hcb), fun _ => ⟨x, hx, fun c hc' hlt => ?_,
      .inr (.inr ⟨t, g.f, hst, rfl, h0f, ht', fun q hq' he' => hq q (hsub q hq') he'⟩)⟩⟩
    rw [hcw]
    exact hc c hc' hlt
  have hbc : ∀ (allow : Pending → Bool) (k : Nat),
      (w.draw.2.background allow k).cells = w.cells := fun allow k =>
    (World.background_cells allow k w.draw.2).trans rfl
  rw [wp_poll_restD]
  split
  · split
    · rename_i reply hrep
      have htb := ht.draw.background (fun _ => true) w.draw.2.pending.length
      have hsub : ∀ q ∈ (w.draw.2.background (fun _ => true) w.draw.2.pending.length).pending,
          q ∈ w.pending := fun q hq' => pending_background_sub _ _ w.draw.2 q hq'
      rcases htb.reply_cases with hn | hok | ⟨e, hne, herr⟩
      · rw [hrep] at hn
        cases hn
      · rw [hrep] at hok
        cases hok
        rw [wp_poll_replyD_ok]
        refine ⟨Buf.CellsOut.of_cells ((hbc _ _).trans hcb), fun hfl =>
          ⟨owesNothing_unreachable, x, hx, rfl, rfl, rfl, ?_, ?_, ?_⟩⟩
        · obtain ⟨f', hf', hk⟩ := hfl.files _ _ he.inv.held.plain.file
          have hhd : _ = some f' :=
            handle_of_file hf' (hk.lease (Disk.handle?_some h0f).2)
          obtain ⟨hdur, hlog⟩ := htb.durable_eq (by rw [hrep]) hhd hk.count
          exact backed_of_durable he hfl hhd hdur hlog
        · intro q hq' heq
          have h1 := htb.tickets.apart q hq'
          rw [hq q (hsub q hq') heq, hrep] at h1
          cases h1
        · intro c hc' hlt
          rw [hbc]
          exact hc c hc' hlt
      · rw [hrep] at herr
        cases herr
        rw [wp_poll_replyD_err _ _ _ _ _ hne]
        have hsx : ({ x.2 with sync_state := .Dirty } : Wr Storage) = x.2 := by rw [← hst]
        rw [hsx]
        have hcb' : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length →
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length).cells[c]? =
              w0.cells[c]? := fun c hc' hlt => by rw [hbc]; exact hc c hc' hlt
        obtain ⟨hbb, hfb, hob⟩ := tip_at ha (List.mem_of_getElem? hx)
          (by rw [hbc]; exact hJ.cells.1) hcb'
        refine wp_drop_writer_tame x.2
          (Tame.background (Tame.congr (w := w) (w' := w.draw.2) rfl rfl hJ.shrinks.1) _ _)
          (alive_of_cells he hcb') hbb hob _
          (fun w'' _ hcc => ⟨?_, fun _ => owesNothing_unreachable⟩) (fun _ _ => trivial)
        refine (cellsOut_congr ((hbc _ _).trans hcb) hcc).mono fun c hc' => ?_
        rw [hfb] at hc'
        simpa [dropCells] using hc'
    · exact hstop _ (hbc _ _) (ht.draw.background _ _) fun q hq' =>
        pending_background_sub _ _ w.draw.2 q hq'
  · exact hstop _ rfl ht.draw fun q hq' => hq'

/-- The completion a `Pending` state stores names its ticket. -/
theorem completionOf_inj {t t' : Nat} (h : PagedSync.completionOf t = PagedSync.completionOf t') :
    t = t' := by
  have h1 : (M.wait t >>= PagedSync.replyTail) = (M.wait t' >>= PagedSync.replyTail) := by
    rw [← completion_fut_eq, ← completion_fut_eq, h]
  have h2 := congrArg (fun m : M (core.result.Result Unit RErr) => m.tree 0) h1
  simp only [M.tree_bind, M.wait, M.tree_lift, Prog.bind_op, Prog.op.injEq] at h2
  injection h2.1

/-- A `Pending` state of a writer at rest: the sync of its ticket completed, its reply is stored,
it is no `invalidHandle` error, and after Ok the file of the blob logs nothing. -/
theorem pending_done {s : Wr Storage} {w : World} {g : PagedInv.Ghost} (hi : PagedInv.Inv s w g)
    (hidle : w.pending = []) {t : Nat} (hst : s.sync_state = .Pending (PagedSync.completionOf t)) :
    ∃ r, w.reply? t = some (.unit r) ∧ r ≠ .Err .invalidHandle ∧ (r = .Ok () → g.f.log = []) := by
  have hrel := hi.rel
  rw [hst] at hrel
  generalize hc : PagedSync.completionOf t = c at hrel
  cases hrel with
  | busy t' hp _ => rw [hidle] at hp; cases hp
  | done t' r _ hr hne hok =>
    obtain rfl := completionOf_inj hc
    exact ⟨r, hr, hne, hok⟩

/-- The blob of a writer at rest whose file logs nothing is backed to the size of the writer in
every crash state. -/
theorem backed_idle (he : EntryOk G w0 x g) (hidle : w0.pending = []) (hlog : g.f.log = []) :
    CrashSafe (BlobBacked G.ps ⟨G.part, G.key x.1.toNat⟩ (PagedInv.sizeOf x.2)) w0 := by
  have h := (PagedSync.crashSafe_idle_iff hidle he.inv.held.plain
    (P := fun c => Commonware.Proofs.PagedJournal.ValidPrefix G.ps c (PagedInv.sizeOf x.2))).mpr
    (fun c hc => by
      unfold PagedSync.Cuts at hc
      rw [hlog, crashContents_nil] at hc
      have hv : g.f.visible = g.f.durable := by simp [File.visible, hlog, applyLog]
      rw [hc, ← hv, ← he.ps]
      exact PagedScan.validPrefix_size he.inv he.full he.flushed)
  intro d hd
  rw [← he.nm]
  exact BlobBacked.of_fileIn (h d hd)

/-- One poll of the rest of a `Pending` writer at the wait of the completion of ticket `t`, in
a world `w` with the cells of `wb`: it stops there, or reads the reply stored in `w0`, returns the
writer clean after Ok, and drops it and returns the error after an error. -/
theorem core_restP [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (he : EntryOk G w0 x g) (ha : PendApart ⟨xs⟩ w0) (hidle : w0.pending = [])
    {i : Nat}
    (hx : xs[i]? = some x) {t : Nat} (hst : x.2.sync_state = .Pending (PagedSync.completionOf t))
    {wb w : World} (hJ : JoinInv home xs w0 w) (hcb : w.cells = wb.cells)
    (hc : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?)
    (hn : ∀ q ∈ w.pending, q.req ≠ .sync x.2.blob.val.id) :
    wp (Future.poll (restP A x t)) (corePost G home A xs w0 i x wb) w := by
  obtain ⟨r, hr0, hne, hok⟩ := pending_done he.inv hidle hst
  have hrw : w.reply? t = some (.unit r) := hJ.replies t _ hr0
  have hbc : ∀ (allow : Pending → Bool) (k : Nat),
      (w.draw.2.background allow k).cells = w.cells := fun allow k =>
    (World.background_cells allow k w.draw.2).trans rfl
  have hstop : ∀ w', w'.cells = w.cells → (∀ q ∈ w'.pending, q ∈ w.pending) →
      (corePost G home A xs w0 i x wb).ok (none, restP A x t) w' := by
    intro w' hcw hsub
    refine ⟨Buf.CellsOut.of_cells (hcw.trans hcb), fun _ => ⟨x, hx, fun c hc' hlt => ?_,
      .inr (.inl ⟨t, hst, rfl, fun q hq' he' => hn q (hsub q hq') he'⟩)⟩⟩
    rw [hcw]
    exact hc c hc' hlt
  rw [wp_poll_restP]
  split
  · split
    · rename_i reply hrep
      have hb : (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t =
          some (.unit r) := World.reply?_background _ _ w.draw.2 t _ hrw
      rw [hrep] at hb
      cases hb
      cases r with
      | Ok u =>
        rw [wp_poll_replyP_ok]
        refine ⟨Buf.CellsOut.of_cells ((hbc _ _).trans hcb), fun hfl =>
          ⟨owesNothing_unreachable, x, hx, rfl, rfl, rfl,
            hfl.shrinks.crashSafe (backed_idle he hidle (hok rfl)), ?_, ?_⟩⟩
        · intro q hq' heq
          exact hn q (pending_background_sub _ _ w.draw.2 q hq') heq
        · intro c hc' hlt
          rw [hbc]
          exact hc c hc' hlt
      | Err e =>
        have hne' : e ≠ .invalidHandle := fun h => hne (by rw [h])
        rw [wp_poll_replyP_err _ _ _ _ _ _ hne']
        have hsx : ({ x.2 with sync_state := .Pending (PagedSync.completionOf t) } : Wr Storage) =
            x.2 := by rw [← hst]
        rw [hsx]
        have hcb' : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length →
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length).cells[c]? =
              w0.cells[c]? := fun c hc' hlt => by rw [hbc]; exact hc c hc' hlt
        obtain ⟨hbb, hfb, hob⟩ := tip_at ha (List.mem_of_getElem? hx)
          (by rw [hbc]; exact hJ.cells.1) hcb'
        refine wp_drop_writer_tame x.2
          (Tame.background (Tame.congr (w := w) (w' := w.draw.2) rfl rfl hJ.shrinks.1) _ _)
          (alive_of_cells he hcb') hbb hob _
          (fun w'' _ hcc => ⟨?_, fun _ => owesNothing_unreachable⟩) (fun _ _ => trivial)
        refine (cellsOut_congr ((hbc _ _).trans hcb) hcc).mono fun c hc' => ?_
        rw [hfb] at hc'
        simpa [dropCells] using hc'
    · exact hstop _ (hbc _ _) fun q hq' => pending_background_sub _ _ w.draw.2 q hq'
  · exact hstop _ rfl fun q hq' => hq'

/-- One poll of the unpolled sync future of entry `i`, by the state of its writer in `w0`: a clean
writer returns Ok at once, a `Dirty` one issues the sync of its blob and polls as the rest at its
wait, a `Pending` one polls as the rest at the wait of its stored completion. -/
theorem core_syncFut [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (he : EntryOk G w0 x g) (ha : PendApart ⟨xs⟩ w0) (hidle : w0.pending = [])
    (h0 : ∀ j, handleIds xs j → NotIn home.partition w0.disk j) {i : Nat}
    (hx : xs[i]? = some x) {w : World} (hJ : JoinInv home xs w0 w)
    (hc : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?)
    (hn : ∀ q ∈ w.pending, q.req ≠ .sync x.2.blob.val.id) :
    wp (Future.poll (syncFut A x)) (corePost G home A xs w0 i x w) w := by
  have hsh := he.inv.shape
  have hrel := he.inv.rel
  cases hs : x.2.sync_state with
  | Clean =>
    rw [wp_poll_syncFut_clean A x hsh he.small he.flushed hs]
    obtain ⟨D, hwr⟩ := he.wrof
    have hns : needsSyncB x.2 = false := by
      simp [needsSyncB, hs, PagedSync.cleanB, workB_flushed hsh he.small he.flushed]
    exact ⟨Buf.CellsOut.refl _ _, fun hfl => ⟨owesNothing_unreachable, x, hx, rfl, rfl, rfl,
      hfl.shrinks.crashSafe (clean_backed hwr hns), hn, hc⟩⟩
  | Dirty =>
    rw [wp_poll_syncFut_dirty A x hsh he.small he.flushed hs]
    cases hx1 : w.exec (.issue (.sync x.2.blob.val.id)) with
    | next t w1 =>
      have heff : JoinEff xs (.issue (.sync x.2.blob.val.id)) :=
        .inl ⟨x, List.mem_of_getElem? hx, rfl⟩
      have hfl1 := (joinFlight_stable h0).next _ heff w t w1 hJ.flight hx1
      have hcw : w1.cells = w.cells :=
        World.exec_cells (e := .issue (.sync x.2.blob.val.id)) (fun c h => nomatch h) hx1
      have hJ1 : JoinInv home xs w0 w1 :=
        hfl1.joinInv ⟨by rw [hcw]; exact hJ.cells.1,
          fun c h1 h2 => by rw [hcw]; exact hJ.cells.2 c h1 h2⟩
      have hp0 := he.inv.held.plain
      obtain ⟨fw, hfw, hkw⟩ := hJ.files _ _ hp0.file
      have hhw : w.disk.handle? x.2.blob.val.id = some fw :=
        handle_of_file hfw (hkw.lease (Disk.handle?_some hp0.handle).2)
      obtain ⟨f1, hf1, ht1⟩ := SyncTicket.of_issue hJ.tickets hJ.shrinks.1.disk.unfinished
        (by rw [hhw]; rfl) hx1
      obtain ⟨f1', hf1', hk1⟩ := hfl1.files _ _ hp0.file
      have hf1e : f1' = f1 := by
        have := (Disk.handle?_some hf1).1
        rw [hf1'] at this
        cases this
        rfl
      subst hf1e
      rw [hk1.count, hk1.visible] at ht1
      obtain ⟨-, -, hpend⟩ := exec_issue_inv hx1
      refine core_restD he ha hx hs hJ1 hcw (fun c hc' hlt => by rw [hcw]; exact hc c hc' hlt)
        ht1 ?_
      intro q hq heq
      rw [hpend, List.mem_append, List.mem_singleton] at hq
      rcases hq with hq | rfl
      · exact absurd heq (hn q (pending_background_sub _ _ w q hq))
      · rfl
    | crash w1 => trivial
    | hang => trivial
  | Pending c =>
    rw [hs] at hrel
    cases hrel with
    | busy t hp _ => rw [hidle] at hp; cases hp
    | done t r _ _ _ _ =>
      rw [wp_poll_syncFut_pending A x hsh he.small he.flushed hs]
      exact core_restP he ha hidle hx hs hJ rfl hc hn

end cores

/-! ## The effects of a sync future -/

section footprint

variable (A : Type) (x : U64 × Wr Storage)

/-- The drop of a writer of the blob of the entry issues at most the close of that blob. -/
theorem within_drop_join [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {s : Wr Storage} (hs : s.blob = x.2.blob) :
    (core.mem.drop_glue s).Within (JoinEff [x]) := by
  rw [PagedInv.drop_writer_eq]
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · rw [Std.Arc.drop_glue_eq]
    refine Std.Arc.within_drop s.blob (fun _ => trivial) ?_
    show (Blob.close s.blob.val).Within _
    exact (M.within_issue (r := .close s.blob.val.id)
      (.inr ⟨x, List.mem_singleton_self _, by rw [hs]⟩)).bind fun _ => M.within_pure ()
  · exact (within_tip_run _).mono fun e he => by
      cases e with
      | issue r => exact absurd he.1 id
      | weak _ _ => exact absurd he.1 id
      | _ => trivial

/-- The conversion of a reply issues nothing. -/
theorem within_replyTail (r : Reply) : (PagedSync.replyTail r).Within (JoinEff [x]) := by
  unfold PagedSync.replyTail
  refine M.Within.bind ?_ fun y => M.Within.bind ?_ fun _ => M.within_pure _
  · split
    · exact M.within_unreachable
    · exact M.within_pure _
  · split
    · exact M.within_pure _
    · exact M.within_unreachable

theorem within_afterSt [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (y : core.result.Result Unit RErr × SyncState) :
    (afterSt A x y).Within (JoinEff [x]) := by
  unfold afterSt
  refine M.Within.bind ?_ fun r => ?_
  · split
    · exact (within_drop_join x rfl).bind fun _ => M.within_pure _
    · exact M.within_pure _
  · cases r with
    | Ok v => exact M.Within.bind (M.within_pure _) fun _ => M.within_pure _
    | Err e => exact M.within_pure _

theorem within_behind [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {β : Type} {f : Future β} (hf : f.Within (JoinEff [x])) :
    (behind x f).Within (JoinEff [x]) :=
  M.within_withDrop_bind (within_drop_join x rfl)
    (M.Within.bind (M.within_pure _) fun _ =>
      M.within_withDrop_bind (within_drop_join x rfl) (M.Within.bind (M.within_pure _) fun _ => hf))

/-- The cleanup the sync future owes inside `SyncState::sync` issues only the close of its
blob. -/
theorem within_lent [LawProof.OwnerDropsRun RawBytes.callerOwners] (st : SyncState) :
    ∀ c ∈ [lentW x.2 st], c.Within (JoinEff [x]) := by
  intro c hc
  rw [List.mem_singleton] at hc
  subst hc
  exact within_drop_join x rfl

theorem within_restD [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (t : Nat) : (restD A x t).Within (JoinEff [x]) := by
  refine within_behind x (M.within_withDrop_bind (within_drop_join x rfl) ?_)
  refine M.Within.bind (M.Within.bind (M.within_pure _) fun _ =>
    (M.within_op _ trivial).bind fun r =>
      M.within_unwinding (within_lent x _) (within_replyTail x r)) fun r => ?_
  unfold KD
  exact M.Within.bind (by split <;> exact M.within_pure _) fun y => within_afterSt A x y

theorem within_restP [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (t : Nat) : (restP A x t).Within (JoinEff [x]) := by
  refine within_behind x (M.within_withDrop_bind (within_drop_join x rfl) ?_)
  refine M.Within.bind (M.Within.bind (M.within_pure _) fun _ =>
    (M.within_op _ trivial).bind fun r =>
      M.within_unwinding (within_lent x _) (within_replyTail x r)) fun r => ?_
  unfold KP
  exact M.Within.bind (by split <;> exact M.within_pure _) fun y => within_afterSt A x y

/-- The scopes in front of the body of a sync future add no effect but the drop of its writer. -/
theorem within_scopes [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {B : Future SRes} (hB : B.Within (JoinEff [x])) :
    (M.onDrop (core.mem.drop_glue x.2) (M.onDrop (core.mem.drop_glue x.2)
      (M.onDrops [] (M.onDrops [] (M.onDrops [] B))))).Within (JoinEff [x]) := by
  rw [← M.onDrops_singleton, ← M.onDrops_singleton]
  have hd : ∀ c ∈ [core.mem.drop_glue x.2], c.Within (JoinEff [x]) := by
    intro c hc
    rw [List.mem_singleton] at hc
    subst hc
    exact within_drop_join x rfl
  exact M.within_onDrops hd (M.within_onDrops hd (M.within_onDrops_nil (M.within_onDrops_nil
    (M.within_onDrops_nil hB))))

variable {w : World} (hsh : Shape x.2 w) (hsm : SmallTip x.2) (hfl : Flushed x.2)
include hsh hsm hfl

/-- The sync future of a flushed writer issues only the sync and the close of its blob. -/
theorem within_syncFut [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hrel : ∀ c, x.2.sync_state = .Pending c → ∃ t, c = PagedSync.completionOf t) :
    (syncFut A x).Within (JoinEff [x]) := by
  cases hs : x.2.sync_state with
  | Clean =>
    rw [syncFut_clean A x hsh hsm hfl hs]
    exact within_scopes x (M.within_pure _)
  | Dirty =>
    rw [syncFut_dirty A x hsh hsm hfl hs, M.unwinding_withDrop]
    refine within_scopes x (M.within_withDrop_bind (within_drop_join x rfl) ?_)
    refine M.Within.bind (M.within_unwinding (within_lent x _)
      (M.Within.bind (M.within_issue (.inl ⟨x, List.mem_singleton_self _, rfl⟩))
      fun t => M.Within.bind (M.within_pure _) fun _ =>
        (M.within_op _ trivial).bind fun r => within_replyTail x r)) fun r => ?_
    unfold KD
    exact M.Within.bind (by split <;> exact M.within_pure _) fun y => within_afterSt A x y
  | Pending c =>
    obtain ⟨t, rfl⟩ := hrel c hs
    rw [syncFut_pending A x hsh hsm hfl hs, M.unwinding_withDrop]
    refine within_scopes x (M.within_withDrop_bind (within_drop_join x rfl) ?_)
    refine M.Within.bind (M.within_unwinding (within_lent x _)
      (M.within_onDrops_nil ((M.within_op _ trivial).bind fun r =>
      within_replyTail x r))) fun r => ?_
    unfold KP
    exact M.Within.bind (by split <;> exact M.within_pure _) fun y => within_afterSt A x y

end footprint

/-! ## Every poll of a sync future of the join -/

section join

variable {n : Nat} {G : Geom} {home : Config Unit} {A : Type}

/-- The facts the join knows of each entry from a world at rest: `EntryOk` for a ghost of its
writer. -/
theorem entryOk_of {xs : List (U64 × Wr Storage)} {w0 : World}
    (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0) (hfl : ∀ x ∈ xs, PagedInv.Flushed x.2)
    {x : U64 × Wr Storage} (hx : x ∈ xs) : ∃ g, EntryOk G w0 x g := by
  obtain ⟨D, hwr⟩ := hw x hx
  obtain ⟨⟨g, hi, hfull, hnm, -⟩, hps, -, hsm⟩ := id hwr
  exact ⟨g, hi, hfull, hnm, hps, hsm, hfl x hx, ⟨D, hwr⟩⟩

/--
Every poll of a pending sync future of the join meets `elemPollPost` for the claim `SyncClaim`, the
value claim `JoinOut` and the rely `JoinRl`: the obligation `hpoll` of `joinSyncs_of_rely`.
Premises: a world at rest whose blob partition is not the partition of the store, writers of
their blobs (`WrOf`) that are flushed and apart.
Outcomes of a poll: pending with the claim on its rest, Ok with `JoinOut`, an error, a crash with
old copies and no backing lost. Panic: never. Divergence: allowed by `elemPollPost`.
-/
theorem hpoll_sync [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {xs : List (U64 × Wr Storage)} {w0 : World} (hr : Rest home w0)
    (hpart : G.part ≠ home.partition) (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0)
    (hfl : ∀ x ∈ xs, PagedInv.Flushed x.2) (ha : PendApart ⟨xs⟩ w0) :
    ∀ i f w, JoinInv home xs w0 w → SyncClaim A xs w0 i f w →
      wp (Future.poll f) (elemPollPost (SyncClaim A xs w0) (JoinOut G xs w0) (JoinRl w0 xs)
        (JoinInv home xs w0) (fun (_ : RErr) (_ : World) => True) False
        (joinPost n G home xs w0).crash i w) w := by
  intro i f w hJ hcl
  obtain ⟨x, hx, hc, hf⟩ := hcl
  obtain ⟨g, he⟩ := entryOk_of hw hfl (List.mem_of_getElem? hx)
  have h0 := (JoinInv.start (G := G) hr hpart hw).out
  have hidle := hr.rest.idle
  rcases hf with ⟨rfl, hn⟩ | ⟨t, hst, rfl, hn⟩ | ⟨t, f0, hst, rfl, h0f, ht, hq⟩
  · exact hpoll_of_core ha h0 hx hJ
      (within_syncFut A x he.inv.shape he.small he.flushed (PagedFoot.tkOk_of_rel he.inv.rel))
      (core_syncFut he ha hidle h0 hx hJ hc hn)
  · exact hpoll_of_core ha h0 hx hJ (within_restP A x t)
      (core_restP he ha hidle hx hst hJ rfl hc hn)
  · have hf0 : f0 = g.f := by
      rw [he.inv.held.plain.handle] at h0f
      cases h0f
      rfl
    subst hf0
    exact hpoll_of_core ha h0 hx hJ (within_restD A x t) (core_restD he ha hx hst hJ rfl hc ht hq)

end join

/-! ## Every drop after an error -/

/-- The drop of a returned value drops its writer, without its marks: the key drops nothing. -/
theorem drop_value (v : U64 × Wr Storage) :
    core.mem.drop_glue v = (core.mem.drop_glue v.2).erase := by
  show M.dropParts [core.mem.drop_glue v.1, core.mem.drop_glue v.2] = _
  rw [show core.mem.drop_glue v.1 = (pure () : M Unit) from rfl, M.dropParts_pure_cons,
    M.dropParts_single]

/-- A drop of the unpolled sync future of entry `x` drops its writer, as a drop of a rest of it
does: the drop of the writer without its marks. -/
theorem cancel_syncFut (A : Type) (x : U64 × Wr Storage) :
    M.cancel (syncFut A x) = (core.mem.drop_glue x.2).erase := by
  rw [syncFut_eq, M.cancel_onDrop]

theorem cancel_restD (A : Type) (x : U64 × Wr Storage) (t : Nat)
    (hst : x.2.sync_state = .Dirty) : M.cancel (restD A x t) = (core.mem.drop_glue x.2).erase := by
  rw [restD, cancel_behind, cancel_scope_wait M.markChain_pure M.balanced_pure]
  have hsx : ({ x.2 with sync_state := .Dirty } : Wr Storage) = x.2 := by rw [← hst]
  rw [lentW, hsx]

theorem cancel_restP (A : Type) (x : U64 × Wr Storage) (t : Nat)
    (hst : x.2.sync_state = .Pending (PagedSync.completionOf t)) :
    M.cancel (restP A x t) = (core.mem.drop_glue x.2).erase := by
  rw [restP, cancel_behind, cancel_scope_wait M.markChain_pure M.balanced_pure]
  have hsx : ({ x.2 with sync_state := .Pending (PagedSync.completionOf t) } : Wr Storage) =
      x.2 := by rw [← hst]
  rw [lentW, hsx]

section drops

variable {n : Nat} {G : Geom} {home : Config Unit} {A : Type} {xs : List (U64 × Wr Storage)}
  {w0 : World} {x : U64 × Wr Storage} {g : PagedInv.Ghost}

/--
The drop of a writer of the blob of entry `i` after an error, started in `w`: `JoinInv` again and
a step of the rely of every other entry. Of the cells only the count cell of the entry changes, a
close of its blob leaves nothing in flight and adds no crash state.
Premises: `EntryOk`, the writers apart and outside the store, `JoinInv` in `w`, the drop cells of
the entry as in `w0`, a writer of the blob and the tip of the entry.
Outcomes: Ok as said, crash with old copies and no backing lost, panic and divergence never.
-/
theorem wp_drop_entry [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (he : EntryOk G w0 x g) (ha : PendApart ⟨xs⟩ w0)
    (h0 : ∀ j, handleIds xs j → NotIn home.partition w0.disk j) {i : Nat}
    (hx : xs[i]? = some x) {w : World} (hJ : JoinInv home xs w0 w)
    (hc : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?)
    {s : Wr Storage} (hs : s.blob = x.2.blob) (hh : PagedInv.handles s = PagedInv.handles x.2)
    (e : RErr) :
    wp (core.mem.drop_glue s) (elemDropPost (JoinRl w0 xs) (JoinInv home xs w0)
      (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash e i w) w := by
  have hW := within_drop_join x hs
  have hbase : wp (core.mem.drop_glue s)
      { ok := fun _ w' => Buf.CellsOut (dropCells [x.2] w0) w w', panic := False,
        crash := fun _ => True, div := True } w := by
    obtain ⟨hbb, hfb, hob⟩ := tip_at ha (List.mem_of_getElem? hx) hJ.cells.1 hc
    refine wp_drop_writer_tame s hJ.shrinks.1 (hs ▸ alive_of_cells he hc) (hh ▸ hbb)
      (by rw [hs, hh]; exact hob) _ (fun w' _ hcc => hcc.mono fun c hc' => ?_) (fun _ _ => trivial)
    rw [hs, hh, hfb] at hc'
    simpa [dropCells] using hc'
  have h1 := wp_and_within (joinFlight_stable h0)
    (hW.mono fun _ he' => JoinEff.of_mem (List.mem_of_getElem? hx) he') hJ.flight hbase
  have h2 := wp_othersFlight ha hJ hx hW h1
  refine wp_mono h2 (fun _ w' hr => ?_) id (fun w' hcr => ?_) (fun _ => trivial)
  · obtain ⟨⟨hcc, hfl⟩, hrf⟩ := hr
    refine ⟨hfl.joinInv (hJ.cells.trans hcc fun c _ hc' => ?_), trivial,
      fun j hj y hy => Rely.of_step ha hx hJ.cells.1 hcc hrf j hj y hy⟩
    exact List.mem_flatMap.mpr ⟨x.2, List.mem_map_of_mem (List.mem_of_getElem? hx),
      by simpa [dropCells] using hc'⟩
  · obtain ⟨⟨_, hfl⟩, _⟩ := hcr
    exact ⟨fun d hd => ⟨d, hfl.shrinks.2 d hd, rfl⟩, fun _ _ hb d hd => hb d (hfl.shrinks.2 d hd)⟩

end drops

/-! ## The join law -/

section law

variable {n : Nat} {G : Geom} {home : Config Unit} {A : Type}

/-- Every drop of a pending sync future after an error drops its writer where it stands and
meets `elemDropPost`: the obligation `hcancel` of `joinSyncs_of_rely`. Premises as `hpoll_sync`. -/
theorem hcancel_sync [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {xs : List (U64 × Wr Storage)} {w0 : World} (hr : Rest home w0)
    (hpart : G.part ≠ home.partition) (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0)
    (hfl : ∀ x ∈ xs, PagedInv.Flushed x.2) (ha : PendApart ⟨xs⟩ w0) :
    ∀ e i f w, JoinInv home xs w0 w → SyncClaim A xs w0 i f w →
      wp (M.cancel f) (elemDropPost (JoinRl w0 xs) (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash e i w) w := by
  intro e i f w hJ hcl
  obtain ⟨x, hx, hc, hf⟩ := hcl
  obtain ⟨g, he⟩ := entryOk_of hw hfl (List.mem_of_getElem? hx)
  have h0 := (JoinInv.start (G := G) hr hpart hw).out
  have hce : M.cancel f = (core.mem.drop_glue x.2).erase := by
    rcases hf with ⟨rfl, -⟩ | ⟨t, hst, rfl, -⟩ | ⟨t, f0, hst, rfl, -⟩
    · exact cancel_syncFut A x
    · exact cancel_restP A x t hst
    · exact cancel_restD A x t hst
  rw [hce, wp_erase]
  exact wp_drop_entry he ha h0 hx hJ hc rfl rfl e

/-- Every drop of a returned value after an error drops its writer and meets `elemDropPost`: the
obligation `hdropv` of `joinSyncs_of_rely`. Premises as `hpoll_sync`. -/
theorem hdropv_sync [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {xs : List (U64 × Wr Storage)} {w0 : World} (hr : Rest home w0)
    (hpart : G.part ≠ home.partition) (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0)
    (hfl : ∀ x ∈ xs, PagedInv.Flushed x.2) (ha : PendApart ⟨xs⟩ w0) :
    ∀ e i v w, JoinInv home xs w0 w → JoinOut G xs w0 i v w →
      wp (core.mem.drop_glue v) (elemDropPost (JoinRl w0 xs) (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash e i w) w := by
  intro e i v w hJ hv
  obtain ⟨x, hx, -, hb, hhd, -, -, hc⟩ := hv
  obtain ⟨g, he⟩ := entryOk_of hw hfl (List.mem_of_getElem? hx)
  have h0 := (JoinInv.start (G := G) hr hpart hw).out
  rw [drop_value, wp_erase]
  exact wp_drop_entry he ha h0 hx hJ hc hb hhd e

/--
`SyncJoinLaw` holds of the generated code: the await of the generated `try_join_all` of the sync
futures `sync_pending` builds meets `joinPost`.
Premises (those of `SyncJoinLaw`): a world at rest whose blob partition is not the partition of the
store, writers of their blobs (`WrOf`) whose buffered bytes all reached their blobs (`Flushed`: a
restriction, writers with items `Recovery::append` left in their tips are not covered), apart
(`PendApart`), fewer than `2^64` of them.
Outcomes: Ok returns the writers in order, clean, every blob backed to the size of its writer
in a world at rest. An error leaves only syncs of the blobs in flight and changes only drop cells
of the writers. Panic: never. Crash: old copies, no backing lost. Divergence: allowed (the await is
a poll loop and the model polls with no waker).
-/
theorem syncJoinLaw [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (n : Nat) (G : Geom) (home : Config Unit) (A : Type) :
    SyncJoinLaw n G home A := by
  intro xs w hr hpart hw hfl ha hlen
  exact joinSyncs_of_rely (PS := SyncClaim A xs w) xs w hr hpart hw hlen
    (fun _ _ _ _ h hrl => h.rely hrl) (hpoll_sync hr hpart hw hfl ha)
    (hcancel_sync hr hpart hw hfl ha) (hdropv_sync hr hpart hw hfl ha)
    (fun _ _ hx => SyncClaim.start hr hx)

end law

/-! ## The first half of `sync_pending` -/

section first

variable {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {A : Type}

/--
The first half of `sync_pending` keeps the backing below `k` and the checkpoint copies
wherever it stops, from the contract of the generated `try_join_all` on the sync futures
(`syncJoinLaw`).
`extract_if` with `needs_sync`, `map`, `collect` and the write-backs of the map are their
bodies (`wp_pendingSyncs`). A writer left in the map needs no sync, so all its bytes are
backed already (`clean_backed`).
Premises: a world at rest whose blob partition is not the partition of the store, `Pend`,
every writer of the map flushed (`Flushed`), the writers apart (`PendApart`), and fewer than
`2^64` of them. The join is `syncJoinLaw`.
Outcomes: `syncAllPost`. Ok and Err as it says, panic never, crash with old checkpoint copies
and `k` backed, divergence not excluded (the join is partial).
-/
theorem pendingSyncs_of_join [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (p : FixedRecovery.Pending Storage)
    (k e : U64) (w : World) (hr : Rest home w) (hpart : G.part ≠ home.partition)
    (hp : Pend G lo p k e w) (hfl : ∀ x ∈ p.entries, PagedInv.Flushed x.2)
    (ha : PendApart p w) (hlen : p.entries.length < 2 ^ 64) :
    wp (pendingSyncs A p) { syncAllPost n G lo home p k e w with div := True } w := by
  have hps : ∀ x ∈ p.entries, 0 < PagedInv.psOf x.2 := fun x hx => by
    obtain ⟨D, ⟨g, hi, -⟩, -⟩ := hp.writers x hx
    exact hi.shape.ps_pos
  refine wp_pendingSyncs A p hps ?_
  have hsub : (takenOf p.entries).Sublist p.entries := List.filter_sublist
  have hksub : (keptOf p.entries).Sublist p.entries := List.filter_sublist
  have hperm : (keptOf p.entries ++ takenOf p.entries).Perm p.entries :=
    List.perm_append_comm.trans (List.filter_append_perm _ _)
  have hcnt : ((keptOf p.entries).map (·.2.blob.strong.id) ++
      (takenOf p.entries).map (·.2.blob.strong.id)).Nodup := by
    rw [← List.map_append]
    exact (hperm.map _).nodup_iff.mpr
      (by simpa [List.map_map, Function.comp_def] using ha.held.2)
  have hkt : DropW ((keptOf p.entries).map (·.2) ++ (takenOf p.entries).map (·.2)) w :=
    ha.dropW.congr (fun y hy => ⟨y, by
        rw [← List.map_append] at hy; exact (hperm.map _).subset hy, rfl, rfl⟩)
      (by simpa [List.map_append, List.map_map, Function.comp_def] using hcnt)
  refine wp_mono (syncJoinLaw n G home A (takenOf p.entries) w hr hpart
    (fun x hx => hp.writers x (hsub.subset hx)) (fun x hx => hfl x (hsub.subset hx))
    (ha.sub hsub) (Nat.lt_of_le_of_lt hsub.length_le hlen)) ?_ id ?_ id
  · rintro res w' ⟨hold, hnames, hres⟩
    refine ⟨hold, backed_of_names hp.known hnames, ?_⟩
    cases res with
    | Ok v =>
      obtain ⟨hhome, hrest, hcells, hkeys, hblobs, hdur, hpair⟩ := hres
      obtain ⟨hdw', hdc⟩ := ha.dropW.keep hcells fun _ _ hm => nomatch hm
      have he : ∀ y ∈ (keptOf p.entries).map (·.2) ++ syncedWriters (.Ok v),
          ∃ z ∈ p.entries.map (·.2), y.blob = z.blob ∧
            PagedInv.handles y = PagedInv.handles z := by
        intro y hy
        rcases List.mem_append.mp hy with hy | hy
        · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
          exact ⟨x.2, List.mem_map_of_mem (hksub.subset hx), rfl, rfl⟩
        · obtain ⟨z, hz, rfl⟩ := List.mem_map.mp hy
          have hm : (z.2.blob, PagedInv.handles z.2) ∈
              (takenOf p.entries).map (fun x => (x.2.blob, PagedInv.handles x.2)) := by
            rw [← hpair]
            exact List.mem_map_of_mem (f := fun y => (y.2.blob, PagedInv.handles y.2)) hz
          obtain ⟨x, hx, hxe⟩ := List.mem_map.mp hm
          exact ⟨x.2, List.mem_map_of_mem (hsub.subset hx), (Prod.mk.inj hxe).1.symm,
            (Prod.mk.inj hxe).2.symm⟩
      refine ⟨⟨hhome, hrest, ?_, ?_⟩, hdw'.congr he ?_, fun c hc => ?_,
        hcells.mono fun _ h => absurd h List.not_mem_nil⟩
      · intro d hd b hb hlt
        rcases hp.holds b hb hlt with ⟨x, hx, hxb, hle⟩ | hc
        · cases hn : needsSyncB x.2
          · obtain ⟨D, hw⟩ := hp.writers x hx
            have hc := hnames _ _ (clean_backed hw hn) d hd
            rw [hxb] at hc
            exact hc.mono hle
          · have hc := hdur x (List.mem_filter.mpr ⟨hx, hn⟩) d hd
            rw [hxb] at hc
            exact hc.mono hle
        · exact hnames _ _ hc d hd
      · apply fresh_of_nodup
        rw [hkeys, ← List.map_append]
        exact (hperm.map _).nodup_iff.mpr ha.keys
      · have hs : v.toList.map (fun x => x.2.blob.strong.id) =
            (takenOf p.entries).map (fun x => x.2.blob.strong.id) := by
          have := congrArg (List.map (·.strong.id)) hblobs
          simpa [List.map_map, Function.comp_def] using this
        simp only [syncedWriters, List.map_append, List.map_map, Function.comp_def]
        rw [hs]
        exact hcnt
      · rw [← hdc]
        exact dropCells_sub he c hc
    | Err _ =>
      obtain ⟨hin, hwf, hcells⟩ := hres
      have hkd : DropW ((keptOf p.entries).map (·.2)) w :=
        hkt.congr (fun y hy => ⟨y, List.mem_append_left _ hy, rfl, rfl⟩)
          (by simpa [List.map_map, Function.comp_def] using (List.nodup_append.mp hcnt).1)
      obtain ⟨hkept, hkc⟩ := hkd.keep hcells fun c hc => hkt.apart c hc
      refine ⟨⟨fun q hq => inside_mono
        (fun i ⟨⟨x, hx, hxi⟩, hn⟩ => ⟨⟨x, hsub.subset hx, hxi⟩, hn⟩) (hin q hq), hwf⟩,
        by simp only [syncedWriters, List.append_nil]; exact hkept, fun c hc => ?_,
        hcells.mono fun c hc => ?_⟩
      · simp only [syncedWriters, List.append_nil] at hc
        rw [hkc] at hc
        exact dropCells_sub (fun y hy => ⟨y, (hksub.map _).subset hy, rfl, rfl⟩) c hc
      · obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
        exact List.mem_flatMap.mpr ⟨x, (hsub.map _).subset hx, hcx⟩
  · rintro w' ⟨hold, hnames⟩
    exact ⟨hold, backed_of_names hp.known hnames⟩

end first

end Commonware.Proofs.FixedJournal.R3Pub
