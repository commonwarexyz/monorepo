import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealBusy
import Commonware.Proofs.MetadataRealCopies

/-!
# The await of the completion a live handle keeps

```text
 state        the store awaits         answer    result          state after
 LiveIdle     nothing                            Ok              LiveIdle, same world
 LiveBusy     the one pending ticket   1         the process dies, the sync is in flight
                                       0         Ok              LiveIdle, pending := none
                                       c + 2     Err injected    LiveFailed, handle unchanged
 LiveFailed   the stored reply         1         the process dies
                                       other     Err, the same   LiveFailed, handle unchanged
```

No step adds a crash state (`Shrinks`): a sync that completes folds the log of the blob, a
sync that fails or is cut leaves the disk as it is. So no CRC proviso is needed here.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)
open Commonware.Std.Collections (lookup)

/-! ## The handle without its completion -/

/-- The state after the store observed that its started sync completed (storage.rs:354). -/
def quietI (s : InnerS) : InnerS := { s with state := { s.state with pending := none } }

/-- The handle after the store observed that its started sync completed. -/
def quietS (s : Store) : Store := ⟨quietI s._0⟩

@[simp] theorem quietI_pending (s : InnerS) : (quietI s).state.pending = none := rfl
@[simp] theorem quietI_map (s : InnerS) : (quietI s).map = s.map := rfl
@[simp] theorem quietI_partition (s : InnerS) : (quietI s).partition = s.partition := rfl
@[simp] theorem copy_quietI (s : InnerS) (i : Nat) : copy (quietI s) i = copy s i := rfl
@[simp] theorem cur_quietI (s : InnerS) : cur (quietI s) = cur s := rfl
@[simp] theorem tgt_quietI (s : InnerS) : tgt (quietI s) = tgt s := rfl
@[simp] theorem stagedOf_quietI (s : InnerS) : stagedOf (quietI s) = stagedOf s := rfl
@[simp] theorem entriesOf_quietI (s : InnerS) (i : Nat) :
    entriesOf w (quietI s) i = entriesOf w s i := rfl
@[simp] theorem newBytes_quietI (s : InnerS) : newBytes (quietI s) = newBytes s := rfl
@[simp] theorem quietS_inner (s : Store) : (quietS s)._0 = quietI s._0 := rfl

theorem Valid.quietI {s : InnerS} (hv : Valid w s) : Valid w (quietI s) :=
  ⟨hv.two, hv.cursor, hv.sorted, hv.next, hv.wins, hv.step, hv.koc, hv.sub, hv.size, hv.ver,
    hv.fresh, hv.loads⟩

/-- A handle without a completion is its own quiet handle. -/
theorem quietI_of_none {s : InnerS} (h : s.state.pending = none) : quietI s = s := by
  obtain ⟨ctx, map, part, ⟨cursor, nv, koc, blobs, pending⟩, so, sr, keys⟩ := s
  cases h
  rfl

theorem quietS_of_none {s : Store} (h : s._0.state.pending = none) : quietS s = s := by
  obtain ⟨i⟩ := s
  exact congrArg _ (quietI_of_none h)

@[simp] theorem absOf_quietS_staged (s : Store) : (absOf (quietS s)).staged = (absOf s).staged :=
  rfl
@[simp] theorem inflightOf_quietS (s : Store) : inflightOf (quietS s) w = none := rfl
@[simp] theorem absOf_quietS_headroom (s : Store) :
    (absOf (quietS s)).headroom = (absOf s).headroom := rfl

/-! ## The generated `wait_for_pending` as an equation -/

/-- Without a completion `wait_for_pending` returns Ok at once (storage.rs:349-351). A drop of
its future runs nothing. For every `lent`: the future never waits. -/
theorem wait_for_pending_none {s : InnerS} (h : s.state.pending = none)
    {lent : List (InnerS → M Unit)} :
    Inner.wait_for_pending.closure_0 s lent = M.onDrops [] (pure (.Ok (), s)) := by
  unfold Inner.wait_for_pending.closure_0
  simp only [M.onDrops_pure_bind]
  congr 1
  simp [h]

/-- With a completion `wait_for_pending` awaits a clone of it. Ok clears the completion,
an error keeps it (storage.rs:352-355). A drop of its future before the first poll runs nothing,
and one while it waits runs what the awaited clone owes, then `lent` on the store as it is
there: the drops of the caller that lent it. -/
theorem wait_for_pending_some {s : InnerS} {c : Completion} (h : s.state.pending = some c)
    {lent : List (InnerS → M Unit)} :
    Inner.wait_for_pending.closure_0 s lent = M.onDrops [] (do
      let r ← M.withDrops (lent.map fun lent_e => lent_e s) c.fut
      match r with
      | .Ok _ => pure (.Ok (), quietI s)
      | .Err e => pure (.Err e, s)) := by
  unfold Inner.wait_for_pending.closure_0
  simp only [M.onDrops_pure_bind]
  congr 1
  simp only [h]
  simp [core.clone.Clone.clone, futures_util.future.future.shared.Shared.await]
  congr 1
  funext r
  cases r with
  | Ok u => simp [core.ops.try_trait.Try.branch, quietI]
  | Err e => simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]

/-- A run of `wait_for_pending` does not see the drops `lent` of the caller: only a drop of its
future runs them. -/
theorem wait_for_pending_erase (s : InnerS) (lent lent' : List (InnerS → M Unit)) :
    (Inner.wait_for_pending.closure_0 s lent).erase =
      (Inner.wait_for_pending.closure_0 s lent').erase := by
  cases hp : s.state.pending with
  | none => rw [wait_for_pending_none hp, wait_for_pending_none hp]
  | some c =>
    rw [wait_for_pending_some hp, wait_for_pending_some hp]
    simp only [M.erase_onDrops, M.erase_bind, M.erase_withDrops]

/-! ## The await of the stored completion -/

/-- What the await of a sync handle makes of the reply of its ticket. -/
def replyTail (reply : Reply) : M (RRes Unit) := do
  let x ← (if reply.error? = some .invalidHandle then M.unreachable else pure reply)
  let r ← (match x with
    | .unit r => pure r
    | _ => M.unreachable)
  pure (resOf id r)

/-- The stored completion waits for its ticket and converts the reply. -/
theorem completion_fut (t : Nat) :
    (completionOf t).fut = (do let reply ← M.wait t; replyTail reply) := by
  simp only [completionOf, syncHandle, syncHandleFut, awaitUnit, awaitReply, replyTail,
    bind_assoc]
  rfl

theorem replyTail_ok : replyTail (.unit (.Ok ())) = pure (.Ok ()) := by
  simp [replyTail, Reply.error?]

theorem replyTail_err {e : Error} (he : e ≠ .invalidHandle) :
    replyTail (.unit (.Err e)) = pure (.Err (ofModel e)) := by
  simp [replyTail, Reply.error?, he]

/-- The world a wait leaves has no crash state that the world before does not have. -/
def Shrinks (w w' : World) : Prop := ∀ d, crashStates w' d → crashStates w d

theorem Shrinks.refl (w : World) : Shrinks w w := fun _ h => h

theorem Shrinks.trans {w w' w'' : World} (h : Shrinks w w') (h' : Shrinks w' w'') :
    Shrinks w w'' := fun d hd => h d (h' d hd)

theorem Shrinks.old {X : Type} {w w' : World} (h : Shrinks w w') (view : Disk → X) :
    Old view w w' := fun d hd => ⟨d, h d hd, rfl⟩

/-- A world with the same disk and the same pending requests has the same crash states. -/
theorem Shrinks.of_eq {w w' : World} (hd : w'.disk = w.disk) (hp : w'.pending = w.pending) :
    Shrinks w w' := fun d h => (crashStates_congr hd hp d).mp h

namespace Started

variable {s : Store} {w w' : World} {t : Nat} {f : File}

/-- The two blobs are two files. -/
theorem blob_ne (h : Started s w t f) :
    (copy s._0 (cur s._0)).blob.id ≠ (copy s._0 (tgt s._0)).blob.id := by
  obtain ⟨g, hg⟩ := h.other
  have hm := h.mine.named
  have ho := hg.named
  rcases h.valid.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩
  · rw [h0] at hm ⊢
    rw [h1] at ho ⊢
    exact hm.ne ho
  · rw [h1] at hm ⊢
    rw [h0] at ho ⊢
    exact (ho.ne hm).symm

/-- The shared part depends on the disk only. -/
theorem congr (h : Started s w t f) (hd : w'.disk = w.disk) (hf : w'.Fresh)
    (hc : w'.cells = w.cells) : Started s w' t f := by
  obtain ⟨hv, hb, he⟩ := h.valid.frame h.shows (Buf.keeps_of_cells hc)
  exact ⟨hv, hf, h.stored, by rw [hd, he _ h.valid.cursor]; exact h.mine,
    by rw [hd, he _ (tgt_lt_two _)]; exact h.other, hb⟩

/-- Once the whole log of the blob at the cursor is durable and nothing is pending, the
handle without its completion is live and idle. -/
theorem liveIdle (h : Started s w t f)
    (hd : w'.disk = w.disk.setFile (copy s._0 (cur s._0)).blob.id (f.settle f.log.length))
    (hp : w'.pending = []) (hf : w'.Fresh) (hc : w'.cells = w.cells) :
    LiveIdle (quietS s) w' := by
  obtain ⟨hv, hb, he⟩ := h.valid.frame h.shows (Buf.keeps_of_cells hc)
  have hq : copiesOf w' (quietS s)._0 = copiesOf w' s._0 := copiesOf_congr fun _ => rfl
  refine ⟨hv.quietI, hp, hf, rfl, ?_, hq ▸ hb.congr fun _ => rfl⟩
  intro i hi
  obtain ⟨g, hg⟩ := h.other
  rw [hd]
  by_cases hic : i = cur s._0
  · subst hic
    refine ⟨f.settle f.log.length, HoldsCopy.of_named
      (h.mine.named.setFile rfl h.mine.link h.mine.tentative) h.mine.held ?_ ?_ ?_⟩
    · rw [File.visible_settle]
      exact h.mine.bytes.trans (he _ h.valid.cursor).symm
    · intro m hm
      simp [File.settle] at hm
    · exact .inl (by simp [File.settle])
  · have hit : i = tgt s._0 := by
      rcases h.valid.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩ <;> omega
    subst hit
    have hz : g.log = [] ∨
        ∃ pre, g.log = pre ++ [.write 0 (copiesOf w' s._0 (tgt s._0)) true] := by
      rw [he _ (tgt_lt_two _)]
      exact hg.last
    exact ⟨g, HoldsCopy.of_named (hg.named.other_setFile h.blob_ne h.mine.file rfl rfl) hg.held
      (hg.bytes.trans (he _ (tgt_lt_two _)).symm) hg.pinned hz⟩

end Started

/-- An idle handle stays live and idle in a world with the same disk and the same cells. -/
theorem LiveIdle.congr {s : Store} {w w' : World} (h : LiveIdle s w) (hd : w'.disk = w.disk)
    (hi : w'.pending = []) (hf : w'.Fresh) (hc : w'.cells = w.cells) : LiveIdle s w' := by
  obtain ⟨hv, hb, he⟩ := h.valid.frame h.shows (Buf.keeps_of_cells hc)
  exact ⟨hv, hi, hf, h.quiet, fun i hi2 => by rw [he i hi2, hd]; exact h.copies i hi2, hb⟩

/-- A live handle stays live in a world with the same disk, requests, replies and cells. -/
theorem Live.congr {s : Store} {w w' : World} (hl : Live s w) (hd : w'.disk = w.disk)
    (hp : w'.pending = w.pending) (hf : w'.Fresh) (hc : w'.cells = w.cells)
    (hr : ∀ t, w'.reply? t = w.reply? t) : Live s w' := by
  rcases hl with h | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact .inl (h.congr hd (hp.trans h.idle) hf hc)
  · exact .inr (.inl ⟨t, f, hb.started.congr hd hf hc, hp.trans hb.inflight,
      (hr t).trans hb.unanswered⟩)
  · exact .inr (.inr ⟨t, f, e, hx.started.congr hd hf hc, hp.trans hx.idle,
      (hr t).trans hx.reply, hx.typed⟩)

/-! ## The three states under the await -/

variable {s : Store} {w : World} {t : Nat} {f : File}

/-- The world after the wait on the started sync of a busy handle. -/
noncomputable abbrev BusyAt.after (_ : BusyAt s w t f) : World :=
  afterWait w t (.sync (copy s._0 (cur s._0)).blob.id) (f.base + f.log.length)

/-- The await of the completion of a busy handle: the process dies with the sync in flight,
or the sync completes Ok, or it completes with an injected failure. -/
theorem BusyAt.wp_completion {α : Type} (hb : BusyAt s w t f) (k : RRes Unit → M α)
    (Q : Post α) :
    wp ((completionOf t).fut >>= k) Q w =
      if w.tape w.pos = 1 then Q.crash (w.skip 1)
      else if w.tape w.pos = 0 then wp (k (.Ok ())) Q hb.after
      else wp (k (.Err (ofModel (.injected (w.tape w.pos - 2))))) Q hb.after := by
  rw [completion_fut, bind_assoc, wp_wait_single_bind hb.inflight hb.unanswered]
  by_cases h1 : w.tape w.pos = 1
  · simp only [h1, ite_true]
  · simp only [h1, ite_false]
    by_cases h0 : w.tape w.pos = 0
    · simp only [h0, ite_true]
      rw [soleCompletion_sync_ok hb.started.mine.file hb.started.mine.held
        hb.started.mine.name h0, replyTail_ok, pure_bind]
    · simp only [h0, ite_false]
      rw [soleCompletion_sync_err hb.started.mine.file hb.started.mine.held h0,
        replyTail_err (by simp), pure_bind]

/-- After an Ok completion the handle without its completion is live and idle. -/
theorem BusyAt.liveIdle (hb : BusyAt s w t f) (h0 : w.tape w.pos = 0) :
    LiveIdle (quietS s) hb.after := by
  refine hb.started.liveIdle ?_ rfl (Fresh.afterWait hb.started.fresh hb.inflight) rfl
  rw [afterWait_disk, soleCompletion_sync_ok hb.started.mine.file hb.started.mine.held
    hb.started.mine.name h0, Nat.add_sub_cancel_left]

/-- After a failed completion the handle is unchanged and holds a failed sync. -/
theorem BusyAt.failed (hb : BusyAt s w t f) (h0 : w.tape w.pos ≠ 0) :
    FailedAt s hb.after t f (.injected (w.tape w.pos - 2)) := by
  have hc := soleCompletion_sync_err (m := f.base + f.log.length) hb.started.mine.file
    hb.started.mine.held h0
  refine ⟨hb.started.congr ?_ (Fresh.afterWait hb.started.fresh hb.inflight) rfl, rfl, ?_,
    by simp⟩
  · rw [afterWait_disk, hc]
  · rw [afterWait_reply hb.unanswered, hc]

/-- A cut at the wait leaves the crash states as they are. -/
theorem BusyAt.shrinks_skip (_ : BusyAt s w t f) : Shrinks w (w.skip 1) :=
  Shrinks.of_eq rfl rfl

/-- The completion of the sync adds no crash state, whatever its fate. -/
theorem BusyAt.shrinks_after (hb : BusyAt s w t f) : Shrinks w hb.after := by
  intro d hd
  rw [crashStates_sync_pending hb.inflight]
  have hd' : hb.after.disk.crashed d := (crashStates_idle rfl d).mp hd
  rw [afterWait_disk] at hd'
  by_cases h0 : w.tape w.pos = 0
  · rw [soleCompletion_sync_ok hb.started.mine.file hb.started.mine.held
      hb.started.mine.name h0] at hd'
    exact crashed_settle hb.started.mine.file hb.started.mine.name hb.started.mine.link
      hb.started.mine.tentative _ hd'
  · rw [soleCompletion_sync_err hb.started.mine.file hb.started.mine.held h0] at hd'
    exact hd'

/-- The await of the completion of a failed sync: the process dies, or the stored error is
returned in a world that differs by one oracle answer. -/
theorem FailedAt.wp_completion {α : Type} {e : Error} (hx : FailedAt s w t f e)
    (k : RRes Unit → M α) (Q : Post α) :
    wp ((completionOf t).fut >>= k) Q w =
      if w.tape w.pos = 1 then Q.crash (w.skip 1)
      else wp (k (.Err (ofModel e))) Q (w.skip 1) := by
  rw [completion_fut, bind_assoc, wp_wait_stored_bind hx.idle hx.reply, replyTail_err hx.typed,
    pure_bind]

theorem FailedAt.skip {e : Error} (hx : FailedAt s w t f e) : FailedAt s (w.skip 1) t f e :=
  ⟨hx.started.congr rfl (Fresh.skip hx.started.fresh 1) rfl, hx.idle, hx.reply, hx.typed⟩

/-! ## The await of the completion a live handle keeps -/

/-- A live handle without a completion is idle. -/
theorem Live.idle_of_none (hl : Live s w) (h : s._0.state.pending = none) : LiveIdle s w := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact hi
  · rw [hb.started.stored] at h
    cases h
  · rw [hx.started.stored] at h
    cases h

/--
The await of the completion a live handle keeps, followed by `k`. Ok: `k` runs in a world
where the handle without its completion is idle. Error: `k` runs in a world where the
handle holds a failed sync. Or the process dies. No outcome adds a crash state. The await
keeps the cells the buffers of the copies read, so after Ok the collision of the next commit
is the one named in `w`. The proof of that frame reads the ticket model of the sync handle
(`noCell_completion`): the world after the await has the cells of `w`.
-/
theorem Live.wp_completion {α : Type} {c : Completion} (hl : Live s w)
    (hc : s._0.state.pending = some c) (k : RRes Unit → M α) (Q : Post α)
    (hok : ∀ w', LiveIdle (quietS s) w' → Shrinks w w' →
      (∀ d, CollisionOn w' s._0 d ↔ CollisionOn w s._0 d) →
      Buf.Keeps (Buf.foot w (bufsOf s._0)) w w' → wp (k (.Ok ())) Q w')
    (herr : ∀ e w', LiveFailed s w' → Shrinks w w' →
      Buf.Keeps (Buf.foot w (bufsOf s._0)) w w' → wp (k (.Err e)) Q w')
    (hcrash : ∀ w', Shrinks w w' → Q.crash w') :
    wp (c.fut >>= k) Q w := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · rw [hi.quiet] at hc
    cases hc
  · obtain rfl : completionOf t = c := by
      rw [hb.started.stored] at hc
      exact Option.some.inj hc
    rw [hb.wp_completion]
    by_cases h1 : w.tape w.pos = 1
    · simp only [h1, ite_true]
      exact hcrash _ hb.shrinks_skip
    · simp only [h1, ite_false]
      by_cases h0 : w.tape w.pos = 0
      · simp only [h0, ite_true]
        exact hok _ (hb.liveIdle h0) hb.shrinks_after
          (tornAt_frame (x := s) hb.started.shows (Buf.keeps_of_cells rfl))
          (Buf.keeps_of_cells rfl)
      · simp only [h0, ite_false]
        exact herr _ _ ⟨t, f, _, hb.failed h0⟩ hb.shrinks_after (Buf.keeps_of_cells rfl)
  · obtain rfl : completionOf t = c := by
      rw [hx.started.stored] at hc
      exact Option.some.inj hc
    rw [hx.wp_completion]
    by_cases h1 : w.tape w.pos = 1
    · simp only [h1, ite_true]
      exact hcrash _ (Shrinks.of_eq rfl rfl)
    · simp only [h1, ite_false]
      exact herr _ _ ⟨t, f, e, hx.skip⟩ (Shrinks.of_eq rfl rfl) (Buf.keeps_of_cells rfl)

end Commonware.Proofs.Metadata.Real
