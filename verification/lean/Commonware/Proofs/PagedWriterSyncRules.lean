import Commonware.Proofs.PagedWriterSync
import Commonware.Proofs.PagedWriterShrink
import Commonware.Proofs.MetadataRealBusy

/-!
# The blob of a paged writer on the storage model

The writer owns one blob. This file states what each blob operation of `SyncState` leaves of
that blob, as rules on the model blob (`Runtime.Blob`) with the three outcomes of DESIGN.md
section 7: the process dies, the operation returns an error, the operation returns Ok.

```text
 a file at rest      durable bytes + log        crash contents = every cut of the log
 FileIn id nm P      disk invariant: blob id is linked under nm and its bytes satisfy P
 Held id f nm w      the world is fresh and well formed, blob id is the plain handle f
 SyncRel id f w s    what the SyncState s says about the world:
   Clean             nothing pending, every logged mutation is a SYNC write
   Dirty             nothing pending
   Pending (t)       the sync with ticket t is the one pending request and covers the whole
                     log, or it completed and its reply is stored (Ok: the log is empty)
```

Other tasks are not modelled: the only request that can be pending is the started sync of
this writer. That is the limit of the idle-world rules of `Glue`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedSync

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open Commonware.Proofs.Paged (Plain)
open Commonware.Proofs.Metadata.Real (soleCompletion afterWait)

/-! ## The file of a blob in crash states -/

/-- The invariant on disks: file `id` is linked under `nm` and its bytes satisfy `P`. -/
def FileIn (id : Nat) (nm : BlobName) (P : Bytes → Prop) (d : Disk) : Prop :=
  ∃ g, d.files[id]? = some g ∧ g.name = some nm ∧ P g.durable

theorem FileIn.mono {id : Nat} {nm : BlobName} {P Q : Bytes → Prop} (h : ∀ c, P c → Q c)
    {d : Disk} (hd : FileIn id nm P d) : FileIn id nm Q d := by
  obtain ⟨g, h1, h2, h3⟩ := hd
  exact ⟨g, h1, h2, h _ h3⟩

theorem CrashSafe.file_mono {w : World} {id : Nat} {nm : BlobName} {P Q : Bytes → Prop}
    (h : ∀ c, P c → Q c) (hs : CrashSafe (FileIn id nm P) w) : CrashSafe (FileIn id nm Q) w :=
  fun d hd => (hs d hd).mono h

/-- The crash contents of a file: every cut of its log applied to its durable bytes. -/
def Cuts (f : File) (c : Bytes) : Prop := crashContents f.durable f.log c

/-- What a read sees is one of the crash contents. -/
theorem Cuts.visible (f : File) : Cuts f f.visible := applyLog_mem_crashContents _ _

variable {w : World} {id : Nat} {f : File} {nm : BlobName}

/-- The crashes of a disk show exactly the crash contents of a file linked under `nm` with a
settled directory entry and a committed version, whatever its lease. -/
theorem crashed_fileIn (hf : w.disk.files[id]? = some f) (hn : f.name = some nm)
    (hs : f.link = .settled) (ht : f.tentative = false) {P : Bytes → Prop} :
    (∀ d, w.disk.crashed d → FileIn id nm P d) ↔ ∀ c, Cuts f c → P c := by
  constructor
  · intro h c hc
    obtain ⟨d2, hcr, h2⟩ := (Disk.crashed_settled_file_iff hf hn hs ht c).mpr hc
    obtain ⟨g, hg, _, hP⟩ := h d2 hcr
    rw [h2] at hg
    cases hg
    exact hP
  · intro h d hd
    obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file hd hf hn hs ht
    exact ⟨_, h2, rfl, h c hc⟩

/-! ## The handle of a writer -/

/-- The world is fresh and well formed and blob `id` is the plain handle `f`. -/
structure Held (id : Nat) (f : File) (nm : BlobName) (w : World) : Prop where
  fresh : w.Fresh
  wf : w.disk.WellFormed
  plain : Plain w.disk id f nm

/-- `Held` does not look at the oracle position. -/
theorem Held.skip (h : Held id f nm w) (n : Nat) : Held id f nm (w.skip n) :=
  ⟨⟨h.fresh.1, h.fresh.2⟩, h.wf, h.plain⟩

theorem Held.handle_ne (h : Held id f nm w) : w.disk.handle? id ≠ none := by
  rw [h.plain.handle]; exact Option.some_ne_none _

/-- With nothing pending, a crash shows exactly the crash contents of the file. -/
theorem crashSafe_idle_iff (hi : w.pending = []) (hp : Plain w.disk id f nm) {P : Bytes → Prop} :
    CrashSafe (FileIn id nm P) w ↔ ∀ c, Cuts f c → P c := by
  rw [← crashed_fileIn hp.file hp.name hp.settled hp.committed]
  exact forall_congr' fun d => by rw [crashStates_idle hi]

/-- With one sync in flight a crash shows the same crash contents. -/
theorem crashSafe_busy_iff {t m : Nat} (hb : w.pending = [⟨t, .sync id, m⟩])
    (hp : Plain w.disk id f nm) {P : Bytes → Prop} :
    CrashSafe (FileIn id nm P) w ↔ ∀ c, Cuts f c → P c := by
  rw [← crashed_fileIn hp.file hp.name hp.settled hp.committed]
  exact forall_congr' fun d => by
    rw [Commonware.Proofs.Metadata.Real.crashStates_sync_pending hb]

/-! ## One write -/

/-- `c` is a crash content of `f` after any subset of `bytes`, written at `off`, landed. -/
def Torn (f : File) (off : Nat) (bytes : Bytes) (c : Bytes) : Prop :=
  ∃ c1 keep tail, Cuts f c1 ∧ c = writeMasked c1 off bytes keep tail

/-- `c` is a crash content of `f` with all of `bytes` written at `off`. -/
def Landed (f : File) (off : Nat) (bytes : Bytes) (c : Bytes) : Prop :=
  ∃ c1, Cuts f c1 ∧ c = applyWrite c1 off bytes

theorem Landed.torn {off : Nat} {bytes c : Bytes} (h : Landed f off bytes c) :
    Torn f off bytes c := by
  obtain ⟨c1, h1, rfl⟩ := h
  exact ⟨c1, fun _ => true, 0, h1, rfl⟩

/-- The crash contents of a file with one more logged write. -/
theorem cuts_log_write (off : Nat) (bytes : Bytes) (sync : Bool) (c : Bytes)
    (h : Cuts { f with log := f.log ++ [.write off bytes sync] } c) :
    if sync then Landed f off bytes c else Torn f off bytes c := by
  obtain ⟨c1, hc1, hw⟩ := (crashContents_append _ _ _ _).mp h
  cases sync with
  | false =>
    obtain ⟨keep, tail, rfl⟩ := (crashContents_unsynced_write _ _ _ _).mp hw
    exact ⟨c1, keep, tail, hc1, rfl⟩
  | true =>
    obtain ⟨cuts, rfl⟩ := hw
    exact ⟨c1, hc1, rfl⟩

variable {off : Nat} {bytes : Bytes}

/-- A crash with a write in flight: any subset of its bytes landed. -/
theorem crashSafe_cut_write (hi : w.pending = []) (hp : Plain w.disk id f nm)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax) (sync : Bool) :
    CrashSafe (FileIn id nm (Torn f off bytes)) (w.cutAt (.write id off bytes sync)) := by
  intro d hd
  obtain ⟨choice, hcr⟩ := (crashStates_cutAt hi _ d).mp hd
  rw [Disk.interrupt_write_plain hp.handle _ _ sync hb hr] at hcr
  obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file
    (f := { f with log := f.log ++ [.write off bytes false] }) hcr
    (Disk.logMuts_file hp.file _) hp.name hp.settled hp.committed
  exact ⟨_, h2, rfl, cuts_log_write off bytes false c hc⟩

/-- After the write completed, with Ok or an error: the closure law gives the same set. -/
theorem crashSafe_after_write (hi : w.pending = []) (hwf : w.disk.WellFormed)
    (hp : Plain w.disk id f nm) (hb : bytes.size ≠ 0)
    (hr : off + dataOffset + bytes.size ≤ fileMax) (sync : Bool) :
    CrashSafe (FileIn id nm (Torn f off bytes)) (w.after (.write id off bytes sync)) :=
  CrashSafe.after_of_cut hi
    (completionWithin_of_wellFormed hwf _ (by cases World.fateOf (w.tape w.pos) <;> rfl))
    (crashSafe_cut_write hi hp hb hr sync)

/-! ## One sync -/

theorem plain_setFile {d : Disk} {g : File} (hp : Plain d id f nm) (hn : g.name = some nm)
    (hl : g.link = .settled) (ht : g.tentative = false) (hlease : g.lease = f.lease) :
    Plain (d.setFile id g) id g nm := by
  have hne : f.lease ≠ .absent := by
    have hh := hp.handle
    unfold Disk.handle? at hh
    rw [hp.file] at hh
    intro h
    simp [h] at hh
  refine ⟨?_, hn, hl, ht, hlease.trans hp.held⟩
  unfold Disk.handle?
  rw [Disk.files_setFile_self hp.file]
  simp [hlease, hne]

/-- `f'` is `f` after part of its log became durable: a read sees the same bytes and no crash
content is new. -/
def Settled (f f' : File) : Prop := f'.visible = f.visible ∧ ∀ c, Cuts f' c → Cuts f c

theorem Settled.refl (f : File) : Settled f f := ⟨rfl, fun _ h => h⟩

theorem Settled.trans {f1 f2 f3 : File} (h1 : Settled f1 f2) (h2 : Settled f2 f3) :
    Settled f1 f3 := ⟨h2.1.trans h1.1, fun c h => h1.2 c (h2.2 c h)⟩

theorem settled_settle (f : File) (k : Nat) : Settled f (f.settle k) :=
  ⟨File.visible_settle f k, fun c h => crashWithin_settle f.durable f.log k c h⟩

/-- A file whose whole log was settled: the log is empty and the durable bytes are what a
read saw. -/
theorem settle_all (f : File) :
    (f.settle f.log.length).log = [] ∧ (f.settle f.log.length).durable = f.visible := by
  simp [File.settle, File.visible]

/-- With an empty log the only crash content is the durable content. -/
theorem cuts_of_log_nil {g : File} (h : g.log = []) (c : Bytes) : Cuts g c ↔ c = g.durable := by
  unfold Cuts
  rw [h, crashContents_nil]

/--
One `Blob::sync` of the extracted class on the model blob, awaited in an idle world. A crash
or an error adds no crash content. Ok leaves an idle world in which the whole log is durable.
The call never panics.
-/
theorem wp_blob_sync {b : Blob} (hi : w.pending = []) (hh : Held b.id f nm w)
    (Q : Post (RRes Unit))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Cuts f)) w' → Q.crash w')
    (herr : ∀ e w', w'.pending = [] → w'.Fresh → CrashSafe (FileIn b.id nm (Cuts f)) w' →
      Q.ok (.Err e) w')
    (hok : ∀ w', w'.pending = [] → Held b.id (f.settle f.log.length) nm w' → Q.ok (.Ok ()) w') :
    wp (do let fut ← commonware_runtime.Blob.sync b; Future.await fut) Q w := by
  have hsafe : CrashSafe (FileIn b.id nm (Cuts f)) w :=
    (crashSafe_idle_iff hi hh.plain).mpr fun _ h => h
  rw [blob_sync, pure_bind]
  show wp (syncFut b) _ w
  rw [wp_syncFut hi hh.fresh hh.handle_ne]
  split
  · exact hcrash _ (CrashSafe.cutAt hsafe hi rfl)
  · intro r hr'
    have hmark : w.disk.mark (.sync b.id) = f.base + f.log.length := by
      simp [Disk.mark, hh.plain.file]
    unfold World.completion at hr'
    rcases complete_sync_cases hh.plain.handle (w.disk.mark (.sync b.id))
        (World.fateOf (w.tape w.pos)) [] (fun j => w.tape (w.pos + 1 + j)) with
      ⟨h1, h2⟩ | ⟨e, h1, _, h2⟩
    · rw [h1] at hr'
      cases hr'
      refine hok _ hi ⟨hh.fresh.after _, diskStable_wellFormed _ _ _ _ _ _ hh.wf, ?_⟩
      rw [World.after_disk]
      unfold World.completion
      rw [h2, hmark, Nat.add_sub_cancel_left]
      exact plain_setFile hh.plain hh.plain.name hh.plain.settled hh.plain.committed rfl
    · rw [h1] at hr'
      cases hr'
      exact herr _ _ hi (hh.fresh.after _)
        (CrashSafe.after hsafe hi (by unfold World.completion; exact h2))

/-! ## The started sync -/

/-- The completion a `SyncState` stores for the started sync with ticket `t`. -/
def completionOf (t : Nat) : Completion := completionOfHandle (syncHandle t)

/--
What a `SyncState` says about the world of its blob. `Clean`: nothing is pending and every
logged mutation is a SYNC write, so a crash loses nothing. `Dirty`: nothing is pending.
`Pending`: the stored completion is the one of a ticket whose sync is the only pending
request and covers the whole log, or that sync completed and its reply is stored. After an
Ok reply the log is empty.
-/
inductive SyncRel (id : Nat) (f : File) (w : World) : SyncState → Prop
  | clean : w.pending = [] → (∀ m ∈ f.log, m.pinned = true) → SyncRel id f w .Clean
  | dirty : w.pending = [] → SyncRel id f w .Dirty
  | busy (t : Nat) : w.pending = [⟨t, .sync id, f.base + f.log.length⟩] → w.reply? t = none →
      SyncRel id f w (.Pending (completionOf t))
  | done (t : Nat) (r : Res Unit) : w.pending = [] → w.reply? t = some (.unit r) →
      r ≠ .Err .invalidHandle → (r = .Ok () → f.log = []) →
      SyncRel id f w (.Pending (completionOf t))

/-- `SyncRel` does not look at the oracle position. -/
theorem SyncRel.skip {s : SyncState} (h : SyncRel id f w s) (n : Nat) : SyncRel id f (w.skip n) s :=
  match h with
  | .clean hp hl => .clean hp hl
  | .dirty hp => .dirty hp
  | .busy t hp hr => .busy t hp hr
  | .done t r hp hr hne hok => .done t r hp hr hne hok

/-- What the await of a sync handle makes of the reply of its ticket. -/
def replyTail (reply : Reply) : M (RRes Unit) := do
  let x ← (if reply.error? = some .invalidHandle then M.unreachable else pure reply)
  let r ← (match x with
    | .unit r => pure r
    | _ => M.unreachable)
  pure (resOf _root_.id r)

theorem handle_fut (t : Nat) :
    (syncHandle t).fut = (do let reply ← M.wait t; replyTail reply) := by
  simp only [syncHandle, syncHandleFut, awaitUnit, awaitReply, replyTail, bind_assoc]
  rfl

theorem replyTail_ok : replyTail (.unit (.Ok ())) = pure (.Ok ()) := by
  simp [replyTail, Reply.error?]

theorem replyTail_err {e : Error} (he : e ≠ .invalidHandle) :
    replyTail (.unit (.Err e)) = pure (.Err (ofModel e)) := by
  simp [replyTail, Reply.error?, he]

/-- In every state a crash shows exactly the crash contents of the file. -/
theorem SyncRel.crashSafe_iff {s : SyncState} (hrel : SyncRel id f w s)
    (hp : Plain w.disk id f nm) {P : Bytes → Prop} :
    CrashSafe (FileIn id nm P) w ↔ ∀ c, Cuts f c → P c := by
  cases hrel with
  | clean hi _ => exact crashSafe_idle_iff hi hp
  | dirty hi => exact crashSafe_idle_iff hi hp
  | busy t hb _ => exact crashSafe_busy_iff hb hp
  | done t r hi _ _ _ => exact crashSafe_idle_iff hi hp

/--
The await of the completion a `Pending` state stores. The writer runs it in
`wait_for_pending`, and a caller runs it when it awaits a handle of `start_sync`. A crash adds
no crash content. An error leaves the file as it is, with the error stored. Ok leaves a file
with an empty log whose durable bytes are what a read saw before. It never panics.
-/
theorem wp_completion {c : Completion} (hh : Held id f nm w)
    (hrel : SyncRel id f w (.Pending c)) (Q : Post (RRes Unit))
    (hcrash : ∀ w', CrashSafe (FileIn id nm (Cuts f)) w' → Q.crash w')
    (herr : ∀ e w', w'.pending = [] → Held id f nm w' → SyncRel id f w' (.Pending c) →
      Q.ok (.Err e) w')
    (hok : ∀ w' f', w'.pending = [] → Held id f' nm w' → SyncRel id f' w' (.Pending c) →
      f'.log = [] → f'.durable = f.visible → Q.ok (.Ok ()) w') :
    wp c._0.fut Q w := by
  cases hrel with
  | busy t hb hn =>
    show wp (syncHandle t).fut Q w
    rw [handle_fut, Commonware.Proofs.Metadata.Real.wp_wait_single_bind hb hn]
    split
    · exact hcrash _ ((crashSafe_busy_iff (w := w.skip 1) hb hh.plain).mpr fun _ h => h)
    · have hfr := Commonware.Proofs.Metadata.Real.Fresh.afterWait hh.fresh hb
      have hrep := Commonware.Proofs.Metadata.Real.afterWait_reply
        (r := .sync id) (m := f.base + f.log.length) hn
      have hwf : (afterWait w t (.sync id) (f.base + f.log.length)).disk.WellFormed :=
        diskStable_wellFormed _ _ _ _ _ _ hh.wf
      unfold soleCompletion at hrep ⊢
      have hdisk : (afterWait w t (.sync id) (f.base + f.log.length)).disk =
          (w.disk.complete (.sync id) (f.base + f.log.length) (World.fateOf (w.tape w.pos)) []
            fun j => w.tape (w.pos + 1 + j)).2.1 := rfl
      rcases complete_sync_cases hh.plain.handle (f.base + f.log.length)
          (World.fateOf (w.tape w.pos)) [] (fun j => w.tape (w.pos + 1 + j)) with
        ⟨h1, h2⟩ | ⟨e, h1, hne, h2⟩
      · rw [h1] at hrep ⊢
        rw [replyTail_ok, wp_pure]
        rw [h2, Nat.add_sub_cancel_left] at hdisk
        have hpl : Plain (afterWait w t (.sync id) (f.base + f.log.length)).disk id
            (f.settle f.log.length) nm := by
          rw [hdisk]
          exact plain_setFile hh.plain hh.plain.name hh.plain.settled hh.plain.committed rfl
        exact hok _ _ rfl ⟨hfr, hwf, hpl⟩
          (.done t (.Ok ()) rfl hrep (by simp) fun _ => (settle_all f).1)
          (settle_all f).1 (settle_all f).2
      · rw [h1] at hrep ⊢
        rw [replyTail_err hne, wp_pure]
        rw [h2] at hdisk
        exact herr _ _ rfl ⟨hfr, hwf, hdisk ▸ hh.plain⟩
          (.done t (.Err e) rfl hrep (by simpa using hne) (by simp))
  | done t r hi hr hne hlog =>
    show wp (syncHandle t).fut Q w
    rw [handle_fut, Commonware.Proofs.Metadata.Real.wp_wait_stored_bind hi hr]
    have hh' : Held id f nm (w.skip 1) :=
      ⟨Commonware.Proofs.Metadata.Real.Fresh.skip hh.fresh 1, hh.wf, hh.plain⟩
    split
    · exact hcrash _ ((crashSafe_idle_iff (w := w.skip 1) hi hh.plain).mpr fun _ h => h)
    · cases r with
      | Ok u =>
        rw [replyTail_ok, wp_pure]
        have hl := hlog rfl
        exact hok _ f hi hh' (.done t (.Ok ()) hi hr hne hlog) hl (by rw [File.visible, hl]; rfl)
      | Err e =>
        rw [replyTail_err (by simpa using hne), wp_pure]
        exact herr _ _ hi hh' (.done t (.Err e) hi hr hne hlog)

/-! ## `wait_for_pending` on the model blob -/

/-- The state after an Ok `wait_for_pending`. -/
def waited : SyncState → SyncState
  | .Pending _ => .Clean
  | s => s

/-- A state that is not `Pending` means nothing is pending in the world. -/
theorem SyncRel.idle_waited {s : SyncState} (h : SyncRel id f w (waited s)) : w.pending = [] := by
  cases s with
  | Clean => cases h with | clean hi _ => exact hi
  | Dirty => cases h with | dirty hi => exact hi
  | Pending c => cases h with | clean hi _ => exact hi

/--
`wait_for_pending` on the model blob (buffer/mod.rs:69-76). A crash adds no crash content. An
error returns the state unchanged, with nothing pending. Ok leaves nothing pending, a state
that is not `Pending`, the same visible bytes and no new crash content. It never panics.
-/
theorem wp_waitPending {s : SyncState} {lent : List (SyncState → M Unit)} (hh : Held id f nm w)
    (hrel : SyncRel id f w s)
    (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn id nm (Cuts f)) w' → Q.crash w')
    (herr : ∀ e w', w'.pending = [] → Held id f nm w' → SyncRel id f w' s → Q.ok (.Err e, s) w')
    (hok : ∀ w' f', Held id f' nm w' → SyncRel id f' w' (waited s) → Settled f f' →
      Q.ok (.Ok (), waited s) w') :
    wp (waitPending s lent) Q w := by
  unfold waitPending
  rw [wp_onDrops]
  cases s with
  | Clean =>
    show wp (pure _) Q w
    rw [wp_pure]
    exact hok w f hh hrel (Settled.refl f)
  | Dirty =>
    show wp (pure _) Q w
    rw [wp_pure]
    exact hok w f hh hrel (Settled.refl f)
  | Pending c =>
    -- The completion never panics, so the cleanups lent to the wait never run.
    rw [wp_bind]
    refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
    rw [wp_withDrops, wp_onDrops]
    refine wp_completion hh hrel _ hcrash (fun e w' hi' hh' hrel' => ?_)
      (fun w' f' hi' hh' _ hl hd => ?_)
    · show wp _ Q w'
      rw [wp_pure]
      exact herr e w' hi' hh' hrel'
    · show wp _ Q w'
      rw [wp_pure]
      refine hok w' f' hh' (.clean hi' (by simp [hl])) ⟨?_, fun c hc => ?_⟩
      · rw [File.visible, hl, ← hd]; rfl
      · rw [(cuts_of_log_nil hl c).mp hc, hd]
        exact Cuts.visible f

/-- The wait of a state that the sync relation of the model blob describes does not panic, at
any `lent`. Premises: `Held` and `SyncRel` of the blob in state `s`. -/
theorem waitPending_noPanic {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held id f nm w) (hrel : SyncRel id f w s) : (waitPending s lent).result w ≠ .panic :=
  M.result_ne_panic (wp_waitPending hh hrel _ (fun _ _ => trivial) (fun _ _ _ _ _ => trivial)
    (fun _ _ _ _ _ => trivial))

theorem Torn.of_cuts {c : Bytes} (h : Cuts f c) (off : Nat) (bytes : Bytes) :
    Torn f off bytes c :=
  ⟨c, fun _ => false, 0, h, (writeMasked_none c off bytes).symm⟩

theorem Torn.settled {f' : File} (hs : Settled f f') {off : Nat} {bytes c : Bytes}
    (h : Torn f' off bytes c) : Torn f off bytes c := by
  obtain ⟨c1, keep, tail, h1, rfl⟩ := h
  exact ⟨c1, keep, tail, hs.2 c1 h1, rfl⟩

theorem Landed.settled {f' : File} (hs : Settled f f') {off : Nat} {bytes c : Bytes}
    (h : Landed f' off bytes c) : Landed f off bytes c := by
  obtain ⟨c1, h1, rfl⟩ := h
  exact ⟨c1, hs.2 c1 h1, rfl⟩

/-- The visible bytes of a file with one more logged write. -/
theorem visible_log_write (off : Nat) (bytes : Bytes) (sync : Bool) :
    File.visible { f with log := f.log ++ [.write off bytes sync] } =
      applyWrite f.visible off bytes := by
  simp only [File.visible, applyLog_append]
  rfl

/-! ## `write_at` on the model blob -/

/-- A call of a trait method that returns a future, awaited, then a continuation. -/
theorem wp_call_await {α β : Type} (X : M (Future α)) (k : α → M β) (Q : Post β) (w : World) :
    wp (X >>= fun fut => fut >>= k) Q w = wp (X >>= fun fut => Future.await fut) (Q.bind k) w := by
  rw [← wp_bind, bind_assoc]

/-- `wp_call_await` for an await that owes the cleanups `cs`: a run that is not dropped runs
none of them. -/
theorem wp_call_await_drops {α β : Type} (X : M (Future α)) (cs : List (M Unit)) (k : α → M β)
    (Q : Post β) (w : World) :
    wp (X >>= fun fut => M.withDrops cs fut >>= k) Q w =
      wp (X >>= fun fut => Future.await fut) (Q.bind k) w := by
  rw [← wp_call_await]
  exact wp_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) Q w

/-- The state a successful `write_at` leaves. -/
def written (o : commonware_runtime.WriteOptions) : SyncState :=
  if syncBit o then .Clean else .Dirty

/-! ## `sync` on the model blob -/

/-- A crash keeps every SYNC write whole, so a log of SYNC writes has one crash content. -/
theorem crashLog_pinned (cuts : Nat → Cut) (c : Bytes) (log : List Mutation)
    (h : ∀ m ∈ log, m.pinned = true) : crashLog cuts c log = applyLog c log := by
  induction log generalizing cuts c with
  | nil => rfl
  | cons m rest ih =>
    have hm : m.crash (cuts 0) c = m.apply c := by
      cases m with
      | write off bytes synced =>
        have : synced = true := h _ (List.mem_cons_self ..)
        subst this
        rfl
      | resize len => exact absurd (h _ (List.mem_cons_self ..)) (by simp [Mutation.pinned])
    rw [crashLog_cons, hm, ih _ _ fun m' hm' => h m' (List.mem_cons_of_mem _ hm')]
    rfl

/-- In a `Clean` state the only crash content is what a read sees. -/
theorem cuts_of_pinned {g : File} (h : ∀ m ∈ g.log, m.pinned = true) {c : Bytes}
    (hc : Cuts g c) : c = g.visible := by
  obtain ⟨cuts, rfl⟩ := hc
  exact crashLog_pinned cuts _ _ h

theorem SyncRel.cuts_clean (h : SyncRel id f w .Clean) {c : Bytes} (hc : Cuts f c) :
    c = f.visible := by
  cases h with
  | clean _ hpin => exact cuts_of_pinned hpin hc

/--
`SyncState::sync` on the model blob (buffer/mod.rs:117-125). A crash or an error adds no
crash content. Ok: the state is `Clean`, a read sees the same bytes, and those bytes are the
only crash content. It never panics.
-/
theorem wp_syncSt_nil {b : Blob} {s : SyncState}
    (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Cuts f)) w' → Q.crash w')
    (herr : ∀ e s' w', w'.pending = [] → w'.Fresh → CrashSafe (FileIn b.id nm (Cuts f)) w' →
      Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Held b.id f' nm w' → SyncRel b.id f' w' .Clean → f'.visible = f.visible →
      (∀ c, Cuts f' c → c = f.visible) → Q.ok (.Ok (), .Clean) w') :
    wp (syncSt s b) Q w := by
  unfold syncSt
  simp only [List.map_nil, M.unwinding_nil]
  rw [wp_onDrops, wp_bind]
  refine wp_waitPending hh hrel _ hcrash (fun e w' hi' hh' hrel' => ?_)
    (fun w1 f1 hh1 hrel1 hset => ?_)
  · rw [Post.bind_ok, wp_pure]
    exact herr e s w' hi' hh'.fresh ((hrel'.crashSafe_iff hh'.plain).mpr fun _ h => h)
  · have hi1 := hrel1.idle_waited
    have hsub : ∀ {w' : World}, CrashSafe (FileIn b.id nm (Cuts f1)) w' →
        CrashSafe (FileIn b.id nm (Cuts f)) w' :=
      fun h => CrashSafe.file_mono hset.2 h
    have hclean : waited s = .Clean → wp (pure (.Ok (), waited s)) Q w1 := by
      intro hw
      rw [wp_pure, hw]
      rw [hw] at hrel1
      exact hok w1 f1 hh1 hrel1 hset.1 fun c hc => (hrel1.cuts_clean hc).trans hset.1
    rw [Post.bind_ok]
    cases s with
    | Clean => exact hclean rfl
    | Pending c => exact hclean rfl
    | Dirty =>
      show wp (do
          let r ← M.withDrops [] (← commonware_runtime.Blob.sync b)
          match r with
          | .Err e => pure (.Err e, SyncState.Dirty)
          | .Ok _ => pure (.Ok (), SyncState.Clean)) Q w1
      rw [wp_bind_withDrops]
      rw [wp_call_await]
      refine wp_blob_sync hi1 hh1 _ (fun w' h => hcrash w' (hsub h)) (fun e w' hi' hf' h => ?_)
        (fun w2 hi2 hh2 => ?_)
      · rw [Post.bind_ok, wp_pure]
        exact herr e _ w' hi' hf' (hsub h)
      · rw [Post.bind_ok, wp_pure]
        have hs := settle_all f1
        refine hok w2 _ hh2 (.clean hi2 (by rw [hs.1]; simp))
          (by rw [File.visible_settle, hset.1]) (fun c hc => ?_)
        rw [(cuts_of_log_nil hs.1 c).mp hc, hs.2, hset.1]

/-- `wp_syncSt_nil` at every `lent`: the run does not panic, so the lent ones never run. -/
theorem wp_syncSt {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Cuts f)) w' → Q.crash w')
    (herr : ∀ e s' w', w'.pending = [] → w'.Fresh → CrashSafe (FileIn b.id nm (Cuts f)) w' →
      Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Held b.id f' nm w' → SyncRel b.id f' w' .Clean → f'.visible = f.visible →
      (∀ c, Cuts f' c → c = f.visible) → Q.ok (.Ok (), .Clean) w') :
    wp (syncSt s b lent) Q w := by
  rw [(syncSt_unwLe s b lent).wp_eq (M.result_ne_panic (wp_syncSt_nil hh hrel _
    (fun _ _ => trivial) (fun _ _ _ _ _ _ => trivial) (fun _ _ _ _ _ _ => trivial)))]
  exact wp_syncSt_nil hh hrel Q hcrash herr hok

/-- `sync` of a state that the sync relation of the model blob describes does not panic. -/
theorem syncSt_noPanic {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) : (syncSt s b lent).result w ≠ .panic :=
  M.result_ne_panic (wp_syncSt hh hrel _ (fun _ _ => trivial) (fun _ _ _ _ _ _ => trivial)
    (fun _ _ _ _ _ _ => trivial))

/-! ## `start_sync` on the model blob -/

/-- The handle `start_sync` returns for the state it leaves. -/
def HandleOf (h : commonware_runtime.utils.handle.Handle Unit) : SyncState → Prop
  | .Clean => h = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩
  | .Dirty => False
  | .Pending c => h = ⟨c._0.fut⟩

/--
`SyncState::start_sync` on the model blob (buffer/mod.rs:128-140). It cannot crash and
changes no disk. `Clean` stays `Clean` with a handle that is ready with Ok. `Dirty` becomes
`Pending`: one sync is issued and not awaited. `Pending` returns another handle of the stored
completion. The handle of a `Pending` state runs that completion, so `wp_completion` says
what its await does.
-/
theorem wp_startSyncSt_nil {b : Blob} {s : SyncState}
    (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s)
    (Q : Post (commonware_runtime.utils.handle.Handle Unit × SyncState))
    (hok : ∀ w' h s', Held b.id f nm w' → SyncRel b.id f w' s' → HandleOf h s' →
      (s = .Clean → s' = .Clean) → Q.ok (h, s') w') :
    wp (startSyncSt s b) Q w := by
  cases hrel with
  | clean hi hpin =>
    show wp (pure _) Q w
    rw [wp_pure]
    exact hok w _ _ hh (.clean hi hpin) rfl fun _ => rfl
  | busy t hb hn =>
    show wp (pure _) Q w
    rw [wp_pure]
    exact hok w _ _ hh (.busy t hb hn) rfl (by simp)
  | done t r hi hr hne hlog =>
    show wp (pure _) Q w
    rw [wp_pure]
    exact hok w _ _ hh (.done t r hi hr hne hlog) rfl (by simp)
  | dirty hi =>
    unfold startSyncSt
    simp only [List.map_nil, M.unwinding_nil]
    show wp (do
        let h ← M.withDrops [] (← commonware_runtime.Blob.start_sync b)
        pure (⟨commonware_runtime.utils.handle.Handle.await h⟩,
          SyncState.Pending (completionOfHandle h))) Q w
    rw [wp_bind_withDrops]
    rw [wp_call_await, blob_start_sync_await, wp_bind]
    show wp (M.lift (.op (.issue (.sync b.id)) .ret)) _ w
    rw [wp_op, World.exec_issue_idle hi (.sync b.id)]
    simp only [Post.bind_ok, wp_pure]
    have hmark : w.disk.mark (.sync b.id) = f.base + f.log.length := by
      simp [Disk.mark, hh.plain.file]
    refine hok _ _ (.Pending (completionOf w.next)) ⟨?_, hh.wf, hh.plain⟩ ?_ rfl (by simp)
    · refine ⟨fun x hx => Nat.lt_succ_of_lt (hh.fresh.done x hx), fun p hp => ?_⟩
      simp only [List.mem_singleton] at hp
      subst hp
      exact Nat.lt_succ_self _
    · exact .busy w.next (by rw [hmark]) (hh.fresh.reply?_none (Nat.le_refl _))

/-- `wp_startSyncSt_nil` at every `lent`: the run does not panic, so the lent ones never
run. -/
theorem wp_startSyncSt {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s)
    (Q : Post (commonware_runtime.utils.handle.Handle Unit × SyncState))
    (hok : ∀ w' h s', Held b.id f nm w' → SyncRel b.id f w' s' → HandleOf h s' →
      (s = .Clean → s' = .Clean) → Q.ok (h, s') w') :
    wp (startSyncSt s b lent) Q w := by
  rw [(startSyncSt_unwLe s b lent).wp_eq (M.result_ne_panic (wp_startSyncSt_nil hh hrel _
    (fun _ _ _ _ _ _ _ => trivial)))]
  exact wp_startSyncSt_nil hh hrel Q hok

/-- `start_sync` of a state that the sync relation of the model blob describes does not
panic. -/
theorem startSyncSt_noPanic {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) :
    (startSyncSt s b lent).result w ≠ .panic :=
  M.result_ne_panic (wp_startSyncSt hh hrel _ (fun _ _ _ _ _ _ _ => trivial))

/-- `start_sync` on the model blob does not panic, from every state and in every world: it
issues at most one sync and returns a handle. No hypotheses. -/
theorem startSyncSt_noPanic_any (s : SyncState) (b : Blob) (w : World) :
    (startSyncSt s b).result w ≠ .panic := by
  refine M.result_ne_panic ?_
  cases s with
  | Clean =>
    simp only [startSyncSt]
    rw [wp_onDrops, wp_pure]
    trivial
  | Pending c =>
    simp only [startSyncSt]
    rw [wp_onDrops, wp_pure]
    trivial
  | Dirty =>
    simp only [startSyncSt, List.map_nil, M.unwinding_nil]
    rw [wp_onDrops, wp_call_await_drops, blob_start_sync_await, wp_bind]
    unfold M.issue
    rw [wp_op]
    cases w.exec (.issue (.sync b.id)) with
    | next t w₁ =>
      dsimp only
      simp only [Post.bind_ok, wp_pure]
      trivial
    | crash w₁ => trivial
    | hang => trivial

/-! ## `resize` on the model blob -/

/-- `c` is a crash content of `f` cut or extended with zeros to some length between the
lengths before and `len`: a resize is not atomic across a crash. -/
def Resized (f : File) (len : Nat) (c : Bytes) : Prop :=
  ∃ c1 r, Cuts f c1 ∧ c = applyResize c1 r ∧ min (min c1.size f.visible.size) len ≤ r ∧
    r ≤ max (max c1.size f.visible.size) len

theorem Resized.of_cuts {c : Bytes} (h : Cuts f c) (len : Nat) : Resized f len c :=
  ⟨c, c.size, h, (applyResize_self c).symm, by omega, by omega⟩

theorem Resized.settled {f' : File} (hs : Settled f f') {len : Nat} {c : Bytes}
    (h : Resized f' len c) : Resized f len c := by
  obtain ⟨c1, r, h1, rfl, h2, h3⟩ := h
  exact ⟨c1, r, hs.2 c1 h1, rfl, by rw [← hs.1]; exact h2, by rw [← hs.1]; exact h3⟩

/-- The crash contents of a file with one more logged resize. -/
theorem cuts_log_resize (len : Nat) (c : Bytes)
    (h : Cuts { f with log := f.log ++ [.resize len] } c) :
    ∃ c1 r, Cuts f c1 ∧ c = applyResize c1 r ∧ min c1.size len ≤ r ∧ r ≤ max c1.size len := by
  obtain ⟨c1, hc1, hw⟩ := (crashContents_append _ _ _ _).mp h
  obtain ⟨r, h1, h2, rfl⟩ := (crashContents_resize _ _ _).mp hw
  exact ⟨c1, r, hc1, rfl, h1, h2⟩

theorem visible_log_resize (len : Nat) :
    File.visible { f with log := f.log ++ [.resize len] } = applyResize f.visible len := by
  simp only [File.visible, applyLog_append]
  rfl

/-- A crash with a resize in flight: the length stopped anywhere between. -/
theorem crashSafe_cut_resize (hi : w.pending = []) (hp : Plain w.disk id f nm) (len : Nat) :
    CrashSafe (FileIn id nm (Resized f len)) (w.cutAt (.resize id len)) := by
  intro d hd
  obtain ⟨choice, hcr⟩ := (crashStates_cutAt hi _ d).mp hd
  rcases Disk.interrupt_resize_cases hp.handle len choice with h | ⟨r, h, _, _, hlo, hhi⟩
  · rw [h] at hcr
    obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file hcr hp.file hp.name hp.settled hp.committed
    exact ⟨_, h2, rfl, Resized.of_cuts hc len⟩
  · rw [h] at hcr
    obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file
      (f := { f with log := f.log ++ [.resize r] }) hcr
      (Disk.logMuts_file hp.file _) hp.name hp.settled hp.committed
    obtain ⟨c1, r', hc1, rfl, h3, h4⟩ := cuts_log_resize r c hc
    simp only [hp.name, Option.isNone_some, Bool.false_eq_true, ite_false] at hlo
    exact ⟨_, h2, rfl, c1, r', hc1, rfl, by omega, by omega⟩

/--
One `Blob::resize` of the extracted class on the model blob, awaited in an idle world. A
crash or an error leaves the length anywhere between. Ok leaves an idle world in which the
resize is logged. It never panics.
-/
theorem wp_blob_resize {b : Blob} (hi : w.pending = []) (hh : Held b.id f nm w) (len : U64)
    (hr : len.toNat + dataOffset ≤ fileMax) (Q : Post (RRes Unit))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' → Q.crash w')
    (herr : ∀ e w', w'.pending = [] → w'.Fresh →
      CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' → Q.ok (.Err e) w')
    (hok : ∀ w', w'.pending = [] →
      Held b.id { f with log := f.log ++ [.resize len.toNat] } nm w' → Q.ok (.Ok ()) w') :
    wp (do let fut ← commonware_runtime.Blob.resize b len; Future.await fut) Q w := by
  rw [blob_resize, pure_bind]
  show wp (resizeFut b len) _ w
  rw [wp_resizeFut hi hh.fresh hh.handle_ne]
  split
  · exact hcrash _ (crashSafe_cut_resize hi hh.plain _)
  · intro r hr'
    cases r with
    | Ok u =>
      refine hok _ hi ⟨hh.fresh.after _, diskStable_wellFormed _ _ _ _ _ _ hh.wf, ?_⟩
      have hd : (w.completion (.resize b.id len.toNat)).2.1 =
          w.disk.logMuts b.id [.resize len.toNat] := by
        unfold World.completion at hr' ⊢
        cases hfate : World.fateOf (w.tape w.pos) with
        | none => exact Disk.complete_resize_plain hh.plain.handle _ hr _ _ _
        | some c =>
          rw [hfate] at hr'
          simp [Disk.complete, Disk.completeResize, hh.plain.handle, Nat.not_lt.mpr hr] at hr'
      rw [World.after_disk, hd]
      exact hh.plain.logMuts _
    | Err e =>
      exact herr _ _ hi (hh.fresh.after _) (CrashSafe.after_of_cut hi
        (completionWithin_of_wellFormed hh.wf _
          (by cases World.fateOf (w.tape w.pos) <;> rfl))
        (crashSafe_cut_resize hi hh.plain _))

/--
`SyncState::resize` on the model blob (buffer/mod.rs:109-114). Wherever it stops, the length
of a crash content of before moved somewhere between. Ok: a read sees the new length, the
state is `Dirty`, and a crash may still leave any length between. It never panics.
-/
theorem wp_resizeSt_nil {b : Blob} {s : SyncState}
    (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (len : U64) (hr : len.toNat + dataOffset ≤ fileMax)
    (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' → Q.crash w')
    (herr : ∀ e s' w', w'.pending = [] → w'.Fresh →
      CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' → Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Held b.id f' nm w' → SyncRel b.id f' w' .Dirty →
      f'.visible = applyResize f.visible len.toNat →
      (∀ c, Cuts f' c → Resized f len.toNat c) → Q.ok (.Ok (), .Dirty) w') :
    wp (resizeSt s b len) Q w := by
  have hsub : ∀ {w' : World}, CrashSafe (FileIn b.id nm (Cuts f)) w' →
      CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' :=
    fun h => CrashSafe.file_mono (fun c hc => Resized.of_cuts hc _) h
  unfold resizeSt
  simp only [List.map_nil, M.unwinding_nil]
  rw [wp_onDrops, wp_bind]
  refine wp_waitPending hh hrel _ (fun w' h => hcrash w' (hsub h))
    (fun e w' hi' hh' hrel' => ?_) (fun w1 f1 hh1 hrel1 hset => ?_)
  · rw [Post.bind_ok, wp_pure]
    exact herr e s w' hi' hh'.fresh (hsub ((hrel'.crashSafe_iff hh'.plain).mpr fun _ h => h))
  · have hi1 := hrel1.idle_waited
    have hres : ∀ {w' : World}, CrashSafe (FileIn b.id nm (Resized f1 len.toNat)) w' →
        CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' :=
      fun h => CrashSafe.file_mono (fun c hc => hc.settled hset) h
    rw [Post.bind_ok]
    show wp (do
        let r ← M.withDrops [] (← commonware_runtime.Blob.resize b len)
        match r with
        | .Err e => pure (.Err e, waited s)
        | .Ok _ => pure (.Ok (), SyncState.Dirty)) Q w1
    rw [wp_bind_withDrops, wp_call_await]
    refine wp_blob_resize hi1 hh1 len hr _ (fun w' h => hcrash w' (hres h))
      (fun e w' hi' hf' h => ?_) (fun w2 hi2 hh2 => ?_)
    · rw [Post.bind_ok, wp_pure]
      exact herr e _ w' hi' hf' (hres h)
    · rw [Post.bind_ok, wp_pure]
      refine hok w2 _ hh2 (.dirty hi2) (by rw [visible_log_resize, hset.1]) (fun c hc => ?_)
      obtain ⟨c1, r, hc1, rfl, h1, h2⟩ := cuts_log_resize _ c hc
      exact Resized.settled hset ⟨c1, r, hc1, rfl, by omega, by omega⟩

/-- `wp_resizeSt_nil` at every `lent`: the run does not panic, so the lent ones never run. -/
theorem wp_resizeSt {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (len : U64) (hr : len.toNat + dataOffset ≤ fileMax)
    (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' → Q.crash w')
    (herr : ∀ e s' w', w'.pending = [] → w'.Fresh →
      CrashSafe (FileIn b.id nm (Resized f len.toNat)) w' → Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Held b.id f' nm w' → SyncRel b.id f' w' .Dirty →
      f'.visible = applyResize f.visible len.toNat →
      (∀ c, Cuts f' c → Resized f len.toNat c) → Q.ok (.Ok (), .Dirty) w') :
    wp (resizeSt s b len lent) Q w := by
  rw [(resizeSt_unwLe s b len lent).wp_eq (M.result_ne_panic (wp_resizeSt_nil hh hrel len hr _
    (fun _ _ => trivial) (fun _ _ _ _ _ _ => trivial) (fun _ _ _ _ _ _ => trivial)))]
  exact wp_resizeSt_nil hh hrel len hr Q hcrash herr hok

/-- `resize` of a state that the sync relation of the model blob describes, to a length the
model file can hold, does not panic. -/
theorem resizeSt_noPanic {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (len : U64)
    (hr : len.toNat + dataOffset ≤ fileMax) : (resizeSt s b len lent).result w ≠ .panic :=
  M.result_ne_panic (wp_resizeSt hh hrel len hr _ (fun _ _ => trivial)
    (fun _ _ _ _ _ _ => trivial) (fun _ _ _ _ _ _ => trivial))

end Commonware.Proofs.PagedSync
