import Commonware.Proofs.MetadataRealCrash
import Commonware.Glue.SyncHandle

/-!
# The wait on the one pending ticket, and the states of a live handle

`start_sync` issues one sync request and returns without awaiting it. Until the store
awaits its ticket, that request is the only one pending.

```text
 pending = [t]  --wait t, answer d-->
     d = 1      crash at w.skip 1             the request is still in flight
     d = 0      reply and disk of Disk.complete with no injected failure
     d = c + 2  reply and disk of Disk.complete with injected failure c
                the world is afterWait w t, nothing is pending

 pending = [], reply of t stored  --wait t, answer d-->
     d = 1      crash at w.skip 1
     otherwise  the stored reply at w.skip 1
```

A live handle is in one of three states.

```text
 LiveIdle    nothing pending, both blobs show what the handle keeps, logs of SYNC writes
 LiveBusy    the handle keeps the completion of ticket t, the sync of t is the one pending
             request, and the blob of the copy at the cursor has the commit in its log
 LiveFailed  the same handle and blob, nothing pending, the reply of t is an error
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

/-! ## The wait on the one pending ticket -/

/-- The completion of the one pending request when its ticket is awaited. -/
def soleCompletion (w : World) (r : Request) (m : Nat) : Reply × Disk × Nat :=
  w.disk.complete r m (World.fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)

/-- The world after the wait on the one pending ticket. -/
def afterWait (w : World) (t : Nat) (r : Request) (m : Nat) : World :=
  { w with
    disk := (soleCompletion w r m).2.1
    pending := []
    done := w.done ++ [(t, (soleCompletion w r m).1)]
    pos := w.pos + 1 + (soleCompletion w r m).2.2
    trace := w.trace ++ [.done t r (soleCompletion w r m).1.isOk] }

@[simp] theorem afterWait_disk (w : World) (t : Nat) (r : Request) (m : Nat) :
    (afterWait w t r m).disk = (soleCompletion w r m).2.1 := rfl
@[simp] theorem afterWait_pending (w : World) (t : Nat) (r : Request) (m : Nat) :
    (afterWait w t r m).pending = [] := rfl
@[simp] theorem skip_disk (w : World) (n : Nat) : (w.skip n).disk = w.disk := rfl
@[simp] theorem skip_pending (w : World) (n : Nat) : (w.skip n).pending = w.pending := rfl
@[simp] theorem skip_reply (w : World) (n t : Nat) : (w.skip n).reply? t = w.reply? t := rfl

theorem Fresh.skip {w : World} (h : w.Fresh) (n : Nat) : (w.skip n).Fresh :=
  ⟨h.done, h.pending⟩

/-- The wait on the one pending ticket: one answer decides crash or completion. -/
theorem exec_wait_single {w : World} {t m : Nat} {r : Request} (hp : w.pending = [⟨t, r, m⟩])
    (hn : w.reply? t = none) :
    w.exec (.wait t) =
      if w.tape w.pos = 1 then .crash (w.skip 1)
      else .next (soleCompletion w r m).1 (afterWait w t r m) := by
  have hb : w.background (fun p => p.ticket != t) w.pending.length = w :=
    World.background_of_all_false _ (by simp [hp])
  simp only [World.exec, hb]
  have hd1 : w.draw.1 = w.tape w.pos := rfl
  have hp2 : w.draw.2.pending = [⟨t, r, m⟩] := hp
  have hn2 : w.draw.2.reply? t = none := hn
  by_cases hd : w.tape w.pos = 1
  · simp only [hd1, hd, ite_true]
    rfl
  · simp only [hd1, hd, ite_false]
    rw [World.completeTicket_single _ hp2]
    split
    · rename_i reply hreply
      rw [World.reply?_of_done (w := w.draw.2) rfl hn2] at hreply
      cases hreply
      simp [afterWait, soleCompletion, World.fateOf, World.draw, Nat.add_assoc]
    · rename_i hnone
      rw [World.reply?_of_done (w := w.draw.2) rfl hn2] at hnone
      cases hnone

/--
The await of the one pending ticket. One answer decides whether the process dies with the
request still in flight or the request completes with nothing else in flight, and `f`
continues on its reply.
-/
theorem wp_wait_single_bind {α : Type} {w : World} {t m : Nat} {r : Request}
    (hp : w.pending = [⟨t, r, m⟩]) (hn : w.reply? t = none) (f : Reply → M α) (Q : Post α) :
    wp (do let reply ← M.wait t; f reply) Q w =
      if w.tape w.pos = 1 then Q.crash (w.skip 1)
      else wp (f (soleCompletion w r m).1) Q (afterWait w t r m) := by
  rw [wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w = _
  rw [wp_op, exec_wait_single hp hn]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true]; rfl
  · simp only [hd, ite_false]; rfl

/-- The wait on a ticket whose reply is stored, with nothing pending: one answer is
consumed, and the process dies at it or the stored reply is returned. -/
theorem exec_wait_stored {w : World} {t : Nat} {x : Reply} (hp : w.pending = [])
    (hr : w.reply? t = some x) :
    w.exec (.wait t) = if w.tape w.pos = 1 then .crash (w.skip 1) else .next x (w.skip 1) := by
  have hb : w.background (fun p => p.ticket != t) w.pending.length = w :=
    World.background_of_all_false _ (by simp [hp])
  rw [World.exec_wait_done hr (by simp [hp]), hb]
  rfl

/-- The await of a ticket whose reply is stored, with nothing pending. -/
theorem wp_wait_stored_bind {α : Type} {w : World} {t : Nat} {x : Reply} (hp : w.pending = [])
    (hr : w.reply? t = some x) (f : Reply → M α) (Q : Post α) :
    wp (do let reply ← M.wait t; f reply) Q w =
      if w.tape w.pos = 1 then Q.crash (w.skip 1) else wp (f x) Q (w.skip 1) := by
  rw [wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w = _
  rw [wp_op, exec_wait_stored hp hr]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true]; rfl
  · simp only [hd, ite_false]; rfl

/-- The world after the wait is fresh. -/
theorem Fresh.afterWait {w : World} (hf : w.Fresh) {t m : Nat} {r : Request}
    (hp : w.pending = [⟨t, r, m⟩]) : (afterWait w t r m).Fresh := by
  refine ⟨?_, fun p hp' => by simp at hp'⟩
  intro x hx
  simp only [Real.afterWait, List.mem_append, List.mem_singleton] at hx
  rcases hx with hx | rfl
  · exact hf.done x hx
  · exact hf.pending ⟨t, r, m⟩ (by simp [hp])

/-- The reply of the awaited ticket is stored in the world after the wait. -/
theorem afterWait_reply {w : World} {t m : Nat} {r : Request} (hn : w.reply? t = none) :
    (afterWait w t r m).reply? t = some (soleCompletion w r m).1 :=
  World.reply?_of_done (w := w) rfl hn

/-! ## The completion of a sync through a held handle of a linked blob -/

/-- Without an injected failure the sync folds the log below its mark into the durable
bytes and replies Ok. -/
theorem soleCompletion_sync_ok {w : World} {id m : Nat} {f : File} {n : BlobName}
    (hf : w.disk.files[id]? = some f) (hl : f.lease = .held) (hn : f.name = some n)
    (h0 : w.tape w.pos = 0) :
    soleCompletion w (.sync id) m =
      (.unit (.Ok ()), w.disk.setFile id (f.settle (m - f.base)), 0) := by
  simp [soleCompletion, World.fateOf, h0, Disk.complete, Disk.completeSync, Disk.handle?, hf,
    hl, hn]

/-- With an injected failure the sync replies the error and leaves the disk as it is. -/
theorem soleCompletion_sync_err {w : World} {id m : Nat} {f : File}
    (hf : w.disk.files[id]? = some f) (hl : f.lease = .held) (h0 : w.tape w.pos ≠ 0) :
    soleCompletion w (.sync id) m =
      (.unit (.Err (.injected (w.tape w.pos - 2))), w.disk, 0) := by
  simp [soleCompletion, World.fateOf, h0, Disk.complete, Disk.completeSync, Disk.handle?, hf,
    hl]

/-! ## Crash states and a sync -/

/--
Replacing a linked settled file by one with the same name and version whose crash contents
are among those of the old file adds no crash state.
-/
theorem crashed_setFile_within {d d2 : Disk} {id : Nat} {f g : File} {n : BlobName}
    (hf : d.files[id]? = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (gn : g.name = some n) (gv : g.version = f.version)
    (gl : g.link = .settled) (gt : g.tentative = false)
    (hw : crashWithin g.durable g.log f.durable f.log) (hc : (d.setFile id g).crashed d2) :
    d.crashed d2 := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
  obtain ⟨c2, hc2⟩ := hw _ ⟨cuts id, rfl⟩
  refine ⟨fun i => if i = id then c2 else cuts i, pick, bare, parts, ?_⟩
  have hcl : ∀ k, (d.setFile id g).claimed k = d.claimed k :=
    fun k => claimed_setFile hf (gn.trans hn.symm) (gl.trans hl.symm) k
  have hext : ∀ a b : Disk, a.files = b.files → a.parts = b.parts → a = b := by
    intro a b h1 h2
    cases a
    cases b
    simp_all
  refine hext _ _ (List.ext_getElem? fun i => ?_) rfl
  rw [Disk.crash_getElem?, Disk.crash_getElem?]
  by_cases hi : i = id
  · subst hi
    rw [Disk.files_setFile_self hf, hf]
    simp only [Option.map_some, ite_true]
    rw [File.crash_resolve_settled _ _ _ g n gn gl gt,
      File.crash_resolve_settled _ _ _ f n hn hl ht, gv, hc2]
  · rw [Disk.files_setFile_of_ne hi]
    simp only [hcl, hi, ite_false]

/-- A sync that completes Ok adds no crash state: it folds a prefix of the log. -/
theorem crashed_settle {d d2 : Disk} {id : Nat} {f : File} {n : BlobName}
    (hf : d.files[id]? = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (k : Nat) (hc : (d.setFile id (f.settle k)).crashed d2) :
    d.crashed d2 :=
  crashed_setFile_within (g := f.settle k) hf hn hl ht hn rfl hl ht
    (crashWithin_settle f.durable f.log k) hc

/-- With one sync in flight the crash states are the crashes of the disk. -/
theorem crashStates_sync_pending {w : World} {t id m : Nat}
    (hp : w.pending = [⟨t, .sync id, m⟩]) (d : Disk) :
    crashStates w d ↔ w.disk.crashed d := by
  unfold crashStates inflight
  rw [hp]
  exact (crashStates_skip_sync id m [] w.disk d).trans (Disk.crashStates_nil _ _)

/-! ## The states of a live handle -/

/-- The completion a store keeps of the started sync with ticket `t` (storage.rs:589-591). -/
def completionOf (t : Nat) : Completion := ⟨(syncHandle t).fut⟩

/--
The log of a blob whose last commit no completed sync covers: writes with the SYNC option,
then the commit of the bytes `new` over what those writes show.
-/
def StartedLog (f : File) (new : Bytes) : Prop :=
  ∃ pin, AllPinned pin ∧ f.log = pin ++ commitLog (applyLog f.durable pin) new

/--
File `f` of disk `d` is the blob of copy `i` with bytes `b` after a commit that no completed
sync covers: open, linked under its name, alone under it, showing `b`.

```text
 durable | SYNC writes ... | write 0 new | resize new.size (when the copy shrinks) |
         <------------------------- log --------------------------------------->
```
-/
structure StartedCopy (d : Disk) (part : String) (i : Nat) (wr : Wrap) (b : Bytes) (f : File) :
    Prop where
  file : d.files[wr.blob.id]? = some f
  name : f.name = some ⟨part, nameOf i⟩
  link : f.link = .settled
  tentative : f.tentative = false
  held : f.lease = .held
  alone : ∀ j g, j ≠ wr.blob.id → d.files[j]? = some g →
    g.name ≠ some ⟨part, nameOf i⟩ ∧ g.link ≠ .unsettled ⟨part, nameOf i⟩
  bytes : f.visible = b
  log : StartedLog f b

/--
What the busy and the failed state share. The handle keeps the completion of ticket `t`.
File `f` is the blob of the copy at the cursor, with the commit in its log. The other blob
is as an idle handle sees it. The buffers of the copies are valid and show the bytes of the
blobs.
-/
structure Started (s : Store) (w : World) (t : Nat) (f : File) : Prop where
  valid : Valid w s._0
  fresh : w.Fresh
  stored : s._0.state.pending = some (completionOf t)
  mine : StartedCopy w.disk s._0.partition (cur s._0) (copy s._0 (cur s._0))
    (copiesOf w s._0 (cur s._0)) f
  other : ∃ g, HoldsCopy w.disk s._0.partition (tgt s._0) (copy s._0 (tgt s._0))
    (copiesOf w s._0 (tgt s._0)) g
  shows : BufShows w s._0 [] (copiesOf w s._0)

/-- The started sync is in flight: its request is the one pending request, its mark covers
the whole log of the blob, and its ticket has no reply. -/
structure BusyAt (s : Store) (w : World) (t : Nat) (f : File) : Prop where
  started : Started s w t f
  inflight : w.pending = [⟨t, .sync (copy s._0 (cur s._0)).blob.id, f.base + f.log.length⟩]
  unanswered : w.reply? t = none

/-- The started sync failed: nothing is pending and the reply of its ticket is the error. -/
structure FailedAt (s : Store) (w : World) (t : Nat) (f : File) (e : Error) : Prop where
  started : Started s w t f
  idle : w.pending = []
  reply : w.reply? t = some (.unit (.Err e))
  typed : e ≠ .invalidHandle

/-- The handle holds a started sync that is in flight. -/
def LiveBusy (s : Store) (w : World) : Prop := ∃ t f, BusyAt s w t f

/-- The handle holds a started sync that failed. The handle has not observed it or keeps it
after observing it (storage.rs:353). -/
def LiveFailed (s : Store) (w : World) : Prop := ∃ t f e, FailedAt s w t f e

/-- The handle is usable in this world. -/
def Live (s : Store) (w : World) : Prop := LiveIdle s w ∨ LiveBusy s w ∨ LiveFailed s w

/-- A live handle is well formed. -/
theorem Live.valid {s : Store} {w : World} (h : Live s w) : Valid w s._0 := by
  rcases h with h | ⟨t, f, h⟩ | ⟨t, f, e, h⟩
  · exact h.valid
  · exact h.started.valid
  · exact h.started.valid

/-- The buffers of the copies of a live handle are valid and show the bytes of the world. -/
theorem Live.shows {s : Store} {w : World} (h : Live s w) :
    BufShows w s._0 [] (copiesOf w s._0) := by
  rcases h with h | ⟨t, f, h⟩ | ⟨t, f, e, h⟩
  · exact h.shows
  · exact h.started.shows
  · exact h.started.shows

theorem StartedCopy.named {d : Disk} {part : String} {i : Nat} {wr : Wrap} {b : Bytes}
    {f : File} (h : StartedCopy d part i wr b f) : Named d part i wr.blob.id f :=
  ⟨h.file, h.name, h.link, h.tentative, h.alone⟩

/-- A copy in place with a log of SYNC writes, the last of all of `b`, held, showing `b`. -/
theorem HoldsCopy.of_named {d : Disk} {part : String} {i : Nat} {wr : Wrap} {b : Bytes} {f : File}
    (h : Named d part i wr.blob.id f) (hl : f.lease = .held) (hb : f.visible = b)
    (hp : AllPinned f.log) (hz : f.log = [] ∨ ∃ pre, f.log = pre ++ [.write 0 b true]) :
    HoldsCopy d part i wr b f :=
  ⟨h.file, h.name, h.link, h.tentative, hl, h.alone, hb, hp, hz⟩

end Commonware.Proofs.Metadata.Real
