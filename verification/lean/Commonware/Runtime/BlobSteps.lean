import Commonware.Core.ExecSteps
import Commonware.Core.ConcLaws
import Commonware.Runtime.BlobLaws

/-!
# Blob operations step by step

Each blob operation is an issue and a wait. This file turns the two interpreter steps of an
operation into its `wp`, and adds the disk facts a scenario needs.

```text
 w  --issue req-->  w1  --wait t-->  w2 with reply r
 -------------------------------------------------------   wp_write_at_of_exec and siblings
 wp (b.write_at off bytes sync) Q w = Q.ok r w2
```

- `wp_awaitUnit_of_exec`, `wp_awaitBytes_of_exec`: an await whose wait step is known.
- `wp_write_at_of_exec`, `wp_sync_of_exec`, `wp_read_at_of_exec`: a whole operation.
- `wp_poll_write_at_pending`: one poll of a write that stays pending.
- `read_unseen_inflight_write`: a read that overlaps a write in flight, with oracle answers
  under which no byte of that write is visible yet.
- `awaitUnit_eq_wait_bind`, `unitReply_unit`: the head form of a handle, for stepping an
  interleaving.
- `handle?_setFile_synced`, `handle?_logMuts_of_handle`, `find?_snoc_ne`: bookkeeping for the
  file after a sync or a write and for the stored replies.
-/

namespace Commonware.Runtime

open Commonware

variable {w w1 w2 : World}

/-! ## Awaits and whole operations -/

theorem wp_awaitUnit_of_exec {t : Nat} {r : Res Unit}
    (h : w.exec (.wait t) = .next (.unit r) w1) (hr : r ≠ .Err .invalidHandle)
    (Q : Post (Res Unit)) : wp (awaitUnit t) Q w = Q.ok r w1 := by
  simp only [awaitUnit, awaitReply, wp_bind, wp_wait_of_exec h, Post.bind_ok]
  cases r with
  | Ok u => simp [Reply.error?]
  | Err e => simp [Reply.error?, show e ≠ .invalidHandle from fun he => hr (he ▸ rfl)]

theorem wp_awaitBytes_of_exec {t : Nat} {r : Res Bytes}
    (h : w.exec (.wait t) = .next (.bytes r) w1) (hr : r ≠ .Err .invalidHandle)
    (Q : Post (Res Bytes)) : wp (awaitBytes t) Q w = Q.ok r w1 := by
  simp only [awaitBytes, awaitReply, wp_bind, wp_wait_of_exec h, Post.bind_ok]
  cases r with
  | Ok u => simp [Reply.error?]
  | Err e => simp [Reply.error?, show e ≠ .invalidHandle from fun he => hr (he ▸ rfl)]

/-- A write whose issue and wait steps are known. -/
theorem wp_write_at_of_exec {b : Blob} {off t : Nat} {bytes : Bytes} {sync : Bool}
    {r : Res Unit} (hi : w.exec (.issue (.write b.id off bytes sync)) = .next t w1)
    (hw : w1.exec (.wait t) = .next (.unit r) w2) (hr : r ≠ .Err .invalidHandle)
    (Q : Post (Res Unit)) : wp (b.write_at off bytes sync) Q w = Q.ok r w2 := by
  simp only [Blob.write_at, wp_bind, wp_issue_of_exec hi, Post.bind_ok,
    wp_awaitUnit_of_exec hw hr]

/-- A sync whose issue and wait steps are known. -/
theorem wp_sync_of_exec {b : Blob} {t : Nat} {r : Res Unit}
    (hi : w.exec (.issue (.sync b.id)) = .next t w1)
    (hw : w1.exec (.wait t) = .next (.unit r) w2) (hr : r ≠ .Err .invalidHandle)
    (Q : Post (Res Unit)) : wp b.sync Q w = Q.ok r w2 := by
  simp only [Blob.sync, wp_bind, wp_issue_of_exec hi, Post.bind_ok, wp_awaitUnit_of_exec hw hr]

/-- A read whose issue and wait steps are known. -/
theorem wp_read_at_of_exec {b : Blob} {off len t : Nat} {r : Res Bytes}
    (hi : w.exec (.issue (.read b.id off len)) = .next t w1)
    (hw : w1.exec (.wait t) = .next (.bytes r) w2) (hr : r ≠ .Err .invalidHandle)
    (Q : Post (Res Bytes)) : wp (b.read_at off len) Q w = Q.ok r w2 := by
  simp only [Blob.read_at, wp_bind, wp_issue_of_exec hi, Post.bind_ok,
    wp_awaitBytes_of_exec hw hr]

/--
One poll of a write whose request is issued, whose scheduling draw is 0 and that has no reply
at the poll: the poll returns `none` and the rest is the handle of the ticket. The request
stays pending in `w2`.
-/
theorem wp_poll_write_at_pending {b : Blob} {off t : Nat} {bytes : Bytes} {sync : Bool}
    (hi : w.exec (.issue (.write b.id off bytes sync)) = .next t w1)
    (hd : w1.draw.1 = 0) (hp : w1.draw.2.exec (.poll t) = .next none w2)
    (Q : Post (Option (Res Unit) × Future (Res Unit))) :
    wp (Future.poll (b.write_at off bytes sync)) Q w = Q.ok (none, awaitUnit t) w2 := by
  have hp' : w1.draw.2.exec (.poll t) =
      .next ((w1.draw.2.background (fun _ => true) w1.draw.2.pending.length).reply? t)
        (w1.draw.2.background (fun _ => true) w1.draw.2.pending.length) := rfl
  rw [hp] at hp'
  simp only [Exec.next.injEq] at hp'
  unfold Blob.write_at
  rw [wp_poll_issue_bind, hi]
  show wp (Future.poll (awaitUnit t)) Q w1 = _
  rw [wp_poll_awaitUnit_pending hp'.1.symm, ← hp'.2]
  simp only [hd, ↓reduceIte]

/-- What a handle does with the reply of its ticket: it checks the reply and its kind. -/
def unitReply (reply : Reply) : M (Res Unit) :=
  (if reply.error? = some .invalidHandle then M.unreachable else pure reply) >>= fun x =>
    match x with
    | .unit r => pure r
    | _ => M.unreachable

/-- The head form of a handle: a wait, then the check of the reply. -/
theorem awaitUnit_eq_wait_bind (t : Nat) : awaitUnit t = M.wait t >>= unitReply := by
  unfold awaitUnit awaitReply
  rw [bind_assoc]
  rfl

theorem unitReply_unit {r : Res Unit} (hr : r ≠ .Err .invalidHandle) :
    unitReply (.unit r) = pure r := by
  cases r with
  | Ok u => simp [unitReply, Reply.error?]
  | Err e => simp [unitReply, Reply.error?, show e ≠ .invalidHandle from fun he => hr (he ▸ rfl)]

/-! ## Disk facts -/

/--
A read that overlaps one write in flight on the same blob, with answers 1 and 2 of the
completion equal to 0: no byte of the write is visible to this read. It returns the range of
the visible bytes and consumes three answers (the order and the cut of the write).
-/
theorem read_unseen_inflight_write {d : Disk} {id off len woff mark : Nat} {wbytes : Bytes}
    {wsync : Bool} {f : File} {choice : Nat → Nat} (hf : d.handle? id = some f)
    (hlen : off + len ≤ f.visible.size) (hr : off + dataOffset + len ≤ fileMax)
    (hwb : wbytes.size ≠ 0) (hwr : woff + dataOffset + wbytes.size ≤ fileMax)
    (h1 : choice 1 = 0) (h2 : choice 2 = 0) :
    d.complete (.read id off len) mark none [.write id woff wbytes wsync] choice =
      (.bytes (.Ok (f.visible.extract off (off + len))), d, 3) := by
  have hov : ¬(u64Max < off + dataOffset + len ∨ bufMax < len) := by
    unfold u64Max bufMax
    unfold fileMax dataOffset at hr
    unfold dataOffset
    omega
  have hperm : permute (choice 0) [Mutation.write woff wbytes false] =
      [.write woff wbytes false] := by
    simp [permute, Nat.mod_one]
  have hms : [Request.write id woff wbytes wsync].filterMap (Request.mutationOn id) =
      [.write woff wbytes false] := by
    simp [Request.mutationOn, hwb, hwr]
  have hview : readView f id [.write id woff wbytes wsync] choice = (f.visible, 3) := by
    unfold readView
    simp only [hms, hperm, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte,
      List.length_singleton, crashLog_cons, crashLog_nil]
    simp [Mutation.crash, choiceCuts, Cut.ofNat, h1, h2, writeMasked_none]
  simp only [Disk.complete, Disk.completeRead, hf, hov, ↓reduceIte, hview, hlen]

/-- The file after a sync that covered its whole log is a handle of the same run. -/
theorem handle?_setFile_synced {d : Disk} {id : Nat} {f : File} (hf : d.handle? id = some f) :
    (d.setFile id { f with durable := f.visible, log := [], base := f.base + f.log.length
      }).handle? id =
      some { f with durable := f.visible, log := [], base := f.base + f.log.length } := by
  have ⟨hg, hl⟩ := Disk.handle?_some hf
  simp [Disk.handle?, Disk.files_setFile_self hg, hl]

/-- A handle of this run stays one when mutations are appended to the log of its file. -/
theorem handle?_logMuts_of_handle {d : Disk} {id : Nat} {f : File} {ms : List Mutation}
    (hf : d.handle? id = some f) :
    (d.logMuts id ms).handle? id = some { f with log := f.log ++ ms } := by
  have ⟨hg, hl⟩ := Disk.handle?_some hf
  simp [Disk.handle?, Disk.files_logMuts_self hg, hl]

/-- A stored reply list extended by another ticket still has no reply for this ticket. -/
theorem find?_snoc_ne {dn : List (Nat × Reply)} {t t' : Nat} {r : Reply}
    (h : (dn.find? fun x => x.1 == t) = none) (hne : t' ≠ t) :
    ((dn ++ [(t', r)]).find? fun x => x.1 == t) = none := by
  simp [List.find?_append, h, hne]

end Commonware.Runtime
