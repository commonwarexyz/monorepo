import Commonware.Glue.OpLaws
import Commonware.Runtime.FrameLaws
import Commonware.Runtime.SyncFileLaws
import Commonware.Runtime.WorldCrashLaws
import Commonware.Core.TicketsOk

/-!
# Blob operations while requests on other blobs are pending

`Glue/OpLaws.lean` gives the rule of each model operation on an idle world. This file is for
worlds in which other requests are pending, all of them blob requests on other handles.

```text
 w: pending = others          others complete or stay, as the oracle says, at the issue
    issue req  ----------->   and at the wait. None of them touches blob id.
    wait t     ----------->   answer 1: the process dies, req and the remaining others in flight
                              else   : req completes on the object of blob id as it was in w
```

The reply and the new object of blob `id` are those of `Disk.complete` on the disk of `w` with
nothing in flight, for the fate and the answers the oracle picks: the idle result.
-/

namespace Commonware.Runtime

variable {d1 d2 : Disk} {req : Request} {id : Nat}

/-- Two outcomes with the same reply, the same answer count and the same object behind `id`. -/
def SameAt (id : Nat) (x y : Reply × Disk × Nat) : Prop :=
  x.1 = y.1 ∧ x.2.2 = y.2.2 ∧ x.2.1.files[id]? = y.2.1.files[id]?

private theorem sameAt_ite {c : Prop} [Decidable c] {a a' b b' : Reply × Disk × Nat}
    (h : c → SameAt id a b) (h' : ¬ c → SameAt id a' b') :
    SameAt id (if c then a else a') (if c then b else b') := by
  split
  · exact h (by assumption)
  · exact h' (by assumption)

private theorem sameAt_mk {r : Reply} {n : Nat} {D1 D2 : Disk} (h : D1.files[id]? = D2.files[id]?) :
    SameAt id (r, D1, n) (r, D2, n) := ⟨rfl, rfl, h⟩

private theorem files_ite {c : Prop} [Decidable c] {A A' B B' : Disk}
    (h : A.files[id]? = B.files[id]?) (h' : A'.files[id]? = B'.files[id]?) :
    (if c then A else A').files[id]? = (if c then B else B').files[id]? := by
  split
  · exact h
  · exact h'

private theorem files_logMuts {f : File} (h1 : d1.files[id]? = some f) (h2 : d2.files[id]? = some f)
    (ms : List Mutation) : (d1.logMuts id ms).files[id]? = (d2.logMuts id ms).files[id]? := by
  rw [Disk.files_logMuts_self h1, Disk.files_logMuts_self h2]

private theorem files_setFile {f : File} (h1 : d1.files[id]? = some f) (h2 : d2.files[id]? = some f)
    (g : File) : (d1.setFile id g).files[id]? = (d2.setFile id g).files[id]? := by
  rw [Disk.files_setFile_self h1, Disk.files_setFile_self h2]

/--
The completion of a write, resize, sync or close reads and changes the object behind its
handle only: on two disks with the same object there it gives the same reply, consumes the same
answers and leaves the same object.
-/
theorem Disk.complete_agree (hb : req.blob? = some id) (hread : ∀ i off len, req ≠ .read i off len)
    (h : d1.files[id]? = d2.files[id]?) (mark : Nat) (fate : Option Nat)
    (in1 in2 : List Request) (choice : Nat → Nat) :
    SameAt id (d1.complete req mark fate in1 choice) (d2.complete req mark fate in2 choice) := by
  have hh : d1.handle? id = d2.handle? id := by simp only [Disk.handle?, h]
  cases req with
  | read i off len => exact absurd rfl (hread i off len)
  | «open» p n vlo vhi => cases hb
  | remove p n => cases hb
  | scan p => cases hb
  | close i =>
    cases hb
    simp only [Disk.complete, Disk.completeClose, h]
    cases hf : d2.files[id]? with
    | none => exact sameAt_mk h
    | some f =>
      simp only
      exact sameAt_ite (fun _ => sameAt_mk (files_setFile (h.trans hf) hf _))
        (fun _ => sameAt_mk h)
  | sync i =>
    cases hb
    simp only [Disk.complete, Disk.completeSync, hh]
    cases hf : d2.handle? id with
    | none => exact sameAt_mk h
    | some f =>
      have hf2 := (Disk.handle?_some hf).1
      have hf1 := h.trans hf2
      cases fate with
      | some c => exact sameAt_mk h
      | none =>
        simp only
        exact sameAt_ite
          (fun _ => sameAt_ite (fun _ => sameAt_mk (files_setFile hf1 hf2 _))
            (fun _ => sameAt_mk h))
          (fun _ => sameAt_mk (files_setFile hf1 hf2 _))
  | resize i len =>
    cases hb
    simp only [Disk.complete, Disk.completeResize, hh]
    cases hf : d2.handle? id with
    | none => exact sameAt_mk h
    | some f =>
      have hf2 := (Disk.handle?_some hf).1
      have hf1 := h.trans hf2
      cases fate with
      | some c => exact sameAt_mk (files_ite (files_logMuts hf1 hf2 _) h)
      | none =>
        exact sameAt_ite (fun _ => sameAt_mk h) (fun _ => sameAt_mk (files_logMuts hf1 hf2 _))
  | write i off bytes sync =>
    cases hb
    simp only [Disk.complete, Disk.completeWrite, hh]
    cases hf : d2.handle? id with
    | none => exact sameAt_mk h
    | some f =>
      have hf2 := (Disk.handle?_some hf).1
      have hf1 := h.trans hf2
      cases fate with
      | some c =>
        simp only
        refine sameAt_ite (fun _ => sameAt_mk h)
          (fun _ => sameAt_ite (fun _ => sameAt_mk h)
            (fun _ => sameAt_mk (files_logMuts hf1 hf2 _)))
      | none =>
        simp only
        refine sameAt_ite (fun _ => sameAt_ite (fun _ => sameAt_mk h)
            (fun _ => sameAt_ite (fun _ => sameAt_mk h) (fun _ => sameAt_mk h)))
          (fun _ => sameAt_ite (fun _ => sameAt_mk h) (fun _ => sameAt_ite
            (fun _ => sameAt_ite (fun _ => sameAt_mk (files_logMuts hf1 hf2 _))
              (fun _ => sameAt_mk (files_logMuts hf1 hf2 _)))
            (fun _ => sameAt_mk (files_logMuts hf1 hf2 _))))

end Commonware.Runtime

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World} {id t m : Nat} {f : File} {req : Request}

/-! ## The invariants of the two phases -/

/-- Blob `id` holds the object `f` and every pending request is on another blob. -/
structure Apart (id : Nat) (f : File) (w : World) : Prop where
  file : w.disk.files[id]? = some f
  others : ∀ p ∈ w.pending, ∃ j, p.req.blob? = some j ∧ j ≠ id

/--
The request of ticket `t` on blob `id` is in flight, the blob still holds the object `f`, and
every other pending request is on another blob.
-/
structure Mine (t : Nat) (req : Request) (m id : Nat) (f : File) (w : World) : Prop where
  file : w.disk.files[id]? = some f
  mine : (⟨t, req, m⟩ : Pending) ∈ w.pending
  others : ∀ p ∈ w.pending, p.ticket ≠ t → ∃ j, p.req.blob? = some j ∧ j ≠ id
  tickets : w.TicketsOk

theorem Apart.completeAt (h : Apart id f w) (i : Nat) (fate : Option Nat) :
    Apart id f (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    obtain ⟨j, hj, hne⟩ := h.others p (List.mem_of_getElem? hp)
    refine ⟨?_, fun q hq => h.others q (List.mem_of_mem_eraseIdx (hpend ▸ hq))⟩
    rw [hd, w.disk.complete_other_handle p.mark fate _ _ hj (Ne.symm hne)]
    exact h.file

theorem Apart.background (h : Apart id f w) (allow : Pending → Bool) (budget : Nat) :
    Apart id f (w.background allow budget) :=
  background_preserves (Apart id f) (fun _ _ hd hp hv => ⟨hd ▸ hv.file, hp ▸ hv.others⟩)
    (fun _ i fate hv => hv.completeAt i fate) allow budget w h

private theorem same_of_ticket {l : List Pending} (hn : (l.map (·.ticket)).Nodup) {p q : Pending}
    (hp : p ∈ l) (hq : q ∈ l) (ht : p.ticket = q.ticket) : p = q := by
  induction l with
  | nil => cases hp
  | cons a rest ih =>
    rw [List.map_cons, List.nodup_cons] at hn
    rcases List.mem_cons.mp hp with rfl | hp' <;> rcases List.mem_cons.mp hq with rfl | hq'
    · rfl
    · exact absurd (ht ▸ List.mem_map_of_mem (f := (·.ticket)) hq') hn.1
    · exact absurd (ht ▸ List.mem_map_of_mem (f := (·.ticket)) hp') hn.1
    · exact ih hn.2 hp' hq'

/-- Completing another pending request keeps the phase invariant. -/
theorem Mine.completeAt (h : Mine t req m id f w) {i : Nat} {p : Pending}
    (hp : w.pending[i]? = some p) (hpt : p.ticket ≠ t) (fate : Option Nat) :
    Mine t req m id f (w.completeAt i fate) := by
  obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
  obtain ⟨j, hj, hne⟩ := h.others p (List.mem_of_getElem? hp) hpt
  refine ⟨?_, ?_, fun q hq => h.others q (List.mem_of_mem_eraseIdx (hpend ▸ hq)),
    h.tickets.completeAt i fate⟩
  · rw [hd, w.disk.complete_other_handle p.mark fate _ _ hj (Ne.symm hne)]
    exact h.file
  · rw [hpend]
    obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp h.mine
    refine List.mem_eraseIdx_iff_getElem?.mpr ⟨k, fun hki => hpt ?_, hk⟩
    rw [hki, hp] at hk
    cases hk
    rfl

theorem Mine.draw (h : Mine t req m id f w) : Mine t req m id f w.draw.2 :=
  ⟨h.file, h.mine, h.others, h.tickets.draw⟩

/-- The background pass of a wait on `t` completes other requests only. -/
theorem Mine.background (h : Mine t req m id f w) (budget : Nat) :
    Mine t req m id f (w.background (fun p => p.ticket != t) budget) := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold World.background
    simp only
    split
    · exact h
    · rename_i hne
      split
      · exact h.draw
      · have hlen : 0 < (w.eligible fun p => p.ticket != t).length := by
          cases hl : w.eligible fun p => p.ticket != t with
          | nil => simp [hl] at hne
          | cons a rest => simp
        have hk := Nat.mod_lt (w.draw.1 - 1) hlen
        have hmem : (w.eligible fun p => p.ticket != t).getD
            ((w.draw.1 - 1) % (w.eligible fun p => p.ticket != t).length) 0 ∈
            w.eligible fun p => p.ticket != t := by
          rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hk]
          exact List.getElem_mem hk
        generalize (w.eligible fun p => p.ticket != t).getD
          ((w.draw.1 - 1) % (w.eligible fun p => p.ticket != t).length) 0 = idx at hmem ⊢
        obtain ⟨-, hel⟩ := List.mem_filter.mp hmem
        cases hp : w.pending[idx]? with
        | none => simp [hp] at hel
        | some p =>
          have hpt : p.ticket ≠ t := by simpa [hp] using hel
          exact ih (Mine.completeAt (w := w.draw.2.draw.2) h.draw.draw hp hpt _)

end Commonware.Glue


namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World} {id : Nat} {f : File} {req : Request}

/-! ## One issue and its wait -/

private theorem mark_agree {d1 d2 : Disk} (hb : req.blob? = some id)
    (h : d1.files[id]? = d2.files[id]?) : d1.mark req = d2.mark req := by
  cases req <;> first | rfl | (cases hb; simp only [Disk.mark, h])

private theorem drains_blob (hb : req.blob? = some id) (d : Disk) (other : Request) :
    d.drains req other = false := by
  cases req <;> first | rfl | cases hb

/--
A write, resize or sync that is issued and awaited while requests on other blobs are
pending. The process dies at the wait with the request in flight, or the request completes
with the reply and the object of the idle completion on the disk of `w`.
-/
theorem exec_issue_wait_busy (hb : req.blob? = some id)
    (hread : ∀ i off len, req ≠ .read i off len) (hr : req.instant = false) (h : Apart id f w)
    (ht : w.TicketsOk) :
    ∃ t w1, w.exec (.issue req) = .next t w1 ∧
      ((∃ wc, w1.exec (.wait t) = .crash wc ∧ Mine t req (w.disk.mark req) id f wc) ∨
        ∃ fate choice w2,
          w1.exec (.wait t) =
            .next (w.disk.complete req (w.disk.mark req) fate [] choice).1 w2 ∧
          w2.disk.files[id]? =
            (w.disk.complete req (w.disk.mark req) fate [] choice).2.1.files[id]? ∧
          (∀ p ∈ w2.pending, ∃ j, p.req.blob? = some j ∧ j ≠ id) ∧ w2.TicketsOk) := by
  have hbA := h.background (fun _ => true) w.pending.length
  have hbT := ht.background (fun _ => true) w.pending.length
  have hx1 : w.exec (.issue req) = .next (w.background (fun _ => true) w.pending.length).next
      { w.background (fun _ => true) w.pending.length with
        pending := (w.background (fun _ => true) w.pending.length).pending ++
          [⟨(w.background (fun _ => true) w.pending.length).next, req,
            (w.background (fun _ => true) w.pending.length).disk.mark req⟩]
        next := (w.background (fun _ => true) w.pending.length).next + 1
        trace := (w.background (fun _ => true) w.pending.length).trace ++
          [.issued (w.background (fun _ => true) w.pending.length).next req] } := by
    rw [exec_issue_eq, hr]
    rfl
  have hmark := mark_agree (req := req) hb (hbA.file.trans h.file.symm)
  have hT1 := hbT.issue req ((w.background (fun _ => true) w.pending.length).disk.mark req)
  generalize w.background (fun _ => true) w.pending.length = wb at hbA hbT hx1 hmark hT1
  generalize hw1 : ({ wb with
    pending := wb.pending ++ [⟨wb.next, req, wb.disk.mark req⟩]
    next := wb.next + 1
    trace := wb.trace ++ [.issued wb.next req] } : World) = w1 at hx1 hT1
  have hm1 : Mine wb.next req (w.disk.mark req) id f w1 := by
    subst hw1
    refine ⟨hbA.file, ?_, fun p hp hpt => ?_, hT1⟩
    · rw [← hmark]
      exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
    · rcases List.mem_append.mp hp with hp | hp
      · exact hbA.others p hp
      · rw [List.mem_singleton.mp hp] at hpt
        exact absurd rfl hpt
  refine ⟨wb.next, w1, hx1, ?_⟩
  have hm2 := (hm1.background w1.pending.length).draw
  have hx : w1.exec (.wait wb.next) =
      if (w1.background (fun p => p.ticket != wb.next) w1.pending.length).draw.1 = 1 then
        .crash (w1.background (fun p => p.ticket != wb.next) w1.pending.length).draw.2
      else
        match ((w1.background (fun p => p.ticket != wb.next)
            w1.pending.length).draw.2.completeTicket wb.next
            (if (w1.background (fun p => p.ticket != wb.next) w1.pending.length).draw.1 = 0
              then none
              else some ((w1.background (fun p => p.ticket != wb.next)
                w1.pending.length).draw.1 - 2))).reply? wb.next with
        | some reply => .next reply
            ((w1.background (fun p => p.ticket != wb.next)
              w1.pending.length).draw.2.completeTicket wb.next
              (if (w1.background (fun p => p.ticket != wb.next) w1.pending.length).draw.1 = 0
                then none
                else some ((w1.background (fun p => p.ticket != wb.next)
                  w1.pending.length).draw.1 - 2)))
        | none => .hang := rfl
  generalize (w1.background (fun p => p.ticket != wb.next) w1.pending.length).draw = dw
    at hm2 hx
  by_cases hd : dw.1 = 1
  · exact .inl ⟨dw.2, by rw [hx]; simp only [hd, ↓reduceIte], hm2⟩
  · right
    generalize (if dw.1 = 0 then none else some (dw.1 - 2)) = fate at hx
    have hfind : dw.2.pending.find? (·.ticket == wb.next) =
        some ⟨wb.next, req, w.disk.mark req⟩ := by
      cases hfd : dw.2.pending.find? (·.ticket == wb.next) with
      | none => exact absurd (List.find?_eq_none.mp hfd _ hm2.mine) (by simp)
      | some q =>
        have hqt : q.ticket = wb.next := by simpa using List.find?_some hfd
        rw [same_of_ticket hm2.tickets.nodup (List.mem_of_find?_eq_some hfd) hm2.mine hqt]
    obtain ⟨i, hi⟩ : ∃ i, dw.2.pending.findIdx? (·.ticket == wb.next) = some i := by
      cases hfi : dw.2.pending.findIdx? (·.ticket == wb.next) with
      | some i => exact ⟨i, rfl⟩
      | none => exact absurd (List.findIdx?_eq_none_iff.mp hfi _ hm2.mine) (by simp)
    have hpi : dw.2.pending[i]? = some ⟨wb.next, req, w.disk.mark req⟩ := by
      obtain ⟨hlt, hq, -⟩ := List.findIdx?_eq_some_iff_getElem.mp hi
      have hqt : dw.2.pending[i].ticket = wb.next := by simpa using hq
      rw [List.getElem?_eq_getElem hlt,
        same_of_ticket hm2.tickets.nodup (List.getElem_mem hlt) hm2.mine hqt]
    have hct : dw.2.completeTicket wb.next fate = dw.2.completeAt i fate :=
      World.completeTicket_of_no_drain fate hfind (fun q _ => by simp [drains_blob hb]) hi
    have hsame := Disk.complete_agree hb hread (hm2.file.trans h.file.symm) (w.disk.mark req)
      fate ((dw.2.pending.eraseIdx i).map (·.req)) [] (fun j => dw.2.peek j)
    obtain ⟨hdisk, hpend⟩ := World.completeAt_disk dw.2 i fate _ hpi
    have hreply : (dw.2.completeAt i fate).reply? wb.next =
        some (dw.2.disk.complete req (w.disk.mark req) fate
          ((dw.2.pending.eraseIdx i).map (·.req)) (fun j => dw.2.peek j)).1 := by
      have hnone := hm2.tickets.apart _ hm2.mine
      unfold World.reply? at hnone ⊢
      rw [Option.map_eq_none_iff] at hnone
      simp only at hnone
      simp [World.completeAt, hpi, List.find?_append, hnone]
    have ht2 := hm2.tickets.completeAt i fate
    refine ⟨fate, fun j => dw.2.peek j, dw.2.completeAt i fate, ?_, ?_, ?_, ht2⟩
    · rw [hx]
      simp only [hd, ↓reduceIte, hct, hreply]
      rw [hsame.1]
    · rw [hdisk]
      exact hsame.2.2
    · intro q hq
      exact hm2.others q (List.mem_of_mem_eraseIdx (hpend ▸ hq)) (ht2.not_pending hreply q hq)

end Commonware.Glue


namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {α : Type} {w : World} {id : Nat} {f : File} {req : Request}

/-! ## The rules -/

/--
A write, resize, sync or close that is issued and awaited while requests on other blobs are
pending, with a continuation on its reply.

- `hcrash`: the process dies at the wait. The request and what is left of the others are in
  flight, and the blob holds the object it held in `w`.
- `hok`: the request completes with the reply of the idle completion on the disk of `w`, for
  the fate and the answers the oracle picks. The blob holds the object of that completion,
  and the requests still pending are on other blobs.
-/
theorem wp_issue_wait_busy_bind (hb : req.blob? = some id)
    (hread : ∀ i off len, req ≠ .read i off len) (hr : req.instant = false) (h : Apart id f w)
    (ht : w.TicketsOk)
    (k : Reply → M α) (Q : Post α)
    (hcrash : ∀ t wc, Mine t req (w.disk.mark req) id f wc → Q.crash wc)
    (hok : ∀ fate choice w2,
      w2.disk.files[id]? =
        (w.disk.complete req (w.disk.mark req) fate [] choice).2.1.files[id]? →
      (∀ p ∈ w2.pending, ∃ j, p.req.blob? = some j ∧ j ≠ id) → w2.TicketsOk →
      wp (k (w.disk.complete req (w.disk.mark req) fate [] choice).1) Q w2) :
    wp (do let t ← M.issue req; let reply ← M.wait t; k reply) Q w := by
  obtain ⟨t, w1, hx1, hrest⟩ := exec_issue_wait_busy hb hread hr h ht
  rw [wp_bind]
  show wp (M.lift (.op (.issue req) .ret)) _ w
  rw [wp_op, hx1]
  show wp (M.wait t >>= k) Q w1
  rw [wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w1
  rw [wp_op]
  rcases hrest with ⟨wc, hxc, hm⟩ | ⟨fate, choice, w2, hx2, hfile, hoth, ht2⟩
  · rw [hxc]
    exact hcrash t wc hm
  · rw [hx2]
    exact hok fate choice w2 hfile hoth ht2

private theorem complete_unit_shape (hb : req.blob? = some id)
    (hread : ∀ i off len, req ≠ .read i off len) (d : Disk) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete req mark fate inflight choice).1 = .unit r := by
  cases req with
  | read i off len => exact absurd rfl (hread i off len)
  | write i off bytes sync =>
    exact complete_write_shape d i off bytes sync mark fate inflight choice
  | resize i len => exact complete_resize_shape d i len mark fate inflight choice
  | sync i => exact complete_sync_shape d i mark fate inflight choice
  | close i => exact ⟨_, complete_close_shape d i mark fate inflight choice⟩
  | «open» p n vlo vhi => cases hb
  | remove p n => cases hb
  | scan p => cases hb

/--
The rule for an operation with a unit result through a live handle: `Blob.write_at`,
`Blob.resize`, `Blob.sync`. It never panics and never hangs.
-/
theorem wp_issue_awaitUnit_busy (hb : req.blob? = some id)
    (hread : ∀ i off len, req ≠ .read i off len) (hr : req.instant = false)
    (hf : w.disk.handle? id = some f)
    (hoth : ∀ p ∈ w.pending, ∃ j, p.req.blob? = some j ∧ j ≠ id) (ht : w.TicketsOk)
    (Q : Post (Res Unit))
    (hcrash : ∀ t wc, Mine t req (w.disk.mark req) id f wc → Q.crash wc)
    (hok : ∀ fate choice r w2,
      (w.disk.complete req (w.disk.mark req) fate [] choice).1 = .unit r →
      w2.disk.files[id]? =
        (w.disk.complete req (w.disk.mark req) fate [] choice).2.1.files[id]? →
      (∀ p ∈ w2.pending, ∃ j, p.req.blob? = some j ∧ j ≠ id) → w2.TicketsOk → Q.ok r w2) :
    wp (do awaitUnit (← M.issue req)) Q w := by
  have hm : (do awaitUnit (← M.issue req)) =
      (do let t ← M.issue req; let reply ← M.wait t
          (if reply.error? = some .invalidHandle then M.unreachable else pure reply) >>=
            fun x => match x with
              | .unit r => pure r
              | _ => M.unreachable) := by
    simp only [awaitUnit, awaitReply, bind_assoc]
    rfl
  rw [hm]
  refine wp_issue_wait_busy_bind hb hread hr ⟨(Disk.handle?_some hf).1, hoth⟩ ht _ Q hcrash ?_
  intro fate choice w2 hfile hoth2 ht2
  obtain ⟨r, hr⟩ := complete_unit_shape hb hread w.disk (w.disk.mark req) fate [] choice
  have hne : (w.disk.complete req (w.disk.mark req) fate [] choice).1.error? ≠
      some .invalidHandle := by
    intro he
    obtain ⟨j, hj, hn⟩ := complete_invalidHandle he
    rw [hb] at hj
    cases hj
    rw [hf] at hn
    cases hn
  have hgoal := hok fate choice r w2 hr hfile hoth2 ht2
  rw [hr] at hne ⊢
  simp only [hne, ↓reduceIte, pure_bind, wp_pure]
  exact hgoal

end Commonware.Glue


namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World} {b : Blob} {f : File}

/-- `Blob.write_at` while requests on other blobs are pending. -/
theorem wp_write_at_busy (hf : w.disk.handle? b.id = some f)
    (hoth : ∀ p ∈ w.pending, ∃ j, p.req.blob? = some j ∧ j ≠ b.id) (ht : w.TicketsOk)
    (off : Nat) (bytes : Bytes) (sync : Bool) (Q : Post (Res Unit))
    (hcrash : ∀ t wc, Mine t (.write b.id off bytes sync) 0 b.id f wc → Q.crash wc)
    (hok : ∀ fate choice r w2,
      (w.disk.complete (.write b.id off bytes sync) 0 fate [] choice).1 = .unit r →
      w2.disk.files[b.id]? =
        (w.disk.complete (.write b.id off bytes sync) 0 fate [] choice).2.1.files[b.id]? →
      (∀ p ∈ w2.pending, ∃ j, p.req.blob? = some j ∧ j ≠ b.id) → w2.TicketsOk → Q.ok r w2) :
    wp (b.write_at off bytes sync) Q w :=
  wp_issue_awaitUnit_busy (req := .write b.id off bytes sync) rfl (fun _ _ _ h => by cases h) rfl
    hf hoth ht Q hcrash hok

/-- `Blob.resize` while requests on other blobs are pending. -/
theorem wp_resize_busy (hf : w.disk.handle? b.id = some f)
    (hoth : ∀ p ∈ w.pending, ∃ j, p.req.blob? = some j ∧ j ≠ b.id) (ht : w.TicketsOk)
    (len : Nat) (Q : Post (Res Unit))
    (hcrash : ∀ t wc, Mine t (.resize b.id len) 0 b.id f wc → Q.crash wc)
    (hok : ∀ fate choice r w2,
      (w.disk.complete (.resize b.id len) 0 fate [] choice).1 = .unit r →
      w2.disk.files[b.id]? =
        (w.disk.complete (.resize b.id len) 0 fate [] choice).2.1.files[b.id]? →
      (∀ p ∈ w2.pending, ∃ j, p.req.blob? = some j ∧ j ≠ b.id) → w2.TicketsOk → Q.ok r w2) :
    wp (b.resize len) Q w :=
  wp_issue_awaitUnit_busy (req := .resize b.id len) rfl (fun _ _ _ h => by cases h) rfl
    hf hoth ht Q hcrash hok

/-- The mark of a sync issued in `w`: the number of mutations the blob has completed. -/
theorem mark_sync_count (hf : w.disk.handle? b.id = some f) :
    w.disk.mark (.sync b.id) = f.count := by
  simp [Disk.mark, (Disk.handle?_some hf).1, File.count]

/-- `Blob.sync` while requests on other blobs are pending. Its mark covers the whole log. -/
theorem wp_sync_busy (hf : w.disk.handle? b.id = some f)
    (hoth : ∀ p ∈ w.pending, ∃ j, p.req.blob? = some j ∧ j ≠ b.id) (ht : w.TicketsOk)
    (Q : Post (Res Unit))
    (hcrash : ∀ t wc, Mine t (.sync b.id) f.count b.id f wc → Q.crash wc)
    (hok : ∀ fate choice r w2,
      (w.disk.complete (.sync b.id) f.count fate [] choice).1 = .unit r →
      w2.disk.files[b.id]? =
        (w.disk.complete (.sync b.id) f.count fate [] choice).2.1.files[b.id]? →
      (∀ p ∈ w2.pending, ∃ j, p.req.blob? = some j ∧ j ≠ b.id) → w2.TicketsOk → Q.ok r w2) :
    wp b.sync Q w := by
  have hm := mark_sync_count hf
  refine wp_issue_awaitUnit_busy (req := .sync b.id) rfl (fun _ _ _ h => by cases h) rfl hf hoth ht
    Q ?_ ?_
  · rw [hm]
    exact hcrash
  · rw [hm]
    exact hok

end Commonware.Glue

