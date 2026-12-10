import Commonware.Runtime.FenceLaws
import Commonware.Runtime.WorldCrashLaws
import Commonware.Core.Footprint
import Commonware.Core.TicketLaws

/-!
# The frame rule for computations

A computation whose requests are all outside the fence of partition `P` keeps what the owner
of `P` knows: the objects of `P`, the validity and the lease of every handle behind the fence,
and every crash invariant that is local to `P`.

```text
 Outside P X           the footprint: every issued request is a blob request on a handle not
                       in X, or an open, remove or scan of another partition
 Framed P X d0 w       the invariant: X fences P in the disk of w, the objects behind X and
                       the listing of P are those of d0, every pending request is outside

 m.Within (Outside P X),   Framed P X d0 w
 ---------------------------------------------------------------------   wpd_frame
 wpd m { ok := Framed P X d0, crash := Framed P X d0, panic, div := True } w

 Framed P X d0 w,  I local to P     CrashSafe I w  iff  I holds after every crash of d0
                                                                     Framed.crashSafe_iff
```

The rule holds on every schedule: for joined and selected futures, for requests that complete
in the background of any effect and for futures that are dropped half way. It is stated for
worlds in which no request inside the fence is pending. Such a request can complete in the
background of any effect and change the objects of `P`, which is its owner's business.
-/

namespace Commonware.Runtime

open Commonware

/-- The footprint of the frame rule: every issued request is outside the fence. -/
def Outside (P : String) (X : Nat → Prop) : Eff → Prop
  | .issue r => r.Outside P X
  | _ => True

/--
The frame invariant. `X` fences `P` in the disk of `w`, the objects behind `X` and the listing
of `P` are those of the reference disk `d0`, and every pending request is outside the fence.
-/
structure Framed (P : String) (X : Nat → Prop) (d0 : Disk) (w : World) : Prop where
  base : d0.Fenced P X
  fenced : w.disk.Fenced P X
  kept : ∀ i, X i → w.disk.files[i]? = d0.files[i]?
  parts : w.disk.parts.contains P = d0.parts.contains P
  pending : ∀ p ∈ w.pending, p.req.Outside P X

variable {P : String} {X : Nat → Prop} {d0 : Disk} {w w' : World}

/-- A world whose disk is fenced and whose pending requests are outside is framed by itself. -/
theorem Framed.init (h : w.disk.Fenced P X) (hp : ∀ p ∈ w.pending, p.req.Outside P X) :
    Framed P X w.disk w :=
  ⟨h, h, fun _ _ => rfl, rfl, hp⟩

/-- A world with nothing pending and a fenced disk is framed by itself. -/
theorem Framed.of_idle (h : w.disk.Fenced P X) (hp : w.pending = []) : Framed P X w.disk w :=
  Framed.init h (by simp [hp])

/-- The frame invariant depends on the disk and the pending requests only. -/
theorem Framed.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (h : Framed P X d0 w) : Framed P X d0 w' :=
  ⟨h.base, hd ▸ h.fenced, hd ▸ h.kept, hd ▸ h.parts, hp ▸ h.pending⟩

/-- Completing any pending request of a framed world, with any fate, keeps the frame. -/
theorem Framed.completeAt (h : Framed P X d0 w) (i : Nat) (fate : Option Nat) :
    Framed P X d0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    obtain ⟨h1, hk, hpp⟩ := h.fenced.complete (h.pending p (List.mem_of_getElem? hp)) p.mark
      fate ((w.pending.eraseIdx i).map (·.req)) (fun j => w.peek j)
    refine ⟨h.base, hd ▸ h1, fun j hj => ?_, ?_, fun q hq => ?_⟩
    · rw [hd, hk j hj]
      exact h.kept j hj
    · rw [hd, hpp]
      exact h.parts
    · rw [hpend] at hq
      exact h.pending q (List.mem_of_mem_eraseIdx hq)

/-- The world an issue outside the fence appends its request to keeps the frame. -/
theorem Framed.issuedAt {P : String} {X : Nat → Prop} {d0 : Disk} {w : World}
    (hw : Framed P X d0 w) {q : Request} (he : Outside P X (.issue q)) :
    Framed P X d0 (w.issuedAt q) := by
  have hb := background_preserves (Framed P X d0) (fun _ _ hd hp h => h.congr hd hp)
    (fun _ i fate h => h.completeAt i fate) (fun _ => true) w.pending.length w hw
  refine ⟨hb.base, hb.fenced, hb.kept, hb.parts, fun p hpm => ?_⟩
  rcases List.mem_append.mp hpm with hpm | hpm
  · exact hb.pending p hpm
  · rw [List.mem_singleton.mp hpm]
    exact he

/-- Every effect of the footprint keeps the frame: when it returns and when the process dies. -/
theorem framed_stable (P : String) (X : Nat → Prop) (d0 : Disk) :
    World.Stable (Outside P X) (Framed P X d0) where
  next := by
    intro e he w r w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        Framed P X d0 v → Framed P X d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), Framed P X d0 v →
        Framed P X d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q => exact exec_issue_preserves hx (hw.issuedAt he) hstep
    | draw => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
  crash := by
    intro e _ w w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        Framed P X d0 v → Framed P X d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), Framed P X d0 v →
        Framed P X d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q => exact absurd hx (exec_issue_ne_crash w w' q)
    | draw => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw

end Commonware.Runtime

namespace Commonware.Runtime

open Commonware

variable {P : String} {X : Nat → Prop} {d0 : Disk} {w w' : World} {I : Disk → Prop}

/-! ## What a framed world keeps -/

/-- The disk of a framed world agrees with the reference disk on the fenced partition. -/
theorem Framed.sameOn (h : Framed P X d0 w) : d0.SameOn P w.disk :=
  h.base.sameOn h.fenced h.kept h.parts

/-- The object behind a protected index is the one of the reference disk. -/
theorem Framed.file (h : Framed P X d0 w) {i : Nat} (hi : X i) :
    w.disk.files[i]? = d0.files[i]? := h.kept i hi

/-- A protected handle is as valid as on the reference disk, with the same object and lease. -/
theorem Framed.handle (h : Framed P X d0 w) {i : Nat} (hi : X i) :
    w.disk.handle? i = d0.handle? i := by
  simp only [Disk.handle?, h.kept i hi]

/-- The names of the fenced partition resolve to the same objects at the same indexes. -/
theorem Framed.find (h : Framed P X d0 w) {n : BlobName} (hn : n.partition = P) :
    w.disk.find n = d0.find n := (h.sameOn.find hn).symm

theorem Framed.lookup (h : Framed P X d0 w) {n : BlobName} (hn : n.partition = P) :
    w.disk.lookup n = d0.lookup n := (h.sameOn.lookup hn).symm

theorem Framed.names (h : Framed P X d0 w) : w.disk.names P = d0.names P := h.sameOn.names.symm

theorem Framed.hasPartition (h : Framed P X d0 w) : w.disk.hasPartition P = d0.hasPartition P :=
  h.sameOn.hasPartition.symm

private theorem Framed.inflight (h : Framed P X d0 w) : ∀ r ∈ inflight w, r.1.Outside P X := by
  intro r hr
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hr
  exact h.pending p hp

/--
In a framed world a crash invariant that is local to `P` is a fact about the reference disk
alone: it holds in every crash state exactly when it holds after every crash of `d0`.
-/
theorem Framed.crashSafe_iff (h : Framed P X d0 w) (hI : Disk.LocalTo P I) :
    CrashSafe I w ↔ ∀ c, d0.crashed c → I c := by
  unfold CrashSafe crashStates
  rw [h.fenced.crashSafe_iff h.inflight hI]
  exact (h.base.crashed_iff h.fenced h.kept h.parts hI).symm

/-- Two worlds framed by the same reference disk satisfy the same local crash invariants. -/
theorem Framed.crashSafe (h : Framed P X d0 w) (h' : Framed P X d0 w') (hI : Disk.LocalTo P I)
    (hs : CrashSafe I w) : CrashSafe I w' :=
  (h'.crashSafe_iff hI).mpr ((h.crashSafe_iff hI).mp hs)

/--
Every crash state of one framed world agrees on `P` with a crash state of any other world
framed by the same reference disk.
-/
theorem Framed.crashStates_sameOn (h : Framed P X d0 w) (h' : Framed P X d0 w') {c' : Disk}
    (hc : crashStates w' c') : ∃ c, crashStates w c ∧ c.SameOn P c' := by
  obtain ⟨c1, ⟨cuts, pick, bare, parts, rfl⟩, hs1⟩ :=
    h'.fenced.crashStates_sameOn h'.inflight hc
  obtain ⟨c, hc, hs2⟩ := h.fenced.crashed_sameOn h.inflight ⟨cuts, pick, bare, parts, rfl⟩
  exact ⟨c, hc, hs2.symm.trans
    (((h.sameOn.symm.trans h'.sameOn).crash cuts pick bare parts).trans hs1)⟩

end Commonware.Runtime

namespace Commonware.Runtime

open Commonware

variable {α : Type} {P : String} {X : Nat → Prop} {d0 : Disk} {w : World} {I : Disk → Prop}

/-! ## The rule -/

/--
The frame rule. A computation whose requests are all outside the fence keeps the frame
invariant wherever it stops: at its return and at a crash, on every schedule. Where it has a
meaning: `wp_and_frame` adds the frame to a `wp` fact, which rules undefined behaviour out.
-/
theorem wpd_frame {m : M α} (hm : m.Within (Outside P X)) (hw : Framed P X d0 w) :
    wpd m { ok := fun _ w' => Framed P X d0 w', panic := True,
            crash := fun w' => Framed P X d0 w', div := True } w :=
  wpd_within (framed_stable P X d0) hm hw

/-- The frame rule on top of any other `wp` fact of the same computation. -/
theorem wp_and_frame {m : M α} (hm : m.Within (Outside P X)) (hw : Framed P X d0 w)
    {Q : Post α} (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Framed P X d0 w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ Framed P X d0 w', div := Q.div } w :=
  wp_and_within (framed_stable P X d0) hm hw h

/--
The frame rule for crash invariants. A computation whose requests are all outside the fence
of `P` keeps every crash invariant that is local to `P`, in the world it returns in and in the
world of every crash.
-/
theorem wpd_frame_crashSafe {m : M α} (hm : m.Within (Outside P X)) (hw : Framed P X d0 w)
    (hI : Disk.LocalTo P I) (hs : CrashSafe I w) :
    wpd m { ok := fun _ w' => Framed P X d0 w' ∧ CrashSafe I w', panic := True,
            crash := fun w' => Framed P X d0 w' ∧ CrashSafe I w', div := True } w :=
  wpd_mono (wpd_frame hm hw) (fun _ _ h => ⟨h, hw.crashSafe h hI hs⟩) id
    (fun _ h => ⟨h, hw.crashSafe h hI hs⟩) id

/--
The frame rule for one poll. The rest that the poll returns is within the footprint again, so
the frame can be carried through a later poll or await of it.
-/
theorem wpd_poll_frame {f : Future α} (hf : f.Within (Outside P X)) (hw : Framed P X d0 w) :
    wpd (Future.poll f)
      { ok := fun x w' => Framed P X d0 w' ∧ x.2.Within (Outside P X), panic := True,
        crash := fun w' => Framed P X d0 w', div := True } w :=
  wpd_poll_within (framed_stable P X d0) (fun _ _ => ⟨trivial, trivial⟩)
    (fun _ => ⟨fun _ => ⟨trivial, trivial⟩, fun _ => ⟨trivial, trivial⟩⟩) hf hw

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {α : Type} {P : String} {X : Nat → Prop} {A : Eff → Prop}

/-! ## Computations within the footprint -/

theorem within_awaitOpened {t : Nat} (h : A (.wait t)) : (awaitOpened t).Within A := by
  refine (within_awaitReply h).bind fun reply => ?_
  cases reply <;> first | exact M.within_pure _ | exact M.within_unreachable

theorem within_awaitNames {t : Nat} (h : A (.wait t)) : (awaitNames t).Within A := by
  refine (within_awaitReply h).bind fun reply => ?_
  cases reply <;> first | exact M.within_pure _ | exact M.within_unreachable

/-- A footprint that allows no issue of a request inside the fence allows every other effect. -/
theorem outside_of_not_issue {e : Eff} (h : ∀ r, e ≠ .issue r) : Outside P X e := by
  cases e with
  | issue r => exact absurd rfl (h r)
  | _ => trivial

/-- A computation that reads tickets only is outside every fence. -/
theorem within_outside_of_ticketOnly {m : M α} (hm : m.TicketOnly) : m.Within (Outside P X) :=
  M.Within.mono (fun e he => by cases e <;> first | trivial | exact absurd he id) hm

/-- An await of a ticket is outside every fence. -/
theorem outside_awaitUnit (t : Nat) : (awaitUnit t).Within (Outside P X) :=
  within_awaitUnit trivial

theorem outside_awaitBytes (t : Nat) : (awaitBytes t).Within (Outside P X) :=
  within_awaitBytes trivial

/-- A read through a handle that is not protected is outside the fence. -/
theorem outside_read_at {b : Blob} (hb : ¬ X b.id) (off len : Nat) :
    (b.read_at off len).Within (Outside P X) :=
  within_read_at b off len hb fun _ => trivial

theorem outside_write_at {b : Blob} (hb : ¬ X b.id) (off : Nat) (bytes : Bytes) (sync : Bool) :
    (b.write_at off bytes sync).Within (Outside P X) :=
  within_write_at b off bytes sync hb fun _ => trivial

theorem outside_resize {b : Blob} (hb : ¬ X b.id) (len : Nat) :
    (b.resize len).Within (Outside P X) :=
  within_resize b len hb fun _ => trivial

theorem outside_sync {b : Blob} (hb : ¬ X b.id) : b.sync.Within (Outside P X) :=
  within_sync b hb fun _ => trivial

/-- Starting a sync is outside the fence, and so is the handle it returns. -/
theorem outside_start_sync {b : Blob} (hb : ¬ X b.id) : b.start_sync.Within (Outside P X) :=
  (M.within_issue (A := Outside P X) (r := .sync b.id) hb).bind fun _ => M.within_pure _

theorem outside_close {b : Blob} (hb : ¬ X b.id) : b.close.Within (Outside P X) :=
  (M.within_issue (A := Outside P X) (r := .close b.id) hb).bind fun _ => M.within_pure ()

/-- An open in another partition is outside the fence. -/
theorem outside_open_versioned (s : Storage) {q : String} (hq : q ≠ P) (name : Bytes)
    (vlo vhi : Nat) : (s.open_versioned q name vlo vhi).Within (Outside P X) :=
  M.within_ite _ M.within_panic
    ((M.within_issue (A := Outside P X) (r := .open q name vlo vhi) hq).bind fun _ =>
      within_awaitOpened trivial)

theorem outside_open (s : Storage) {q : String} (hq : q ≠ P) (name : Bytes) :
    (s.open q name).Within (Outside P X) := by
  refine (outside_open_versioned s hq name 0 0).bind fun r => ?_
  cases r with
  | Ok x => exact M.within_pure _
  | Err e => exact M.within_pure _

theorem outside_remove (s : Storage) {q : String} (hq : q ≠ P) (name : Option Bytes) :
    (s.remove q name).Within (Outside P X) :=
  (M.within_issue (A := Outside P X) (r := .remove q name) hq).bind fun _ =>
    within_awaitUnit trivial

theorem outside_scan (s : Storage) {q : String} (hq : q ≠ P) :
    (s.scan q).Within (Outside P X) :=
  (M.within_issue (A := Outside P X) (r := .scan q) hq).bind fun _ => within_awaitNames trivial

end Commonware.Runtime

