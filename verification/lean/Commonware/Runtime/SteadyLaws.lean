import Commonware.Runtime.SyncHandleLaws

/-!
# A blob that keeps showing the same bytes

```text
 what a blob shows changes only through
   a write or a resize of its handle     the log grows                      Request.logs?
   an open after its last handle dropped  the log is cut like a crash       needs a close first

 Steady id v0 w    blob id is held by an open of this run, shows v0, and no pending request
                   is a write, a resize or a close of it
```

- `Disk.complete_held`: the completion of any other request, with either fate and every oracle
  answer, leaves a held blob held and showing the same bytes. A sync folds the log, a remove
  unlinks the name, an open of the name replies `blobAlreadyOpen`: none changes what a read
  sees.
- `steady_stable`: every effect that issues no write, resize or close of the blob keeps
  `Steady`, when it returns and when the process dies at it. Other tasks may read the blob,
  sync it, remove its name, and do anything to other blobs.
- `World.stable_of_steps`: an invariant of the disk, the pending requests, the stored replies
  and the next ticket that every completion keeps is kept by every effect that keeps it at
  its issue.
-/

namespace Commonware.Runtime

/-- The request cannot change what blob `id` shows: it is no write, resize or close of it. -/
def Request.Spares (id : Nat) (r : Request) : Prop := r.logs? ≠ some id ∧ r ≠ .close id

theorem Request.spares_read (id i off len : Nat) : (Request.read i off len).Spares id :=
  ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

theorem Request.spares_sync (id i : Nat) : (Request.sync i).Spares id :=
  ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

/-- A request that spares the blob is no mutation of it while in flight. -/
theorem Request.mutationOn_of_spares {id : Nat} {r : Request} (h : r.Spares id) :
    Request.mutationOn id r = none := by
  cases r with
  | write i off bytes sync =>
    have hne : i ≠ id := fun hi => h.1 (by rw [hi]; rfl)
    simp [Request.mutationOn, hne]
  | resize i len =>
    have hne : i ≠ id := fun hi => h.1 (by rw [hi]; rfl)
    simp [Request.mutationOn, hne]
  | _ => rfl

variable {d D : Disk} {id : Nat} {f : File}

/-! ## One completion on the disk -/

/-- Blob `id` of `D` is held and shows what `f` shows. -/
private def Kept (id : Nat) (f : File) (D : Disk) : Prop :=
  ∃ g, D.files[id]? = some g ∧ g.lease = .held ∧ g.visible = f.visible

private theorem kept_files {D' : Disk} (h : D'.files = D.files) (hk : Kept id f D) :
    Kept id f D' := by
  obtain ⟨g, hg, h1, h2⟩ := hk
  exact ⟨g, by rw [h]; exact hg, h1, h2⟩

private theorem kept_set {j : Nat} {g : File} (hk : Kept id f D)
    (hg : j = id → g.lease = .held ∧ g.visible = f.visible) : Kept id f (D.setFile j g) := by
  obtain ⟨x, hx, h1, h2⟩ := hk
  by_cases hj : j = id
  · subst hj
    exact ⟨g, Disk.files_setFile_self hx, (hg rfl).1, (hg rfl).2⟩
  · exact ⟨x, by rw [Disk.files_setFile_of_ne (Ne.symm hj)]; exact hx, h1, h2⟩

private theorem kept_add (g : File) (hk : Kept id f D) : Kept id f (D.addFile g) := by
  obtain ⟨x, hx, h1, h2⟩ := hk
  have hlt : id < D.files.length := (List.getElem?_eq_some_iff.mp hx).1
  exact ⟨x, by simp only [Disk.addFile, List.getElem?_append_left hlt]; exact hx, h1, h2⟩

private theorem kept_map (g : File → File)
    (hg : ∀ x, (g x).lease = x.lease ∧ (g x).visible = x.visible) (hk : Kept id f D) :
    Kept id f (D.mapFiles g) := by
  obtain ⟨x, hx, h1, h2⟩ := hk
  exact ⟨g x, by simp [Disk.mapFiles, hx], (hg x).1.trans h1, (hg x).2.trans h2⟩

private theorem kept_ghost (target : BlobName → Bool) (pick : Nat → Bool) (hk : Kept id f D) :
    Kept id f (D.ghostFiles target pick) := by
  obtain ⟨x, hx, h1, h2⟩ := hk
  refine ⟨if pick id then x.ghost target else x, ?_, ?_, ?_⟩
  · simp [Disk.ghostFiles, List.getElem?_mapIdx, hx]
  · split <;> simp [h1]
  · split <;> simp [h2]

private theorem kept_claim (key : BlobName) (hk : Kept id f D) : Kept id f (D.claim key) :=
  kept_map _ (fun _ => by split <;> exact ⟨rfl, rfl⟩) hk

private theorem kept_addPart (p : String) (hk : Kept id f D) : Kept id f (D.addPart p) :=
  kept_files (Disk.storage_addPart_files D p) hk

private theorem kept_dropPart (p : String) (hk : Kept id f D) : Kept id f (D.dropPart p) :=
  kept_files rfl hk

private theorem kept_remove (target : BlobName → Bool) (hk : Kept id f D) :
    Kept id f (D.mapFiles (File.remove target)) :=
  kept_map _ (fun x => ⟨File.remove_lease target x, File.remove_visible target x⟩) hk

/-- A failed open that stamps a version on the object of a name keeps its lease and its bytes. -/
private theorem kept_setVersion {key : BlobName} {j : Nat} {x : File}
    (hf : d.files[id]? = some f) (hl : f.lease = .held) (hfind : d.find key = some (j, x))
    (v : Nat) (hk : Kept id f D) :
    Kept id f (D.setFile j { x with version := some v, tentative := true }) :=
  kept_set hk fun hj => by
    subst hj
    have hx := (Disk.find_some hfind).1
    rw [hf] at hx
    cases hx
    exact ⟨hl, rfl⟩

/-- An open that completes an unfinished creation works on another object: that one has no lease. -/
private theorem kept_setUnfinished {key : BlobName} {j : Nat} {x : File}
    (hu : d.unfinishedEmpty) (hf : d.files[id]? = some f) (hl : f.lease = .held)
    (hfind : d.find key = some (j, x)) (hv : x.version = none) (y : File) (hk : Kept id f D) :
    Kept id f (D.setFile j y) :=
  kept_set hk fun hj => by
    subst hj
    have hx := (Disk.find_some hfind).1
    rw [hf] at hx
    cases hx
    have ha := (hu _ _ hf hv).2.2
    rw [hl] at ha
    cases ha

/-- An open that cuts the log works on another object: that one is not held. -/
private theorem kept_setReleased {key : BlobName} {j : Nat} {x : File}
    (hf : d.files[id]? = some f) (hl : f.lease = .held) (hfind : d.find key = some (j, x))
    (hnl : ¬ x.lease = .held) (y : File) (hk : Kept id f D) : Kept id f (D.setFile j y) :=
  kept_set hk fun hj => by
    subst hj
    have hx := (Disk.find_some hfind).1
    rw [hf] at hx
    cases hx
    exact absurd hl hnl

private theorem kept_failOpen (hf : d.files[id]? = some f) (hl : f.lease = .held) (p : String)
    (n : Bytes) (vlo vhi : Nat) (choice : Nat → Nat) :
    Kept id f (d.failOpen p n vlo vhi choice).1 := by
  have h0 : Kept id f d := ⟨f, hf, hl, rfl⟩
  simp only [Disk.failOpen]
  repeat' split
  all_goals first
    | exact h0
    | exact kept_addPart _ h0
    | exact kept_add _ (kept_addPart _ h0)
    | exact kept_setVersion hf hl (by assumption) _ h0

/--
The completion of a request that is no write, resize or close of a held blob leaves the blob
held and showing the same bytes, with either fate and for every oracle answer.
-/
theorem Disk.complete_held (hu : d.unfinishedEmpty) (hf : d.files[id]? = some f)
    (hl : f.lease = .held) {req : Request} (hr : req.Spares id) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ g, (d.complete req mark fate inflight choice).2.1.files[id]? = some g ∧
      g.lease = .held ∧ g.visible = f.visible := by
  have h0 : Kept id f d := ⟨f, hf, hl, rfl⟩
  have hother : ∀ i, req.blob? = some i → id ≠ i →
      Kept id f (d.complete req mark fate inflight choice).2.1 := fun i hb hne =>
    ⟨f, by rw [d.complete_other_handle mark fate inflight choice hb hne]; exact hf, hl, rfl⟩
  cases req with
  | read i off len => rw [complete_read_disk]; exact h0
  | scan p =>
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals exact h0
  | write i off bytes sync => exact hother i rfl fun h => hr.1 (by rw [h]; rfl)
  | resize i len => exact hother i rfl fun h => hr.1 (by rw [h]; rfl)
  | close i => exact hother i rfl fun h => hr.2 (by rw [h])
  | sync i =>
    by_cases hi : id = i
    · subst hi
      have hh : d.handle? id = some f := by simp [Disk.handle?, hf, hl]
      rcases complete_sync_cases hh mark fate inflight choice with ⟨-, hdisk⟩ | ⟨e, -, -, hdisk⟩
      · rw [hdisk]
        exact ⟨_, Disk.files_setFile_self hf, hl, File.visible_settle f _⟩
      · rw [hdisk]
        exact h0
    · exact hother i rfl hi
  | remove p name =>
    simp only [Disk.complete, Disk.completeRemove]
    repeat' split
    all_goals first
      | exact h0
      | exact kept_ghost _ _ h0
      | exact kept_addPart _ (kept_ghost _ _ h0)
      | exact kept_dropPart _ (kept_ghost _ _ h0)
      | exact kept_addPart _ (kept_remove _ h0)
      | exact kept_dropPart _ (kept_remove _ h0)
  | «open» p n vlo vhi =>
    simp only [Disk.complete, Disk.completeOpen]
    cases fate with
    | some c => exact kept_failOpen hf hl p n vlo vhi choice
    | none =>
      dsimp only
      repeat' split
      all_goals first
        | exact h0
        | exact kept_add _ (kept_addPart _ (kept_claim _ h0))
        | exact kept_setUnfinished hu hf hl (by assumption) (by assumption) _
            (kept_addPart _ (kept_claim _ h0))
        | exact kept_setReleased hf hl (by assumption) (by assumption) _ (kept_claim _ h0)

end Commonware.Runtime

namespace World

open Commonware Commonware.Runtime

/-! ## Invariants that every completion keeps -/

/--
An invariant that depends on the disk, the pending requests, the stored replies and the next
ticket only, that every completion keeps, and that survives the issue of every request of the
footprint, is kept by every effect of the footprint: when it returns and when the process dies.
-/
theorem stable_of_steps {A : Eff → Prop} {P : World → Prop}
    (hcongr : ∀ w w' : World, w'.disk = w.disk → w'.pending = w.pending → w'.done = w.done →
      w'.next = w.next → P w → P w')
    (hstep : ∀ w i fate, P w → P (w.completeAt i fate))
    (hissue : ∀ (w : World) (r : Request), A (.issue r) → P w →
      P { w with
        pending := w.pending ++ [⟨w.next, r, w.disk.mark r⟩]
        next := w.next + 1
        trace := w.trace ++ [.issued w.next r] }) :
    Stable A P := by
  have hd : ∀ w, P w → P w.draw.2 := fun w h => hcongr w _ rfl rfl rfl rfl h
  have hbg : ∀ (allow : Pending → Bool) (budget : Nat) (w : World), P w →
      P (w.background allow budget) := by
    intro allow budget
    induction budget with
    | zero => exact fun _ h => h
    | succ n ih =>
      intro w h
      unfold World.background
      simp only
      split
      · exact h
      · split
        · exact hd w h
        · exact ih _ (hstep _ _ _ (hd _ (hd w h)))
  have hnow : ∀ (w : World) (t : Nat) (fate : Option Nat), P w → P (w.completeNow t fate) := by
    intro w t fate h
    unfold World.completeNow
    split
    · exact hstep _ _ _ h
    · exact h
  have hct : ∀ (w : World) (t : Nat) (fate : Option Nat), P w →
      P (w.completeTicket t fate) := by
    intro w t fate h
    unfold World.completeTicket
    split
    · exact h
    · exact hnow _ _ _ (foldl_preserves P _ (fun v q hv => hnow v q.ticket none hv) _ _
        (hbg _ _ w h))
  constructor
  · intro e he w r w' hw hx
    cases e with
    | draw =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hd w hw
    | emit ev =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hcongr w _ rfl rfl rfl rfl hw
    | issue q => exact exec_issue_preserves hx (hissue _ q he (hbg _ _ w hw)) hstep
    | wait u =>
      simp only [exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · split at hx
        · simp only [Exec.next.injEq] at hx
          rw [← hx.2]
          exact hct _ _ _ (hd _ (hbg _ _ w hw))
        · exact absurd hx (by simp)
    | poll u =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hbg _ _ w hw
    | cell c =>
      obtain ⟨cs, -, rfl⟩ := exec_cell_next hx
      exact hcongr w _ rfl rfl rfl rfl hw
    | yield => rw [exec_yield_next hx]; exact hd w hw
    | task op =>
      rcases exec_task_next hx with rfl | rfl
      · exact hd w hw
      · exact hw
    | weak q o =>
      obtain ⟨_, _, rfl⟩ := exec_weak_next hx
      exact hcongr w _ rfl rfl rfl rfl hw
    | tls key put =>
      obtain ⟨_, rfl⟩ := exec_tls_next hx
      exact hcongr w _ rfl rfl rfl rfl hw
  · intro e _ w w' hw hx
    cases e with
    | wait u =>
      simp only [exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact hd _ (hbg _ _ w hw)
      · split at hx <;> exact absurd hx (by simp)
    | cell c => exact absurd hx (exec_cell_ne_crash c w w')
    | yield => rw [exec_yield_crash hx]; exact hd w hw
    | task op => rw [exec_task_crash hx]; exact hd w hw
    | tls key put => exact absurd hx (exec_tls_ne_crash _ _ _ _)
    | _ => simp [exec] at hx

end World

namespace Commonware

/--
The footprint of code that leaves the bytes of blob `id` alone: it issues no write, no resize
and no close of it. Every other effect is allowed.
-/
def Eff.Spares (id : Nat) : Eff → Prop
  | .issue r => r.Spares id
  | _ => True

/-- A ticket read spares every blob: it issues nothing. -/
theorem Eff.spares_of_ticketRead {id : Nat} {e : Eff} (h : e.TicketRead) : e.Spares id := by
  cases e <;> first | trivial | exact False.elim h

end Commonware

namespace M

open Commonware Commonware.Runtime

/-- A ticket future is within the footprint that spares a blob. -/
theorem TicketOnly.spares {α : Type} {m : M α} (h : m.TicketOnly) (id : Nat) :
    m.Within (Eff.Spares id) :=
  Within.mono (fun _ he => Eff.spares_of_ticketRead he) h

end M

namespace Commonware.Runtime

open Commonware

variable {id : Nat} {v0 : Bytes} {w w' : World}

/-! ## The invariant -/

/--
Blob `id` is held by an open of this run and shows `v0`, and no pending request is a write, a
resize or a close of it. The disk has the shape of every reachable disk: unfinished names have
no handle.
-/
structure Steady (id : Nat) (v0 : Bytes) (w : World) : Prop where
  shape : w.disk.unfinishedEmpty
  file : ∃ f, w.disk.files[id]? = some f ∧ f.lease = .held ∧ f.visible = v0
  spared : ∀ p ∈ w.pending, p.req.Spares id

/-- With nothing pending, a held blob that shows `v0` is steady. -/
theorem Steady.of_idle (hs : w.disk.unfinishedEmpty) {f : File} (hf : w.disk.files[id]? = some f)
    (hl : f.lease = .held) (hp : w.pending = []) : Steady id f.visible w :=
  ⟨hs, ⟨f, hf, hl, rfl⟩, fun p hp' => by rw [hp] at hp'; cases hp'⟩

/-- A steady blob is behind a live handle that shows `v0`. -/
theorem Steady.handle (h : Steady id v0 w) : ∃ f, w.disk.handle? id = some f ∧ f.visible = v0 := by
  obtain ⟨f, hf, hl, hv⟩ := h.file
  exact ⟨f, by simp [Disk.handle?, hf, hl], hv⟩

/-- No mutation of a steady blob is in flight among any of the pending requests. -/
theorem Steady.quiet (h : Steady id v0 w) {l : List Pending} (hl : ∀ p ∈ l, p ∈ w.pending) :
    (l.map (·.req)).filterMap (Request.mutationOn id) = [] := by
  apply List.filterMap_eq_nil_iff.mpr
  intro r hr
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hr
  exact Request.mutationOn_of_spares (h.spared p (hl p hp))

theorem Steady.completeAt (h : Steady id v0 w) (i : Nat) (fate : Option Nat) :
    Steady id v0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    obtain ⟨f, hf, hl, hv⟩ := h.file
    obtain ⟨g, hg, hgl, hgv⟩ := Disk.complete_held h.shape hf hl
      (h.spared p (List.mem_of_getElem? hp)) p.mark fate ((w.pending.eraseIdx i).map (·.req))
      (fun j => w.peek j)
    refine ⟨?_, ⟨g, ?_, hgl, hgv.trans hv⟩,
      fun q hq => h.spared q (List.mem_of_mem_eraseIdx (hpend ▸ hq))⟩
    · rw [hd]
      exact Disk.unfinishedEmpty_complete h.shape _ _ _ _ _
    · rw [hd]
      exact hg

/-- The blob stays steady when a request that spares it becomes pending. -/
theorem Steady.issue (h : Steady id v0 w) {r : Request} (hr : r.Spares id) (m : Nat) :
    Steady id v0 { w with
      pending := w.pending ++ [⟨w.next, r, m⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next r] } := by
  refine ⟨h.shape, h.file, fun p hp => ?_⟩
  rcases List.mem_append.mp hp with hp | hp
  · exact h.spared p hp
  · rw [List.mem_singleton.mp hp]
    exact hr

theorem Steady.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending) (h : Steady id v0 w) :
    Steady id v0 w' :=
  ⟨hd ▸ h.shape, hd ▸ h.file, hp ▸ h.spared⟩

/--
Every effect that issues no write, resize or close of the blob keeps it steady: when the
effect returns and when the process dies at it. Completions of the pending requests, in any
order and with any fate, are part of every such effect.
-/
theorem steady_stable (id : Nat) (v0 : Bytes) : World.Stable (Eff.Spares id) (Steady id v0) :=
  World.stable_of_steps (fun _ _ hd hp _ _ h => h.congr hd hp)
    (fun _ i fate h => h.completeAt i fate) (fun _ _ hr h => h.issue hr _)

/--
A steady blob is steady wherever a computation within the footprint stops, where it has a
meaning.
-/
theorem wpd_steady {α : Type} {m : M α} (hm : m.Within (Eff.Spares id)) (h : Steady id v0 w) :
    wpd m { ok := fun _ w' => Steady id v0 w', panic := True,
            crash := fun w' => Steady id v0 w', div := True } w :=
  wpd_within (steady_stable id v0) hm h

end Commonware.Runtime
