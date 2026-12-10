import Commonware.Runtime.BusyCloseLaws

/-!
# Crash states while only requests that leave nothing are in flight

A read, a sync, a scan and a close leave nothing on the disk when a crash interrupts them
(`Request.leavesNothing`). While only such requests are in flight, a crash shows exactly the
crashes of the disk. Code that issues only requests of a class, or requests that complete at
their issue, keeps every request in flight in that class.

```text
 fact                                                         law
 only quiet requests in flight: the crash states are the      crashStates_quiet
   crashes of the disk
 a well formed disk with only quiet requests in flight is     Tame.of_quiet
   tame
 an effect within IssuesAll P keeps every entry in flight     stable_pendingAll
   in P: a completion removes one, an issue adds one in P
   or completes it at once (IssuesIn, stable_pendingIn: the
   same for a class of requests)
 while only syncs are in flight, syncs and closes keep every   stable_filesKept
   blob object: its name, link, count of mutations and
   visible bytes (FilesKept)
```

With `shrinks_stable` (an effect within `LeavesNothing` from a tame world adds no crash
state) these say of futures that issue only syncs and closes, joined in one task: every world
they visit is tame, its crash states are the crashes of its disk, and each of them is a crash
state of the world they started in. A completion in the background of any effect only removes
crash states (`crashStates_completeAt`).
-/

namespace Commonware.Runtime

open Commonware

/-! ## Crash states -/

/-- With only requests in flight that leave nothing, the crash states are the crashes of the
disk. -/
theorem Disk.crashStates_of_leavesNothing : ∀ {l : List (Request × Nat)},
    (∀ p ∈ l, p.1.leavesNothing = true) → ∀ d d2 : Disk, d.crashStates l d2 ↔ d.crashed d2
  | [], _, d, d2 => Disk.crashStates_nil d d2
  | (r, m) :: rest, h, d, d2 => by
    rw [crashStates_skip (h (r, m) List.mem_cons_self) m rest d d2]
    exact Disk.crashStates_of_leavesNothing (fun p hp => h p (List.mem_cons_of_mem _ hp)) d d2

/-- Every request in flight leaves nothing when a crash interrupts it. -/
def QuietPending (w : World) : Prop := ∀ p ∈ w.pending, p.req.leavesNothing = true

/-- While only requests that leave nothing are in flight, the crash states are exactly the
crashes of the disk. -/
theorem crashStates_quiet {w : World} (h : QuietPending w) (d : Disk) :
    crashStates w d ↔ w.disk.crashed d := by
  unfold crashStates inflight
  refine Disk.crashStates_of_leavesNothing (fun p hp => ?_) _ _
  obtain ⟨q, hq, rfl⟩ := List.mem_map.mp hp
  exact h q hq

/-- A well formed disk with only requests that leave nothing in flight is tame: none of them
logs a mutation. -/
theorem Tame.of_quiet {w : World} (hd : w.disk.WellFormed) (h : QuietPending w) : Tame w := by
  refine ⟨hd, fun p hp id hl => ?_⟩
  have hq := h p hp
  cases hr : p.req <;> rw [hr] at hq hl <;> simp [Request.leavesNothing, Request.logs?] at hq hl

/-! ## Entries in flight -/

/-- The effects that issue only requests whose every entry meets `P`, or requests that
complete at their issue. -/
def IssuesAll (P : Pending → Prop) : Eff → Prop
  | .issue r => (∀ t m, P ⟨t, r, m⟩) ∨ r.instant = true
  | _ => True

/-- Every entry in flight meets `P`. -/
def PendingAll (P : Pending → Prop) (w : World) : Prop := ∀ q ∈ w.pending, P q

/-- A completion removes an entry from flight. -/
theorem PendingAll.completeAt {P : Pending → Prop} {w : World} (h : PendingAll P w) (i : Nat)
    (fate : Option Nat) : PendingAll P (w.completeAt i fate) := by
  intro q hq
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw] at hq
    exact h q hq
  | some p =>
    rw [(World.completeAt_disk w i fate p hp).2] at hq
    exact h q (List.mem_of_mem_eraseIdx hq)

/-- Every effect within `IssuesAll P` keeps every entry in flight in `P`, when it returns and
when the process dies at it. -/
theorem stable_pendingAll (P : Pending → Prop) : World.Stable (IssuesAll P) (PendingAll P) := by
  have hcongr : ∀ w w' : World, w'.disk = w.disk → w'.pending = w.pending → PendingAll P w →
      PendingAll P w' := fun _ _ _ hp h q hq => h q (hp ▸ hq)
  have hstep : ∀ (w : World) i fate, PendingAll P w → PendingAll P (w.completeAt i fate) :=
    fun _ i fate h => h.completeAt i fate
  constructor
  · intro e he w r w' hw hx
    by_cases hi : ∃ q, e = .issue q
    · obtain ⟨q, rfl⟩ := hi
      have hb : PendingAll P (beforeIssue w) :=
        background_preserves _ hcongr hstep (fun _ => true) w.pending.length w hw
      rcases (he : (∀ t m, P ⟨t, q, m⟩) ∨ q.instant = true) with hq | hq
      · refine exec_issue_preserves hx (fun p hp => ?_) hstep
        rcases List.mem_append.mp hp with hp | hp
        · exact hb p hp
        · rw [List.mem_singleton] at hp
          subst hp
          exact hq _ _
      · obtain ⟨-, rfl⟩ := exec_issue_instant_inv hx hq
        have hget : (w.issuedAt q).pending[(beforeIssue w).pending.length]? =
            some ⟨(beforeIssue w).next, q, (beforeIssue w).disk.mark q⟩ := by
          simp [beforeIssue]
        intro p hp
        rw [(World.completeAt_disk _ _ _ _ hget).2] at hp
        simp only [List.eraseIdx_append_of_length_le (Nat.le_refl _), Nat.sub_self,
          List.eraseIdx_cons_zero, List.append_nil] at hp
        exact hb p hp
    · exact exec_preserves_next _ hcongr hstep (fun q h => hi ⟨q, h⟩) hx hw
  · intro e _ w w' hw hx
    by_cases hi : ∃ q, e = .issue q
    · obtain ⟨q, rfl⟩ := hi
      exact absurd hx (exec_issue_ne_crash w w' q)
    · exact exec_preserves_crash _ hcongr hstep (fun q h => hi ⟨q, h⟩) hx hw

/-! ## The requests in flight -/

/-- The effects that issue only requests in `P` or requests that complete at their issue. -/
def IssuesIn (P : Request → Prop) : Eff → Prop
  | .issue r => P r ∨ r.instant = true
  | _ => True

/-- Every request in flight is in `P`. -/
def PendingIn (P : Request → Prop) (w : World) : Prop := ∀ q ∈ w.pending, P q.req

/-- A completion removes a request from flight. -/
theorem PendingIn.completeAt {P : Request → Prop} {w : World} (h : PendingIn P w) (i : Nat)
    (fate : Option Nat) : PendingIn P (w.completeAt i fate) :=
  PendingAll.completeAt (P := fun q => P q.req) h i fate

/-- Every effect within `IssuesIn P` keeps every request in flight in `P`, when it returns and
when the process dies at it. -/
theorem stable_pendingIn (P : Request → Prop) : World.Stable (IssuesIn P) (PendingIn P) :=
  (stable_pendingAll fun q => P q.req).mono fun e he => by
    cases e with
    | issue r => exact (he : P r ∨ r.instant = true).imp (fun h _ _ => h) id
    | _ => trivial

/-! ## Blob objects while only syncs and closes complete -/

/-- `f'` is the blob object `f` after syncs and closes: the same name, link and commit state,
a lease that is not absent when the one of `f` was not, the same count of mutations and the
same visible bytes. -/
structure FileKept (f f' : File) : Prop where
  name : f'.name = f.name
  link : f'.link = f.link
  tentative : f'.tentative = f.tentative
  lease : f.lease ≠ .absent → f'.lease ≠ .absent
  count : f'.count = f.count
  visible : f'.visible = f.visible

theorem FileKept.refl (f : File) : FileKept f f := ⟨rfl, rfl, rfl, fun h => h, rfl, rfl⟩

theorem FileKept.trans {f₁ f₂ f₃ : File} (h₁ : FileKept f₁ f₂) (h₂ : FileKept f₂ f₃) :
    FileKept f₁ f₃ :=
  ⟨h₂.name.trans h₁.name, h₂.link.trans h₁.link, h₂.tentative.trans h₁.tentative,
    fun h => h₂.lease (h₁.lease h), h₂.count.trans h₁.count, h₂.visible.trans h₁.visible⟩

/-- Every blob object of `d` is still one of `d'`, kept (`FileKept`). -/
def FilesSame (d d' : Disk) : Prop :=
  ∀ (j : Nat) (f : File), d.files[j]? = some f → ∃ f', d'.files[j]? = some f' ∧ FileKept f f'

theorem FilesSame.refl (d : Disk) : FilesSame d d := fun _ f h => ⟨f, h, FileKept.refl f⟩

theorem FilesSame.trans {d₁ d₂ d₃ : Disk} (h₁ : FilesSame d₁ d₂) (h₂ : FilesSame d₂ d₃) :
    FilesSame d₁ d₃ := fun j f hf => by
  obtain ⟨g, hg, hk⟩ := h₁ j f hf
  obtain ⟨g', hg', hk'⟩ := h₂ j g hg
  exact ⟨g', hg', hk.trans hk'⟩

theorem FilesSame.setFile {d : Disk} {id : Nat} {f g : File} (hf : d.files[id]? = some f)
    (hk : FileKept f g) : FilesSame d (d.setFile id g) := by
  intro j f' hj
  by_cases hji : j = id
  · subst hji
    rw [hf] at hj
    cases hj
    exact ⟨g, Disk.files_setFile_self hf, hk⟩
  · exact ⟨f', by rw [Disk.files_setFile_of_ne hji]; exact hj, FileKept.refl f'⟩

/-- A completion of a sync settles its blob or changes nothing. -/
theorem filesSame_complete_sync (d : Disk) (id mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    FilesSame d (d.complete (.sync id) mark fate inflight choice).2.1 := by
  cases hh : d.handle? id with
  | none => simp [Disk.complete, Disk.completeSync, hh, FilesSame.refl]
  | some f =>
    have hs : FilesSame d (d.setFile id (f.settle (mark - f.base))) := by
      refine FilesSame.setFile (Disk.handle?_some hh).1
        ⟨rfl, rfl, rfl, fun h => h, ?_, File.visible_settle f _⟩
      simp only [File.count, File.settle, List.length_drop]
      omega
    cases fate with
    | some c => simp [Disk.complete, Disk.completeSync, hh, FilesSame.refl]
    | none =>
      simp only [Disk.complete, Disk.completeSync, hh]
      split
      · split
        · exact hs
        · exact FilesSame.refl d
      · exact hs

/-- A completion of a close releases the lease of its blob or changes nothing. -/
theorem filesSame_complete_close (d : Disk) (id mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    FilesSame d (d.complete (.close id) mark fate inflight choice).2.1 := by
  cases hf : d.files[id]? with
  | none => simp [Disk.complete, Disk.completeClose, hf, FilesSame.refl]
  | some f =>
    simp only [Disk.complete, Disk.completeClose, hf]
    split
    · exact FilesSame.setFile hf ⟨rfl, rfl, rfl, (fun _ h => nomatch h), rfl, rfl⟩
    · exact FilesSame.refl d

/-- Every blob object of the world `w0` is kept in `w` (`FileKept`). -/
def FilesKept (w0 w : World) : Prop := FilesSame w0.disk w.disk

/-- While only syncs are in flight, a completion keeps every blob object. -/
theorem FilesKept.completeAt {P : Request → Prop} (hP : ∀ r, P r → ∃ id, r = .sync id)
    {w0 w : World} (hp : PendingIn P w) (h : FilesKept w0 w) (i : Nat) (fate : Option Nat) :
    FilesKept w0 (w.completeAt i fate) := by
  cases hq : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hq]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨id, hid⟩ := hP _ (hp p (List.mem_of_getElem? hq))
    unfold FilesKept
    rw [(World.completeAt_disk w i fate p hq).1, hid]
    exact h.trans (filesSame_complete_sync _ _ _ _ _ _)

/-- An effect within `IssuesIn P`, where `P` holds only of syncs, keeps every blob object of
`w0` while only requests in `P` are in flight: a sync completes by a settle or with no effect,
and a close, which completes at its issue, only releases a lease. -/
theorem stable_filesKept {P : Request → Prop} (hP : ∀ r, P r → ∃ id, r = .sync id)
    (w0 : World) : World.Stable (IssuesIn P) fun w => PendingIn P w ∧ FilesKept w0 w := by
  have hcongr : ∀ w w' : World, w'.disk = w.disk → w'.pending = w.pending →
      (PendingIn P w ∧ FilesKept w0 w) → PendingIn P w' ∧ FilesKept w0 w' :=
    fun _ _ hd hp h => ⟨fun q hq => h.1 q (hp ▸ hq), by unfold FilesKept; rw [hd]; exact h.2⟩
  have hstep : ∀ (w : World) i fate, (PendingIn P w ∧ FilesKept w0 w) →
      PendingIn P (w.completeAt i fate) ∧ FilesKept w0 (w.completeAt i fate) :=
    fun _ i fate h => ⟨h.1.completeAt i fate, h.2.completeAt hP h.1 i fate⟩
  constructor
  · intro e he w r w' hw hx
    refine ⟨(stable_pendingIn P).next e he w r w' hw.1 hx, ?_⟩
    by_cases hi : ∃ q, e = .issue q
    · obtain ⟨q, rfl⟩ := hi
      have hb := background_preserves _ hcongr hstep (fun _ => true) w.pending.length w hw
      rcases (he : P q ∨ q.instant = true) with hq | hq
      · obtain ⟨id, rfl⟩ := hP q hq
        obtain ⟨-, hd, -⟩ := exec_issue_inv hx
        unfold FilesKept
        rw [hd]
        exact hb.2
      · obtain ⟨-, rfl⟩ := exec_issue_instant_inv hx hq
        cases q with
        | close id =>
          have hget : (w.issuedAt (.close id)).pending[(beforeIssue w).pending.length]? =
              some ⟨(beforeIssue w).next, .close id, (beforeIssue w).disk.mark (.close id)⟩ := by
            simp [beforeIssue]
          unfold FilesKept
          rw [(World.completeAt_disk _ _ _ _ hget).1]
          exact hb.2.trans (filesSame_complete_close _ _ _ _ _ _)
        | _ => simp at hq
    · exact (exec_preserves_next _ hcongr hstep (fun q h => hi ⟨q, h⟩) hx hw).2
  · intro e _ w w' hw hx
    by_cases hi : ∃ q, e = .issue q
    · obtain ⟨q, rfl⟩ := hi
      exact absurd hx (exec_issue_ne_crash w w' q)
    · exact exec_preserves_crash _ hcongr hstep (fun q h => hi ⟨q, h⟩) hx hw

end Commonware.Runtime
