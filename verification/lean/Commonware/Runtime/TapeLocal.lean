import Commonware.Runtime.CrashContentLaws
import Commonware.Runtime.PermuteLaws
import Commonware.Core.PendingLaws

/-!
# The oracle is read in order

A step reads the oracle answers from its position up to the position it leaves, and no other
answer. Two tapes that agree on those answers give the same step. So a run depends only on the
answers below the position it reaches, and the answers after it are free.

```text
 tape    a0 ... a(p-1) | a(p) ... a(p'-1) | a(p') ...
         read before     read by the step   not read
 step    w.pos = p                          w'.pos = p'
```

`World.exec_local` states it for one effect. `Disk.complete_local` is the part a completion
owes: `Disk.complete` reads `choice j` only below the number of answers it reports as used.
-/

namespace Commonware.Runtime

/-- The cuts of `choiceCuts c k` below `n` read the answers of `c` below `k + 2 n` only. -/
theorem choiceCuts_local {c c' : Nat → Nat} {k n : Nat} (h : ∀ j < k + 2 * n, c' j = c j)
    (i : Nat) (hi : i < n) : choiceCuts c k i = choiceCuts c' k i := by
  simp only [choiceCuts]
  rw [h (k + 2 * i) (by omega), h (k + 2 * i + 1) (by omega)]

/-- A crash view of the mutations in flight reads only the answers it reports as used. -/
theorem readView_local {f : File} {id : Nat} {inflight : List Request} {c c' : Nat → Nat}
    (h : ∀ j < (readView f id inflight c).2, c' j = c j) :
    readView f id inflight c' = readView f id inflight c := by
  unfold readView at h ⊢
  dsimp only at h ⊢
  split
  · rfl
  · rename_i hne
    simp only [ite_eq_right hne] at h
    have h0 := h 0 (by omega)
    rw [h0]
    congr 1
    apply crashLog_congr
    intro i hi
    rw [permute_length] at hi
    exact (choiceCuts_local (k := 1) (n := (List.filterMap (Request.mutationOn id)
      inflight).length) (fun j hj => h j (by omega)) i hi).symm

theorem Disk.completeRead_local {d : Disk} {id offset len : Nat} {fate : Option Nat}
    {inflight : List Request} {c c' : Nat → Nat}
    (h : ∀ j < (d.completeRead id offset len fate inflight c).2.2, c' j = c j) :
    d.completeRead id offset len fate inflight c' = d.completeRead id offset len fate inflight c
    := by
  unfold Disk.completeRead at h ⊢
  cases hh : d.handle? id with
  | none => rfl
  | some f =>
    simp only [hh] at h ⊢
    cases fate with
    | some _ => rfl
    | none =>
      simp only at h ⊢
      split
      · rfl
      · rename_i hov
        simp only [ite_eq_right hov] at h
        rcases hp : readView f id inflight c with ⟨view, u⟩
        simp only [hp] at h
        have hu : ∀ j < u, c' j = c j := fun j hj =>
          h j (by split <;> (try split) <;> (try split) <;> simp <;> omega)
        have hv : readView f id inflight c' = (view, u) := by
          rw [← hp]
          exact readView_local fun j hj => hu j (by rw [hp] at hj; exact hj)
        rw [hv]
        dsimp only
        by_cases hA : offset + len ≤ view.size
        · simp [hA]
        · by_cases hB : len = 0
          · by_cases hF0 : fileMax < offset + dataOffset
            · have h' := h u (by rw [if_neg hA, if_pos hB, if_pos hF0]; exact Nat.lt_succ_self u)
              simp [hA, hB, hF0, h']
            · simp [hA, hB, hF0]
          · by_cases hF : fileMax < offset + dataOffset + len
            · have h' := h u (by simp [hA, hB, hF])
              simp [hA, hB, hF, h']
            · simp [hA, hB, hF]

theorem Disk.completeWrite_local {d : Disk} {id offset : Nat} {bytes : Bytes} {sync : Bool}
    {fate : Option Nat} {c c' : Nat → Nat}
    (h : ∀ j < (d.completeWrite id offset bytes sync fate c).2.2, c' j = c j) :
    d.completeWrite id offset bytes sync fate c' = d.completeWrite id offset bytes sync fate c
    := by
  unfold Disk.completeWrite at h ⊢
  cases hh : d.handle? id with
  | none => rfl
  | some f =>
    simp only [hh] at h ⊢
    by_cases hz : bytes.size = 0
    · simp only [ite_eq_left hz] at h ⊢
      cases fate with
      | some _ => rfl
      | none =>
        simp only at h ⊢
        by_cases hfar : fileMax < offset + dataOffset
        · simp only [ite_eq_left hfar]
        · simp only [ite_eq_right hfar] at h ⊢
          by_cases hs : (sync && f.name.isNone) = true
          · simp only [ite_eq_left hs] at h ⊢
            rw [h 0 (by omega)]
          · simp only [ite_eq_right hs]
    · simp only [ite_eq_right hz] at h ⊢
      by_cases hmax : fileMax < offset + dataOffset + bytes.size
      · simp only [ite_eq_left hmax]
      · simp only [ite_eq_right hmax] at h ⊢
        cases fate with
        | some _ =>
          simp only at h ⊢
          rw [h 0 (by omega), h 1 (by omega)]
        | none =>
          simp only at h ⊢
          by_cases hs : (sync && f.name.isNone) = true
          · simp only [ite_eq_left hs] at h ⊢
            rw [h 0 (by split <;> exact Nat.succ_pos _)]
          · simp only [ite_eq_right hs]

theorem Disk.completeResize_local {d : Disk} {id len : Nat} {fate : Option Nat}
    {c c' : Nat → Nat} (h : ∀ j < (d.completeResize id len fate c).2.2, c' j = c j) :
    d.completeResize id len fate c' = d.completeResize id len fate c := by
  unfold Disk.completeResize at h ⊢
  cases hh : d.handle? id with
  | none => rfl
  | some f =>
    simp only [hh] at h ⊢
    cases fate with
    | some _ =>
      simp only at h ⊢
      rw [h 0 (by omega)]
    | none => rfl

theorem Disk.completeSync_local {d : Disk} {id mark : Nat} {fate : Option Nat}
    {c c' : Nat → Nat} (h : ∀ j < (d.completeSync id mark fate c).2.2, c' j = c j) :
    d.completeSync id mark fate c' = d.completeSync id mark fate c := by
  unfold Disk.completeSync at h ⊢
  cases hh : d.handle? id with
  | none => rfl
  | some f =>
    simp only [hh] at h ⊢
    cases fate with
    | some _ => rfl
    | none =>
      simp only at h ⊢
      split
      · rename_i hn
        simp only [ite_eq_left hn] at h
        rw [h 0 (by split <;> exact Nat.succ_pos _)]
      · rfl

theorem Disk.failOpen_local {d : Disk} {partition : String} {name : Bytes} {vlo vhi : Nat}
    {c c' : Nat → Nat} (h : ∀ j < (d.failOpen partition name vlo vhi c).2, c' j = c j) :
    d.failOpen partition name vlo vhi c' = d.failOpen partition name vlo vhi c := by
  unfold Disk.failOpen at h ⊢
  split
  · rfl
  · rename_i hv
    simp only [ite_eq_right hv] at h
    cases hf : d.find ⟨partition, name⟩ with
    | none =>
      simp only [hf] at h ⊢
      have h0 : c' 0 = c 0 := by
        apply h 0
        rcases hc : c 0 with _ | _ | _ | n <;> simp
      rw [h0]
      rcases hc : c 0 with _ | _ | _ | n
      · rfl
      · rfl
      · rfl
      · simp only [hc] at h
        rw [h 1 (by simp)]
    | some p =>
      obtain ⟨i, g⟩ := p
      simp only [hf] at h ⊢
      split
      · rename_i hn
        simp only [ite_eq_left hn] at h
        have h0 : c' 0 = c 0 := h 0 (by split <;> exact Nat.succ_pos _)
        rw [h0]
        split
        · rfl
        · rename_i hc0
          simp only [ite_eq_right hc0] at h
          rw [h 1 (by simp)]
      · rfl

theorem Disk.completeRemove_local {d : Disk} {partition : String} {name : Option Bytes}
    {fate : Option Nat} {c c' : Nat → Nat}
    (h : ∀ j < (d.completeRemove partition name fate c).2.2, c' j = c j) :
    d.completeRemove partition name fate c' = d.completeRemove partition name fate c := by
  unfold Disk.completeRemove at h ⊢
  cases fate with
  | some _ =>
    simp only at h ⊢
    split
    · rfl
    · rename_i hv
      simp only [ite_eq_right hv] at h
      cases name with
      | some _ =>
        simp only at h ⊢
        rw [h 0 (by split <;> exact Nat.succ_pos _)]
      | none =>
        simp only at h ⊢
        rw [h 0 (by omega), h 1 (by omega)]
  | none => rfl

theorem Disk.completeScan_local {d : Disk} {partition : String} {fate : Option Nat}
    {c c' : Nat → Nat} (h : ∀ j < (d.completeScan partition fate c).2.2, c' j = c j) :
    d.completeScan partition fate c' = d.completeScan partition fate c := by
  unfold Disk.completeScan at h ⊢
  cases fate with
  | some _ => rfl
  | none =>
    simp only at h ⊢
    split
    · rfl
    · rename_i hv
      simp only [ite_eq_right hv] at h
      split
      · rfl
      · rename_i hp
        simp only [ite_eq_right hp] at h
        rw [h 0 (by simp)]

/-- A crash view after a reopen reads only the cuts of the logged mutations. -/
theorem File.reopen_local {f : File} {cuts cuts' : Nat → Cut}
    (h : ∀ i < f.log.length, cuts' i = cuts i) : f.reopen cuts' = f.reopen cuts := by
  simp only [File.reopen]
  rw [crashLog_congr cuts' cuts f.durable f.log h]

theorem Disk.completeOpen_local {d : Disk} {partition : String} {name : Bytes} {vlo vhi : Nat}
    {fate : Option Nat} {inflight : List Request} {c c' : Nat → Nat}
    (h : ∀ j < (d.completeOpen partition name vlo vhi fate inflight c).2.2, c' j = c j) :
    d.completeOpen partition name vlo vhi fate inflight c' =
      d.completeOpen partition name vlo vhi fate inflight c := by
  unfold Disk.completeOpen at h ⊢
  dsimp only at h ⊢
  cases fate with
  | some _ =>
    simp only at h ⊢
    rcases hq : d.failOpen partition name vlo vhi c with ⟨d', u⟩
    rw [hq] at h
    rw [Disk.failOpen_local (c := c) (c' := c') (by rw [hq]; exact h), hq]
  | none =>
    simp only at h ⊢
    split
    · rfl
    · rename_i hv
      simp only [ite_eq_right hv] at h
      cases hf : d.find ⟨partition, name⟩ with
      | none =>
        simp only [hf] at h ⊢
        split
        · rfl
        · rename_i hlt
          simp only [ite_eq_right hlt] at h
          rw [h 0 (by omega)]
      | some q =>
        obtain ⟨i, g⟩ := q
        simp only [hf] at h ⊢
        cases hver : g.version with
        | none =>
          simp only [hver] at h ⊢
          split
          · rfl
          · rename_i hlt
            simp only [ite_eq_right hlt] at h
            rw [h 0 (by omega)]
        | some v =>
          simp only [hver] at h ⊢
          split
          · rfl
          · rename_i h1
            simp only [ite_eq_right h1] at h
            split
            · rfl
            · rename_i h2
              simp only [ite_eq_right h2] at h
              split
              · rfl
              · rename_i h3
                simp only [ite_eq_right h3] at h
                rw [File.reopen_local (cuts := choiceCuts c 0) (cuts' := choiceCuts c' 0)
                  (fun i hi => (choiceCuts_local (k := 0) (n := g.log.length)
                    (fun j hj => h j (by omega)) i hi).symm)]

/-- A completion reads only the answers it reports as used. -/
theorem Disk.complete_local {d : Disk} {req : Request} {mark : Nat} {fate : Option Nat}
    {inflight : List Request} {c c' : Nat → Nat}
    (h : ∀ j < (d.complete req mark fate inflight c).2.2, c' j = c j) :
    d.complete req mark fate inflight c' = d.complete req mark fate inflight c := by
  cases req <;> simp only [Disk.complete] at h ⊢
  · exact Disk.completeOpen_local h
  · exact Disk.completeRemove_local h
  · exact Disk.completeScan_local h
  · exact Disk.completeRead_local h
  · exact Disk.completeWrite_local h
  · exact Disk.completeResize_local h
  · exact Disk.completeSync_local h

end Commonware.Runtime

namespace World

open Commonware Commonware.Runtime

/-- The world with the oracle `τ` in place of its own. -/
def withTape (w : World) (τ : Nat → Nat) : World := { w with tape := τ }

@[simp] theorem withTape_tape (w : World) (τ : Nat → Nat) : (w.withTape τ).tape = τ := rfl
@[simp] theorem withTape_pos (w : World) (τ : Nat → Nat) : (w.withTape τ).pos = w.pos := rfl
@[simp] theorem withTape_disk (w : World) (τ : Nat → Nat) : (w.withTape τ).disk = w.disk := rfl
@[simp] theorem withTape_pending (w : World) (τ : Nat → Nat) :
    (w.withTape τ).pending = w.pending := rfl
@[simp] theorem withTape_done (w : World) (τ : Nat → Nat) : (w.withTape τ).done = w.done := rfl
@[simp] theorem withTape_next (w : World) (τ : Nat → Nat) : (w.withTape τ).next = w.next := rfl
@[simp] theorem withTape_self (w : World) : w.withTape w.tape = w := rfl
@[simp] theorem withTape_withTape (w : World) (τ τ' : Nat → Nat) :
    (w.withTape τ).withTape τ' = w.withTape τ' := rfl

/-- One round of a background pass, with the two answers it reads written out. -/
theorem background_succ (allow : Pending → Bool) (n : Nat) (w : World) :
    w.background allow (n + 1) =
      if (w.eligible allow).isEmpty then w
      else if w.tape w.pos = 0 then { w with pos := w.pos + 1 }
      else background allow n (({ w with pos := w.pos + 1 + 1 } : World).completeAt
        ((w.eligible allow).getD ((w.tape w.pos - 1) % (w.eligible allow).length) 0)
        (if w.tape (w.pos + 1) = 0 then none else some (w.tape (w.pos + 1) - 1))) := rfl

theorem background_pos_le (allow : Pending → Bool) :
    ∀ (n : Nat) (w : World), w.pos ≤ (w.background allow n).pos
  | 0, _ => Nat.le_refl _
  | n + 1, w => by
    rw [background_succ]
    split
    · exact Nat.le_refl _
    · split
      · exact Nat.le_succ _
      · have ha : w.pos ≤ ({ w with pos := w.pos + 1 + 1 } : World).pos :=
          Nat.le_add_right w.pos 2
        exact Nat.le_trans ha (Nat.le_trans (completeAt_pos_le _ _ _) (background_pos_le allow n _))

theorem background_tape_eq (allow : Pending → Bool) :
    ∀ (n : Nat) (w : World), (w.background allow n).tape = w.tape
  | 0, _ => rfl
  | n + 1, w => by
    rw [background_succ]
    split
    · rfl
    · split
      · rfl
      · rw [background_tape_eq allow n, completeAt_tape]

/-- A completion with a tape that agrees on the answers it reads. -/
theorem completeAt_local {w : World} {i : Nat} {fate : Option Nat} {τ : Nat → Nat}
    (h : ∀ j, w.pos ≤ j → j < (w.completeAt i fate).pos → τ j = w.tape j) :
    (w.withTape τ).completeAt i fate = (w.completeAt i fate).withTape τ := by
  unfold completeAt at h ⊢
  cases hp : w.pending[i]? with
  | none => simp only [withTape_pending, hp]
  | some p =>
    simp only [withTape_pending, hp] at h ⊢
    rcases hq : w.disk.complete p.req p.mark fate ((w.pending.eraseIdx i).map (·.req))
      (fun j => w.peek j) with ⟨reply, disk, used⟩
    rw [hq] at h
    simp only at h
    have hc := Disk.complete_local (d := w.disk) (req := p.req) (mark := p.mark) (fate := fate)
      (inflight := (w.pending.eraseIdx i).map (·.req)) (c := fun j => w.peek j)
      (c' := fun j => (w.withTape τ).peek j)
      (by
        rw [hq]
        intro j hj
        simp only at hj
        exact h (w.pos + j) (by omega) (by omega))
    simp only [withTape_disk] at hc ⊢
    rw [hc, hq]
    rfl

/-- A background pass with a tape that agrees on the answers it reads. -/
theorem background_local (allow : Pending → Bool) :
    ∀ (n : Nat) (w : World) (τ : Nat → Nat),
      (∀ j, w.pos ≤ j → j < (w.background allow n).pos → τ j = w.tape j) →
      (w.withTape τ).background allow n = (w.background allow n).withTape τ
  | 0, _, _, _ => rfl
  | n + 1, w, τ, h => by
    rw [background_succ] at h
    rw [background_succ, background_succ]
    have he : (w.withTape τ).eligible allow = w.eligible allow := rfl
    simp only [he, withTape_tape, withTape_pos]
    by_cases hne : (w.eligible allow).isEmpty
    · rw [ite_eq_left hne, ite_eq_left hne]
    · rw [ite_eq_right hne] at h
      rw [ite_eq_right hne, ite_eq_right hne]
      by_cases hk : w.tape w.pos = 0
      · rw [ite_eq_left hk] at h
        have h0 : τ w.pos = w.tape w.pos := h _ (Nat.le_refl _) (by simp)
        rw [h0, ite_eq_left hk, ite_eq_left hk]
        rfl
      · rw [ite_eq_right hk] at h
        generalize hidx : (w.eligible allow).getD ((w.tape w.pos - 1) %
          (w.eligible allow).length) 0 = idx at h
        generalize hfate : (if w.tape (w.pos + 1) = 0 then none
          else some (w.tape (w.pos + 1) - 1)) = fate at h
        have hc := completeAt_pos_le ({ w with pos := w.pos + 1 + 1 } : World) idx fate
        have hb := background_pos_le allow n
          ((({ w with pos := w.pos + 1 + 1 } : World)).completeAt idx fate)
        simp only at hc
        have h0 : τ w.pos = w.tape w.pos := h _ (Nat.le_refl _) (by omega)
        have h1 : τ (w.pos + 1) = w.tape (w.pos + 1) := h _ (by omega) (by omega)
        simp only [h0, h1, ite_eq_right hk]
        rw [hidx, hfate]
        show background allow n
          (((({ w with pos := w.pos + 1 + 1 } : World)).withTape τ).completeAt idx fate) = _
        rw [completeAt_local (w := ({ w with pos := w.pos + 1 + 1 } : World))
          (fun j hj1 hj2 => h j (by have : w.pos + 1 + 1 ≤ j := hj1; omega) (by omega))]
        rw [background_local allow n _ τ (fun j hj1 hj2 => by
          rw [completeAt_tape]
          exact h j (by omega) hj2)]

theorem completeNow_pos_le (w : World) (t : Nat) (fate : Option Nat) :
    w.pos ≤ (w.completeNow t fate).pos := by
  unfold completeNow
  split
  · exact completeAt_pos_le _ _ _
  · exact Nat.le_refl _

theorem completeNow_tape (w : World) (t : Nat) (fate : Option Nat) :
    (w.completeNow t fate).tape = w.tape := by
  unfold completeNow
  split
  · exact completeAt_tape _ _ _
  · rfl

theorem completeNow_local {w : World} {t : Nat} {fate : Option Nat} {τ : Nat → Nat}
    (h : ∀ j, w.pos ≤ j → j < (w.completeNow t fate).pos → τ j = w.tape j) :
    (w.withTape τ).completeNow t fate = (w.completeNow t fate).withTape τ := by
  unfold completeNow at h ⊢
  simp only [withTape_pending]
  cases hf : w.pending.findIdx? (·.ticket == t) with
  | none => rfl
  | some i =>
    simp only [hf] at h ⊢
    exact completeAt_local h

theorem foldl_completeNow_pos_le : ∀ (l : List Pending) (w : World),
    w.pos ≤ (l.foldl (fun w q => w.completeNow q.ticket none) w).pos
  | [], _ => Nat.le_refl _
  | q :: l, w => Nat.le_trans (completeNow_pos_le w q.ticket none)
      (foldl_completeNow_pos_le l (w.completeNow q.ticket none))

theorem foldl_completeNow_tape : ∀ (l : List Pending) (w : World),
    (l.foldl (fun w q => w.completeNow q.ticket none) w).tape = w.tape
  | [], _ => rfl
  | q :: l, w => by
    rw [List.foldl_cons, foldl_completeNow_tape l, completeNow_tape]

theorem foldl_completeNow_local : ∀ (l : List Pending) (w : World) (τ : Nat → Nat),
    (∀ j, w.pos ≤ j → j < (l.foldl (fun w q => w.completeNow q.ticket none) w).pos →
      τ j = w.tape j) →
    l.foldl (fun w q => w.completeNow q.ticket none) (w.withTape τ) =
      (l.foldl (fun w q => w.completeNow q.ticket none) w).withTape τ
  | [], _, _, _ => rfl
  | q :: l, w, τ, h => by
    simp only [List.foldl_cons] at h ⊢
    have hle := foldl_completeNow_pos_le l (w.completeNow q.ticket none)
    have hle' := completeNow_pos_le w q.ticket none
    rw [completeNow_local (fun j h1 h2 => h j h1 (by omega))]
    exact foldl_completeNow_local l _ τ (fun j h1 h2 => by
      rw [completeNow_tape]
      exact h j (by omega) h2)

theorem drain_pos_le (sel : Pending → Bool) (w : World) : w.pos ≤ (w.drain sel).pos :=
  foldl_completeNow_pos_le _ _

theorem drain_tape (sel : Pending → Bool) (w : World) : (w.drain sel).tape = w.tape :=
  foldl_completeNow_tape _ _

theorem drain_local {sel : Pending → Bool} {w : World} {τ : Nat → Nat}
    (h : ∀ j, w.pos ≤ j → j < (w.drain sel).pos → τ j = w.tape j) :
    (w.withTape τ).drain sel = (w.drain sel).withTape τ := by
  unfold drain at h ⊢
  simp only [withTape_pending]
  exact foldl_completeNow_local _ _ _ h

theorem completeTicket_pos_le (w : World) (t : Nat) (fate : Option Nat) :
    w.pos ≤ (w.completeTicket t fate).pos := by
  unfold completeTicket
  split
  · exact Nat.le_refl _
  · exact Nat.le_trans (background_pos_le _ _ _) (Nat.le_trans (drain_pos_le _ _)
      (completeNow_pos_le _ _ _))

theorem completeTicket_tape (w : World) (t : Nat) (fate : Option Nat) :
    (w.completeTicket t fate).tape = w.tape := by
  unfold completeTicket
  split
  · rfl
  · rw [completeNow_tape, drain_tape, background_tape_eq]

theorem completeTicket_local {w : World} {t : Nat} {fate : Option Nat} {τ : Nat → Nat}
    (h : ∀ j, w.pos ≤ j → j < (w.completeTicket t fate).pos → τ j = w.tape j) :
    (w.withTape τ).completeTicket t fate = (w.completeTicket t fate).withTape τ := by
  unfold completeTicket at h ⊢
  simp only [withTape_pending, withTape_disk]
  cases hf : w.pending.find? (·.ticket == t) with
  | none => rfl
  | some p =>
    simp only [hf] at h ⊢
    generalize (fun q : Pending => q.ticket != t && w.disk.drains p.req q.req) = sel at h ⊢
    have h1 := background_pos_le sel w.pending.length w
    have h2 := drain_pos_le sel (w.background sel w.pending.length)
    have h3 := completeNow_pos_le ((w.background sel w.pending.length).drain sel) t fate
    rw [background_local sel _ w τ (fun j a b => h j a (by omega))]
    rw [drain_local (fun j a b => by rw [background_tape_eq]; exact h j (by omega) (by omega))]
    rw [completeNow_local (fun j a b => by
      rw [drain_tape, background_tape_eq]; exact h j (by omega) b)]

theorem weakStep_withTape (w : World) (τ : Nat → Nat) (p : List Bool) (op : WeakOp) :
    (w.withTape τ).weakStep p op = ((w.weakStep p op).1, (w.weakStep p op).2.withTape τ) := by
  cases op <;> rfl

theorem reply?_withTape (w : World) (τ : Nat → Nat) (t : Nat) :
    (w.withTape τ).reply? t = w.reply? t := rfl

@[simp] theorem withTape_update_pos (w : World) (τ : Nat → Nat) (n : Nat) :
    ({ w.withTape τ with pos := n } : World) = ({ w with pos := n } : World).withTape τ := rfl

/-- A wait, with the background pass named and the answers it reads written out. -/
theorem exec_wait_of {w wb : World} {t : Nat}
    (hb : w.background (fun p => p.ticket != t) w.pending.length = wb) :
    w.exec (.wait t) =
      if wb.tape wb.pos = 1 then .crash { wb with pos := wb.pos + 1 }
      else
        match (({ wb with pos := wb.pos + 1 } : World).completeTicket t
            (if wb.tape wb.pos = 0 then none else some (wb.tape wb.pos - 2))).reply? t with
        | some reply => .next reply (({ wb with pos := wb.pos + 1 } : World).completeTicket t
            (if wb.tape wb.pos = 0 then none else some (wb.tape wb.pos - 2)))
        | none => .hang := by
  subst hb
  rfl

/-- An effect that returns reads only the answers between its start and its end. -/
theorem exec_local_next {e : Eff} {w w' : World} {x : e.Resp} (hx : w.exec e = .next x w')
    {τ : Nat → Nat} (h : ∀ j, w.pos ≤ j → j < w'.pos → τ j = w.tape j) :
    (w.withTape τ).exec e = .next x (w'.withTape τ) := by
  cases e with
  | draw =>
    simp only [exec, draw, Exec.next.injEq] at hx ⊢
    obtain ⟨rfl, rfl⟩ := hx
    exact ⟨(h w.pos (Nat.le_refl _) (by simp)), rfl⟩
  | emit ev =>
    simp only [exec, Exec.next.injEq] at hx ⊢
    obtain ⟨-, rfl⟩ := hx
    exact ⟨trivial, rfl⟩
  | issue r =>
    cases hi : r.instant
    · simp only [exec, hi, Bool.false_eq_true, ite_false, Exec.next.injEq] at hx ⊢
      obtain ⟨rfl, rfl⟩ := hx
      simp only [withTape_pending]
      rw [background_local _ _ w τ (fun j a b => h j a b)]
      exact ⟨rfl, rfl⟩
    · simp only [exec, hi, ite_true, Exec.next.injEq] at hx ⊢
      obtain ⟨rfl, rfl⟩ := hx
      simp only [withTape_pending]
      rw [background_local _ _ w τ
        (fun j a b => h j a (Nat.lt_of_lt_of_le b (completeAt_pos_le (w.issuedAt r) _ _)))]
      refine ⟨rfl, ?_⟩
      have ht := background_tape_eq (fun _ => true) w.pending.length w
      exact completeAt_local (w := w.issuedAt r) fun j a b => by
        rw [ht]
        exact h j (Nat.le_trans (background_pos_le _ _ _) a) b
  | poll t =>
    simp only [exec, Exec.next.injEq] at hx ⊢
    obtain ⟨rfl, rfl⟩ := hx
    simp only [withTape_pending]
    rw [background_local _ _ w τ (fun j a b => h j a b)]
    exact ⟨rfl, rfl⟩
  | cell op =>
    simp only [exec] at hx ⊢
    cases hs : op.step w.cells with
    | none => rw [hs] at hx; cases hx
    | some q =>
      rw [hs] at hx
      simp only [Exec.next.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      have hc : (w.withTape τ).cells = w.cells := rfl
      rw [hc, hs]
      rfl
  | yield =>
    simp only [exec, draw] at hx ⊢
    by_cases hd : w.tape w.pos = 1
    · simp only [hd, ↓reduceIte] at hx; cases hx
    · simp only [hd, ↓reduceIte] at hx
      simp only [Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      simp only [withTape_tape, withTape_pos, h w.pos (Nat.le_refl _) (by simp), hd, ↓reduceIte]
      rfl
  | tls key put =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨rfl, rfl⟩ := hx
    cases put <;> rfl
  | task op =>
    cases op with
    | panicking =>
      simp only [exec, Exec.next.injEq] at hx ⊢
      obtain ⟨rfl, rfl⟩ := hx
      exact ⟨rfl, rfl⟩
    | sleep =>
      simp only [exec, draw] at hx ⊢
      by_cases hd : w.tape w.pos = 1
      · simp only [hd, ↓reduceIte] at hx; cases hx
      · by_cases hd2 : w.tape w.pos = 2
        · simp only [hd, hd2, ↓reduceIte] at hx; cases hx
        · simp only [hd, hd2, ↓reduceIte] at hx
          simp only [Exec.next.injEq] at hx
          obtain ⟨-, rfl⟩ := hx
          simp only [withTape_tape, withTape_pos, h w.pos (Nat.le_refl _) (by simp), hd, hd2,
            ↓reduceIte]
          rfl
  | weak p op =>
    simp only [exec, Exec.next.injEq] at hx ⊢
    obtain ⟨rfl, rfl⟩ := hx
    rw [weakStep_withTape]
    exact ⟨rfl, rfl⟩
  | wait t =>
    have hb : w.background (fun p => p.ticket != t) w.pending.length =
      w.background (fun p => p.ticket != t) w.pending.length := rfl
    generalize hwb : w.background (fun p => p.ticket != t) w.pending.length = wb at hb
    have hbpos : w.pos ≤ wb.pos := hwb ▸ background_pos_le _ _ _
    have hbtape : wb.tape = w.tape := hwb ▸ background_tape_eq _ _ _
    rw [exec_wait_of hwb] at hx
    have hbl := background_local (fun p => p.ticket != t) w.pending.length w τ
    rw [hwb] at hbl
    by_cases hd : wb.tape wb.pos = 1
    · rw [ite_eq_left hd] at hx; cases hx
    · rw [ite_eq_right hd] at hx
      generalize hc : ({ wb with pos := wb.pos + 1 } : World).completeTicket t
        (if wb.tape wb.pos = 0 then none else some (wb.tape wb.pos - 2)) = wc at hx
      have hcpos : wb.pos + 1 ≤ wc.pos := by
        have := completeTicket_pos_le ({ wb with pos := wb.pos + 1 } : World) t
          (if wb.tape wb.pos = 0 then none else some (wb.tape wb.pos - 2))
        rw [hc] at this
        exact this
      split at hx
      · rename_i reply hr
        simp only [Exec.next.injEq] at hx
        obtain ⟨rfl, rfl⟩ := hx
        have h0 : τ wb.pos = wb.tape wb.pos := by
          rw [hbtape]; exact h _ hbpos (by omega)
        have hl := hbl (fun j a b => h j a (by omega))
        rw [exec_wait_of hl]
        simp only [withTape_update_pos]
        simp only [withTape_tape, withTape_pos, h0, ite_eq_right hd]
        rw [completeTicket_local (w := ({ wb with pos := wb.pos + 1 } : World)) (fun j a b => by
          rw [hbtape]
          exact h j (by have : wb.pos + 1 ≤ j := a; omega) (by rw [← hc]; exact b)), hc]
        simp only [reply?_withTape, hr]
      · cases hx

/-- An effect at which the process dies reads only the answers between its start and the cut. -/
theorem exec_local_crash {e : Eff} {w w' : World} (hx : w.exec e = .crash w')
    {τ : Nat → Nat} (h : ∀ j, w.pos ≤ j → j < w'.pos → τ j = w.tape j) :
    (w.withTape τ).exec e = .crash (w'.withTape τ) := by
  cases e with
  | yield =>
    simp only [exec, draw] at hx ⊢
    by_cases hd : w.tape w.pos = 1
    · simp only [hd, ↓reduceIte] at hx
      simp only [Exec.crash.injEq] at hx
      subst hx
      simp only [withTape_tape, withTape_pos, h w.pos (Nat.le_refl _) (by simp), hd, ↓reduceIte]
      rfl
    · simp only [hd, ↓reduceIte] at hx; cases hx
  | tls key put => simp [exec] at hx
  | task op =>
    cases op with
    | panicking => simp [exec] at hx
    | sleep =>
      simp only [exec, draw] at hx ⊢
      by_cases hd : w.tape w.pos = 1
      · simp only [hd, ↓reduceIte] at hx
        simp only [Exec.crash.injEq] at hx
        subst hx
        simp only [withTape_tape, withTape_pos, h w.pos (Nat.le_refl _) (by simp), hd, ↓reduceIte]
        rfl
      · by_cases hd2 : w.tape w.pos = 2
        · simp only [hd, hd2, ↓reduceIte] at hx; cases hx
        · simp only [hd, hd2, ↓reduceIte] at hx; cases hx
  | wait t =>
    generalize hwb : w.background (fun p => p.ticket != t) w.pending.length = wb
    have hbpos : w.pos ≤ wb.pos := hwb ▸ background_pos_le _ _ _
    have hbtape : wb.tape = w.tape := hwb ▸ background_tape_eq _ _ _
    rw [exec_wait_of hwb] at hx
    have hbl := background_local (fun p => p.ticket != t) w.pending.length w τ
    rw [hwb] at hbl
    by_cases hd : wb.tape wb.pos = 1
    · rw [ite_eq_left hd] at hx
      simp only [Exec.crash.injEq] at hx
      subst hx
      have h0 : τ wb.pos = wb.tape wb.pos := by
        rw [hbtape]; exact h _ hbpos (by simp)
      have hl := hbl (fun j a b => h j a (by simp; omega))
      rw [exec_wait_of hl]
      simp only [withTape_update_pos]
      simp only [withTape_tape, withTape_pos, h0, ite_eq_left hd]
    · rw [ite_eq_right hd] at hx
      split at hx <;> cases hx
  | draw => simp [exec] at hx
  | emit _ => simp [exec] at hx
  | issue _ => simp [exec] at hx
  | poll _ => simp [exec] at hx
  | cell op =>
    simp only [exec] at hx
    split at hx <;> cases hx
  | weak _ _ => simp [exec] at hx

theorem exec_next_pos_le {e : Eff} {w w' : World} {x : e.Resp} (hx : w.exec e = .next x w') :
    w.pos ≤ w'.pos ∧ w'.tape = w.tape := by
  cases e with
  | draw =>
    simp only [exec, draw, Exec.next.injEq] at hx
    obtain ⟨_, rfl⟩ := hx
    exact ⟨Nat.le_succ _, rfl⟩
  | emit ev =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨_, rfl⟩ := hx
    exact ⟨Nat.le_refl _, rfl⟩
  | issue r =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨_, rfl⟩ := hx
    split
    · exact ⟨Nat.le_trans (background_pos_le _ _ _) (completeAt_pos_le (w.issuedAt r) _ _),
        (completeAt_tape (w.issuedAt r) _ _).trans (background_tape_eq _ _ _)⟩
    · exact ⟨background_pos_le _ _ _, background_tape_eq _ _ _⟩
  | poll t =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨_, rfl⟩ := hx
    exact ⟨background_pos_le _ _ _, background_tape_eq _ _ _⟩
  | cell op =>
    simp only [exec] at hx
    split at hx
    · simp only [Exec.next.injEq] at hx
      obtain ⟨_, rfl⟩ := hx
      exact ⟨Nat.le_refl _, rfl⟩
    · cases hx
  | yield =>
    simp only [exec, draw] at hx
    by_cases hd : w.tape w.pos = 1
    · simp only [hd, ↓reduceIte] at hx; cases hx
    · simp only [hd, ↓reduceIte] at hx
      simp only [Exec.next.injEq] at hx
      obtain ⟨_, rfl⟩ := hx
      exact ⟨Nat.le_succ _, rfl⟩
  | tls key put =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨_, rfl⟩ := hx
    cases put <;> exact ⟨Nat.le_refl _, rfl⟩
  | task op =>
    cases op with
    | panicking =>
      simp only [exec, Exec.next.injEq] at hx
      obtain ⟨_, rfl⟩ := hx
      exact ⟨Nat.le_refl _, rfl⟩
    | sleep =>
      simp only [exec, draw] at hx
      by_cases hd : w.tape w.pos = 1
      · simp only [hd, ↓reduceIte] at hx; cases hx
      · by_cases hd2 : w.tape w.pos = 2
        · simp only [hd, hd2, ↓reduceIte] at hx; cases hx
        · simp only [hd, hd2, ↓reduceIte] at hx
          simp only [Exec.next.injEq] at hx
          obtain ⟨_, rfl⟩ := hx
          exact ⟨Nat.le_succ _, rfl⟩
  | weak p op =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨_, rfl⟩ := hx
    obtain ⟨m, vs, he⟩ := w.weakStep_eq p op
    rw [he]
    exact ⟨Nat.le_refl _, rfl⟩
  | wait t =>
    generalize hwb : w.background (fun p => p.ticket != t) w.pending.length = wb
    have hbpos : w.pos ≤ wb.pos := hwb ▸ background_pos_le _ _ _
    have hbtape : wb.tape = w.tape := hwb ▸ background_tape_eq _ _ _
    rw [exec_wait_of hwb] at hx
    by_cases hd : wb.tape wb.pos = 1
    · rw [ite_eq_left hd] at hx; cases hx
    · rw [ite_eq_right hd] at hx
      split at hx
      · simp only [Exec.next.injEq] at hx
        obtain ⟨_, rfl⟩ := hx
        have := completeTicket_pos_le ({ wb with pos := wb.pos + 1 } : World) t
          (if wb.tape wb.pos = 0 then none else some (wb.tape wb.pos - 2))
        simp only at this
        refine ⟨by omega, ?_⟩
        rw [completeTicket_tape]
        exact hbtape
      · cases hx

theorem exec_crash_pos_le {e : Eff} {w w' : World} (hx : w.exec e = .crash w') :
    w.pos ≤ w'.pos ∧ w'.tape = w.tape := by
  cases e with
  | yield =>
    simp only [exec, draw] at hx
    by_cases hd : w.tape w.pos = 1
    · simp only [hd, ↓reduceIte] at hx
      simp only [Exec.crash.injEq] at hx
      subst hx
      exact ⟨Nat.le_succ _, rfl⟩
    · simp only [hd, ↓reduceIte] at hx; cases hx
  | tls key put => simp [exec] at hx
  | task op =>
    cases op with
    | panicking => simp [exec] at hx
    | sleep =>
      simp only [exec, draw] at hx
      by_cases hd : w.tape w.pos = 1
      · simp only [hd, ↓reduceIte] at hx
        simp only [Exec.crash.injEq] at hx
        subst hx
        exact ⟨Nat.le_succ _, rfl⟩
      · by_cases hd2 : w.tape w.pos = 2
        · simp only [hd, hd2, ↓reduceIte] at hx; cases hx
        · simp only [hd, hd2, ↓reduceIte] at hx; cases hx
  | wait t =>
    generalize hwb : w.background (fun p => p.ticket != t) w.pending.length = wb
    have hbpos : w.pos ≤ wb.pos := hwb ▸ background_pos_le _ _ _
    have hbtape : wb.tape = w.tape := hwb ▸ background_tape_eq _ _ _
    rw [exec_wait_of hwb] at hx
    by_cases hd : wb.tape wb.pos = 1
    · rw [ite_eq_left hd] at hx
      simp only [Exec.crash.injEq] at hx
      subst hx
      exact ⟨by simp; omega, hbtape⟩
    · rw [ite_eq_right hd] at hx
      split at hx <;> cases hx
  | draw => simp [exec] at hx
  | emit _ => simp [exec] at hx
  | issue _ => simp [exec] at hx
  | poll _ => simp [exec] at hx
  | cell op =>
    simp only [exec] at hx
    split at hx <;> cases hx
  | weak _ _ => simp [exec] at hx

end World
