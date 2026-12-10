import Commonware.Runtime.Healthy
import Commonware.Core.ExecLaws

/-!
# Every run has a healthy oracle

`M.Healthy m w` (`Runtime/Healthy.lean`) constrains only the answers of the oracle. It is never
vacuous: for every program and every world some tape of answers makes the run healthy
(`M.healthy_exists`). So a clause that holds on every healthy run speaks of every run of the code
in which the machine fails in none of the ways the runtime model allows.

The tape answers 0, except at a poll that finds its ticket pending. There its first answer
completes that ticket in the background pass of the poll:

```text
 effect at w                answers from w.pos    what they do
 poll t, t pending at i     i + 1, 0, 0, ...      the pass completes t without failure, then
                                                  stops: the poll finds its reply
 any other                  0, 0, ...             no failure, no death, every sleep woken, a
                                                  background pass completes nothing
```

The tape of one unfolding is built along its run (`Prog.heal`): each effect fixes the answers it
reads, and the effects after it fix only later answers (`Runtime/TapeLocal.lean`). Two
unfoldings of `m` go the same way where both go (`Prog.le`), so one tape serves all of them.
-/

namespace World

open Commonware Commonware.Runtime

/-! ## The answers for one effect -/

/-- The index of the pending request that effect `e` at `w` polls, if it is a poll and the
request is pending. -/
def pollIdx (w : World) : Eff → Option Nat
  | .poll t => w.pending.findIdx? (·.ticket == t)
  | _ => none

/-- The answers of a healthy oracle for effect `e` at `w`: the tape of `w` below its position,
zeros from it, and at a poll of a pending ticket a first answer that picks that ticket. -/
def stepTape (w : World) (e : Eff) : Nat → Nat := fun j =>
  if j < w.pos then w.tape j
  else match w.pollIdx e with
    | some i => if j = w.pos then i + 1 else 0
    | none => 0

theorem stepTape_lt {w : World} {e : Eff} {j : Nat} (h : j < w.pos) :
    w.stepTape e j = w.tape j := by
  simp [stepTape, h]

theorem stepTape_succ_le {w : World} {e : Eff} {j : Nat} (h : w.pos + 1 ≤ j) :
    w.stepTape e j = 0 := by
  simp only [stepTape, show ¬ j < w.pos by omega, ↓reduceIte]
  split
  · simp [show j ≠ w.pos by omega]
  · rfl

theorem stepTape_zeros {w : World} {e : Eff} (h : w.pollIdx e = none) :
    (w.withTape (w.stepTape e)).Zeros := fun i => by
  simp [stepTape, h, show ¬ (w.pos + i < w.pos) by omega]

theorem stepTape_poll {w : World} {e : Eff} {i : Nat} (h : w.pollIdx e = some i) :
    w.stepTape e w.pos = i + 1 := by
  simp [stepTape, h]

theorem eligible_true (w : World) :
    w.eligible (fun _ => true) = List.range w.pending.length := by
  unfold eligible
  apply List.filter_eq_self.mpr
  intro i hi
  rw [List.mem_range] at hi
  simp [List.getElem?_eq_getElem hi]

/-- The index of a poll names a pending entry of the polled ticket. -/
theorem pollIdx_spec {w : World} {t i : Nat} (h : w.pollIdx (.poll t) = some i) :
    ∃ p, w.pending[i]? = some p ∧ p.ticket = t := by
  simp only [pollIdx] at h
  obtain ⟨hi, hp, -⟩ := List.findIdx?_eq_some_iff_getElem.mp h
  exact ⟨w.pending[i], List.getElem?_eq_getElem hi, by simpa using hp⟩

theorem pollIdx_lt {w : World} {t i : Nat} (h : w.pollIdx (.poll t) = some i) :
    i < w.pending.length := by
  obtain ⟨p, hp, -⟩ := pollIdx_spec h
  exact (List.getElem?_eq_some_iff.mp hp).1

/-- With the answers of `stepTape`, the first round of the pass of a poll of a pending ticket
completes the entry at its index without failure. -/
theorem stepTape_round {w : World} {t i : Nat} (h : w.pollIdx (.poll t) = some i) :
    ∃ n, w.pending.length = n + 1 ∧
      (w.withTape (w.stepTape (.poll t))).background (fun _ => true) w.pending.length =
        ((({ w with pos := w.pos + 1 + 1 } : World).withTape (w.stepTape (.poll t))).completeAt
          i none).background (fun _ => true) n := by
  have hi := pollIdx_lt h
  refine ⟨w.pending.length - 1, by omega, ?_⟩
  conv => lhs; rw [show w.pending.length = (w.pending.length - 1) + 1 by omega]
  rw [background_succ]
  have hne : ((w.withTape (w.stepTape (.poll t))).eligible fun _ => true).isEmpty = false := by
    rw [eligible_true]
    simp only [withTape_pending, List.isEmpty_eq_false_iff, ne_eq, List.range_eq_nil]
    omega
  have h0 : (w.withTape (w.stepTape (.poll t))).tape (w.withTape (w.stepTape (.poll t))).pos =
      i + 1 := stepTape_poll h
  have h1 : (w.withTape (w.stepTape (.poll t))).tape
      ((w.withTape (w.stepTape (.poll t))).pos + 1) = 0 := stepTape_succ_le (Nat.le_refl _)
  have hidx : ((w.withTape (w.stepTape (.poll t))).eligible fun _ => true).getD
      ((i + 1 - 1) % ((w.withTape (w.stepTape (.poll t))).eligible fun _ => true).length) 0 =
        i := by
    rw [eligible_true]
    simp only [withTape_pending, List.length_range, Nat.add_sub_cancel, Nat.mod_eq_of_lt hi]
    simp [hi]
  simp only [hne, Bool.false_eq_true, ↓reduceIte, h0, Nat.add_one_ne_zero, h1, hidx]
  rfl

/-- The completion of the pending entry at `i` stores the reply of its ticket. -/
theorem reply?_completeAt_entry {w : World} {i : Nat} {p : Pending}
    (hp : w.pending[i]? = some p) (f : Option Nat) :
    ((w.completeAt i f).reply? p.ticket).isSome := by
  unfold completeAt
  simp only [hp, reply?, List.find?_append]
  cases w.done.find? (fun x => x.1 == p.ticket) <;> simp

/-- On the answers of `stepTape` every effect is healthy. -/
theorem stepTape_execOk (w : World) (e : Eff) : (w.withTape (w.stepTape e)).ExecOk e := by
  cases hp : w.pollIdx e with
  | none => exact (stepTape_zeros hp).execOk e
  | some i =>
    cases e with
    | poll t =>
      have hi := pollIdx_lt hp
      show BgOk (fun _ => true) w.pending.length (w.withTape (w.stepTape (.poll t)))
      rw [show w.pending.length = (w.pending.length - 1) + 1 by omega]
      intro _ _
      refine ⟨stepTape_succ_le (Nat.le_refl _), bgOk_of_zero ?_ _⟩
      rw [completeAt_tape]
      exact stepTape_succ_le (Nat.le_trans (by simp) (completeAt_pos_le _ _ _))
    | _ => simp [pollIdx] at hp

/-- On the answers of `stepTape` no poll misses. -/
theorem stepTape_missOf (w : World) (e : Eff) : (w.withTape (w.stepTape e)).missOf e = 0 := by
  cases e with
  | poll t =>
    unfold missOf
    cases hp : w.pollIdx (.poll t) with
    | none =>
      have hany : (w.pending.any (·.ticket == t)) = false := by
        simp only [pollIdx] at hp
        rw [List.findIdx?_eq_none_iff] at hp
        simpa using hp
      simp [hany]
    | some i =>
      obtain ⟨n, -, hb⟩ := stepTape_round hp
      obtain ⟨p, hpi, hpt⟩ := pollIdx_spec hp
      have hs := reply?_completeAt_entry (w := ({ w with pos := w.pos + 1 + 1 } : World).withTape
        (w.stepTape (.poll t))) (i := i) (p := p) hpi none
      obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hs
      rw [hpt] at hr
      have hr2 := reply?_background (fun _ => true) n _ t r hr
      have hr3 : ((w.withTape (w.stepTape (.poll t))).background (fun _ => true)
          w.pending.length).reply? t = some r := by
        rw [hb]
        exact hr2
      simp [hr3]
  | _ => rfl


/-! ## Health is read where the step reads -/

/-- A background pass is healthy with a tape that agrees on the answers the pass reads exactly
when it is healthy with the tape of `w`. -/
theorem bgOk_local (allow : Pending → Bool) :
    ∀ (n : Nat) (w : World) (τ : Nat → Nat),
      (∀ j, w.pos ≤ j → j < (w.background allow n).pos → τ j = w.tape j) →
      (BgOk allow n (w.withTape τ) ↔ BgOk allow n w)
  | 0, _, _, _ => Iff.rfl
  | n + 1, w, τ, h => by
    rw [background_succ] at h
    have he : (w.withTape τ).eligible allow = w.eligible allow := rfl
    simp only [BgOk, he, withTape_tape, withTape_pos]
    by_cases hne : (w.eligible allow).isEmpty = true
    · simp [hne]
    · rw [ite_eq_right hne] at h
      by_cases hk : w.tape w.pos = 0
      · have h0 : τ w.pos = w.tape w.pos :=
          h _ (Nat.le_refl _) (by rw [ite_eq_left hk]; exact Nat.lt_succ_self _)
        simp [hk, h0]
      · rw [ite_eq_right hk] at h
        have h0 : τ w.pos = w.tape w.pos := by
          refine h _ (Nat.le_refl _) (Nat.lt_of_lt_of_le ?_ (background_pos_le _ _ _))
          exact Nat.lt_of_lt_of_le (by show w.pos < w.pos + 1 + 1; omega) (completeAt_pos_le _ _ _)
        have h1 : τ (w.pos + 1) = w.tape (w.pos + 1) := by
          refine h _ (by omega) (Nat.lt_of_lt_of_le ?_ (background_pos_le _ _ _))
          exact Nat.lt_of_lt_of_le (by show w.pos + 1 < w.pos + 1 + 1; omega)
            (completeAt_pos_le _ _ _)
        rw [h0, h1]
        by_cases hf : w.tape (w.pos + 1) = 0
        · simp only [hf, ↓reduceIte] at h
          generalize hidx : (w.eligible allow).getD ((w.tape w.pos - 1) %
            (w.eligible allow).length) 0 = idx at h ⊢
          have hc := completeAt_pos_le ({ w with pos := w.pos + 1 + 1 } : World) idx none
          simp only at hc
          have hcl : (({ w with pos := w.pos + 1 + 1 } : World).withTape τ).completeAt idx none =
              (({ w with pos := w.pos + 1 + 1 } : World).completeAt idx none).withTape τ :=
            completeAt_local fun j a b => h j (by simp only at a; omega)
              (Nat.lt_of_lt_of_le b (background_pos_le _ _ _))
          have ih := bgOk_local allow n (({ w with pos := w.pos + 1 + 1 } : World).completeAt idx
            none) τ fun j a b => by
              rw [completeAt_tape]
              exact h j (by omega) b
          have key : BgOk allow n
              ((({ w with pos := w.pos + 1 + 1 } : World).withTape τ).completeAt idx none) ↔
              BgOk allow n (({ w with pos := w.pos + 1 + 1 } : World).completeAt idx none) := by
            rw [hcl]; exact ih
          exact imp_congr_right fun _ => imp_congr_right fun _ => and_congr_right fun _ => key
        · simp [hf]

theorem background_le_completeTicket (w : World) (t : Nat) (fate : Option Nat) (p : Pending)
    (hp : w.pending.find? (·.ticket == t) = some p) :
    (w.background (fun q => q.ticket != t && w.disk.drains p.req q.req) w.pending.length).pos ≤
      (w.completeTicket t fate).pos := by
  unfold completeTicket
  simp only [hp]
  exact Nat.le_trans (drain_pos_le _ _) (completeNow_pos_le _ _ _)

/-- An effect that returns is healthy with a tape that agrees on the answers it reads exactly
when it is healthy with the tape of `w`. -/
theorem execOk_local {e : Eff} {w w' : World} {x : e.Resp} (hx : w.exec e = .next x w')
    {τ : Nat → Nat} (h : ∀ j, w.pos ≤ j → j < w'.pos → τ j = w.tape j) :
    (w.withTape τ).ExecOk e ↔ w.ExecOk e := by
  cases e with
  | issue r =>
    have hpos : (w.background (fun _ => true) w.pending.length).pos ≤ w'.pos := by
      simp only [exec] at hx
      split at hx
      · simp only [Exec.next.injEq] at hx
        obtain ⟨-, rfl⟩ := hx
        refine Nat.le_trans ?_ (completeAt_pos_le _ _ _)
        exact Nat.le_refl _
      · simp only [Exec.next.injEq] at hx
        obtain ⟨-, rfl⟩ := hx
        exact Nat.le_refl _
    exact bgOk_local _ _ _ _ fun j a b => h j a (Nat.lt_of_lt_of_le b hpos)
  | poll t =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨-, rfl⟩ := hx
    exact bgOk_local _ _ _ _ h
  | wait t =>
    generalize hwb : w.background (fun p => p.ticket != t) w.pending.length = wb
    rw [exec_wait_of hwb] at hx
    by_cases hd : wb.tape wb.pos = 1
    · rw [ite_eq_left hd] at hx; cases hx
    rw [ite_eq_right hd] at hx
    generalize hfate : (if wb.tape wb.pos = 0 then none else some (wb.tape wb.pos - 2)) = fate
      at hx
    split at hx
    · simp only [Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      have hct := completeTicket_pos_le ({ wb with pos := wb.pos + 1 } : World) t fate
      simp only at hct
      have hbp : w.pos ≤ wb.pos := hwb ▸ background_pos_le _ _ _
      have hbt : wb.tape = w.tape := hwb ▸ background_tape_eq _ _ _
      have hbl : (w.withTape τ).background (fun p => p.ticket != t) w.pending.length =
          wb.withTape τ := by
        rw [← hwb]
        exact background_local _ _ _ _ fun j a b => h j a (by rw [hwb] at b; omega)
      have hdraw : τ wb.pos = wb.tape wb.pos := by rw [hbt]; exact h _ hbp (by omega)
      simp only [ExecOk, withTape_pending]
      rw [hbl, hwb]
      refine and_congr (bgOk_local _ _ _ _ fun j a b => h j a (by rw [hwb] at b; omega)) ?_
      refine and_congr (by simp [draw, hdraw]) ?_
      have hd2 : (wb.withTape τ).draw.2 = ({ wb with pos := wb.pos + 1 } : World).withTape τ :=
        rfl
      rw [hd2]
      unfold TicketOk
      simp only [withTape_pending, withTape_disk, draw]
      split
      · exact Iff.rfl
      · rename_i p hp
        exact bgOk_local _ _ _ _ fun j a b => by
          rw [show (({ wb with pos := wb.pos + 1 } : World)).tape = w.tape from hbt]
          exact h j (by simp only at a; omega)
            (Nat.lt_of_lt_of_le b
              (background_le_completeTicket ({ wb with pos := wb.pos + 1 } : World) t fate p hp))
    · cases hx
  | yield =>
    have hp : w'.pos = w.pos + 1 := by
      simp only [exec, draw] at hx
      by_cases hd : w.tape w.pos = 1
      · simp [hd] at hx
      · simp only [hd, ↓reduceIte, Exec.next.injEq] at hx
        obtain ⟨-, rfl⟩ := hx
        rfl
    simp only [ExecOk, draw, withTape_tape, withTape_pos]
    rw [h w.pos (Nat.le_refl _) (by omega)]
  | task op =>
    cases op with
    | sleep =>
      have hp : w'.pos = w.pos + 1 := by
        simp only [exec, draw] at hx
        by_cases hd : w.tape w.pos = 1
        · simp [hd] at hx
        · by_cases hd2 : w.tape w.pos = 2
          · simp [hd2] at hx
          · simp only [hd, hd2, ↓reduceIte, Exec.next.injEq] at hx
            obtain ⟨-, rfl⟩ := hx
            rfl
      simp only [ExecOk, draw, withTape_tape, withTape_pos]
      rw [h w.pos (Nat.le_refl _) (by omega)]
    | panicking => exact Iff.rfl
  | draw => exact Iff.rfl
  | emit _ => exact Iff.rfl
  | cell _ => exact Iff.rfl
  | weak _ _ => exact Iff.rfl
  | tls _ _ => exact Iff.rfl

/-- A poll misses with a tape that agrees on the answers it reads exactly when it misses with the
tape of `w`. -/
theorem missOf_local {e : Eff} {w w' : World} {x : e.Resp} (hx : w.exec e = .next x w')
    {τ : Nat → Nat} (h : ∀ j, w.pos ≤ j → j < w'.pos → τ j = w.tape j) :
    (w.withTape τ).missOf e = w.missOf e := by
  cases e with
  | poll t =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨-, rfl⟩ := hx
    have hb : ((w.withTape τ).background (fun _ => true) w.pending.length).reply? t =
        (w.background (fun _ => true) w.pending.length).reply? t := by
      rw [background_local _ _ _ _ h, reply?_withTape]
    simp only [missOf, withTape_pending]
    simp only [hb]
  | _ => rfl

end World


namespace Commonware.Prog

open Commonware.Runtime

variable {α : Type}

/-! ## The tape of one unfolding -/

/-- The tape of a healthy oracle for the run of `p` from `w`: each effect gets the answers of
`World.stepTape`, the answers below `w.pos` are those of `w`. -/
def heal : Prog α → World → Nat → Nat
  | .op e k, w, j =>
    match (w.withTape (w.stepTape e)).exec e with
    | .next r w' => heal (k r) w' j
    | _ => w.stepTape e j
  | .mark _ p, w, j => heal p w j
  | _, w, j => w.tape j

/-- The answers that the run of `p` from `w` on its tape `heal` reads: the answers of each
effect that returns, and every answer from the start of an effect that does not. -/
def Reads : Prog α → World → Nat → Prop
  | .op e k, w, j =>
    match (w.withTape (w.stepTape e)).exec e with
    | .next r w' => (w.pos ≤ j ∧ j < w'.pos) ∨ Reads (k r) w' j
    | _ => w.pos ≤ j
  | .mark _ p, w, j => Reads p w j
  | _, _, _ => False

theorem heal_lt : ∀ (p : Prog α) (w : World) (j : Nat), j < w.pos → p.heal w j = w.tape j
  | .op e k, w, j, hj => by
    cases hx : (w.withTape (w.stepTape e)).exec e with
    | next r w' =>
      simp only [heal, hx]
      have ⟨hp, ht⟩ := World.exec_next_pos_le hx
      rw [heal_lt (k r) w' j (by simp only [World.withTape_pos] at hp; omega), ht]
      exact World.stepTape_lt hj
    | crash v => simp only [heal, hx]; exact World.stepTape_lt hj
    | hang => simp only [heal, hx]; exact World.stepTape_lt hj
  | .mark _ p, w, j, hj => by simp only [heal]; exact heal_lt p w j hj
  | .ret _, _, _, _ => rfl
  | .panic, _, _, _ => rfl
  | .ub, _, _, _ => rfl
  | .abort, _, _, _ => rfl
  | .div, _, _, _ => rfl

/-- An effect whose step on the answers of `stepTape` does not return: on a tape that agrees
with them from its start, it is healthy, does not return either, and misses no poll. -/
theorem stop_spec {e : Eff} {k : e.Resp → Prog α} {w : World} {τ : Nat → Nat}
    (hx : ∀ r w', (w.withTape (w.stepTape e)).exec e ≠ .next r w')
    (h : ∀ j, w.pos ≤ j → τ j = w.stepTape e j) :
    (Prog.op e k).StepsOk (w.withTape τ) ∧ (Prog.op e k).misses (w.withTape τ) = 0 := by
  have hnp : w.pollIdx e = none := by
    cases e with
    | poll t => exact (hx _ _ rfl).elim
    | _ => rfl
  have hz : (w.withTape τ).Zeros := fun i => by
    have h0 := World.stepTape_zeros hnp i
    simp only [World.withTape_tape, World.withTape_pos] at h0 ⊢
    rw [h (w.pos + i) (Nat.le_add_right _ _)]
    exact h0
  have hne : ∀ r v, (w.withTape τ).exec e ≠ .next r v := by
    intro r v hv
    have := World.exec_local_next hv (τ := w.stepTape e) fun j a _ => (h j a).symm
    simp only [World.withTape_withTape] at this
    exact hx r _ this
  have hm : (w.withTape τ).missOf e = 0 := by
    cases e with
    | poll t => exact (hx _ _ rfl).elim
    | _ => rfl
  cases hv : (w.withTape τ).exec e with
  | next r v => exact absurd hv (hne r v)
  | crash v =>
    refine ⟨?_, ?_⟩
    · simp only [StepsOk, hv, and_true]; exact hz.execOk e
    · simp only [misses, hv, hm]
  | hang =>
    refine ⟨?_, ?_⟩
    · simp only [StepsOk, hv, and_true]; exact hz.execOk e
    · simp only [misses, hv, hm]

/-- On a tape that agrees with `heal` on the answers the run reads, the run of `p` is healthy
in every step and no poll misses. -/
theorem heal_spec : ∀ (p : Prog α) (w : World) (τ : Nat → Nat),
    (∀ j, p.Reads w j → τ j = p.heal w j) →
      p.StepsOk (w.withTape τ) ∧ p.misses (w.withTape τ) = 0
  | .op e k, w, τ, h => by
    cases hx : (w.withTape (w.stepTape e)).exec e with
    | next r w' =>
      simp only [Reads, heal, hx] at h
      simp only [StepsOk, misses]
      have ⟨hp, ht⟩ := World.exec_next_pos_le hx
      simp only [World.withTape_pos, World.withTape_tape] at hp ht
      have hw : ∀ j, (w.withTape (w.stepTape e)).pos ≤ j → j < w'.pos →
          τ j = (w.withTape (w.stepTape e)).tape j := fun j a b => by
        rw [h j (.inl ⟨a, b⟩), heal_lt (k r) w' j b, ht]
        rfl
      have hx' := World.exec_local_next hx (τ := τ) hw
      simp only [World.withTape_withTape] at hx'
      rw [hx']
      have hok := World.execOk_local hx (τ := τ) hw
      have hmiss := World.missOf_local hx (τ := τ) hw
      simp only [World.withTape_withTape] at hok hmiss
      have ih := heal_spec (k r) w' τ fun j hj => h j (.inr hj)
      refine ⟨⟨hok.mpr (World.stepTape_execOk w e), ih.1⟩, ?_⟩
      simp only [hmiss, World.stepTape_missOf, ih.2]
    | crash v =>
      simp only [Reads, heal, hx] at h
      exact stop_spec (fun r w' he => by rw [hx] at he; cases he) h
    | hang =>
      simp only [Reads, heal, hx] at h
      exact stop_spec (fun r w' he => by rw [hx] at he; cases he) h
  | .mark _ p, w, τ, h => by
    simp only [Reads, heal] at h
    simp only [StepsOk, misses]
    exact heal_spec p w τ h
  | .ret _, _, _, _ => ⟨trivial, rfl⟩
  | .panic, _, _, _ => ⟨trivial, rfl⟩
  | .ub, _, _, _ => ⟨trivial, rfl⟩
  | .abort, _, _, _ => ⟨trivial, rfl⟩
  | .div, _, _, _ => ⟨trivial, rfl⟩

/-- A less unfolded program reads a part of what a more unfolded one reads, with the same
answers there. -/
theorem heal_le {p q : Prog α} (hpq : p.le q) :
    ∀ (w : World) (j : Nat), p.Reads w j → p.heal w j = q.heal w j ∧ q.Reads w j := by
  induction hpq with
  | div => intro _ _ h; exact h.elim
  | ret => intro _ _ h; exact h.elim
  | panic => intro _ _ h; exact h.elim
  | ub => intro _ _ h; exact h.elim
  | abort => intro _ _ h; exact h.elim
  | op e k k' _ ih =>
    intro w j h
    cases hx : (w.withTape (w.stepTape e)).exec e with
    | next r w' =>
      simp only [Reads, heal, hx] at h ⊢
      rcases h with ⟨a, b⟩ | h
      · exact ⟨by rw [heal_lt _ _ _ b, heal_lt _ _ _ b], .inl ⟨a, b⟩⟩
      · obtain ⟨h1, h2⟩ := ih r w' j h
        exact ⟨h1, .inr h2⟩
    | crash v =>
      simp only [Reads, hx] at h
      constructor
      · simp only [heal, hx]
      · simp only [Reads, hx]; exact h
    | hang =>
      simp only [Reads, hx] at h
      constructor
      · simp only [heal, hx]
      · simp only [Reads, hx]; exact h
  | mark p p' _ _ ih =>
    intro w j h
    simp only [Reads, heal] at h ⊢
    exact ih w j h

end Commonware.Prog

namespace M

open Commonware Commonware.Runtime

/-- Every run has a healthy oracle: for every program `m` and world `w` some tape of answers
makes the run of `m` from `w` healthy. Everything of `w` but the oracle stays: the disk, the
requests in flight, the replies, the position. So `wph m Q w` (`Q` on every healthy run) is
never vacuous. -/
theorem healthy_exists {α : Type} (m : M α) (w : World) : ∃ τ, m.Healthy (w.withTape τ) := by
  classical
  let τ : Nat → Nat := fun j =>
    if h : ∃ n, (m.tree n).Reads w j then (m.tree (Classical.choose h)).heal w j else 0
  have hag : ∀ n j, (m.tree n).Reads w j → τ j = (m.tree n).heal w j := by
    intro n j hr
    have hex : ∃ n, (m.tree n).Reads w j := ⟨n, hr⟩
    simp only [τ, dite_eq_left hex]
    have hc := Classical.choose_spec hex
    rcases Nat.le_total (Classical.choose hex) n with hle | hle
    · exact (Prog.heal_le (m.mono_le hle) w j hc).1
    · exact (Prog.heal_le (m.mono_le hle) w j hr).1.symm
  refine ⟨τ, fun n => (Prog.heal_spec (m.tree n) w τ (hag n)).1, 0, fun n => ?_⟩
  rw [(Prog.heal_spec (m.tree n) w τ (hag n)).2]
  exact Nat.le_refl 0

end M
