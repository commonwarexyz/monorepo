import Commonware.Core.Run
import Commonware.Core.CellLaws

/-!
# A completed request has one reply

```text
 done = [.., (t, reply), ..]      once ticket t is in done, its reply never changes

 poll t  -> some reply            every later poll and every later wait of t, by any task,
 wait t  -> reply                 after any other effects, returns the same reply
```

This is what makes a sync handle a shared result: the tracker that polls it and the caller that
awaits it read the same completion.
-/

namespace World

open Commonware Commonware.Runtime

theorem reply?_done_append (w : World) (x : Nat × Reply) (t : Nat) (r : Reply)
    (h : w.reply? t = some r) :
    ({ w with done := w.done ++ [x] } : World).reply? t = some r := by
  unfold reply? at h ⊢
  simp only [List.find?_append]
  cases hf : w.done.find? fun y => y.1 == t with
  | none => simp [hf] at h
  | some y => simpa [hf] using h

theorem reply?_completeAt (w : World) (i : Nat) (fate : Option Nat) (t : Nat) (r : Reply)
    (h : w.reply? t = some r) : (w.completeAt i fate).reply? t = some r := by
  unfold completeAt
  split
  · exact h
  · exact reply?_done_append w _ t r h

theorem reply?_background (allow : Pending → Bool) (budget : Nat) (w : World) (t : Nat)
    (r : Reply) (h : w.reply? t = some r) : (w.background allow budget).reply? t = some r := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold background
    simp only
    split
    · exact h
    · split
      · exact h
      · exact ih _ (reply?_completeAt _ _ _ t r h)

theorem foldl_preserves {σ β : Type} (P : σ → Prop) (f : σ → β → σ)
    (hf : ∀ s b, P s → P (f s b)) (l : List β) (s : σ) (hs : P s) : P (l.foldl f s) := by
  induction l generalizing s with
  | nil => exact hs
  | cons b rest ih => exact ih _ (hf s b hs)

theorem reply?_completeNow (w : World) (t' : Nat) (fate : Option Nat) (t : Nat) (r : Reply)
    (h : w.reply? t = some r) : (w.completeNow t' fate).reply? t = some r := by
  unfold completeNow
  split
  · exact reply?_completeAt _ _ _ t r h
  · exact h

theorem reply?_drain (sel : Pending → Bool) (w : World) (t : Nat) (r : Reply)
    (h : w.reply? t = some r) : (w.drain sel).reply? t = some r :=
  foldl_preserves (fun w : World => w.reply? t = some r) _
    (fun w q hw => reply?_completeNow w q.ticket none t r hw) _ w h

theorem reply?_completeTicket (w : World) (t' : Nat) (fate : Option Nat) (t : Nat) (r : Reply)
    (h : w.reply? t = some r) : (w.completeTicket t' fate).reply? t = some r := by
  unfold completeTicket
  split
  · exact h
  · exact reply?_completeNow _ _ _ t r
      (reply?_drain _ _ t r (reply?_background _ _ w t r h))

/-- No effect changes the reply of a completed ticket. -/
theorem exec_reply_stable (e : Eff) (w w' : World) (x : e.Resp) (t : Nat) (r : Reply)
    (h : w.reply? t = some r) (hx : w.exec e = .next x w') : w'.reply? t = some r := by
  cases e with
  | draw => simp only [exec, Exec.next.injEq] at hx; rw [← hx.2]; exact h
  | emit ev => simp only [exec, Exec.next.injEq] at hx; rw [← hx.2]; exact h
  | issue q =>
    simp only [exec, Exec.next.injEq] at hx
    rw [← hx.2]
    split
    · exact reply?_completeAt _ _ _ t r (reply?_background _ _ w t r h)
    · exact reply?_background _ _ w t r h
  | wait t' =>
    simp only [exec] at hx
    split at hx
    · exact absurd hx (by simp)
    · split at hx
      · simp only [Exec.next.injEq] at hx
        rw [← hx.2]
        exact reply?_completeTicket _ _ _ t r (reply?_background _ _ w t r h)
      · exact absurd hx (by simp)
  | poll t' =>
    simp only [exec, Exec.next.injEq] at hx
    rw [← hx.2]
    exact reply?_background _ _ w t r h
  | cell c => rw [exec_cell_reply? hx]; exact h
  | yield => rw [exec_yield_next hx]; exact h
  | task op => rcases exec_task_next hx with rfl | rfl <;> exact h
  | weak p op =>
    simp only [exec, Exec.next.injEq] at hx
    obtain ⟨_, _, hw⟩ := w.weakStep_eq p op
    rw [← hx.2, hw]
    exact h
  | tls key put => obtain ⟨_, rfl⟩ := exec_tls_next hx; exact h

/-- A wait on a completed ticket returns its reply. -/
theorem exec_wait_of_reply (w w' : World) (t : Nat) (r x : Reply) (h : w.reply? t = some r)
    (hx : w.exec (.wait t) = .next x w') : x = r := by
  simp only [exec] at hx
  split at hx
  · exact absurd hx (by simp)
  · have hr := reply?_completeTicket ((w.background (fun p => p.ticket != t)
      w.pending.length).draw.2) t (if (w.background (fun p => p.ticket != t)
      w.pending.length).draw.1 = 0 then none else some ((w.background (fun p => p.ticket != t)
      w.pending.length).draw.1 - 2)) t r (reply?_background _ _ w t r h)
    split at hx
    · rename_i reply hreply
      simp only [Exec.next.injEq] at hx
      rw [hr] at hreply
      rw [← hx.1]; exact (Option.some.inj hreply).symm
    · exact absurd hx (by simp)

/-- A poll of a completed ticket returns its reply. -/
theorem exec_poll_of_reply (w w' : World) (t : Nat) (r : Reply) (x : Option Reply)
    (h : w.reply? t = some r) (hx : w.exec (.poll t) = .next x w') : x = some r := by
  simp only [exec, Exec.next.injEq] at hx
  rw [← hx.1]
  exact reply?_background _ _ w t r h

end World

namespace Commonware

/-- No program changes the reply of a completed ticket. -/
theorem Prog.run_reply_stable {α : Type} (p : Prog α) (w w' : World) (a : α) (t : Nat)
    (r : Runtime.Reply) (h : w.reply? t = some r) (hrun : p.run w = .ok a w') :
    w'.reply? t = some r := by
  induction p generalizing w with
  | ret b => simp only [Prog.run_ret, Outcome.ok.injEq] at hrun; rw [← hrun.2]; exact h
  | panic => simp at hrun
  | ub => simp at hrun
  | abort => simp at hrun
  | div => simp at hrun
  | op e k ih =>
    rw [Prog.run_op] at hrun
    cases hx : w.exec e with
    | next x w₁ =>
      rw [hx] at hrun
      exact ih x w₁ (World.exec_reply_stable e w w₁ x t r h hx) hrun
    | crash w₁ => rw [hx] at hrun; simp at hrun
    | hang => rw [hx] at hrun; simp at hrun
  | mark m p ih => rw [Prog.run_mark] at hrun; exact ih w h hrun

end Commonware

namespace M

open Commonware Commonware.Runtime

variable {α β : Type}

/-- A sequence that returned normally: the first part returned, then the second did. -/
theorem run_bind_ok (m : M α) (f : α → M β) (n : Nat) (w w' : World) (b : β)
    (h : (m >>= f).run n w = .ok b w') :
    ∃ a w₁, m.run n w = .ok a w₁ ∧ (f a).run n w₁ = .ok b w' := by
  rw [run_bind] at h
  cases hm : m.run n w with
  | ok a w₁ => rw [hm] at h; exact ⟨a, w₁, rfl, h⟩
  | panic => rw [hm] at h; simp at h
  | ub => rw [hm] at h; simp at h
  | crash w₁ => rw [hm] at h; simp at h
  | div => rw [hm] at h; simp at h

theorem run_op_ok (e : Eff) (n : Nat) (w w' : World) (x : e.Resp)
    (h : (lift (.op e .ret)).run n w = .ok x w') : w.exec e = .next x w' := by
  unfold run at h
  simp only [tree_lift, Prog.run_op] at h
  cases he : w.exec e with
  | next r w₁ =>
    rw [he] at h
    simp only [Prog.run_ret, Outcome.ok.injEq] at h
    rw [h.1, h.2]
  | crash w₁ => rw [he] at h; simp at h
  | hang => rw [he] at h; simp at h

/-- No computation changes the reply of a completed ticket. -/
theorem run_reply_stable (m : M α) (n : Nat) (w w' : World) (a : α) (t : Nat) (r : Reply)
    (h : w.reply? t = some r) (hrun : m.run n w = .ok a w') : w'.reply? t = some r :=
  Prog.run_reply_stable _ w w' a t r h hrun

/--
A polled handle and an awaited one agree. If a poll of ticket `t` returned a reply, then after
any computation `m` an await of `t` returns the same reply.
-/
theorem poll_then_wait_agree (t : Nat) (m : M α) (n : Nat) (w w' : World) (a : Option Reply)
    (x : α) (b : Reply)
    (h : (do
      let a ← M.poll t
      let x ← m
      let b ← M.wait t
      pure (a, x, b) : M (Option Reply × α × Reply)).run n w = .ok (a, x, b) w') :
    ∀ r, a = some r → b = r := by
  intro r ha
  obtain ⟨a', w₁, h₁, h⟩ := run_bind_ok _ _ n w w' _ h
  obtain ⟨x', w₂, h₂, h⟩ := run_bind_ok _ _ n w₁ w' _ h
  obtain ⟨b', w₃, h₃, h⟩ := run_bind_ok _ _ n w₂ w' _ h
  have hret : a' = a ∧ x' = x ∧ b' = b := by
    unfold run at h
    simp only [tree_pure, Prog.run_ret, Outcome.ok.injEq, Prod.mk.injEq] at h
    exact ⟨h.1.1, h.1.2.1, h.1.2.2⟩
  obtain ⟨rfl, rfl, rfl⟩ := hret
  have hp := run_op_ok (.poll t) n w w₁ a' h₁
  have hw₁ : w₁.reply? t = some r := by
    simp only [World.exec, Exec.next.injEq] at hp
    rw [← hp.2, hp.1]; exact ha
  have hw₂ := run_reply_stable m n w₁ w₂ x' t r hw₁ h₂
  exact World.exec_wait_of_reply w₂ w₃ t r b' hw₂ (run_op_ok (.wait t) n w₂ w₃ b' h₃)

end M
