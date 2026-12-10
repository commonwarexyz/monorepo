import Commonware.Core.TicketLaws

/-!
# Every ticket is in use once

```text
 done    = [(0, r0), (2, r2)]        tickets are below next, no two pending requests share
 pending = [(1, req1), (3, req3)]    one, and a pending request has no stored reply
 next    = 4
```

`World.TicketsOk` holds in a world where nothing was issued yet and every effect keeps it
(`World.ticketsOk_stable`), so it holds in every world a run can reach. With it a stored reply
belongs to exactly one request: the ticket of a completed request is not pending again
(`TicketsOk.not_pending`), and the ticket of a new request has no stale reply
(`TicketsOk.fresh`).
-/

namespace World

open Commonware Commonware.Runtime

variable {w : World} {t : Nat}

/-! ## Every ticket is in use once -/

/--
Tickets are below the next ticket, no two pending requests share one, and a pending request
has no stored reply. It holds in a world with nothing issued and every effect keeps it, so it
holds in every world a run can reach.
-/
structure TicketsOk (w : World) : Prop where
  done : ∀ x ∈ w.done, x.1 < w.next
  pending : ∀ p ∈ w.pending, p.ticket < w.next
  nodup : (w.pending.map (·.ticket)).Nodup
  apart : ∀ p ∈ w.pending, w.reply? p.ticket = none

/-- A world in which nothing was issued yet. -/
theorem ticketsOk_of_idle (hp : w.pending = []) (hd : w.done = []) : w.TicketsOk := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> simp [hp, hd]

theorem ticketsOk_init (choices : List Nat) : (World.init choices).TicketsOk :=
  ticketsOk_of_idle rfl rfl

/-- A ticket with a stored reply is not pending. -/
theorem TicketsOk.not_pending (h : w.TicketsOk) {r : Reply} (hr : w.reply? t = some r) :
    ∀ p ∈ w.pending, p.ticket ≠ t := by
  intro p hp hpt
  have := h.apart p hp
  rw [hpt, hr] at this
  cases this

/-- A ticket that was not issued yet has no stored reply and is not pending. -/
theorem TicketsOk.fresh (h : w.TicketsOk) (ht : w.next ≤ t) : ¬ w.Issued t := by
  rintro (⟨p, hp, hpt⟩ | hs)
  · have := h.pending p hp
    omega
  · obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hs
    unfold reply? at hr
    cases hf : w.done.find? fun y => y.1 == t with
    | none => simp [hf] at hr
    | some y =>
      have hy := h.done y (List.mem_of_find?_eq_some hf)
      have hyt : y.1 = t := by simpa using List.find?_some hf
      omega

private theorem ticket_ne_of_mem_eraseIdx {l : List Pending} {i : Nat} {p q : Pending}
    (hn : (l.map (·.ticket)).Nodup) (hp : l[i]? = some p) (hq : q ∈ l.eraseIdx i) :
    q.ticket ≠ p.ticket := by
  induction l generalizing i with
  | nil => simp at hp
  | cons a rest ih =>
    rw [List.map_cons, List.nodup_cons] at hn
    cases i with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hp
      subst hp
      intro he
      exact hn.1 (he ▸ List.mem_map_of_mem (f := (·.ticket)) hq)
    | succ j =>
      simp only [List.getElem?_cons_succ] at hp
      simp only [List.eraseIdx_cons_succ, List.mem_cons] at hq
      rcases hq with rfl | hq
      · intro he
        exact hn.1 (he ▸ List.mem_map_of_mem (f := (·.ticket)) (List.mem_of_getElem? hp))
      · exact ih hn.2 hp hq

theorem TicketsOk.draw (h : w.TicketsOk) : w.draw.2.TicketsOk :=
  ⟨h.done, h.pending, h.nodup, h.apart⟩

theorem TicketsOk.completeAt (h : w.TicketsOk) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).TicketsOk := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    simp only [World.completeAt, hp]
    refine ⟨fun x hx => ?_, fun q hq => h.pending q (List.mem_of_mem_eraseIdx hq),
      List.Nodup.sublist ((List.eraseIdx_sublist _ _).map _) h.nodup, fun q hq => ?_⟩
    · rcases List.mem_append.mp hx with hx | hx
      · exact h.done x hx
      · rw [List.mem_singleton.mp hx]
        exact h.pending p (List.mem_of_getElem? hp)
    · have hne := ticket_ne_of_mem_eraseIdx h.nodup hp hq
      have hold := h.apart q (List.mem_of_mem_eraseIdx hq)
      unfold reply? at hold ⊢
      rw [Option.map_eq_none_iff] at hold
      simp [List.find?_append, hold, Ne.symm hne]

theorem TicketsOk.background (h : w.TicketsOk) (allow : Pending → Bool) (budget : Nat) :
    (w.background allow budget).TicketsOk := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold World.background
    simp only
    split
    · exact h
    · split
      · exact h.draw
      · exact ih (h.draw.draw.completeAt _ _)

theorem TicketsOk.completeNow (h : w.TicketsOk) (t : Nat) (fate : Option Nat) :
    (w.completeNow t fate).TicketsOk := by
  unfold World.completeNow
  split
  · exact h.completeAt _ _
  · exact h

theorem TicketsOk.drain (h : w.TicketsOk) (sel : Pending → Bool) : (w.drain sel).TicketsOk :=
  foldl_preserves (fun v : World => v.TicketsOk) _ (fun _ q hv => hv.completeNow q.ticket none)
    _ w h

theorem TicketsOk.completeTicket (h : w.TicketsOk) (t : Nat) (fate : Option Nat) :
    (w.completeTicket t fate).TicketsOk := by
  unfold World.completeTicket
  split
  · exact h
  · exact ((h.background _ _).drain _).completeNow _ _

end World


namespace World

open Commonware Commonware.Runtime

variable {w : World}

/-- An issue takes the next ticket, which nothing uses yet. -/
theorem TicketsOk.issue (h : w.TicketsOk) (r : Request) (m : Nat) :
    ({ w with
      pending := w.pending ++ [⟨w.next, r, m⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next r] } : World).TicketsOk := by
  refine ⟨fun x hx => Nat.lt_succ_of_lt (h.done x hx), fun p hp => ?_, ?_, fun p hp => ?_⟩
  · rcases List.mem_append.mp hp with hp | hp
    · exact Nat.lt_succ_of_lt (h.pending p hp)
    · rw [List.mem_singleton.mp hp]
      exact Nat.lt_succ_self _
  · rw [List.map_append, List.nodup_append]
    refine ⟨h.nodup, by simp, fun a ha b hb => ?_⟩
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp ha
    have := h.pending p hp
    simp only [List.map_cons, List.map_nil, List.mem_singleton] at hb
    omega
  · rcases List.mem_append.mp hp with hp | hp
    · exact h.apart p hp
    · rw [List.mem_singleton.mp hp]
      show w.reply? w.next = none
      cases hr : w.reply? w.next with
      | none => rfl
      | some x => exact absurd (Issued.of_reply hr) (h.fresh (Nat.le_refl _))

/-- Every effect keeps `TicketsOk`: when it returns and when the process dies at it. -/
theorem ticketsOk_stable : Stable (fun _ => True) TicketsOk where
  next := by
    intro e _ w r w' hw hx
    cases e with
    | draw => simp only [exec, Exec.next.injEq] at hx; rw [← hx.2]; exact hw.draw
    | emit ev =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact ⟨hw.done, hw.pending, hw.nodup, hw.apart⟩
    | issue q =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      split
      · exact ((hw.background (fun _ => true) w.pending.length).issue q _).completeAt _ _
      · exact (hw.background (fun _ => true) w.pending.length).issue q _
    | wait t =>
      simp only [exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · split at hx
        · simp only [Exec.next.injEq] at hx
          rw [← hx.2]
          exact (hw.background _ _).draw.completeTicket _ _
        · exact absurd hx (by simp)
    | poll t =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hw.background _ _
    | cell c =>
      obtain ⟨cs, -, rfl⟩ := exec_cell_next hx
      exact ⟨hw.done, hw.pending, hw.nodup, hw.apart⟩
    | weak p op =>
      obtain ⟨_, _, rfl⟩ := exec_weak_next hx
      exact ⟨hw.done, hw.pending, hw.nodup, hw.apart⟩
    | tls key put =>
      obtain ⟨_, rfl⟩ := exec_tls_next hx
      exact ⟨hw.done, hw.pending, hw.nodup, hw.apart⟩
    | yield => rw [exec_yield_next hx]; exact hw.draw
    | task op =>
      rcases exec_task_next hx with rfl | rfl
      · exact hw.draw
      · exact hw
  crash := by
    intro e _ w w' hw hx
    cases e with
    | wait t =>
      simp only [exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact (hw.background _ _).draw
      · split at hx <;> exact absurd hx (by simp)
    | cell c => exact absurd hx (exec_cell_ne_crash c w w')
    | yield => rw [exec_yield_crash hx]; exact hw.draw
    | task op => rw [exec_task_crash hx]; exact hw.draw
    | _ => simp [exec] at hx

/-- The ticket an issue returns was not in use before. -/
theorem TicketsOk.exec_issue (h : w.TicketsOk) {r : Request} {t : Nat} {w' : World}
    (hx : w.exec (.issue r) = .next t w') : w.next ≤ t ∧ ¬ w.Issued t ∧ w'.next = t + 1 := by
  simp only [exec, Exec.next.injEq] at hx
  have hs := settles_background (fun _ => true) w.pending.length w
  refine ⟨?_, ?_, ?_⟩
  · rw [← hx.1, hs.next]
    exact Nat.le_refl _
  · rw [← hx.1, hs.next]
    exact h.fresh (Nat.le_refl _)
  · rw [← hx.2, ← hx.1]
    split
    · exact (settles_completeAt _ _ _).next
    · rfl

end World

namespace Commonware

/--
`World.TicketsOk` holds wherever a computation stops, on every schedule, where it has a
meaning. A `wp` fact of the computation rules undefined behaviour out (`wp_and_wpd`).
-/
theorem wpd_ticketsOk {α : Type} (m : M α) {w : World} (h : w.TicketsOk) :
    wpd m { ok := fun _ w' => w'.TicketsOk, panic := True, crash := fun w' => w'.TicketsOk,
            div := True } w :=
  wpd_within World.ticketsOk_stable (M.within_true m) h

end Commonware

