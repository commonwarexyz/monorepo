import Commonware.Core.Wp
import Commonware.Core.ExecLaws
import Commonware.Runtime.Storage

/-!
# Worlds a run can reach

```text
 done    = [(0, r0), (2, r2)]        every ticket in use is below next
 pending = [(1, req1), (3, req3)]
 next    = 4                         the ticket the next issue returns
```

`World.Fresh` holds in `World.init` and after `Runtime.reboot`. Every effect keeps it, also
at a crash, so it holds in every world a run can reach. With it the ticket of a new request
has no stale reply, which is what the laws of one storage operation need.

`Glue.Stable Inv` says every effect keeps `Inv`. `result_keeps` carries such an invariant
through any computation, and `wp_with_stable` adds it to a `wp` fact.
-/

namespace World

open Commonware Commonware.Runtime

/-- Every ticket of a completed or pending request is below the next ticket. -/
structure Fresh (w : World) : Prop where
  done : ∀ x ∈ w.done, x.1 < w.next
  pending : ∀ p ∈ w.pending, p.ticket < w.next

theorem fresh_init (choices : List Nat) : (World.init choices).Fresh :=
  ⟨by simp [World.init], by simp [World.init]⟩

theorem fresh_reboot (d : Disk) (tape : Nat → Nat) : (reboot d tape).Fresh :=
  ⟨by simp [reboot], by simp [reboot]⟩

/-- A ticket that was not issued yet has no reply. -/
theorem Fresh.reply?_none {w : World} (h : w.Fresh) {t : Nat} (ht : w.next ≤ t) :
    w.reply? t = none := by
  unfold reply?
  rw [Option.map_eq_none_iff, List.find?_eq_none]
  intro x hx
  have := h.done x hx
  simp only [beq_iff_eq]
  omega

theorem Fresh.draw {w : World} (h : w.Fresh) : w.draw.2.Fresh := ⟨h.done, h.pending⟩

theorem Fresh.completeAt {w : World} (h : w.Fresh) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).Fresh := by
  unfold World.completeAt
  split
  · exact h
  · rename_i p hp
    refine ⟨?_, ?_⟩
    · intro x hx
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with hx | rfl
      · exact h.done x hx
      · exact h.pending p (List.mem_of_getElem? hp)
    · intro q hq
      exact h.pending q (List.mem_of_mem_eraseIdx hq)

theorem Fresh.background {w : World} (h : w.Fresh) (allow : Pending → Bool) (budget : Nat) :
    (w.background allow budget).Fresh := by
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

theorem Fresh.completeNow {w : World} (h : w.Fresh) (t : Nat) (fate : Option Nat) :
    (w.completeNow t fate).Fresh := by
  unfold World.completeNow
  split
  · exact h.completeAt _ _
  · exact h

theorem Fresh.drain {w : World} (h : w.Fresh) (sel : Pending → Bool) : (w.drain sel).Fresh :=
  foldl_preserves (fun v : World => v.Fresh) _ (fun _ q hv => hv.completeNow q.ticket none) _ w h

theorem Fresh.completeTicket {w : World} (h : w.Fresh) (t : Nat) (fate : Option Nat) :
    (w.completeTicket t fate).Fresh := by
  unfold World.completeTicket
  split
  · exact h
  · exact ((h.background _ _).drain _).completeNow _ _

end World

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- What one effect leaves of a world predicate: it holds after a return and at a crash. -/
def Exec.Keeps {ρ : Type} (Inv : World → Prop) : Exec ρ → Prop
  | .next _ w => Inv w
  | .crash w => Inv w
  | .hang => True

/-- Every effect keeps `Inv`, also when the process dies at it. -/
def Stable (Inv : World → Prop) : Prop := ∀ (e : Eff) (w : World), Inv w → Exec.Keeps Inv (w.exec e)

/--
"The invariant holds wherever the computation stops in a world": at a return and at a crash.
It says nothing about the other outcomes. It is not a post: no post accepts undefined behaviour.
-/
def keeps {α : Type} (Inv : World → Prop) : Outcome α → Prop
  | .ok _ w => Inv w
  | .crash w => Inv w
  | _ => True

theorem stable_fresh : Stable World.Fresh := by
  intro e w h
  cases e with
  | draw => exact h.draw
  | emit ev => exact ⟨h.done, h.pending⟩
  | issue r =>
    have hb := h.background (fun _ => true) w.pending.length
    have hr : ∀ v : World, v.Fresh → World.Fresh { v with
        pending := v.pending ++ [⟨v.next, r, v.disk.mark r⟩]
        next := v.next + 1
        trace := v.trace ++ [.issued v.next r] } := fun v hv => by
      refine ⟨fun x hx => Nat.lt_succ_of_lt (hv.done x hx), ?_⟩
      intro p hp
      simp only [List.mem_append, List.mem_singleton] at hp
      rcases hp with hp | rfl
      · exact Nat.lt_succ_of_lt (hv.pending p hp)
      · exact Nat.lt_succ_self _
    simp only [World.exec]
    split
    · exact (hr _ hb).completeAt _ _
    · exact hr _ hb
  | wait t =>
    have hb := (h.background (fun p => p.ticket != t) w.pending.length).draw
    simp only [World.exec]
    split
    · exact hb
    · split
      · exact hb.completeTicket _ _
      · trivial
  | poll t => exact h.background _ _
  | cell c =>
    rw [World.exec_cell]
    cases c.step w.cells with
    | none => trivial
    | some x => exact ⟨h.done, h.pending⟩
  | yield => simp only [World.exec]; split <;> exact h.draw
  | task op =>
    cases op with
    | sleep =>
      simp only [World.exec]
      split
      · exact h.draw
      · split
        · trivial
        · exact h.draw
    | panicking => simp only [World.exec]; exact h
  | weak p op =>
    obtain ⟨_, _, hw⟩ := w.weakStep_eq p op
    simp only [World.exec, hw]
    exact ⟨h.done, h.pending⟩
  | tls key put => cases put <;> exact ⟨h.done, h.pending⟩

/-- A program keeps every stable predicate. -/
theorem Prog.run_keeps {α : Type} {Inv : World → Prop} (hs : Stable Inv) (p : Prog α)
    (w : World) (h : Inv w) : keeps Inv (p.run w) := by
  induction p generalizing w with
  | ret a => exact h
  | panic => trivial
  | ub => trivial
  | abort => exact h
  | div => trivial
  | op e k ih =>
    rw [Prog.run_op]
    have he := hs e w h
    cases hx : w.exec e with
    | next r w' => rw [hx] at he; exact ih r w' he
    | crash w' => rw [hx] at he; exact he
    | hang => trivial
  | mark m p ih => rw [Prog.run_mark]; exact ih w h

/-- A computation keeps every stable predicate. -/
theorem result_keeps {α : Type} {Inv : World → Prop} (hs : Stable Inv) (m : M α) {w : World}
    (h : Inv w) : keeps Inv (m.result w) := by
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [M.result_eq_run m w n hn]
    exact Prog.run_keeps hs _ w h
  · rw [M.result_eq_div m w fun n => Classical.byContradiction fun hne => hex ⟨n, hne⟩]
    trivial

/-- Add a stable predicate to the return and crash components of a `wp` fact. -/
theorem wp_with_stable {α : Type} {Inv : World → Prop} (hs : Stable Inv) {m : M α} {Q : Post α}
    {w : World} (h : Inv w) (hq : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Inv w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ Inv w', div := Q.div } w := by
  have hk := result_keeps hs m h
  unfold wp at hq ⊢
  cases hm : m.result w <;> rw [hm] at hq hk <;> simp only [Post.holds, keeps] at hq hk ⊢
  · exact ⟨hq, hk⟩
  · exact hq
  · exact ⟨hq, hk⟩
  · exact hq

end Commonware.Glue
