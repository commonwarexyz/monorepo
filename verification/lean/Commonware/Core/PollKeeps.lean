import Commonware.Core.ConcLaws

/-!
# Results of a poll, for every completion order

`Prog.Keeps` says what a tree does when its effects run as written. A poll runs the same tree
with each `wait t` answered by a `poll t`. This file carries the specification through that.

```text
 f.Keeps S P Pp,   polls and draws keep S,   S does not depend on the oracle,   S w
 ---------------------------------------------------------------------------   wp_poll_of_keeps
 wp (Future.poll f) { ok: (x.1 = some a implies P a) and S w', panic: Pp, crash: S, div: True } w
```

Why the two extra premises. `Keeps` only speaks of the answers a `wait t` can give from a world
in `S`. A poll that finds a reply continues with that reply, so the reply must also be an
answer of a wait from a world in `S`. On the same world the wait may crash instead. On the
world with an oracle that answers 0 it returns the stored reply (`World.exec_wait_of_reply_zero`),
and that world is in `S` when `S` does not depend on the oracle.

A polled `lock` or `rlock` first consumes one scheduling draw, so draws must keep `S`. The
operation that never blocks takes the step of the awaited one or changes nothing
(`World.exec_tryLock`), so it needs no premise of its own.
-/

namespace World

open Commonware Commonware.Runtime

/-- A background pass does not change the oracle, only the position in it. -/
theorem background_tape (allow : Pending → Bool) (budget : Nat) (w : World) :
    (w.background allow budget).tape = w.tape := by
  induction budget generalizing w with
  | zero => rfl
  | succ n ih =>
    unfold background
    simp only
    split
    · rfl
    · split
      · rfl
      · rw [ih, completeAt_tape]
        rfl

/-- On an oracle that answers 0 everywhere a wait on a completed ticket returns its reply. -/
theorem exec_wait_of_reply_zero (w : World) (t : Nat) (r : Reply) (h : w.reply? t = some r)
    (h0 : ∀ i, w.tape i = 0) : ∃ w', w.exec (.wait t) = .next r w' := by
  have hd : (w.background (fun p => p.ticket != t) w.pending.length).draw.1 = 0 := by
    simp only [draw, background_tape, h0]
  have hr := reply?_completeTicket
    (w.background (fun p => p.ticket != t) w.pending.length).draw.2 t none t r
    (reply?_background _ _ w t r h)
  refine ⟨(w.background (fun p => p.ticket != t) w.pending.length).draw.2.completeTicket t none,
    ?_⟩
  simp only [exec, hd, Nat.zero_ne_one, ↓reduceIte, hr]

end World

namespace Commonware

namespace Prog

variable {α : Type} {S : World → Prop} {P : α → Prop} {Pp : Prop}

/--
One poll of a tree that keeps `S` keeps `S`, and a result it returns is in `P`. Polls and
scheduling draws must keep `S`, and `S` must not depend on the oracle.
-/
theorem Keeps.pollGo (hpoll : ∀ t w r w', S w → w.exec (.poll t) = .next r w' → S w')
    (htape : ∀ w tape, S w → S { w with tape := tape }) (hdraw : ∀ w, S w → S w.draw.2)
    {p : Prog α} (hp : Keeps S P Pp p) (path : List Answer) :
    Keeps S (fun x => ∀ a, x.1 = some a → P a) Pp (pollGo p path) := by
  induction hp generalizing path with
  | ret a h => exact .ret _ fun a' ha => by cases ha; exact h
  | panic h => exact .panic h
  | abort => exact .abort
  | div => exact .div
  | op e k hS _ hcrash ih =>
    cases e with
    | wait t =>
      rw [Prog.pollGo]
      have hd : ∀ w r w', S w → World.exec .draw w = .next r w' → S w' := by
        intro w r w' hw hx
        simp only [World.exec, Exec.next.injEq] at hx
        rw [← hx.2]
        exact hdraw w hw
      refine .op _ _ hd (fun w d w' hw hx => ?_) (fun w w' _ hx => by simp [World.exec] at hx)
      split
      · refine .op _ _ (hpoll t) (fun w r w' hw hx => ?_) (fun w w' _ hx => ?_)
        · cases r with
          | none => exact .ret _ fun a ha => nomatch ha
          | some reply =>
            have hr : w'.reply? t = some reply := by
              simp only [World.exec, Exec.next.injEq] at hx
              rw [← hx.2, hx.1]
            obtain ⟨w₃, hx₃⟩ := World.exec_wait_of_reply_zero { w' with tape := fun _ => 0 } t
              reply hr fun _ => rfl
            exact ih _ reply w₃ (htape w' _ (hpoll t w _ w' hw hx)) hx₃ _
        · simp [World.exec] at hx
      · exact .ret _ fun a ha => nomatch ha
    | draw => rw [Prog.pollGo]; exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
    | emit ev =>
      rw [Prog.pollGo]; exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
    | issue q =>
      rw [Prog.pollGo]; exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
    | poll t =>
      rw [Prog.pollGo]; exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
    | weak q o =>
      rw [Prog.pollGo]; exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
    | yield => rw [Prog.pollGo]; exact .ret _ fun a ha => nomatch ha
    | task op =>
      cases op with
      | sleep => rw [Prog.pollGo]; exact .ret _ fun a ha => nomatch ha
      | panicking =>
        rw [Prog.pollGo]; exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
    | tls key put =>
      rw [Prog.pollGo]; exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
    | cell c =>
      rcases c.poll_cases with ⟨id, rfl⟩ | ⟨id, rfl⟩ | ⟨hl, hr⟩
      rotate_left 2
      · rw [Prog.pollGo_cell _ _ _ hl hr]
        exact .op _ _ hS (fun w r w' hw hx => ih w r w' hw hx _) hcrash
      all_goals
        rw [Prog.pollGo]
        refine .op _ _ (fun w d w' hw hx => ?_) (fun w d w' hw hx => ?_) (fun w w' _ hx => ?_)
        · cases hx
          exact hdraw w hw
        · split
          · refine .op _ _ (fun w r w' hw hx => ?_) (fun w r w' hw hx => ?_)
              (fun w w' _ hx => absurd hx (World.exec_cell_ne_crash _ w w'))
            · first | rw [World.exec_tryLock] at hx | rw [World.exec_tryRlock] at hx
              split at hx
              · cases hx; rename_i hx; exact hS w _ _ hw hx
              · cases hx; rename_i hx; exact hS w _ _ hw hx
              · cases hx
              · cases hx; exact hw
            · first | rw [World.exec_tryLock] at hx | rw [World.exec_tryRlock] at hx
              split at hx
              · cases hx; rename_i hx; exact ih w _ _ hw hx _
              · cases hx; rename_i hx; exact ih w _ _ hw hx _
              · cases hx
              · cases hx; exact .ret _ fun a ha => nomatch ha
          · exact .ret _ fun a ha => nomatch ha
        · cases hx
  | mark m p _ _ ih => rw [Prog.pollGo]; exact ih path

end Prog

end Commonware

namespace M

open Commonware

variable {α : Type} {S : World → Prop} {P : α → Prop} {Pp : Prop}

/-- One poll of a computation that keeps `S` keeps `S`, and a result it returns is in `P`. -/
theorem Keeps.pollOnce (hpoll : ∀ t w r w', S w → w.exec (.poll t) = .next r w' → S w')
    (htape : ∀ w tape, S w → S { w with tape := tape }) (hdraw : ∀ w, S w → S w.draw.2)
    {m : M α} (hm : m.Keeps S P Pp) :
    (pollOnce m).Keeps S (fun x => ∀ a, x.1 = some a → P a) Pp :=
  fun n => ((hm n).pollGo hpoll htape hdraw []).bind fun _ hx => .ret _ hx

end M

namespace Commonware

/--
Results of a poll, for every completion order. A result that the poll returns satisfies the
claim of the future, the world stays in `S`, and the poll panics only if the future may.
-/
theorem wp_poll_of_keeps {α : Type} {S : World → Prop} {P : α → Prop} {Pp : Prop}
    (hpoll : ∀ t w r w', S w → w.exec (.poll t) = .next r w' → S w')
    (htape : ∀ w tape, S w → S { w with tape := tape }) (hdraw : ∀ w, S w → S w.draw.2)
    {f : Future α} (hf : f.Keeps S P Pp) {w : World} (hw : S w) :
    wp (Future.poll f)
      { ok := fun x w' => (∀ a, x.1 = some a → P a) ∧ S w', panic := Pp,
        crash := fun w' => S w', div := True } w :=
  (hf.pollOnce hpoll htape hdraw).wp hw

end Commonware
