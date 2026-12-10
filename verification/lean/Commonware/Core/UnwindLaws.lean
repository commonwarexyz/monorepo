import Commonware.Core.Unwind
import Commonware.Core.Wp
import Commonware.Core.Footprint
import Commonware.Core.Until
import Commonware.Core.DropList

/-!
# Laws of unwinding

`M.unwinding cs m` (`Core/Unwind.lean`) runs the cleanups `cs` only at a panic of `m`. A run
that does not panic is not changed (`result_unwinding`), so a `wp` fact whose post rules out a
panic holds with any cleanups (`wp_unwinding`), and so does one about a run that cannot panic
(`wp_unwinding_of_noPanic`). A panic runs the cleanups one after the other, then goes on
(`wp_unwinding_panic_cons`). A footprint judgment checks each cleanup (`within_unwinding`), and
so does `Until` (`until_unwinding`).

`M.catchPanic m` (Rust's `catch_unwind`) returns `none` at a panic of `m`. `Outcome.panic`
carries no world, so `wp_catchPanic` asks the continuation of `none` at every world. A post
that rules out a panic makes the catch transparent.
-/

namespace Commonware

namespace Prog

variable {α : Type}

/-- Running a program that does not panic is not changed by what replaces its panics. -/
theorem run_onPanic (h p : Prog α) (w : World) (hp : p.run w ≠ .panic) :
    (p.onPanic h).run w = p.run w := by
  induction p generalizing w with
  | panic => exact absurd rfl hp
  | op e k ih =>
    rw [onPanic, run_op, run_op]
    rw [run_op] at hp
    split
    · next r w' heq => rw [heq] at hp; exact ih r w' hp
    · rfl
    · rfl
  | mark m p ih => exact ih w hp
  | _ => rfl

variable {A : Eff → Prop}

/-- Replacing the panics of a tree keeps its footprint when the replacement keeps it. -/
theorem Within.onPanic {p h : Prog α} (hp : Within A p) (hh : Within A h) :
    Within A (p.onPanic h) := by
  induction hp with
  | panic => exact hh
  | ret a => exact .ret a
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e _ he ih
  | mark m p hm _ ih => exact .mark m _ hm ih

/-- An unwind through cleanups within the footprint stays within it. -/
theorem Within.unwindThen {s : List Cleanup} (hs : ∀ c ∈ s, c.Within A) :
    Within A (unwindThen s : Prog α) :=
  Within.bind (Within.unwindAll hs) fun _ => .panic

/-- Replacing the panics of a tree keeps `Until` when the replacement keeps it. -/
theorem Until.onPanic {B : Eff → Prop} {P : α → Prop} {p h : Prog α} (hp : Until A B P p)
    (hh : Until A B P h) : Until A B P (p.onPanic h) := by
  induction hp with
  | ret a ha => exact .ret a ha
  | panic => exact hh
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | stop e k he => exact .stop e _ he
  | op e k he _ ih => exact .op e _ he ih
  | mark m p hm _ ih => exact .mark m _ hm ih

/-- An unwind through cleanups within the footprint meets any `Until`: it never returns. -/
theorem Until.unwindThen {B : Eff → Prop} {P : α → Prop} {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Within A) : Until A B P (unwindThen s : Prog α) :=
  (Within.until (Within.unwindAll hs)).bind fun _ _ => .panic

/-- A caught tree runs out of fuel exactly where the tree does. -/
theorem run_catchPanic_div (p : Prog α) (w : World) :
    p.catchPanic.run w = .div ↔ p.run w = .div := by
  induction p generalizing w with
  | op e k ih =>
    rw [catchPanic, run_op, run_op]
    split
    · next r w' _ => exact ih r w'
    · simp
    · simp
  | mark m p ih => exact ih w
  | ret a => simp [catchPanic]
  | panic => simp [catchPanic]
  | ub => simp [catchPanic]
  | abort => simp [catchPanic]
  | div => simp [catchPanic]

end Prog

/-- The post a tree must meet for its catch to meet `Q`: a return `a` as `some a`, a panic as
`none` at any world (`Outcome.panic` has none). -/
def Post.caught {α : Type} (Q : Post (Option α)) : Post α where
  ok a w := Q.ok (some a) w
  panic := ∀ w, Q.ok none w
  crash := Q.crash
  div := Q.div

namespace Prog

variable {α : Type}

/-- What the run of a caught tree meets, from what the run of the tree meets. -/
theorem holds_catchPanic (p : Prog α) (Q : Post (Option α)) (w : World)
    (h : Q.caught.holds (p.run w)) : Q.holds (p.catchPanic.run w) := by
  induction p generalizing w with
  | op e k ih =>
    rw [catchPanic, run_op]
    rw [run_op] at h
    split
    · next r w' heq => rw [heq] at h; exact ih r w' h
    · next w' heq => rw [heq] at h; exact h
    · next heq => rw [heq] at h; exact h
  | mark m p ih => exact ih w h
  | panic => exact h w
  | ret a => exact h
  | ub => exact h
  | abort => exact h
  | div => exact h

end Prog

end Commonware

namespace M

open Commonware

variable {α : Type}

/-- A run that does not panic is not changed by the cleanups of its panics. -/
theorem result_unwinding (cs : List (M Unit)) (m : M α) (w : World)
    (h : m.result w ≠ .panic) : (unwinding cs m).result w = m.result w := by
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    have hr := result_eq_run m w n hn
    have hrun : (unwinding cs m).run n w = m.run n w :=
      Prog.run_onPanic _ _ w (by show m.run n w ≠ .panic; rw [← hr]; exact h)
    rw [hr, ← hrun]
    exact result_eq_run _ w n (by rw [hrun]; exact hn)
  · have hall : ∀ n, m.run n w = .div := fun n =>
      Classical.byContradiction fun hne => hex ⟨n, hne⟩
    rw [result_eq_div m w hall]
    exact result_eq_div _ w fun n =>
      (Prog.run_onPanic _ _ w (by
        show m.run n w ≠ .panic
        rw [hall n]; intro h; cases h)).trans (hall n)

/-- A `wp` fact that rules out a panic holds with any cleanups on the unwind path. -/
theorem wp_unwinding (cs : List (M Unit)) (m : M α) (Q : Post α) (w : World)
    (hQ : ¬ Q.panic) (h : wp m Q w) : wp (unwinding cs m) Q w := by
  unfold wp at h ⊢
  have hne : m.result w ≠ .panic := fun e => hQ (by rw [e] at h; exact h)
  rw [result_unwinding cs m w hne]
  exact h

/--
A run that does not panic meets the post through the cleanups of its panics: they never run.

Premise: `m` meets `Q` with no panic allowed. Outcomes: ok, crash and divergence as `m`, no
panic.
-/
theorem wp_unwinding_of_noPanic (cs : List (M Unit)) (m : M α) (Q : Post α) (w : World)
    (h : wp m { Q with panic := False } w) : wp (unwinding cs m) Q w := by
  unfold wp at h ⊢
  have hne : m.result w ≠ .panic := fun e => by rw [e] at h; exact h
  rw [result_unwinding cs m w hne]
  generalize m.result w = r at h hne ⊢
  cases r <;> simp_all [Post.holds]

/--
A panic under cleanups whose first entry does not panic: that entry runs, then the panic goes on
under the rest. A panic that left the entry would abort instead (`Prog.unwindAll`).
-/
theorem result_unwinding_panic_cons (c : M Unit) (cs : List (M Unit)) (w : World)
    (h : c.result w ≠ .panic) :
    (unwinding (c :: cs) (M.panic : M α)).result w =
      (c >>= fun _ => unwinding cs (M.panic : M α)).result w := by
  refine result_congr fun n => ?_
  have hn : (c.tree n).run w ≠ .panic := by
    show c.run n w ≠ .panic
    rcases run_eq_result_or_div c w n with h' | h'
    · rw [h']
      intro hc
      cases hc
    · rw [h']
      exact h
  show ((Prog.unwindAll ((c.tree n).toCleanup :: stackAt cs n)).bind
      fun _ => (Prog.panic : Prog α)).run w =
    ((c.tree n).bind fun _ => (Prog.panic : Prog α).onPanic (Prog.unwindThen (stackAt cs n))).run w
  -- The mark that starts an entry changes no run.
  have hstep : ∀ (d : Cleanup) (k kp : Prog Unit),
      (d.unwindStep k kp).run w = (d.andThen k kp).run w :=
    fun d k kp => by cases d <;> rfl
  have hu : (Prog.unwindAll ((c.tree n).toCleanup :: stackAt cs n)).run w =
      ((c.tree n).bind fun _ => Prog.unwindAll (stackAt cs n)).run w := by
    rw [Prog.unwindAll, hstep, Prog.run_toCleanup_andThen _ _ _ w hn]
  have hr : (fun _ : Unit => (Prog.panic : Prog α).onPanic (Prog.unwindThen (stackAt cs n))) =
      fun _ => (Prog.unwindAll (stackAt cs n)).bind fun _ => .panic := rfl
  rw [hr, ← Prog.bind_assoc, Prog.run_bind, Prog.run_bind, hu]

/--
A panic under cleanups meets `Q` when the first cleanup ends normally in a world where the
panic under the rest meets `Q`.

Premise: the first cleanup ends in such a world, or crashes or diverges as `Q` allows. It
does not panic. Outcomes: those of the cleanups, then the panic of `Q`. Never ok.
-/
theorem wp_unwinding_panic_cons {c : M Unit} {cs : List (M Unit)} {Q : Post α} {w : World}
    (h : wp c
      { ok := fun _ w' => wp (unwinding cs (M.panic : M α)) Q w', panic := False,
        crash := Q.crash, div := Q.div } w) :
    wp (unwinding (c :: cs) (M.panic : M α)) Q w := by
  have hne : c.result w ≠ .panic := fun e => by
    rw [wp_def, e] at h
    exact h
  rw [wp_def, result_unwinding_panic_cons c cs w hne, ← wp_def, wp_bind]
  exact wp_mono h (fun _ _ hq => hq) (fun hp => hp.elim) (fun _ hq => hq) id

/-- A panic under no cleanup is the panic. -/
theorem wp_unwinding_nil_panic {Q : Post α} {w : World} :
    wp (unwinding [] (M.panic : M α)) Q w = Q.panic := by
  rw [unwinding_nil, wp_panic]

/--
`catch_unwind` around `m`: a return `a` of `m` is `some a`, a panic of `m` is `none` at the
world where it happened, which no `wp` fact names.

Premises: `m` meets `Q.caught`: `Q` at `some a` for a return, `Q.ok none` at every world for a
panic. Outcomes: ok as above, no panic, crash and divergence as `m`.
-/
theorem wp_catchPanic (m : M α) (Q : Post (Option α)) (w : World) (h : wp m Q.caught w) :
    wp (catchPanic m) Q w := by
  unfold wp at h ⊢
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    have hc : (catchPanic m).run n w ≠ .div := fun e =>
      hn ((Prog.run_catchPanic_div (m.tree n) w).mp e)
    rw [result_eq_run _ w n hc]
    rw [result_eq_run m w n hn] at h
    exact Prog.holds_catchPanic (m.tree n) Q w h
  · have hall : ∀ n, m.run n w = .div := fun n =>
      Classical.byContradiction fun hne => hex ⟨n, hne⟩
    rw [result_eq_div m w hall] at h
    rw [result_eq_div (catchPanic m) w fun n =>
      (Prog.run_catchPanic_div (m.tree n) w).mpr (hall n)]
    exact h

/-- A catch around a computation that does not panic: `some` of what it returns. -/
theorem wp_catchPanic_of_not_panic (m : M α) (Q : Post (Option α)) (w : World)
    (h : wp m { ok := fun a w => Q.ok (some a) w, crash := Q.crash, div := Q.div } w) :
    wp (catchPanic m) Q w :=
  wp_catchPanic m Q w (wp_mono h (fun _ _ x => x) False.elim (fun _ x => x) id)

/--
A hand-back (`M.handBack h m k`): `k` after a return of `m`, the handler `h` after a panic of
`m`, at the world where the panic happened, which no `wp` fact names.

Premises: `m` meets the post that runs `k` into `Q` after a return and asks `h` to meet `Q`
from every world after a panic. Outcomes: ok and panic as `k` and `h` give them, crash and
divergence as `m`, `k` and `h` give them.
-/
theorem wp_handBack {β : Type} (h : M β) (m : M α) (k : α → M β) (Q : Post β) (w : World)
    (hm : wp m
      { ok := fun a w' => wp (k a) Q w'
        panic := ∀ w', wp h Q w'
        crash := Q.crash
        div := Q.div } w) :
    wp (handBack h m k) Q w := by
  unfold handBack
  rw [wp_bind]
  exact wp_catchPanic m _ w hm

/-- A hand-back around a computation that does not panic: the computation, then `k`. -/
theorem wp_handBack_of_not_panic {β : Type} (h : M β) (m : M α) (k : α → M β) (Q : Post β)
    (w : World)
    (hm : wp m { ok := fun a w' => wp (k a) Q w', crash := Q.crash, div := Q.div } w) :
    wp (handBack h m k) Q w :=
  wp_handBack h m k Q w (wp_mono hm (fun _ _ x => x) False.elim (fun _ x => x) id)

/-- A hand-back meets every post that its sequence meets when no panic is allowed: `m` then
`k`, where a panic of `m` would break the post, so it does not happen. -/
theorem wp_handBack_of_bind {β : Type} (h : M β) (m : M α) (k : α → M β) (Q : Post β)
    (w : World) (H : wp (m >>= k) { Q with panic := False } w) : wp (handBack h m k) Q w := by
  rw [wp_bind] at H
  apply wp_handBack_of_not_panic
  exact wp_mono H (fun a w' hk => wp_mono hk (fun _ _ x => x) False.elim (fun _ x => x) id)
    id (fun _ x => x) id

variable {A : Eff → Prop}

/-- The check of a poll's outcome performs no effect. -/
theorem within_check {T : Type} (r : PollOut T) : (PollOut.check r).Within A := by
  cases r
  · exact within_pure _
  · exact within_pure _
  · exact within_panic

/-- The rethrow of a handed-back panic performs no effect. -/
theorem within_rethrow (o : Option α) : (M.rethrow o).Within A := by
  cases o
  · exact within_panic
  · exact within_pure _

/-- A hand-back stays within the footprint when `m`, `k` and the handler do. -/
theorem within_handBack {β : Type} {h : M β} {m : M α} {k : α → M β} (hh : h.Within A)
    (hm : m.Within A) (hk : ∀ a, (k a).Within A) : (handBack h m k).Within A :=
  Within.bind (within_catchPanic hm) fun o => by
    cases o
    · exact hh
    · exact hk _

/-- A panic inside the scope runs each cleanup, so each is in the footprint. -/
theorem within_unwinding {cs : List (M Unit)} {m : M α} (hc : ∀ c ∈ cs, c.Within A)
    (hm : m.Within A) : (unwinding cs m).Within A := fun n => by
  refine (hm n).onPanic (Prog.Within.unwindThen fun c hmem => ?_)
  obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hmem
  exact ((hc d hd) n).toCleanup

/-- Each cleanup of a list is within `A`: one conjunct per cleanup, so that a walk over a list
written out proves one goal per cleanup. -/
def AllWithin (A : Eff → Prop) : List (M Unit) → Prop
  | [] => True
  | c :: cs => c.Within A ∧ AllWithin A cs

theorem AllWithin.mem : ∀ {cs : List (M Unit)}, AllWithin A cs → ∀ c ∈ cs, c.Within A
  | [], _, _, h => absurd h List.not_mem_nil
  | _ :: _, ⟨hd, hds⟩, c, h => by
    rcases List.mem_cons.mp h with rfl | h
    · exact hd
    · exact AllWithin.mem hds c h

/-- `within_unwinding` with one conjunct per cleanup (`AllWithin`). -/
theorem within_unwinding_all {cs : List (M Unit)} {m : M α} (hc : AllWithin A cs)
    (hm : m.Within A) : (unwinding cs m).Within A :=
  within_unwinding hc.mem hm

/-- A panic inside the scope runs each cleanup, so each is in the footprint before any blocked
effect, and the returns of `m` are those of the scope. -/
theorem until_unwinding {B : Eff → Prop} {P : α → Prop} {cs : List (M Unit)} {m : M α}
    (hc : ∀ c ∈ cs, c.Within A) (hm : m.Until A B P) : (unwinding cs m).Until A B P :=
  fun n => by
    refine (hm n).onPanic (Prog.Until.unwindThen fun c hmem => ?_)
    obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hmem
    exact ((hc d hd) n).toCleanup

end M
