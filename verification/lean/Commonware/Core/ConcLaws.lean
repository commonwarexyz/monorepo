import Commonware.Core.Footprint

/-!
# Results of interleaved computations, for every schedule

The invariant rule of `Footprint.lean` says what the world satisfies. This file adds what the
results satisfy. A sequential `wp` fact of one side says nothing once another task runs
between its effects. The specification that survives interleaving is stated per effect:

```text
 Prog.Keeps S P Pp p     from every world in S, each effect of p keeps S (also at a crash),
                         p returns only values in P, and p panics only if Pp.
                         Between two effects of p the world may change in any way that keeps S.

 f.Keeps S P Pp,  g.Keeps S P' Pp,  draws keep S,  S w
 ---------------------------------------------------------------------   wp_join_of_keeps
 wp (M.join f g) { ok: P x.1 and P' x.2 and S w', panic: Pp, crash: S, div: True } w
```

- `Prog.Keeps.run`, `M.Keeps.wp`: a computation that keeps `S` satisfies the postcondition from
  every world in `S`.
- Closed under `pure`, bind, `M.lift`, one effect, `rustLoop` (with a loop invariant),
  `M.both`, `M.join`, `M.select`, `M.joinAll` and `M.joinUntil`.
- Every cleanup a mark pushes keeps `S` too (`Cleanup.Keeps`), because a drop runs it: the
  side that `M.select` stops runs its cleanups (`Keeps.cancel`, `Keeps.both`).
- `Keeps` rules out undefined behaviour from every world in `S`, a footprint does not
  (`wpd_within`). So a footprint is not a special case of `Keeps`.
- `Prog.bothPost`: what `M.both` returns. A stopped side stopped by its own test, and the pair
  `(none, none)` never comes back. So `M.join` and `M.select` panic only if a side
  does (`wp_join_of_keeps`, `wp_select_of_keeps` with `Pp := False`).
- `World.issued_stable`, `wpd_issued_stays`: a request that was issued is pending or has a stored
  reply after every computation. Nothing cancels it. This is what holds for the requests of the
  side that `M.select` dropped and of a future that was polled and dropped.
- `World.reply_stable`, `keeps_wait_of_reply`, `wp_join_wait_wait_of_reply`: a worked example.
  Two joined awaits of completed tickets return the two stored replies for every schedule.

Why this formulation. `Keeps` quantifies over the world before each effect, not over one
run, so it is what an interleaving needs: the other side only moves the world inside `S`. The
value predicates `P` do not mention the world. What a result says about the world goes through
`S`, which may mention tickets and stored replies. Everything is partial correctness: `div` is
accepted, since which side runs is up to the oracle and an unfolding with little fuel stops.
-/

namespace Commonware

/--
From every world in `S`, each effect of the cleanup keeps `S`, and it panics only if `Pp`. A drop
runs it at a world the future reached, which is in `S` when the future keeps `S`.
-/
inductive Cleanup.Keeps (S : World → Prop) (Pp : Prop) : Cleanup → Prop where
  | done : Keeps S Pp .done
  | panic (h : Pp) : Keeps S Pp .panic
  | abort : Keeps S Pp .abort
  | div : Keeps S Pp .div
  | op (e : Eff) (k : e.Resp → Cleanup)
      (hS : ∀ w r w', S w → w.exec e = .next r w' → S w')
      (hk : ∀ w r w', S w → w.exec e = .next r w' → Keeps S Pp (k r))
      (hcrash : ∀ w w', S w → w.exec e = .crash w' → S w') : Keeps S Pp (.op e k)

/-- What a mark adds to a drop of its future keeps `S`: the cleanup of a `push`. -/
def Mark.Keeps (S : World → Prop) (Pp : Prop) : Mark → Prop
  | .push c => c.Keeps S Pp
  | .pop => True
  | .here => True
  | .unwind => True

theorem Cleanup.Keeps.mono {S : World → Prop} {Pp Qp : Prop} (hp : Pp → Qp) {c : Cleanup}
    (h : c.Keeps S Pp) : c.Keeps S Qp := by
  induction h with
  | done => exact .done
  | panic h => exact .panic (hp h)
  | abort => exact .abort
  | div => exact .div
  | op e k hS _ hcrash ih => exact .op e k hS ih hcrash

theorem Mark.Keeps.mono {S : World → Prop} {Pp Qp : Prop} (hp : Pp → Qp) {m : Mark}
    (h : m.Keeps S Pp) : m.Keeps S Qp := by
  cases m with
  | push c => exact Cleanup.Keeps.mono hp h
  | pop => trivial
  | here => trivial
  | unwind => trivial

namespace Prog

variable {α β : Type} {S : World → Prop} {P : α → Prop} {P' : β → Prop} {Pp : Prop}

/--
From every world in `S`, each effect of the tree keeps `S`, the tree returns only values in
`P`, and it panics only if `Pp`. The world may change between two effects of the tree, as long
as `S` still holds. There is no `ub` constructor: a response that leads to undefined behaviour
must be one that no world in `S` gives. So a Raw row of `Core/RawMem.lean` keeps `S` only when
`S` rules out the dead or foreign allocation that the row checks for.
-/
inductive Keeps (S : World → Prop) (P : α → Prop) (Pp : Prop) : Prog α → Prop where
  | ret (a : α) (h : P a) : Keeps S P Pp (.ret a)
  | panic (h : Pp) : Keeps S P Pp .panic
  | abort : Keeps S P Pp .abort
  | div : Keeps S P Pp .div
  | op (e : Eff) (k : e.Resp → Prog α)
      (hS : ∀ w r w', S w → w.exec e = .next r w' → S w')
      (hk : ∀ w r w', S w → w.exec e = .next r w' → Keeps S P Pp (k r))
      (hcrash : ∀ w w', S w → w.exec e = .crash w' → S w') : Keeps S P Pp (.op e k)
  /--
  A scope mark has no effect in a run. The cleanup it pushes keeps `S` too, because a drop
  runs it (`M.cancel`).
  -/
  | mark (m : Mark) (p : Prog α) (hm : m.Keeps S Pp) (h : Keeps S P Pp p) :
      Keeps S P Pp (.mark m p)

/-- A weaker claim on the results and on panics. -/
theorem Keeps.mono {Q : α → Prop} {Qp : Prop} (hP : ∀ a, P a → Q a) (hp : Pp → Qp)
    {p : Prog α} (h : Keeps S P Pp p) : Keeps S Q Qp p := by
  induction h with
  | ret a h => exact .ret a (hP a h)
  | panic h => exact .panic (hp h)
  | abort => exact .abort
  | div => exact .div
  | op e k hS _ hcrash ih => exact .op e k hS ih hcrash
  | mark m p hm _ ih => exact .mark m p (Mark.Keeps.mono hp hm) ih

/-- A run from a world in `S` ends in `S` with a value in `P`, or at a crash in `S`. -/
theorem Keeps.run {p : Prog α} (h : Keeps S P Pp p) {w : World} (hw : S w) :
    match p.run w with
    | .ok a w' => P a ∧ S w'
    | .panic => Pp
    | .ub => False
    | .crash w' => S w'
    | .div => True := by
  induction h generalizing w with
  | ret a h => exact ⟨h, hw⟩
  | panic h => exact h
  | abort => exact hw
  | div => trivial
  | op e k hS _ hcrash ih =>
    rw [run_op]
    cases hx : w.exec e with
    | next r w' => exact ih w r w' hw hx (hS w r w' hw hx)
    | crash w' => exact hcrash w w' hw hx
    | hang => trivial
  | mark m p _ _ ih => rw [run_mark]; exact ih hw

/-- A sequence: the second part only has to work for the values the first part can return. -/
theorem Keeps.bind {p : Prog α} {f : α → Prog β} (hp : Keeps S P Pp p)
    (hf : ∀ a, P a → Keeps S P' Pp (f a)) : Keeps S P' Pp (p.bind f) := by
  induction hp with
  | ret a h => exact hf a h
  | panic h => exact .panic h
  | abort => exact .abort
  | div => exact .div
  | op e k hS _ hcrash ih => exact .op e _ hS ih hcrash
  | mark m p hm _ ih => exact .mark m _ hm ih

/-- A mark that keeps `S` leaves a stack of cleanups that keep `S`. -/
theorem _root_.Commonware.Mark.Keeps.step {m : Mark} (hm : m.Keeps S Pp) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Keeps S Pp) : ∀ c ∈ m.step s, c.Keeps S Pp := by
  cases m with
  | push c =>
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact hm
    · exact hs x hx
  | pop =>
    intro x hx
    cases s with
    | nil => simp [Mark.step] at hx
    | cons y t => exact hs x (List.mem_cons_of_mem _ hx)
  | here => exact hs
  | unwind => exact hs

theorem Keeps.andThen {c : Cleanup} (hc : c.Keeps S Pp) {Q : Unit → Prop} {k kp : Prog Unit}
    (hk : Keeps S Q Pp k) (hkp : Pp → Keeps S Q Pp kp) : Keeps S Q Pp (c.andThen k kp) := by
  induction hc with
  | done => exact hk
  | panic h => exact hkp h
  | abort => exact .abort
  | div => exact .div
  | op e f hS _ hcrash ih => exact .op e _ hS ih hcrash

theorem Keeps.unwindStep {c : Cleanup} (hc : c.Keeps S Pp) {Q : Unit → Prop} {k kp : Prog Unit}
    (hk : Keeps S Q Pp k) (hkp : Pp → Keeps S Q Pp kp) : Keeps S Q Pp (c.unwindStep k kp) := by
  cases c with
  | done => exact hk
  | div => exact .div
  | _ => exact .mark _ _ trivial (Keeps.andThen hc hk hkp)

theorem Keeps.unwindAll {s : List Cleanup} (hs : ∀ c ∈ s, c.Keeps S Pp) (hp : Pp) :
    Keeps S (fun _ => True) Pp (Prog.unwindAll s) := by
  induction s with
  | nil => exact .panic hp
  | cons c s ih =>
    exact Keeps.unwindStep (hs c (by simp)) (ih fun x hx => hs x (List.mem_cons_of_mem _ hx))
      fun _ => .abort

/-- A stack of cleanups that keep `S` keeps `S` when it runs, with its unwinds. -/
theorem Keeps.runAll {s : List Cleanup} (hs : ∀ c ∈ s, c.Keeps S Pp) :
    Keeps S (fun _ => True) Pp (Prog.runAll s) := by
  induction s with
  | nil => exact .ret () trivial
  | cons c s ih =>
    have ht : ∀ x ∈ s, x.Keeps S Pp := fun x hx => hs x (List.mem_cons_of_mem _ hx)
    exact Keeps.andThen (hs c (by simp)) (ih ht) fun hp => Keeps.unwindAll ht hp

theorem Keeps.toCleanup {p : Prog Unit} {Q : Unit → Prop} (hp : Keeps S Q Pp p) :
    p.toCleanup.Keeps S Pp := by
  induction hp with
  | ret _ _ => exact .done
  | panic h => exact .panic h
  | abort => exact .abort
  | div => exact .div
  | op e k hS _ hcrash ih => exact .op e _ hS ih hcrash
  | mark m p _ _ ih => exact ih

/-- What a drop of a tree that keeps `S` runs keeps `S`. -/
theorem Keeps.owes {p : Prog α} (hp : Keeps S P Pp p) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Keeps S Pp) {l : List Cleanup} (hl : p.owes s = some l) :
    ∀ c ∈ l, c.Keeps S Pp := by
  induction hp generalizing s with
  | div => simp [Prog.owes] at hl
  | mark m p hm _ ih =>
    cases m with
    | push c => exact ih (Mark.Keeps.step (m := .push c) hm hs) hl
    | pop => exact ih (Mark.Keeps.step (m := .pop) hm hs) hl
    | here => simp only [Prog.owes, Option.some.injEq] at hl; exact hl ▸ hs
    | unwind => exact ih hs hl
  | _ => simp only [Prog.owes, Option.some.injEq] at hl; exact hl ▸ hs

/-- A drop of a future that keeps `S` keeps `S`. -/
theorem Keeps.cancel {p : Prog α} (hp : Keeps S P Pp p) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Keeps S Pp) : Keeps S (fun _ => True) Pp (p.cancel s) := by
  rw [Prog.cancel_eq_owes]
  cases hl : p.owes s with
  | none => exact .div
  | some l => exact Keeps.runAll (hp.owes hs hl)

theorem Keeps.pushAll {s : List Cleanup} (hs : ∀ c ∈ s, c.Keeps S Pp) {t : Prog α}
    (ht : Keeps S P Pp t) : Keeps S P Pp (Prog.pushAll s t) := by
  induction s generalizing t with
  | nil => exact ht
  | cons c s ih =>
    exact ih (fun x hx => hs x (List.mem_cons_of_mem _ hx)) (.mark _ _ (hs c (by simp)) ht)

/-- The drop of two futures that keep `S` keeps `S`. -/
theorem Keeps.dropTwo {p : Prog α} (hp : Keeps S P Pp p) {sp : List Cleanup}
    (hsp : ∀ c ∈ sp, c.Keeps S Pp) {q : Prog β} (hq : Keeps S P' Pp q) {sq : List Cleanup}
    (hsq : ∀ c ∈ sq, c.Keeps S Pp) : (Prog.dropTwo p sp q sq).Keeps S Pp := by
  unfold Prog.dropTwo
  cases ha : p.owes sp with
  | none => exact .div
  | some a =>
    cases hb : q.owes sq with
    | none => exact .div
    | some b =>
      refine (Keeps.runAll fun c hc => ?_).toCleanup
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl
      · exact (Keeps.runAll (hp.owes hsp ha)).toCleanup
      · exact (Keeps.runAll (hq.owes hsq hb)).toCleanup

end Prog

end Commonware

namespace Commonware

namespace Prog

variable {α β : Type} {S : World → Prop} {P : α → Prop} {P' : β → Prop} {Pp : Prop}

/-! ## Interleaving -/

/--
What `both sa sb` returns when the left results are in `P` and the right results in `P'`.

```text
 (some a, none)     the left side stopped the run: P a and sa a
 (some a, some b)   both sides returned: P a, P' b, and the left result did not stop the run
 (none, some b)     the right side stopped the run: P' b and sb b
 (none, none)       never
```
-/
def bothPost (sa : α → Bool) (sb : β → Bool) (P : α → Prop) (P' : β → Prop) :
    Option α × Option β → Prop
  | (some a, none) => P a ∧ sa a = true
  | (some a, some b) => P a ∧ P' b ∧ sa a = false
  | (none, some b) => P' b ∧ sb b = true
  | (none, none) => False

theorem Keeps.bothGo (sa : α → Bool) (sb : β → Bool) (hd : ∀ w, S w → S w.draw.2) {e : Eff}
    {left : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β)} {da : Prog Unit}
    {dr : List Cleanup → Prog β → Cleanup}
    (hS : ∀ w r w', S w → w.exec e = .next r w' → S w')
    (hleft : ∀ w r w', S w → w.exec e = .next r w' → ∀ sq q, (∀ c ∈ sq, c.Keeps S Pp) →
      Keeps S P' Pp q → Keeps S (bothPost sa sb P P') Pp (left r sq q))
    (hcrash : ∀ w w', S w → w.exec e = .crash w' → S w')
    (hda : Keeps S (fun _ => True) Pp da)
    (hdr : ∀ sq q, (∀ c ∈ sq, c.Keeps S Pp) → Keeps S P' Pp q → (dr sq q).Keeps S Pp)
    {q : Prog β} (hq : Keeps S P' Pp q) :
    ∀ {sq0 : List Cleanup} {q0 : Prog β} {sq : List Cleanup}, (∀ c ∈ sq0, c.Keeps S Pp) →
      Keeps S P' Pp q0 → (∀ c ∈ sq, c.Keeps S Pp) →
      Keeps S (bothPost sa sb P P') Pp (Prog.bothGo sb e left da dr sq0 q0 sq q) := by
  induction hq with
  | ret b hb =>
    intro _ _ _ hs0 hq0 _
    rw [bothGo_ret]
    split
    · rename_i hsb
      exact hda.bind fun _ _ => .mark _ _ trivial (.ret _ ⟨hb, hsb⟩)
    · exact .op e _ hS (fun w r w' hw hx => .mark _ _ trivial (hleft w r w' hw hx _ _ hs0 hq0))
        hcrash
  | panic h => intros; exact .panic h
  | abort => intros; exact .abort
  | div => intros; exact .div
  | op e' k' hS' hk' hcrash' ih =>
    intro _ _ _ hs0 hq0 hs
    rw [bothGo_op]
    refine .op .draw _ (fun w r w' hw hx => ?_) (fun w n w' _ _ => ?_) (fun w w' _ hx => ?_)
    · cases hx
      exact hd w hw
    · split
      · exact .op e _ hS
          (fun w r w' hw hx => .mark _ _ trivial (hleft w r w' hw hx _ _ hs0 hq0)) hcrash
      · exact .op e' _ hS' (fun w r w' hw hx => .mark _ _ trivial
          (.mark (.push _) _ (hdr _ _ hs (hk' w r w' hw hx))
            (.mark .here _ trivial (ih w r w' hw hx hs (hk' w r w' hw hx) hs)))) hcrash'
    · cases hx
  | mark m q hm _ ih =>
    intro _ _ _ hs0 hq0 hs
    rw [bothGo_mark]
    exact ih hs0 hq0 (Mark.Keeps.step hm hs)

theorem Keeps.bothAt (sa : α → Bool) (sb : β → Bool) (hd : ∀ w, S w → S w.draw.2) {p : Prog α}
    (hp : Keeps S P Pp p) :
    ∀ {sq0 : List Cleanup} {q0 : Prog β} {sp0 : List Cleanup} {p0 : Prog α} {sp : List Cleanup},
      (∀ c ∈ sq0, c.Keeps S Pp) → Keeps S P' Pp q0 → (∀ c ∈ sp0, c.Keeps S Pp) →
      Keeps S P Pp p0 → (∀ c ∈ sp, c.Keeps S Pp) →
      Keeps S (bothPost sa sb P P') Pp (Prog.bothAt sa sb sq0 q0 sp0 p0 sp p) := by
  induction hp with
  | ret a ha =>
    intro _ _ _ _ _ hsq0 hq0 _ _ _
    simp only [Prog.bothAt]
    split
    · rename_i hsa
      exact (hq0.cancel hsq0).bind fun _ _ => .mark _ _ trivial (.ret _ ⟨ha, hsa⟩)
    · rename_i hsa
      exact .mark _ _ trivial (Keeps.pushAll hsq0
        (hq0.bind fun b hb => .ret _ ⟨ha, hb, by simpa using hsa⟩))
  | panic h => intros; exact .panic h
  | abort => intros; exact .abort
  | div => intros; exact .div
  | op e k hS hk hcrash ih =>
    intro _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [Prog.bothAt]
    exact Keeps.bothGo sa sb hd hS
      (fun w r w' hw hx sq q hsq hq => .mark (.push _) _
        (Keeps.dropTwo (hk w r w' hw hx) hsp hq hsq)
        (.mark .here _ trivial (ih w r w' hw hx hsq hq hsp (hk w r w' hw hx) hsp)))
      hcrash (hp0.cancel hsp0) (fun sq q hsq hq => Keeps.dropTwo hp0 hsp0 hq hsq) hq0 hsq0 hq0
      hsq0
  | mark m p hm _ ih =>
    intro _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [Prog.bothAt]
    exact ih hsq0 hq0 hsp0 hp0 (Mark.Keeps.step hm hsp)

/--
An interleaving of two trees that keep `S` keeps `S`, for every schedule, with the drops of the
side it stops. Its results are results of the sides. The scheduling draws must keep `S`.
-/
theorem Keeps.both (sa : α → Bool) (sb : β → Bool) (hd : ∀ w, S w → S w.draw.2) {p : Prog α}
    (hp : Keeps S P Pp p) {q : Prog β} (hq : Keeps S P' Pp q) :
    Keeps S (bothPost sa sb P P') Pp (Prog.both sa sb p q) :=
  .mark (.push _) _ (Keeps.dropTwo hp (by simp) hq (by simp))
    (.mark _ _ trivial (Keeps.bothAt sa sb hd hp (by simp) hq (by simp) hp (by simp)))

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type} {S : World → Prop} {P : α → Prop} {P' : β → Prop} {Pp : Prop}

/-! ## Computations that keep an invariant -/

/-- Every unfolding of the computation keeps `S` and returns only values in `P`. -/
def Keeps (S : World → Prop) (P : α → Prop) (Pp : Prop) (m : M α) : Prop :=
  ∀ n, (m.tree n).Keeps S P Pp

theorem Keeps.mono {Q : α → Prop} {Qp : Prop} (hP : ∀ a, P a → Q a) (hp : Pp → Qp) {m : M α}
    (h : m.Keeps S P Pp) : m.Keeps S Q Qp := fun n => (h n).mono hP hp

theorem keeps_lift {p : Prog α} (h : p.Keeps S P Pp) : (lift p).Keeps S P Pp := fun _ => h
theorem keeps_pure (a : α) (h : P a) : (pure a : M α).Keeps S P Pp := fun _ => .ret a h
theorem keeps_panic (h : Pp) : (M.panic : M α).Keeps S P Pp := fun _ => .panic h
theorem keeps_unreachable (h : Pp) : (M.unreachable : M α).Keeps S P Pp := fun _ => .panic h
theorem keeps_div : (M.div : M α).Keeps S P Pp := fun _ => .div

/-- One effect keeps `S` when it does so from every world in `S`. `P` is what it answers. -/
theorem keeps_op (e : Eff) {P : e.Resp → Prop}
    (hnext : ∀ w r w', S w → w.exec e = .next r w' → S w' ∧ P r)
    (hcrash : ∀ w w', S w → w.exec e = .crash w' → S w') :
    (lift (.op e .ret)).Keeps S P Pp :=
  fun _ => .op e _ (fun w r w' hw hx => (hnext w r w' hw hx).1)
    (fun w r w' hw hx => .ret r (hnext w r w' hw hx).2) hcrash

/-- A sequence: the second part only has to work for the values the first part can return. -/
theorem Keeps.bind {m : M α} {f : α → M β} (hm : m.Keeps S P Pp)
    (hf : ∀ a, P a → (f a).Keeps S P' Pp) : (m >>= f).Keeps S P' Pp :=
  fun n => (hm n).bind fun a ha => hf a ha n

theorem Keeps.map {m : M α} (g : α → β) (hm : m.Keeps S P Pp) (hg : ∀ a, P a → P' (g a)) :
    (g <$> m).Keeps S P' Pp := fun n => (hm n).bind fun a ha => .ret (g a) (hg a ha)

/-- A loop keeps `S` when its body does. `Inv` is an invariant on the loop state. -/
theorem keeps_rustLoop {σ ρ : Type} {body : σ → M (σ ⊕ ρ)} {P : ρ → Prop} (Inv : σ → Prop)
    (h : ∀ s, Inv s → (body s).Keeps S (fun x => match x with
      | .inl s' => Inv s'
      | .inr r => P r) Pp)
    {init : σ} (h0 : Inv init) : (rustLoop body init).Keeps S P Pp := by
  intro n
  have key : ∀ k s, Inv s → (rustLoop.go body n k s).Keeps S P Pp := by
    intro k
    induction k with
    | zero => intro s _; exact .div
    | succ k ih =>
      intro s hs
      refine Prog.Keeps.bind (h s hs n) fun x hx => ?_
      cases x with
      | inl s' => exact ih s' hx
      | inr r => exact .ret r hx
  exact key n init h0

/--
An interleaving of futures of one task that keep `S` keeps `S`, for every schedule.
-/
theorem Keeps.bothInTask (sa : α → Bool) (sb : β → Bool) (hd : ∀ w, S w → S w.draw.2)
    {m : M α} {m' : M β} (hm : m.Keeps S P Pp) (hm' : m'.Keeps S P' Pp) :
    (bothInTask sa sb m m').Keeps S (Prog.bothPost sa sb P P') Pp :=
  fun n => (hm n).both sa sb hd (hm' n)

/--
An interleaving of tasks that keep `S` and make no weak access keeps `S`, for every schedule.
A weak access in a side is undefined behaviour there (`M.noWeak`), which keeps nothing.
-/
theorem Keeps.both (sa : α → Bool) (sb : β → Bool) (hd : ∀ w, S w → S w.draw.2) {m : M α}
    {m' : M β} (hwm : m.WeakFree) (hwm' : m'.WeakFree) (hm : m.Keeps S P Pp)
    (hm' : m'.Keeps S P' Pp) :
    (both sa sb m m').Keeps S (Prog.bothPost sa sb P P') Pp := by
  show (M.bothInTask sa sb m.noWeak m'.noWeak).Keeps S _ Pp
  rw [noWeak_of_weakFree hwm, noWeak_of_weakFree hwm']
  exact hm.bothInTask sa sb hd hm'

/-- Both results of a join are results of its sides. A join adds no panic. -/
theorem Keeps.join (hd : ∀ w, S w → S w.draw.2) {m : M α} {m' : M β} (hwm : m.WeakFree)
    (hwm' : m'.WeakFree) (hm : m.Keeps S P Pp) (hm' : m'.Keeps S P' Pp) :
    (join m m').Keeps S (fun x => P x.1 ∧ P' x.2) Pp := by
  refine (hm.both _ _ hd hwm hwm' hm').bind fun x hx => ?_
  rcases x with ⟨_ | a, _ | b⟩
  · exact absurd hx id
  · exact absurd hx.2 (by simp)
  · exact absurd hx.2 (by simp)
  · exact keeps_pure _ ⟨hx.1, hx.2.1⟩

/-- The result of a select is a result of the side that won. A select adds no panic. -/
theorem Keeps.select (hd : ∀ w, S w → S w.draw.2) {m : M α} {m' : M β} (hwm : m.WeakFree)
    (hwm' : m'.WeakFree) (hm : m.Keeps S P Pp) (hm' : m'.Keeps S P' Pp) :
    (select m m').Keeps S (fun x => match x with
      | .inl a => P a
      | .inr b => P' b) Pp := by
  refine (hm.both _ _ hd hwm hwm' hm').bind fun x hx => ?_
  rcases x with ⟨_ | a, _ | b⟩
  · exact absurd hx id
  · exact keeps_pure _ hx.1
  · exact keeps_pure _ hx.1
  · exact keeps_pure _ hx.1

/-- Every result of `joinAll` is a result of one of the futures, and none is missing. -/
theorem keeps_joinAll (hd : ∀ w, S w → S w.draw.2) {fs : List (M α)}
    (hw : ∀ m ∈ fs, m.WeakFree) (h : ∀ m ∈ fs, m.Keeps S P Pp) :
    (joinAll fs).Keeps S (fun l => l.length = fs.length ∧ ∀ a ∈ l, P a) Pp := by
  induction fs with
  | nil => exact keeps_pure [] ⟨rfl, fun a ha => by simp at ha⟩
  | cons m rest ih =>
    rw [joinAll_cons]
    have hwr : ∀ m' ∈ rest, m'.WeakFree := fun m' hm' => hw m' (List.mem_cons_of_mem _ hm')
    refine ((h m (List.mem_cons_self ..)).join hd (hw m (List.mem_cons_self ..))
      (within_joinAll (A := fun e => ¬ e.IsAccess) (fun h => h) hwr)
      (ih hwr fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))).bind fun x hx => ?_
    refine keeps_pure _ ⟨by simp [hx.2.1], fun a ha => ?_⟩
    rcases List.mem_cons.mp ha with rfl | ha
    · exact hx.1
    · exact hx.2.2 a ha

/-- Every result that `joinUntil` returns is a result of one of the futures. -/
theorem keeps_joinUntil (stop : α → Bool) (hd : ∀ w, S w → S w.draw.2) {fs : List (M α)}
    (h : ∀ m ∈ fs, m.Keeps S P Pp) :
    (joinUntil stop fs).Keeps S (fun l => l.length = fs.length ∧ ∀ a, some a ∈ l → P a) Pp := by
  induction fs with
  | nil => exact keeps_pure [] ⟨rfl, fun a ha => by simp at ha⟩
  | cons m rest ih =>
    refine ((h m (List.mem_cons_self ..)).bothInTask _ _ hd
      (ih fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))).bind fun x hx => ?_
    rcases x with ⟨_ | a, _ | l⟩
    · exact absurd hx id
    · refine keeps_pure _ ⟨by simp [hx.1.1], fun a ha => ?_⟩
      rcases List.mem_cons.mp ha with ha | ha
      · cases ha
      · exact hx.1.2 a ha
    · refine keeps_pure _ ⟨by simp, fun a' ha => ?_⟩
      rcases List.mem_cons.mp ha with ha | ha
      · cases ha
        exact hx.1
      · simp at ha
    · refine keeps_pure _ ⟨by simp [hx.2.1.1], fun a' ha => ?_⟩
      rcases List.mem_cons.mp ha with ha | ha
      · cases ha
        exact hx.1
      · exact hx.2.1.2 a' ha

end M

namespace M

open Commonware

variable {α : Type} {S : World → Prop} {P : α → Prop} {Pp : Prop}

/--
A computation that keeps `S`, run from a world in `S`: it returns a value in `P` in a world
in `S`, it crashes in a world in `S`, and it panics only if `Pp`.
-/
theorem Keeps.wp {m : M α} (h : m.Keeps S P Pp) {w : World} (hw : S w) :
    wp m { ok := fun a w' => P a ∧ S w', panic := Pp, crash := fun w' => S w', div := True }
      w := by
  unfold Commonware.wp
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [result_eq_run m w n hn]
    have hr := (h n).run hw
    unfold run
    cases hx : (m.tree n).run w <;> simp only [hx, Post.holds] at hr ⊢ <;> exact hr
  · rw [result_eq_div m w fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩]
    trivial

end M

namespace Commonware

section results

variable {α β : Type} {S : World → Prop} {P : α → Prop} {P' : β → Prop} {Pp : Prop}
  {w : World}

/--
Results of a join, for every schedule. When both sides keep `S`, each component of the pair
satisfies the claim of its side, the world is in `S`, and the join panics only if a side may.
-/
theorem wp_join_of_keeps (hd : ∀ w, S w → S w.draw.2) {f : Future α} {g : Future β}
    (hwf : f.WeakFree) (hwg : g.WeakFree) (hf : f.Keeps S P Pp) (hg : g.Keeps S P' Pp)
    (hw : S w) :
    wp (M.join f g)
      { ok := fun x w' => (P x.1 ∧ P' x.2) ∧ S w', panic := Pp, crash := fun w' => S w',
        div := True } w :=
  (hf.join hd hwf hwg hg).wp hw

/-- Results of a select, for every schedule: the winner's result satisfies its side's claim. -/
theorem wp_select_of_keeps (hd : ∀ w, S w → S w.draw.2) {f : Future α} {g : Future β}
    (hwf : f.WeakFree) (hwg : g.WeakFree) (hf : f.Keeps S P Pp) (hg : g.Keeps S P' Pp)
    (hw : S w) :
    wp (M.select f g)
      { ok := fun x w' => (match x with
          | .inl a => P a
          | .inr b => P' b) ∧ S w',
        panic := Pp, crash := fun w' => S w', div := True } w :=
  (hf.select hd hwf hwg hg).wp hw

/-- Results of `joinAll`, for every schedule: one result per future, each satisfies `P`. -/
theorem wp_joinAll_of_keeps (hd : ∀ w, S w → S w.draw.2) {fs : List (Future α)}
    (hwf : ∀ f ∈ fs, f.WeakFree) (h : ∀ f ∈ fs, f.Keeps S P Pp) (hw : S w) :
    wp (M.joinAll fs)
      { ok := fun l w' => (l.length = fs.length ∧ ∀ a ∈ l, P a) ∧ S w', panic := Pp,
        crash := fun w' => S w', div := True } w :=
  (M.keeps_joinAll hd hwf h).wp hw

end results

end Commonware

namespace World

open Commonware Commonware.Runtime

/-! ## Issued requests are never cancelled -/

/-- Ticket `t` was issued and is not lost: its request is pending or its reply is stored. -/
def Issued (t : Nat) (w : World) : Prop :=
  (∃ p ∈ w.pending, p.ticket = t) ∨ (w.reply? t).isSome

variable {t : Nat} {w : World}

theorem Issued.of_reply {r : Reply} (h : w.reply? t = some r) : w.Issued t :=
  Or.inr (by rw [h]; rfl)

theorem Issued.completeAt (h : w.Issued t) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).Issued t := by
  rcases h with ⟨q, hq, hqt⟩ | h
  · unfold World.completeAt
    split
    · exact Or.inl ⟨q, hq, hqt⟩
    · rename_i p hp
      by_cases hqi : q ∈ w.pending.eraseIdx i
      · exact Or.inl ⟨q, hqi, hqt⟩
      · obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hq
        have hji : j = i := Classical.byContradiction fun hne =>
          hqi (List.mem_eraseIdx_iff_getElem?.mpr ⟨j, hne, hj⟩)
        have hqp : q = p := by
          rw [hji, hp] at hj
          exact (Option.some.inj hj).symm
        right
        simp [World.reply?, List.find?_append, ← hqp, hqt]
  · obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp h
    exact .of_reply (reply?_completeAt w i fate t r hr)

theorem Issued.background (allow : Pending → Bool) (budget : Nat) (h : w.Issued t) :
    (w.background allow budget).Issued t := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold World.background
    simp only
    split
    · exact h
    · split
      · exact h
      · exact ih (Issued.completeAt (w := (w.draw.2).draw.2) h _ _)

theorem Issued.completeNow (h : w.Issued t) (t' : Nat) (fate : Option Nat) :
    (w.completeNow t' fate).Issued t := by
  unfold World.completeNow
  split
  · exact h.completeAt _ _
  · exact h

theorem Issued.drain (sel : Pending → Bool) (h : w.Issued t) : (w.drain sel).Issued t :=
  foldl_preserves (fun w : World => w.Issued t) _
    (fun _ q hw => Issued.completeNow hw q.ticket none) _ w h

theorem Issued.completeTicket (h : w.Issued t) (t' : Nat) (fate : Option Nat) :
    (w.completeTicket t' fate).Issued t := by
  unfold World.completeTicket
  split
  · exact h
  · exact ((h.background _ _).drain _).completeNow _ _

/--
No effect cancels a request. Once a ticket is issued, after every effect of every task its
request is still pending or its reply is stored.
-/
theorem issued_stable (t : Nat) : Stable (fun _ => True) (Issued t) where
  next := by
    intro e _ w r w' hw hx
    cases e with
    | draw => simp only [exec, Exec.next.injEq] at hx; rw [← hx.2]; exact hw
    | emit ev => simp only [exec, Exec.next.injEq] at hx; rw [← hx.2]; exact hw
    | issue q =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      split
      · apply Issued.completeAt
        rcases hw.background (fun _ => true) w.pending.length with ⟨p, hp, hpt⟩ | h
        · exact Or.inl ⟨p, List.mem_append_left _ hp, hpt⟩
        · exact Or.inr h
      · rcases hw.background (fun _ => true) w.pending.length with ⟨p, hp, hpt⟩ | h
        · exact Or.inl ⟨p, List.mem_append_left _ hp, hpt⟩
        · exact Or.inr h
    | wait t' =>
      simp only [exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · split at hx
        · simp only [Exec.next.injEq] at hx
          rw [← hx.2]
          exact Issued.completeTicket
            (w := (w.background (fun p => p.ticket != t') w.pending.length).draw.2)
            (hw.background _ _) _ _
        · exact absurd hx (by simp)
    | poll t' =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hw.background _ _
    | cell c =>
      obtain ⟨cs, -, rfl⟩ := exec_cell_next hx
      exact hw
    | yield => rw [exec_yield_next hx]; exact hw
    | task op => rcases exec_task_next hx with rfl | rfl <;> exact hw
    | tls key put => obtain ⟨_, rfl⟩ := exec_tls_next hx; exact hw
    | weak p op => obtain ⟨_, _, rfl⟩ := exec_weak_next hx; exact hw
  crash := by
    intro e _ w w' hw hx
    cases e with
    | wait t' =>
      simp only [exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact hw.background (fun p => p.ticket != t') w.pending.length
      · split at hx <;> exact absurd hx (by simp)
    | cell c => exact absurd hx (exec_cell_ne_crash c w w')
    | yield => rw [exec_yield_crash hx]; exact hw
    | task op => rw [exec_task_crash hx]; exact hw
    | tls key put => exact absurd hx (exec_tls_ne_crash _ _ _ _)
    | _ => simp [exec] at hx

/-- An issue leaves its request pending, or completed when it is instant, under the ticket it
returns. -/
theorem issued_of_exec_issue {r : Request} {w' : World}
    (h : w.exec (.issue r) = .next t w') : w'.Issued t := by
  simp only [exec, Exec.next.injEq] at h
  rw [← h.2, ← h.1]
  split
  · exact Issued.completeAt (w := w.issuedAt r)
      (Or.inl ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl⟩) _ _
  · exact Or.inl ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl⟩

end World

namespace Commonware

/--
Requests are never cancelled, by any computation and under any schedule. A ticket that was
issued before `m` runs is pending or has a stored reply in every world `m` can leave. This
holds for `M.select`, which drops the side that lost, and for a future that was polled
and then dropped: the requests they issued stay pending and can still complete. It holds where
`m` has a meaning: a `wp` fact of `m` rules undefined behaviour out (`wp_and_wpd`).
-/
theorem wpd_issued_stays {α : Type} (m : M α) {t : Nat} {w : World} (h : w.Issued t) :
    wpd m { ok := fun _ w' => w'.Issued t, panic := True, crash := fun w' => w'.Issued t,
            div := True } w :=
  wpd_within (World.issued_stable t) (M.within_true m) h

end Commonware

namespace World

open Commonware Commonware.Runtime

/-- The stored reply of a completed ticket is kept by every effect, also at a crash. -/
theorem reply_stable (t : Nat) (r : Reply) :
    Stable (fun _ => True) (fun w => w.reply? t = some r) where
  next := fun e _ w x w' hw hx => exec_reply_stable e w w' x t r hw hx
  crash := by
    intro e _ w w' hw hx
    cases e with
    | wait t' =>
      simp only [exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact reply?_background (fun p => p.ticket != t') w.pending.length w t r hw
      · split at hx <;> exact absurd hx (by simp)
    | cell c => exact absurd hx (exec_cell_ne_crash c w w')
    | yield => rw [exec_yield_crash hx]; exact hw
    | task op => rw [exec_task_crash hx]; exact hw
    | tls key put => exact absurd hx (exec_tls_ne_crash _ _ _ _)
    | _ => simp [exec] at hx

end World

namespace Commonware

open Commonware.Runtime

/-! ## Worked example -/

/--
An await of a ticket keeps every invariant `S` that all effects keep and that says the ticket
has the stored reply `r`. It returns `r` and does not panic.
-/
theorem keeps_wait_of_reply {S : World → Prop} (hS : World.Stable (fun _ => True) S) (t : Nat)
    (r : Reply) (hreply : ∀ w, S w → w.reply? t = some r) :
    (M.wait t).Keeps S (fun x => x = r) False :=
  M.keeps_op (.wait t)
    (fun w x w' hw hx =>
      ⟨hS.next _ trivial w x w' hw hx, World.exec_wait_of_reply w w' t r x (hreply w hw) hx⟩)
    (fun w w' hw hx => hS.crash _ trivial w w' hw hx)

/--
Two joined awaits of completed tickets return the two stored replies, for every schedule of
the join and every completion order of other requests. The join does not panic.
-/
theorem wp_join_wait_wait_of_reply {t u : Nat} {r s : Reply} {w : World}
    (ht : w.reply? t = some r) (hu : w.reply? u = some s) :
    wp (M.join (M.wait t) (M.wait u))
      { ok := fun x _ => x = (r, s), panic := False, crash := fun _ => True, div := True } w := by
  have hS := (World.reply_stable t r).and (World.reply_stable u s)
  have hwt : ∀ v : Nat, (M.wait v).WeakFree := fun _ _ => .op _ _ (fun h => h) fun _ => .ret _
  have h := wp_join_of_keeps (S := fun w => w.reply? t = some r ∧ w.reply? u = some s)
    (fun _ hw => hS.draw trivial hw) (hwt t) (hwt u) (keeps_wait_of_reply hS t r fun _ h => h.1)
    (keeps_wait_of_reply hS u s fun _ h => h.2) ⟨ht, hu⟩
  refine wp_mono h ?_ id (fun _ _ => trivial) id
  rintro ⟨a, b⟩ w' ⟨⟨ha, hb⟩, -⟩
  exact Prod.ext ha hb

end Commonware
