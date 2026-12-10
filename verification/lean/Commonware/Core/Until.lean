import Commonware.Core.ConcLaws

/-!
# Invariants that block an effect

A footprint says which effects a computation performs. Some invariants do more: while they
hold, an effect cannot run at all. A held lock is one: while it is held, a `lock` of the same
cell never returns. So what a task does after that `lock` cannot break the invariant, because
it does not happen.

```text
 Prog.Until A B P p     every effect of p before its first effect in B satisfies A. On a path
                        without an effect in B, p returns only values in P.
                        Nothing is asked of p after an effect in B.

 M.Until A B P m,  World.Stable A S,  every effect in B hangs from a world in S,  S w
 -------------------------------------------------------------------------------   wpd_until
 wpd m { ok := P a and S w', crash := S, panic := True, div := True } w
```

The predicate is closed under bind, `M.both`, `M.join` and `M.select`, so the rule
holds for every schedule of interleaved tasks. `M.Within` is the special case with no
blocked effect. `Core/LockLaws.lean` instantiates it: `S` is "the cell is held", `B` is "a
lock or rlock of that cell", `A` is "does not release or write that cell".

Like a footprint, the predicate is about effects only: the rule concludes `wpd`, and a `wp`
fact of the same computation rules undefined behaviour out (`wp_and_wpd`).
-/

namespace Commonware

namespace Prog

variable {α β : Type} {A B : Eff → Prop} {P : α → Prop} {P' : β → Prop}

/--
Every effect of the tree before its first effect in `B` satisfies `A`, and so does every
cleanup a mark before it pushes (a drop there runs it). The tree returns only values in `P` on
a path without an effect in `B`.
-/
inductive Until (A B : Eff → Prop) (P : α → Prop) : Prog α → Prop where
  | ret (a : α) (h : P a) : Until A B P (.ret a)
  | panic : Until A B P .panic
  | ub : Until A B P .ub
  | abort : Until A B P .abort
  | div : Until A B P .div
  | stop (e : Eff) (k : e.Resp → Prog α) (he : B e) : Until A B P (.op e k)
  | op (e : Eff) (k : e.Resp → Prog α) (he : A e) (hk : ∀ r, Until A B P (k r)) :
    Until A B P (.op e k)
  | mark (m : Mark) (p : Prog α) (hm : m.Within A) (hp : Until A B P p) :
    Until A B P (.mark m p)

/-- A tree within the footprint never needs a blocked effect. -/
theorem Within.until {p : Prog α} (h : Within A p) : Until A B (fun _ => True) p := by
  induction h with
  | ret a => exact .ret a trivial
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e k he ih
  | mark m p hm _ ih => exact .mark m p hm ih

/-- A weaker claim on the results. -/
theorem Until.mono {Q : α → Prop} (hP : ∀ a, P a → Q a) {p : Prog α} (h : Until A B P p) :
    Until A B Q p := by
  induction h with
  | ret a h => exact .ret a (hP a h)
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | stop e k he => exact .stop e k he
  | op e k he _ ih => exact .op e k he ih
  | mark m p hm _ ih => exact .mark m p hm ih

/-- A sequence: the second part only has to work for the values the first part can return. -/
theorem Until.bind {p : Prog α} {f : α → Prog β} (hp : Until A B P p)
    (hf : ∀ a, P a → Until A B P' (f a)) : Until A B P' (p.bind f) := by
  induction hp with
  | ret a h => exact hf a h
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | stop e k he => exact .stop e _ he
  | op e k he _ ih => exact .op e _ he ih
  | mark m p hm _ ih => exact .mark m _ hm ih

/-- A caught tree (`catch_unwind`): a return as `some`, a panic as a return of `none`. -/
theorem Until.catchPanic {p : Prog α} (hp : Until A B P p) :
    Until A B (fun o => o.elim True P) p.catchPanic := by
  induction hp with
  | ret a h => exact .ret _ h
  | panic => exact .ret _ trivial
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | stop e k he => exact .stop e _ he
  | op e k he _ ih => exact .op e _ he ih
  | mark m p hm _ ih => exact .mark m _ hm ih

/-- What a drop of such a tree runs is within `A`: its marks are. -/
theorem Until.owes {p : Prog α} (hp : Until A B P p) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Within A) {l : List Cleanup} (hl : p.owes s = some l) :
    ∀ c ∈ l, c.Within A := by
  induction hp generalizing s with
  | div => simp [Prog.owes] at hl
  | mark m p hm _ ih =>
    cases m with
    | push c => exact ih (Mark.Within.step (m := .push c) hm hs) hl
    | pop => exact ih (Mark.Within.step (m := .pop) hm hs) hl
    | here => simp only [Prog.owes, Option.some.injEq] at hl; exact hl ▸ hs
    | unwind => exact ih hs hl
  | _ => simp only [Prog.owes, Option.some.injEq] at hl; exact hl ▸ hs

/-- A drop of such a tree performs only effects in `A`. -/
theorem Until.cancel {p : Prog α} (hp : Until A B P p) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Within A) : Until A B (fun _ => True) (p.cancel s) := by
  rw [Prog.cancel_eq_owes]
  cases hl : p.owes s with
  | none => exact .div
  | some l => exact (Within.runAll (hp.owes hs hl)).until

theorem Until.pushAll {s : List Cleanup} (hs : ∀ c ∈ s, c.Within A) {t : Prog α}
    (ht : Until A B P t) : Until A B P (Prog.pushAll s t) := by
  induction s generalizing t with
  | nil => exact ht
  | cons c s ih =>
    exact ih (fun x hx => hs x (List.mem_cons_of_mem _ hx)) (.mark _ _ (hs c (by simp)) ht)

theorem Until.dropTwo {p : Prog α} (hp : Until A B P p) {sp : List Cleanup}
    (hsp : ∀ c ∈ sp, c.Within A) {q : Prog β} (hq : Until A B P' q) {sq : List Cleanup}
    (hsq : ∀ c ∈ sq, c.Within A) : (Prog.dropTwo p sp q sq).Within A := by
  unfold Prog.dropTwo
  cases ha : p.owes sp with
  | none => exact .div
  | some a =>
    cases hb : q.owes sq with
    | none => exact .div
    | some b =>
      refine (Within.runAll fun c hc => ?_).toCleanup
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl
      · exact (Within.runAll (hp.owes hsp ha)).toCleanup
      · exact (Within.runAll (hq.owes hsq hb)).toCleanup

theorem Until.bothGo_stop (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {e : Eff}
    {left : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β)} {da : Prog Unit}
    {dr : List Cleanup → Prog β → Cleanup} (he : B e) (hda : Until A B (fun _ => True) da)
    (hdr : ∀ sq q, (∀ c ∈ sq, c.Within A) → Until A B P' q → (dr sq q).Within A)
    {q : Prog β} (hq : Until A B P' q) :
    ∀ {sq0 : List Cleanup} {q0 : Prog β} {sq : List Cleanup}, (∀ c ∈ sq, c.Within A) →
      Until A B (bothPost sa sb P P') (Prog.bothGo sb e left da dr sq0 q0 sq q) := by
  induction hq with
  | ret b hb =>
    intro _ _ _ _
    rw [bothGo_ret]
    split
    · rename_i hsb
      exact hda.bind fun _ _ => .mark _ _ trivial (.ret _ ⟨hb, hsb⟩)
    · exact .stop e _ he
  | panic => intros; exact .panic
  | ub => intros; exact .ub
  | abort => intros; exact .abort
  | div => intros; exact .div
  | stop e' k' he' =>
    intro _ _ _ _
    rw [bothGo_op]
    refine .op .draw _ hd fun n => ?_
    split
    · exact .stop e _ he
    · exact .stop e' _ he'
  | op e' k' he' hk' ih =>
    intro _ _ _ hs
    rw [bothGo_op]
    refine .op .draw _ hd fun n => ?_
    split
    · exact .stop e _ he
    · exact .op e' _ he' fun r' => .mark _ _ trivial
        (.mark (.push _) _ (hdr _ _ hs (hk' r')) (.mark .here _ trivial (ih r' hs)))
  | mark m q hm _ ih =>
    intro _ _ _ hs
    rw [bothGo_mark]
    exact ih (Mark.Within.step hm hs)

theorem Until.bothGo (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {e : Eff}
    {left : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β)} {da : Prog Unit}
    {dr : List Cleanup → Prog β → Cleanup} (he : A e)
    (hleft : ∀ r sq q, (∀ c ∈ sq, c.Within A) → Until A B P' q →
      Until A B (bothPost sa sb P P') (left r sq q))
    (hda : Until A B (fun _ => True) da)
    (hdr : ∀ sq q, (∀ c ∈ sq, c.Within A) → Until A B P' q → (dr sq q).Within A)
    {q : Prog β} (hq : Until A B P' q) :
    ∀ {sq0 : List Cleanup} {q0 : Prog β} {sq : List Cleanup}, (∀ c ∈ sq0, c.Within A) →
      Until A B P' q0 → (∀ c ∈ sq, c.Within A) →
      Until A B (bothPost sa sb P P') (Prog.bothGo sb e left da dr sq0 q0 sq q) := by
  induction hq with
  | ret b hb =>
    intro _ _ _ hs0 hq0 _
    rw [bothGo_ret]
    split
    · rename_i hsb
      exact hda.bind fun _ _ => .mark _ _ trivial (.ret _ ⟨hb, hsb⟩)
    · exact .op e _ he fun r => .mark _ _ trivial (hleft r _ _ hs0 hq0)
  | panic => intros; exact .panic
  | ub => intros; exact .ub
  | abort => intros; exact .abort
  | div => intros; exact .div
  | stop e' k' he' =>
    intro _ _ _ hs0 hq0 _
    rw [bothGo_op]
    refine .op .draw _ hd fun n => ?_
    split
    · exact .op e _ he fun r => .mark _ _ trivial (hleft r _ _ hs0 hq0)
    · exact .stop e' _ he'
  | op e' k' he' hk' ih =>
    intro _ _ _ hs0 hq0 hs
    rw [bothGo_op]
    refine .op .draw _ hd fun n => ?_
    split
    · exact .op e _ he fun r => .mark _ _ trivial (hleft r _ _ hs0 hq0)
    · exact .op e' _ he' fun r' => .mark _ _ trivial
        (.mark (.push _) _ (hdr _ _ hs (hk' r')) (.mark .here _ trivial (ih r' hs (hk' r') hs)))
  | mark m q hm _ ih =>
    intro _ _ _ hs0 hq0 hs
    rw [bothGo_mark]
    exact ih hs0 hq0 (Mark.Within.step hm hs)

theorem Until.bothAt (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {p : Prog α}
    (hp : Until A B P p) :
    ∀ {sq0 : List Cleanup} {q0 : Prog β} {sp0 : List Cleanup} {p0 : Prog α} {sp : List Cleanup},
      (∀ c ∈ sq0, c.Within A) → Until A B P' q0 → (∀ c ∈ sp0, c.Within A) → Until A B P p0 →
      (∀ c ∈ sp, c.Within A) →
      Until A B (bothPost sa sb P P') (Prog.bothAt sa sb sq0 q0 sp0 p0 sp p) := by
  induction hp with
  | ret a ha =>
    intro _ _ _ _ _ hsq0 hq0 _ _ _
    simp only [Prog.bothAt]
    split
    · rename_i hsa
      exact (hq0.cancel hsq0).bind fun _ _ => .mark _ _ trivial (.ret _ ⟨ha, hsa⟩)
    · rename_i hsa
      exact .mark _ _ trivial (Until.pushAll hsq0
        (hq0.bind fun b hb => .ret _ ⟨ha, hb, by simpa using hsa⟩))
  | panic => intros; exact .panic
  | ub => intros; exact .ub
  | abort => intros; exact .abort
  | div => intros; exact .div
  | stop e k he =>
    intro _ _ _ _ _ hsq0 hq0 hsp0 hp0 _
    simp only [Prog.bothAt]
    exact Until.bothGo_stop sa sb hd he (hp0.cancel hsp0)
      (fun sq q hsq hq => Until.dropTwo hp0 hsp0 hq hsq) hq0 hsq0
  | op e k he hk ih =>
    intro _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [Prog.bothAt]
    exact Until.bothGo sa sb hd he
      (fun r sq q hsq hq => .mark (.push _) _ (Until.dropTwo (hk r) hsp hq hsq)
        (.mark .here _ trivial (ih r hsq hq hsp (hk r) hsp)))
      (hp0.cancel hsp0) (fun sq q hsq hq => Until.dropTwo hp0 hsp0 hq hsq) hq0 hsq0 hq0 hsq0
  | mark m p hm _ ih =>
    intro _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [Prog.bothAt]
    exact ih hsq0 hq0 hsp0 hp0 (Mark.Within.step hm hsp)

/--
An interleaving of two such trees is one, for every schedule, with the drops of the side it
stops. Its results are results of the sides. The footprint must allow the scheduling draws.
-/
theorem Until.both (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {p : Prog α}
    (hp : Until A B P p) {q : Prog β} (hq : Until A B P' q) :
    Until A B (bothPost sa sb P P') (Prog.both sa sb p q) :=
  .mark (.push _) _ (Until.dropTwo hp (by simp) hq (by simp))
    (.mark _ _ trivial (Until.bothAt sa sb hd hp (by simp) hq (by simp) hp (by simp)))

/-- A task under `M.both`: a weak access there is undefined behaviour, which ends the path. -/
theorem Until.noWeak {p : Prog α} (h : Until A B P p) : Until A B P p.noWeak := by
  induction h with
  | ret a h => exact .ret a h
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | stop e k he =>
    cases e with
    | weak p o => cases o <;> first | exact .ub | exact .stop _ _ he
    | _ => exact .stop _ _ he
  | op e k he _ ih =>
    cases e with
    | weak p o => cases o <;> first | exact .ub | exact .op _ _ he ih
    | _ => exact .op _ _ he ih
  | mark m p hm _ ih =>
    cases m with
    | push c => exact .mark _ _ (Cleanup.Within.noWeak hm) ih
    | pop => exact .mark _ _ trivial ih
    | here => exact .mark _ _ trivial ih
    | unwind => exact .mark _ _ trivial ih

/--
A run from a world in `S`. Every effect in `A` keeps `S`, and no effect in `B` returns from a
world in `S`. So the run stays in `S` and never gets past an effect in `B`. Nothing is said
about undefined behaviour.
-/
theorem Until.run {S : World → Prop} (hS : World.Stable A S)
    (hB : ∀ e, B e → ∀ w, S w → w.exec e = .hang) {p : Prog α} (hp : Until A B P p)
    {w : World} (hw : S w) :
    match p.run w with
    | .ok a w' => P a ∧ S w'
    | .crash w' => S w'
    | _ => True := by
  induction hp generalizing w with
  | ret a h => exact ⟨h, hw⟩
  | panic => trivial
  | ub => trivial
  | abort => exact hw
  | div => trivial
  | stop e k he => rw [run_op, hB e he w hw]; trivial
  | op e k he _ ih =>
    rw [run_op]
    cases hx : w.exec e with
    | next r w' => exact ih r (hS.next e he w r w' hw hx)
    | crash w' => exact hS.crash e he w w' hw hx
    | hang => trivial
  | mark m p _ _ ih => rw [run_mark]; exact ih hw

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type} {A B : Eff → Prop} {P : α → Prop} {P' : β → Prop}

/-- Every unfolding of the computation is `Prog.Until A B P`. -/
def Until (A B : Eff → Prop) (P : α → Prop) (m : M α) : Prop := ∀ n, (m.tree n).Until A B P

theorem Until.mono {Q : α → Prop} (hP : ∀ a, P a → Q a) {m : M α} (h : m.Until A B P) :
    m.Until A B Q := fun n => (h n).mono hP

/-- A computation within the footprint never needs a blocked effect. -/
theorem Within.until {m : M α} (h : m.Within A) : m.Until A B fun _ => True :=
  fun n => (h n).until

theorem until_pure (a : α) (h : P a) : (pure a : M α).Until A B P := fun _ => .ret a h
theorem until_panic : (M.panic : M α).Until A B P := fun _ => .panic
theorem until_ub : (M.ub : M α).Until A B P := fun _ => .ub
theorem until_div : (M.div : M α).Until A B P := fun _ => .div

/-- A computation that starts with a blocked effect: nothing is asked of what follows. -/
theorem until_stop (e : Eff) (he : B e) (g : e.Resp → M α) :
    (lift (.op e .ret) >>= g).Until A B P := fun _ => .stop e _ he

/-- One allowed effect, then a continuation that is `Until` for every answer. -/
theorem until_op (e : Eff) (he : A e) {g : e.Resp → M α} (hg : ∀ r, (g r).Until A B P) :
    (lift (.op e .ret) >>= g).Until A B P := fun n => .op e _ he fun r => hg r n

theorem Until.bind {m : M α} {f : α → M β} (hm : m.Until A B P)
    (hf : ∀ a, P a → (f a).Until A B P') : (m >>= f).Until A B P' :=
  fun n => (hm n).bind fun a ha => hf a ha n

/-- A hand-back (`M.handBack`): the continuation where `m` returned, the handler where it
panicked, each without a blocked effect. -/
theorem Until.handBack {h : M β} {m : M α} {k : α → M β} (hm : m.Until A B P)
    (hk : ∀ a, P a → (k a).Until A B P') (hh : h.Until A B P') :
    (M.handBack h m k).Until A B P' := by
  have hc : (M.catchPanic m).Until A B fun o => o.elim True P := fun n => (hm n).catchPanic
  refine Until.bind hc fun o ho => ?_
  cases o with
  | none => exact hh
  | some a => exact hk a ho

/-- An interleaving of two such computations is one, for every schedule. -/
theorem Until.both (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {m : M α} {m' : M β}
    (hm : m.Until A B P) (hm' : m'.Until A B P') :
    (both sa sb m m').Until A B (Prog.bothPost sa sb P P') :=
  fun n => (hm n).noWeak.both sa sb hd (hm' n).noWeak

/-- A join returns only when both sides returned, each without a blocked effect. -/
theorem Until.join (hd : A .draw) {m : M α} {m' : M β} (hm : m.Until A B P)
    (hm' : m'.Until A B P') : (join m m').Until A B fun x => P x.1 ∧ P' x.2 := by
  refine (hm.both _ _ hd hm').bind fun x hx => ?_
  rcases x with ⟨_ | a, _ | b⟩
  · exact absurd hx id
  · exact absurd hx.2 (by simp)
  · exact absurd hx.2 (by simp)
  · exact until_pure _ ⟨hx.1, hx.2.1⟩

/-- A select returns the result of a side that returned without a blocked effect. -/
theorem Until.select (hd : A .draw) {m : M α} {m' : M β} (hm : m.Until A B P)
    (hm' : m'.Until A B P') :
    (select m m').Until A B (fun x => match x with
      | .inl a => P a
      | .inr b => P' b) := by
  refine (hm.both _ _ hd hm').bind fun x hx => ?_
  rcases x with ⟨_ | a, _ | b⟩
  · exact absurd hx id
  · exact until_pure _ hx.1
  · exact until_pure _ hx.1
  · exact until_pure _ hx.1

end M

namespace Commonware

variable {α : Type} {A B : Eff → Prop} {P : α → Prop} {S : World → Prop} {m : M α} {w : World}

/--
The invariant rule with blocked effects. Every effect in `A` keeps `S`, and no effect in `B`
returns from a world in `S`. Then the computation stays in `S` on every schedule, and it
returns only on a path without an effect in `B`, with a value in `P`. Where it has a meaning:
a `wp` fact of the same computation rules undefined behaviour out.
-/
theorem wpd_until (hS : World.Stable A S) (hB : ∀ e, B e → ∀ w, S w → w.exec e = .hang)
    (hm : m.Until A B P) (hw : S w) :
    wpd m { ok := fun a w' => P a ∧ S w', panic := True, crash := fun w' => S w',
            div := True } w := by
  intro hne
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [M.result_eq_run m w n hn] at hne ⊢
    have h := (hm n).run hS hB hw
    unfold M.run at h hne ⊢
    cases hr : (m.tree n).run w <;> simp only [hr, Post.holds] at h hne ⊢ <;>
      first | exact h | exact absurd rfl hne
  · rw [M.result_eq_div m w fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩]
    trivial

end Commonware
