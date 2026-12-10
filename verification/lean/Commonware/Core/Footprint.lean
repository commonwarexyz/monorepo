import Commonware.Core.BothLaws
import Commonware.Core.PollLaws

/-!
# Footprints and invariants for every schedule

A footprint says which effects a computation may perform. An invariant that every effect of
the footprint keeps is kept by every computation within the footprint, whatever the oracle
answers: every schedule of joined futures, every completion order, every failure.

```text
 Prog.Within A p      every effect of the tree p satisfies A
 M.Within A m         every unfolding of m is within A
 World.Stable A S     every effect e with A e keeps S:
                        S w and  w.exec e = next r w'  imply  S w'
                        S w and  w.exec e = crash w'   imply  S w'
 wpd m Q w            wp where defined: Q accepts the outcome of m on w, unless it is UB

 M.Within A m,  World.Stable A S,  S w
 -----------------------------------------------------------------   wpd_within
 wpd m { ok := S, crash := S, panic := True, div := True } w

 wp m Q w,  wpd m Q' w
 -----------------------------------------------------------------   wp_and_wpd
 wp m (Q and Q') w
```

The footprint is closed under every way to build a computation: `pure`, bind, `M.lift`, the
primitive effects, `rustLoop`, `M.both`, `M.join`, `M.select`, `M.joinAll`, `M.joinUntil`,
`M.after`, `Future.poll` and a drop (`M.cancel`). Interleaving adds the scheduling draws, so
`both` and its users need `A .draw`. A poll answers a `wait t` by a `poll t`, so
`Future.poll` needs that `A (.wait t)` implies `A (.poll t)`. It answers a `lock` or `rlock`
of a cell by one draw and the operation that never blocks, so it also needs
`Eff.PollsLocks A`.

Why this formulation. The rule is about safety properties, so it accepts `panic` and `div` and
asks nothing of them. The premise is per effect and for every world, so the conclusion needs no
knowledge of the schedule: the oracle is part of the world, and `S` is kept at every step of
every task. `wp_and_within` adds the invariant to any other `wp` fact of the same computation.

A footprint is about effects only. It says nothing about undefined behaviour, because whether
code has a meaning depends on the world: every row of `Core/RawMem.lean` reads a cell and has a
`ub` leaf under the responses that show a dead or foreign allocation. So the rule concludes a
`wpd` fact, and only a `wp` fact, which no undefined behaviour satisfies, rules UB out.
-/

namespace Commonware

/-- Every effect the cleanup can perform satisfies `A`. -/
inductive Cleanup.Within (A : Eff → Prop) : Cleanup → Prop where
  | done : Within A .done
  | panic : Within A .panic
  | ub : Within A .ub
  | abort : Within A .abort
  | div : Within A .div
  | op (e : Eff) (k : e.Resp → Cleanup) (he : A e) (hk : ∀ r, Within A (k r)) :
    Within A (.op e k)

/-- What a mark adds to a drop of its future stays within `A`: the cleanup of a `push`. -/
def Mark.Within (A : Eff → Prop) : Mark → Prop
  | .push c => c.Within A
  | .pop => True
  | .here => True
  | .unwind => True

namespace Cleanup

variable {A : Eff → Prop}

theorem Within.mono {B : Eff → Prop} (hAB : ∀ e, A e → B e) {c : Cleanup} (h : c.Within A) :
    c.Within B := by
  induction h with
  | done => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e k (hAB e he) ih

theorem Within.true (c : Cleanup) : c.Within fun _ => True := by
  induction c with
  | done => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k ih => exact .op e k trivial ih

end Cleanup

theorem Mark.Within.mono {A B : Eff → Prop} (hAB : ∀ e, A e → B e) {m : Mark}
    (h : m.Within A) : m.Within B := by
  cases m with
  | push c => exact Cleanup.Within.mono hAB h
  | pop => trivial
  | here => trivial
  | unwind => trivial

theorem Mark.Within.true (m : Mark) : m.Within fun _ => True := by
  cases m with
  | push c => exact Cleanup.Within.true c
  | pop => trivial
  | here => trivial
  | unwind => trivial

namespace Prog

variable {α β : Type} {A : Eff → Prop}

/--
Every effect the tree can perform satisfies `A`, and so does every cleanup its marks push. A
drop of the future runs those cleanups (`M.cancel`), so the footprint covers its drops too
(`Within.cancel`). It says nothing about undefined behaviour: a `wp` fact rules that out. An
abort is a crash at the current world, which keeps every invariant.
-/
inductive Within (A : Eff → Prop) : Prog α → Prop where
  | ret (a : α) : Within A (.ret a)
  | panic : Within A .panic
  | ub : Within A .ub
  | abort : Within A .abort
  | div : Within A .div
  | op (e : Eff) (k : e.Resp → Prog α) (he : A e) (hk : ∀ r, Within A (k r)) :
    Within A (.op e k)
  | mark (m : Mark) (p : Prog α) (hm : m.Within A) (hp : Within A p) : Within A (.mark m p)

/-- A larger footprint allows more trees. -/
theorem Within.mono {B : Eff → Prop} (hAB : ∀ e, A e → B e) {p : Prog α} (h : Within A p) :
    Within B p := by
  induction h with
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e k (hAB e he) ih
  | mark m p hm _ ih => exact .mark m p (hm.mono hAB) ih

/-- Every tree is within the footprint that allows every effect. -/
theorem Within.true (p : Prog α) : Within (fun _ => True) p := by
  induction p with
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k ih => exact .op e k trivial ih
  | mark m p ih => exact .mark m p (Mark.Within.true m) ih

theorem Within.bind {p : Prog α} {f : α → Prog β} (hp : Within A p)
    (hf : ∀ a, Within A (f a)) : Within A (p.bind f) := by
  induction hp with
  | ret a => exact hf a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e _ he ih
  | mark m p hm _ ih => exact .mark m _ hm ih

/-- The root of a tree without its `here` marks performs the same effects. -/
theorem Within.dropHeres {p : Prog α} (hp : Within A p) : Within A p.dropHeres := by
  induction hp with
  | mark m p hm _ ih =>
    cases m with
    | here => exact ih
    | push c => exact .mark _ _ hm ih
    | pop => exact .mark _ _ hm ih
    | unwind => exact .mark _ _ hm ih
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he hk _ => exact .op e k he hk

/-- The rest of a tree performs only effects of the tree. -/
theorem Within.follow {p : Prog α} (hp : Within A p) (path : List Answer) :
    Within A (follow p path) := by
  cases path with
  | nil => rw [follow_nil]; exact hp.dropHeres
  | cons a rest =>
    obtain ⟨e', r⟩ := a
    induction hp generalizing rest e' r with
    | op e k he hk ih =>
      simp only [Prog.follow]
      split
      · split
        · exact .mark _ _ trivial (hk _)
        · cases rest with
          | nil => rw [follow_nil]; exact (hk _).dropHeres
          | cons b rest' => exact ih _ rest' b.1 b.2
      · exact .div
    | mark m q hm _ ih =>
      cases m with
      | here => rw [follow_here]; exact ih rest e' r
      | push c => rw [follow_push]; exact .mark _ _ hm (ih rest e' r)
      | pop => rw [follow_pop]; exact .mark _ _ hm (ih rest e' r)
      | unwind => rw [follow_unwind]; exact .mark _ _ hm (ih rest e' r)
    | _ => exact .div

/-- A destructor within the footprint is a cleanup within it. -/
theorem Within.toCleanup {p : Prog Unit} (hp : Within A p) : p.toCleanup.Within A := by
  induction hp with
  | ret _ => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e _ he ih
  | mark _ _ _ _ ih => exact ih

theorem Within.andThen {c : Cleanup} (hc : c.Within A) {k kp : Prog Unit} (hk : Within A k)
    (hkp : Within A kp) : Within A (c.andThen k kp) := by
  induction hc with
  | done => exact hk
  | panic => exact hkp
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e f he _ ih => exact .op e _ he ih

theorem Within.unwindStep {c : Cleanup} (hc : c.Within A) {k kp : Prog Unit} (hk : Within A k)
    (hkp : Within A kp) : Within A (c.unwindStep k kp) := by
  cases c with
  | done => exact hk
  | div => exact .div
  | _ => exact .mark _ _ trivial (Within.andThen hc hk hkp)

theorem Within.unwindAll {s : List Cleanup} (hs : ∀ c ∈ s, c.Within A) :
    Within A (unwindAll s) := by
  induction s with
  | nil => exact .panic
  | cons c s ih =>
    exact Within.unwindStep (hs c (List.mem_cons_self ..))
      (ih fun c' h => hs c' (List.mem_cons_of_mem _ h)) .abort

theorem Within.runAll {s : List Cleanup} (hs : ∀ c ∈ s, c.Within A) : Within A (runAll s) := by
  induction s with
  | nil => exact .ret ()
  | cons c s ih =>
    have ht : ∀ c' ∈ s, c'.Within A := fun c' h => hs c' (List.mem_cons_of_mem _ h)
    exact Within.andThen (hs c (List.mem_cons_self ..)) (ih ht) (Within.unwindAll ht)

theorem Within.unwindRun {s : List Cleanup} (hs : ∀ c ∈ s, c.Within A) :
    Within A (unwindRun s) := by
  induction s with
  | nil => exact .ret ()
  | cons c s ih =>
    exact Within.unwindStep (hs c (List.mem_cons_self ..))
      (ih fun c' h => hs c' (List.mem_cons_of_mem _ h)) .abort

/-- A caught tree performs the effects of the tree. -/
theorem Within.catchPanic {p : Prog α} (hp : Within A p) : Within A p.catchPanic := by
  induction hp with
  | ret a => exact .ret _
  | panic => exact .ret _
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e _ he ih
  | mark m p hm _ ih => exact .mark m _ hm ih

/-- A drop of a tree within the footprint, with a stack within it, stays within it. -/
theorem Within.cancel {p : Prog α} (hp : Within A p) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Within A) : Within A (p.cancel s) := by
  induction hp generalizing s with
  | ret _ => exact Within.runAll hs
  | panic => exact Within.runAll hs
  | ub => exact Within.runAll hs
  | abort => exact Within.runAll hs
  | div => exact .div
  | op _ _ _ _ _ => exact Within.runAll hs
  | mark m p hm _ ih =>
    cases m with
    | push c =>
      exact ih fun c' h => by
        rcases List.mem_cons.mp h with rfl | h
        · exact hm
        · exact hs c' h
    | pop => exact ih fun c' h => hs c' (List.mem_of_mem_tail h)
    | here => exact Within.runAll hs
    | unwind => exact ih hs

/-- A mark within `A` keeps every cleanup of the stack within `A`. -/
theorem _root_.Commonware.Mark.Within.step {m : Mark} (hm : m.Within A) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.Within A) : ∀ c ∈ m.step s, c.Within A := by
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

/-- What a drop of a tree within `A` runs is within `A`. -/
theorem Within.owes {p : Prog α} (hp : Within A p) {s : List Cleanup}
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

theorem Within.pushAll {s : List Cleanup} (hs : ∀ c ∈ s, c.Within A) {t : Prog α}
    (ht : Within A t) : Within A (Prog.pushAll s t) := by
  induction s generalizing t with
  | nil => exact ht
  | cons c s ih =>
    exact ih (fun x hx => hs x (List.mem_cons_of_mem _ hx)) (.mark _ _ (hs c (by simp)) ht)

/-- The drop of two futures within `A` is within `A`. -/
theorem Within.dropTwo {p : Prog α} (hp : Within A p) {sp : List Cleanup}
    (hsp : ∀ c ∈ sp, c.Within A) {q : Prog β} (hq : Within A q) {sq : List Cleanup}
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

theorem Within.bothGo (sb : β → Bool) {e : Eff}
    {left : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β)} {da : Prog Unit}
    {dr : List Cleanup → Prog β → Cleanup} (hd : A .draw) (he : A e)
    (hleft : ∀ r sq q, (∀ c ∈ sq, c.Within A) → Within A q → Within A (left r sq q))
    (hda : Within A da)
    (hdr : ∀ sq q, (∀ c ∈ sq, c.Within A) → Within A q → (dr sq q).Within A)
    {q : Prog β} (hq : Within A q) :
    ∀ {sq0 : List Cleanup} {q0 : Prog β} {sq : List Cleanup}, (∀ c ∈ sq0, c.Within A) →
      Within A q0 → (∀ c ∈ sq, c.Within A) → Within A (Prog.bothGo sb e left da dr sq0 q0 sq q) := by
  induction hq with
  | ret b =>
    intro _ _ _ hs0 hq0 _
    rw [bothGo_ret]
    split
    · exact hda.bind fun _ => .mark _ _ trivial (.ret _)
    · exact .op e _ he fun r => .mark _ _ trivial (hleft r _ _ hs0 hq0)
  | panic => intros; exact .panic
  | ub => intros; exact .ub
  | abort => intros; exact .abort
  | div => intros; exact .div
  | op e' k' he' hk' ih =>
    intro _ _ _ hs0 hq0 hs
    rw [bothGo_op]
    refine .op .draw _ hd fun n => ?_
    split
    · exact .op e _ he fun r => .mark _ _ trivial (hleft r _ _ hs0 hq0)
    · exact .op e' _ he' fun r' => .mark _ _ trivial
        (.mark _ _ (hdr _ _ hs (hk' r')) (.mark .here _ trivial (ih r' hs (hk' r') hs)))
  | mark m q hm _ ih =>
    intro _ _ _ hs0 hq0 hs
    rw [bothGo_mark]
    exact ih hs0 hq0 (hm.step hs)

theorem Within.bothAt (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {p : Prog α}
    (hp : Within A p) :
    ∀ {sq0 : List Cleanup} {q0 : Prog β} {sp0 : List Cleanup} {p0 : Prog α} {sp : List Cleanup},
      (∀ c ∈ sq0, c.Within A) → Within A q0 → (∀ c ∈ sp0, c.Within A) → Within A p0 →
      (∀ c ∈ sp, c.Within A) → Within A (Prog.bothAt sa sb sq0 q0 sp0 p0 sp p) := by
  induction hp with
  | ret a =>
    intro _ _ _ _ _ hsq0 hq0 _ _ _
    simp only [Prog.bothAt]
    split
    · exact (hq0.cancel hsq0).bind fun _ => .mark _ _ trivial (.ret _)
    · exact .mark _ _ trivial (Within.pushAll hsq0 (hq0.bind fun _ => .ret _))
  | panic => intros; exact .panic
  | ub => intros; exact .ub
  | abort => intros; exact .abort
  | div => intros; exact .div
  | op e k he hk ih =>
    intro _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [Prog.bothAt]
    exact Within.bothGo sb hd he
      (fun r sq q hsq hq => .mark (.push _) _ (Within.dropTwo (hk r) hsp hq hsq)
        (.mark .here _ trivial (ih r hsq hq hsp (hk r) hsp)))
      (hp0.cancel hsp0) (fun sq q hsq hq => Within.dropTwo hp0 hsp0 hq hsq) hq0 hsq0 hq0 hsq0
  | mark m p hm _ ih =>
    intro _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [Prog.bothAt]
    exact ih hsq0 hq0 hsp0 hp0 (hm.step hsp)

/--
An interleaving performs the effects of its sides, the scheduling draws and the drops of the
side it stops. What a drop of the run owes is the drops of both sides.
-/
theorem Within.both (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {p : Prog α}
    (hp : Within A p) {q : Prog β} (hq : Within A q) : Within A (Prog.both sa sb p q) :=
  .mark (.push _) _ (Within.dropTwo hp (by simp) hq (by simp))
    (.mark _ _ trivial (Within.bothAt sa sb hd hp (by simp) hq (by simp) hp (by simp)))

/-- A cleanup with its weak accesses undefined has no other effects than the cleanup. -/
theorem _root_.Commonware.Cleanup.Within.noWeak {c : Cleanup} (h : c.Within A) :
    c.noWeak.Within A := by
  induction h with
  | done => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih =>
    cases e with
    | weak p o => cases o <;> first | exact .ub | exact .op _ _ he ih
    | _ => exact .op _ _ he ih

/-- A task under `M.both` has no other effects than the tree (`Prog.noWeak`). -/
theorem Within.noWeak {p : Prog α} (h : Within A p) : Within A p.noWeak := by
  induction h with
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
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

/-- No weak access: fork and join nodes are allowed. -/
def WeakFree (p : Prog α) : Prop := p.Within fun e => ¬ e.IsAccess

/-- A cleanup without weak access is its own `noWeak`. -/
theorem _root_.Commonware.Cleanup.noWeak_of_within {c : Cleanup}
    (h : c.Within fun e => ¬ e.IsAccess) : c.noWeak = c := by
  induction h with
  | op e k he _ ih =>
    cases e with
    | weak p o =>
      cases o with
      | access a n => exact absurd trivial he
      | fork => simp only [Cleanup.noWeak, ih]
      | join l r => simp only [Cleanup.noWeak, ih]
    | _ => simp only [Cleanup.noWeak, ih]
  | _ => rfl

/-- A tree without weak access is its own `noWeak`: `M.both` runs it as it is. -/
theorem noWeak_of_weakFree {p : Prog α} (h : p.WeakFree) : p.noWeak = p := by
  induction h with
  | op e k he _ ih => rw [noWeak_op he]; congr 1; funext r; exact ih r
  | mark m p hm _ ih =>
    cases m with
    | push c => simp only [noWeak, Mark.noWeak, Cleanup.noWeak_of_within hm, ih]
    | pop => simp only [noWeak, Mark.noWeak, ih]
    | here => simp only [noWeak, Mark.noWeak, ih]
    | unwind => simp only [noWeak, Mark.noWeak, ih]
  | _ => rfl

end Prog

/--
The footprint allows what a poll does at each of its locks: one scheduling draw and the
operation that never blocks. A footprint without `lock` and `rlock` satisfies it.
-/
def Eff.PollsLocks (A : Eff → Prop) : Prop :=
  ∀ id, (A (.cell (.lock id)) → A .draw ∧ A (.cell (.tryLock id))) ∧
    (A (.cell (.rlock id)) → A .draw ∧ A (.cell (.tryRlock id)))

/-- A footprint that allows every effect. -/
theorem Eff.pollsLocks_true : Eff.PollsLocks fun _ => True :=
  fun _ => ⟨fun _ => ⟨trivial, trivial⟩, fun _ => ⟨trivial, trivial⟩⟩

/-- A footprint without cell operations has no lock to poll. -/
theorem Eff.pollsLocks_of_no_cell {A : Eff → Prop} (h : ∀ c, ¬ A (.cell c)) : Eff.PollsLocks A :=
  fun _ => ⟨fun ha => absurd ha (h _), fun ha => absurd ha (h _)⟩

namespace Prog

variable {α β : Type} {A : Eff → Prop}

/--
One poll performs the effects of the tree, with a draw and a `poll t` in place of each
`wait t`, and a draw and the operation that never blocks in place of each `lock` and `rlock`.
-/
theorem Within.pollGo (hpoll : ∀ t, A (.wait t) → A .draw ∧ A (.poll t))
    (hlock : Eff.PollsLocks A)
    {p : Prog α} (hp : Within A p) (path : List Answer) : Within A (pollGo p path) := by
  induction hp generalizing path with
  | mark m p _ _ ih => simp only [Prog.pollGo]; exact ih path
  | ret a => exact .ret _
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih =>
    cases e with
    | wait t =>
      rw [Prog.pollGo]
      refine .op _ _ (hpoll t he).1 fun d => ?_
      split
      · refine .op _ _ (hpoll t he).2 fun r => ?_
        cases r with
        | none => exact .ret _
        | some reply => exact ih reply _
      · exact .ret _
    | draw => rw [Prog.pollGo]; exact .op _ _ he fun r => ih r _
    | emit ev => rw [Prog.pollGo]; exact .op _ _ he fun r => ih r _
    | issue q => rw [Prog.pollGo]; exact .op _ _ he fun r => ih r _
    | poll t => rw [Prog.pollGo]; exact .op _ _ he fun r => ih r _
    | yield => rw [Prog.pollGo]; exact .ret _
    | task op =>
      cases op with
      | sleep => rw [Prog.pollGo]; exact .ret _
      | panicking => rw [Prog.pollGo]; exact .op _ _ he fun r => ih r _
    | weak q o => rw [Prog.pollGo]; exact .op _ _ he fun r => ih r _
    | tls key put => rw [Prog.pollGo]; exact .op _ _ he fun r => ih r _
    | cell c =>
      rcases c.poll_cases with ⟨id, rfl⟩ | ⟨id, rfl⟩ | ⟨hl, hr⟩
      · rw [Prog.pollGo]
        refine .op _ _ ((hlock id).1 he).1 fun d => ?_
        split
        · refine .op _ _ ((hlock id).1 he).2 fun r => ?_
          rcases r with _ | _ | v
          · exact ih none _
          · exact .ret _
          · exact ih (some v) _
        · exact .ret _
      · rw [Prog.pollGo]
        refine .op _ _ ((hlock id).2 he).1 fun d => ?_
        split
        · refine .op _ _ ((hlock id).2 he).2 fun r => ?_
          rcases r with _ | _ | v
          · exact ih none _
          · exact .ret _
          · exact ih (some v) _
        · exact .ret _
      · rw [Prog.pollGo_cell _ _ _ hl hr]
        exact .op _ _ he fun r => ih r _

end Prog

end Commonware

namespace World

open Commonware

/--
`S` is kept by every effect that satisfies `A`: when the effect returns, and when the process
dies at it.
-/
structure Stable (A : Eff → Prop) (S : World → Prop) : Prop where
  next : ∀ e, A e → ∀ w r w', S w → w.exec e = .next r w' → S w'
  crash : ∀ e, A e → ∀ w w', S w → w.exec e = .crash w' → S w'

variable {A B : Eff → Prop} {S S' : World → Prop}

/-- An invariant of a footprint is an invariant of every smaller footprint. -/
theorem Stable.mono (hBA : ∀ e, B e → A e) (h : Stable A S) : Stable B S :=
  ⟨fun e he => h.next e (hBA e he), fun e he => h.crash e (hBA e he)⟩

theorem Stable.and (h : Stable A S) (h' : Stable A S') : Stable A fun w => S w ∧ S' w :=
  ⟨fun e he w r w' hw hx => ⟨h.next e he w r w' hw.1 hx, h'.next e he w r w' hw.2 hx⟩,
    fun e he w w' hw hx => ⟨h.crash e he w w' hw.1 hx, h'.crash e he w w' hw.2 hx⟩⟩

/-- An invariant of a footprint with draws is kept by a scheduling draw. -/
theorem Stable.draw (h : Stable A S) (hd : A .draw) {w : World} (hw : S w) : S w.draw.2 :=
  h.next .draw hd w _ _ hw rfl

end World

namespace Commonware

/--
A run within the footprint keeps the invariant: at its return and at a crash. It says nothing
about undefined behaviour.
-/
theorem Prog.Within.run {α : Type} {A : Eff → Prop} {S : World → Prop}
    (hS : World.Stable A S) {p : Prog α} (hp : p.Within A) {w : World} (hw : S w) :
    match p.run w with
    | .ok _ w' => S w'
    | .crash w' => S w'
    | _ => True := by
  induction hp generalizing w with
  | ret a => exact hw
  | panic => trivial
  | ub => trivial
  | abort => exact hw
  | div => trivial
  | op e k he _ ih =>
    rw [Prog.run_op]
    cases hx : w.exec e with
    | next r w' => exact ih r (hS.next e he w r w' hw hx)
    | crash w' => exact hS.crash e he w w' hw hx
    | hang => trivial
  | mark m p _ _ ih => rw [Prog.run_mark]; exact ih hw

end Commonware

namespace M

open Commonware

variable {α β : Type} {A : Eff → Prop}

/-- Every unfolding of the computation performs only effects that satisfy `A`. -/
def Within (A : Eff → Prop) (m : M α) : Prop := ∀ n, (m.tree n).Within A

theorem Within.mono {B : Eff → Prop} (hAB : ∀ e, A e → B e) {m : M α} (h : m.Within A) :
    m.Within B := fun n => (h n).mono hAB

theorem within_lift {p : Prog α} (h : p.Within A) : (lift p).Within A := fun _ => h
theorem within_pure (a : α) : (pure a : M α).Within A := fun _ => .ret a
theorem within_panic : (M.panic : M α).Within A := fun _ => .panic
theorem within_unreachable : (M.unreachable : M α).Within A := fun _ => .panic
theorem within_ub : (M.ub : M α).Within A := fun _ => .ub
theorem within_abort : (M.abort : M α).Within A := fun _ => .abort
theorem within_div : (M.div : M α).Within A := fun _ => .div

/-- Every computation is within the footprint that allows every effect. -/
theorem within_true (m : M α) : m.Within fun _ => True := fun n => Prog.Within.true (m.tree n)

/-- One effect is within the footprint when the footprint allows it. -/
theorem within_op (e : Eff) (he : A e) : (lift (.op e .ret)).Within A :=
  fun _ => .op e _ he fun r => .ret r

theorem within_draw (h : A .draw) : M.draw.Within A := within_op .draw h
theorem within_emit {ev : Event} (h : A (.emit ev)) : (M.emit ev).Within A := within_op _ h
theorem within_issue {r : Runtime.Request} (h : A (.issue r)) : (M.issue r).Within A :=
  within_op _ h
theorem within_wait {t : Nat} (h : A (.wait t)) : (M.wait t).Within A := within_op _ h
theorem within_poll {t : Nat} (h : A (.poll t)) : (M.poll t).Within A := within_op _ h
theorem within_cell {c : CellOp} (h : A (.cell c)) : (M.cell c).Within A := within_op _ h
theorem within_yield (h : A .yield) : M.yield.Within A := within_op .yield h
theorem within_sleep (h : A (.task .sleep)) : M.sleep.Within A := within_op (.task .sleep) h

theorem Within.bind {m : M α} {f : α → M β} (hm : m.Within A) (hf : ∀ a, (f a).Within A) :
    (m >>= f).Within A := fun n => (hm n).bind fun a => hf a n

theorem Within.map {m : M α} (g : α → β) (hm : m.Within A) : (g <$> m).Within A :=
  fun n => (hm n).bind fun a => .ret (g a)

/--
The scope of an await. A drop inside it runs the cleanup it owes, so the cleanup is in the
footprint.
-/
theorem within_withDrop {c : M Unit} {m : M α} (hc : c.Within A) (hm : m.Within A) :
    (M.withDrop c m).Within A :=
  fun n => .mark _ _ (hc n).toCleanup ((hm n).bind fun a => .mark _ _ trivial (.ret a))

/-- An unstarted body. A drop of it runs what it owns, so that is in the footprint. -/
theorem within_onDrop {c : M Unit} {m : M α} (hc : c.Within A) (hm : m.Within A) :
    (M.onDrop c m).Within A :=
  fun n => .mark _ _ (hc n).toCleanup (.mark _ _ trivial (.mark _ _ trivial (hm n)))

/-- A drop of a future within the footprint performs only effects within it. -/
theorem within_cancel {m : M α} (hm : m.Within A) : (M.cancel m).Within A :=
  fun n => (hm n).cancel fun _ h => by cases h

/-- Drops run while a panic unwinds perform only the effects of the drops. -/
theorem within_unwindRun {cs : List (M Unit)} (hc : ∀ c ∈ cs, c.Within A) :
    (M.unwindRun cs).Within A := fun n => by
  refine Prog.Within.unwindRun fun c hmem => ?_
  obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hmem
  exact ((hc d hd) n).toCleanup

theorem within_catchPanic {m : M α} (hm : m.Within A) : (M.catchPanic m).Within A :=
  fun n => (hm n).catchPanic

theorem within_ite (c : Prop) [Decidable c] {t e : M α} (ht : t.Within A) (he : e.Within A) :
    (if c then t else e).Within A := by
  split
  · exact ht
  · exact he

theorem within_massert (b : Bool) : (massert b).Within A :=
  within_ite _ (within_pure ()) within_panic

/-- An interleaving of futures of one task performs their effects and the scheduling draws. -/
theorem Within.bothInTask (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {m : M α}
    {m' : M β} (hm : m.Within A) (hm' : m'.Within A) : (bothInTask sa sb m m').Within A :=
  fun n => (hm n).both sa sb hd (hm' n)

/-- An interleaving of tasks performs the effects of its sides and the scheduling draws. -/
theorem Within.both (sa : α → Bool) (sb : β → Bool) (hd : A .draw) {m : M α} {m' : M β}
    (hm : m.Within A) (hm' : m'.Within A) : (both sa sb m m').Within A :=
  fun n => (hm n).noWeak.both sa sb hd (hm' n).noWeak

theorem Within.join (hd : A .draw) {m : M α} {m' : M β} (hm : m.Within A)
    (hm' : m'.Within A) : (join m m').Within A := by
  refine (hm.both _ _ hd hm').bind fun x => ?_
  rcases x with ⟨_ | a, _ | b⟩
  · exact within_unreachable
  · exact within_unreachable
  · exact within_unreachable
  · exact within_pure _

theorem Within.select (hd : A .draw) {m : M α} {m' : M β} (hm : m.Within A)
    (hm' : m'.Within A) : (select m m').Within A := by
  refine (hm.both _ _ hd hm').bind fun x => ?_
  rcases x with ⟨_ | a, _ | b⟩
  · exact within_unreachable
  · exact within_pure _
  · exact within_pure _
  · exact within_pure _

theorem within_joinAll (hd : A .draw) {fs : List (M α)} (h : ∀ m ∈ fs, m.Within A) :
    (joinAll fs).Within A := by
  induction fs with
  | nil => exact within_pure []
  | cons m rest ih =>
    rw [joinAll_cons]
    exact ((h m (List.mem_cons_self ..)).join hd
      (ih fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))).bind fun _ => within_pure _

theorem within_joinUntil (stop : α → Bool) (hd : A .draw) {fs : List (M α)}
    (h : ∀ m ∈ fs, m.Within A) : (joinUntil stop fs).Within A := by
  induction fs with
  | nil => exact within_pure []
  | cons m rest ih =>
    exact ((h m (List.mem_cons_self ..)).bothInTask _ _ hd
      (ih fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))).bind fun _ => within_pure _

/-- No weak access at any fuel: fork and join nodes are allowed. -/
def WeakFree (m : M α) : Prop := ∀ n, (m.tree n).WeakFree

/-- A computation without weak access is its own `noWeak`. -/
theorem noWeak_of_weakFree {m : M α} (h : m.WeakFree) : m.noWeak = m :=
  M.ext fun n => Prog.noWeak_of_weakFree (h n)

/--
Conservativity of `M.both`: tasks without weak access interleave as their own trees, the same
interleaving as futures of one task.
-/
theorem both_of_weakFree (sa : α → Bool) (sb : β → Bool) {m : M α} {m' : M β}
    (hm : m.WeakFree) (hm' : m'.WeakFree) : both sa sb m m' = bothInTask sa sb m m' := by
  rw [both, noWeak_of_weakFree hm, noWeak_of_weakFree hm']

/-- The rest of a computation performs only effects of the computation. -/
theorem Within.after {m : M α} (hm : m.Within A) (path : List Prog.Answer) :
    (m.after path).Within A := fun n => (hm n).follow path

/-- What a poll leaves of a computation within a footprint is within it: the spent future, or
the rest after the answers the poll received. -/
theorem Within.pollRest {m : M α} (hm : m.Within A) (x : Option α × List Prog.Answer) :
    (m.pollRest x).Within A := by
  obtain ⟨o, path⟩ := x
  cases o with
  | some a => exact within_unreachable
  | none => exact hm.after path

/--
One poll performs the effects of the future, with polls in place of its waits and the polled
form of its locks.
-/
theorem Within.pollOnce (hpoll : ∀ t, A (.wait t) → A .draw ∧ A (.poll t))
    (hlock : Eff.PollsLocks A)
    {m : M α} (hm : m.Within A) : (pollOnce m).Within A :=
  fun n => ((hm n).pollGo hpoll hlock []).bind fun _ => .ret _

/-- A loop performs the effects of its body. -/
theorem within_rustLoop {σ ρ : Type} {body : σ → M (σ ⊕ ρ)} (h : ∀ s, (body s).Within A)
    (init : σ) : (rustLoop body init).Within A := by
  intro n
  have key : ∀ k s, (rustLoop.go body n k s).Within A := by
    intro k
    induction k with
    | zero => intro s; exact .div
    | succ k ih =>
      intro s
      refine Prog.Within.bind (h s n) fun x => ?_
      cases x with
      | inl s' => exact ih s'
      | inr r => exact .ret r
  exact key n init


/--
A poll of a sequence whose first part has no loops, no marks and no effect that stops a poll
(`wait`, `lock`, `rlock`, `yield`, `sleep`) runs the first part as an await does, then polls the
rest.
Premises: `p` has no marks and is within such effects, and the run of `p` meets, at each
outcome, what the poll of `g` needs. Outcomes: those of the run of `p`, then those of the poll of
`g`. A first part with marks leaves them in the rest of the poll, and one whose unfolding grows
with the fuel leaves another rest at low fuel: the rule needs both premises.
-/
theorem wp_poll_lift_bind_of_within {p : Prog α} (hm : p.NoMarks)
    (hw : p.Within fun e => (∀ t, e ≠ .wait t) ∧
      (∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) ∧ e ≠ .yield ∧
      e ≠ .task .sleep)
    {g : α → Future β} {Q : Post (Option β × Future β)} {w : World}
    (h : wp (M.lift p)
      { ok := fun a w' => wp (Future.poll (g a)) Q w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w) :
    wp (Future.poll (M.lift p >>= g)) Q w := by
  have key : ∀ (q : Prog α), q.NoMarks → q.Within (fun e => (∀ t, e ≠ .wait t) ∧
      (∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) ∧ e ≠ .yield ∧
      e ≠ .task .sleep) → ∀ v : World,
      q.pollTree v = match q.run v with
        | .ok a v' => .ok (some a, .ret a) v'
        | .panic => .panic
        | .ub => .ub
        | .crash v' => .crash v'
        | .div => .div := by
    intro q hq
    induction hq with
    | ret a => intro _ v; rfl
    | panic => intro _ v; rfl
    | ub => intro _ v; rfl
    | abort => intro _ v; rfl
    | div => intro _ v; rfl
    | op e k _ ih =>
      intro hwq v
      cases hwq with
      | op _ _ he hk =>
        rw [Prog.pollTree_op e k v he.1 he.2.1 he.2.2.1 he.2.2.2, Prog.run_op]
        cases v.exec e with
        | next r v' => exact ih r (hk r) v'
        | crash v' => rfl
        | hang => rfl
    | unwind p _ hr ih =>
      intro hwq v
      cases hwq with
      | mark _ _ _ hwp =>
        show Prog.markRest .unwind (p.pollTree v) = _
        rw [ih hwp v, Prog.run_mark]
        cases hrun : p.run v with
        | ok a v' => exact absurd hrun (hr.run_ne_ok v a v')
        | _ => rfl
  rw [wp_poll_lift_bind, key p hm hw w]
  rw [wp_lift] at h
  cases hr : p.run w with
  | ok a w' =>
    rw [hr] at h
    simp only [M.graft_ret, M.mapRest_id, M.pollOnce_bind_id]
    exact h
  | panic => rw [hr] at h; exact h
  | ub => rw [hr] at h; exact h.elim
  | crash w' => rw [hr] at h; exact h
  | div => rw [hr] at h; exact h

/-- The rule at a draw: a poll of `M.draw >>= g` draws, then polls `g`. -/
example {g : Nat → Future β} {Q : Post (Option β × Future β)} {w : World}
    (h : wp M.draw
      { ok := fun a w' => wp (Future.poll (g a)) Q w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w) :
    wp (Future.poll (M.draw >>= g)) Q w := by
  have he : (∀ t, Eff.draw ≠ .wait t) ∧
      (∀ id, Eff.draw ≠ .cell (.lock id) ∧ Eff.draw ≠ .cell (.rlock id)) ∧
      Eff.draw ≠ .yield ∧ Eff.draw ≠ .task .sleep :=
    ⟨fun _ h => (by cases h), fun _ => ⟨fun h => (by cases h), fun h => (by cases h)⟩,
      fun h => (by cases h), fun h => (by cases h)⟩
  exact wp_poll_lift_bind_of_within (.op _ _ fun r => .ret r) (.op _ _ he fun r => .ret r) h

end M

namespace Commonware

section invariant

variable {α : Type} {A : Eff → Prop} {S : World → Prop} {m : M α} {w : World}

/-! ## Facts that hold where the computation has a meaning -/

/--
`wp` where defined: `Q` accepts the outcome of `m` on `w`, unless that outcome is undefined
behaviour. A footprint gives facts of this form. A `wp` fact of the same computation rules the
undefined behaviour out (`wp_and_wpd`).
-/
def wpd (m : M α) (Q : Post α) (w : World) : Prop := m.result w ≠ .ub → Q.holds (m.result w)

theorem wpd_of_wp {Q : Post α} (h : wp m Q w) : wpd m Q w := fun _ => h

/-- A `wp` fact and a `wpd` fact of one computation on one world hold together. -/
theorem wp_and_wpd {Q Q' : Post α} (h : wp m Q w) (hd : wpd m Q' w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Q'.ok a w', panic := Q.panic ∧ Q'.panic,
           crash := fun w' => Q.crash w' ∧ Q'.crash w', div := Q.div ∧ Q'.div } w := by
  unfold wp at h ⊢
  have hne : m.result w ≠ .ub := fun he => by rw [he] at h; exact h
  have h' := hd hne
  revert h h'
  cases m.result w with
  | ub => exact fun h => h.elim
  | _ => exact fun h h' => ⟨h, h'⟩

/-- Two `wpd` facts of one computation on one world hold together. -/
theorem wpd_and {Q Q' : Post α} (h : wpd m Q w) (h' : wpd m Q' w) :
    wpd m { ok := fun a w' => Q.ok a w' ∧ Q'.ok a w', panic := Q.panic ∧ Q'.panic,
            crash := fun w' => Q.crash w' ∧ Q'.crash w', div := Q.div ∧ Q'.div } w := by
  intro hne
  have h₁ := h hne
  have h₂ := h' hne
  revert h₁ h₂
  cases m.result w with
  | ub => exact fun h => h.elim
  | _ => exact fun h₁ h₂ => ⟨h₁, h₂⟩

/-- Consequence: weaken every component of the postcondition. -/
theorem wpd_mono {Q Q' : Post α} (h : wpd m Q w)
    (hok : ∀ a w', Q.ok a w' → Q'.ok a w') (hpanic : Q.panic → Q'.panic)
    (hcrash : ∀ w', Q.crash w' → Q'.crash w') (hdiv : Q.div → Q'.div) : wpd m Q' w := by
  intro hne
  have h' := h hne
  revert h' hne
  cases m.result w with
  | ok a w' => exact fun _ => hok a w'
  | panic => exact fun _ => hpanic
  | ub => exact fun hne => absurd rfl hne
  | crash w' => exact fun _ => hcrash w'
  | div => exact fun _ => hdiv

/-- A postcondition that accepts every outcome holds where the computation has a meaning. -/
theorem wpd_true {Q : Post α} (hok : ∀ a w', Q.ok a w') (hpanic : Q.panic)
    (hcrash : ∀ w', Q.crash w') (hdiv : Q.div) : wpd m Q w := by
  intro hne
  revert hne
  cases m.result w with
  | ok a w' => exact fun _ => hok a w'
  | panic => exact fun _ => hpanic
  | ub => exact fun hne => absurd rfl hne
  | crash w' => exact fun _ => hcrash w'
  | div => exact fun _ => hdiv

theorem wpd_pure {β : Type} (b : β) {Q : Post β} : wpd (pure b) Q w ↔ Q.ok b w := by
  simp [wpd, Post.holds]

/-- A sequence, as `wp_bind`. -/
theorem wpd_bind {β : Type} (f : α → M β) (Q : Post β) :
    wpd (m >>= f) Q w ↔
      wpd m { ok := fun a w' => wpd (f a) Q w', panic := Q.panic, crash := Q.crash,
              div := Q.div } w := by
  unfold wpd
  rw [M.result_bind]
  cases m.result w <;> simp [Post.holds]

theorem wpd_map {β : Type} (g : α → β) (Q : Post β) :
    wpd (g <$> m) Q w ↔ wpd m (Q.withOk fun a w' => Q.ok (g a) w') w := by
  rw [← bind_pure_comp, wpd_bind]
  simp only [Function.comp, wpd_pure]
  rfl

/-- The invariant rule of `wp_rustLoop` where defined. Partial correctness. -/
theorem wpd_rustLoop {S R : Type} {body : S → M (S ⊕ R)} {Q : Post R}
    (Inv : S → World → Prop) (hdiv : Q.div)
    (hstep : ∀ s w, Inv s w → wpd (body s) (Q.loop Inv) w)
    {init : S} {w : World} (h0 : Inv init w) : wpd (rustLoop body init) Q w := by
  have key : ∀ n k s w, Inv s w → (rustLoop.go body n k s).run w ≠ .ub →
      Q.holds ((rustLoop.go body n k s).run w) := by
    intro n k
    induction k with
    | zero => intro s w _ _; exact hdiv
    | succ k ih =>
      intro s w hs hne
      simp only [rustLoop.go, Prog.run_bind] at hne ⊢
      have hb := hstep s w hs
      rcases M.run_eq_result_or_div (body s) w n with h | h
      · unfold M.run at h; rw [h]; exact hdiv
      · unfold M.run at h
        rw [h] at hne ⊢
        unfold wpd at hb
        cases hr : (body s).result w with
        | ok x w' =>
          rw [hr] at hb hne
          have hb' := hb nofun
          cases x with
          | inl s' => exact ih s' w' hb' hne
          | inr r => exact hb'
        | panic => rw [hr] at hb; exact hb nofun
        | ub => rw [hr] at hne; exact absurd rfl hne
        | crash w' => rw [hr] at hb; exact hb nofun
        | div => exact hdiv
  intro hne
  by_cases hex : ∃ n, (rustLoop body init).run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [M.result_eq_run _ _ n hn] at hne ⊢
    exact key n n init w h0 hne
  · rw [M.result_eq_div _ _ fun n => Classical.byContradiction fun h => hex ⟨n, h⟩]
    exact hdiv

/--
The invariant rule. An invariant that every effect of the footprint keeps holds after every
computation within the footprint, where it has a meaning: in the world it returns in and in the
world of a crash. This is a safety statement, so `panic` and `div` are accepted.
-/
theorem wpd_within (hS : World.Stable A S) (hm : m.Within A) (hw : S w) :
    wpd m { ok := fun _ w' => S w', panic := True, crash := fun w' => S w', div := True } w := by
  intro hne
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [M.result_eq_run m w n hn] at hne ⊢
    have h := (hm n).run hS hw
    unfold M.run at h hne ⊢
    cases hr : (m.tree n).run w <;> simp only [hr, Post.holds] at h hne ⊢ <;>
      first | exact h | exact absurd rfl hne
  · rw [M.result_eq_div m w fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩]
    trivial

/-- The invariant rule on top of any other `wp` fact of the same computation. -/
theorem wp_and_within (hS : World.Stable A S) (hm : m.Within A) (hw : S w) {Q : Post α}
    (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ S w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ S w', div := Q.div } w :=
  wp_mono (wp_and_wpd h (wpd_within hS hm hw)) (fun _ _ h => h) (fun h => h.1)
    (fun _ h => h) (fun h => h.1)

/--
An invariant that every effect keeps holds wherever a computation stops, added to any `wp`
fact of it. The computation may be any computation: the `wp` fact rules out undefined
behaviour.
-/
theorem wp_and_stable (hS : World.Stable (fun _ => True) S) (hw : S w) {Q : Post α}
    (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ S w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ S w', div := Q.div } w :=
  wp_and_within hS (M.within_true m) hw h

/--
`wp_poll_after` where defined. It needs no premise that the poll has a meaning: a poll that
reaches undefined behaviour is not covered.
-/
theorem wpd_poll_after {m : Future α} {Q : Post (Option α × Future α)}
    (hready : ∀ a w', Q.ok (some a, M.unreachable) w')
    (hpending : ∀ path w', Q.ok (none, m.after path) w')
    (hpanic : Q.panic) (hcrash : ∀ w', Q.crash w') (hdiv : Q.div) :
    wpd (Future.poll m) Q w := by
  by_cases hub : ∀ n, (m.tree n).pollTree w ≠ .ub
  · exact wpd_of_wp (wp_poll_after hready hpending hpanic hcrash hdiv hub)
  · intro hne
    obtain ⟨n, hn⟩ := Classical.not_forall.mp hub
    have hn' : (m.tree n).pollTree w = .ub := Classical.not_not.mp hn
    have hres := M.result_pollOnce m n w (by rw [hn']; exact nofun)
    rw [hn'] at hres
    exact absurd hres hne

/--
The invariant rule for one poll. The rest that the poll returns is within the footprint again,
so the invariant can be carried through a later poll or await of it.
-/
theorem wpd_poll_within (hS : World.Stable A S)
    (hpoll : ∀ t, A (.wait t) → A .draw ∧ A (.poll t)) (hlock : Eff.PollsLocks A)
    {f : Future α} (hf : f.Within A) (hw : S w) :
    wpd (Future.poll f)
      { ok := fun x w' => S w' ∧ x.2.Within A, panic := True, crash := fun w' => S w',
        div := True } w := by
  have h : wpd (Future.poll f)
      { ok := fun x _ => x.2.Within A, panic := True, crash := fun _ => True, div := True } w :=
    wpd_poll_after (fun _ _ => M.within_unreachable) (fun path _ => hf.after path) trivial
      (fun _ => trivial) trivial
  have hi := wpd_within hS (hf.pollOnce hpoll hlock) hw
  intro hne
  have h₁ := h hne
  have h₂ := hi hne
  revert h₁ h₂
  cases (Future.poll f).result w with
  | ok x w' => exact fun h₁ h₂ => ⟨h₂, h₁⟩
  | crash w' => exact fun _ h₂ => h₂
  | _ => exact fun h₁ _ => h₁

end invariant

end Commonware

namespace Commonware.Runtime

open Commonware

variable {A : Eff → Prop}

/-! ## Footprints of the storage operations -/

theorem within_awaitReply {t : Nat} (h : A (.wait t)) : (awaitReply t).Within A :=
  (M.within_wait h).bind fun _ => M.within_ite _ M.within_unreachable (M.within_pure _)

theorem within_awaitUnit {t : Nat} (h : A (.wait t)) : (awaitUnit t).Within A := by
  refine (within_awaitReply h).bind fun reply => ?_
  cases reply <;> first | exact M.within_pure _ | exact M.within_unreachable

theorem within_awaitBytes {t : Nat} (h : A (.wait t)) : (awaitBytes t).Within A := by
  refine (within_awaitReply h).bind fun reply => ?_
  cases reply <;> first | exact M.within_pure _ | exact M.within_unreachable

/-- A blob operation issues its request and waits on the ticket it got. -/
theorem within_read_at (b : Blob) (off len : Nat) (hi : A (.issue (.read b.id off len)))
    (hw : ∀ t, A (.wait t)) : (b.read_at off len).Within A :=
  (M.within_issue hi).bind fun t => within_awaitBytes (hw t)

theorem within_write_at (b : Blob) (off : Nat) (bytes : Bytes) (sync : Bool)
    (hi : A (.issue (.write b.id off bytes sync))) (hw : ∀ t, A (.wait t)) :
    (b.write_at off bytes sync).Within A :=
  (M.within_issue hi).bind fun t => within_awaitUnit (hw t)

theorem within_resize (b : Blob) (len : Nat) (hi : A (.issue (.resize b.id len)))
    (hw : ∀ t, A (.wait t)) : (b.resize len).Within A :=
  (M.within_issue hi).bind fun t => within_awaitUnit (hw t)

theorem within_sync (b : Blob) (hi : A (.issue (.sync b.id))) (hw : ∀ t, A (.wait t)) :
    b.sync.Within A :=
  (M.within_issue hi).bind fun t => within_awaitUnit (hw t)

end Commonware.Runtime
