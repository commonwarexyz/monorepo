import Commonware.Core.Footprint

/-!
# Weak effects: paths and conservativity

```text
 Prog.retag b p     every weak effect of p runs one level down, on side b of an interleaving
 Prog.unweak p      p without its fork and join nodes
 Prog.WeakFree p    p has no weak access (fork and join allowed)
 World.unview w     w without the views
```

The views are read only by weak accesses (Core/WeakWorld.lean). So a program without weak
accesses runs as the same program without its fork and join nodes, up to the views:
`Prog.run_unweak`, and for computations `M.result_unweak` and `M.wp_unweak`. A program with
no weak effect at all is its own `unweak`, so every fact about it is unchanged.
-/

namespace Commonware

namespace Prog

variable {α : Type}

/-- A cleanup on side `b` of an interleaving: every weak effect runs at the path one level down. -/
def _root_.Commonware.Cleanup.retag (b : Bool) : Cleanup → Cleanup
  | .done => .done
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op (.weak p o) k => .op (.weak (b :: p) o) fun r => (k r).retag b
  | .op .draw k => .op .draw fun r => (k r).retag b
  | .op (.emit ev) k => .op (.emit ev) fun r => (k r).retag b
  | .op (.issue q) k => .op (.issue q) fun r => (k r).retag b
  | .op (.wait t) k => .op (.wait t) fun r => (k r).retag b
  | .op (.poll t) k => .op (.poll t) fun r => (k r).retag b
  | .op (.cell c) k => .op (.cell c) fun r => (k r).retag b
  | .op .yield k => .op .yield fun r => (k r).retag b
  | .op (.task t) k => .op (.task t) fun r => (k r).retag b
  | .op (.tls key put) k => .op (.tls key put) fun r => (k r).retag b

/-- A mark on side `b` of an interleaving: the cleanup it pushes is retagged. -/
def _root_.Commonware.Mark.retag (b : Bool) : Mark → Mark
  | .push c => .push (c.retag b)
  | .pop => .pop
  | .here => .here
  | .unwind => .unwind

/--
Side `b` of an interleaving: every weak effect of the tree runs at the path one level down,
and so does every weak effect of the cleanups its marks push, which a drop of the side runs.
-/
def retag (b : Bool) : Prog α → Prog α
  | .ret a => .ret a
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op (.weak p o) k => .op (.weak (b :: p) o) fun r => retag b (k r)
  | .op .draw k => .op .draw fun r => retag b (k r)
  | .op (.emit ev) k => .op (.emit ev) fun r => retag b (k r)
  | .op (.issue q) k => .op (.issue q) fun r => retag b (k r)
  | .op (.wait t) k => .op (.wait t) fun r => retag b (k r)
  | .op (.poll t) k => .op (.poll t) fun r => retag b (k r)
  | .op (.cell c) k => .op (.cell c) fun r => retag b (k r)
  | .op .yield k => .op .yield fun r => retag b (k r)
  | .op (.task t) k => .op (.task t) fun r => retag b (k r)
  | .op (.tls key put) k => .op (.tls key put) fun r => retag b (k r)
  | .mark m p => .mark (m.retag b) (retag b p)

/-- The tree without its fork and join nodes. -/
def unweak : Prog α → Prog α
  | .op (.weak _ .fork) k => unweak (k ())
  | .op (.weak _ (.join _ _)) k => unweak (k ())
  | .op (.weak p (.access a n)) k => .op (.weak p (.access a n)) fun r => unweak (k r)
  | .op .draw k => .op .draw fun r => unweak (k r)
  | .op (.emit ev) k => .op (.emit ev) fun r => unweak (k r)
  | .op (.issue q) k => .op (.issue q) fun r => unweak (k r)
  | .op (.wait t) k => .op (.wait t) fun r => unweak (k r)
  | .op (.poll t) k => .op (.poll t) fun r => unweak (k r)
  | .op (.cell c) k => .op (.cell c) fun r => unweak (k r)
  | .op .yield k => .op .yield fun r => unweak (k r)
  | .op (.task t) k => .op (.task t) fun r => unweak (k r)
  | .op (.tls key put) k => .op (.tls key put) fun r => unweak (k r)
  | .mark m p => .mark m (unweak p)
  | .ret a => .ret a
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div



/-- A node that is not a weak effect stays where it is. -/
theorem unweak_op {e : Eff} (he : ¬ e.IsWeak) (k : e.Resp → Prog α) :
    (Prog.op e k).unweak = .op e fun r => (k r).unweak := by
  cases e <;> first | rfl | exact absurd trivial he

/-- A tree without any weak effect is its own `unweak`. -/
theorem unweak_of_within {p : Prog α} (hp : p.Within fun e => ¬ e.IsWeak) : p.unweak = p := by
  induction hp with
  | op e k he _ ih => rw [unweak_op he]; congr 1; funext r; exact ih r
  | mark m p _ _ ih => simp only [unweak, ih]
  | _ => rfl

theorem unweak_le {p p' : Prog α} (h : le p p') : le p.unweak p'.unweak := by
  induction h with
  | div _ => exact .div _
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | mark _ _ hm _ ih => exact .mark _ _ hm ih
  | op e k k' _ ih =>
    cases e with
    | weak p op =>
      cases op with
      | fork => exact ih ()
      | join l r => exact ih ()
      | access a n => exact .op _ _ _ ih
    | _ => exact .op _ _ _ ih

end Prog
end Commonware

namespace World

open Commonware

/-- The world with other views. -/
def withViews (w : World) (vs : Weak.Views) : World := { w with views := vs }

/-- The world without the views. -/
def unview (w : World) : World := w.withViews []

@[simp] theorem withViews_withViews (w : World) (vs vs' : Weak.Views) :
    (w.withViews vs).withViews vs' = w.withViews vs' := rfl

@[simp] theorem unview_withViews (w : World) (vs : Weak.Views) :
    (w.withViews vs).unview = w.unview := rfl

theorem completeAt_withViews (w : World) (vs : Weak.Views) (i : Nat) (fate : Option Nat) :
    (w.withViews vs).completeAt i fate = (w.completeAt i fate).withViews vs := by
  unfold completeAt withViews
  dsimp only
  cases w.pending[i]? <;> rfl

theorem background_withViews (allow : Pending → Bool) (vs : Weak.Views) :
    ∀ (n : Nat) (w w' : World), w' = w.withViews vs →
      w'.background allow n = (w.background allow n).withViews vs
  | 0, _, _, h => h
  | n + 1, w, w', h => by
    subst h
    unfold background
    have he : (w.withViews vs).eligible allow = w.eligible allow := rfl
    rw [he]
    by_cases h1 : (w.eligible allow).isEmpty
    · simp only [h1, if_true]
    · simp only [h1, Bool.false_eq_true, if_false, draw]
      by_cases h2 : w.tape w.pos = 0
      · have h2' : (w.withViews vs).tape (w.withViews vs).pos = 0 := h2
        simp only [h2, h2', if_true]
        rfl
      · have h2' : ¬ (w.withViews vs).tape (w.withViews vs).pos = 0 := h2
        simp only [h2, h2', if_false]
        exact background_withViews allow vs n _ _ (by rw [← completeAt_withViews]; rfl)

@[simp] theorem background_withViews' (allow : Pending → Bool) (vs : Weak.Views) (n : Nat)
    (w : World) : (w.withViews vs).background allow n = (w.background allow n).withViews vs :=
  background_withViews allow vs n w _ rfl

@[simp] theorem withViews_draw (w : World) (vs : Weak.Views) :
    (w.withViews vs).draw = (w.draw.1, w.draw.2.withViews vs) := rfl

@[simp] theorem withViews_pending (w : World) (vs : Weak.Views) :
    (w.withViews vs).pending = w.pending := rfl

@[simp] theorem withViews_reply? (w : World) (vs : Weak.Views) (t : Nat) :
    (w.withViews vs).reply? t = w.reply? t := rfl

theorem completeNow_withViews (w : World) (vs : Weak.Views) (t : Nat) (fate : Option Nat) :
    (w.withViews vs).completeNow t fate = (w.completeNow t fate).withViews vs := by
  unfold completeNow
  have hf : (w.withViews vs).pending = w.pending := rfl
  rw [hf]
  split
  · exact completeAt_withViews _ _ _ _
  · rfl

theorem drain_withViews (sel : Pending → Bool) (w : World) (vs : Weak.Views) :
    (w.withViews vs).drain sel = (w.drain sel).withViews vs := by
  unfold drain
  have hf : (w.withViews vs).pending = w.pending := rfl
  rw [hf]
  generalize w.pending.filter sel = l
  induction l generalizing w with
  | nil => rfl
  | cons q l ih =>
    simp only [List.foldl, completeNow_withViews]
    exact ih _ rfl

theorem completeTicket_withViews (w : World) (vs : Weak.Views) (t : Nat) (fate : Option Nat) :
    (w.withViews vs).completeTicket t fate = (w.completeTicket t fate).withViews vs := by
  unfold completeTicket
  have hf : (w.withViews vs).pending = w.pending := rfl
  have hd : (w.withViews vs).disk = w.disk := rfl
  rw [hf, hd]
  split
  · rfl
  · simp only [background_withViews', drain_withViews, completeNow_withViews]

end World

namespace Commonware

/-- The result of an effect in a world with other views. -/
def Exec.withViews {ρ : Type} : Exec ρ → Weak.Views → Exec ρ
  | .next r w, vs => .next r (w.withViews vs)
  | .crash w, vs => .crash (w.withViews vs)
  | .hang, _ => .hang

@[simp] theorem Exec.withViews_next {ρ : Type} (r : ρ) (w : World) (vs : Weak.Views) :
    (Exec.next r w).withViews vs = .next r (w.withViews vs) := rfl

@[simp] theorem Exec.withViews_crash {ρ : Type} (w : World) (vs : Weak.Views) :
    (Exec.crash w : Exec ρ).withViews vs = .crash (w.withViews vs) := rfl

/-- An effect that is not weak does not read the views and keeps them. -/
theorem exec_withViews {e : Eff} (he : ¬ e.IsWeak) (w : World) (vs : Weak.Views) :
    (w.withViews vs).exec e = (w.exec e).withViews vs := by
  cases e with
  | draw => rfl
  | emit ev => rfl
  | issue q =>
    simp only [World.exec, World.withViews_pending, World.background_withViews']
    split
    · rw [Exec.withViews_next, ← World.completeAt_withViews]
      rfl
    · rfl
  | wait t =>
    simp only [World.exec, World.withViews_pending, World.background_withViews',
      World.withViews_draw]
    by_cases hd : (w.background (fun p => p.ticket != t) w.pending.length).draw.1 = 1
    · simp only [hd, if_true, Exec.withViews_crash]
    · simp only [hd, if_false, World.completeTicket_withViews, World.withViews_reply?]
      split <;> rfl
  | poll t =>
    simp only [World.exec, World.withViews_pending, World.background_withViews']
    rfl
  | cell c =>
    simp only [World.exec]
    rw [show (w.withViews vs).cells = w.cells from rfl]
    cases c.step w.cells <;> rfl
  | yield =>
    simp only [World.exec, World.withViews_draw]
    by_cases hd : w.draw.1 = 1
    · simp only [hd, if_true, Exec.withViews_crash]
    · simp only [hd, if_false, Exec.withViews_next]
  | task op =>
    cases op with
    | sleep =>
      simp only [World.exec, World.withViews_draw]
      by_cases hd : w.draw.1 = 1
      · simp only [hd, if_true, Exec.withViews_crash]
      · by_cases hd2 : w.draw.1 = 2
        · simp only [hd, hd2, if_true, if_false]; rfl
        · simp only [hd, hd2, if_false, Exec.withViews_next]
    | panicking => rfl
  | weak p op => exact absurd trivial he
  | tls key put => cases put <;> rfl

end Commonware

/-- An outcome without the views of its world. -/
def Outcome.unview {α : Type} : Outcome α → Outcome α
  | .ok a w => .ok a w.unview
  | .crash w => .crash w.unview
  | o => o

namespace Commonware.Prog

variable {α : Type}

/-- The run of a tree with fork and join nodes and no access, from a world with any views, is
the run of the tree without them, up to the views. -/
theorem run_unweak_withViews (p : Prog α) (hp : p.WeakFree) :
    ∀ (w : World) (vs : Weak.Views), (p.run w).unview = (p.unweak.run (w.withViews vs)).unview := by
  induction hp with
  | ret a => intro w vs; rfl
  | panic => intro w vs; rfl
  | ub => intro w vs; rfl
  | abort => intro w vs; rfl
  | div => intro w vs; rfl
  | mark m p _ _ ih => intro w vs; exact ih w vs
  | op e k he _ ih =>
    intro w vs
    by_cases hw : e.IsWeak
    · cases e with
      | weak q op =>
        cases op with
        | fork => exact ih () _ vs
        | join l r => exact ih () _ vs
        | access a n => exact absurd trivial he
      | _ => exact absurd hw id
    · rw [unweak_op hw, run_op, run_op, exec_withViews hw]
      cases w.exec e with
      | next r w' => exact ih r w' vs
      | crash w' => rfl
      | hang => rfl

/--
Conservativity. A tree without weak accesses runs as the same tree without its fork and join
nodes: the same outcome, in a world that differs at most in the views.
-/
theorem run_unweak (p : Prog α) (hp : p.WeakFree) (w : World) :
    (p.run w).unview = (p.unweak.run w).unview :=
  run_unweak_withViews p hp w w.views

end Commonware.Prog

theorem _root_.Outcome.unview_eq_div {α : Type} {o : Outcome α} : o.unview = .div ↔ o = .div := by
  cases o <;> simp [Outcome.unview]

namespace M

open Commonware

variable {α : Type}

/-- The computation without its fork and join nodes. -/
def unweak (m : M α) : M α := ⟨fun n => (m.tree n).unweak, fun n => Prog.unweak_le (m.mono n)⟩

theorem run_unweak {m : M α} (hm : m.WeakFree) (n : Nat) (w : World) :
    (m.run n w).unview = (m.unweak.run n w).unview :=
  Prog.run_unweak _ (hm n) w

/--
Conservativity for the meaning of a computation. Premise: no weak access. Its result and the
result without fork and join nodes are the same outcome (ok with the same value, panic, ub,
crash, divergence), in worlds that differ at most in the views.
-/
theorem result_unweak {m : M α} (hm : m.WeakFree) (w : World) :
    (m.result w).unview = (m.unweak.result w).unview := by
  by_cases h : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := h
    have hn' : m.unweak.run n w ≠ .div := fun h' =>
      hn (Outcome.unview_eq_div.mp (by rw [run_unweak hm n w, h']; rfl))
    rw [result_eq_run m w n hn, result_eq_run _ w n hn']
    exact run_unweak hm n w
  · have hd : ∀ n, m.run n w = .div := fun n => Classical.byContradiction fun hc => h ⟨n, hc⟩
    have hd' : ∀ n, m.unweak.run n w = .div := fun n =>
      Outcome.unview_eq_div.mp (by rw [← run_unweak hm n w, hd n]; rfl)
    rw [result_eq_div m w hd, result_eq_div _ w hd']

end M

namespace Commonware

/-- A post that does not look at the views. -/
def Post.Blind {α : Type} (Q : Post α) : Prop := ∀ o : Outcome α, Q.holds o.unview ↔ Q.holds o

/--
Every wp fact about a computation without weak accesses is the same fact about it without its
fork and join nodes, for a post that does not look at the views.
-/
theorem wp_unweak {α : Type} {m : M α} (hm : m.WeakFree) {Q : Post α} (hQ : Q.Blind)
    (w : World) : wp m Q w ↔ wp m.unweak Q w := by
  show Q.holds (m.result w) ↔ Q.holds (m.unweak.result w)
  rw [← hQ (m.result w), M.result_unweak hm w, hQ]

/-- Dropping fork and join nodes keeps a footprint. -/
theorem Prog.Within.unweak {α : Type} {A : Eff → Prop} {p : Prog α} (hp : p.Within A) :
    p.unweak.Within A := by
  induction hp with
  | op e k he _ ih =>
    cases e with
    | weak q o =>
      cases o with
      | fork => exact ih ()
      | join l r => exact ih ()
      | access a n => exact .op _ _ he ih
    | _ => exact .op _ _ he ih
  | mark m p hm _ ih => exact .mark _ _ hm ih
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div

/-- A tree with no weak effect at all is its own `unweak`: every fact about it is kept. -/
theorem M.unweak_of_within {α : Type} {m : M α} (hm : m.Within fun e => ¬ e.IsWeak) :
    m.unweak = m :=
  M.ext fun n => Prog.unweak_of_within (hm n)

end Commonware

