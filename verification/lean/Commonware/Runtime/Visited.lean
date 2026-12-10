import Commonware.Runtime.WorldRunLaws
import Commonware.Core.WpLoop

/-!
# Every world a run passes through

`wp m Q w` looks at the outcome of a run only. A run that issues a write and then loops, hangs
on a lock or runs out of fuel has outcome `div`, and the world that holds the write in flight
is in no outcome. `M.Always V m w` closes that: it speaks about every world the run passes
through, with every fuel.

```text
 run of m from w, fuel n:   w --e1--> w1 --e2--> w2 --e3--> ...      cut off where the fuel ends
                            ^         ^          ^
 m.Visits w w'              w' is one of these worlds, for some fuel n
 m.Always V w               V holds in all of them, for every fuel n

 rule                 what it asks for
 always_pure          V w
 always_bind          m, then f a in every world m returns in        (an equivalence)
 always_bind_of_wp    the same, the returned worlds taken from a wp fact about m
 always_op            V before the effect and V in the world it returns or dies in
 always_rustLoop      a loop invariant: each iteration keeps V and the invariant
```

A world that a low fuel run passes through is also passed through with every larger fuel
(`Prog.Visits.of_le`), so nothing is lost by a run that is cut off, and a run that diverges is
covered up to every finite prefix.

A run passes a scope mark without running its cleanup. A cleanup runs where a drop puts it
into the tree (`M.cancel`, `Future.select`), and the run passes through its worlds there.
`M.Always` does not exclude undefined behaviour: `M.ub` passes through its start only
(`M.always_ub`). A `wp` fact of the same computation rules UB out.
-/

namespace Commonware

namespace Prog

variable {α β : Type}

/-- A program unfolded further passes through every world the less unfolded one does. -/
theorem Visits.of_le {p q : Prog α} (h : p.le q) {w w' : World} (hv : p.Visits w w') :
    q.Visits w w' := by
  induction hv generalizing q with
  | here p w => exact .here _ _
  | @next e k w w₁ w₂ x hx _ ih =>
    cases h with
    | op _ _ k' hk => exact .next hx (ih (hk x))
  | @crash e k w w₁ hx =>
    cases h with
    | op _ _ k' hk => exact .crash hx
  | mark _ ih =>
    cases h with
    | mark _ _ _ hp => exact .mark (ih hp)

/-- A program that is a return, a panic or a cut passes through its start only. -/
theorem visits_ret {a : α} {w w' : World} : (Prog.ret a).Visits w w' ↔ w' = w :=
  ⟨fun h => by cases h; rfl, fun h => h ▸ .here _ _⟩

theorem visits_panic {w w' : World} : (Prog.panic : Prog α).Visits w w' ↔ w' = w :=
  ⟨fun h => by cases h; rfl, fun h => h ▸ .here _ _⟩

theorem visits_div {w w' : World} : (Prog.div : Prog α).Visits w w' ↔ w' = w :=
  ⟨fun h => by cases h; rfl, fun h => h ▸ .here _ _⟩

/-- The worlds of one effect: the start and the world it returns or dies in. -/
theorem visits_op_ret {e : Eff} {w w' : World} :
    (Prog.op e .ret).Visits w w' ↔ w' = w ∨ (∃ x, w.exec e = .next x w') ∨ w.exec e = .crash w' := by
  constructor
  · intro h
    cases h with
    | here => exact .inl rfl
    | next hx h' => cases h'; exact .inr (.inl ⟨_, hx⟩)
    | crash hx => exact .inr (.inr hx)
  · rintro (rfl | ⟨x, hx⟩ | hx)
    · exact .here _ _
    · exact .next hx (.here _ _)
    · exact .crash hx

/--
The worlds of a sequence: those of the first part, and those of the second part from the
world the first part returned in.
-/
theorem visits_bind {p : Prog α} {f : α → Prog β} {w w' : World} :
    (p.bind f).Visits w w' ↔
      p.Visits w w' ∨ ∃ a w₁, p.run w = .ok a w₁ ∧ (f a).Visits w₁ w' := by
  induction p generalizing w with
  | ret a =>
    simp only [bind_ret, run_ret, Outcome.ok.injEq]
    constructor
    · intro h; exact .inr ⟨a, w, ⟨rfl, rfl⟩, h⟩
    · rintro (h | ⟨a', w₁, ⟨rfl, rfl⟩, h⟩)
      · cases h; exact .here _ _
      · exact h
  | panic =>
    simp only [bind_panic, run_panic]
    constructor
    · intro h; cases h; exact .inl (.here _ _)
    · rintro (h | ⟨a', w₁, hr, _⟩)
      · cases h; exact .here _ _
      · exact nomatch hr
  | ub =>
    simp only [bind_ub, run_ub]
    constructor
    · intro h; cases h; exact .inl (.here _ _)
    · rintro (h | ⟨a', w₁, hr, _⟩)
      · cases h; exact .here _ _
      · exact nomatch hr
  | abort =>
    simp only [bind_abort, run_abort]
    constructor
    · intro h; cases h; exact .inl (.here _ _)
    · rintro (h | ⟨a', w₁, hr, _⟩)
      · cases h; exact .here _ _
      · exact nomatch hr
  | div =>
    simp only [bind_div, run_div]
    constructor
    · intro h; cases h; exact .inl (.here _ _)
    · rintro (h | ⟨a', w₁, hr, _⟩)
      · cases h; exact .here _ _
      · exact nomatch hr
  | op e k ih =>
    rw [bind_op]
    constructor
    · intro h
      cases h with
      | here => exact .inl (.here _ _)
      | next hx h' =>
        rcases (ih _).mp h' with h1 | ⟨a, w₁, hr, h2⟩
        · exact .inl (.next hx h1)
        · exact .inr ⟨a, w₁, by rw [run_op, hx]; exact hr, h2⟩
      | crash hx => exact .inl (.crash hx)
    · rintro (h | ⟨a, w₁, hr, h2⟩)
      · cases h with
        | here => exact .here _ _
        | next hx h' => exact .next hx ((ih _).mpr (.inl h'))
        | crash hx => exact .crash hx
      · rw [run_op] at hr
        cases hx : w.exec e with
        | next x w₂ => rw [hx] at hr; exact .next hx ((ih x).mpr (.inr ⟨a, w₁, hr, h2⟩))
        | crash w₂ => rw [hx] at hr; exact nomatch hr
        | hang => rw [hx] at hr; exact nomatch hr
  | mark m p ih =>
    rw [bind_mark, run_mark]
    constructor
    · intro h
      cases h with
      | here => exact .inl (.here _ _)
      | mark h' =>
        rcases ih.mp h' with h1 | h2
        · exact .inl (.mark h1)
        · exact .inr h2
    · rintro (h | h2)
      · cases h with
        | here => exact .here _ _
        | mark h' => exact .mark (ih.mpr (.inl h'))
      · exact .mark (ih.mpr (.inr h2))

/-- The worlds a run passes through do not depend on its marks. -/
theorem visits_of_erase {p : Prog α} {w w' : World} (h : p.erase.Visits w w') :
    p.Visits w w' := by
  induction p generalizing w with
  | op e k ih =>
    simp only [erase] at h
    cases h with
    | here => exact .here _ _
    | next hx h => exact .next hx (ih _ h)
    | crash hx => exact .crash hx
  | mark m p ih =>
    simp only [erase] at h
    exact .mark (ih h)
  | _ => exact h

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type}

/-- The worlds a run of `m` from `w` passes through, with any fuel. -/
def Visits (m : M α) (w w' : World) : Prop := ∃ n, (m.tree n).Visits w w'

/-- `V` holds in every world a run of `m` from `w` passes through, with every fuel. -/
def Always (m : M α) (V : World → Prop) (w : World) : Prop := ∀ w', m.Visits w w' → V w'

/-- A run starts in its start world. -/
theorem visits_start (m : M α) (w : World) : m.Visits w w := ⟨0, .here _ _⟩

/-- `V` holds where the run starts. -/
theorem Always.start {m : M α} {V : World → Prop} {w : World} (h : m.Always V w) : V w :=
  h w (visits_start m w)

/-- Consequence. -/
theorem Always.mono {m : M α} {V V' : World → Prop} {w : World} (h : m.Always V w)
    (hV : ∀ w', V w' → V' w') : m.Always V' w := fun w' hv => hV w' (h w' hv)

/-- Two facts about every visited world. -/
theorem Always.and {m : M α} {V V' : World → Prop} {w : World} (h : m.Always V w)
    (h' : m.Always V' w) : m.Always (fun w' => V w' ∧ V' w') w := fun w' hv => ⟨h w' hv, h' w' hv⟩

/-- A computation that returns or dies has a fuel that shows it. -/
theorem exists_run_eq_result {m : M α} {w : World} (h : m.result w ≠ .div) :
    ∃ n, m.run n w = m.result w := by
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    exact ⟨n, (result_eq_run m w n hn).symm⟩
  · exact absurd (result_eq_div m w fun n => Classical.byContradiction fun hne => hex ⟨n, hne⟩) h

/-- A run passes through the world it returns in. -/
theorem visits_of_result_ok {m : M α} {w w' : World} {a : α} (h : m.result w = .ok a w') :
    m.Visits w w' := by
  obtain ⟨n, hn⟩ := exists_run_eq_result (m := m) (w := w) (by rw [h]; exact fun h => nomatch h)
  exact ⟨n, Prog.visits_of_run_ok (hn.trans h)⟩

/-- A run passes through the world it dies in. -/
theorem visits_of_result_crash {m : M α} {w w' : World} (h : m.result w = .crash w') :
    m.Visits w w' := by
  obtain ⟨n, hn⟩ := exists_run_eq_result (m := m) (w := w) (by rw [h]; exact fun h => nomatch h)
  exact ⟨n, Prog.visits_of_run_crash (hn.trans h)⟩

/-- `V` holds in the world the computation returns in. -/
theorem Always.result_ok {m : M α} {V : World → Prop} {w w' : World} {a : α}
    (h : m.Always V w) (hr : m.result w = .ok a w') : V w' := h w' (visits_of_result_ok hr)

/-- `V` holds in the world the computation dies in. -/
theorem Always.result_crash {m : M α} {V : World → Prop} {w w' : World}
    (h : m.Always V w) (hr : m.result w = .crash w') : V w' := h w' (visits_of_result_crash hr)

/-- A program without loops: the worlds of its tree. -/
theorem always_lift {p : Prog α} {V : World → Prop} {w : World} :
    (lift p).Always V w ↔ ∀ w', p.Visits w w' → V w' :=
  ⟨fun h w' hv => h w' ⟨0, hv⟩, fun h w' ⟨_, hv⟩ => h w' hv⟩

@[simp] theorem always_pure {a : α} {V : World → Prop} {w : World} :
    (pure a : M α).Always V w ↔ V w :=
  always_lift.trans ⟨fun h => h w (.here _ _), fun h _ hv => Prog.visits_ret.mp hv ▸ h⟩

@[simp] theorem always_panic {V : World → Prop} {w : World} :
    (M.panic : M α).Always V w ↔ V w :=
  always_lift.trans ⟨fun h => h w (.here _ _), fun h _ hv => Prog.visits_panic.mp hv ▸ h⟩

@[simp] theorem always_unreachable {V : World → Prop} {w : World} :
    (M.unreachable : M α).Always V w ↔ V w := always_panic

@[simp] theorem always_div {V : World → Prop} {w : World} :
    (M.div : M α).Always V w ↔ V w :=
  always_lift.trans ⟨fun h => h w (.here _ _), fun h _ hv => Prog.visits_div.mp hv ▸ h⟩

/-- One effect: `V` before it and in the world it returns or dies in. -/
theorem always_op (e : Eff) {V : World → Prop} {w : World} :
    (lift (.op e .ret) : M e.Resp).Always V w ↔ V w ∧ match w.exec e with
      | .next _ w' => V w'
      | .crash w' => V w'
      | .hang => True := by
  rw [always_lift]
  constructor
  · intro h
    refine ⟨h w (.here _ _), ?_⟩
    cases hx : w.exec e with
    | next x w' => exact h w' (.next hx (.here _ _))
    | crash w' => exact h w' (.crash hx)
    | hang => trivial
  · rintro ⟨h0, h1⟩ w' hv
    rcases Prog.visits_op_ret.mp hv with rfl | ⟨x, hx⟩ | hx
    · exact h0
    · rw [hx] at h1; exact h1
    · rw [hx] at h1; exact h1

/--
A sequence: the first part, then the second part in every world the first part returns in.
The second part is only owed from worlds that the meaning of the first part returns in.
-/
theorem always_bind {m : M α} {f : α → M β} {V : World → Prop} {w : World} :
    (m >>= f).Always V w ↔
      m.Always V w ∧ ∀ a w₁, m.result w = .ok a w₁ → (f a).Always V w₁ := by
  constructor
  · intro h
    refine ⟨fun w' ⟨n, hv⟩ => h w' ⟨n, ?_⟩, fun a w₁ hr w' ⟨n, hv⟩ => ?_⟩
    · rw [tree_bind]; exact Prog.visits_bind.mpr (.inl hv)
    · obtain ⟨n₀, hn₀⟩ :=
        exists_run_eq_result (m := m) (w := w) (by rw [hr]; exact fun h => nomatch h)
      rw [hr] at hn₀
      have h1 : (m.tree (max n₀ n)).run w = .ok a w₁ := by
        have := run_stable m w (Nat.le_max_left n₀ n) (by rw [hn₀]; exact fun h => nomatch h)
        exact this.trans hn₀
      have h2 : ((f a).tree (max n₀ n)).Visits w₁ w' :=
        Prog.Visits.of_le ((f a).mono_le (Nat.le_max_right n₀ n)) hv
      refine h w' ⟨max n₀ n, ?_⟩
      rw [tree_bind]
      exact Prog.visits_bind.mpr (.inr ⟨a, w₁, h1, h2⟩)
  · rintro ⟨hm, hf⟩ w' ⟨n, hv⟩
    rw [tree_bind] at hv
    rcases Prog.visits_bind.mp hv with h1 | ⟨a, w₁, hr, h2⟩
    · exact hm w' ⟨n, h1⟩
    · have hres : m.result w = .ok a w₁ := by
        have hnd : m.run n w ≠ .div := by
          show (m.tree n).run w ≠ .div
          rw [hr]; exact fun h => nomatch h
        rw [result_eq_run m w n hnd]; exact hr
      exact hf a w₁ hres w' ⟨n, h2⟩

/-- `always_bind` with the worlds the first part returns in taken from a `wp` fact about it. -/
theorem always_bind_of_wp {m : M α} {f : α → M β} {V : World → Prop} {w : World} {Q : Post α}
    (hm : m.Always V w) (hw : wp m Q w) (hf : ∀ a w₁, Q.ok a w₁ → (f a).Always V w₁) :
    (m >>= f).Always V w :=
  always_bind.mpr ⟨hm, fun a w₁ hr => hf a w₁ (wp_ok_of_result hw hr)⟩

theorem always_ite {c : Prop} [Decidable c] {t e : M α} {V : World → Prop} {w : World} :
    (if c then t else e).Always V w ↔ (c → t.Always V w) ∧ (¬c → e.Always V w) := by
  by_cases h : c <;> simp [h]

theorem always_dite {c : Prop} [Decidable c] {t : c → M α} {e : ¬c → M α} {V : World → Prop}
    {w : World} :
    (dite c t e).Always V w ↔ (∀ h : c, (t h).Always V w) ∧ (∀ h : ¬c, (e h).Always V w) := by
  by_cases h : c <;> simp [h]

/-- Two computations whose unfoldings alternate in the order pass through the same worlds. -/
theorem visits_iff_of_le (a b : M α) (h₁ : ∀ n, (a.tree n).le (b.tree n))
    (h₂ : ∀ n, (b.tree n).le (a.tree (n + 1))) (w w' : World) : a.Visits w w' ↔ b.Visits w w' :=
  ⟨fun ⟨n, h⟩ => ⟨n, Prog.Visits.of_le (h₁ n) h⟩, fun ⟨n, h⟩ => ⟨n + 1, Prog.Visits.of_le (h₂ n) h⟩⟩

/-- A fact of every world a run passes through holds of the run without its marks. -/
theorem Always.erase {m : M α} {V : World → Prop} {w : World} (h : m.Always V w) :
    m.erase.Always V w := fun w' ⟨n, hv⟩ => h w' ⟨n, Prog.visits_of_erase hv⟩

end M


/-! ## The drop of a value with parts whose first part does not panic -/

namespace Commonware.Prog

/-- The worlds of a cleanup made from `p` that does not panic from `w`, followed by `k`: those
of `p`, and those of `k` from the world `p` returns in. -/
theorem visits_toCleanup_andThen_ok {p k kp : Prog Unit} {w w' : World}
    (hv : (p.toCleanup.andThen k kp).Visits w w') (h : p.run w ≠ .panic) :
    p.Visits w w' ∨ ∃ w₁, p.run w = .ok () w₁ ∧ k.Visits w₁ w' := by
  induction p generalizing w with
  | ret a => exact .inr ⟨w, rfl, hv⟩
  | panic => exact absurd rfl h
  | ub => cases hv; exact .inl (.here _ _)
  | abort => cases hv; exact .inl (.here _ _)
  | div => cases hv; exact .inl (.here _ _)
  | op e f ih =>
    cases hv with
    | here => exact .inl (.here _ _)
    | next hx h' =>
      rw [run_op, hx] at h
      rcases ih _ h' h with h1 | ⟨w₁, h1, h2⟩
      · exact .inl (.next hx h1)
      · exact .inr ⟨w₁, by rw [run_op, hx]; exact h1, h2⟩
    | crash hx => exact .inl (.crash hx)
  | mark m p ih =>
    rcases ih hv h with h1 | ⟨w₁, h1, h2⟩
    · exact .inl (.mark h1)
    · exact .inr ⟨w₁, h1, h2⟩

end Commonware.Prog

namespace M

open Commonware

/-- Every world the drop of a value with parts passes through meets `V` when its first part does
not panic from `w` and keeps `V`, and the other parts keep it from every world the first part
returns in. -/
theorem always_dropParts_cons {c : M Unit} {cs : List (M Unit)} {V : World → Prop} {w : World}
    (hc : c.Always V w) (hp : c.result w ≠ .panic)
    (hk : ∀ w₁, c.result w = .ok () w₁ → (dropParts cs).Always V w₁) :
    (dropParts (c :: cs)).Always V w := by
  rintro w' ⟨n, hv⟩
  have hn : (c.tree n).run w ≠ .panic := by
    show c.run n w ≠ .panic
    rcases run_eq_result_or_div c w n with h' | h'
    · rw [h']; intro e; cases e
    · rw [h']; exact hp
  rcases Prog.visits_toCleanup_andThen_ok (p := c.tree n) (k := Prog.runAll (stackAt cs n))
    (kp := Prog.unwindAll (stackAt cs n)) hv hn with h1 | ⟨w₁, h1, h2⟩
  · exact hc w' ⟨n, h1⟩
  · have hr : c.result w = .ok () w₁ := by
      have hnd : c.run n w ≠ .div := by
        show (c.tree n).run w ≠ .div
        rw [h1]; intro e; cases e
      rw [result_eq_run c w n hnd]; exact h1
    exact hk w₁ hr w' ⟨n, h2⟩

end M
