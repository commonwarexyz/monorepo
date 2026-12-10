import Commonware.Runtime.WorldCrashLaws

/-!
# Crash safety of a run

```text
 run of p from w0:   w0 --draw--> w1 --issue r--> w2 --wait t--> w3 --issue r2--> w4 ...
                                                  ^                               ^
 IssuesSafe I p w0 asks for Tame and CrashSafe I here only: right after each issue

 law                      what is tame and crash safe for I
 Prog.visits_crashSafe    every world the run passes through, and the world it dies in
 Prog.run_crashSafe       the world the run returns in or dies in
 M.run_crashSafe          the same for a computation with fuel
 M.result_crashSafe       the same for the meaning of a computation
```

A crash invariant is therefore shown once per issue. Every effect but an issue keeps it,
with every background completion, every fate and every injected failure.
-/

namespace Commonware.Runtime

open Commonware

variable {α β : Type}

/-- An effect is an issue or not. -/
theorem eff_issue_or (e : Eff) : (∃ r, e = .issue r) ∨ ∀ r, e ≠ .issue r := by
  cases e <;> first | exact .inl ⟨_, rfl⟩ | exact .inr (fun _ h => nomatch h)

/-- Every world right after an issue of the run of a program is tame and crash safe for `I`. -/
def IssuesSafe (I : Disk → Prop) : Prog α → World → Prop
  | .op e k, w =>
    match w.exec e with
    | .next x w' => (∀ r, e = .issue r → Tame w' ∧ CrashSafe I w') ∧ IssuesSafe I (k x) w'
    | _ => True
  | .mark _ p, w => IssuesSafe I p w
  | _, _ => True

@[simp] theorem issuesSafe_ret (I : Disk → Prop) (a : α) (w : World) :
    IssuesSafe I (.ret a) w := by
  simp [IssuesSafe]

@[simp] theorem issuesSafe_panic (I : Disk → Prop) (w : World) :
    IssuesSafe I (.panic : Prog α) w := by
  simp [IssuesSafe]

@[simp] theorem issuesSafe_ub (I : Disk → Prop) (w : World) :
    IssuesSafe I (.ub : Prog α) w := by
  simp [IssuesSafe]

@[simp] theorem issuesSafe_abort (I : Disk → Prop) (w : World) :
    IssuesSafe I (.abort : Prog α) w := by
  simp [IssuesSafe]

@[simp] theorem issuesSafe_div (I : Disk → Prop) (w : World) :
    IssuesSafe I (.div : Prog α) w := by
  simp [IssuesSafe]

@[simp] theorem issuesSafe_mark (I : Disk → Prop) (m : Mark) (p : Prog α) (w : World) :
    IssuesSafe I (.mark m p) w = IssuesSafe I p w := by
  simp [IssuesSafe]

theorem issuesSafe_op (I : Disk → Prop) (e : Eff) (k : e.Resp → Prog α) (w : World) :
    IssuesSafe I (.op e k) w = match w.exec e with
      | .next x w' => (∀ r, e = .issue r → Tame w' ∧ CrashSafe I w') ∧ IssuesSafe I (k x) w'
      | _ => True := by
  rw [IssuesSafe]

/-- At an issue: the world it returns is tame and crash safe, and the rest of the run is safe. -/
theorem issuesSafe_issue (I : Disk → Prop) (r : Request) (k : Nat → Prog α) (w : World) :
    IssuesSafe I (.op (.issue r) k) w ↔ ∀ t w', w.exec (.issue r) = .next t w' →
      Tame w' ∧ CrashSafe I w' ∧ IssuesSafe I (k t) w' := by
  rw [issuesSafe_op]
  constructor
  · intro h t w' hx
    rw [hx] at h
    exact ⟨(h.1 r rfl).1, (h.1 r rfl).2, h.2⟩
  · intro h
    cases hx : w.exec (.issue r) with
    | next t w' => exact ⟨fun _ _ => ⟨(h t w' hx).1, (h t w' hx).2.1⟩, (h t w' hx).2.2⟩
    | crash w' => trivial
    | hang => trivial

/-- At any effect but an issue: the rest of the run is safe. -/
theorem issuesSafe_op_of_not_issue (I : Disk → Prop) {e : Eff} (he : ∀ r, e ≠ .issue r)
    (k : e.Resp → Prog α) (w : World) :
    IssuesSafe I (.op e k) w ↔ ∀ x w', w.exec e = .next x w' → IssuesSafe I (k x) w' := by
  rw [issuesSafe_op]
  constructor
  · intro h x w' hx
    rw [hx] at h
    exact h.2
  · intro h
    cases hx : w.exec e with
    | next x w' => exact ⟨fun r hr => absurd hr (he r), h x w' hx⟩
    | crash w' => trivial
    | hang => trivial

/-- A sequence is safe when its first part is and the second is in every world the first left. -/
theorem issuesSafe_bind (I : Disk → Prop) (p : Prog α) (f : α → Prog β) (w : World) :
    IssuesSafe I (p.bind f) w ↔
      IssuesSafe I p w ∧ ∀ a w', p.run w = .ok a w' → IssuesSafe I (f a) w' := by
  induction p generalizing w with
  | ret a =>
    simp only [Prog.bind_ret, issuesSafe_ret, Prog.run_ret, Outcome.ok.injEq, true_and]
    exact ⟨fun h a' w' heq => heq.1 ▸ heq.2 ▸ h, fun h => h a w ⟨rfl, rfl⟩⟩
  | panic => simp
  | ub => simp
  | abort => simp
  | div => simp
  | op e k ih =>
    rw [Prog.bind_op, issuesSafe_op, issuesSafe_op, Prog.run_op]
    cases w.exec e with
    | next x w₁ =>
      simp only [ih x w₁]
      exact ⟨fun h => ⟨⟨h.1, h.2.1⟩, h.2.2⟩, fun h => ⟨h.1.1, h.1.2, h.2⟩⟩
    | crash w₁ => simp
    | hang => simp
  | mark m p ih => simp only [Prog.bind_mark, issuesSafe_mark, Prog.run_mark]; exact ih w

/-- With nothing pending the background part of an issue does nothing. -/
theorem beforeIssue_of_pending_nil {w : World} (hp : w.pending = []) : beforeIssue w = w := by
  unfold beforeIssue
  rw [hp]
  rfl

/--
An issue with nothing pending, as in code that awaits each request at once. The crash invariant
is owed for the crash states of the one request in flight only.
-/
theorem issuesSafe_issue_of_pending_nil {I : Disk → Prop} {r : Request} {k : Nat → Prog α}
    {w : World} (ht : Tame w) (hp : w.pending = []) (hi : Issuable w r)
    (hs : ∀ d, w.disk.crashStates [(r, w.disk.mark r)] d → I d)
    (hk : ∀ w', w.exec (.issue r) = .next w.next w' → IssuesSafe I (k w.next) w')
    (hr : r.instant = false := by rfl) :
    IssuesSafe I (.op (.issue r) k) w := by
  refine (issuesSafe_issue I r k w).mpr fun t w' hx => ?_
  have hb := beforeIssue_of_pending_nil hp
  have ht' : t = w.next := hb ▸ (exec_issue_inv hx hr).1
  subst ht'
  exact ⟨ht.exec_issue (hb.symm ▸ hi) hx,
    fun d hc => hs d ((crashStates_issue_of_pending_nil hp hx d hr).mp hc), hk w' hx⟩

end Commonware.Runtime

namespace Commonware

open Commonware.Runtime

variable {α : Type}

/--
The worlds a run of a program passes through: the start, the world after each effect that
returned, and the world at the cut when the process died.
-/
inductive Prog.Visits : Prog α → World → World → Prop where
  | here (p : Prog α) (w : World) : Visits p w w
  | next {e : Eff} {k : e.Resp → Prog α} {w w' w₂ : World} {x : e.Resp}
      (hx : w.exec e = .next x w') (h : Visits (k x) w' w₂) : Visits (.op e k) w w₂
  | crash {e : Eff} {k : e.Resp → Prog α} {w w' : World} (hx : w.exec e = .crash w') :
      Visits (.op e k) w w'
  | mark {m : Mark} {p : Prog α} {w w₂ : World} (h : Visits p w w₂) : Visits (.mark m p) w w₂

/-- A run passes through the world it returns in. -/
theorem Prog.visits_of_run_ok {p : Prog α} {w w' : World} {a : α} (h : p.run w = .ok a w') :
    p.Visits w w' := by
  induction p generalizing w with
  | ret b =>
    simp only [Prog.run_ret, Outcome.ok.injEq] at h
    exact h.2 ▸ .here _ w
  | panic => simp at h
  | ub => simp at h
  | abort => simp at h
  | div => simp at h
  | op e k ih =>
    rw [Prog.run_op] at h
    cases hx : w.exec e with
    | next x w₁ => rw [hx] at h; exact .next hx (ih x h)
    | crash w₁ => rw [hx] at h; simp at h
    | hang => rw [hx] at h; simp at h
  | mark m p ih => rw [Prog.run_mark] at h; exact .mark (ih h)

/-- A run passes through the world it dies in. -/
theorem Prog.visits_of_run_crash {p : Prog α} {w w' : World} (h : p.run w = .crash w') :
    p.Visits w w' := by
  induction p generalizing w with
  | ret b => simp at h
  | panic => simp at h
  | ub => simp at h
  | abort =>
    simp only [Prog.run_abort, Outcome.crash.injEq] at h
    exact h ▸ .here _ w
  | div => simp at h
  | op e k ih =>
    rw [Prog.run_op] at h
    cases hx : w.exec e with
    | next x w₁ => rw [hx] at h; exact .next hx (ih x h)
    | crash w₁ =>
      rw [hx] at h
      simp only [Outcome.crash.injEq] at h
      exact h ▸ .crash hx
    | hang => rw [hx] at h; simp at h
  | mark m p ih => rw [Prog.run_mark] at h; exact .mark (ih h)

/--
Every world a run passes through is tame and crash safe for `I` when the start is and every
world right after an issue is.
-/
theorem Prog.visits_crashSafe {I : Disk → Prop} {p : Prog α} {w w₂ : World} (ht : Tame w)
    (hs : CrashSafe I w) (hi : IssuesSafe I p w) (hv : p.Visits w w₂) :
    Tame w₂ ∧ CrashSafe I w₂ := by
  induction hv with
  | here p w => exact ⟨ht, hs⟩
  | @next e k w w' w₂ x hx _ ih =>
    rw [issuesSafe_op, hx] at hi
    rcases eff_issue_or e with ⟨r, rfl⟩ | he
    · exact ih (hi.1 r rfl).1 (hi.1 r rfl).2 hi.2
    · exact ih (ht.exec_next he hx) (hs.exec_next ht he hx) hi.2
  | @crash e k w w' hx =>
    rcases eff_issue_or e with ⟨r, rfl⟩ | he
    · exact absurd hx (exec_issue_ne_crash w w' r)
    · exact ⟨ht.exec_crash he hx, hs.exec_crash ht he hx⟩
  | mark _ ih => rw [issuesSafe_mark] at hi; exact ih ht hs hi

/--
The world a run returns in and the world it dies in are tame and crash safe for `I` when the
start is and every world right after an issue is.
-/
theorem Prog.run_crashSafe {I : Disk → Prop} (p : Prog α) (w : World) (ht : Tame w)
    (hs : CrashSafe I w) (hi : IssuesSafe I p w) :
    match p.run w with
    | .ok _ w' => Tame w' ∧ CrashSafe I w'
    | .crash w' => Tame w' ∧ CrashSafe I w'
    | _ => True := by
  cases h : p.run w with
  | ok a w' => exact Prog.visits_crashSafe ht hs hi (Prog.visits_of_run_ok h)
  | crash w' => exact Prog.visits_crashSafe ht hs hi (Prog.visits_of_run_crash h)
  | panic => trivial
  | ub => trivial
  | div => trivial

end Commonware

namespace M

open Commonware Commonware.Runtime

variable {α : Type}

/-- `Prog.run_crashSafe` for a computation run with fuel. -/
theorem run_crashSafe {I : Disk → Prop} (m : M α) (fuel : Nat) (w : World) (ht : Tame w)
    (hs : CrashSafe I w) (hi : IssuesSafe I (m.tree fuel) w) :
    match m.run fuel w with
    | .ok _ w' => Tame w' ∧ CrashSafe I w'
    | .crash w' => Tame w' ∧ CrashSafe I w'
    | _ => True :=
  Prog.run_crashSafe (m.tree fuel) w ht hs hi

/-- `Prog.run_crashSafe` for the meaning of a computation. -/
theorem result_crashSafe {I : Disk → Prop} (m : M α) (w : World) (ht : Tame w)
    (hs : CrashSafe I w) (hi : ∀ fuel, IssuesSafe I (m.tree fuel) w) :
    match m.result w with
    | .ok _ w' => Tame w' ∧ CrashSafe I w'
    | .crash w' => Tame w' ∧ CrashSafe I w'
    | _ => True := by
  by_cases h : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := h
    rw [result_eq_run m w n hn]
    exact run_crashSafe m n w ht hs (hi n)
  · rw [result_eq_div m w fun n => Classical.byContradiction fun hne => h ⟨n, hne⟩]
    trivial

end M
