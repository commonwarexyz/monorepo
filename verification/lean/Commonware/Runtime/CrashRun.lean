import Commonware.Runtime.VisitedLoop

/-!
# Crash safety of every world a run passes through

```text
 SafeAt I w              Tame w and CrashSafe I w: every disk a crash at w can leave has I
 m.Always (SafeAt I) w   SafeAt I in every world the run of m from w passes through,
                         for every fuel: the crash statement that is closed under prefixes
 wpv (SafeAt I) m Q w    the same together with wp m Q w

 always_safeAt_iff       m.Always (SafeAt I) w  <->  SafeAt I w  and  m.IssuesSafe I w
```

So an existing `wp` proof owes exactly two things more: `SafeAt I` at the start, and `SafeAt I`
in the world right after each issue (`M.IssuesSafe`). Nothing is owed at a draw, emit, wait,
poll, cell operation or yield: they only remove crash states (`always_safeAt_op`). Nothing is owed
at the issue of a read, sync, scan or close: such a request leaves nothing when a crash
interrupts it (`SafeAt.exec_issue_leavesNothing`). A computation that issues nothing owes
`SafeAt I` at the start only (`M.NoIssue.always`).

A postcondition with `div := True` or `panic := True` hides none of these worlds.
-/

namespace Commonware.Runtime

open Commonware

variable {α β : Type} {I : Disk → Prop} {w w' : World}

/-- The world is tame and every disk a crash at it can leave satisfies `I`. -/
def SafeAt (I : Disk → Prop) (w : World) : Prop := Tame w ∧ CrashSafe I w

theorem SafeAt.tame (h : SafeAt I w) : Tame w := h.1
theorem SafeAt.crashSafe (h : SafeAt I w) : CrashSafe I w := h.2

/-- `SafeAt` depends on the disk and the pending requests only. -/
theorem SafeAt.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending) (h : SafeAt I w) :
    SafeAt I w' :=
  ⟨h.1.congr hd hp, fun d hc => h.2 d ((crashStates_congr hd hp d).mp hc)⟩

/-- Consequence for the crash invariant. -/
theorem SafeAt.mono {I' : Disk → Prop} (h : SafeAt I w) (hI : ∀ d, I d → I' d) : SafeAt I' w :=
  ⟨h.1, fun d hc => hI d (h.2 d hc)⟩

/-- A draw, emit, wait, poll, cell operation or yield that returns keeps `SafeAt`. -/
theorem SafeAt.exec_next {e : Eff} (h : SafeAt I w) (he : ∀ r, e ≠ .issue r) {x : e.Resp}
    (hx : w.exec e = .next x w') : SafeAt I w' :=
  ⟨h.1.exec_next he hx, h.2.exec_next h.1 he hx⟩

/-- `SafeAt` holds at the cut of a wait at which the process dies. -/
theorem SafeAt.exec_crash {e : Eff} (h : SafeAt I w) (he : ∀ r, e ≠ .issue r)
    (hx : w.exec e = .crash w') : SafeAt I w' :=
  ⟨h.1.exec_crash he hx, h.2.exec_crash h.1 he hx⟩

/-- The issue of a read, sync, scan or close keeps `SafeAt`. -/
theorem SafeAt.exec_issue_leavesNothing {r : Request} {t : Nat} (h : SafeAt I w)
    (hr : r.leavesNothing = true) (hx : w.exec (.issue r) = .next t w') : SafeAt I w' :=
  h.2.exec_issue_leavesNothing h.1 hr hx

/--
An issue while other requests are pending: the crash invariant is owed for the crash states
with the new request in flight next to the pending ones.
-/
theorem SafeAt.exec_issue {r : Request} {t : Nat} (h : SafeAt I w)
    (hi : Issuable (beforeIssue w) r)
    (hc : ∀ d, (beforeIssue w).disk.crashStates
      ((r, (beforeIssue w).disk.mark r) :: inflight (beforeIssue w)) d → I d)
    (hx : w.exec (.issue r) = .next t w') (hr : r.instant = false := by rfl) : SafeAt I w' :=
  ⟨h.1.exec_issue hi hx, fun d hcr => hc d ((crashStates_exec_issue_iff hx d hr).mp hcr)⟩

/-- An issue with nothing pending: the invariant is owed for the one request in flight. -/
theorem SafeAt.exec_issue_of_pending_nil {r : Request} {t : Nat} (h : SafeAt I w)
    (hp : w.pending = []) (hi : Issuable w r)
    (hc : ∀ d, w.disk.crashStates [(r, w.disk.mark r)] d → I d)
    (hx : w.exec (.issue r) = .next t w') (hr : r.instant = false := by rfl) : SafeAt I w' :=
  ⟨h.1.exec_issue ((beforeIssue_of_pending_nil hp).symm ▸ hi) hx,
    fun d hcr => hc d ((crashStates_issue_of_pending_nil hp hx d hr).mp hcr)⟩

/-- When every visited world is safe, so is the world right after each issue. -/
theorem issuesSafe_of_visits {p : Prog α} {w : World}
    (h : ∀ w', p.Visits w w' → SafeAt I w') : IssuesSafe I p w := by
  induction p generalizing w with
  | ret a => exact issuesSafe_ret I a w
  | panic => exact issuesSafe_panic I w
  | ub => exact issuesSafe_ub I w
  | abort => exact issuesSafe_abort I w
  | div => exact issuesSafe_div I w
  | op e k ih =>
    rw [issuesSafe_op]
    cases hx : w.exec e with
    | next x w₁ =>
      exact ⟨fun _ _ => h w₁ (.next hx (.here _ _)), ih x fun w₂ hv => h w₂ (.next hx hv)⟩
    | crash w₁ => trivial
    | hang => trivial
  | mark m p ih => rw [issuesSafe_mark]; exact ih fun w₂ hv => h w₂ (.mark hv)

end Commonware.Runtime

namespace M

open Commonware Commonware.Runtime

variable {α β : Type} {I : Disk → Prop} {w : World}

/-- Right after every issue of a run of `m` from `w`, with any fuel, the world is `SafeAt I`. -/
def IssuesSafe (m : M α) (I : Disk → Prop) (w : World) : Prop :=
  ∀ n, Runtime.IssuesSafe I (m.tree n) w

/--
The exact debt of prefix-closed crash safety: the start is safe, and the world right after
each issue is. Every other step keeps `SafeAt`.
-/
theorem always_safeAt_iff {m : M α} :
    m.Always (SafeAt I) w ↔ SafeAt I w ∧ m.IssuesSafe I w := by
  constructor
  · intro h
    exact ⟨h.start, fun n => issuesSafe_of_visits fun w' hv => h w' ⟨n, hv⟩⟩
  · rintro ⟨hs, hi⟩ w' ⟨n, hv⟩
    exact Prog.visits_crashSafe hs.1 hs.2 (hi n) hv

/-- The meaning of one effect returns exactly when the effect does. -/
theorem result_op_ok {e : Eff} {x : e.Resp} {w w' : World} :
    (lift (.op e .ret) : M e.Resp).result w = .ok x w' ↔ w.exec e = .next x w' := by
  rw [result_lift, Prog.run_op]
  cases hx : w.exec e with
  | next y w₁ =>
    simp only [Prog.run_ret, Outcome.ok.injEq, Exec.next.injEq]
  | crash w₁ => exact ⟨(fun h => nomatch h), (fun h => nomatch h)⟩
  | hang => exact ⟨(fun h => nomatch h), (fun h => nomatch h)⟩

/-- A draw, emit, wait, poll, cell operation or yield owes nothing but a safe start. -/
theorem always_safeAt_op {e : Eff} (he : ∀ r, e ≠ .issue r) (hs : SafeAt I w) :
    (lift (.op e .ret) : M e.Resp).Always (SafeAt I) w := by
  rw [always_op]
  refine ⟨hs, ?_⟩
  cases hx : w.exec e with
  | next x w' => exact hs.exec_next he hx
  | crash w' => exact hs.exec_crash he hx
  | hang => trivial

theorem always_safeAt_wait (t : Nat) (hs : SafeAt I w) : (M.wait t).Always (SafeAt I) w :=
  always_safeAt_op (fun _ h => nomatch h) hs
theorem always_safeAt_poll (t : Nat) (hs : SafeAt I w) : (M.poll t).Always (SafeAt I) w :=
  always_safeAt_op (fun _ h => nomatch h) hs
theorem always_safeAt_draw (hs : SafeAt I w) : M.draw.Always (SafeAt I) w :=
  always_safeAt_op (fun _ h => nomatch h) hs
theorem always_safeAt_emit (ev : Event) (hs : SafeAt I w) : (M.emit ev).Always (SafeAt I) w :=
  always_safeAt_op (fun _ h => nomatch h) hs
theorem always_safeAt_cell (op : CellOp) (hs : SafeAt I w) : (M.cell op).Always (SafeAt I) w :=
  always_safeAt_op (fun _ h => nomatch h) hs

/-- An issue: a safe start, and the world the issue returns is safe. -/
theorem always_safeAt_issue {r : Request} :
    (M.issue r).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue r) = .next t w' → SafeAt I w' := by
  show (lift (.op (.issue r) .ret) : M Nat).Always _ w ↔ _
  rw [always_op]
  constructor
  · rintro ⟨hs, h⟩
    refine ⟨hs, fun t w' hx => ?_⟩
    rw [hx] at h; exact h
  · rintro ⟨hs, h⟩
    refine ⟨hs, ?_⟩
    cases hx : w.exec (.issue r) with
    | next t w' => exact h t w' hx
    | crash w' => exact absurd hx (exec_issue_ne_crash w w' r)
    | hang => trivial

end M

namespace Commonware

open Commonware.Runtime

variable {α : Type} {I : Disk → Prop} {w : World}

/--
Transfer. A `wp` fact becomes a statement about every visited world when the start is safe
and the world right after each issue is. Both directions hold.
-/
theorem wpv_safeAt_iff {m : M α} {Q : Post α} :
    wpv (SafeAt I) m Q w ↔ wp m Q w ∧ SafeAt I w ∧ m.IssuesSafe I w := by
  unfold wpv
  rw [M.always_safeAt_iff]

/-- One effect that is not an issue: the `wp` rule and a safe start. -/
theorem wpv_safeAt_op {e : Eff} (he : ∀ r, e ≠ .issue r) (Q : Post e.Resp) :
    wpv (SafeAt I) (M.lift (.op e .ret)) Q w ↔ SafeAt I w ∧ wp (M.lift (.op e .ret)) Q w :=
  ⟨fun h => ⟨h.start, h.1⟩, fun h => ⟨h.2, M.always_safeAt_op he h.1⟩⟩

end Commonware
