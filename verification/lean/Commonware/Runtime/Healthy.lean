import Commonware.Runtime.TapeLocal
import Commonware.Runtime.VisitedWp

/-!
# Healthy runs: no storage request fails, nothing waits forever

The oracle answers every choice the code does not make itself (`Core/Exec.lean`). Some of
those choices are failures of the machine the code runs on. A healthy machine makes none:

```text
 choice of the oracle                     answer               on a healthy machine
 the fate of a completion in a            f = c + 1: injected  f = 0
   background pass (issue, wait, poll)    failure c
 the answer of a wait                     1: death             0: the request completes
                                          c + 2: failure c     without injected failure
 a yield, a sleep                         1: death             not 1
 the wake of a sleeping task              2: never             not 2
 a background pass at a poll of a         the request stays    only finitely many polls of
   request in flight                      in flight (a miss)   the run miss
```

`M.Healthy m w`: every unfolding of the run of `m` from `w` meets the right column. It
constrains only answers of the oracle, never a reply: an invalid request still replies its
error on a healthy machine, an open that the model answers with `injected 0` without a fate (an
empty version range, an open beside a request in flight on its blob) is no injected failure,
and a poll of a ticket that was never issued, or of one that already completed, is no miss.
Every other choice stays free: which pending request completes when, the length a crash keeps,
the version of a new blob, the order of a read beside a write, every `M.draw` of the code.
`World.execOk_wait_single` checks the encoding against `World.exec` on the common case.

A sleep is woken because the extractor refuses a `Pending` that is not the `Pending` of an
inner poll (README, Async): every sleep follows a poll that found a request in flight or a
yield, and on a healthy machine that request completes and wakes the task.

```text
 wph m Q w   =   M.Healthy m w -> wp m Q w        Q holds on every healthy run
```

`wph_bind` composes it like `wp`. `World.Zeros`: a tape of zeros from the current position is
healthy for every run whose polls miss finitely often (`M.healthy_of_zeros`): no failure, no
death, every sleep woken, nothing completes before its wait.
-/

namespace World

open Commonware Commonware.Runtime

/-- The background pass of `allow` with budget `n` from `w` completes every request it picks
without an injected failure. It reads the answers that `background` reads (`background_succ`):
`k` at `w.pos` (0 stops), then the fate at `w.pos + 1`. -/
def BgOk (allow : Pending → Bool) : Nat → World → Prop
  | 0, _ => True
  | n + 1, w =>
    (w.eligible allow).isEmpty = false → w.tape w.pos ≠ 0 →
      w.tape (w.pos + 1) = 0 ∧
        BgOk allow n (({ w with pos := w.pos + 1 + 1 } : World).completeAt
          ((w.eligible allow).getD ((w.tape w.pos - 1) % (w.eligible allow).length) 0) none)

/-- `completeTicket` of ticket `t` from `w` first completes in a background pass the requests
that the request of `t` waits for: each without an injected failure. -/
def TicketOk (w : World) (t : Nat) : Prop :=
  match w.pending.find? (·.ticket == t) with
  | none => True
  | some p => BgOk (fun q => q.ticket != t && w.disk.drains p.req q.req) w.pending.length w

/-- Effect `e` from `w` injects no failure into a request, the process does not die at it,
and a sleep is woken (`World.exec`). -/
def ExecOk (w : World) : Eff → Prop
  | .issue _ => BgOk (fun _ => true) w.pending.length w
  | .wait t =>
    BgOk (fun p => p.ticket != t) w.pending.length w ∧
      (w.background (fun p => p.ticket != t) w.pending.length).draw.1 = 0 ∧
      TicketOk (w.background (fun p => p.ticket != t) w.pending.length).draw.2 t
  | .poll _ => BgOk (fun _ => true) w.pending.length w
  | .yield => w.draw.1 ≠ 1
  | .task .sleep => w.draw.1 ≠ 1 ∧ w.draw.1 ≠ 2
  | _ => True

/-- One when effect `e` from `w` polls a request in flight that stays in flight. -/
def missOf (w : World) : Eff → Nat
  | .poll t =>
    if (w.pending.any (·.ticket == t) &&
        ((w.background (fun _ => true) w.pending.length).reply? t).isNone) = true then 1 else 0
  | _ => 0

theorem missOf_le_one (w : World) (e : Eff) : w.missOf e ≤ 1 := by
  cases e <;> simp only [missOf] <;> first | omega | split <;> omega

/-- A background pass with nothing eligible reads no answer and changes nothing. -/
theorem background_eq_of_eligible_nil {allow : Pending → Bool} {w : World}
    (h : w.eligible allow = []) (n : Nat) : w.background allow n = w := by
  cases n with
  | zero => rfl
  | succ n => unfold background; simp [h]

theorem bgOk_of_eligible_nil {allow : Pending → Bool} {w : World} (h : w.eligible allow = []) :
    ∀ n, BgOk allow n w
  | 0 => trivial
  | _ + 1 => fun hne => by simp [h] at hne

/-- A wait on the only request in flight is healthy exactly when the oracle answers 0, the
answer with which `World.exec` completes the request without an injected failure and the
process does not die there (1 is a death, `c + 2` the failure `c`). -/
theorem execOk_wait_single {w : World} {t m : Nat} {r : Request}
    (hp : w.pending = [⟨t, r, m⟩]) : w.ExecOk (.wait t) ↔ w.tape w.pos = 0 := by
  have he : ∀ (v : World) (sel : Pending → Bool), v.pending = [⟨t, r, m⟩] →
      sel ⟨t, r, m⟩ = false → v.eligible sel = [] := fun v sel hv hs => by
    unfold eligible
    rw [hv]
    simp [hs]
  have hb : w.background (fun p => p.ticket != t) w.pending.length = w :=
    background_eq_of_eligible_nil (he w _ hp (by simp)) _
  simp only [ExecOk, hb]
  constructor
  · exact fun h => h.2.1
  · intro h0
    refine ⟨bgOk_of_eligible_nil (he w _ hp (by simp)) _, h0, ?_⟩
    have hp2 : w.draw.2.pending = [⟨t, r, m⟩] := hp
    unfold TicketOk
    rw [hp2]
    simp only [List.find?_cons, beq_self_eq_true]
    exact bgOk_of_eligible_nil (he _ _ hp2 (by simp)) _

end World

namespace Commonware.Prog

open Commonware.Runtime

variable {α β : Type}

/-- Every effect of the run of `p` from `w` is healthy (`World.ExecOk`). -/
def StepsOk : Prog α → World → Prop
  | .op e k, w => w.ExecOk e ∧
      match w.exec e with
      | .next r w' => (k r).StepsOk w'
      | _ => True
  | .mark _ p, w => p.StepsOk w
  | _, _ => True

/-- The polls of the run of `p` from `w` that find their request still in flight. -/
def misses : Prog α → World → Nat
  | .op e k, w => w.missOf e +
      match w.exec e with
      | .next r w' => (k r).misses w'
      | _ => 0
  | .mark _ p, w => p.misses w
  | _, _ => 0

theorem stepsOk_bind (p : Prog α) (f : α → Prog β) (w : World) :
    (p.bind f).StepsOk w ↔ p.StepsOk w ∧ ∀ a w', p.run w = .ok a w' → (f a).StepsOk w' := by
  induction p generalizing w with
  | ret a => simp [bind, StepsOk, run]
  | panic => simp [bind, StepsOk, run]
  | ub => simp [bind, StepsOk, run]
  | abort => simp [bind, StepsOk, run]
  | div => simp [bind, StepsOk, run]
  | op e k ih =>
    simp only [bind, StepsOk, run_op]
    cases w.exec e with
    | next r w' => simp only [ih]; exact and_assoc.symm
    | crash w' => simp
    | hang => simp
  | mark m p ih => simp only [bind, StepsOk, run_mark]; exact ih w

theorem misses_bind (p : Prog α) (f : α → Prog β) (w : World) :
    (p.bind f).misses w = p.misses w + match p.run w with
      | .ok a w' => (f a).misses w'
      | _ => 0 := by
  induction p generalizing w with
  | ret a => simp [bind, misses, run]
  | panic => simp [bind, misses, run]
  | ub => simp [bind, misses, run]
  | abort => simp [bind, misses, run]
  | div => simp [bind, misses, run]
  | op e k ih =>
    simp only [bind, misses, run_op]
    cases w.exec e with
    | next r w' => simp only [ih]; omega
    | crash w' => simp
    | hang => simp
  | mark m p ih => simp only [bind, misses, run_mark]; exact ih w

/-- A less unfolded program is healthy where the more unfolded one is. -/
theorem StepsOk.of_le {p q : Prog α} (h : p.le q) {w : World} (hq : q.StepsOk w) :
    p.StepsOk w := by
  induction h generalizing w with
  | div => trivial
  | ret => trivial
  | panic => trivial
  | ub => trivial
  | abort => trivial
  | op e k k' _ ih =>
    simp only [StepsOk] at hq ⊢
    refine ⟨hq.1, ?_⟩
    have h2 := hq.2
    cases hx : w.exec e with
    | next r w' => rw [hx] at h2; exact ih r h2
    | crash w' => trivial
    | hang => trivial
  | mark p p' _ _ ih => exact ih hq

theorem misses_le_of_le {p q : Prog α} (h : p.le q) (w : World) : p.misses w ≤ q.misses w := by
  induction h generalizing w with
  | div => exact Nat.zero_le _
  | ret => exact Nat.le_refl _
  | panic => exact Nat.le_refl _
  | ub => exact Nat.le_refl _
  | abort => exact Nat.le_refl _
  | op e k k' _ ih =>
    simp only [misses]
    cases hx : w.exec e with
    | next r w' => exact Nat.add_le_add_left (ih r w') _
    | crash w' => exact Nat.le_refl _
    | hang => exact Nat.le_refl _
  | mark p p' _ _ ih => exact ih w

end Commonware.Prog

namespace M

open Commonware Commonware.Runtime

variable {α β : Type}

/-- The run of `m` from `w` is healthy: in every unfolding no request gets an injected
failure, the process does not die, every sleep is woken, and a bound `B` caps the polls that
find their request still in flight. -/
def Healthy (m : M α) (w : World) : Prop :=
  (∀ n, (m.tree n).StepsOk w) ∧ ∃ B, ∀ n, (m.tree n).misses w ≤ B

theorem Healthy.left {m : M α} {f : α → M β} {w : World} (h : (m >>= f).Healthy w) :
    m.Healthy w := by
  obtain ⟨hs, B, hb⟩ := h
  refine ⟨fun n => ((Prog.stepsOk_bind _ _ w).mp (hs n)).1, B, fun n => ?_⟩
  have := hb n
  rw [tree_bind, Prog.misses_bind] at this
  omega

theorem Healthy.right {m : M α} {f : α → M β} {w w' : World} {a : α}
    (h : (m >>= f).Healthy w) (hr : m.result w = .ok a w') : (f a).Healthy w' := by
  obtain ⟨hs, B, hb⟩ := h
  obtain ⟨n₀, hn₀⟩ := exists_run_eq_result (m := m) (w := w) (by rw [hr]; exact fun h => nomatch h)
  rw [hr] at hn₀
  have hrun : ∀ n, n₀ ≤ n → (m.tree n).run w = .ok a w' := fun n hn => by
    have := run_stable m w hn (by rw [hn₀]; exact fun h => nomatch h)
    exact this.trans hn₀
  have hstep : ∀ n, n₀ ≤ n → ((f a).tree n).StepsOk w' := fun n hn =>
    ((Prog.stepsOk_bind _ _ w).mp (hs n)).2 a w' (hrun n hn)
  have hmiss : ∀ n, n₀ ≤ n → ((f a).tree n).misses w' ≤ B := fun n hn => by
    have := hb n
    rw [tree_bind, Prog.misses_bind, show (m.tree n).run w = _ from hrun n hn] at this
    simp only at this
    omega
  refine ⟨fun n => ?_, B, fun n => ?_⟩
  · rcases Nat.le_total n₀ n with h | h
    · exact hstep n h
    · exact Prog.StepsOk.of_le ((f a).mono_le h) (hstep n₀ (Nat.le_refl _))
  · rcases Nat.le_total n₀ n with h | h
    · exact hmiss n h
    · exact Nat.le_trans (Prog.misses_le_of_le ((f a).mono_le h) w') (hmiss n₀ (Nat.le_refl _))

@[simp] theorem healthy_pure (a : α) (w : World) : (pure a : M α).Healthy w :=
  ⟨fun _ => trivial, 0, fun _ => Nat.le_refl _⟩

/-- A run that never returns and runs no effect is healthy: nothing failed. -/
@[simp] theorem healthy_div (w : World) : (M.div : M α).Healthy w :=
  ⟨fun _ => trivial, 0, fun _ => Nat.le_refl _⟩

/-- An abort runs no effect: the run is healthy. -/
@[simp] theorem healthy_abort (w : World) : (M.abort : M α).Healthy w :=
  ⟨fun _ => trivial, 0, fun _ => Nat.le_refl _⟩

/-- A panic runs no effect: the run is healthy. -/
@[simp] theorem healthy_panic (w : World) : (M.panic : M α).Healthy w :=
  ⟨fun _ => trivial, 0, fun _ => Nat.le_refl _⟩

/-- One effect is healthy exactly when `World.ExecOk` holds of it. -/
theorem healthy_op (e : Eff) (w : World) :
    (M.lift (.op e .ret)).Healthy w ↔ w.ExecOk e := by
  constructor
  · rintro ⟨hs, -⟩
    have h0 := hs 0
    simp only [tree_lift, Prog.StepsOk] at h0
    exact h0.1
  · intro h
    refine ⟨fun _ => ?_, 1, fun _ => ?_⟩
    · simp only [tree_lift, Prog.StepsOk]
      refine ⟨h, ?_⟩
      split <;> trivial
    · simp only [tree_lift, Prog.misses]
      have := w.missOf_le_one e
      split <;> simp <;> omega

/-- An effect that starts a healthy run is healthy. -/
theorem Healthy.op_bind {e : Eff} {f : e.Resp → M α} {w : World}
    (h : (M.lift (.op e .ret) >>= f).Healthy w) : w.ExecOk e :=
  (healthy_op e w).mp h.left

end M

namespace World

open Commonware Commonware.Runtime

/-- Every answer of the oracle from the current position on is 0. -/
def Zeros (w : World) : Prop := ∀ i, w.tape (w.pos + i) = 0

theorem Zeros.at {w : World} (h : w.Zeros) {j : Nat} (hj : w.pos ≤ j) : w.tape j = 0 := by
  have := h (j - w.pos)
  rwa [Nat.add_sub_cancel' hj] at this

theorem Zeros.later {w w' : World} (h : w.Zeros) (hp : w.pos ≤ w'.pos) (ht : w'.tape = w.tape) :
    w'.Zeros := fun i => by
  rw [ht]
  exact h.at (Nat.le_trans hp (Nat.le_add_right _ _))

theorem bgOk_of_zero {allow : Pending → Bool} {w : World} (h : w.tape w.pos = 0) :
    ∀ n, BgOk allow n w
  | 0 => trivial
  | _ + 1 => fun _ hk => absurd h hk

/-- On a tape of zeros a background pass completes nothing: it reads one 0 or none. -/
theorem background_zeros {allow : Pending → Bool} {w : World} (h : w.Zeros) :
    ∀ n, (w.background allow n).Zeros
  | 0 => h
  | n + 1 => by
    rw [background_succ]
    split
    · exact h
    · simp only [h.at (Nat.le_refl _), ↓reduceIte]
      exact h.later (Nat.le_succ _) rfl

/-- On a tape of zeros every effect is healthy. -/
theorem Zeros.execOk {w : World} (h : w.Zeros) (e : Eff) : w.ExecOk e := by
  cases e with
  | issue _ => exact bgOk_of_zero (h.at (Nat.le_refl _)) _
  | wait t =>
    have hb := background_zeros (allow := fun p => p.ticket != t) h w.pending.length
    refine ⟨bgOk_of_zero (h.at (Nat.le_refl _)) _, hb.at (Nat.le_refl _), ?_⟩
    have hb2 : (w.background (fun p => p.ticket != t) w.pending.length).draw.2.Zeros :=
      hb.later (Nat.le_succ _) rfl
    unfold TicketOk
    split
    · trivial
    · exact bgOk_of_zero (hb2.at (Nat.le_refl _)) _
  | poll _ => exact bgOk_of_zero (h.at (Nat.le_refl _)) _
  | yield => show w.tape w.pos ≠ 1; rw [h.at (Nat.le_refl _)]; decide
  | task op =>
    cases op with
    | sleep =>
      show w.tape w.pos ≠ 1 ∧ w.tape w.pos ≠ 2
      rw [h.at (Nat.le_refl _)]; decide
    | panicking => trivial
  | draw => trivial
  | emit _ => trivial
  | cell _ => trivial
  | weak _ _ => trivial
  | tls _ _ => trivial

end World

namespace Commonware.Prog

/-- On a tape of zeros every step of every run is healthy. -/
theorem stepsOk_of_zeros {α : Type} (p : Prog α) {w : World} (h : w.Zeros) : p.StepsOk w := by
  induction p generalizing w with
  | op e k ih =>
    unfold StepsOk
    refine ⟨h.execOk e, ?_⟩
    cases hx : w.exec e with
    | next r w' =>
      obtain ⟨hp, ht⟩ := World.exec_next_pos_le hx
      exact ih r (h.later hp ht)
    | crash _ => trivial
    | hang => trivial
  | mark _ p ih => exact ih h
  | _ => trivial

end Commonware.Prog

namespace M

/-- A tape of zeros from the current position is healthy for a run whose polls miss finitely
often. -/
theorem healthy_of_zeros {α : Type} {m : M α} {w : World} (h : w.Zeros)
    (hb : ∃ B, ∀ n, (m.tree n).misses w ≤ B) : m.Healthy w :=
  ⟨fun _ => Commonware.Prog.stepsOk_of_zeros _ h, hb⟩

end M

namespace Commonware

variable {α β : Type}

/-- `Q` holds on every healthy run of `m` from `w`. -/
def wph (m : M α) (Q : Post α) (w : World) : Prop := m.Healthy w → wp m Q w

/-- The postcondition of `m` when `f` runs after it and must establish `Q` on its healthy
runs. -/
def Post.bindH (Q : Post β) (f : α → M β) : Post α where
  ok a w := wph (f a) Q w
  panic := Q.panic
  crash := Q.crash
  div := Q.div

theorem wph_of_wp {m : M α} {Q : Post α} {w : World} (h : wp m Q w) : wph m Q w := fun _ => h

theorem wph_pure {a : α} {Q : Post α} {w : World} (h : Q.ok a w) : wph (pure a) Q w :=
  fun _ => by rw [wp_pure]; exact h

theorem wph_mono {m : M α} {Q Q' : Post α} {w : World} (h : wph m Q w)
    (hok : ∀ a w', Q.ok a w' → Q'.ok a w') (hpanic : Q.panic → Q'.panic)
    (hcrash : ∀ w', Q.crash w' → Q'.crash w') (hdiv : Q.div → Q'.div) : wph m Q' w :=
  fun hh => wp_mono (h hh) hok hpanic hcrash hdiv

/-- Sequence: a healthy run of `m >>= f` is a healthy run of `m` followed by a healthy run of
`f` from where `m` returned. -/
theorem wph_bind {m : M α} {f : α → M β} {Q : Post β} {w : World} (h : wph m (Q.bindH f) w) :
    wph (m >>= f) Q w := fun hh => by
  rw [wp_bind]
  refine wp_mono (wp_result (h hh.left)) (fun a w' ⟨hok, hres⟩ => hok (hh.right hres)) id
    (fun _ => id) id

/-- Both postconditions. -/
def Post.both (Q Q' : Post α) : Post α where
  ok a w := Q.ok a w ∧ Q'.ok a w
  panic := Q.panic ∧ Q'.panic
  crash w := Q.crash w ∧ Q'.crash w
  div := Q.div ∧ Q'.div

/-- A `wp` fact and a `wph` fact of the same run give both postconditions on a healthy run. -/
theorem wph_and_wp {m : M α} {Q Q' : Post α} {w : World} (h : wp m Q w) (h' : wph m Q' w) :
    wph m (Q.both Q') w :=
  fun hh => by
    have h2 := h' hh
    unfold wp at h h2 ⊢
    cases hm : m.result w <;> rw [hm] at h h2 <;> first | exact h.elim | exact ⟨h, h2⟩

end Commonware
