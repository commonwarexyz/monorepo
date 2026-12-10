import Commonware.Core.WpLoop
import Commonware.Core.PollLaws
import Commonware.Core.Footprint
import Commonware.Core.UnwindLaws

/-!
# Hand-written `Future::poll` as a future

Commonware writes `Future::poll` by hand for `Handle` (handle.rs), `Abortable` (abort.rs),
`Completion` (handle.rs), and `Indexed` and `Unordered` (try_join_all.rs). The extractor
generates such a body as `poll : S -> M (Poll T x S)`: the `Context` is erased and the pinned
`&mut self` comes back as the new state. `PollFn.ofRust` makes it a `PollFn`, whose outcome is a
`PollOut`. `Future.ofPoll poll s` is the future that `.await` runs.

```text
 Rust                                  model
 executor polls after a wake           ofPoll sleeps after Pending (M.sleep), then loops
 nothing ever wakes the task           the sleep never returns: divergence
 cx.waker(), Waker::wake               not modelled: a sleep may end at any time, or never
 single poll (now_or_never, Shared)    M.pollOnce stops at the sleep and returns (none, rest)
 output after Ready                    the loop exits with it
 power fails while the task waits      the sleep after Pending is a crash point, as wait is
 UB or process::abort inside poll      the same in a single poll: ub, or a crash at that world
 poll panics after it wrote self       a model poll hands back its state (PollOut.Panicked):
                                       the await drops it, then the panic goes on. A generated
                                       poll's panic stays a panic of M (PollFn.ofRust)
```

What it over-approximates. The model may poll again at any time after a Pending, or never, so
it has every poll sequence an executor has, whatever the wakers do. Other tasks can run between
two polls because `M.sleep` is an effect and Core interleaves tasks at every effect. A single
poll via `M.pollOnce` runs one call to `poll` and stops at the sleep, returning `none` and the
remaining future. Safety and partial correctness proved for the model hold for Rust. No total
post holds across a Pending: the oracle may leave the task asleep (`wp_ofPoll_pending_div`).
So `wp_ofPoll` requires the postcondition to accept divergence, and a total statement about an
await of a poll loop needs a first poll that is `Ready` (`wp_ofPoll_unfold`).
-/

namespace Commonware

/-- The poll `PollFn.ofRust p` is the poll `p`, its outcome read as a `PollOut`. -/
theorem wp_ofRust {S T : Type} (p : S → M (core.task.poll.Poll T × S)) (s : S)
    (Q : Post (PollOut T × S)) (w : World) :
    wp (PollFn.ofRust p s) Q w = wp (p s) (Q.withOk fun r => Q.ok (PollOut.ofPoll r.1, r.2)) w := by
  simp only [PollFn.ofRust, wp_bind]
  congr 1
  simp only [Post.bind, Post.withOk, wp_pure]

/-- A poll called through `PollFn.toRust`: `Panicked` is a panic there. -/
theorem wp_toRust {S T : Type} (p : PollFn S T) (s : S) (Q : Post (core.task.poll.Poll T × S))
    (w : World) :
    wp (PollFn.toRust p s) Q w = wp (p s) (Q.withOk fun r w' => match r.1 with
      | .Ready t => Q.ok (.Ready t, r.2) w'
      | .Pending => Q.ok (.Pending, r.2) w'
      | .Panicked => Q.panic) w := by
  simp only [PollFn.toRust, wp_bind]
  congr 1
  simp only [Post.bind, Post.withOk]
  congr 1
  funext r w'
  obtain ⟨o, s'⟩ := r
  cases o <;> simp [wp_pure, wp_panic]

/--
What one poll must establish. `Ready t` drops the state the poll left, and the drop meets `Q`
with `t`. `Pending` is followed by the sleep of the loop, at which the process may die
(`Q.crash`) or the task sleep forever (`Q.div`, which the rules that use this post assume), and
otherwise keeps the invariant. `Panicked` drops the state the poll left while the panic
unwinds, and the panic goes on: a panic that leaves that drop aborts (a crash).
-/
def Post.poll {S T : Type} (Q : Post T) (Inv : S → World → Prop) (drop : S → M Unit) :
    Post (PollOut T × S) where
  ok r w := match r.1 with
    | .Ready t => wp (drop r.2) (Q.withOk fun _ => Q.ok t) w
    | .Pending => if w.draw.1 = 1 then Q.crash w.draw.2 else Inv r.2 w.draw.2
    | .Panicked => wp (M.unwindRun [drop r.2]) (Q.withOk fun _ _ => Q.panic) w
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/--
One step of awaiting `Future.ofPoll`: runs `poll s`, drops the state and returns on `Ready`,
or sleeps and loops on `Pending`: the process may die at the sleep, the task may never be
woken (`Q.div`), or it polls the new state again.
-/
theorem wp_ofPoll_unfold {S T : Type} (drop : S → M Unit) (poll : PollFn S T) (s : S)
    (Q : Post T) (w : World) :
    wp (Future.ofPoll drop poll s) Q w =
      wp (poll s) {
        ok := fun r w' => match r.1 with
          | .Ready t => wp (drop r.2) (Q.withOk fun _ => Q.ok t) w'
          | .Pending =>
            if w'.draw.1 = 1 then Q.crash w'.draw.2
            else if w'.draw.1 = 2 then Q.div
            else wp (Future.ofPoll drop poll r.2) Q w'.draw.2
          | .Panicked => wp (M.unwindRun [drop r.2]) (Q.withOk fun _ _ => Q.panic) w'
        panic := Q.panic
        crash := Q.crash
        div := Q.div } w := by
  unfold Future.ofPoll
  rw [wp_onDrop, wp_rustLoop_unfold]
  unfold ofPollStep
  rw [bind_assoc, wp_bind]
  congr 1
  cases Q
  simp only [Post.bind, Post.mk.injEq, and_true]
  funext r w'
  rcases r with ⟨p, s'⟩
  cases p with
  | Ready t => simp [wp_pure, Post.withOk, Post.bind]
  | Pending =>
    simp only [wp_bind, wp_withDrop, wp_sleep, wp_pure, wp_onDrop]
    by_cases h1 : w'.draw.1 = 1
    · simp [h1]
    · by_cases h2 : w'.draw.1 = 2 <;> simp [h1, h2]
  | Panicked => simp [wp_panic, Post.withOk, Post.bind]

/--
No total post holds across a `Pending` of a poll loop: when the poll answers `Pending` and the
oracle's next answer is 2, nothing wakes the task and the await diverges. Rust has that run for
every future whose `Pending` registered no waker that fires, and the model does not know which
ones did.
Premises: the poll of `s` from `w` ends `Pending` with state `s'` in `w'`, and `w'` answers 2.
Outcome: every post that the await meets accepts divergence.
-/
theorem wp_ofPoll_pending_div {S T : Type} {drop : S → M Unit} {poll : PollFn S T} {s s' : S}
    {w w' : World} {Q : Post T} (hp : (poll s).result w = .ok (.Pending, s') w')
    (h2 : w'.draw.1 = 2) (h : wp (Future.ofPoll drop poll s) Q w) : Q.div := by
  rw [wp_ofPoll_unfold] at h
  unfold wp at h
  rw [hp] at h
  simp only [Post.holds, h2] at h
  simpa using h

/--
A computation whose tree erases to one sleep before a return diverges in a world whose next
oracle answer is 2: the sleep is never woken. This is the shape of an await of a poll loop
whose first poll is `Pending` and whose second is `Ready`.
Premises: at some fuel the tree without its marks is that sleep and return, and `w` answers 2.
Outcome: the run from `w` diverges.
-/
theorem M.result_eq_div_of_sleep {α : Type} {m : M α} {n : Nat} {a : α}
    (h : (m.tree n).erase = .op (.task .sleep) fun _ => .ret a) {w : World}
    (h2 : w.draw.1 = 2) : m.result w = .div := by
  have hrun : ∀ p : Prog α, p.erase = .op (.task .sleep) (fun _ => .ret a) →
      p.run w = .div := by
    intro p hp
    rw [← Prog.run_erase, hp, Prog.run_op]
    simp [World.exec, h2]
  apply M.result_eq_div
  intro k
  show (m.tree k).run w = .div
  by_cases hk : n ≤ k
  · have hle := Prog.erase_le (m.mono_le hk)
    rw [h] at hle
    generalize hX : (m.tree k).erase = X at hle
    cases hle with
    | op _ _ k' hk' =>
      apply hrun
      rw [hX]
      congr
      funext r
      have hr := hk' r
      generalize hY : k' r = Y at hr
      cases hr
      rfl
  · rcases Prog.run_le (m.mono_le (Nat.le_of_not_le hk)) w with h1 | h1
    · exact h1
    · rw [h1]; exact hrun _ h

/--
Invariant rule of the poll loop, partial correctness. `Inv` holds of the state between polls.
Each poll from a state that satisfies it ends Ready with a drop that meets `Q`, or Pending in
a state that satisfies it again. Divergence (polled forever, or never woken) must be accepted.
-/
theorem wp_ofPoll {S T : Type} {drop : S → M Unit} {poll : PollFn S T} {Q : Post T}
    (Inv : S → World → Prop) (hdiv : Q.div)
    (hstep : ∀ s w, Inv s w → wp (poll s) (Q.poll Inv drop) w)
    {s : S} {w : World} (h0 : Inv s w) : wp (Future.ofPoll drop poll s) Q w := by
  unfold Future.ofPoll
  rw [wp_onDrop]
  apply wp_rustLoop Inv hdiv _ h0
  intro s w hs
  unfold ofPollStep
  rw [wp_bind]
  refine wp_mono (hstep s w hs) ?_ id (fun _ => id) id
  intro r w' hr
  rcases r with ⟨p, s'⟩
  cases p with
  | Ready t =>
    simp only [Post.poll] at hr
    simp only [Post.bind, wp_bind, wp_pure]
    exact wp_mono hr (fun _ _ h => by simpa [Post.loop, Post.withOk] using h) id (fun _ => id) id
  | Panicked =>
    simp only [Post.poll] at hr
    simp only [Post.bind, wp_bind, wp_panic]
    exact wp_mono hr (fun _ _ h => by simpa [Post.loop, Post.withOk] using h) id (fun _ => id) id
  | Pending =>
    simp only [Post.poll] at hr
    simp only [Post.bind, wp_bind, wp_withDrop, wp_sleep, wp_pure, Post.loop]
    by_cases h1 : w'.draw.1 = 1
    · simpa [h1] using hr
    · by_cases h2 : w'.draw.1 = 2
      · simpa [h1, h2] using hdiv
      · simpa [h1, h2] using hr

/--
Footprint of `Future.ofPoll`: every effect of `poll`, of `drop` (on a Ready or Panicked state,
and the cleanup a drop of the future runs), plus the sleep after a Pending one.
-/
theorem within_ofPoll {S T : Type} {A : Eff → Prop} {drop : S → M Unit} {poll : PollFn S T}
    (hs : A (.task .sleep)) (hp : ∀ s, (poll s).Within A) (hd : ∀ s, (drop s).Within A)
    (s : S) : (Future.ofPoll drop poll s).Within A := by
  apply M.within_onDrop (hd s)
  apply M.within_rustLoop _ s
  intro s'
  refine (hp s').bind fun r => ?_
  cases r.1 with
  | Ready t => exact (hd _).bind fun _ => M.within_pure _
  | Pending => exact (M.within_withDrop (hd _) (M.within_sleep hs)).bind fun _ => M.within_pure _
  | Panicked =>
    exact (M.within_unwindRun fun c hc => by
      rw [List.mem_singleton.mp hc]; exact hd _).bind fun _ => M.within_panic

/-! ## Cofinal equivalence of computations -/

/--
Two computations are cofinally equivalent when every finite unfolding of one is below some
finite unfolding of the other. Shifting loop fuel produces a cofinally equivalent computation
with the same `result`, `wp`, `both`, and `pollOnce` behavior.
-/
def M.CofinalEq {α : Type} (m₁ m₂ : M α) : Prop :=
  (∀ n, ∃ k, (m₁.tree n).le (m₂.tree k)) ∧ (∀ n, ∃ k, (m₂.tree n).le (m₁.tree k))

namespace M.CofinalEq

variable {α β : Type}

theorem refl (m : M α) : CofinalEq m m :=
  ⟨fun n => ⟨n, Prog.le_refl _⟩, fun n => ⟨n, Prog.le_refl _⟩⟩

theorem symm {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) : CofinalEq m₂ m₁ := ⟨h.2, h.1⟩

theorem trans {m₁ m₂ m₃ : M α} (h₁ : CofinalEq m₁ m₂) (h₂ : CofinalEq m₂ m₃) :
    CofinalEq m₁ m₃ :=
  ⟨fun n =>
     let ⟨k, hk⟩ := h₁.1 n
     let ⟨j, hj⟩ := h₂.1 k
     ⟨j, Prog.le_trans hk hj⟩,
   fun n =>
     let ⟨k, hk⟩ := h₂.2 n
     let ⟨j, hj⟩ := h₁.2 k
     ⟨j, Prog.le_trans hk hj⟩⟩

/-- Cofinally equivalent computations have the same outcome in every world. -/
theorem result_eq {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) (w : World) :
    m₁.result w = m₂.result w := by
  by_cases h1 : ∃ n, m₁.run n w ≠ .div
  · obtain ⟨n, hn⟩ := h1
    obtain ⟨k, hk⟩ := h.1 n
    have hrun : m₁.run n w = m₂.run k w := by
      rcases Prog.run_le hk w with hd | heq
      · exact absurd hd hn
      · exact heq
    rw [M.result_eq_run m₁ w n hn, M.result_eq_run m₂ w k (hrun ▸ hn), hrun]
  · have hdiv1 : ∀ n, m₁.run n w = .div := fun n =>
      Classical.byContradiction fun hc => h1 ⟨n, hc⟩
    rw [M.result_eq_div m₁ w hdiv1]
    symm
    apply M.result_eq_div
    intro n
    obtain ⟨k, hk⟩ := h.2 n
    rcases Prog.run_le hk w with hd | heq
    · exact hd
    · exact heq.trans (hdiv1 k)

/-- Cofinally equivalent computations satisfy the same postconditions. -/
theorem wp_iff {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) (Q : Post α) (w : World) :
    wp m₁ Q w ↔ wp m₂ Q w := by
  simp only [wp, h.result_eq w]

/-- Following the same answer path preserves cofinal equivalence. -/
theorem after {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) (path : List Prog.Answer) :
    CofinalEq (m₁.after path) (m₂.after path) :=
  ⟨fun n => let ⟨k, hk⟩ := h.1 n; ⟨k, Prog.follow_le hk path⟩,
   fun n => let ⟨k, hk⟩ := h.2 n; ⟨k, Prog.follow_le hk path⟩⟩

/-- What a poll leaves preserves cofinal equivalence. -/
theorem pollRest {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) (x : Option α × List Prog.Answer) :
    CofinalEq (m₁.pollRest x) (m₂.pollRest x) := by
  obtain ⟨o, path⟩ := x
  cases o with
  | some a => exact ⟨fun n => ⟨n, Prog.le_refl _⟩, fun n => ⟨n, Prog.le_refl _⟩⟩
  | none => exact h.after path

/-- Sequencing on the left preserves cofinal equivalence. -/
theorem bind_left {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) (f : α → M β) :
    CofinalEq (m₁ >>= f) (m₂ >>= f) :=
  ⟨fun n =>
    let ⟨k, hk⟩ := h.1 n
    ⟨max n k, Prog.bind_le (Prog.le_trans hk (m₂.mono_le (Nat.le_max_right n k)))
      fun a => (f a).mono_le (Nat.le_max_left n k)⟩,
   fun n =>
    let ⟨k, hk⟩ := h.2 n
    ⟨max n k, Prog.bind_le (Prog.le_trans hk (m₁.mono_le (Nat.le_max_right n k)))
      fun a => (f a).mono_le (Nat.le_max_left n k)⟩⟩

/-- Interleaving preserves cofinal equivalence. -/
theorem both {m₁ m₂ : M α} {q₁ q₂ : M β} (sa : α → Bool) (sb : β → Bool)
    (hm : CofinalEq m₁ m₂) (hq : CofinalEq q₁ q₂) :
    CofinalEq (M.both sa sb m₁ q₁) (M.both sa sb m₂ q₂) :=
  ⟨fun n =>
    let ⟨k₁, hk₁⟩ := hm.1 n
    let ⟨k₂, hk₂⟩ := hq.1 n
    ⟨max k₁ k₂, Prog.both_le sa sb
      (Prog.noWeak_le (Prog.le_trans hk₁ (m₂.mono_le (Nat.le_max_left k₁ k₂))))
      (Prog.noWeak_le (Prog.le_trans hk₂ (q₂.mono_le (Nat.le_max_right k₁ k₂))))⟩,
   fun n =>
    let ⟨k₁, hk₁⟩ := hm.2 n
    let ⟨k₂, hk₂⟩ := hq.2 n
    ⟨max k₁ k₂, Prog.both_le sa sb
      (Prog.noWeak_le (Prog.le_trans hk₁ (m₁.mono_le (Nat.le_max_left k₁ k₂))))
      (Prog.noWeak_le (Prog.le_trans hk₂ (q₁.mono_le (Nat.le_max_right k₁ k₂))))⟩⟩

/-- Dropping cofinally equivalent futures runs the same cleanups. -/
theorem cancel {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) : CofinalEq (M.cancel m₁) (M.cancel m₂) :=
  ⟨fun n => let ⟨k, hk⟩ := h.1 n; ⟨k, Prog.cancel_le hk .nil⟩,
   fun n => let ⟨k, hk⟩ := h.2 n; ⟨k, Prog.cancel_le hk .nil⟩⟩

/-- Polling cofinally equivalent futures returns the same output and cofinal continuations. -/
theorem pollOnce_rel {m₁ m₂ : M α} (h : CofinalEq m₁ m₂) (w : World) :
    match (M.pollOnce m₁).result w, (M.pollOnce m₂).result w with
    | .ok (o₁, r₁) w₁, .ok (o₂, r₂) w₂ =>
      o₁ = o₂ ∧ w₁ = w₂ ∧ CofinalEq r₁ r₂
    | .panic, .panic => True
    | .ub, .ub => True
    | .crash w₁, .crash w₂ => w₁ = w₂
    | .div, .div => True
    | _, _ => False := by
  have hgo : ∀ n k, (m₁.tree n).le (m₂.tree k) →
      (Prog.pollGo (m₁.tree n) []).run w = .div ∨
      (Prog.pollGo (m₁.tree n) []).run w = (Prog.pollGo (m₂.tree k) []).run w :=
    fun n k hle => Prog.run_le (Prog.pollGo_le hle []) w
  have hgo2 : ∀ n k, (m₂.tree n).le (m₁.tree k) →
      (Prog.pollGo (m₂.tree n) []).run w = .div ∨
      (Prog.pollGo (m₂.tree n) []).run w = (Prog.pollGo (m₁.tree k) []).run w :=
    fun n k hle => Prog.run_le (Prog.pollGo_le hle []) w
  by_cases h1 : ∃ n, (m₁.tree n).pollTree w ≠ .div
  · obtain ⟨n, hn⟩ := h1
    obtain ⟨k, hk⟩ := h.1 n
    have hne : (Prog.pollGo (m₁.tree n) []).run w ≠ .div := by
      rw [Prog.run_pollGo]; cases hp : (m₁.tree n).pollTree w <;> simp_all
    have heq : (Prog.pollGo (m₁.tree n) []).run w = (Prog.pollGo (m₂.tree k) []).run w :=
      (hgo n k hk).resolve_left hne
    have hnk : (m₂.tree k).pollTree w ≠ .div := by
      intro hc; rw [Prog.run_pollGo (m₂.tree k) [] w, hc] at heq; exact hne heq
    rw [M.result_pollOnce m₁ n w hn, M.result_pollOnce m₂ k w hnk]
    rw [Prog.run_pollGo, Prog.run_pollGo] at heq
    cases hp1 : (m₁.tree n).pollTree w <;> cases hp2 : (m₂.tree k).pollTree w <;>
      simp_all [List.nil_append]
    exact h.pollRest _
  · have hd1 : ∀ n, (m₁.tree n).pollTree w = .div := fun n =>
      Classical.byContradiction fun hc => h1 ⟨n, hc⟩
    have hd2 : ∀ n, (m₂.tree n).pollTree w = .div := by
      intro n
      obtain ⟨k, hk⟩ := h.2 n
      have := hgo2 n k hk
      rw [Prog.run_pollGo, Prog.run_pollGo, hd1 k] at this
      cases hp : (m₂.tree n).pollTree w <;> simp_all
    rw [M.result_pollOnce_div m₁ w hd1, M.result_pollOnce_div m₂ w hd2]
    trivial

end M.CofinalEq

/-! ## Single poll of `Future.ofPoll` -/

private theorem rustLoop_go_le_both {S R : Type} (body : S → M (S ⊕ R)) {n n' k k' : Nat}
    (hn : n ≤ n') (hk : k ≤ k') (s : S) :
    (rustLoop.go body n k s).le (rustLoop.go body n' k' s) := by
  have h1 : ∀ a b, a ≤ b → ∀ k s, (rustLoop.go body a k s).le (rustLoop.go body b k s) := by
    intro a b hab
    induction hab with
    | refl => intro _ _; exact Prog.le_refl _
    | step _ ih => intro k s; exact Prog.le_trans (ih k s) (rustLoop.go_le_fuel body _ k s)
  have h2 : ∀ a b, a ≤ b → ∀ n s, (rustLoop.go body n a s).le (rustLoop.go body n b s) := by
    intro a b hab
    induction hab with
    | refl => intro _ _; exact Prog.le_refl _
    | step _ ih => intro n s; exact Prog.le_trans (ih n s) (rustLoop.go_le_count body n _ s)
  exact Prog.le_trans (h1 n n' hn k s) (h2 k k' hk n' s)

/-- A tree below a return is that return. -/
private theorem eq_ret_of_le {α : Type} {a : α} {p : Prog α} (h : (Prog.ret a).le p) :
    p = .ret a := by
  cases h; rfl

/-- A poll that returns at some fuel returns the same way, on the same path, at every larger one. -/
private theorem pollTree_stable {α : Type} {m : M α} {n : Nat} {w w' : World} {a : α}
    (hp : (m.tree n).pollTree w = .ok (some a, .ret a) w') :
    ∀ k ≥ n, (m.tree k).pollTree w = .ok (some a, .ret a) w' ∧
      (m.tree k).pollPath w = (m.tree n).pollPath w := by
  intro k hk
  have hne : (Prog.pollGo (m.tree n) []).run w ≠ .div := by
    rw [Prog.run_pollGo, hp]; simp
  have heq : (Prog.pollGo (m.tree n) []).run w = (Prog.pollGo (m.tree k) []).run w :=
    (Prog.run_le (Prog.pollGo_le (m.mono_le hk) []) w).resolve_left hne
  rw [Prog.run_pollGo, Prog.run_pollGo, hp] at heq
  cases hpm : (m.tree k).pollTree w with
  | ok x w₂ =>
    rw [hpm] at heq
    simp only [List.nil_append, Outcome.ok.injEq, Prod.mk.injEq] at heq
    obtain ⟨⟨h1, hpath⟩, rfl⟩ := heq
    rcases x with ⟨xo, xr⟩
    simp only at h1; subst h1
    have hle := Prog.follow_le (m.mono_le hk) ((m.tree n).pollPath w)
    rw [Prog.follow_pollPath hp, hpath, Prog.follow_pollPath hpm] at hle
    have hx := eq_ret_of_le hle
    simp only at hx
    exact ⟨by rw [hx], hpath.symm⟩
  | panic => rw [hpm] at heq; simp at heq
  | ub => rw [hpm] at heq; simp at heq
  | crash _ => rw [hpm] at heq; simp at heq
  | div => rw [hpm] at heq; simp at heq

/-- The tree of `Future.ofPoll` at fuel `m + 1`, one poll unfolded. -/
private theorem ofPoll_tree {S T : Type} (drop : S → M Unit) (poll : PollFn S T) (s : S)
    (m : Nat) :
    (Future.ofPoll drop poll s).tree (m + 1) =
      .mark (.push ((drop s).tree (m + 1)).toCleanup) (.mark .here (.mark .pop
        (((poll s).tree (m + 1)).bind fun x =>
          match x.1 with
          | .Ready t => ((drop x.2).tree (m + 1)).bind fun _ => .ret t
          | .Pending => .mark (.push ((drop x.2).tree (m + 1)).toCleanup)
              (.op (.task .sleep) fun _ =>
                .mark .pop (rustLoop.go (ofPollStep drop poll) (m + 1) m x.2))
          | .Panicked =>
              (Prog.unwindRun [((drop x.2).tree (m + 1)).toCleanup]).bind fun _ => .panic)))
    := by
  show Prog.mark _ (.mark _ (.mark _ ((((poll s).tree (m + 1)).bind fun x =>
    (match x.1 with
    | .Ready t => drop x.2 >>= fun _ => pure (.inr t)
    | .Pending => M.withDrop (drop x.2) M.sleep >>= fun _ => pure (.inl x.2)
    | .Panicked => M.unwindRun [drop x.2] >>= fun _ => M.panic : M (S ⊕ T)).tree
      (m + 1)).bind _))) = _
  rw [Prog.bind_assoc]
  congr 4; funext x
  cases x.1 with
  | Ready t =>
    show (((drop x.2).tree (m + 1)).bind _).bind _ = _
    rw [Prog.bind_assoc]; rfl
  | Pending => rfl
  | Panicked =>
    show (((M.unwindRun [drop x.2]).tree (m + 1)).bind _).bind _ = _
    rw [Prog.bind_assoc]; rfl

/--
One poll of `Future.ofPoll drop poll s` when `poll s` answers `Pending` with state `s'` at
fuel `n`, passing no scope mark. The poll returns `none` in world `w'`. The remaining future
is cofinally equivalent to `Future.ofPoll drop poll s'` behind the scope of the drop of `s`,
which the poll passed: a drop of it stands at the sleep and runs `drop s'`.
-/
theorem pollOnce_ofPoll_pending {S T : Type} {drop : S → M Unit} {poll : PollFn S T} {s s' : S}
    {n : Nat} {w w' : World}
    (hp : ((poll s).tree n).pollTree w = .ok (some (.Pending, s'), .ret (.Pending, s')) w') :
    ∃ rest : Future T,
      (Future.poll (Future.ofPoll drop poll s)).result w = .ok (none, rest) w' ∧
      M.CofinalEq rest (M.withDrop (drop s) (pure ()) >>= fun _ => Future.ofPoll drop poll s') := by
  let path := ((poll s).tree n).pollPath w
  have hstep := pollTree_stable hp
  let tail : Nat → Nat → Prog T := fun f k =>
    .mark (.push ((drop s).tree f).toCleanup) (.mark .pop (.mark (.push ((drop s').tree f).toCleanup)
      (.mark .here (.mark .pop (rustLoop.go (ofPollStep drop poll) f k s')))))
  have hpoll_succ : ((Future.ofPoll drop poll s).tree (n + 1)).pollTree w =
      .ok (none, tail (n + 1) n) w' := by
    rw [ofPoll_tree]
    simp only [Prog.pollTree, Prog.pollTree_bind, (hstep (n + 1) (Nat.le_succ n)).1]
    rfl
  have hpath_succ : ((Future.ofPoll drop poll s).tree (n + 1)).pollPath w =
      path ++ [⟨.task .sleep, ()⟩] := by
    rw [ofPoll_tree]
    simp only [Prog.pollPath, Prog.pollPath_bind, (hstep (n + 1) (Nat.le_succ n)).1,
      (hstep (n + 1) (Nat.le_succ n)).2]
    rfl
  refine ⟨(Future.ofPoll drop poll s).after (path ++ [⟨.task .sleep, ()⟩]), ?_, ?_⟩
  · rw [M.result_pollOnce (Future.ofPoll drop poll s) (n + 1) w (by rw [hpoll_succ]; simp),
      hpoll_succ, hpath_succ]
    rfl
  · have hfollow : ∀ m ≥ n,
        ((Future.ofPoll drop poll s).after (path ++ [⟨.task .sleep, ()⟩])).tree (m + 1) =
        tail (m + 1) m := by
      intro m hm
      obtain ⟨hpm, hpathm⟩ := hstep (m + 1) (Nat.le_trans hm (Nat.le_succ m))
      have hret : ((poll s).tree (m + 1)).follow path = .ret (.Pending, s') := by
        rw [show path = ((poll s).tree (m + 1)).pollPath w from hpathm.symm]
        exact Prog.follow_pollPath hpm
      simp only [M.tree_after]
      rw [ofPoll_tree]
      simp only [Prog.follow_push, Prog.follow_here, Prog.follow_pop]
      rw [Prog.follow_bind_ret hret]
      simp [Prog.follow, Eff.isStop_iff, tail]
    have htarget : ∀ k, ((M.withDrop (drop s) (pure ()) >>= fun _ =>
        Future.ofPoll drop poll s').tree k) = tail k k := fun _ => rfl
    have hle : ∀ {f f' k k' : Nat}, f ≤ f' → k ≤ k' → (tail f k).le (tail f' k') :=
      fun hf hk =>
        .mark _ _ (.push (Prog.toCleanup_le ((drop s).mono_le hf))) (.mark _ _ .pop
          (.mark _ _ (.push (Prog.toCleanup_le ((drop s').mono_le hf))) (.mark _ _ .here
            (.mark _ _ .pop (rustLoop_go_le_both _ hf hk s')))))
    constructor
    · intro k
      refine ⟨max k (n + 1), ?_⟩
      have h1 := ((Future.ofPoll drop poll s).after (path ++ [⟨.task .sleep, ()⟩])).mono_le
        (Nat.le_max_left k (n + 1))
      have h2 : max k (n + 1) = (max k (n + 1) - 1) + 1 := by omega
      rw [h2] at h1
      rw [hfollow (max k (n + 1) - 1) (by omega)] at h1
      rw [htarget, h2]
      exact Prog.le_trans h1 (hle (Nat.le_refl _) (by omega))
    · intro k
      refine ⟨max k n + 1, ?_⟩
      rw [hfollow (max k n) (Nat.le_max_right k n), htarget]
      exact hle (by omega) (by omega)

/--
One poll of `Future.ofPoll drop poll s` when `poll s` answers `Ready t` with state `s'` and
the drop of `s'` returns, both at fuel `n` and passing no scope mark. The poll returns
`some t` in the world after the drop and leaves the spent future, whose poll panics.
-/
theorem pollOnce_ofPoll_ready {S T : Type} {drop : S → M Unit} {poll : PollFn S T} {s s' : S}
    {t : T} {n : Nat} {w w' w'' : World}
    (hp : ((poll s).tree n).pollTree w = .ok (some (.Ready t, s'), .ret (.Ready t, s')) w')
    (hd : ((drop s').tree n).pollTree w' = .ok (some (), .ret ()) w'') :
    (Future.poll (Future.ofPoll drop poll s)).result w = .ok (some t, M.unreachable) w'' := by
  have hp1 := (pollTree_stable hp (n + 1) (Nat.le_succ n)).1
  have hd1 := (pollTree_stable hd (n + 1) (Nat.le_succ n)).1
  have hpoll : ((Future.ofPoll drop poll s).tree (n + 1)).pollTree w =
      .ok (some t, .mark (.push ((drop s).tree (n + 1)).toCleanup) (.mark .pop (.ret t))) w'' := by
    rw [ofPoll_tree]
    simp only [Prog.pollTree, Prog.pollTree_bind, hp1, hd1]
    rfl
  rw [M.result_pollOnce (Future.ofPoll drop poll s) (n + 1) w (by rw [hpoll]; simp), hpoll]
  rfl

/--
The next poll of a future that waits behind the scope of a finished await answers what a poll
of the future behind it answers, in the same world.
-/
theorem M.CofinalEq.poll_behind_scope {α : Type} {rest g : Future α} {d : M Unit}
    (heq : M.CofinalEq rest (M.withDrop d (pure ()) >>= fun _ => g)) {w w' : World}
    {o : Option α} {r : Future α} (h : (Future.poll g).result w = .ok (o, r) w') :
    ∃ r', (Future.poll rest).result w = .ok (o, r') w' := by
  have hrel := heq.pollOnce_rel w
  rw [M.pollOnce_withDrop_pure_bind, M.result_bind, h] at hrel
  simp only [M.result_pure] at hrel
  cases hr : (Future.poll rest).result w with
  | ok x w₁ =>
    rw [hr] at hrel
    rcases x with ⟨xo, xr⟩
    obtain ⟨rfl, rfl, _⟩ := hrel
    exact ⟨xr, rfl⟩
  | panic => rw [hr] at hrel; exact False.elim hrel
  | ub => rw [hr] at hrel; exact False.elim hrel
  | crash _ => rw [hr] at hrel; exact False.elim hrel
  | div => rw [hr] at hrel; exact False.elim hrel

end Commonware
