import Commonware.Extracted.commonware_storage.Funs
import Commonware.Core.Tactics

/-!
# The durability barrier

Proofs about `Barrier` in `storage/src/journal/durability.rs`.

```text
 Barrier = boundary: u64 + pending: the boundary of the last recorded sync and its completion

 new b            boundary = b, nothing pending
 mark_durable b   boundary = max(boundary, b), a pending sync at or below b is forgotten
 observe          one nonblocking poll of the pending completion, budget check first
                    not ready     nothing changes, the sync stays pending
                    ready, Ok     boundary = max(boundary, pending boundary), nothing pending
                    ready, Err    boundary unchanged, nothing pending
 boundary         observe, then return the boundary
 record b c       observe, then pending = (b, c)
```

Every method is shown equal to a short program (`new_eq` to `record_eq`). The facts about
the boundary follow from `observe_result`: the outcome of `observe` is a function of the
outcome of that one poll.

The completion is any future. Polling runs it up to its first wait on a request that has not
completed, so a method that observes can panic or diverge exactly when that poll does.
`DurabilityTicket.lean` shows that the poll of a completion that waits on one request never
does.

No theorem assumes anything about a destructor: dropping the pending entry runs no code in
the extracted functions.

Not covered: that two clones of one completion see the same result. That is a property of
the `Shared` model and of the ticket behind the completion, not of the barrier.
-/

namespace Commonware.Proofs.Durability

open Commonware
open commonware_storage.journal.durability

/-- The result of a sync as the barrier sees it. -/
abbrev SyncResult := core.result.Result Unit commonware_runtime.Error

/-- `SyncCompletion`: a shared future of the result of one started sync. -/
abbrev Completion := futures_util.future.future.shared.Shared (Future SyncResult)

/-! ## The larger of two boundaries -/

/-- `u64::max` as `Ord::max` computes it. -/
def maxU64 (a b : U64) : U64 := if compare a b == .gt then a else b

theorem max_eq (a b : U64) : core.cmp.Ord.max (Self := U64) a b = pure (maxU64 a b) := rfl

theorem toInt_maxU64 (a b : U64) :
    RInt.toInt (maxU64 a b) = max (RInt.toInt a) (RInt.toInt b) := by
  unfold maxU64
  simp only [compare, compareOfLessAndEq]
  have h1 : RInt.toInt a = (a.toNat : Int) := rfl
  have h2 : RInt.toInt b = (b.toNat : Int) := rfl
  by_cases hlt : a < b
  · have := UInt64.lt_iff_toNat_lt.mp hlt
    simp [hlt, h1, h2]; omega
  · by_cases heq : a = b
    · subst heq; simp
    · have h3 : ¬ a.toNat < b.toNat := fun h => hlt (UInt64.lt_iff_toNat_lt.mpr h)
      have h4 : a.toNat ≠ b.toNat := fun h => heq (UInt64.toNat_inj.mp h)
      simp [hlt, heq, h1, h2]; omega

theorem maxU64_cases (a b : U64) : maxU64 a b = a ∨ maxU64 a b = b := by
  unfold maxU64; split <;> simp

/-! ## Outcomes of a computation followed by a pure step -/

/-- An outcome with its returned value replaced. -/
def mapOk {α β : Type} (f : α → β) : Outcome α → Outcome β
  | .ok a w => .ok (f a) w
  | .panic => .panic
  | .ub => .ub
  | .crash w => .crash w
  | .div => .div

theorem result_bind_pure {α β : Type} (m : M α) (f : α → β) (w : World) :
    (m >>= fun a => pure (f a)).result w = mapOk f (m.result w) := by
  rw [M.result_bind]
  cases m.result w <;> simp [mapOk]

theorem mapOk_eq_ok {α β : Type} {f : α → β} {o : Outcome α} {b : β} {w' : World}
    (h : mapOk f o = .ok b w') : ∃ a, o = .ok a w' ∧ f a = b := by
  cases o with
  | ok a w =>
    simp only [mapOk, Outcome.ok.injEq] at h
    exact ⟨a, by rw [h.2], h.1⟩
  | panic => simp [mapOk] at h
  | ub => simp [mapOk] at h
  | crash w => simp [mapOk] at h
  | div => simp [mapOk] at h

theorem mapOk_eq_panic {α β : Type} {f : α → β} {o : Outcome α} :
    mapOk f o = .panic ↔ o = .panic := by
  cases o <;> simp [mapOk]

/-! ## The methods as programs -/

/-- The barrier after an observation whose poll returned `r` and left the future `rest`. -/
def afterPoll (s : Barrier) (b : U64) (r : Option SyncResult) (rest : Future SyncResult) :
    Barrier :=
  match r with
  | none => { s with pending := some (b, ⟨rest⟩) }
  | some (.Ok _) => ⟨maxU64 s.boundary b, none⟩
  | some (.Err _) => ⟨s.boundary, none⟩

/-- `observe` as a program: at most one poll, then a pure update. -/
def observeModel (s : Barrier) : M (Unit × Barrier) :=
  match s.pending with
  | none => pure ((), s)
  | some (b, c) => do
    let x ← Commonware.Std.coopPoll c.fut
    pure ((), afterPoll s b x.1 x.2)

/-- `Barrier::new` returns the given boundary with nothing pending. It has no effect. -/
theorem new_eq (b : U64) : Barrier.new b = pure ⟨b, none⟩ := rfl

/-- `Barrier::settled` says whether nothing is pending. It has no effect. -/
theorem settled_eq (s : Barrier) : Barrier.settled s = pure s.pending.isNone := rfl

/-- What `mark_durable` leaves pending: a recorded sync above the marked boundary. -/
def keepAbove (b : U64) : Option (U64 × Completion) → Option (U64 × Completion)
  | some (p, c) => if U64.le p b then none else some (p, c)
  | none => none

/--
`Barrier::mark_durable` raises the boundary to the larger of the old one and `b`, and forgets
a pending sync whose boundary is at or below `b`. It has no effect and never panics.
-/
theorem mark_durable_eq (s : Barrier) (b : U64) :
    Barrier.mark_durable s b = pure ((), ⟨maxU64 s.boundary b, keepAbove b s.pending⟩) := by
  obtain ⟨bd, pending⟩ := s
  unfold Barrier.mark_durable
  cases pending with
  | none => rfl
  | some pc =>
    obtain ⟨p, c⟩ := pc
    simp only [max_eq, pure_bind, keepAbove]
    by_cases h : U64.le p b = true
    · simp [h]
    · simp [h]

/-- `Barrier::observe` is `observeModel`: its only effect is one poll of the completion. -/
theorem observe_eq (s : Barrier) :
    Barrier.observe s = observeModel s := by
  obtain ⟨bd, pending⟩ := s
  unfold Barrier.observe observeModel
  cases pending with
  | none => rfl
  | some pc =>
    obtain ⟨b, c⟩ := pc
    simp only [futures_util.future.future.FutureExt.now_or_never'mut,
      Commonware.Std.PollOnce.poll_once, Commonware.Std.sharedPollOnce, bind_assoc, pure_bind]
    congr 1
    funext x
    obtain ⟨r, rest⟩ := x
    cases r with
    | none => rfl
    | some res =>
      cases res with
      | Ok u => simp [afterPoll, core.result.Result.is_ok, max_eq]
      | Err e => simp [afterPoll, core.result.Result.is_ok]

/-- `Barrier::boundary` observes, then returns the boundary. -/
theorem boundary_eq (s : Barrier) :
    Barrier.boundary' s = Barrier.observe s >>= fun x => pure (x.2.boundary, x.2) := rfl

/-- `Barrier::record` observes, then replaces the pending entry by `(b, c)`. -/
theorem record_eq (s : Barrier) (b : U64)
    (c : Completion) :
    Barrier.record s b c =
      Barrier.observe s >>= fun x => pure ((), { x.2 with pending := some (b, c) }) := by
  rfl


/-! ## Facts about one observation -/

/-- An observation never lowers the boundary. -/
theorem le_afterPoll (s : Barrier) (b : U64) (r : Option SyncResult) (rest : Future SyncResult) :
    RInt.toInt s.boundary ≤ RInt.toInt (afterPoll s b r rest).boundary := by
  unfold afterPoll
  split
  · exact Int.le_refl _
  · simp only [toInt_maxU64]; omega
  · exact Int.le_refl _

/-- An observation changes the boundary only on a poll that is ready with Ok, and then to `b`. -/
theorem afterPoll_raised {s : Barrier} {b : U64} {r : Option SyncResult}
    {rest : Future SyncResult} (h : (afterPoll s b r rest).boundary ≠ s.boundary) :
    (∃ u, r = some (.Ok u)) ∧ (afterPoll s b r rest).boundary = b := by
  unfold afterPoll at h ⊢
  split at h
  · exact absurd rfl h
  · rename_i u
    refine ⟨⟨u, rfl⟩, ?_⟩
    rcases maxU64_cases s.boundary b with h1 | h1
    · exact absurd h1 h
    · exact h1
  · exact absurd rfl h

/-! ## Outcomes of the methods that observe -/

/--
The outcome of `observe` is a function of the outcome of one poll of the pending completion.
With nothing pending it returns at once and changes nothing.
-/
theorem observe_result (s : Barrier) (w : World) :
    (Barrier.observe s).result w =
      match s.pending with
      | none => .ok ((), s) w
      | some (b, c) =>
        mapOk (fun x => ((), afterPoll s b x.1 x.2)) ((Std.coopPoll c.fut).result w) := by
  rw [observe_eq]
  unfold observeModel
  split
  · exact M.result_pure _ _
  · exact result_bind_pure _ _ w

/-- `boundary` has the outcome of `observe` and returns the boundary that `observe` left. -/
theorem boundary_result (s : Barrier) (w : World) :
    (Barrier.boundary' s).result w =
      mapOk (fun x => (x.2.boundary, x.2)) ((Barrier.observe s).result w) := by
  rw [boundary_eq]
  exact result_bind_pure _ _ w

/-- `record` has the outcome of `observe`, with the new entry pending afterwards. -/
theorem record_result (s : Barrier) (b : U64)
    (c : Completion) (w : World) :
    (Barrier.record s b c).result w =
      mapOk (fun x => ((), { x.2 with pending := some (b, c) }))
        ((Barrier.observe s).result w) := by
  rw [record_eq]
  exact result_bind_pure _ _ w

/--
Every normal return of `observe`: either nothing was pending and nothing changed, or the
pending completion was polled once and the barrier is `afterPoll` of what the poll returned.
-/
theorem observe_ok {s s' : Barrier} {w w' : World}
    {u : Unit} (h : (Barrier.observe s).result w = .ok (u, s') w') :
    (s.pending = none ∧ s' = s ∧ w' = w) ∨
      ∃ b c r rest, s.pending = some (b, c) ∧
        (Std.coopPoll c.fut).result w = .ok (r, rest) w' ∧ s' = afterPoll s b r rest := by
  rw [observe_result] at h
  split at h
  · rename_i hp
    simp only [Outcome.ok.injEq, Prod.mk.injEq] at h
    exact Or.inl ⟨hp, h.1.2.symm, h.2.symm⟩
  · rename_i b c hp
    obtain ⟨⟨r, rest⟩, hpoll, hx⟩ := mapOk_eq_ok h
    simp only [Prod.mk.injEq] at hx
    exact Or.inr ⟨b, c, r, rest, hp, hpoll, hx.2.symm⟩


/-! ## The boundary never decreases -/

/-- `mark_durable` leaves a boundary that is the larger of the old one and its argument. -/
theorem mark_durable_boundary (s : Barrier) (b : U64) :
    RInt.toInt (maxU64 s.boundary b) = max (RInt.toInt s.boundary) (RInt.toInt b) :=
  toInt_maxU64 _ _

/-- `observe` never lowers the boundary, whatever the poll returns. -/
theorem observe_boundary_le {s s' : Barrier}
    {w w' : World} {u : Unit} (h : (Barrier.observe s).result w = .ok (u, s') w') :
    RInt.toInt s.boundary ≤ RInt.toInt s'.boundary := by
  rcases observe_ok h with ⟨_, rfl, _⟩ | ⟨b, c, r, rest, _, _, rfl⟩
  · exact Int.le_refl _
  · exact le_afterPoll s b r rest

/-- `boundary` never lowers the boundary, and returns the boundary it leaves. -/
theorem boundary_boundary_le {s s' : Barrier}
    {w w' : World} {x : U64} (h : (Barrier.boundary' s).result w = .ok (x, s') w') :
    RInt.toInt s.boundary ≤ RInt.toInt s'.boundary ∧ x = s'.boundary ∧
      (Barrier.observe s).result w = .ok ((), s') w' := by
  rw [boundary_result] at h
  obtain ⟨⟨u, s₁⟩, hobs, hx⟩ := mapOk_eq_ok h
  simp only [Prod.mk.injEq] at hx
  obtain ⟨rfl, rfl⟩ := hx
  exact ⟨observe_boundary_le hobs, rfl, hobs⟩

/-- `record` never lowers the boundary. Afterwards exactly the new entry is pending. -/
theorem record_boundary_le {s s' : Barrier} {b : U64}
    {c : Completion} {w w' : World} {u : Unit}
    (h : (Barrier.record s b c).result w = .ok (u, s') w') :
    RInt.toInt s.boundary ≤ RInt.toInt s'.boundary ∧ s'.pending = some (b, c) ∧
      ∃ s₁, (Barrier.observe s).result w = .ok ((), s₁) w' ∧
        s'.boundary = s₁.boundary := by
  rw [record_result] at h
  obtain ⟨⟨u₁, s₁⟩, hobs, hx⟩ := mapOk_eq_ok h
  simp only [Prod.mk.injEq] at hx
  obtain ⟨_, rfl⟩ := hx
  have hle : RInt.toInt s.boundary ≤ RInt.toInt s₁.boundary := observe_boundary_le hobs
  exact ⟨hle, rfl, s₁, hobs, rfl⟩

/-! ## The boundary only rises on an observed success -/

/--
If `observe` changes the boundary, then a sync was pending, its completion was polled ready
with Ok, and the new boundary is the boundary recorded with that sync.
-/
theorem observe_raised {s s' : Barrier} {w w' : World}
    {u : Unit} (h : (Barrier.observe s).result w = .ok (u, s') w')
    (hne : s'.boundary ≠ s.boundary) :
    ∃ b c ok rest, s.pending = some (b, c) ∧
      (Std.coopPoll c.fut).result w = .ok (some (.Ok ok), rest) w' ∧ s'.boundary = b := by
  rcases observe_ok h with ⟨_, rfl, _⟩ | ⟨b, c, r, rest, hp, hpoll, rfl⟩
  · exact absurd rfl hne
  · obtain ⟨⟨ok, rfl⟩, hb⟩ := afterPoll_raised hne
    exact ⟨b, c, ok, rest, hp, hpoll, hb⟩

/-- A completion that is not ready changes nothing. The sync stays pending. -/
theorem observe_pending {s : Barrier} {b : U64}
    {c : Completion} {rest : Future SyncResult} {w w' : World} (hp : s.pending = some (b, c))
    (hpoll : (Std.coopPoll c.fut).result w = .ok (none, rest) w') :
    (Barrier.observe s).result w = .ok ((), { s with pending := some (b, ⟨rest⟩) }) w' := by
  rw [observe_result, hp]
  simp only [hpoll, mapOk, afterPoll]

/-- A completion that is ready with an error never raises the boundary. Nothing stays pending. -/
theorem observe_failed {s : Barrier} {b : U64}
    {c : Completion} {e : commonware_runtime.Error} {rest : Future SyncResult} {w w' : World}
    (hp : s.pending = some (b, c))
    (hpoll : (Std.coopPoll c.fut).result w = .ok (some (.Err e), rest) w') :
    (Barrier.observe s).result w = .ok ((), ⟨s.boundary, none⟩) w' := by
  rw [observe_result, hp]
  simp only [hpoll, mapOk, afterPoll]

/-- A completion that is ready with Ok raises the boundary to at least the recorded one. -/
theorem observe_succeeded {s : Barrier} {b : U64}
    {c : Completion} {ok : Unit} {rest : Future SyncResult} {w w' : World}
    (hp : s.pending = some (b, c))
    (hpoll : (Std.coopPoll c.fut).result w = .ok (some (.Ok ok), rest) w') :
    (Barrier.observe s).result w = .ok ((), ⟨maxU64 s.boundary b, none⟩) w' := by
  rw [observe_result, hp]
  simp only [hpoll, mapOk, afterPoll]

/--
`record` keeps a prior proof that already completed: when the entry it replaces is ready
with Ok, the boundary of that entry is folded into the boundary before the entry is dropped.
-/
theorem record_keeps_completed {s : Barrier}
    {b₀ b : U64} {c₀ c : Completion} {ok : Unit} {rest : Future SyncResult} {w w' : World}
    (hp : s.pending = some (b₀, c₀))
    (hpoll : (Std.coopPoll c₀.fut).result w = .ok (some (.Ok ok), rest) w') :
    (Barrier.record s b c).result w = .ok ((), ⟨maxU64 s.boundary b₀, some (b, c)⟩) w' := by
  rw [record_result, observe_succeeded hp hpoll]
  rfl


/-! ## Panics -/

/-- `observe` panics exactly when a sync is pending and the poll of its completion panics. -/
theorem observe_panic_iff (s : Barrier) (w : World) :
    (Barrier.observe s).result w = .panic ↔
      ∃ b c, s.pending = some (b, c) ∧ (Std.coopPoll c.fut).result w = .panic := by
  rw [observe_result]
  split
  · rename_i hp
    simp [hp]
  · rename_i b c hp
    rw [mapOk_eq_panic]
    constructor
    · intro h
      exact ⟨b, c, hp, h⟩
    · rintro ⟨b', c', hp', h⟩
      rw [hp] at hp'
      cases hp'
      exact h

/-- `boundary` panics exactly when `observe` does. -/
theorem boundary_panic_iff (s : Barrier) (w : World) :
    (Barrier.boundary' s).result w = .panic ↔ (Barrier.observe s).result w = .panic := by
  rw [boundary_result, mapOk_eq_panic]

/-- `record` panics exactly when `observe` does. -/
theorem record_panic_iff (s : Barrier) (b : U64)
    (c : Completion) (w : World) :
    (Barrier.record s b c).result w = .panic ↔ (Barrier.observe s).result w = .panic := by
  rw [record_result, mapOk_eq_panic]

/-! ## The rule for callers -/

/--
The `wp` rule of `observe`: the postcondition of the one poll, or of doing nothing when no
sync is pending.
-/
theorem observe_wp (s : Barrier)
    (Q : Post (Unit × Barrier)) (w : World) :
    wp (Barrier.observe s) Q w =
      match s.pending with
      | none => Q.ok ((), s) w
      | some (b, c) =>
        wp (Std.coopPoll c.fut) (Q.withOk fun x w' => Q.ok ((), afterPoll s b x.1 x.2) w') w := by
  rw [observe_eq]
  obtain ⟨bd, pending⟩ := s
  unfold observeModel
  cases pending with
  | none => simp only [wp_pure]
  | some pc =>
    obtain ⟨b, c⟩ := pc
    simp only [wp_bind]
    congr 1
    simp only [Post.bind, Post.withOk, wp_pure]

end Commonware.Proofs.Durability
