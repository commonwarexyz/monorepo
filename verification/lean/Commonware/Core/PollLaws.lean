import Commonware.Core.PollTree
import Commonware.Core.Tactics
import Commonware.Core.PendingLaws
import Commonware.Runtime.Blob

/-!
# Rules for `Future.poll`

`Future.poll f` runs `f` until it returns, reaches a `wait` whose request has not completed,
or yields. It returns the result if there is one, and the rest of the future.

```text
 poll (awaitUnit t)      no reply of t     ->  (none, awaitUnit t)     still the same handle
                         reply unit r      ->  (some r, spent)         the one stored reply
 poll (M.lift p >>= g)   p stops at a wait ->  (none, M.lift rest >>= g)
                         p returns a       ->  poll (g a)
 poll (pure a)                             ->  (some a, spent)
 poll (M.yield >>= g)                      ->  (none, g ())             the rest is after it
 poll spent                                ->  panic
```

A future that returned is spent (`M.pollRest`, `M.unreachable`): its poll panics, as the poll of
a finished `async` block does, and its drop runs nothing.

- `M.after_nil`, `M.after_append`, `M.after_lift`, `M.after_lift_bind`: what the rest
  `m.after path` of a computation is. `M.result_after_of_ret`: the computation after a record
  that ends where it returns returns at once. A poll that returned leaves the spent future
  instead.
- `M.run_pollOnce`, `M.result_pollOnce`: one poll has the outcome of `Prog.pollTree` on the
  unfolding. A poll that stopped leaves the rest that unfolds to the remaining tree
  (`M.tree_after_pollPath`), a poll that returned leaves the spent future.
- `wp_poll_lift`: a future without loops, exact.
- `wp_poll_lift_bind`, `wp_poll_wait_bind`, `wp_poll_op_bind`: step a poll through the first
  part of a sequence, exact.
- `wp_poll_awaitUnit`, `wp_poll_awaitBytes`: a ticket handle, exact, in `wp_simps`.
- `wp_poll_pure`, `wp_poll_panic`, `wp_poll_div`. `wp_poll_unreachable` is the poll of a spent
  future.
- `wp_poll_of_tree`: any future, exact at every fuel on which the poll does not run out.
  `wp_poll_cases`, `wp_poll_after`: any future whose poll has no undefined behaviour,
  sufficient, one obligation per shape of the outcome.

The rest of a future with loops is not one tree. It is `m.after path`, whose unfolding with
fuel `n` is the unfolding of `m` followed along `path` (`M.tree_after`). For a future without
loops, `M.lift p`, the rest is `M.lift` of the remaining tree, so the rules for handles are
equalities between futures.
-/

namespace M

open Commonware

variable {α β : Type}

/-! ## The rest of a computation -/

@[simp] theorem tree_after (m : M α) (path : List Prog.Answer) (n : Nat) :
    (m.after path).tree n = (m.tree n).follow path := rfl

/-- Nothing recorded: the rest is the whole computation, when no `here` stands at its root. -/
theorem after_nil (m : M α) (h : ∀ n, (m.tree n).dropHeres = m.tree n) : m.after [] = m :=
  M.ext fun n => (Prog.follow_nil _).trans (h n)

/-- The rest after two records in a row. A second poll extends the record of the first. -/
theorem after_append (m : M α) (path : List Prog.Answer) {rest : List Prog.Answer}
    (h : rest ≠ []) : m.after (path ++ rest) = (m.after path).after rest :=
  M.ext fun _ => Prog.follow_append _ _ h

/-- The rest of a computation without loops is its remaining tree. -/
@[simp] theorem after_lift (p : Prog α) (path : List Prog.Answer) :
    (lift p).after path = lift (p.follow path) := M.ext fun _ => rfl

/-- A record that passes a first part without loops: the rest is a rest of the second part. -/
theorem after_lift_bind_ret {p : Prog α} {path : List Prog.Answer} {a : α}
    (h : p.follow path = .ret a) (g : α → M β) (rest : List Prog.Answer) :
    (lift p >>= g).after (path ++ rest) = (g a).after rest :=
  M.ext fun _ => Prog.follow_bind_ret h _ rest

/-- Computations with the same runs for every fuel mean the same. -/
theorem result_congr {m : M α} {m' : M α} {w w' : World}
    (h : ∀ n, m.run n w = m'.run n w') : m.result w = m'.result w' := by
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [result_eq_run m w n hn, result_eq_run m' w' n (h n ▸ hn), h n]
  · have hdiv : ∀ n, m.run n w = .div := fun n =>
      Classical.byContradiction fun hc => hex ⟨n, hc⟩
    rw [result_eq_div m w hdiv, result_eq_div m' w' fun n => (h n).symm.trans (hdiv n)]

/-- A computation whose run is the same for every fuel means that outcome. -/
theorem result_of_run {m : M α} {w : World} {o : Outcome α} (h : ∀ n, m.run n w = o) :
    m.result w = o := by
  by_cases ho : o = .div
  · rw [ho]; exact result_eq_div m w fun n => (h n).trans ho
  · rw [result_eq_run m w 0 (by rw [h 0]; exact ho), h 0]

/-- The rest means what its unfolding does, for every fuel that does not run out. -/
theorem result_after_of_run (m : M α) (path : List Prog.Answer) (n : Nat) (w : World)
    (h : ((m.tree n).follow path).run w ≠ .div) :
    (m.after path).result w = ((m.tree n).follow path).run w :=
  result_eq_run (m.after path) w n h

/--
A record that ends where the computation returns `a`, behind marks: the rest returns `a` at
once.
-/
theorem result_after_of_ret {m : M α} {path : List Prog.Answer} {n : Nat} {a : α}
    (h : ((m.tree n).follow path).unmark = .ret a) (w : World) :
    (m.after path).result w = .ok a w := by
  have hr : ((m.tree n).follow path).run w = .ok a w := by
    rw [← Prog.run_unmark, h]; rfl
  rw [result_after_of_run m path n w (by rw [hr]; exact fun h => nomatch h), hr]

/-! ## One poll of a computation -/

/--
A run of `pollOnce` has the outcome of `Prog.pollTree` on the unfolding. What it leaves is
`M.pollRest`: the spent future after a poll that returned, else the computation after the
answers the poll received.
-/
theorem run_pollOnce (m : M α) (n : Nat) (w : World) :
    (pollOnce m).run n w = match (m.tree n).pollTree w with
      | .ok x w' => .ok (x.1, m.pollRest (x.1, (m.tree n).pollPath w)) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  show ((Prog.pollGo (m.tree n) []).bind fun x => .ret (x.1, m.pollRest x)).run w = _
  rw [Prog.run_bind, Prog.run_pollGo]
  cases (m.tree n).pollTree w <;> simp

/-- The rest that a poll returns, unfolded with the fuel of the poll, is the remaining tree. -/
theorem tree_after_pollPath {m : M α} {n : Nat} {w w' : World} {x : Option α × Prog α}
    (h : (m.tree n).pollTree w = .ok x w') :
    (m.after ((m.tree n).pollPath w)).tree n = x.2 := Prog.follow_pollPath h

/-- The meaning of one poll, read off any unfolding on which the poll does not run out. -/
theorem result_pollOnce (m : M α) (n : Nat) (w : World) (h : (m.tree n).pollTree w ≠ .div) :
    (pollOnce m).result w = match (m.tree n).pollTree w with
      | .ok x w' => .ok (x.1, m.pollRest (x.1, (m.tree n).pollPath w)) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  rw [← run_pollOnce]
  apply result_eq_run
  rw [run_pollOnce]
  cases hp : (m.tree n).pollTree w <;> simp_all

/-- A poll that runs out of every fuel never returns. -/
theorem result_pollOnce_div (m : M α) (w : World) (h : ∀ n, (m.tree n).pollTree w = .div) :
    (pollOnce m).result w = .div :=
  result_eq_div _ _ fun n => by rw [run_pollOnce, h n]

/--
One poll of a computation without loops: a poll that stopped leaves the remaining tree, one
that returned leaves the spent future.
-/
theorem result_pollOnce_lift (p : Prog α) (w : World) :
    (pollOnce (lift p)).result w = match p.pollTree w with
      | .ok (some a, _) w' => .ok (some a, M.unreachable) w'
      | .ok (none, rest) w' => .ok (none, lift rest) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  apply result_of_run
  intro n
  rw [run_pollOnce, tree_lift]
  cases hp : p.pollTree w with
  | ok x w' =>
    obtain ⟨o, rest⟩ := x
    cases o with
    | some a => rfl
    | none => simp only [pollRest_none, after_lift, Prog.follow_pollPath hp]
  | _ => rfl

/-- `m` behind the root marks of `r`. -/
def graft {γ : Type} (r : Prog γ) (m : M α) : M α :=
  ⟨fun n => r.graft (m.tree n), fun n => Prog.graft_le r (m.mono n)⟩

/-- Behind no marks: the same computation. -/
@[simp] theorem graft_ret {γ : Type} (c : γ) (m : M α) : graft (.ret c) m = m :=
  M.ext fun _ => rfl

/-- A poll passes a `here` at the root: the poll and its rest are those of what follows it. -/
@[simp] theorem pollOnce_here_bind (g : Unit → M α) :
    pollOnce (M.mark .here >>= g) = pollOnce (g ()) := by
  apply M.ext
  intro n
  have hrest : (M.mark .here >>= g).pollRest = (g ()).pollRest := by
    funext x
    obtain ⟨o, path⟩ := x
    cases o with
    | some a => rfl
    | none => exact M.ext fun n' => Prog.follow_here _ _
  show (Prog.pollGo (Prog.mark .here ((g ()).tree n)) []).bind _ = _
  rw [hrest]
  rfl

/--
A poll passes the scope of a finished await at the root: the poll is that of what follows it.
A rest of a poll that stopped stays behind the scope. A poll that returned leaves the spent
future.
-/
theorem pollOnce_withDrop_pure_bind (c : M Unit) (g : Unit → M α) :
    pollOnce (M.withDrop c (pure ()) >>= g) =
      pollOnce (g ()) >>= fun x =>
        pure (x.1, M.mapRest (fun f => M.withDrop c (pure ()) >>= fun _ => f) x) := by
  have hafter : ∀ path, (M.withDrop c (pure ()) >>= g).after path =
      M.withDrop c (pure ()) >>= fun _ => (g ()).after path := fun path =>
    M.ext fun n => by
      show Prog.follow (.mark (.push _) (.mark .pop ((g ()).tree n))) path =
        .mark (.push _) (.mark .pop (Prog.follow ((g ()).tree n) path))
      simp only [Prog.follow_push, Prog.follow_pop]
  apply M.ext
  intro n
  show (Prog.pollGo ((g ()).tree n) []).bind (fun x => .ret (x.1, _)) =
    ((Prog.pollGo ((g ()).tree n) []).bind fun x => .ret (x.1, (g ()).pollRest x)).bind _
  rw [Prog.bind_assoc]
  congr 1
  funext x
  obtain ⟨o, path⟩ := x
  cases o with
  | some a => rfl
  | none =>
    show Prog.ret (none, (M.withDrop c (pure ()) >>= g).after path) = _
    rw [hafter]
    rfl

/-- A poll whose rest is left as it is. -/
@[simp] theorem pollOnce_bind_id (m : M α) :
    (pollOnce m >>= fun x => pure (x.1, x.2)) = pollOnce m := by
  conv => rhs; rw [← bind_pure (pollOnce m)]

/--
One poll of a sequence whose first part has no loops. When the first part returns, the poll
goes on in the second part, and the rest stays behind the marks the first part passed. When it
stops, the rest is the remaining tree, then the second.
-/
theorem result_pollOnce_lift_bind (p : Prog α) (g : α → M β) (w : World) :
    (pollOnce (lift p >>= g)).result w = match p.pollTree w with
      | .ok (some a, r) w' =>
        (pollOnce (g a) >>= fun x => pure (x.1, mapRest (fun f => graft r f) x)).result w'
      | .ok (none, rest) w' => .ok (none, lift rest >>= g) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  cases hp : p.pollTree w with
  | ok x w' =>
    obtain ⟨o, rest⟩ := x
    have hrest := Prog.follow_pollPath hp
    cases o with
    | some a =>
      refine result_congr fun n => ?_
      rw [run_pollOnce, run_bind, run_pollOnce]
      simp only [tree_bind, tree_lift, Prog.pollTree_bind, Prog.pollPath_bind, hp]
      cases hq : ((g a).tree n).pollTree w' with
      | ok y w'' =>
        obtain ⟨o', r'⟩ := y
        simp only [Prog.graftRest]
        cases o' with
        | some b => rfl
        | none =>
          show Outcome.ok _ _ = Outcome.ok _ _
          congr 2
          exact M.ext fun n' => Prog.follow_bind_pollPath_some hp _ _
      | _ => rfl
    | none =>
      refine result_of_run fun n => ?_
      rw [run_pollOnce]
      simp only [tree_bind, tree_lift, Prog.pollTree_bind, Prog.pollPath_bind, hp]
      congr 1; congr 1
      exact M.ext fun _ => Prog.follow_bind_pollPath_none hp fun a => (g a).tree _
  | panic =>
    refine result_of_run fun n => ?_
    rw [run_pollOnce]
    simp only [tree_bind, tree_lift, Prog.pollTree_bind, hp]
  | ub =>
    refine result_of_run fun n => ?_
    rw [run_pollOnce]
    simp only [tree_bind, tree_lift, Prog.pollTree_bind, hp]
  | crash w' =>
    refine result_of_run fun n => ?_
    rw [run_pollOnce]
    simp only [tree_bind, tree_lift, Prog.pollTree_bind, hp]
  | div =>
    refine result_of_run fun n => ?_
    rw [run_pollOnce]
    simp only [tree_bind, tree_lift, Prog.pollTree_bind, hp]

@[simp] theorem panic_bind (f : α → M β) : (M.panic : M α) >>= f = M.panic := M.ext fun _ => rfl
@[simp] theorem unreachable_bind (f : α → M β) : (M.unreachable : M α) >>= f = M.unreachable :=
  M.ext fun _ => rfl

end M

namespace Commonware

section poll

variable {α β : Type}

/-! ## `wp` rules for `Future.poll` -/

/-- A computation without loops means what its tree does when run. -/
theorem wp_lift (p : Prog α) (Q : Post α) (w : World) :
    wp (M.lift p) Q w = Q.holds (p.run w) := by
  simp only [wp, M.result_lift]

/--
A poll of any future, exact for every fuel `n` on which the poll does not run out. What it
leaves is `M.pollRest`: spent after a poll that returned, else `m.after path` for the answers
the poll received (`M.tree_after_pollPath`).
-/
theorem wp_poll_of_tree (m : Future α) (Q : Post (Option α × Future α)) (w : World) (n : Nat)
    (h : (m.tree n).pollTree w ≠ .div) :
    wp (Future.poll m) Q w = match (m.tree n).pollTree w with
      | .ok x w' => Q.ok (x.1, m.pollRest (x.1, (m.tree n).pollPath w)) w'
      | .panic => Q.panic
      | .ub => False
      | .crash w' => Q.crash w'
      | .div => Q.div := by
  simp only [wp, M.result_pollOnce m n w h]
  cases (m.tree n).pollTree w <;> rfl

/--
A sufficient rule for a poll of any future, with the rest named. After a poll that stopped it
is `m.after path` for the answers the poll received. After a poll that returned `some a` the
future is spent.
-/
theorem wp_poll_after {m : Future α} {Q : Post (Option α × Future α)} {w : World}
    (hready : ∀ a w', Q.ok (some a, M.unreachable) w')
    (hpending : ∀ path w', Q.ok (none, m.after path) w')
    (hpanic : Q.panic) (hcrash : ∀ w', Q.crash w') (hdiv : Q.div)
    (hub : ∀ n, (m.tree n).pollTree w ≠ .ub) :
    wp (Future.poll m) Q w := by
  by_cases hex : ∃ n, (m.tree n).pollTree w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [wp_poll_of_tree m Q w n hn]
    cases hp : (m.tree n).pollTree w with
    | ok x w' =>
      obtain ⟨o, rest⟩ := x
      cases o with
      | none => exact hpending _ _
      | some a => exact hready a w'
    | panic => exact hpanic
    | ub => exact absurd hp (hub n)
    | crash w' => exact hcrash w'
    | div => exact absurd hp hn
  · have hdiv' : ∀ n, (m.tree n).pollTree w = .div := fun n =>
      Classical.byContradiction fun hc => hex ⟨n, hc⟩
    simp only [wp, M.result_pollOnce_div m w hdiv']
    exact hdiv

/--
A sufficient rule for a poll of any future. A poll that returns `some a` leaves the spent
future. A poll that returns `none` leaves a rest of the future.
-/
theorem wp_poll_cases {m : Future α} {Q : Post (Option α × Future α)} {w : World}
    (hready : ∀ a w', Q.ok (some a, M.unreachable) w')
    (hpending : ∀ path w', Q.ok (none, m.after path) w')
    (hpanic : Q.panic) (hcrash : ∀ w', Q.crash w') (hdiv : Q.div)
    (hub : ∀ n, (m.tree n).pollTree w ≠ .ub) :
    wp (Future.poll m) Q w :=
  wp_poll_after hready hpending hpanic hcrash hdiv hub

/--
A poll of a future without loops: the outcome of `Prog.pollTree`, with the remaining tree after
a poll that stopped and the spent future after one that returned.
-/
theorem wp_poll_lift (p : Prog α) (Q : Post (Option α × Future α)) (w : World) :
    wp (Future.poll (M.lift p)) Q w = match p.pollTree w with
      | .ok (some a, _) w' => Q.ok (some a, M.unreachable) w'
      | .ok (none, rest) w' => Q.ok (none, M.lift rest) w'
      | .panic => Q.panic
      | .ub => False
      | .crash w' => Q.crash w'
      | .div => Q.div := by
  simp only [wp, M.result_pollOnce_lift]
  cases p.pollTree w with
  | ok x w' => obtain ⟨o, rest⟩ := x; cases o <;> rfl
  | _ => rfl

/--
A poll of a sequence whose first part has no loops. When the first part returns `a` the poll
goes on in `g a`: a rest of a poll that stops there stays behind the marks the first part
passed, a poll that returns leaves the spent future. When it stops at a `wait` the rest is the
remaining tree, then `g`.
-/
theorem wp_poll_lift_bind (p : Prog α) (g : α → Future β) (Q : Post (Option β × Future β))
    (w : World) :
    wp (Future.poll (M.lift p >>= g)) Q w = match p.pollTree w with
      | .ok (some a, r) w' =>
        wp (Future.poll (g a) >>= fun x => pure (x.1, M.mapRest (fun f => M.graft r f) x)) Q w'
      | .ok (none, rest) w' => Q.ok (none, M.lift rest >>= g) w'
      | .panic => Q.panic
      | .ub => False
      | .crash w' => Q.crash w'
      | .div => Q.div := by
  simp only [wp, M.result_pollOnce_lift_bind]
  cases p.pollTree w with
  | ok x w' => obtain ⟨o, rest⟩ := x; cases o <;> rfl
  | _ => rfl

variable {w : World}

/-- A poll of a future that is ready: its value, and the spent future, whose poll panics. -/
@[simp, wp_simps] theorem wp_poll_pure (a : α) (Q : Post (Option α × Future α)) :
    wp (Future.poll (pure a)) Q w = Q.ok (some a, M.unreachable) w :=
  wp_poll_lift (.ret a) Q w

@[simp, wp_simps] theorem wp_poll_panic (Q : Post (Option α × Future α)) :
    wp (Future.poll (M.panic : M α)) Q w = Q.panic := wp_poll_lift .panic Q w

@[simp, wp_simps] theorem wp_poll_unreachable (Q : Post (Option α × Future α)) :
    wp (Future.poll (M.unreachable : M α)) Q w = Q.panic := wp_poll_lift .panic Q w

@[simp, wp_simps] theorem wp_poll_div (Q : Post (Option α × Future α)) :
    wp (Future.poll (M.div : M α)) Q w = Q.div := wp_poll_lift .div Q w

/--
A poll at a `wait`. A scheduling draw that is not 0 stops it there, whatever the ticket holds.
After a 0 the poll steps through when the ticket has a reply after the completions the oracle
schedules at this poll, and otherwise stops. A stop keeps the same future.
-/
theorem wp_poll_wait_bind (t : Nat) (g : Runtime.Reply → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.wait t >>= g)) Q w =
      if w.draw.1 = 0 then
        match (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply => wp (Future.poll (g reply)) Q (w.draw.2.background
          (fun _ => true) w.draw.2.pending.length)
        | none => Q.ok (none, M.wait t >>= g) (w.draw.2.background
          (fun _ => true) w.draw.2.pending.length)
      else Q.ok (none, M.wait t >>= g) w.draw.2 := by
  show wp (Future.poll (M.lift (.op (.wait t) .ret) >>= g)) Q w = _
  rw [wp_poll_lift_bind, Prog.pollTree_wait]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
    | some reply => simp only [Prog.pollTree_ret, M.graft_ret, M.mapRest_id, M.pollOnce_bind_id]
    | none => rfl
  · simp only [hd, ↓reduceIte]; rfl

/--
A poll runs every effect but a `wait`, a `lock`, an `rlock`, a `yield` and a `sleep` as an await
does, then goes on.
-/
theorem wp_poll_op_bind (e : Eff) (g : e.Resp → Future β) (Q : Post (Option β × Future β))
    (he : ∀ t, e ≠ .wait t) (hc : ∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id))
    (hy : e ≠ .yield) (hs : e ≠ .task .sleep := by intro h; cases h) :
    wp (Future.poll (M.lift (.op e .ret) >>= g)) Q w = match w.exec e with
      | .next r w' => wp (Future.poll (g r)) Q w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  rw [wp_poll_lift_bind, Prog.pollTree_op _ _ _ he hc hy hs]
  cases w.exec e with
  | next r w' => simp only [Prog.pollTree_ret, M.graft_ret, M.mapRest_id, M.pollOnce_bind_id]
  | _ => rfl

/--
A poll stops at a `yield` and returns the continuation as the remaining future, behind a
`here`: a drop of it stands before what follows the yield.
-/
@[simp, wp_simps] theorem wp_poll_yield_bind (g : Unit → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.yield >>= g)) Q w = Q.ok (none, M.mark .here >>= g) w := by
  show wp (Future.poll (M.lift (.op .yield .ret) >>= g)) Q w = _
  rw [wp_poll_lift_bind, Prog.pollTree_yield]
  rfl

/--
A poll stops at a `sleep` as at a `yield`: the continuation is the remaining future, behind a
`here`.
-/
@[simp, wp_simps] theorem wp_poll_sleep_bind (g : Unit → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.sleep >>= g)) Q w = Q.ok (none, M.mark .here >>= g) w := by
  show wp (Future.poll (M.lift (.op (.task .sleep) .ret) >>= g)) Q w = _
  rw [wp_poll_lift_bind, Prog.pollTree_sleep]
  rfl

/-- A poll that starts with an issue: the request is pending, the poll goes on. -/
theorem wp_poll_issue_bind (r : Runtime.Request) (g : Nat → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.issue r >>= g)) Q w = match w.exec (.issue r) with
      | .next t w' => wp (Future.poll (g t)) Q w'
      | .crash w' => Q.crash w'
      | .hang => Q.div :=
  wp_poll_op_bind (.issue r) g Q (fun _ h => nomatch h)
    (fun _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩) (fun h => nomatch h)

@[simp, wp_simps] theorem wp_poll_draw_bind (g : Nat → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.draw >>= g)) Q w = wp (Future.poll (g w.draw.1)) Q w.draw.2 :=
  wp_poll_op_bind .draw g Q (fun _ h => nomatch h)
    (fun _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩) (fun h => nomatch h)

@[simp, wp_simps] theorem wp_poll_emit_bind (ev : Event) (g : Unit → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.emit ev >>= g)) Q w = wp (Future.poll (g ())) Q (w.emit ev) :=
  wp_poll_op_bind (.emit ev) g Q (fun _ h => nomatch h)
    (fun _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩) (fun h => nomatch h)

end poll

end Commonware

namespace Commonware.Runtime

open Commonware

section handle

variable {β : Type} {w : World}

/-! ## Polling a ticket handle -/

/-
`polled w` is the world a nonblocking read of a ticket sees: the oracle completes pending
requests first. A poll at an await of a ticket starts with one scheduling draw. Not 0 is
Pending with the same future whatever the ticket holds: the task budget that every backend's
receiver consumes before it reads (`Core/Conc.lean`, `Prog.pollGo`).
-/
local macro "polled " w:term:max : term =>
  `(World.background (fun _ => true) (List.length (World.pending $w)) $w)

/--
A poll of a future that awaits a ticket and goes on with `F`. A scheduling draw that is not 0:
Pending, the same future, the world after the draw. After a 0: Pending with the same future
while the ticket has no reply after the completions the oracle schedules at this poll, else
the poll goes on in `F` with the stored reply. A reply `invalidHandle` panics, as in
`awaitReply`.
-/
theorem wp_poll_awaitReply_bind (t : Nat) (F : Reply → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (awaitReply t >>= F)) Q w =
      if w.draw.1 = 0 then
        match (polled w.draw.2).reply? t with
        | none => Q.ok (none, awaitReply t >>= F) (polled w.draw.2)
        | some reply =>
          if reply.error? = some .invalidHandle then Q.panic
          else wp (Future.poll (F reply)) Q (polled w.draw.2)
      else Q.ok (none, awaitReply t >>= F) w.draw.2 := by
  have hassoc : awaitReply t >>= F = M.wait t >>= fun reply =>
      (if reply.error? = some .invalidHandle then M.unreachable else pure reply) >>= F := by
    unfold awaitReply
    rw [bind_assoc]
  rw [hassoc, wp_poll_wait_bind]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (polled w.draw.2).reply? t with
    | none => rfl
    | some reply =>
      by_cases h : reply.error? = some .invalidHandle
      · simp only [h, ↓reduceIte, M.unreachable_bind, wp_poll_unreachable]
      · simp only [h, ↓reduceIte, pure_bind]
  · simp only [hd, ↓reduceIte]

/--
A poll of a sync handle (or of any ticket with a unit reply), as one case split.
See `wp_poll_awaitUnit` for the form that `wp_run` steps through.
-/
theorem wp_poll_awaitUnit_match (t : Nat) (Q : Post (Option (Res Unit) × Future (Res Unit))) :
    wp (Future.poll (awaitUnit t)) Q w =
      if w.draw.1 = 0 then
        match (polled w.draw.2).reply? t with
        | none => Q.ok (none, awaitUnit t) (polled w.draw.2)
        | some (.unit r) =>
          if r = .Err .invalidHandle then Q.panic
          else Q.ok (some r, M.unreachable) (polled w.draw.2)
        | some _ => Q.panic
      else Q.ok (none, awaitUnit t) w.draw.2 := by
  unfold awaitUnit
  rw [wp_poll_awaitReply_bind]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (polled w.draw.2).reply? t with
    | none => rfl
    | some reply =>
      cases reply with
      | unit r =>
        cases r with
        | Ok u => simp [Reply.error?]
        | Err e => by_cases he : e = .invalidHandle <;> simp [Reply.error?, he]
      | bytes r => cases r <;> simp [Reply.error?]
      | opened r => cases r <;> simp [Reply.error?]
      | names r => cases r <;> simp [Reply.error?]
  · simp only [hd, ↓reduceIte]

/--
A poll of a sync handle, `Future.poll (awaitUnit t)`:

```text
 scheduling draw not 0             (none, awaitUnit t)    Pending whatever t holds
 draw 0, then the oracle completes pending requests as at every poll:
   no reply of t                   (none, awaitUnit t)    the handle is still pending
   reply unit r                    (some r, spent)        r is the one stored reply of t
   reply invalidHandle             panic
   reply of another kind           panic
```
-/
@[wp_simps] theorem wp_poll_awaitUnit (t : Nat)
    (Q : Post (Option (Res Unit) × Future (Res Unit))) :
    wp (Future.poll (awaitUnit t)) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, awaitUnit t) w.draw.2) ∧
        (w.draw.1 = 0 → (polled w.draw.2).reply? t = none →
          Q.ok (none, awaitUnit t) (polled w.draw.2)) ∧
        (∀ r, w.draw.1 = 0 → (polled w.draw.2).reply? t = some (.unit r) → r ≠ .Err .invalidHandle →
          Q.ok (some r, M.unreachable) (polled w.draw.2)) ∧
        (∀ reply, w.draw.1 = 0 → (polled w.draw.2).reply? t = some reply →
          (∀ r, reply = .unit r → r = .Err .invalidHandle) → Q.panic)) := by
  rw [wp_poll_awaitUnit_match]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (polled w.draw.2).reply? t with
    | none => simp
    | some reply =>
      cases reply with
      | unit r => by_cases hr : r = .Err .invalidHandle <;> simp [hr]
      | _ => simp
  · simp [hd]

/-- A poll of a sync handle whose ticket has no reply after the poll's completions. -/
theorem wp_poll_awaitUnit_pending {t : Nat} {Q : Post (Option (Res Unit) × Future (Res Unit))}
    (h : (polled w.draw.2).reply? t = none) :
    wp (Future.poll (awaitUnit t)) Q w =
      if w.draw.1 = 0 then Q.ok (none, awaitUnit t) (polled w.draw.2)
      else Q.ok (none, awaitUnit t) w.draw.2 := by
  rw [wp_poll_awaitUnit_match, h]

/-- A poll of a sync handle whose draw is 0 and whose ticket has a reply after the completions. -/
theorem wp_poll_awaitUnit_ready {t : Nat} {Q : Post (Option (Res Unit) × Future (Res Unit))}
    {r : Res Unit} (hd : w.draw.1 = 0) (h : (polled w.draw.2).reply? t = some (.unit r))
    (hr : r ≠ .Err .invalidHandle) :
    wp (Future.poll (awaitUnit t)) Q w = Q.ok (some r, M.unreachable) (polled w.draw.2) := by
  rw [wp_poll_awaitUnit_match, h]
  simp only [hd, hr, ↓reduceIte]

/--
A poll of a sync handle whose ticket completed before the poll. It returns the stored reply
when the scheduling draw is 0, and is Pending with the same future otherwise: a completed sync
is not always seen at the next single poll.
-/
theorem wp_poll_awaitUnit_done {t : Nat} {Q : Post (Option (Res Unit) × Future (Res Unit))}
    {r : Res Unit} (h : w.reply? t = some (.unit r)) (hr : r ≠ .Err .invalidHandle) :
    wp (Future.poll (awaitUnit t)) Q w =
      if w.draw.1 = 0 then Q.ok (some r, M.unreachable) (polled w.draw.2)
      else Q.ok (none, awaitUnit t) w.draw.2 := by
  have hb := World.reply?_background (fun _ => true) w.draw.2.pending.length w.draw.2 t _ h
  rw [wp_poll_awaitUnit_match, hb]
  simp only [hr, ↓reduceIte]

/--
A poll of a sync handle followed by more code. Pending: the same future. Completed with
`unit r`: the poll goes on in `F r`. The cases are those of `wp_poll_awaitUnit`.
-/
@[wp_simps] theorem wp_poll_awaitUnit_bind (t : Nat) (F : Res Unit → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (awaitUnit t >>= F)) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, awaitUnit t >>= F) w.draw.2) ∧
        (w.draw.1 = 0 → (polled w.draw.2).reply? t = none →
          Q.ok (none, awaitUnit t >>= F) (polled w.draw.2)) ∧
        (∀ r, w.draw.1 = 0 → (polled w.draw.2).reply? t = some (.unit r) → r ≠ .Err .invalidHandle →
          wp (Future.poll (F r)) Q (polled w.draw.2)) ∧
        (∀ reply, w.draw.1 = 0 → (polled w.draw.2).reply? t = some reply →
          (∀ r, reply = .unit r → r = .Err .invalidHandle) → Q.panic)) := by
  have hassoc : awaitUnit t >>= F = awaitReply t >>= fun x =>
      (match x with
        | .unit r => pure r
        | _ => M.unreachable : M (Res Unit)) >>= F := by
    unfold awaitUnit
    rw [bind_assoc]
    rfl
  conv => lhs; rw [hassoc, wp_poll_awaitReply_bind]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (polled w.draw.2).reply? t with
    | none => simp [hassoc]
    | some reply =>
      cases reply with
      | unit r =>
        cases r with
        | Ok u => simp [Reply.error?]
        | Err e => by_cases he : e = .invalidHandle <;> simp [Reply.error?, he]
      | bytes r => cases r <;> simp [Reply.error?]
      | opened r => cases r <;> simp [Reply.error?]
      | names r => cases r <;> simp [Reply.error?]
  · simp [hd, hassoc]

/-- A poll of a sync handle whose result is mapped by `g`, as an error conversion does. -/
@[wp_simps] theorem wp_poll_awaitUnit_map (t : Nat) (g : Res Unit → β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (g <$> awaitUnit t)) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, g <$> awaitUnit t) w.draw.2) ∧
        (w.draw.1 = 0 → (polled w.draw.2).reply? t = none →
          Q.ok (none, g <$> awaitUnit t) (polled w.draw.2)) ∧
        (∀ r, w.draw.1 = 0 → (polled w.draw.2).reply? t = some (.unit r) → r ≠ .Err .invalidHandle →
          Q.ok (some (g r), M.unreachable) (polled w.draw.2)) ∧
        (∀ reply, w.draw.1 = 0 → (polled w.draw.2).reply? t = some reply →
          (∀ r, reply = .unit r → r = .Err .invalidHandle) → Q.panic)) := by
  rw [← bind_pure_comp, wp_poll_awaitUnit_bind]
  simp only [wp_poll_pure]

end handle

section bytes

variable {w : World}

/-- See the section above. -/
local macro "polled " w:term:max : term =>
  `(World.background (fun _ => true) (List.length (World.pending $w)) $w)

/-- A poll of a ticket with a bytes reply, as one case split. See `wp_poll_awaitBytes`. -/
theorem wp_poll_awaitBytes_match (t : Nat)
    (Q : Post (Option (Res Bytes) × Future (Res Bytes))) :
    wp (Future.poll (awaitBytes t)) Q w =
      if w.draw.1 = 0 then
        match (polled w.draw.2).reply? t with
        | none => Q.ok (none, awaitBytes t) (polled w.draw.2)
        | some (.bytes r) =>
          if r = .Err .invalidHandle then Q.panic
          else Q.ok (some r, M.unreachable) (polled w.draw.2)
        | some _ => Q.panic
      else Q.ok (none, awaitBytes t) w.draw.2 := by
  unfold awaitBytes
  rw [wp_poll_awaitReply_bind]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (polled w.draw.2).reply? t with
    | none => rfl
    | some reply =>
      cases reply with
      | bytes r =>
        cases r with
        | Ok u => simp [Reply.error?]
        | Err e => by_cases he : e = .invalidHandle <;> simp [Reply.error?, he]
      | unit r => cases r <;> simp [Reply.error?]
      | opened r => cases r <;> simp [Reply.error?]
      | names r => cases r <;> simp [Reply.error?]
  · simp only [hd, ↓reduceIte]

/--
A poll of a pending read, `Future.poll (awaitBytes t)`. Same cases as `wp_poll_awaitUnit`,
for a ticket whose reply carries bytes.
-/
@[wp_simps] theorem wp_poll_awaitBytes (t : Nat)
    (Q : Post (Option (Res Bytes) × Future (Res Bytes))) :
    wp (Future.poll (awaitBytes t)) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, awaitBytes t) w.draw.2) ∧
        (w.draw.1 = 0 → (polled w.draw.2).reply? t = none →
          Q.ok (none, awaitBytes t) (polled w.draw.2)) ∧
        (∀ r, w.draw.1 = 0 → (polled w.draw.2).reply? t = some (.bytes r) →
          r ≠ .Err .invalidHandle →
          Q.ok (some r, M.unreachable) (polled w.draw.2)) ∧
        (∀ reply, w.draw.1 = 0 → (polled w.draw.2).reply? t = some reply →
          (∀ r, reply = .bytes r → r = .Err .invalidHandle) → Q.panic)) := by
  rw [wp_poll_awaitBytes_match]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (polled w.draw.2).reply? t with
    | none => simp
    | some reply =>
      cases reply with
      | bytes r => by_cases hr : r = .Err .invalidHandle <;> simp [hr]
      | _ => simp
  · simp [hd]

end bytes

end Commonware.Runtime
