import Commonware.Proofs.UtilsTryJoinAllRule
import Commonware.Glue.SyncHandle

/-!
# The generated `try_join_all` over handles of started work

`Writable::recover` (storage/src/journal/segmented/blobs.rs) awaits
`try_join_all(syncs)` over `Vec<Handle<()>>`: each handle is ready with Ok or reads the ticket of
a sync that a seal issued. The generated function (`Extracted/commonware_utils/Funs.lean`) takes
each handle as the future that polls it (`Awaits`). This file proves what its await does,
for every number of handles, over the generated code of both collectors.

```text
 element future of h          Future.ofPoll drop Handle.poll h: one Handle::poll per poll
 ready handle, first poll     a draw: 0 is Ready(Ok), else Pending after the budget yield
 ready handle, second poll    Ready(Ok), no effect
 sync handle, each poll       a draw, a poll of the ticket: Ready(the stored reply) or Pending
 drop of an element           runs nothing: the ticket stays in flight
```

The poll of an element performs only ticket reads (a draw, a poll of a ticket, a yield), so a
world predicate that ticket reads keep holds at every poll boundary.
-/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue

/-! ## Polls that do not stop -/

/-- A tree that a poll runs as a run does: no wait, yield, sleep, lock or rlock. -/
inductive NoStop {α : Type} : Prog α → Prop where
  | ret (a : α) : NoStop (.ret a)
  | panic : NoStop .panic
  | ub : NoStop .ub
  | abort : NoStop .abort
  | div : NoStop .div
  | op (e : Eff) (k : e.Resp → Prog α) (hw : ∀ t, e ≠ .wait t) (hy : e ≠ .yield)
      (hl : ∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) (hs : e ≠ .task .sleep)
      (hk : ∀ r, NoStop (k r)) :
      NoStop (.op e k)

/-- A caught tree stops where the tree does. -/
theorem NoStop.catchPanic {α : Type} {p : Prog α} (h : NoStop p) : NoStop p.catchPanic := by
  induction h with
  | ret a => exact .ret _
  | panic => exact .ret _
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k hw hy hl hs _ ih => exact .op e _ hw hy hl hs ih

/-- The outcome of a run, read as the outcome of a poll that does not stop. -/
def asPoll {α : Type} : Outcome α → Outcome (Option α × Prog α)
  | .ok a w => .ok (some a, .ret a) w
  | .panic => .panic
  | .ub => .ub
  | .crash w => .crash w
  | .div => .div

theorem NoStop.pollTree {α : Type} {p : Prog α} (h : NoStop p) (w : World) :
    p.pollTree w = asPoll (p.run w) := by
  induction h generalizing w with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k hw hy hl hs hk ih =>
    rw [Prog.pollTree_op e k w hw hl hy hs, Prog.run_op]
    cases w.exec e with
    | next r w' => exact ih r w'
    | crash w' => rfl
    | hang => rfl

theorem NoStop.bind {α β : Type} {p : Prog α} {f : α → Prog β} (hp : NoStop p)
    (hf : ∀ a, NoStop (f a)) : NoStop (p.bind f) := by
  induction hp with
  | ret a => exact hf a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k hw hy hl hs _ ih => exact .op e _ hw hy hl hs ih

theorem noStop_pollGo {α : Type} (p : Prog α) (path : List Prog.Answer) :
    NoStop (Prog.pollGo p path) := by
  induction p generalizing path with
  | ret a => exact .ret _
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | mark m q ih => rw [Prog.pollGo]; exact ih path
  | op e k ih =>
    cases e with
    | wait t =>
      rw [Prog.pollGo]
      refine .op _ _ (by simp) (by simp) (by simp) (by simp) fun d => ?_
      split
      · refine .op _ _ (by simp) (by simp) (by simp) (by simp) fun r => ?_
        cases r with
        | some reply => exact ih _ _
        | none => exact .ret _
      · exact .ret _
    | yield => rw [Prog.pollGo]; exact .ret _
    | task op =>
      cases op with
      | sleep => rw [Prog.pollGo]; exact .ret _
      | panicking =>
        rw [Prog.pollGo]; exact .op _ _ (by simp) (by simp) (by simp) (by simp) fun r => ih _ _
    | cell c =>
      cases c with
      | lock id =>
        rw [Prog.pollGo]
        refine .op _ _ (by simp) (by simp) (by simp) (by simp) fun d => ?_
        split
        · refine .op _ _ (by simp) (by simp) (by simp) (by simp) fun r => ?_
          rcases r with _ | _ | v
          · exact ih _ _
          · exact .ret _
          · exact ih _ _
        · exact .ret _
      | rlock id =>
        rw [Prog.pollGo]
        refine .op _ _ (by simp) (by simp) (by simp) (by simp) fun d => ?_
        split
        · refine .op _ _ (by simp) (by simp) (by simp) (by simp) fun r => ?_
          rcases r with _ | _ | v
          · exact ih _ _
          · exact .ret _
          · exact ih _ _
        · exact .ret _
      | _ => rw [Prog.pollGo]; exact .op _ _ (by simp) (by simp) (by simp) (by simp) fun r => ih _ _
    | _ => rw [Prog.pollGo]; exact .op _ _ (by simp) (by simp) (by simp) (by simp) fun r => ih _ _

theorem exists_run_of_result {α : Type} {m : M α} {w w' : World} {a : α}
    (h : m.result w = .ok a w') : ∃ n, m.run n w = .ok a w' := by
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    exact ⟨n, (M.result_eq_run m w n hn).symm.trans h⟩
  · rw [M.result_eq_div m w (fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩)] at h
    cases h

/-- A run that ends at some fuel ends the same way at every larger fuel. -/
theorem run_of_le {α : Type} {m : M α} {w w' : World} {a : α} {n N : Nat} (hn : n ≤ N)
    (h : m.run n w = .ok a w') : m.run N w = .ok a w' := by
  rw [M.run_stable m w hn (by rw [h]; exact fun hc => nomatch hc), h]

/-! ## A future that returned owes nothing -/

/-- The rest of a future after the poll that returned `t`: the spent future (`M.pollRest`),
up to cofinal equality. Its poll panics and its drop runs nothing. -/
def RestDone {T : Type} (_t : T) (rest : Future T) : Prop :=
  M.CofinalEq rest M.unreachable

/-- Dropping the rest of a future that returned runs nothing. -/
theorem RestDone.wp_cancel {T : Type} {t : T} {rest : Future T} (h : RestDone t rest)
    (Q : Post Unit) (w : World) : wp (M.cancel rest) Q w ↔ Q.ok () w := by
  rw [M.CofinalEq.wp_iff (M.CofinalEq.cancel h)]
  unfold wp
  rw [show (M.cancel (M.unreachable : Future T)).result w = .ok () w from
    M.result_of_run fun _ => rfl]
  rfl

/-- Two computations whose unfoldings agree from some fuel on are cofinally equivalent. -/
theorem cofinal_of_eventually {α : Type} {f g : M α} (N : Nat)
    (h : ∀ k, N ≤ k → f.tree k = g.tree k) : M.CofinalEq f g := by
  constructor
  · intro n
    refine ⟨max n N, ?_⟩
    rw [← h _ (Nat.le_max_right n N)]
    exact f.mono_le (Nat.le_max_left n N)
  · intro n
    refine ⟨max n N, ?_⟩
    rw [h _ (Nat.le_max_right n N)]
    exact g.mono_le (Nat.le_max_left n N)


/-! ## One poll of the future of a hand-written poll -/

private theorem eq_ret_of_le' {α : Type} {a : α} {p : Prog α} (h : (Prog.ret a).le p) :
    p = .ret a := by
  cases h; rfl

/-- A poll that returns at some fuel returns the same way, on the same path, at every larger
one. -/
private theorem pollTree_stable' {α : Type} {m : M α} {n : Nat} {w w' : World} {a : α}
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
    have hx := eq_ret_of_le' hle
    simp only at hx
    exact ⟨by rw [hx], hpath.symm⟩
  | panic => rw [hpm] at heq; simp at heq
  | ub => rw [hpm] at heq; simp at heq
  | crash _ => rw [hpm] at heq; simp at heq
  | div => rw [hpm] at heq; simp at heq

/-- The tree of `Future.ofPoll` at fuel `m + 1`, one poll unfolded. -/
private theorem ofPoll_tree' {S T : Type} (drop : S → M Unit) (poll : PollFn S T) (s : S)
    (m : Nat) :
    (Future.ofPoll drop poll s).tree (m + 1) =
      .mark (.push ((drop s).tree (m + 1)).toCleanup) (.mark .here (.mark .pop
        (((poll s).tree (m + 1)).bind fun x =>
          match x.1 with
          | .Ready t => ((drop x.2).tree (m + 1)).bind fun _ => .ret t
          | .Pending => .mark (.push ((drop x.2).tree (m + 1)).toCleanup)
              (.op (.task .sleep) fun _ => .mark .pop
                (rustLoop.go (ofPollStep drop poll) (m + 1) m x.2))
          | .Panicked =>
              (Prog.unwindRun [((drop x.2).tree (m + 1)).toCleanup]).bind fun _ => .panic))) := by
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
One poll of `Future.ofPoll drop poll s` when `poll s` answers `Ready t` with state `s'` and
the drop of `s'` returns, both at fuel `n` and passing no scope mark. The poll returns
`some t` in the world after the drop, and the rest is the spent future.
-/
theorem pollOnce_ofPoll_ready' {S T : Type} {drop : S → M Unit} {poll : PollFn S T} {s s' : S}
    {t : T} {n : Nat} {w w' w'' : World}
    (hp : ((poll s).tree n).pollTree w = .ok (some (.Ready t, s'), .ret (.Ready t, s')) w')
    (hd : ((drop s').tree n).pollTree w' = .ok (some (), .ret ()) w'') :
    ∃ rest : Future T,
      (Future.poll (Future.ofPoll drop poll s)).result w = .ok (some t, rest) w'' ∧
      RestDone t rest := by
  have hpoll : ∀ k, n ≤ k → ((Future.ofPoll drop poll s).tree (k + 1)).pollTree w =
      .ok (some t, .mark (.push ((drop s).tree (k + 1)).toCleanup) (.mark .pop (.ret t))) w'' := by
    intro k hk
    have hp1 := (pollTree_stable' hp (k + 1) (by omega)).1
    have hd1 := (pollTree_stable' hd (k + 1) (by omega)).1
    rw [ofPoll_tree']
    simp only [Prog.pollTree, Prog.pollTree_bind, hp1, hd1]
    rfl
  have hpath : ∀ k, n ≤ k → ((Future.ofPoll drop poll s).tree (k + 1)).pollPath w =
      ((poll s).tree n).pollPath w ++ ((drop s').tree n).pollPath w' := by
    intro k hk
    obtain ⟨hp1, hpp1⟩ := pollTree_stable' hp (k + 1) (by omega)
    obtain ⟨hd1, hdp1⟩ := pollTree_stable' hd (k + 1) (by omega)
    rw [ofPoll_tree']
    simp only [Prog.pollPath, Prog.pollPath_bind, hp1, hd1, hpp1, hdp1]
    simp
  refine ⟨M.unreachable, ?_, M.CofinalEq.refl _⟩
  rw [M.result_pollOnce (Future.ofPoll drop poll s) (n + 1) w
    (by rw [hpoll n (Nat.le_refl n)]; simp), hpoll n (Nat.le_refl n)]
  rfl

/-- What the drop of a finished state must give for `wp_poll_ofPoll`. -/
def readyDropPost {T : Type} (Q : Post (Option T × Future T)) (t : T) : Post Unit where
  ok _ w'' := ∀ rest : Future T, RestDone t rest → Q.ok (some t, rest) w''
  panic := False
  crash _ := False
  div := False

/-- What one poll of the state must give for `wp_poll_ofPoll`. -/
def ofPollStepPost {S T : Type} (drop : S → M Unit) (poll : PollFn S T) (s : S)
    (Q : Post (Option T × Future T)) : Post (PollOut T × S) where
  ok x w' := match x.1 with
    | .Pending => ∀ rest : Future T, M.CofinalEq rest
        (M.withDrop (drop s) (pure ()) >>= fun _ => Future.ofPoll drop poll x.2) →
        Q.ok (none, rest) w'
    | .Ready t => (∀ n, NoStop ((drop x.2).tree n)) ∧ wp (drop x.2) (readyDropPost Q t) w'
    | .Panicked => False
  panic := False
  crash _ := False
  div := False

/--
One poll of the future of a hand-written poll, when its poll and the drops of its state run
without stopping (`NoStop`) and neither panics, crashes nor runs forever. Pending: the rest is
the future of the new state behind the scope of the old one. Ready: the drop of the state ran,
and the rest is the spent future, which owes nothing.
-/
theorem wp_poll_ofPoll {S T : Type} {drop : S → M Unit} {poll : PollFn S T} {s : S}
    (hns : ∀ n, NoStop ((poll s).tree n)) {Q : Post (Option T × Future T)} {w : World}
    (h : wp (poll s) (ofPollStepPost drop poll s Q) w) :
    wp (Future.poll (Future.ofPoll drop poll s)) Q w := by
  unfold wp at h
  cases hr : (poll s).result w with
  | panic => rw [hr] at h; exact absurd h id
  | ub => rw [hr] at h; exact absurd h id
  | crash _ => rw [hr] at h; exact absurd h id
  | div => rw [hr] at h; exact absurd h id
  | ok x w' =>
    rw [hr] at h
    obtain ⟨p, s'⟩ := x
    obtain ⟨n, hn⟩ := exists_run_of_result hr
    have htree : ∀ N, n ≤ N →
        ((poll s).tree N).pollTree w = .ok (some (p, s'), .ret (p, s')) w' := fun N hN => by
      rw [(hns N).pollTree w]
      have := run_of_le hN hn
      unfold M.run at this
      rw [this]; rfl
    cases p with
    | Pending =>
      obtain ⟨rest, hres, heq⟩ :=
        pollOnce_ofPoll_pending (drop := drop) (htree n (Nat.le_refl n))
      unfold wp
      rw [hres]
      exact h rest heq
    | Ready t =>
      change (∀ n, NoStop ((drop s').tree n)) ∧ wp (drop s') (readyDropPost Q t) w' at h
      obtain ⟨hnd, h⟩ := h
      unfold wp at h
      cases hd : (drop s').result w' with
      | panic => rw [hd] at h; exact absurd h id
      | ub => rw [hd] at h; exact absurd h id
      | crash _ => rw [hd] at h; exact absurd h id
      | div => rw [hd] at h; exact absurd h id
      | ok u w'' =>
        rw [hd] at h
        obtain ⟨n2, hn2⟩ := exists_run_of_result hd
        have hdtree : ((drop s').tree (max n n2)).pollTree w' = .ok (some (), .ret ()) w'' := by
          rw [(hnd _).pollTree w']
          have := run_of_le (Nat.le_max_right n n2) hn2
          unfold M.run at this
          rw [this]
          rfl
        obtain ⟨rest, hres, hret⟩ := pollOnce_ofPoll_ready' (drop := drop)
          (htree _ (Nat.le_max_left n n2)) hdtree
        unfold wp
        rw [hres]
        exact h rest hret
    | Panicked => exact h.elim

end Commonware.Proofs.TryJoinAll


/-! ## Handles: the element futures of the join -/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue

/-- The output of the await of a `Handle<()>`. -/
abbrev HRes := core.result.Result Unit commonware_runtime.Error

/-- `Handle<()>`. -/
abbrev UnitH := commonware_runtime.utils.handle.Handle Unit

/-- The handle `Handle::ready(Ok(()))`. -/
abbrev readyH : UnitH := ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩

/-- The future that the join polls for the handle `h`: its poll, as the iterator of `Awaits`
hands it out. -/
abbrev elemOf (h : UnitH) : Future HRes :=
  Future.ofPoll core.mem.drop_glue commonware_runtime.utils.handle.Handle.poll h

/-- A future behind the scope of an earlier poll of the handle `h`. -/
def behind (h : UnitH) (f : Future HRes) : Future HRes :=
  M.withDrop (core.mem.drop_glue h) (pure ()) >>= fun _ => f

theorem noStop_branchPoll {α : Type} (f : Future α) (n : Nat) :
    NoStop ((Future.branchPoll f).tree n) := by
  show NoStop ((((Prog.pollGo (f.tree n) []).bind fun x =>
    .ret (x.1, f.pollRest x)).catchPanic).bind _)
  refine NoStop.bind (NoStop.catchPanic (NoStop.bind (noStop_pollGo _ _) fun _ => .ret _))
    fun x => ?_
  rcases x with _ | ⟨_ | _, _⟩ <;> exact .ret _

theorem noStop_handlePoll {T : Type} (h : commonware_runtime.utils.handle.Handle T) (n : Nat) :
    NoStop ((commonware_runtime.utils.handle.Handle.poll h).tree n) := by
  show NoStop (((Future.branchPoll h.fut).tree n).bind _)
  exact NoStop.bind (noStop_branchPoll _ _) fun x => by
    rcases x with ⟨p, rest⟩
    cases p <;> exact .ret _

/-- One poll of a handle is one poll of its future. A ready poll leaves the spent handle. A
panic of the future is handed back with the spent handle, at a world no post names. -/
theorem wp_handlePoll {T : Type} (h : commonware_runtime.utils.handle.Handle T)
    (Q : Post (PollOut (core.result.Result T commonware_runtime.Error) ×
      commonware_runtime.utils.handle.Handle T)) (w : World)
    (hq : wp (Future.poll h.fut) { Q with
      ok := (fun x w' => Q.ok (match x.1 with
        | some a => (.Ready a, .spent) | none => (.Pending, ⟨x.2⟩)) w'),
      panic := ∀ w', Q.ok (.Panicked, .spent) w' } w) :
    wp (commonware_runtime.utils.handle.Handle.poll h) Q w := by
  unfold commonware_runtime.utils.handle.Handle.poll Future.branchPoll
  rw [wp_bind, wp_bind]
  refine M.wp_catchPanic _ _ w (wp_mono hq ?_ (fun hp w' => ?_) (fun _ => id) id)
  · rintro ⟨o, rest⟩ w' hq
    cases o <;> simpa [Post.caught, wp_pure] using hq
  · simpa [Post.caught, wp_pure] using hp w'

/-- A poll of a future behind a scope: a rest of a poll that stopped stays behind the scope, a
poll that returned leaves the spent future. -/
theorem poll_behind (h : UnitH) (f : Future HRes) :
    Future.poll (behind h f) = (Future.poll f >>= fun x => pure (x.1, M.mapRest (behind h) x)) :=
  M.pollOnce_withDrop_pure_bind _ (fun _ => f)

theorem cofinal_behind {f g : Future HRes} (h : UnitH) (hfg : M.CofinalEq f g) :
    M.CofinalEq (behind h f) (behind h g) := by
  have key : ∀ {a b : Future HRes}, (∀ n, ∃ k, (a.tree n).le (b.tree k)) →
      ∀ n, ∃ k, ((behind h a).tree n).le ((behind h b).tree k) := by
    intro a b hab n
    obtain ⟨k, hk⟩ := hab n
    refine ⟨max n k, ?_⟩
    show Prog.le (.mark _ (.mark .pop (a.tree n))) (.mark _ (.mark .pop (b.tree (max n k))))
    exact .mark _ _ (.push (Prog.toCleanup_le ((core.mem.drop_glue h).mono_le
      (Nat.le_max_left n k)))) (.mark _ _ .pop
        (Prog.le_trans hk (b.mono_le (Nat.le_max_right n k))))
  exact ⟨key hfg.1, key hfg.2⟩

/-- A poll of a future cofinally equal to `g` answers what a poll of `g` answers, with a rest
cofinally equal to the rest of `g`. -/
theorem wp_poll_of_cofinal {α : Type} {f g : Future α} (hfg : M.CofinalEq f g)
    {Q : Post (Option α × Future α)} {w : World}
    (h : wp (Future.poll g)
      { Q with ok := fun x w' => ∀ r, M.CofinalEq r x.2 → Q.ok (x.1, r) w' }
      w) :
    wp (Future.poll f) Q w := by
  have hrel := hfg.pollOnce_rel w
  unfold wp at h ⊢
  cases hf : (M.pollOnce f).result w with
  | ok x w1 =>
    cases hg : (M.pollOnce g).result w with
    | ok y w2 =>
      rw [hf, hg] at hrel
      rcases x with ⟨o1, r1⟩
      rcases y with ⟨o2, r2⟩
      obtain ⟨rfl, rfl, hc⟩ := hrel
      rw [hg] at h
      exact h r1 hc
    | _ => rw [hf, hg] at hrel; exact hrel.elim
  | panic =>
    cases hg : (M.pollOnce g).result w <;> rw [hf, hg] at hrel <;> try exact hrel.elim
    rw [hg] at h; exact h
  | ub =>
    cases hg : (M.pollOnce g).result w <;> rw [hf, hg] at hrel <;> try exact hrel.elim
    rw [hg] at h; exact h
  | crash w1 =>
    cases hg : (M.pollOnce g).result w <;> rw [hf, hg] at hrel <;> try exact hrel.elim
    rw [hg] at h; rw [hrel]; exact h
  | div =>
    cases hg : (M.pollOnce g).result w <;> rw [hf, hg] at hrel <;> try exact hrel.elim
    rw [hg] at h; exact h

/-! ### The handle of a started sync -/

/-- One poll of the handle of a started sync: pending with the same handle, or ready with the
stored reply converted. Every world it passes is one a draw and a poll of a ticket reach, so a
predicate `J` that ticket reads keep holds there. It never panics, crashes or runs forever. -/
theorem wp_handlePoll_sync {J : World → Prop} (hJ : World.Stable Eff.TicketRead J)
    {t bid m : Nat} {v0 : Bytes} {w : World} (h : SyncTicket t bid m v0 w) (hw : J w)
    (Q : Post (PollOut HRes × UnitH))
    (hp : ∀ w', SyncTicket t bid m v0 w' → J w' → Q.ok (.Pending, syncHandle t) w')
    (hr : ∀ r w', SyncTicket t bid m v0 w' → J w' → w'.reply? t = some (.unit r) →
      Q.ok (.Ready (resOf id r), .spent) w') :
    wp (commonware_runtime.utils.handle.Handle.poll (syncHandle t)) Q w := by
  have hd := h.draw
  have hb := hd.background (fun _ => true) w.draw.2.pending.length
  have jd : J w.draw.2 := hJ.next .draw trivial w _ _ hw rfl
  have jb : J (w.draw.2.background (fun _ => true) w.draw.2.pending.length) :=
    hJ.next (.poll t) trivial w.draw.2 _ _ jd rfl
  unfold commonware_runtime.utils.handle.Handle.poll Future.branchPoll
  rw [wp_bind, wp_bind]
  refine M.wp_catchPanic _ _ w ?_
  show wp (Future.poll (awaitUnit t >>= fun r => pure (resOf id r))) _ w
  rw [wp_poll_awaitUnit_bind]
  refine ⟨fun _ => ?_, fun _ _ => ?_, fun r _ hrep _ => ?_, fun reply _ hrep hbad => ?_⟩
  · simp only [Post.caught, Post.bind, wp_pure]
    exact hp _ hd jd
  · simp only [Post.caught, Post.bind, wp_pure]
    exact hp _ hb jb
  · simp only [wp_poll_pure, Post.caught, Post.bind, wp_pure]
    exact hr r _ hb jb hrep
  · rcases hb.reply_cases with hn | hok | ⟨e, he, herr⟩
    · rw [hrep] at hn; cases hn
    · rw [hrep] at hok; cases hok; cases hbad _ rfl
    · rw [hrep] at herr; cases herr; exact absurd (by cases hbad _ rfl; rfl) he

theorem cancel_pure {α : Type} (a : α) : M.cancel (pure a : M α) = pure () := M.ext fun _ => rfl

/-- One poll of the element future of the handle of a started sync. -/
theorem wp_poll_elem_sync {J : World → Prop} (hJ : World.Stable Eff.TicketRead J)
    {t bid m : Nat} {v0 : Bytes} {w : World} (h : SyncTicket t bid m v0 w) (hw : J w)
    (Q : Post (Option HRes × Future HRes))
    (hp : ∀ w' rest, SyncTicket t bid m v0 w' → J w' →
      M.CofinalEq rest (behind (syncHandle t) (elemOf (syncHandle t))) → Q.ok (none, rest) w')
    (hr : ∀ r w' rest, SyncTicket t bid m v0 w' → J w' → w'.reply? t = some (.unit r) →
      RestDone (resOf id r) rest → Q.ok (some (resOf id r), rest) w') :
    wp (Future.poll (elemOf (syncHandle t))) Q w := by
  apply wp_poll_ofPoll (noStop_handlePoll _)
  apply wp_handlePoll_sync hJ h hw
  · intro w' hs hj rest heq
    exact hp w' rest hs hj heq
  · intro r w' hs hj hrep
    have hd : core.mem.drop_glue (commonware_runtime.utils.handle.Handle.spent : UnitH) =
        (pure () : M Unit) := M.ext fun _ => rfl
    refine ⟨fun n => by dsimp only; rw [hd]; exact .ret _, ?_⟩
    dsimp only
    rw [hd, wp_pure]
    intro rest hret
    exact hr r w' rest hs hj hrep hret

/-- The element future of `h` behind `k` scopes of earlier polls. -/
def behindN (h : UnitH) : Nat → Future HRes
  | 0 => elemOf h
  | k + 1 => behind h (behindN h k)

/-- A rest of the element future of the handle of the sync with ticket `t`. -/
def SyncRest (t : Nat) (f : Future HRes) : Prop :=
  ∃ k, M.CofinalEq f (behindN (syncHandle t) k)

theorem wp_poll_behindN {J : World → Prop} (hJ : World.Stable Eff.TicketRead J)
    {t bid m : Nat} {v0 : Bytes} {w : World} (h : SyncTicket t bid m v0 w) (hw : J w)
    (k : Nat) (Q : Post (Option HRes × Future HRes))
    (hp : ∀ w' rest, SyncTicket t bid m v0 w' → J w' → SyncRest t rest →
      Q.ok (none, rest) w')
    (hr : ∀ r w' rest, SyncTicket t bid m v0 w' → J w' → w'.reply? t = some (.unit r) →
      RestDone (resOf id r) rest → Q.ok (some (resOf id r), rest) w') :
    wp (Future.poll (behindN (syncHandle t) k)) Q w := by
  induction k generalizing Q with
  | zero =>
    apply wp_poll_elem_sync hJ h hw
    · intro w' rest hs hj heq
      exact hp w' rest hs hj ⟨1, heq⟩
    · exact hr
  | succ k ih =>
    show wp (Future.poll (behind _ (behindN _ k))) Q w
    rw [poll_behind, wp_bind]
    apply ih
    · intro w' rest hs hj ⟨j, hjr⟩
      show wp (pure _) Q w'
      rw [wp_pure]
      exact hp w' _ hs hj ⟨j + 1, cofinal_behind _ hjr⟩
    · intro r w' rest hs hj hrep hret
      show wp (pure _) Q w'
      rw [wp_pure]
      exact hr r w' _ hs hj hrep hret

/-- One poll of a rest of the element future of the handle of a started sync. Pending: another
such rest. Ready: the stored reply, converted, and a rest that owes nothing. Never panics,
crashes or runs forever. -/
theorem wp_poll_syncRest {J : World → Prop} (hJ : World.Stable Eff.TicketRead J)
    {t bid m : Nat} {v0 : Bytes} {w : World} {f : Future HRes}
    (hf : SyncRest t f) (h : SyncTicket t bid m v0 w) (hw : J w)
    (Q : Post (Option HRes × Future HRes))
    (hp : ∀ w' rest, SyncTicket t bid m v0 w' → J w' → SyncRest t rest →
      Q.ok (none, rest) w')
    (hr : ∀ r w' rest, SyncTicket t bid m v0 w' → J w' → w'.reply? t = some (.unit r) →
      RestDone (resOf id r) rest → Q.ok (some (resOf id r), rest) w') :
    wp (Future.poll f) Q w := by
  obtain ⟨k, hk⟩ := hf
  apply wp_poll_of_cofinal hk
  apply wp_poll_behindN hJ h hw k
  · intro w' rest hs hj ⟨j, hjr⟩ r hrr
    exact hp w' r hs hj ⟨j, hrr.trans hjr⟩
  · intro r0 w' rest hs hj hrep hret r hrr
    exact hr r0 w' r hs hj hrep (hrr.trans hret)

theorem cancel_tree_behindN (t : Nat) (k n : Nat) :
    (M.cancel (behindN (syncHandle t) k)).tree n = .ret () := by
  induction k with
  | zero => rfl
  | succ k ih =>
    show ((behind _ (behindN _ k)).tree n).cancel [] = .ret ()
    show Prog.cancel (.mark _ (.mark .pop ((behindN _ k).tree n))) [] = .ret ()
    exact ih

/-- A drop of a rest of the element future of a sync handle runs nothing: the handle of a
started sync owes no cleanup, and dropping it leaves the request in flight. -/
theorem wp_cancel_syncRest {t : Nat} {f : Future HRes} (hf : SyncRest t f) (Q : Post Unit)
    (w : World) : wp (M.cancel f) Q w ↔ Q.ok () w := by
  obtain ⟨k, hk⟩ := hf
  rw [M.CofinalEq.wp_iff (M.CofinalEq.cancel hk)]
  have : (M.cancel (behindN (syncHandle t) k)).result w = .ok () w :=
    M.result_of_run fun n => by unfold M.run; rw [cancel_tree_behindN]; rfl
  unfold wp
  rw [this]
  rfl

end Commonware.Proofs.TryJoinAll


/-! ### The handle `Handle::ready(Ok(()))` -/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue

/-- The completion of `Handle::ready(Ok(()))`. -/
abbrev readyOkFut : Future HRes := commonware_runtime.utils.handle.Handle.readyFut (.Ok ())

/-- What is left of the completion of a ready handle once a poll returned its result: two
closed scopes. -/
def readyDoneTree : Prog HRes :=
  .mark (.push (Prog.ret ()).toCleanup) (.mark .pop
    (.mark (.push (Prog.ret ()).toCleanup) (.mark .pop (.ret (.Ok ())))))

/-- What is left of it after the yield of the budget check. -/
def readyWaitTree : Prog HRes :=
  .mark (.push (Prog.ret ()).toCleanup) (.mark .pop
    (.mark (.push (Prog.ret ()).toCleanup) (.mark .here (.mark .pop (.ret (.Ok ()))))))

theorem readyOk_pollTree_zero (w : World) (n : Nat) (h : w.draw.1 = 0) :
    (readyOkFut.tree n).pollTree w = .ok (some (.Ok ()), readyDoneTree) w.draw.2 := by
  simp only [readyOkFut, commonware_runtime.utils.handle.Handle.readyFut,
    commonware_runtime.utils.handle.Handle.coopYield, M.onDrop, M.withDrop]
  simp [Prog.pollTree, M.draw, M.lift, World.exec, h, Prog.markRest, readyDoneTree]

theorem readyOk_pollTree_pos (w : World) (n : Nat) (h : w.draw.1 ≠ 0) :
    (readyOkFut.tree n).pollTree w = .ok (none, readyWaitTree) w.draw.2 := by
  simp only [readyOkFut, commonware_runtime.utils.handle.Handle.readyFut,
    commonware_runtime.utils.handle.Handle.coopYield, M.onDrop, M.withDrop]
  simp [Prog.pollTree, M.draw, M.lift, M.yield, World.exec, h, Prog.markRest, readyWaitTree]

theorem readyOk_path_zero (w : World) (n : Nat) (h : w.draw.1 = 0) :
    (readyOkFut.tree n).pollPath w = [⟨.draw, 0⟩] := by
  simp only [readyOkFut, commonware_runtime.utils.handle.Handle.readyFut,
    commonware_runtime.utils.handle.Handle.coopYield, M.onDrop, M.withDrop]
  simp [Prog.pollPath, M.draw, M.lift, M.yield, World.exec, h]

theorem readyOk_path_pos (w : World) (n : Nat) (h : w.draw.1 ≠ 0) :
    (readyOkFut.tree n).pollPath w = [⟨.draw, w.draw.1⟩, ⟨.yield, ()⟩] := by
  simp only [readyOkFut, commonware_runtime.utils.handle.Handle.readyFut,
    commonware_runtime.utils.handle.Handle.coopYield, M.onDrop, M.withDrop]
  simp [Prog.pollPath, M.draw, M.lift, M.yield, World.exec, h]

theorem readyOk_after_zero : readyOkFut.after [⟨.draw, 0⟩] = M.lift readyDoneTree :=
  M.ext fun n => by
    simp only [readyOkFut, commonware_runtime.utils.handle.Handle.readyFut,
      commonware_runtime.utils.handle.Handle.coopYield, M.onDrop, M.withDrop, M.tree_after]
    simp [Prog.follow, M.draw, M.lift, M.yield, readyDoneTree]

theorem readyOk_after_pos {d : Nat} (hd : d ≠ 0) :
    readyOkFut.after [⟨.draw, d⟩, ⟨.yield, ()⟩] = M.lift readyWaitTree :=
  M.ext fun n => by
    simp only [readyOkFut, commonware_runtime.utils.handle.Handle.readyFut,
      commonware_runtime.utils.handle.Handle.coopYield, M.onDrop, M.withDrop, M.tree_after]
    simp [Prog.follow, M.draw, M.lift, M.yield, hd, readyWaitTree]

/-- One poll of the completion of a ready handle: the budget check draws. A draw of 0 returns
Ok, any other answer stops at the yield. -/
theorem wp_poll_readyOk (Q : Post (Option HRes × Future HRes)) (w : World) :
    wp (Future.poll readyOkFut) Q w ↔
      (w.draw.1 = 0 → Q.ok (some (.Ok ()), M.unreachable) w.draw.2) ∧
      (w.draw.1 ≠ 0 → Q.ok (none, M.lift readyWaitTree) w.draw.2) := by
  by_cases h : w.draw.1 = 0
  · rw [wp_poll_of_tree readyOkFut Q w 0 (by rw [readyOk_pollTree_zero w 0 h]; simp),
      readyOk_pollTree_zero w 0 h]
    simp only [M.pollRest_some]
    exact ⟨fun hq => ⟨fun _ => hq, fun hc => absurd h hc⟩, fun hq => hq.1 h⟩
  · rw [wp_poll_of_tree readyOkFut Q w 0 (by rw [readyOk_pollTree_pos w 0 h]; simp),
      readyOk_pollTree_pos w 0 h]
    simp only [readyOk_path_pos w 0 h, M.pollRest_none, readyOk_after_pos h]
    exact ⟨fun hq => ⟨fun hc => absurd hc h, fun _ => hq⟩, fun hq => hq.2 h⟩

/-- The poll after the budget yield returns Ok, with no effect. -/
theorem wp_poll_readyWait (Q : Post (Option HRes × Future HRes)) (w : World) :
    wp (Future.poll (M.lift readyWaitTree)) Q w ↔
      Q.ok (some (.Ok ()), M.unreachable) w := by
  rw [wp_poll_lift]
  simp [readyWaitTree, Prog.pollTree, Prog.markRest]

theorem cancel_readyDone : M.cancel (M.lift readyDoneTree) = pure () := M.ext fun _ => rfl

theorem cancel_readyWait : M.cancel (M.lift readyWaitTree) = pure () := M.ext fun _ => rfl

theorem cancel_readyOk : M.cancel readyOkFut = pure () :=
  M.ext fun n => by
    simp only [readyOkFut, commonware_runtime.utils.handle.Handle.readyFut,
      commonware_runtime.utils.handle.Handle.coopYield, M.onDrop, M.withDrop, M.cancel]
    simp [Prog.cancel, Prog.runAll, Prog.toCleanup]

/-- The handle of the rest of a ready completion after the budget yield. -/
abbrev readyWaitH : UnitH := ⟨M.lift readyWaitTree⟩

/-- A rest of the element future of the ready handle: unpolled, or after the budget yield. -/
def ReadyRest (f : Future HRes) : Prop :=
  M.CofinalEq f (elemOf readyH) ∨ M.CofinalEq f (behind readyH (elemOf readyWaitH))

theorem drop_readyH : core.mem.drop_glue readyH = (pure () : M Unit) := cancel_readyOk

theorem drop_readyWaitH : core.mem.drop_glue readyWaitH = (pure () : M Unit) := cancel_readyWait

theorem drop_readyDoneH :
    core.mem.drop_glue (⟨M.lift readyDoneTree⟩ : UnitH) = (pure () : M Unit) :=
  cancel_readyDone

/-- One poll of a rest of the element future of the ready handle. The first poll draws: 0 is
Ready(Ok), any other answer is Pending with the rest after the budget yield. The poll after it
is Ready(Ok) with no effect. A predicate `J` that ticket reads keep holds where it stops. Never
panics, crashes or runs forever. -/
theorem wp_poll_readyRest {J : World → Prop} (hJ : World.Stable Eff.TicketRead J) {w : World}
    (hw : J w) {f : Future HRes} (hf : ReadyRest f) (Q : Post (Option HRes × Future HRes))
    (hp : ∀ w' rest, J w' → ReadyRest rest → Q.ok (none, rest) w')
    (hr : ∀ w' rest, J w' → RestDone (.Ok ()) rest → Q.ok (some (.Ok ()), rest) w') :
    wp (Future.poll f) Q w := by
  have jd : J w.draw.2 := hJ.next .draw trivial w _ _ hw rfl
  rcases hf with hf | hf
  · apply wp_poll_of_cofinal hf
    apply wp_poll_ofPoll (noStop_handlePoll _)
    refine wp_handlePoll _ _ _ ?_
    rw [wp_poll_readyOk]
    refine ⟨fun _ => ⟨fun n => ?_, ?_⟩, fun _ => ?_⟩
    · show NoStop ((core.mem.drop_glue (⟨M.lift readyDoneTree⟩ : UnitH)).tree n)
      rw [drop_readyDoneH]; exact .ret _
    · show wp (core.mem.drop_glue (⟨M.lift readyDoneTree⟩ : UnitH)) _ _
      rw [drop_readyDoneH, wp_pure]
      intro rest hd r hrr
      exact hr _ r jd (hrr.trans hd)
    · intro rest heq r hrr
      exact hp _ r jd (.inr (hrr.trans heq))
  · apply wp_poll_of_cofinal hf
    rw [poll_behind, wp_bind]
    apply wp_poll_ofPoll (noStop_handlePoll _)
    refine wp_handlePoll _ _ _ ?_
    rw [wp_poll_readyWait]
    refine ⟨fun n => ?_, ?_⟩
    · show NoStop ((core.mem.drop_glue (⟨M.lift readyDoneTree⟩ : UnitH)).tree n)
      rw [drop_readyDoneH]; exact .ret _
    · show wp (core.mem.drop_glue (⟨M.lift readyDoneTree⟩ : UnitH)) _ _
      rw [drop_readyDoneH, wp_pure]
      intro rest hd
      show wp (pure _) _ w
      rw [wp_pure]
      intro r hrr
      exact hr _ r hw (hrr.trans hd)

theorem cancel_elemOf_tree (h : UnitH) (n : Nat) :
    (M.cancel (elemOf h)).tree n = Prog.runAll [((core.mem.drop_glue h).tree n).toCleanup] := rfl

/-- Dropping a rest of the element future of the ready handle runs nothing. -/
theorem wp_cancel_readyRest {f : Future HRes} (hf : ReadyRest f) (Q : Post Unit) (w : World) :
    wp (M.cancel f) Q w ↔ Q.ok () w := by
  have key : ∀ g : Future HRes, (∀ n, (M.cancel g).tree n = .ret ()) → M.CofinalEq f g →
      (wp (M.cancel f) Q w ↔ Q.ok () w) := by
    intro g hg he
    rw [M.CofinalEq.wp_iff (M.CofinalEq.cancel he)]
    have : (M.cancel g).result w = .ok () w :=
      M.result_of_run fun n => by unfold M.run; rw [hg n]; rfl
    unfold wp
    rw [this]
    rfl
  rcases hf with hf | hf
  · refine key _ (fun n => ?_) hf
    rw [cancel_elemOf_tree, drop_readyH]
    rfl
  · refine key _ (fun n => ?_) hf
    show Prog.cancel (.mark _ (.mark .pop ((elemOf readyWaitH).tree n))) [] = .ret ()
    simp only [Prog.cancel]
    show (M.cancel (elemOf readyWaitH)).tree n = .ret ()
    rw [cancel_elemOf_tree, drop_readyWaitH]
    rfl

end Commonware.Proofs.TryJoinAll


/-! ### Either kind of handle -/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue

theorem syncHandle_ne_readyH (t : Nat) : syncHandle t ≠ readyH := by
  intro h
  have := congrArg (fun x : UnitH => x.fut.tree 0) h
  simp [syncHandle, syncHandleFut, awaitUnit, awaitReply, M.wait, M.lift,
    commonware_runtime.utils.handle.Handle.readyFut, M.onDrop] at this

theorem syncHandle_inj {t t' : Nat} (h : syncHandle t = syncHandle t') : t = t' := by
  have := congrArg (fun x : UnitH => x.fut.tree 0) h
  simp [syncHandle, syncHandleFut, awaitUnit, awaitReply, M.wait, M.lift] at this
  exact this

/-- A handle the join of seals holds, in world `w`: ready with Ok, or the handle of a started
sync whose ticket stands as `SyncTicket` says. -/
def JoinH (h : UnitH) (w : World) : Prop :=
  h = readyH ∨ ∃ t bid m v0, h = syncHandle t ∧ SyncTicket t bid m v0 w

theorem joinH_stable (h : UnitH) : World.Stable Eff.TicketRead (JoinH h) where
  next := by
    rintro e - w r w' (hr | ⟨t, bid, m, v0, he, hs⟩) hx
    · exact .inl hr
    · exact .inr ⟨t, bid, m, v0, he,
        (syncTicket_stable t bid m v0).next e trivial w r w' hs hx⟩
  crash := by
    rintro e - w w' (hr | ⟨t, bid, m, v0, he, hs⟩) hx
    · exact .inl hr
    · exact .inr ⟨t, bid, m, v0, he, (syncTicket_stable t bid m v0).crash e trivial w w' hs hx⟩

/-- What is left of the element future of `h` after polls that returned nothing. -/
def ElemRest (h : UnitH) (f : Future HRes) : Prop :=
  (h = readyH ∧ ReadyRest f) ∨ ∃ t, h = syncHandle t ∧ SyncRest t f

/-- The output of the element of `h`, in a world after it returned: Ok for the ready handle,
the stored reply of its ticket, converted, for the handle of a sync. -/
def ElemOut (h : UnitH) (r : HRes) (w : World) : Prop :=
  (h = readyH ∧ r = .Ok ()) ∨
    ∃ t x, h = syncHandle t ∧ w.reply? t = some (.unit x) ∧ r = resOf id x

/-- The element future of a handle the join holds, before its first poll. -/
theorem elemRest_init {h : UnitH} {w : World} (hh : JoinH h w) : ElemRest h (elemOf h) := by
  rcases hh with rfl | ⟨t, _, _, _, rfl, _⟩
  · exact .inl ⟨rfl, .inl (M.CofinalEq.refl _)⟩
  · exact .inr ⟨t, rfl, 0, M.CofinalEq.refl _⟩

/-- One poll of an element of the join. Pending: another rest of it. Ready: its output, which
`ElemOut` names, and a rest that owes nothing. A predicate `J` that ticket reads keep, and
that says the handle is one the join holds, holds where the poll stops. It never panics,
crashes or runs forever. -/
theorem wp_poll_elem {J : World → Prop} (hJ : World.Stable Eff.TicketRead J) {h : UnitH}
    (hjh : ∀ w, J w → JoinH h w) {f : Future HRes} (he : ElemRest h f) {w : World} (hw : J w)
    (Q : Post (Option HRes × Future HRes))
    (hp : ∀ w' rest, J w' → ElemRest h rest → Q.ok (none, rest) w')
    (hr : ∀ r w' rest, J w' → ElemOut h r w' → RestDone r rest → Q.ok (some r, rest) w') :
    wp (Future.poll f) Q w := by
  rcases he with ⟨rfl, hrr⟩ | ⟨t, rfl, hs⟩
  · exact wp_poll_readyRest hJ hw hrr Q (fun w' rest hj hr' => hp w' rest hj (.inl ⟨rfl, hr'⟩))
      (fun w' rest hj hd => hr _ w' rest hj (.inl ⟨rfl, rfl⟩) hd)
  · rcases hjh w hw with hc | ⟨t', bid, m, v0, heq, hst⟩
    · exact absurd hc (syncHandle_ne_readyH t)
    · obtain rfl := syncHandle_inj heq
      exact wp_poll_syncRest hJ hs hst hw Q
        (fun w' rest _ hj hsr => hp w' rest hj (.inr ⟨t, rfl, hsr⟩))
        (fun r w' rest _ hj hrep hd => hr _ w' rest hj (.inr ⟨t, r, rfl, hrep, rfl⟩) hd)

/-- Dropping a rest of an element of the join runs nothing. -/
theorem wp_cancel_elem {h : UnitH} {f : Future HRes} (he : ElemRest h f) (Q : Post Unit)
    (w : World) : wp (M.cancel f) Q w ↔ Q.ok () w := by
  rcases he with ⟨_, hrr⟩ | ⟨t, _, hs⟩
  · exact wp_cancel_readyRest hrr Q w
  · exact wp_cancel_syncRest hs Q w

/-- An output stays what it was in every world that only settled further. -/
theorem ElemOut.settle {h : UnitH} {r : HRes} {w w' : World} (ho : ElemOut h r w)
    (hs : w.Settles w') : ElemOut h r w' := by
  rcases ho with hr | ⟨t, x, he, hrep, hx⟩
  · exact .inl hr
  · exact .inr ⟨t, x, he, hs.reply hrep, hx⟩

end Commonware.Proofs.TryJoinAll



namespace Commonware.Proofs.TryJoinAll

/-- Two lists related position by position. -/
inductive Pairs {α β : Type} (R : α → β → Prop) : List α → List β → Prop where
  | nil : Pairs R [] []
  | cons {a : α} {b : β} {as : List α} {bs : List β} (h : R a b) (t : Pairs R as bs) :
      Pairs R (a :: as) (b :: bs)

theorem Pairs.imp {α β : Type} {R R' : α → β → Prop} (hR : ∀ a b, R a b → R' a b)
    {as : List α} {bs : List β} (h : Pairs R as bs) : Pairs R' as bs := by
  induction h with
  | nil => exact .nil
  | cons hab _ ih => exact .cons (hR _ _ hab) ih

theorem Pairs.append {α β : Type} {R : α → β → Prop} {as as' : List α} {bs bs' : List β}
    (h : Pairs R as bs) (h' : Pairs R as' bs') : Pairs R (as ++ as') (bs ++ bs') := by
  induction h with
  | nil => exact h'
  | cons hab _ ih => exact .cons hab ih

theorem Pairs.length_eq {α β : Type} {R : α → β → Prop} {as : List α} {bs : List β}
    (h : Pairs R as bs) : as.length = bs.length := by
  induction h with
  | nil => rfl
  | cons _ _ ih => simp [ih]

/-- Each element of the second list is related to some element of the first. -/
theorem Pairs.mem_right {α β : Type} {R : α → β → Prop} {as : List α} {bs : List β}
    (h : Pairs R as bs) {b : β} (hb : b ∈ bs) : ∃ a ∈ as, R a b := by
  induction h with
  | nil => cases hb
  | cons hab _ ih =>
    rcases List.mem_cons.mp hb with rfl | hb
    · exact ⟨_, List.mem_cons_self .., hab⟩
    · obtain ⟨a, ha, hr⟩ := ih hb
      exact ⟨a, List.mem_cons_of_mem _ ha, hr⟩

/-- Each element of the first list is related to some element of the second. -/
theorem Pairs.mem_left {α β : Type} {R : α → β → Prop} {as : List α} {bs : List β}
    (h : Pairs R as bs) {a : α} (ha : a ∈ as) : ∃ b ∈ bs, R a b := by
  induction h with
  | nil => cases ha
  | cons hab _ ih =>
    rcases List.mem_cons.mp ha with rfl | ha
    · exact ⟨_, List.mem_cons_self .., hab⟩
    · obtain ⟨b, hb, hr⟩ := ih ha
      exact ⟨b, List.mem_cons_of_mem _ hb, hr⟩

/-- An element of the second list and its partner at the same position. -/
theorem Pairs.get {α β : Type} {R : α → β → Prop} :
    ∀ {as : List α} {bs : List β}, Pairs R as bs → ∀ {k : Nat} {b : β}, bs[k]? = some b →
      ∃ a, as[k]? = some a ∧ R a b
  | _, _, .nil, _, _, h => by simp at h
  | _, _, .cons hab _, 0, _, h => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at h
    subst h
    exact ⟨_, rfl, hab⟩
  | _, _, .cons _ t, k + 1, _, h => by
    simpa using t.get (by simpa using h)

/-- A new element of the second list, related to the partner at its position. -/
theorem Pairs.set {α β : Type} {R : α → β → Prop} :
    ∀ {as : List α} {bs : List β}, Pairs R as bs → ∀ {k : Nat} {a : α} {b : β},
      as[k]? = some a → R a b → Pairs R as (bs.set k b)
  | _, _, .nil, _, _, _, h, _ => by simp at h
  | _, _, .cons _ t, 0, _, _, h, hr => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at h
    subst h
    exact .cons hr t
  | _, _, .cons hab t, k + 1, _, _, h, hr => .cons hab (t.set (by simpa using h) hr)

end Commonware.Proofs.TryJoinAll

/-! ## The join of handles as an instance of the poll-wise rule

The await of the join of handles is `wp_join_await_rule` (UtilsTryJoinAllRule.lean) with the slots
of the handles as its predicate: a rest of the element future of the handle, the Ok output of
its element, or nothing once it was dropped. A poll of an element performs only ticket reads
(`wp_poll_elem`) and a drop runs nothing (`wp_cancel_elem`), so a predicate `J` that ticket reads
keep holds at every step, and the world only settles.
-/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue
open futures_util.future.try_join_all (TryMaybeDone)

/-- An item of the set of the unordered collector over handles. -/
abbrev IdxF := IdxOf Unit commonware_runtime.Error

/-- The state of the unordered collector over handles. -/
abbrev UState := UStateOf Unit commonware_runtime.Error

/-- The state of the future that the generated `try_join_all` returns over handles. -/
abbrev JState := JStateOf Unit commonware_runtime.Error

/-- The slot of the handle `h` in world `w`: a rest of its element future, the Ok output of its
element, or nothing once it was dropped. -/
def HSlot (w : World) (h : UnitH) : Slot Unit commonware_runtime.Error → Prop
  | .Future f => ElemRest h f
  | .Done _ => ElemOut h (.Ok ()) w
  | .Gone => True

theorem HSlot.settle {w w' : World} (hs : w.Settles w') {h : UnitH}
    {s : Slot Unit commonware_runtime.Error} (he : HSlot w h s) : HSlot w' h s := by
  cases s with
  | Future f => exact he
  | Done v => exact ElemOut.settle he hs
  | Gone => trivial

/-- The predicate of the join of the handles `hs` from world `w0`: `J` holds, the world only
settled, and each slot is one of its handle. -/
def HInv (J : World → Prop) (w0 : World) (hs : List UnitH)
    (sl : List (Slot Unit commonware_runtime.Error)) (w : World) : Prop :=
  (J w ∧ w0.Settles w) ∧ Pairs (HSlot w) hs sl

theorem HInv.draw {J : World → Prop} (hJ : World.Stable Eff.TicketRead J) {w0 : World}
    {hs : List UnitH} {sl : List (Slot Unit commonware_runtime.Error)} {w : World}
    (h : HInv J w0 hs sl w) : HInv J w0 hs sl w.draw.2 :=
  ⟨⟨hJ.next .draw trivial w _ _ h.1.1 rfl, h.1.2.trans (World.settles_draw w)⟩,
    h.2.imp fun _ _ hs => hs.settle (World.settles_draw w)⟩

/-- Every poll of an element of the join of handles keeps `HInv`: it performs only ticket reads. -/
theorem pollsKeep_handles {J : World → Prop} (hJ : World.Stable Eff.TicketRead J) {w0 : World}
    {hs : List UnitH} (hjh : ∀ x, J x → ∀ h ∈ hs, JoinH h x) :
    PollsKeep (HInv J w0 hs) (fun _ => HInv J w0 hs) False (fun w => J w ∧ w0.Settles w) := by
  intro sl k f w hI hk
  obtain ⟨h, hh, he⟩ := hI.2.get hk
  have hJ' : World.Stable Eff.TicketRead (fun v => (J v ∧ w0.Settles v) ∧ w.Settles v) :=
    (hJ.and (World.ticketRead_stable w0)).and (World.ticketRead_stable w)
  refine wp_poll_elem hJ' (h := h) (fun v hv => hjh v hv.1.1 h (List.mem_of_getElem? hh)) he
    ⟨hI.1, .refl w⟩ _ ?_ ?_
  · intro w' rest hj hr
    exact ⟨hj.1, (hI.2.imp fun _ _ hs => hs.settle hj.2).set hh hr⟩
  · intro r w' rest hj ho hd
    cases r with
    | Ok u =>
      cases u
      exact ⟨hd.wp_cancel, hj.1, (hI.2.imp fun _ _ hs => hs.settle hj.2).set hh ho⟩
    | Err e =>
      exact ⟨hd.wp_cancel, hj.1, (hI.2.imp fun _ _ hs => hs.settle hj.2).set hh trivial⟩

/-- Every drop of a slot of the join of handles runs nothing. -/
theorem dropsKeep_handles [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, core.mem.drop_glue v = (pure () : M Unit)) {J : World → Prop}
    {w0 : World} {hs : List UnitH} :
    DropsKeep (fun _ => HInv J w0 hs) False (fun w => J w ∧ w0.Settles w) := by
  refine ⟨fun e sl k f w hI hk => ?_, fun e sl k v w hI hk => ?_⟩
  · obtain ⟨h, hh, he⟩ := hI.2.get hk
    rw [wp_cancel_elem he]
    exact ⟨hI.1, hI.2.set hh trivial⟩
  · rw [hdT v, wp_pure]
    obtain ⟨h, hh, -⟩ := hI.2.get hk
    exact ⟨hI.1, hI.2.set hh trivial⟩

end Commonware.Proofs.TryJoinAll


/-! ## The call: what the generated `try_join_all` builds from the handles

```text
 handles    upper size hint      the state of the returned future
 n <= 30    Some(n), kept        upstream's small collector: Small, one element future per
                                 handle, in order (wp_try_join_all_small)
 n > 30     Some(n), filtered    Unordered: n empty slots, and the set of the element futures,
            out                  each with its position (wp_try_join_all_big)
```

Both paths only build values: no effect, no panic below `2^64` handles.
-/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue

/-- The bound `IntoIterator<Item = Future>` at which the join takes the handles. -/
abbrev handlesP : core.iter.traits.collect.IntoIterator.Pinned
    (Commonware.Std.Awaits (alloc.vec.Vec UnitH alloc.alloc.Global) UnitH HRes) (Future HRes) :=
  Commonware.Std.instIntoIteratorPinnedAwaits

/-- The iterator of the handles under that bound. -/
abbrev HIt : Type := @core.iter.traits.collect.IntoIterator.IntoIter
  (Commonware.Std.Awaits (alloc.vec.Vec UnitH alloc.alloc.Global) UnitH HRes)
  (@instIntoIteratorOfPinned _ _ handlesP)

/-- `Bounded` over the handles hands out the element future of each handle, in order. -/
theorem yields_bounded (poll : PollFn UnitH HRes) :
    ∀ (l : List UnitH) (lo up : Usize), ∃ lo' up',
      YieldsBy (letI : core.iter.traits.iterator.Iterator HIt :=
          @instIteratorIntoIterPinned _ _ handlesP
        commonware_utils.futures.try_join_all.Bounded.Iterator.next (I := HIt))
        ⟨⟨⟨l⟩, poll⟩, lo, up⟩ (l.map (Future.ofPoll core.mem.drop_glue poll))
        ⟨⟨⟨[]⟩, poll⟩, lo', up'⟩
  | [], lo, up => ⟨dec1 lo, dec1 up, rfl⟩
  | h :: l, lo, up => by
    obtain ⟨lo', up', hy⟩ := yields_bounded poll l (dec1 lo) (dec1 up)
    exact ⟨lo', up', ⟨⟨⟨l⟩, poll⟩, dec1 lo, dec1 up⟩, rfl, hy⟩


/-- The future that the generated `try_join_all` returns over handles, in state `s`. -/
abbrev joinFut [dT : core.marker.Destruct Unit]
    [dE : core.marker.Destruct commonware_runtime.Error] (s : JState) :
    Future (core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global) commonware_runtime.Error) :=
  Commonware.Future.ofPoll
    (letI : core.marker.Destruct (futures_util.future.try_join_all.TryJoinAll (Future HRes)) :=
      futures_util.future.try_join_all.instDestructTryJoinAll
     letI : core.marker.Destruct UState :=
      commonware_utils.futures.try_join_all.Unordered.instDestruct
     letI : core.marker.Destruct JState := instDestructEither
     core.mem.drop_glue)
    (futures_util.future.either.Either.poll
      (futures_util.future.try_join_all.TryJoinAll.poll Future.branchPoll)
      commonware_utils.futures.try_join_all.Unordered.Future.poll) s

/-- The generated `try_join_all` of at most 30 handles: upstream's small collector with the
element future of each handle, in order. No effect. -/
theorem wp_try_join_all_small [dT : core.marker.Destruct Unit]
    [dE : core.marker.Destruct commonware_runtime.Error]
    (v : alloc.vec.Vec UnitH alloc.alloc.Global)
    (Q : Post (Future (core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global)
      commonware_runtime.Error)))
    (w : World) (hsmall : v.toList.length ≤ 30)
    (h : Q.ok (joinFut (.Left ⟨.Small (v.toList.map fun hd => .Future (elemOf hd))⟩)) w) :
    wp (commonware_utils.futures.try_join_all.try_join_all (T := Unit)
      (E := commonware_runtime.Error)
      (Commonware.Std.Awaits.mk (D := UnitH) v commonware_runtime.utils.handle.Handle.poll))
      Q w := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp only [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint,
    core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, wp_bind, pure_bind, M.unwinding_pure]
  rw [if_pos (usz_le30 hsmall), M.unwinding_pure, wp_pure]
  simp only [Post.bind_ok, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte,
    M.unwinding_cons_pure, M.unwinding_nil]
  rw [wp_bind]
  obtain ⟨lo', up', hy⟩ := yields_bounded commonware_runtime.utils.handle.Handle.poll v.toList
    (Commonware.Std.Iter.usz v.toList.length) (Commonware.Std.Iter.usz v.toList.length)
  refine wp_upstream_small _ _ _ _ _ _ rfl rfl ?_ hy rfl _ w ?_
  · rw [usz_toNat (by omega)]; exact hsmall
  · simp only [Post.bind_ok, wp_pure, List.map_map]
    exact h

/-- The items of the set of the unordered collector for the handles `l` from position `c`:
the element future of each handle with its position. -/
def idxItems (poll : PollFn UnitH HRes) : List UnitH → Nat → List IdxF
  | [], _ => []
  | h :: l, c =>
    ⟨Future.ofPoll core.mem.drop_glue poll h, Commonware.Std.Iter.usz c⟩ ::
      idxItems poll l (c + 1)

theorem idxItems_length (poll : PollFn UnitH HRes) :
    ∀ (l : List UnitH) (c : Nat), (idxItems poll l c).length = l.length
  | [], _ => rfl
  | _ :: l, c => by simp [idxItems, idxItems_length poll l (c + 1)]

/-- The iterator the unordered collector collects its set from. -/
abbrev EnumIt : Type := core.iter.adapters.map.Map (core.iter.adapters.enumerate.Enumerate HIt)
  ((Usize × Future HRes) → M IdxF)

/-- The enumerated handles, each as its element future with its position. -/
theorem yields_enum (poll : PollFn UnitH HRes) :
    ∀ (l : List UnitH) (c : Nat), c + l.length < 2 ^ 64 → ∃ c',
      YieldsBy (core.iter.traits.iterator.Iterator.next (Self := EnumIt))
        ⟨⟨⟨⟨l⟩, poll⟩, Commonware.Std.Iter.usz c⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_1 (T := Unit)
            (E := commonware_runtime.Error)
            (Impl3 := Commonware.Std.Awaits (alloc.vec.Vec UnitH alloc.alloc.Global) UnitH HRes)⟩
        (idxItems poll l c)
        ⟨⟨⟨⟨[]⟩, poll⟩, c'⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_1 (T := Unit)
            (E := commonware_runtime.Error)
            (Impl3 := Commonware.Std.Awaits (alloc.vec.Vec UnitH alloc.alloc.Global) UnitH HRes)⟩
  | [], c, _ => ⟨_, rfl⟩
  | h :: l, c, hc => by
    obtain ⟨c', hy⟩ := yields_enum poll l (c + 1) (by simp at hc; omega)
    refine ⟨c', _, ?_, hy⟩
    have hc' : c < 2 ^ 64 := by simp at hc; omega
    have h1 : (Commonware.Std.Iter.usz c).val.toNat + 1 < 2 ^ 64 := by
      rw [usz_toNat hc']; simp at hc; omega
    simp only [core.iter.traits.iterator.Iterator.next, h1, ite_true, usz_succ]
    rfl

/-- The iterator the unordered collector collects its slots from. -/
abbrev RangeIt : Type :=
  core.iter.adapters.map.Map (core.ops.range.Range Usize) (Usize → M (Option Unit))

/-- The range `s..n` mapped to empty slots: `n - s` of them. -/
theorem yields_range :
    ∀ (k s n : Nat), s + k = n → n < 2 ^ 64 →
      YieldsBy (core.iter.traits.iterator.Iterator.next (Self := RangeIt))
        ⟨⟨Commonware.Std.Iter.usz s, Commonware.Std.Iter.usz n⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_2 (T := Unit)
            (E := commonware_runtime.Error)
            (Impl3 := Commonware.Std.Awaits (alloc.vec.Vec UnitH alloc.alloc.Global) UnitH HRes)⟩
        (List.replicate k none)
        ⟨⟨Commonware.Std.Iter.usz n, Commonware.Std.Iter.usz n⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_2 (T := Unit)
            (E := commonware_runtime.Error)
            (Impl3 := Commonware.Std.Awaits (alloc.vec.Vec UnitH alloc.alloc.Global) UnitH HRes)⟩ :=
  yields_rangeOf

/-- The generated `try_join_all` of more than 30 handles: `Unordered` with an empty slot per
handle and the set of the element futures with their positions. No effect. -/
theorem wp_try_join_all_big [dT : core.marker.Destruct Unit]
    [dE : core.marker.Destruct commonware_runtime.Error]
    (v : alloc.vec.Vec UnitH alloc.alloc.Global)
    (Q : Post (Future (core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global)
      commonware_runtime.Error)))
    (w : World) (hbig : 30 < v.toList.length) (hlen : v.toList.length < 2 ^ 64)
    (h : Q.ok (joinFut (.Right ⟨(List.replicate v.toList.length none).toArray,
      ⟨(idxItems commonware_runtime.utils.handle.Handle.poll v.toList 0).reverse⟩⟩)) w) :
    wp (commonware_utils.futures.try_join_all.try_join_all (T := Unit)
      (E := commonware_runtime.Error)
      (Commonware.Std.Awaits.mk (D := UnitH) v commonware_runtime.utils.handle.Handle.poll))
      Q w := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp only [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint,
    core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, wp_bind, pure_bind, M.unwinding_pure]
  rw [if_neg (by rw [usz_not_le30 hbig hlen]; simp)]
  simp only [wp_bind, core.mem.drop_glue, core.marker.Destruct.drop_glue, wp_pure,
    Post.bind_ok, core.iter.traits.iterator.Iterator.enumerate,
    core.iter.traits.iterator.Iterator.map, core.iter.traits.iterator.Iterator.collect, pure_bind,
    core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, M.unwinding_cons_pure, M.unwinding_nil,
    M.unwinding_pure]
  obtain ⟨c', hy⟩ := yields_enum commonware_runtime.utils.handle.Handle.poll v.toList 0
    (by omega)
  refine wp_drain_yieldsInst _ _ _ hy _ w ?_
  simp only [Post.bind_ok]
  show wp (pure _) _ w
  simp only [wp_pure, Post.bind_ok, wp_bind]
  show wp (pure _) _ w
  simp only [wp_pure, Post.bind_ok, wp_bind]
  rw [List.length_reverse, idxItems_length]
  refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
  rw [wp_bind]
  refine wp_drain_yieldsInst _ _ _
    (yields_range v.toList.length 0 v.toList.length (by omega) hlen) _ w ?_
  simp only [Post.bind_ok]
  show wp (pure _) _ w
  simp only [wp_pure, Post.bind_ok]
  exact h

end Commonware.Proofs.TryJoinAll



/-! ## The join of handles, from the call to the end of its await -/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue
open futures_util.future.try_join_all (TryMaybeDone)

theorem pairs_init {w : World} : ∀ {hs : List UnitH}, (∀ h ∈ hs, JoinH h w) →
    Pairs (HSlot w) hs (hs.map fun hd => .Future (elemOf hd))
  | [], _ => .nil
  | h :: _, hh => .cons (elemRest_init (hh h (List.mem_cons_self ..)))
      (pairs_init fun h' hm => hh h' (List.mem_cons_of_mem _ hm))

/-- The items of the set of the call over handles are the element futures with their
positions. -/
theorem idxItems_eq (poll : PollFn UnitH HRes) :
    ∀ (l : List UnitH) (c : Nat),
      idxItems poll l c = idxItemsOf (l.map (Future.ofPoll core.mem.drop_glue poll)) c
  | [], _ => rfl
  | h :: l, c => by
    simp only [idxItems, List.map_cons, idxItemsOf]
    rw [idxItems_eq poll l (c + 1)]

/--
The generated `try_join_all` of handles that a join of seals holds, awaited.

Premises: fewer than `2^64` handles, and a world predicate `J` that ticket reads keep, that
holds at the start, and that says each handle is ready with Ok or the handle of a started sync
(`JoinH`).

Outcomes. Ok: the output of every handle was Ok (`ElemOut`: ready, or its ticket's stored
reply). Err: a handle's output was an error. On Ok and Err, `J` holds and the world only settled
(`World.Settles`: oracle answers and completions, nothing issued). Panic: never. Crash: only
at the yield between two polls, where `J` holds and the world only settled. Divergence:
allowed, a handle whose ticket never completes is polled forever.
-/
theorem wp_join_handles {J : World → Prop} (hJ : World.Stable Eff.TicketRead J)
    [dT : core.marker.Destruct Unit] (hdT : ∀ v : Unit, core.mem.drop_glue v = (pure () : M Unit))
    [dE : core.marker.Destruct commonware_runtime.Error]
    (v : alloc.vec.Vec UnitH alloc.alloc.Global) (hlen : v.toList.length < 2 ^ 64)
    (hjh : ∀ x, J x → ∀ h ∈ v.toList, JoinH h x) {w : World} (hw : J w)
    (Q : Post (core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global)
      commonware_runtime.Error))
    (hdiv : Q.div)
    (hok : ∀ vs w', J w' → w.Settles w' → (∀ h ∈ v.toList, ElemOut h (.Ok ()) w') →
      Q.ok (.Ok vs) w')
    (herr : ∀ e w', J w' → w.Settles w' → Q.ok (.Err e) w')
    (hcrash : ∀ w', J w' → w.Settles w' → Q.crash w') :
    wp (do
      let f ← commonware_utils.futures.try_join_all.try_join_all (T := Unit)
        (E := commonware_runtime.Error)
        (Commonware.Std.Awaits.mk (D := UnitH) v commonware_runtime.utils.handle.Handle.poll)
      Future.await f) Q w := by
  rw [wp_bind]
  have hstart : ∀ s, JoinAbs (HInv J w v.toList) s w →
      (Q.bind fun f => Future.await f).ok (joinFut s) w := by
    intro s hs
    refine wp_join_await_rule (pollsKeep_handles hJ hjh) (dropsKeep_handles hdT)
      (fun _ _ h => h.draw hJ) (fun _ _ h => h.1) hs Q
      (fun w' h => hcrash w' h.1 h.2) hdiv ?_ ?_
    · intro vs w' hI
      refine hok _ w' hI.1.1 hI.1.2 fun h hh => ?_
      obtain ⟨s, hs, hr⟩ := hI.2.mem_left hh
      obtain ⟨u, -, rfl⟩ := List.mem_map.mp hs
      exact hr
    · intro e sl w' hI _
      exact herr e w' hI.1.1 hI.1.2
  have hmap : (v.toList.map fun hd => (TryMaybeDone.Future (elemOf hd) :
      Slot Unit commonware_runtime.Error)) = (v.toList.map elemOf).map .Future := by
    simp [Function.comp_def]
  by_cases hsmall : v.toList.length ≤ 30
  · refine wp_try_join_all_small v _ w hsmall (hstart _ ⟨⟨⟨hw, .refl w⟩,
      pairs_init (hjh w hw)⟩, ?_⟩)
    simp
  · refine wp_try_join_all_big v _ w (by omega) hlen (hstart _ ⟨_, ⟨⟨hw, .refl w⟩,
      pairs_init (hjh w hw)⟩, ?_, by simp⟩)
    rw [hmap, idxItems_eq]
    have := uabs_start (v.toList.map elemOf) (by simpa using hlen)
    simpa using this

end Commonware.Proofs.TryJoinAll
