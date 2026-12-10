import Commonware.Core.Footprint
import Commonware.Core.Drops
import Commonware.Core.UnwindLaws

/-!
# One poll through scope marks

Generated async code puts scope marks around what it awaits (Core/Conc.lean, Core/Drops.lean):
an async body is `M.onDrop c body` or `M.onDrops cs body`, and each `.await` is
`M.withDrop c awaitee` or `M.withDrops cs awaitee`. A poll has no effect at a mark. It runs
what the marks surround, and the rest it leaves keeps the `push` and `pop` marks it passed,
so that a drop of the rest runs what is owed where it stopped.

```text
 future                         poll                      rest of a poll that stopped
 onDrop c m                     the poll of m             withDrop c (pure ()), then the rest of m
 onDrops cs m                   the poll of m             withDrops cs (pure ()), then the rest
 withDrops cs (pure ()) >>= g   the poll of g ()          withDrops cs (pure ()), then the rest
 withDrop c m >>= g             the poll of m, then of    withDrop c (rest of m) >>= g, or behind
                                g a when m returns a      withDrop c (pure ()) the rest of g a
```

The last row is `pollOnce_withDrop_bind`: the scope splits into the `push` of its cleanup
in front (`M.pushDrop`) and the `pop` behind what it surrounds (`M.popDrop`). A chain of
marks in front of a computation is passed by a poll, and its rest stays behind the chain
without its `here` marks (`pollOnce_markChain_bind`). Every row follows from that rule. The
rules for a scope around one effect (`wp_poll_withDrop_op_bind`, `wp_poll_withDrop_wait_bind`)
keep the scope in the rest.

A drop of a rest behind finished scopes runs what the rest owes (`cancel_withDrops_pure_bind`).
A drop of a rest that stopped at an effect inside a scope runs the cleanup of the scope as one
stack entry, which is the cleanup without its marks (`cancel_withDrop_op_bind`).
-/

namespace Commonware.Prog

variable {α : Type}

/-- `p` is a chain of scope marks that ends in a return, and `q` is the same chain without its
`here` marks: what generated code puts in front of a body or behind a finished await. -/
inductive MarkChain : Prog Unit → Prog Unit → Prop where
  | ret : MarkChain (.ret ()) (.ret ())
  | here {p q : Prog Unit} : MarkChain p q → MarkChain (.mark .here p) q
  | push (c : Cleanup) {p q : Prog Unit} : MarkChain p q →
      MarkChain (.mark (.push c) p) (.mark (.push c) q)
  | pop {p q : Prog Unit} : MarkChain p q → MarkChain (.mark .pop p) (.mark .pop q)

/-- A poll passes a chain of marks. -/
theorem MarkChain.pollGo_bind {p q : Prog Unit} (h : MarkChain p q) (f : Unit → Prog α)
    (path : List Answer) : pollGo (p.bind f) path = pollGo (f ()) path := by
  induction h with
  | ret => rfl
  | here _ ih => exact ih
  | push c _ ih => exact ih
  | pop _ ih => exact ih

/-- A record passes a chain of marks, which stays in front without its `here` marks. -/
theorem MarkChain.follow_bind {p q : Prog Unit} (h : MarkChain p q) (f : Unit → Prog α)
    (path : List Answer) : follow (p.bind f) path = q.bind fun _ => follow (f ()) path := by
  induction h with
  | ret => rfl
  | here _ ih => rw [bind_mark, follow_here]; exact ih
  | push c _ ih => rw [bind_mark, follow_push, ih]; rfl
  | pop _ ih => rw [bind_mark, follow_pop, ih]; rfl

/-- A chain of marks followed by a `pop` is a chain of marks. -/
theorem MarkChain.bind_pop {p q : Prog Unit} (h : MarkChain p q) :
    MarkChain (p.bind fun a => .mark .pop (.ret a)) (q.bind fun a => .mark .pop (.ret a)) := by
  induction h with
  | ret => exact .pop .ret
  | here _ ih => exact .here ih
  | push c _ ih => exact .push c ih
  | pop _ ih => exact .pop ih

/-- A chain without its `here` marks is a chain of marks that has none. -/
theorem MarkChain.noHeres {p q : Prog Unit} (h : MarkChain p q) : MarkChain q q := by
  induction h with
  | ret => exact .ret
  | here _ ih => exact ih
  | push c _ ih => exact .push c ih
  | pop _ ih => exact .pop ih

/-- Two chains of marks in a row are a chain of marks. -/
theorem MarkChain.bind {p q r r' : Prog Unit} (h : MarkChain p q) (h' : MarkChain r r') :
    MarkChain (p.bind fun _ => r) (q.bind fun _ => r') := by
  induction h with
  | ret => exact h'
  | here _ ih => exact .here ih
  | push c _ ih => exact .push c ih
  | pop _ ih => exact .pop ih

/-- The stack after the marks of a chain without `here` marks. -/
def chainStep : Prog Unit → List Cleanup → List Cleanup
  | .mark m p, s => chainStep p (m.step s)
  | _, s => s

/-- A drop behind a chain without `here` marks starts from the stack the chain leaves. -/
theorem MarkChain.cancel_bind {p q : Prog Unit} (h : MarkChain p q) (f : Unit → Prog α)
    (s : List Cleanup) : (q.bind f).cancel s = (f ()).cancel (chainStep q s) := by
  induction h generalizing s with
  | ret => rfl
  | here _ ih => exact ih s
  | push c _ ih => exact ih (c :: s)
  | pop _ ih => exact ih s.tail

/-- A `pop` behind a chain removes the top of the stack the chain leaves. -/
theorem MarkChain.chainStep_bind_pop {p q : Prog Unit} (h : MarkChain p q) (s : List Cleanup) :
    chainStep (q.bind fun a => .mark .pop (.ret a)) s = (chainStep q s).tail := by
  induction h generalizing s with
  | ret => rfl
  | here _ ih => exact ih s
  | push c _ ih => exact ih (c :: s)
  | pop _ ih => exact ih s.tail

/-- The stack after two chains in a row. -/
theorem MarkChain.chainStep_bind {p q : Prog Unit} (h : MarkChain p q) (r : Prog Unit)
    (s : List Cleanup) : chainStep (q.bind fun _ => r) s = chainStep r (chainStep q s) := by
  induction h generalizing s with
  | ret => rfl
  | here _ ih => exact ih s
  | push c _ ih => exact ih (c :: s)
  | pop _ ih => exact ih s.tail

/-- One cleanup run as a stack entry is the destructor without its marks. -/
theorem runAll_toCleanup (p : Prog Unit) : runAll [p.toCleanup] = p.erase := by
  induction p with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    show Cleanup.andThen (.op e fun r => (k r).toCleanup) (.ret ()) .panic = _
    simp only [Cleanup.andThen, erase]
    congr 1
    funext r
    exact ih r
  | mark m p ih => exact ih

end Commonware.Prog

namespace M

open Commonware

variable {α β : Type}

/-! ## A chain of marks in front of a computation -/

/-- `s` is a chain of scope marks at every fuel, and `s'` the same chain without its `here`
marks. -/
def MarkChain (s s' : M Unit) : Prop := ∀ n, Prog.MarkChain (s.tree n) (s'.tree n)

theorem markChain_pure : MarkChain (pure ()) (pure ()) := fun _ => .ret

theorem markChain_here : MarkChain (M.mark .here) (pure ()) := fun _ => .here .ret

/-- A scope around a chain of marks is a chain of marks. -/
theorem MarkChain.withDrop {s s' : M Unit} (h : MarkChain s s') (c : M Unit) :
    MarkChain (M.withDrop c s) (M.withDrop c s') := fun n => .push _ (h n).bind_pop

/-- Scopes around a chain of marks are a chain of marks. -/
theorem MarkChain.withDrops : ∀ (cs : List (M Unit)) {s s' : M Unit}, MarkChain s s' →
    MarkChain (M.withDrops cs s) (M.withDrops cs s')
  | [], _, _, h => h
  | c :: cs, _, _, h => MarkChain.withDrops cs (h.withDrop c)

/-- Two chains of marks in a row are a chain of marks. -/
theorem MarkChain.bind {s s' t t' : M Unit} (h : MarkChain s s') (h' : MarkChain t t') :
    MarkChain (s >>= fun _ => t) (s' >>= fun _ => t') := fun n => (h n).bind (h' n)

/--
A poll passes a chain of marks in front of `g`: it is the poll of `g ()`, and the rest of a
poll that stopped stays behind the chain without its `here` marks. A poll that returned leaves
the spent future.
-/
theorem pollOnce_markChain_bind {s s' : M Unit} (h : MarkChain s s') (g : Unit → M α) :
    pollOnce (s >>= g) =
      pollOnce (g ()) >>= fun x => pure (x.1, mapRest (fun f => s' >>= fun _ => f) x) := by
  have hafter : ∀ path, (s >>= g).after path = s' >>= fun _ => (g ()).after path :=
    fun path => M.ext fun n => (h n).follow_bind (fun a => (g a).tree n) path
  apply M.ext
  intro n
  show (Prog.pollGo ((s.tree n).bind fun a => (g a).tree n) []).bind
      (fun x => .ret (x.1, (s >>= g).pollRest x)) =
    ((Prog.pollGo ((g ()).tree n) []).bind fun x => .ret (x.1, (g ()).pollRest x)).bind _
  rw [(h n).pollGo_bind, Prog.bind_assoc]
  congr 1
  funext x
  obtain ⟨o, path⟩ := x
  cases o with
  | some a => rfl
  | none =>
    show Prog.ret (none, (s >>= g).after path) = _
    rw [hafter]
    rfl

/-- A poll passes the marks of an async body: it is the poll of `m`, and the rest of a poll that
stopped stays behind the scope of the cleanup, finished. -/
theorem pollOnce_onDrop (c : M Unit) (m : M α) :
    pollOnce (onDrop c m) =
      pollOnce m >>= fun x =>
        pure (x.1, mapRest (fun f => withDrop c (pure ()) >>= fun _ => f) x) := by
  have he : onDrop c m = withDrop c (M.mark .here) >>= fun _ => m := M.ext fun _ => rfl
  rw [he]
  exact pollOnce_markChain_bind (markChain_here.withDrop c) _

/-- `pollOnce_onDrop` for one stack entry per cleanup. -/
theorem pollOnce_onDrops (cs : List (M Unit)) (m : M α) :
    pollOnce (onDrops cs m) =
      pollOnce m >>= fun x =>
        pure (x.1, mapRest (fun f => withDrops cs (pure ()) >>= fun _ => f) x) :=
  pollOnce_markChain_bind (markChain_here.withDrops cs) _

/-- A poll passes finished scopes: it is the poll of what follows them, and the rest of a poll
that stopped stays behind them. -/
theorem pollOnce_withDrops_pure_bind (cs : List (M Unit)) (g : Unit → M α) :
    pollOnce (withDrops cs (pure ()) >>= g) =
      pollOnce (g ()) >>= fun x =>
        pure (x.1, mapRest (fun f => withDrops cs (pure ()) >>= fun _ => f) x) :=
  pollOnce_markChain_bind (markChain_pure.withDrops cs) g

/-! ## A scope around a computation -/

/-- The `push` of a scope: the cleanup `c` owed from here on. -/
def pushDrop (c : M Unit) : M Unit :=
  ⟨fun n => .mark (.push (c.tree n).toCleanup) (.ret ()),
    fun n => .mark _ _ (.push (Prog.toCleanup_le (c.mono n))) (.ret ())⟩

/-- The `pop` of a scope: the innermost cleanup is no longer owed. -/
def popDrop : M Unit := lift (.mark .pop (.ret ()))

theorem markChain_pushDrop (c : M Unit) : MarkChain (pushDrop c) (pushDrop c) :=
  fun _ => .push _ .ret

theorem markChain_popDrop : MarkChain popDrop popDrop := fun _ => .pop .ret

/-- A scope is its `push`, what it surrounds, and its `pop`. -/
theorem withDrop_bind_eq (c : M Unit) (m : M α) (g : α → M β) :
    withDrop c m >>= g = pushDrop c >>= fun _ => m >>= fun a => popDrop >>= fun _ => g a :=
  M.ext fun n => by
    show Prog.mark _ (((m.tree n).bind fun a => .mark .pop (.ret a)).bind _) =
      Prog.mark _ ((m.tree n).bind fun a => (Prog.mark .pop (.ret ())).bind fun _ => (g a).tree n)
    rw [Prog.bind_assoc]
    rfl

/--
A poll of a scope around `m`, then `g`: the poll of `m`, then of the `pop` and `g a` when
`m` returns `a`. The rest of a poll that stopped stays behind the `push` of the scope.
-/
theorem pollOnce_withDrop_bind (c : M Unit) (m : M α) (g : α → M β) :
    pollOnce (withDrop c m >>= g) =
      pollOnce (m >>= fun a => popDrop >>= fun _ => g a) >>= fun x =>
        pure (x.1, mapRest (fun f => pushDrop c >>= fun _ => f) x) := by
  rw [withDrop_bind_eq]
  exact pollOnce_markChain_bind (markChain_pushDrop c) _

/-- A poll that leaves a rest mapped by `k`: the post of the poll, with the rest mapped. -/
theorem wp_poll_mapRest {m : Future α} (k : Future α → Future α)
    (Q : Post (Option α × Future α)) (w : World) :
    wp (pollOnce m >>= fun x => pure (x.1, mapRest k x)) Q w =
      wp (pollOnce m) { Q with ok := fun x w' => Q.ok (x.1, mapRest k x) w' } w := by
  rw [wp_bind]
  congr 1
  cases Q
  simp only [Post.bind, wp_pure]

/-- A scope around a value is the finished scope, then what follows with the value. -/
theorem withDrop_pure_bind_eq (c : M Unit) (a : α) (g : α → M β) :
    withDrop c (pure a) >>= g = withDrop c (pure ()) >>= fun _ => g a := M.ext fun _ => rfl

/-- A rest behind the `push` and the `pop` of a scope is behind the finished scope. -/
theorem pushDrop_popDrop_bind (c : M Unit) (f : Future α) :
    (pushDrop c >>= fun _ => popDrop >>= fun _ => f) = withDrop c (pure ()) >>= fun _ => f :=
  M.ext fun _ => rfl

/-- A rest that stopped inside the scope, written as the scope. -/
theorem pushDrop_bind_eq (c : M Unit) (m : M α) (g : α → M β) :
    (pushDrop c >>= fun _ => m >>= fun a => popDrop >>= fun _ => g a) = withDrop c m >>= g :=
  (withDrop_bind_eq c m g).symm

end M

namespace Commonware

section scope

variable {α β : Type} {w : World}

/--
A poll of a scope around one effect that does not stop a poll (not a `wait`, `lock`, `rlock`,
`yield` or `sleep`): the effect runs as an await runs it, and the poll goes on inside the scope.
-/
theorem wp_poll_withDrop_op_bind (c : M Unit) (e : Eff) (h : e.Resp → M α) (g : α → Future β)
    (Q : Post (Option β × Future β))
    (he : ∀ t, e ≠ .wait t) (hc : ∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id))
    (hy : e ≠ .yield) (hs : e ≠ .task .sleep := by intro h; cases h) :
    wp (Future.poll (M.withDrop c (M.lift (.op e .ret) >>= h) >>= g)) Q w =
      match w.exec e with
      | .next r w' => wp (Future.poll (M.withDrop c (h r) >>= g)) Q w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  simp only [Future.poll, M.pollOnce_withDrop_bind, M.wp_poll_mapRest, bind_assoc]
  rw [← Future.poll, wp_poll_op_bind e _ _ he hc hy hs]
  cases w.exec e <;> rfl

/--
A poll of a scope around a `wait`: a scheduling draw that is not 0, or no reply after the
completions the oracle schedules, stops the poll with the same future. A reply goes on inside the
scope.
-/
theorem wp_poll_withDrop_wait_bind (c : M Unit) (t : Nat) (h : Runtime.Reply → M α)
    (g : α → Future β) (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.withDrop c (M.wait t >>= h) >>= g)) Q w =
      if w.draw.1 = 0 then
        match (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply => wp (Future.poll (M.withDrop c (h reply) >>= g)) Q
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
        | none => Q.ok (none, M.withDrop c (M.wait t >>= h) >>= g)
            (w.draw.2.background (fun _ => true) w.draw.2.pending.length)
      else Q.ok (none, M.withDrop c (M.wait t >>= h) >>= g) w.draw.2 := by
  simp only [Future.poll, M.pollOnce_withDrop_bind, M.wp_poll_mapRest, bind_assoc]
  rw [← Future.poll, wp_poll_wait_bind]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
    | some reply => rfl
    | none => simp only [M.mapRest_none, M.withDrop_bind_eq, bind_assoc]
  · simp only [hd, ↓reduceIte, M.mapRest_none, M.withDrop_bind_eq, bind_assoc]

/-- A poll of a finished scope around a value: the poll of what follows, with the rest of a
poll that stopped behind the finished scope. -/
theorem wp_poll_withDrop_pure_bind (c : M Unit) (a : α) (g : α → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (M.withDrop c (pure a) >>= g)) Q w =
      wp (Future.poll (g a))
        { Q with
          ok := fun x w' =>
            Q.ok (x.1, M.mapRest (fun f => M.withDrop c (pure ()) >>= fun _ => f) x) w' } w := by
  rw [M.withDrop_pure_bind_eq, Future.poll, M.pollOnce_withDrop_pure_bind, M.wp_poll_mapRest]

end scope

end Commonware

namespace M

open Commonware

variable {α β : Type}

/-! ## The drop of a rest -/

/-- A chain without `here` marks that leaves every stack as it found it: every `push` in it
is popped in it. -/
def Balanced (s : M Unit) : Prop := ∀ n st, Prog.chainStep (s.tree n) st = st

theorem balanced_pure : Balanced (pure ()) := fun _ _ => rfl

/-- A finished scope around a balanced chain is balanced. -/
theorem Balanced.withDrop {s : M Unit} (hm : MarkChain s s) (h : Balanced s) (c : M Unit) :
    Balanced (withDrop c s) := fun n st => by
  show Prog.chainStep ((s.tree n).bind fun a => .mark .pop (.ret a))
    ((c.tree n).toCleanup :: st) = st
  rw [(hm n).chainStep_bind_pop, h]
  rfl

/-- Finished scopes around a balanced chain are balanced. -/
theorem Balanced.withDrops : ∀ (cs : List (M Unit)) {s : M Unit}, MarkChain s s → Balanced s →
    Balanced (withDrops cs s)
  | [], _, _, h => h
  | c :: cs, _, hm, h => Balanced.withDrops cs (hm.withDrop c) (h.withDrop hm c)

/-- Two balanced chains in a row are balanced. -/
theorem Balanced.bind {s t : M Unit} (hm : MarkChain s s) (hs : Balanced s) (ht : Balanced t) :
    Balanced (s >>= fun _ => t) := fun n st => by
  show Prog.chainStep ((s.tree n).bind fun _ => t.tree n) st = st
  rw [(hm n).chainStep_bind, hs, ht]

/-- A drop behind a balanced chain runs what the rest behind it owes. -/
theorem cancel_balanced_bind {s : M Unit} (hm : MarkChain s s) (h : Balanced s) (f : M α) :
    M.cancel (s >>= fun _ => f) = M.cancel f :=
  M.ext fun n => by
    show ((s.tree n).bind fun _ => f.tree n).cancel [] = (f.tree n).cancel []
    rw [(hm n).cancel_bind, h]

/-- A drop behind finished scopes runs what the rest behind them owes. -/
theorem cancel_withDrops_pure_bind (cs : List (M Unit)) (f : M α) :
    M.cancel (withDrops cs (pure ()) >>= fun _ => f) = M.cancel f :=
  cancel_balanced_bind (markChain_pure.withDrops cs) (Balanced.withDrops cs markChain_pure
    balanced_pure) f

/-- A drop of a rest that stopped at an effect behind the `push` of a scope and a balanced
chain runs the cleanup of the scope as one stack entry: the cleanup without its marks. -/
theorem cancel_pushDrop_op_bind (c : M Unit) {s : M Unit} (hm : MarkChain s s) (h : Balanced s)
    (e : Eff) (k : e.Resp → M α) :
    M.cancel (pushDrop c >>= fun _ => s >>= fun _ => M.lift (.op e .ret) >>= k) = c.erase :=
  M.ext fun n => by
    show ((s.tree n).bind fun _ => (Prog.op e .ret).bind fun r => (k r).tree n).cancel
        [(c.tree n).toCleanup] = (c.tree n).erase
    rw [(hm n).cancel_bind, h]
    exact Prog.runAll_toCleanup (c.tree n)

/-- A drop of an unstarted async body runs the cleanup it owes as one stack entry: the cleanup
without its marks. -/
theorem cancel_onDrop (c : M Unit) (m : M α) : M.cancel (onDrop c m) = c.erase :=
  M.ext fun n => Prog.runAll_toCleanup (c.tree n)

/-- A drop of a rest that stopped at an effect inside a scope runs the cleanup of the scope as
one stack entry: the cleanup without its marks. -/
theorem cancel_withDrop_op_bind (c : M Unit) (e : Eff) (h : e.Resp → M α) (g : α → M β) :
    M.cancel (withDrop c (lift (.op e .ret) >>= h) >>= g) = c.erase :=
  M.ext fun n => Prog.runAll_toCleanup (c.tree n)

end M

namespace Commonware

/-- The effects a poll runs as a run runs them: every effect but a `wait`, a `lock`, an
`rlock`, a `yield` and a `sleep`. -/
abbrev Eff.PollRuns (e : Eff) : Prop :=
  (∀ t, e ≠ .wait t) ∧ (∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) ∧
    e ≠ .yield ∧ e ≠ .task .sleep

namespace Prog

variable {α β : Type}

/-- A poll of a tree that never stops a poll, then a return, runs the tree and returns. -/
theorem pollTree_bind_ret_of_runs {p : Prog α} (hp : p.Within Eff.PollRuns) (g : α → β)
    (w : World) : ∃ r, pollTree (p.bind fun a => .ret (g a)) w = match p.run w with
      | .ok a w' => .ok (some (g a), r) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  induction hp generalizing w with
  | ret a => exact ⟨.ret (g a), rfl⟩
  | panic => exact ⟨.panic, rfl⟩
  | ub => exact ⟨.panic, rfl⟩
  | abort => exact ⟨.panic, rfl⟩
  | div => exact ⟨.panic, rfl⟩
  | op e k he _ ih =>
    rw [bind_op, pollTree_op e _ w he.1 he.2.1 he.2.2.1 he.2.2.2, run_op]
    cases w.exec e with
    | next r w' => exact ih r w'
    | crash w' => exact ⟨.panic, rfl⟩
    | hang => exact ⟨.panic, rfl⟩
  | mark m q _ _ ih =>
    obtain ⟨r, hr⟩ := ih w
    rw [bind_mark, run_mark]
    cases m with
    | here => exact ⟨r, by rw [pollTree, hr]⟩
    | push c =>
      refine ⟨.mark (.push c) r, ?_⟩
      show markRest (.push c) _ = _
      rw [hr]
      cases q.run w <;> rfl
    | pop =>
      refine ⟨.mark .pop r, ?_⟩
      show markRest .pop _ = _
      rw [hr]
      cases q.run w <;> rfl
    | unwind =>
      refine ⟨.mark .unwind r, ?_⟩
      show markRest .unwind _ = _
      rw [hr]
      cases q.run w <;> rfl

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type}

/--
A poll of a computation that never stops a poll, then a return: the run of the computation,
and the value with the spent future. A computation that ends otherwise ends the poll so.
-/
theorem result_pollOnce_bind_pure {m : M α} (hm : m.Within Eff.PollRuns) (g : α → β)
    (w : World) : (pollOnce (m >>= fun a => pure (g a))).result w = match m.result w with
      | .ok a w' => .ok (some (g a), M.unreachable) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  let F : Outcome α → Outcome (Option β × M β) := fun o => match o with
    | .ok a w' => .ok (some (g a), M.unreachable) w'
    | .panic => .panic
    | .ub => .ub
    | .crash w' => .crash w'
    | .div => .div
  have hrun : ∀ n, (pollOnce (m >>= fun a => pure (g a))).run n w = F (m.run n w) := by
    intro n
    rw [run_pollOnce]
    obtain ⟨r, hr⟩ := Prog.pollTree_bind_ret_of_runs (hm n) g w
    show (match ((m.tree n).bind fun a => Prog.ret (g a)).pollTree w with
      | .ok x w' => _ | .panic => _ | .ub => _ | .crash w' => _ | .div => _) = F ((m.tree n).run w)
    rw [hr]
    cases (m.tree n).run w <;> rfl
  have hF : ∀ o : Outcome α, o ≠ .div → F o ≠ .div := by
    intro o ho
    cases o <;> first | exact absurd rfl ho | exact fun h => nomatch h
  show _ = F (m.result w)
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    rw [result_eq_run m w n hn, result_eq_run _ w n (by rw [hrun]; exact hF _ hn), hrun]
  · have hd : ∀ n, m.run n w = .div := fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩
    rw [result_eq_div m w hd, result_eq_div _ w fun n => by rw [hrun, hd]]

end M

namespace Commonware

/-- A poll of a computation that never stops a poll, then a return, is the run of the
computation. Outcomes: those of the run, a return giving the value and the spent future. -/
theorem wp_poll_bind_pure {α β : Type} {m : M α} (hm : m.Within Eff.PollRuns) (g : α → β)
    (Q : Post (Option β × Future β)) (w : World) :
    wp (Future.poll (m >>= fun a => pure (g a))) Q w =
      wp m { ok := fun a w' => Q.ok (some (g a), M.unreachable) w', panic := Q.panic,
             crash := Q.crash, div := Q.div } w := by
  unfold wp
  rw [M.result_pollOnce_bind_pure hm g w]
  cases m.result w <;> rfl

end Commonware

/-! ## One poll through an unwind

`M.unwinding cs m` runs the cleanups `cs` at each panic of `m`. A poll of it is the poll of `m`
whose panics run the cleanups as a poll runs them, without marks, and the rest of a poll that
stopped is the rest of `m` under the same cleanups (`M.pollOnce_unwinding`). The law needs
cleanups that never stop a poll (`Eff.PollRuns`): a cleanup that awaits would stop a poll in
the middle of an unwind (Core/PollUnwindTests.lean).

```text
 future             a poll that                 rest
 unwinding cs m     returns a                   spent
                    stops in m with rest r      unwinding cs r
                    reaches a panic of m        runs cs, then panics (or aborts in a cleanup)
```

A record of a poll that stopped leads along effects and marks of the tree it polled
(`Prog.StopPath`), at every fuel. Following it commutes with replacing panics
(`Prog.follow_onPanic_of_stopPath`).
-/

namespace Commonware.Prog

variable {α β γ : Type}

/-- A poll runs an effect that never stops a poll as it is. -/
theorem pollGo_op_runs {e : Eff} (he : e.PollRuns) (k : e.Resp → Prog α) (path : List Answer) :
    pollGo (.op e k) path = .op e fun r => pollGo (k r) (path ++ [⟨e, r⟩]) := by
  obtain ⟨hw, hc, hy, hs⟩ := he
  cases e with
  | wait t => exact absurd rfl (hw t)
  | cell c =>
    exact pollGo_cell c k path (fun id h => (hc id).1 (congrArg Eff.cell h))
      (fun id h => (hc id).2 (congrArg Eff.cell h))
  | yield => exact absurd rfl hy
  | task op =>
    cases op with
    | sleep => exact absurd rfl hs
    | panicking => rfl
  | draw => rfl
  | emit ev => rfl
  | issue q => rfl
  | poll t => rfl
  | weak q o => rfl
  | tls key put => rfl

/-- A tree that never returns runs the same, whatever follows it. -/
theorem NoRet.bind_congr {q : Prog γ} (hq : q.NoRet) (f g : γ → Prog α) :
    q.bind f = q.bind g := by
  induction hq with
  | op e k _ ih => simp only [bind_op, ih]
  | mark m p _ ih => simp only [bind_mark, ih]
  | _ => rfl

/-- A tree that never returns, without its marks, never returns. -/
theorem NoRet.erase {q : Prog α} (hq : q.NoRet) : q.erase.NoRet := by
  induction hq with
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k _ ih => exact .op e _ ih
  | mark m p _ ih => exact ih

/-- A poll of a tree that never returns and never stops a poll runs the tree without its
marks. It never reads its record. -/
theorem pollGo_noRet_bind {q : Prog γ} (hq : q.NoRet) (hw : q.Within Eff.PollRuns)
    (f : γ → Prog α) (g : γ → Prog (Option α × List Answer)) (path : List Answer) :
    pollGo (q.bind f) path = (q.bind g).erase := by
  induction q generalizing path with
  | ret a => cases hq
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    cases hq with
    | op _ _ hk =>
      cases hw with
      | op _ _ he hk' =>
        rw [bind_op, pollGo_op_runs he, bind_op]
        simp only [Prog.erase]
        congr 1
        funext r
        exact ih r (hk r) (hk' r) _
  | mark m p ih =>
    cases hq with
    | mark _ _ hp =>
      cases hw with
      | mark _ _ _ hp' => exact ih hp hp' path

/-- A poll leaves no mark in the tree it builds. -/
theorem erase_pollGo (p : Prog α) (path : List Answer) : (pollGo p path).erase = pollGo p path := by
  induction p generalizing path with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | mark m p ih => exact ih path
  | op e k ih =>
    by_cases hr : e.PollRuns
    · rw [pollGo_op_runs hr]
      simp only [Prog.erase, ih]
    · cases e with
      | wait t =>
        simp only [pollGo, Prog.erase]
        congr 1
        funext d
        split
        · simp only [Prog.erase]
          congr 1
          funext r
          cases r with
          | some reply => exact ih reply _
          | none => rfl
        · rfl
      | cell c =>
        by_cases hl : ∃ id, c = .lock id
        · obtain ⟨id, rfl⟩ := hl
          simp only [pollGo, Prog.erase]
          congr 1
          funext d
          split
          · simp only [Prog.erase]
            congr 1
            funext r
            rcases r with _ | _ | v
            · exact ih none _
            · rfl
            · exact ih (some v) _
          · rfl
        · by_cases hrl : ∃ id, c = .rlock id
          · obtain ⟨id, rfl⟩ := hrl
            simp only [pollGo, Prog.erase]
            congr 1
            funext d
            split
            · simp only [Prog.erase]
              congr 1
              funext r
              rcases r with _ | _ | v
              · exact ih none _
              · rfl
              · exact ih (some v) _
            · rfl
          · rw [pollGo_cell c _ _ (fun id h => hl ⟨id, h⟩) (fun id h => hrl ⟨id, h⟩)]
            simp only [Prog.erase, ih]
      | yield => rfl
      | task op =>
        cases op with
        | sleep => rfl
        | panicking => exact (hr ⟨fun t h => (nomatch h), fun id => ⟨fun h => (nomatch h),
            fun h => (nomatch h)⟩, fun h => (nomatch h), fun h => (nomatch h)⟩).elim
      | _ => exact (hr ⟨fun t h => (nomatch h), fun id => ⟨fun h => (nomatch h),
            fun h => (nomatch h)⟩, fun h => (nomatch h), fun h => (nomatch h)⟩).elim

/-- A poll of `p` with its panics replaced by `h`, a tree that never returns and never stops a
poll, is the poll of `p` with its panics replaced by the poll of `h`. -/
theorem pollGo_onPanic {h : Prog α} (hr : h.NoRet) (hw : h.Within Eff.PollRuns) (p : Prog α)
    (path : List Answer) : pollGo (p.onPanic h) path = (pollGo p path).onPanic (pollGo h []) := by
  have hind : ∀ path', pollGo h path' = pollGo h [] := fun path' => by
    have e1 := pollGo_noRet_bind hr hw .ret (fun _ => .panic) path'
    have e2 := pollGo_noRet_bind hr hw .ret (fun _ => .panic) []
    rw [bind_ret_right] at e1 e2
    rw [e1, e2]
  induction p generalizing path with
  | ret a => rfl
  | panic => exact hind path
  | ub => rfl
  | abort => rfl
  | div => rfl
  | mark m p ih => exact ih path
  | op e k ih =>
    by_cases hrun : e.PollRuns
    · rw [onPanic, pollGo_op_runs hrun, pollGo_op_runs hrun]
      simp only [onPanic, ih]
    · cases e with
      | wait t =>
        simp only [onPanic, pollGo]
        congr 1
        funext d
        split
        · simp only [onPanic]
          congr 1
          funext r
          cases r with
          | some reply => exact ih reply _
          | none => rfl
        · rfl
      | cell c =>
        by_cases hl : ∃ id, c = .lock id
        · obtain ⟨id, rfl⟩ := hl
          simp only [onPanic, pollGo]
          congr 1
          funext d
          split
          · simp only [onPanic]
            congr 1
            funext r
            rcases r with _ | _ | v
            · exact ih none _
            · rfl
            · exact ih (some v) _
          · rfl
        · by_cases hrl : ∃ id, c = .rlock id
          · obtain ⟨id, rfl⟩ := hrl
            simp only [onPanic, pollGo]
            congr 1
            funext d
            split
            · simp only [onPanic]
              congr 1
              funext r
              rcases r with _ | _ | v
              · exact ih none _
              · rfl
              · exact ih (some v) _
            · rfl
          · rw [onPanic, pollGo_cell c _ _ (fun id h => hl ⟨id, h⟩) (fun id h => hrl ⟨id, h⟩),
              pollGo_cell c _ _ (fun id h => hl ⟨id, h⟩) (fun id h => hrl ⟨id, h⟩)]
            simp only [onPanic, ih]
      | yield => rfl
      | task op =>
        cases op with
        | sleep => rfl
        | panicking => exact (hrun ⟨fun t h => (nomatch h), fun id => ⟨fun h => (nomatch h),
            fun h => (nomatch h)⟩, fun h => (nomatch h), fun h => (nomatch h)⟩).elim
      | _ => exact (hrun ⟨fun t h => (nomatch h), fun id => ⟨fun h => (nomatch h),
            fun h => (nomatch h)⟩, fun h => (nomatch h), fun h => (nomatch h)⟩).elim

/-- An unwind does not start with a `here` mark. -/
theorem dropHeres_unwindThen (s : List Cleanup) :
    (unwindThen s : Prog α).dropHeres = unwindThen s := by
  induction s with
  | nil => rfl
  | cons c s ih => cases c <;> first | exact ih | rfl

/-- Dropping the `here` marks at the root commutes with replacing panics by a tree that
starts with none. -/
theorem dropHeres_onPanic (p h : Prog α) (hh : h.dropHeres = h) :
    (p.onPanic h).dropHeres = p.dropHeres.onPanic h := by
  induction p with
  | panic => exact hh
  | mark m q ih =>
    cases m with
    | here => exact ih
    | push c => simp only [onPanic, dropHeres_push, ih]
    | pop => simp only [onPanic, dropHeres_pop, ih]
    | unwind => simp only [onPanic, dropHeres_unwind, ih]
  | _ => rfl

/-- The answers `path` lead along effects and marks of `p`: no return, panic, undefined
behaviour, abort or unfolded loop lies on the way. A poll that stopped records such answers. -/
inductive StopPath : Prog α → List Answer → Prop where
  | nil (p : Prog α) : StopPath p []
  | op (e : Eff) (k : e.Resp → Prog α) (r : e.Resp) {rest : List Answer} :
      StopPath (k r) rest → StopPath (.op e k) (⟨e, r⟩ :: rest)
  | mark (m : Mark) {p : Prog α} {path : List Answer} : StopPath p path →
      StopPath (.mark m p) path

/-- Following an answer to the effect at the root. -/
theorem follow_op_self (e : Eff) (k : e.Resp → Prog α) (r : e.Resp) (rest : List Answer) :
    follow (.op e k) (⟨e, r⟩ :: rest) =
      if e.IsStop ∧ rest = [] then .mark .here (k r) else follow (k r) rest := by
  show (if h : e = e then (if e.IsStop ∧ rest = [] then Prog.mark .here (k (h ▸ r))
      else follow (k (h ▸ r)) rest) else .div) = _
  split
  · rfl
  · exact absurd rfl ‹¬e = e›

/-- Answers that lead along a tree lead along every tree above it. -/
theorem StopPath.mono {p p' : Prog α} {path : List Answer} (h : StopPath p path)
    (hle : le p p') : StopPath p' path := by
  induction h generalizing p' with
  | nil => exact .nil _
  | op e k r _ ih =>
    cases hle with
    | op _ _ k' hk => exact .op e k' r (ih (hk r))
  | mark m _ ih =>
    cases hle with
    | mark _ q' _ hq => exact .mark _ (ih hq)

/-- Following answers that lead along `p` commutes with replacing panics, in `p` and in every
tree below it, when the replacement starts with no `here` mark. -/
theorem follow_onPanic_of_stopPath {h : Prog α} (hh : h.dropHeres = h) {p : Prog α}
    {path : List Answer} (hs : StopPath p path) {p' : Prog α} (hle : le p' p) :
    follow (p'.onPanic h) path = (follow p' path).onPanic h := by
  induction hs generalizing p' with
  | nil q =>
    rw [follow_nil, follow_nil]
    exact dropHeres_onPanic p' h hh
  | op e k r _ ih =>
    cases hle with
    | div => rfl
    | op _ k' _ hk =>
      rw [onPanic, follow_op_self, follow_op_self]
      split
      · rfl
      · exact ih (hk r)
  | mark m _ ih =>
    cases hle with
    | div => simp only [onPanic, follow_div]
    | mark q' _ hm hq =>
      rename_i m'
      cases m' with
      | here => simp only [onPanic, follow_here]; exact ih hq
      | push c => simp only [onPanic, follow_push, ih hq]
      | pop => simp only [onPanic, follow_pop, ih hq]
      | unwind => simp only [onPanic, follow_unwind, ih hq]

/-- Two continuations of a poll of `p` with its panics replaced by a tree that never returns
lead to the same tree when they agree on the returns and on the records of polls that stopped. -/
theorem pollGo_onPanic_bind_congr (p : Prog α) (path0 : List Answer)
    {H : Prog (Option α × List Answer)} (hH : H.NoRet) {F G : Option α × List Answer → Prog β}
    (hsome : ∀ a path, F (some a, path) = G (some a, path))
    (hnone : ∀ path, StopPath p path → F (none, path0 ++ path) = G (none, path0 ++ path)) :
    ((pollGo p path0).onPanic H).bind F = ((pollGo p path0).onPanic H).bind G := by
  induction p generalizing path0 with
  | ret a => exact hsome a path0
  | panic => exact hH.bind_congr F G
  | ub => rfl
  | abort => rfl
  | div => rfl
  | mark m q ih => exact ih path0 fun path hs => hnone path (.mark m hs)
  | op e k ih =>
    have hstep : ∀ r, ((pollGo (k r) (path0 ++ [⟨e, r⟩])).onPanic H).bind F =
        ((pollGo (k r) (path0 ++ [⟨e, r⟩])).onPanic H).bind G := fun r =>
      ih r _ fun path hs => by
        simpa only [List.append_assoc, List.singleton_append] using hnone _ (.op e k r hs)
    have hstop : F (none, path0) = G (none, path0) := by
      simpa only [List.append_nil] using hnone [] (.nil _)
    by_cases hrun : e.PollRuns
    · rw [pollGo_op_runs hrun]
      simp only [onPanic, bind_op, hstep]
    · cases e with
      | wait t =>
        simp only [pollGo, onPanic, bind_op]
        congr 1
        funext d
        split
        · simp only [onPanic, bind_op]
          congr 1
          funext r
          cases r with
          | some reply => exact hstep reply
          | none => exact hstop
        · exact hstop
      | cell c =>
        by_cases hl : ∃ id, c = .lock id
        · obtain ⟨id, rfl⟩ := hl
          simp only [pollGo, onPanic, bind_op]
          congr 1
          funext d
          split
          · simp only [onPanic, bind_op]
            congr 1
            funext r
            rcases r with _ | _ | v
            · exact hstep none
            · exact hstop
            · exact hstep (some v)
          · exact hstop
        · by_cases hrl : ∃ id, c = .rlock id
          · obtain ⟨id, rfl⟩ := hrl
            simp only [pollGo, onPanic, bind_op]
            congr 1
            funext d
            split
            · simp only [onPanic, bind_op]
              congr 1
              funext r
              rcases r with _ | _ | v
              · exact hstep none
              · exact hstop
              · exact hstep (some v)
            · exact hstop
          · rw [pollGo_cell c _ _ (fun id h => hl ⟨id, h⟩) (fun id h => hrl ⟨id, h⟩)]
            simp only [onPanic, bind_op, hstep]
      | yield => exact hnone [⟨.yield, ()⟩] (.op .yield k () (.nil _))
      | task op =>
        cases op with
        | sleep => exact hnone [⟨.task .sleep, ()⟩] (.op (.task .sleep) k () (.nil _))
        | panicking => exact (hrun ⟨fun t h => (nomatch h), fun id => ⟨fun h => (nomatch h),
            fun h => (nomatch h)⟩, fun h => (nomatch h), fun h => (nomatch h)⟩).elim
      | _ => exact (hrun ⟨fun t h => (nomatch h), fun id => ⟨fun h => (nomatch h),
            fun h => (nomatch h)⟩, fun h => (nomatch h), fun h => (nomatch h)⟩).elim

end Commonware.Prog

namespace M

open Commonware

variable {α β : Type}

/-- Cleanups that never stop a poll give a stack whose entries never stop a poll. -/
theorem stackAt_runs {cs : List (M Unit)} (hcs : ∀ c ∈ cs, c.Within Eff.PollRuns) (n : Nat) :
    ∀ c ∈ stackAt cs n, c.Within Eff.PollRuns := fun c hc => by
  obtain ⟨c', hc', rfl⟩ := List.mem_map.mp hc
  exact Prog.Within.toCleanup (hcs c' hc' n)

/--
The poll law of unwinding: a poll of `m` under the cleanups `cs` is the poll of `m` under `cs`,
without marks. A panic of `m` runs `cs`, then panics, a panic that leaves a cleanup aborts,
and the rest of a poll that stopped is the rest of `m` under `cs`. A poll that returned leaves
the spent future.

Premise: no cleanup stops a poll (no `wait`, `lock`, `rlock`, `yield` or `sleep`). Without it a
poll can stop inside an unwind (Core/PollUnwindTests.lean). Rust's drops on unwind edges are
synchronous calls, so a generated cleanup has none of these effects.
-/
theorem pollOnce_unwinding {cs : List (M Unit)} (hcs : ∀ c ∈ cs, c.Within Eff.PollRuns)
    (m : M α) :
    pollOnce (unwinding cs m) =
      (unwinding cs (pollOnce m) >>= fun x => pure (x.1, mapRest (unwinding cs) x)).erase := by
  have hrest : ∀ n path, Prog.StopPath (m.tree n) path →
      (unwinding cs m).after path = unwinding cs (m.after path) := by
    intro n path hp
    apply M.ext
    intro n'
    show Prog.follow ((m.tree n').onPanic (Prog.unwindThen (stackAt cs n'))) path =
      (Prog.follow (m.tree n') path).onPanic (Prog.unwindThen (stackAt cs n'))
    rcases Nat.le_total n' n with h | h
    · exact Prog.follow_onPanic_of_stopPath (Prog.dropHeres_unwindThen _) hp (m.mono_le h)
    · exact Prog.follow_onPanic_of_stopPath (Prog.dropHeres_unwindThen _)
        (hp.mono (m.mono_le h)) (Prog.le_refl _)
  apply M.ext
  intro n
  have hs := stackAt_runs hcs n
  have hU : (Prog.unwindThen (stackAt cs n) : Prog α).NoRet := (Prog.unwindAll_noRet _).bind _
  have hpoll : Prog.pollGo (Prog.unwindThen (stackAt cs n) : Prog α) [] =
      (Prog.unwindThen (stackAt cs n) : Prog (Option α × List Prog.Answer)).erase :=
    Prog.pollGo_noRet_bind (Prog.unwindAll_noRet _) (Prog.Within.unwindAll hs) _ _ []
  show (Prog.pollGo ((m.tree n).onPanic (Prog.unwindThen (stackAt cs n))) []).bind
      (fun x => .ret (x.1, (unwinding cs m).pollRest x)) =
    ((((Prog.pollGo (m.tree n) []).bind fun x => .ret (x.1, m.pollRest x)).onPanic
      (Prog.unwindThen (stackAt cs n))).bind fun x => .ret (x.1, mapRest (unwinding cs) x)).erase
  rw [Prog.pollGo_onPanic hU (Prog.Within.unwindThen hs), hpoll, Prog.onPanic_bind,
    Prog.bind_assoc, Prog.erase_bind, Prog.erase_onPanic, Prog.erase_pollGo]
  refine Prog.pollGo_onPanic_bind_congr _ [] ((Prog.unwindAll_noRet _).bind _).erase
    (fun a path => rfl) fun path hp => ?_
  show Prog.ret (none, (unwinding cs m).after path) = Prog.ret (none, unwinding cs (m.after path))
  rw [hrest n path hp]

end M

namespace Commonware

/-- `M.pollOnce_unwinding` for a `wp` fact: a poll under the cleanups `cs` is the poll under
them, with the rest of a poll that stopped under them. Premise: no cleanup stops a poll. -/
theorem wp_poll_unwinding {α : Type} {cs : List (M Unit)} (hcs : ∀ c ∈ cs, c.Within Eff.PollRuns)
    (m : Future α) (Q : Post (Option α × Future α)) (w : World) :
    wp (Future.poll (M.unwinding cs m)) Q w =
      wp (M.unwinding cs (Future.poll m))
        { Q with ok := fun x w' => Q.ok (x.1, M.mapRest (M.unwinding cs) x) w' } w := by
  rw [Future.poll, M.pollOnce_unwinding hcs, wp_erase, wp_bind]
  congr 1
  cases Q
  simp only [Post.bind, wp_pure]

end Commonware

namespace M

open Commonware

variable {α β : Type}

/-- Cleanups around a scope are cleanups inside it: the scope's marks never panic. Holds for
every `cs`. -/
theorem unwinding_withDrop (cs : List (M Unit)) (c : M Unit) (m : M α) :
    unwinding cs (withDrop c m) = withDrop c (unwinding cs m) :=
  M.ext fun n => by
    show (Prog.mark _ ((m.tree n).bind fun a => .mark .pop (.ret a))).onPanic _ =
      Prog.mark _ (((m.tree n).onPanic _).bind fun a => .mark .pop (.ret a))
    simp only [Prog.onPanic, Prog.onPanic_bind]

end M
