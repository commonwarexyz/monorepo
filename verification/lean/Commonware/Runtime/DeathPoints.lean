import Commonware.Runtime.TapeLocal
import Commonware.Runtime.WorldRunLaws

/-!
# A death at any point

The model lets the process die at a wait and at a yield only (`World.exec`). A real process can die
anywhere: after an issue, at a poll, at a cell operation, between two issues. A death at a world
`v` leaves a disk among `crashStates v`. This file shows where the model already has that disk.

```text
 run on tape t        w ----- ... -----> v -- poll -- issue -- cell -- wait t1 ...
                                         | death here leaves d in crashStates v
 same answers below   w ----- ... -----> v -- poll -- issue -- cell -- wait t1
 v.pos, then 0, 1                            idle      idle            dies: answer 1
                                         disk as in v, pending of v and more
```

After `v` the oracle may answer 0 at every background pass: nothing completes, the disk stays,
and the pending requests only grow. A request in flight may have done nothing at a crash, so
every crash state of `v` is a crash state of every later world of that run
(`crashStates_of_idleAfter`). That run reaches a wait or a yield, where answer 1 kills it, or it
ends without one. `Prog.death_covered` states the cases. The oracle is read in order
(`Runtime/TapeLocal.lean`), so both runs pass through `v` exactly as the given one does.

A run that ends without a wait or a yield after `v` is not covered by any crash outcome:
`issue r; return` never crashes in the model (`death_after_last_issue`). Its death states are those
of the world it returns in. So a `wp` statement covers a death anywhere exactly when it states the
crash invariant at the crash outcomes and at the return, and excludes panic and divergence
(`M.crashSafe_of_wp`). Each of the three premises is needed (`crashSafe_of_wp_needs_ok`,
`crashSafe_of_wp_needs_no_panic`, `crashSafe_of_wp_needs_no_div`). A statement over every
visited world (`IssuesSafe`, `wpv`, `Always`) covers it directly (`Prog.visits_crashSafe`).
-/

namespace Commonware

open Commonware.Runtime

variable {α : Type}

/-- The answers of `τ` below `n`, then 0 forever. -/
def zeroFrom (τ : Nat → Nat) (n : Nat) : Nat → Nat := fun j => if j < n then τ j else 0

/-- `b` is `a` after closes: the leases of dropped handles released, nothing else. -/
inductive Disk.Closes : Disk → Disk → Prop
  | refl (d : Disk) : Disk.Closes d d
  | close {a b : Disk} (id : Nat) (h : Disk.Closes a b) : Disk.Closes a (b.completeClose id).2.1

theorem Disk.Closes.trans {a b c : Disk} (h1 : Disk.Closes a b) (h2 : Disk.Closes b c) :
    Disk.Closes a c := by
  induction h2 with
  | refl => exact h1
  | close id _ ih => exact .close id ih

theorem Disk.Closes.wellFormed {a b : Disk} (h : Disk.Closes a b) (hwf : a.WellFormed) :
    b.WellFormed := by
  induction h with
  | refl => exact hwf
  | close id _ ih => exact ih.complete (.close id) 0 none [] fun _ => 0

/-- Closes keep every crash state. -/
theorem Disk.Closes.crashStates {a b : Disk} (h : Disk.Closes a b) (hwf : a.WellFormed)
    {rest : List (Request × Nat)} {d : Disk} (hd : a.crashStates rest d) :
    b.crashStates rest d := by
  induction h with
  | refl => exact hd
  | close id h' ih => exact Disk.crashStates_completeClose (h'.wellFormed hwf) id ih

/--
`w'` has the disk of `u`, up to the leases that drops released, and the requests pending in
`u`, then possibly more.
-/
def IdleAfter (u w' : World) : Prop :=
  Disk.Closes u.disk w'.disk ∧ ∃ more, w'.pending = u.pending ++ more

theorem IdleAfter.refl (u : World) : IdleAfter u u := ⟨.refl _, [], by simp⟩

theorem IdleAfter.trans {u u1 w' : World} (h1 : IdleAfter u u1) (h2 : IdleAfter u1 w') :
    IdleAfter u w' := by
  obtain ⟨hd1, m1, hp1⟩ := h1
  obtain ⟨hd2, m2, hp2⟩ := h2
  exact ⟨hd1.trans hd2, m1 ++ m2, by rw [hp2, hp1, List.append_assoc]⟩

/-- Requests that were issued and did nothing yet only add crash states, and so do closes. -/
theorem crashStates_of_idleAfter {u w' : World} (hwf : u.disk.WellFormed) (h : IdleAfter u w')
    {d : Disk} (hd : crashStates u d) : crashStates w' d := by
  obtain ⟨hdisk, more, hp⟩ := h
  unfold crashStates inflight at hd ⊢
  rw [hp, List.map_append]
  refine hdisk.crashStates hwf ((crashStates_perm List.perm_append_comm _ _).mpr ?_)
  induction (more.map fun p => (p.req, p.mark)) with
  | nil => simpa using hd
  | cons a l ih => exact Disk.crashStates_cons hwf a.1 a.2 ih

/-! ## Reaching a subtree -/

/-- The run of `p` from `w` reaches the subtree `q` in world `v` through effects that returned. -/
inductive Prog.Reaches : Prog α → World → Prog α → World → Prop where
  | here (p : Prog α) (w : World) : Reaches p w p w
  | next {e : Eff} {k : e.Resp → Prog α} {w w' v : World} {x : e.Resp} {q : Prog α}
      (hx : w.exec e = .next x w') (h : Reaches (k x) w' q v) : Reaches (.op e k) w q v
  | mark {m : Mark} {p q : Prog α} {w v : World} (h : Reaches p w q v) :
      Reaches (.mark m p) w q v

theorem Prog.Reaches.run_eq {p q : Prog α} {w v : World} (h : p.Reaches w q v) :
    p.run w = q.run v := by
  induction h with
  | here => rfl
  | next hx _ ih => rw [Prog.run_op, hx]; exact ih
  | mark _ ih => exact ih

theorem Prog.Reaches.pos_le {p q : Prog α} {w v : World} (h : p.Reaches w q v) :
    w.pos ≤ v.pos ∧ v.tape = w.tape := by
  induction h with
  | here => exact ⟨Nat.le_refl _, rfl⟩
  | next hx _ ih =>
    have := World.exec_next_pos_le hx
    exact ⟨Nat.le_trans this.1 ih.1, ih.2.trans this.2⟩
  | mark _ ih => exact ih

/-- The run passes through the same subtree on a tape that agrees on the answers it reads. -/
theorem Prog.Reaches.withTape {p q : Prog α} {w v : World} (h : p.Reaches w q v) {τ : Nat → Nat}
    (hτ : ∀ j, w.pos ≤ j → j < v.pos → τ j = w.tape j) :
    p.Reaches (w.withTape τ) q (v.withTape τ) := by
  induction h with
  | here => exact .here _ _
  | @next e k w w' v x q hx hr ih =>
    have hp := World.exec_next_pos_le hx
    have hv := hr.pos_le
    refine .next (World.exec_local_next hx (fun j a b => hτ j a (by omega))) ?_
    have := ih (fun j a b => by rw [hp.2]; exact hτ j (by omega) b)
    simpa using this
  | mark _ ih => exact .mark (ih hτ)

/-- A run of a more unfolded tree reaches a more unfolded subtree in the same world. -/
theorem Prog.Reaches.le {p q p' : Prog α} {w v : World} (h : p.Reaches w q v) (hle : p.le p') :
    ∃ q', q.le q' ∧ p'.Reaches w q' v := by
  induction h generalizing p' with
  | here => exact ⟨p', hle, .here _ _⟩
  | @next e k w w' v x q hx _ ih =>
    cases hle with
    | op _ _ k' hk =>
      obtain ⟨q', hq, hr⟩ := ih (hk x)
      exact ⟨q', hq, .next hx hr⟩
  | mark _ ih =>
    cases hle with
    | mark _ p'' _ hp =>
      obtain ⟨q', hq, hr⟩ := ih hp
      exact ⟨q', hq, .mark hr⟩

/-- A world a run passes through is reached, or it is the world the run dies in. -/
theorem Prog.Visits.reaches {p : Prog α} {w v : World} (h : p.Visits w v) :
    (∃ q, p.Reaches w q v) ∨ ∃ e k u, p.Reaches w (.op e k) u ∧ u.exec e = .crash v := by
  induction h with
  | here p w => exact .inl ⟨p, .here _ _⟩
  | next hx _ ih =>
    rcases ih with ⟨q, hq⟩ | ⟨e, k, u, hr, hc⟩
    · exact .inl ⟨q, .next hx hq⟩
    · exact .inr ⟨e, k, u, .next hx hr, hc⟩
  | @crash e k w w' hx => exact .inr ⟨e, k, w, .here _ _, hx⟩
  | mark _ ih =>
    rcases ih with ⟨q, hq⟩ | ⟨e, k, u, hr, hc⟩
    · exact .inl ⟨q, .mark hq⟩
    · exact .inr ⟨e, k, u, .mark hr, hc⟩

/-- A more unfolded tree passes through the same worlds. -/
theorem Prog.Visits.le {p p' : Prog α} {w v : World} (h : p.Visits w v) (hle : p.le p') :
    p'.Visits w v := by
  induction h generalizing p' with
  | here => exact .here _ _
  | next hx _ ih =>
    cases hle with
    | op _ _ k' hk => exact .next hx (ih (hk _))
  | crash hx =>
    cases hle with
    | op _ _ k' _ => exact .crash hx
  | mark _ ih =>
    cases hle with
    | mark _ _ _ hp => exact .mark (ih hp)

/-! ## The run that leaves the background idle -/

/-- `τ` with answer `j` replaced by `a`. -/
def setAt (τ : Nat → Nat) (j a : Nat) : Nat → Nat := fun i => if i = j then a else τ i

/--
A run that reads only zeros from its start until its first wait or yield. Either answer 1 at
some later position kills it there, or it ends before one. In both cases the world it stops
in has the disk of the start and the pending requests of the start, then possibly more.
-/
theorem Prog.zero_run (q : Prog α) : ∀ (u : World), (∀ j, u.pos ≤ j → u.tape j = 0) →
    (∃ j, u.pos ≤ j ∧ ∃ w', q.run (u.withTape (setAt u.tape j 1)) = .crash w' ∧
      IdleAfter u w') ∨
    (match q.run u with
     | .ok _ w' => IdleAfter u w'
     | .crash w' => IdleAfter u w'
     | _ => True) := by
  induction q with
  | ret a => intro u _; exact .inr (IdleAfter.refl u)
  | panic => intro u _; exact .inr trivial
  | ub => intro u _; exact .inr trivial
  | abort => intro u _; exact .inr (IdleAfter.refl u)
  | div => intro u _; exact .inr trivial
  | mark m p ih => intro u hz; simpa only [Prog.run_mark] using ih u hz
  | op e k ih =>
    intro u hz
    have hz0 : u.tape u.pos = 0 := hz _ (Nat.le_refl _)
    have step : ∀ (x : e.Resp) (u1 : World), u.exec e = .next x u1 → IdleAfter u u1 →
        (∃ j, u.pos ≤ j ∧ ∃ w',
          (Prog.op e k).run (u.withTape (setAt u.tape j 1)) = .crash w' ∧ IdleAfter u w') ∨
        (match (Prog.op e k).run u with
         | .ok _ w' => IdleAfter u w'
         | .crash w' => IdleAfter u w'
         | _ => True) := by
      intro x u1 hx hi
      have hp := World.exec_next_pos_le hx
      have hz1 : ∀ j, u1.pos ≤ j → u1.tape j = 0 := fun j hj => by
        rw [hp.2]; exact hz j (by omega)
      rcases ih x u1 hz1 with ⟨j, hj, w', hc, hi'⟩ | hr
      · refine .inl ⟨j, by omega, w', ?_, hi.trans hi'⟩
        rw [Prog.run_op, World.exec_local_next hx (fun j' a b => by
          simp only [setAt]; rw [ite_eq_right (by omega)])]
        rw [hp.2] at hc
        exact hc
      · refine .inr ?_
        rw [Prog.run_op, hx]
        dsimp only
        revert hr
        cases (k x).run u1 with
        | ok a w' => exact fun h => hi.trans h
        | crash w' => exact fun h => hi.trans h
        | panic => exact fun _ => trivial
        | ub => exact fun _ => trivial
        | div => exact fun _ => trivial
    have hstop := fun allow => World.background_stop allow u.pending.length u hz0
    cases e with
    | draw => exact step _ _ rfl ⟨.refl _, [], by simp [World.draw]⟩
    | emit ev => exact step _ _ rfl ⟨.refl _, [], by simp [World.emit]⟩
    | issue r =>
      cases hi : r.instant
      · refine step _ _ (exec_issue_eq u r) ?_
        simp only [hi, Bool.false_eq_true, ite_false]
        exact ⟨(hstop _).1 ▸ .refl _, _, congrArg (· ++ _) (hstop _).2.1⟩
      · cases r with
        | close id =>
          refine step _ _ (exec_issue_close u id) ⟨?_, [], ?_⟩
          · show Disk.Closes u.disk ((beforeIssue u).disk.completeClose id).2.1
            rw [beforeIssue, (hstop _).1]
            exact .close id (.refl _)
          · simp only [List.append_nil]
            exact (hstop _).2.1
        | _ => simp at hi
    | poll t =>
      refine step _ _ rfl ⟨?_, [], ?_⟩
      · exact (hstop _).1 ▸ .refl _
      · show (u.background _ u.pending.length).pending = u.pending ++ []
        rw [(hstop _).2.1, List.append_nil]
    | cell op =>
      cases hs : op.step u.cells with
      | none =>
        refine .inr ?_
        rw [Prog.run_op]
        simp only [World.exec, hs]
      | some rc =>
        exact step rc.1 { u with cells := rc.2 } (by simp only [World.exec, hs])
          ⟨.refl _, [], by simp⟩
    | weak pth op =>
      refine step _ _ rfl ⟨?_, [], ?_⟩
      · cases op <;> exact .refl _
      · cases op <;> simp [World.weakStep]
    | tls key put =>
      refine step _ _ rfl ⟨?_, [], ?_⟩
      · cases put <;> exact .refl _
      · cases put <;> simp [World.putLocal, World.emit]
    | yield =>
      refine .inl ⟨u.pos, Nat.le_refl _, { u.withTape (setAt u.tape u.pos 1) with
        pos := u.pos + 1 }, ?_, ⟨.refl _, [], by simp⟩⟩
      rw [Prog.run_op]
      simp [World.exec, World.draw, setAt]
    | task op =>
      cases op with
      | sleep =>
        refine .inl ⟨u.pos, Nat.le_refl _, { u.withTape (setAt u.tape u.pos 1) with
          pos := u.pos + 1 }, ?_, ⟨.refl _, [], by simp⟩⟩
        rw [Prog.run_op]
        simp [World.exec, World.draw, setAt]
      | panicking => exact step false u rfl ⟨.refl _, [], by simp⟩
    | wait t =>
      generalize hwb : u.background (fun p => p.ticket != t) u.pending.length = wb
      have hs := hstop (fun p => p.ticket != t)
      rw [hwb] at hs
      have hbpos : u.pos ≤ wb.pos := hwb ▸ World.background_pos_le _ _ _
      have hbtape : wb.tape = u.tape := hwb ▸ World.background_tape_eq _ _ _
      have hbl := World.background_local (fun p => p.ticket != t) u.pending.length u
        (setAt u.tape wb.pos 1) (fun j a b => by
          rw [hwb] at b; simp only [setAt]; rw [ite_eq_right (by omega)])
      rw [hwb] at hbl
      refine .inl ⟨wb.pos, hbpos, { wb.withTape (setAt u.tape wb.pos 1) with pos := wb.pos + 1 },
        ?_, ⟨hs.1 ▸ .refl _, [], by simp [hs.2.1]⟩⟩
      rw [Prog.run_op, World.exec_wait_of hbl]
      simp [setAt]

/--
A death at a world `v` that a run of `p` passes through leaves a disk `d` that the model
already has at a modelled crash point, or in the world a run returns in.

Premises: the disk of `v` is well formed (`Tame` gives it), `d` is a crash state of `v`.

Outcomes: some run of `p` from `w` with the same answers below `v.pos` dies at a wait, a
yield or an abort in a world with `d` among its crash states. Otherwise the run with the same
answers below `v.pos` and 0 after them (nothing completes in the background) reaches no wait and
no yield, and it returns or aborts in a world with `d` among its crash states, or it panics,
reaches undefined behaviour or diverges.
-/
theorem Prog.death_covered {p : Prog α} {w v : World} (hv : p.Visits w v)
    (hwf : v.disk.WellFormed) {d : Disk} (hd : crashStates v d) :
    (∃ τ : Nat → Nat, (∀ j, j < v.pos → τ j = w.tape j) ∧
      ∃ w', p.run (w.withTape τ) = .crash w' ∧ crashStates w' d) ∨
    (match p.run (w.withTape (zeroFrom w.tape v.pos)) with
     | .ok _ w' => crashStates w' d
     | .crash w' => crashStates w' d
     | _ => True) := by
  rcases hv.reaches with ⟨q, hq⟩ | ⟨e, k, u, hr, hc⟩
  · have hp := hq.pos_le
    let τ0 := zeroFrom w.tape v.pos
    have hagree : ∀ τ : Nat → Nat, (∀ j, j < v.pos → τ j = w.tape j) →
        p.run (w.withTape τ) = q.run (v.withTape τ) := fun τ hτ =>
      (hq.withTape (fun j _ b => hτ j b)).run_eq
    have hz : ∀ j, (v.withTape τ0).pos ≤ j → (v.withTape τ0).tape j = 0 := fun j hj => by
      simp only [World.withTape_pos] at hj
      simp only [World.withTape_tape, τ0, zeroFrom]
      rw [ite_eq_right (by omega)]
    have hcs : crashStates (v.withTape τ0) d := (crashStates_congr rfl rfl d).mpr hd
    have hwf' : (v.withTape τ0).disk.WellFormed := hwf
    rcases Prog.zero_run q (v.withTape τ0) hz with ⟨j, hj, w', hrun, hi⟩ | hrest
    · refine .inl ⟨setAt τ0 j 1, fun j' hj' => ?_, w', ?_,
        crashStates_of_idleAfter hwf' hi hcs⟩
      · simp only [setAt, τ0, zeroFrom]
        simp only [World.withTape_pos] at hj
        rw [ite_eq_right (by omega), ite_eq_left hj']
      · rw [hagree _ (fun j' hj' => by
          simp only [World.withTape_pos] at hj
          simp only [setAt, τ0, zeroFrom]
          rw [ite_eq_right (by omega), ite_eq_left hj'])]
        simpa using hrun
    · refine .inr ?_
      rw [hagree τ0 (fun j hj => by simp only [τ0, zeroFrom]; rw [ite_eq_left hj])]
      have : (v.withTape τ0) = v.withTape τ0 := rfl
      revert hrest
      cases q.run (v.withTape τ0) with
      | ok a w' => exact fun h => crashStates_of_idleAfter hwf' h hcs
      | crash w' => exact fun h => crashStates_of_idleAfter hwf' h hcs
      | panic => exact fun _ => trivial
      | ub => exact fun _ => trivial
      | div => exact fun _ => trivial
  · refine .inl ⟨w.tape, fun _ _ => rfl, v, ?_, hd⟩
    rw [World.withTape_self, hr.run_eq, Prog.run_op, hc]

end Commonware

namespace M

open Commonware Commonware.Runtime

variable {α : Type}

/--
A `wp` statement that keeps the crash invariant `I` at its crash outcomes and at its return,
for every tape, keeps it in every world a run passes through: a death at any point leaves a
disk that satisfies `I`.

Premises: `wp m Q` holds from `w` with every tape. `Q.ok` and `Q.crash` imply `CrashSafe I`.
`Q` accepts no panic and no divergence. The disk of `v` is well formed.

Outcome: every crash state of every world that a run of `m` with any fuel passes through
satisfies `I`. Each premise on `Q` is needed (`crashSafe_of_wp_needs_ok` and the two after it).
-/
theorem crashSafe_of_wp {m : M α} {Q : Post α} {I : Disk → Prop} {w v : World} {n : Nat}
    (hwp : ∀ τ, wp m Q (w.withTape τ))
    (hok : ∀ a w', Q.ok a w' → CrashSafe I w') (hcrash : ∀ w', Q.crash w' → CrashSafe I w')
    (hpanic : ¬ Q.panic) (hdiv : ¬ Q.div)
    (hv : (m.tree n).Visits w v) (hwf : v.disk.WellFormed) : CrashSafe I v := by
  intro d hd
  -- The run that answers 0 after v.pos has a meaning that is not div: take fuel past it.
  let τ0 := zeroFrom w.tape v.pos
  have hnd : m.result (w.withTape τ0) ≠ .div := by
    intro h
    have := hwp τ0
    rw [wp_def, h] at this
    exact hdiv this
  obtain ⟨N, hN⟩ : ∃ N, m.run N (w.withTape τ0) ≠ .div := by
    refine Classical.byContradiction fun hall => hnd ?_
    exact result_eq_div m _ fun k => Classical.byContradiction fun hk => hall ⟨k, hk⟩
  have hvN : (m.tree (max n N)).Visits w v := hv.le (m.mono_le (Nat.le_max_left n N))
  have hNN : m.run (max n N) (w.withTape τ0) ≠ .div := by
    rw [run_stable m _ (Nat.le_max_right n N) hN]
    exact hN
  have hres : ∀ τ (o : Outcome α), m.run (max n N) (w.withTape τ) = o → o ≠ .div →
      Q.holds o := fun τ o ho hno => by
    have := hwp τ
    rw [wp_def, result_eq_run m _ (max n N) (by rw [ho]; exact hno), ho] at this
    exact this
  rcases Prog.death_covered hvN hwf hd with ⟨τ, _, w', hc, hcs⟩ | hrest
  · exact hcrash w' (hres τ _ hc (by simp)) d hcs
  · have hNN' : (m.tree (max n N)).run (w.withTape τ0) ≠ .div := hNN
    have hQ : Q.holds ((m.tree (max n N)).run (w.withTape τ0)) := hres τ0 _ rfl hNN
    revert hrest hQ hNN'
    cases (m.tree (max n N)).run (w.withTape τ0) with
    | ok a w' => exact fun hrest _ hQ => hok a w' hQ d hrest
    | crash w' => exact fun hrest _ hQ => hcrash w' hQ d hrest
    | panic => exact fun _ _ hQ => absurd hQ hpanic
    | ub => exact fun _ _ hQ => hQ.elim
    | div => exact fun _ h _ => absurd rfl h

end M

/-! ## A death after the last crash point -/

namespace Commonware

open Commonware.Runtime

/-- Every world has a crash state. -/
theorem crashStates_nonempty (v : World) : ∃ d, crashStates v d :=
  ⟨_, (inflight v).map (·.1), fun _ _ => 0, fun _ _ => Runtime.Cut.ofNat 0 0, fun _ => 0,
    fun _ => false, [], List.Perm.refl _, rfl⟩

/-- The world after an issue from the initial world. Its disk is the empty disk. -/
theorem issue_from_init (r : Request) {α : Type} (tail : Prog α) :
    ∃ v, (Prog.op (.issue r) fun _ => tail).Visits World.init v ∧ v.disk.WellFormed ∧
      ¬ CrashSafe (fun _ => False) v := by
  refine ⟨_, .next rfl (.here _ _), ?_, fun h => ?_⟩
  · cases r <;> exact Disk.WellFormed.empty
  · obtain ⟨d, hd⟩ := crashStates_nonempty _
    exact h d hd

/--
A request issued last has no crash point after it. The run of `issue r; return` never crashes,
yet a death after the issue leaves a crash state.
-/
theorem death_after_last_issue (r : Request) (w : World) :
    (∀ τ w', (Prog.op (.issue r) fun _ => (Prog.ret () : Prog Unit)).run (w.withTape τ) ≠
      .crash w') ∧
    ∃ v, (Prog.op (.issue r) fun _ => (Prog.ret () : Prog Unit)).Visits w v ∧
      ∃ d, crashStates v d := by
  refine ⟨fun τ w' => ?_, _, .next rfl (.here _ _), crashStates_nonempty _⟩
  simp [Prog.run_op, World.exec]

end Commonware

namespace M

open Commonware Commonware.Runtime

theorem lift_result {α : Type} {p : Prog α} {w : World} (h : p.run w ≠ .div) :
    (M.lift p).result w = p.run w :=
  result_eq_run (M.lift p) w 0 h

/-- `crashSafe_of_wp` needs the invariant at the return: `issue r; return` with `ok := True`. -/
theorem crashSafe_of_wp_needs_ok (r : Request) :
    (∀ τ, wp (M.lift (.op (.issue r) fun _ => .ret ()))
      ({ ok := fun _ _ => True, crash := CrashSafe (fun _ => False) } : Post Unit)
      (World.init.withTape τ)) ∧
    ∃ v, ((M.lift (.op (.issue r) fun _ => (Prog.ret () : Prog Unit))).tree 0).Visits
      World.init v ∧
      v.disk.WellFormed ∧ ¬ CrashSafe (fun _ => False) v := by
  refine ⟨fun τ => ?_, issue_from_init r _⟩
  rw [wp_def, lift_result (by simp [Prog.run_op, World.exec])]
  simp [Prog.run_op, World.exec, Post.holds]

/-- `crashSafe_of_wp` needs a post that rejects panic: `issue r; panic` with `panic := True`. -/
theorem crashSafe_of_wp_needs_no_panic (r : Request) :
    (∀ τ, wp (M.lift (.op (.issue r) fun _ => .panic))
      ({ ok := fun _ w' => CrashSafe (fun _ => False) w', crash := CrashSafe (fun _ => False),
         panic := True } : Post Unit)
      (World.init.withTape τ)) ∧
    ∃ v, ((M.lift (.op (.issue r) fun _ => (Prog.panic : Prog Unit))).tree 0).Visits
      World.init v ∧
      v.disk.WellFormed ∧ ¬ CrashSafe (fun _ => False) v := by
  refine ⟨fun τ => ?_, issue_from_init r _⟩
  rw [wp_def, lift_result (by simp [Prog.run_op, World.exec])]
  simp [Prog.run_op, World.exec, Post.holds]

/-- `crashSafe_of_wp` needs a post that rejects divergence: `issue r; loop {}`, `div := True`. -/
theorem crashSafe_of_wp_needs_no_div (r : Request) :
    (∀ τ, wp (M.lift (.op (.issue r) fun _ => .div))
      ({ ok := fun _ w' => CrashSafe (fun _ => False) w', crash := CrashSafe (fun _ => False),
         div := True } : Post Unit)
      (World.init.withTape τ)) ∧
    ∃ v, ((M.lift (.op (.issue r) fun _ => (Prog.div : Prog Unit))).tree 0).Visits
      World.init v ∧
      v.disk.WellFormed ∧ ¬ CrashSafe (fun _ => False) v := by
  refine ⟨fun τ => ?_, issue_from_init r _⟩
  rw [wp_def, result_eq_div _ _ (fun n => by simp [M.run, M.lift, Prog.run_op, World.exec])]
  simp [Post.holds]

end M
