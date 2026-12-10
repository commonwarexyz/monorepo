import Commonware.Core.PollKeeps

/-!
# Rely-guarantee: facts of one task that hold while other tasks run

How Core interleaves tasks (Core/Conc.lean): `M.both`, `M.join` and `M.select` run two trees
one effect at a time, and an oracle answer picks the side that moves. Every effect is one atomic
step of the one world, so the interleaving is sequentially consistent. A sequential `wp` fact of
one side says nothing once the other side runs between two of its effects. The judgment here
says what does survive.

```text
 ghost state g       what a proof tracks beside the world, such as who holds which handle.
                     Programs do not see it. A proof says how each effect changes it.
 rely R              a step of another task, on (world, ghost) pairs
 guarantee G         a step of this task
 Prog.RG R G Q P p   from every state in P: each effect of p is a G step into the assertion
                     of the next node, every assertion holds again after any R step, and p
                     ends in an outcome that Q accepts. Each cleanup that a mark of p
                     pushes, which a drop of p runs, is accepted by Cleanup.RGOk G Q
```

Two sides whose guarantees are steps of each other's rely compose (`RG.both`):

```text
 RG R1 G1 Q1 P1 p     RG R2 G2 Q2 P2 q     Par R G R1 G1 R2 G2
 ------------------------------------------------------------------   RG.both
 RG R G (bothGPost sa sb Q1 Q2) (P1 and P2) (both sa sb p q)

 Par:  G1 steps are R2 steps and G steps,  G2 steps are R1 steps and G steps,
       R steps are R1 and R2 steps,  every relation contains the idle steps (Idle)
```

Soundness is a theorem about Core's interleaving, not an assumption: `RG.run` runs a derivable
tree and `RG.both` derives the very tree that `M.both` runs, so every schedule the oracle can
pick is covered (`M.RGAt.wp`). `M.join`, `M.select` and the in-task `Future.join`, which
interleaves its two futures by polls, compose by the same side conditions.

Drops. A side that the other side stops is dropped where it stands and runs the cleanups it
owes (`Prog.cancel`). `Cleanup.RGOk` asks each pushed cleanup to be a run of guarantee steps
from every state, since a drop may come at any later node. So the cleanups of both sides are
steps of the composition's guarantee, and `RG.both` asks nothing about marks. A cleanup that is
safe only in some states, such as the drop of a buffer that the task must still hold, is not
accepted: the judgment derives no fact about a future that owes one.

Not covered: weak atomic accesses. `M.both` shares one view between its tasks, and a weak
access there is undefined behaviour (`M.noWeak`), so `RGAt.both`, `RGAt.join` and `RGAt.select`
ask that neither task makes one (`M.WeakFree`). Tasks with weak accesses interleave with
`M.par` (Core/WeakPar.lean), each with its own view, for which this file has no rule.
-/

namespace Commonware

/-- A world with ghost state. -/
abbrev GWorld (γ : Type) := World × γ

/-- A step relation on worlds with ghost state. -/
abbrev GRel (γ : Type) := GWorld γ → GWorld γ → Prop

/-- What a rely-guarantee fact accepts: one predicate per outcome. -/
structure GPost (γ α : Type) where
  ok : α → GWorld γ → Prop
  panic : Prop := False
  crash : GWorld γ → Prop := fun _ => False
  div : Prop := False

/-- The postcondition on worlds that `Q` gives: some ghost state satisfies it. -/
def GPost.forget {γ α : Type} (Q : GPost γ α) : Post α where
  ok a w := ∃ g, Q.ok a (w, g)
  panic := Q.panic
  crash w := ∃ g, Q.crash (w, g)
  div := Q.div

/-- `Q` with another predicate for normal returns. -/
def GPost.withOk {γ α β : Type} (Q : GPost γ α) (ok : β → GWorld γ → Prop) : GPost γ β where
  ok := ok
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/-- What a drop of a future may end in: any normal end, and the other outcomes of `Q`. -/
def GPost.dropPost {γ α : Type} (Q : GPost γ α) : GPost γ Unit := Q.withOk fun _ _ => True

/-- The post of a caught tree (`Prog.catchPanic`): a return `a` as `some a`, a panic as a
return of `none`. `Outcome.panic` names no world, so `none` says only that the panic was
allowed: a frame put on after the catch (`RG.frame`) says what holds where it happened. -/
def GPost.caught {γ α : Type} (Q : GPost γ α) : GPost γ (Option α) where
  ok o s := match o with
    | some a => Q.ok a s
    | none => Q.panic
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/-- `P` holds after a step of `R` from a state where it holds. -/
def GStable {γ : Type} (R : GRel γ) (P : GWorld γ → Prop) : Prop :=
  ∀ s s', P s → R s s' → P s'

/--
The steps that every relation of a composition contains: no step, a scheduling draw, and a
poll of a ticket. None of them changes a cell or the ghost state.
-/
def Idle {γ : Type} (Rel : GRel γ) : Prop :=
  (∀ s, Rel s s) ∧ (∀ w g, Rel (w, g) (w.draw.2, g)) ∧
    ∀ t w g r w', w.exec (.poll t) = .next r w' → Rel (w, g) (w', g)

namespace Eff

/--
The answers a poll gives an effect without blocking (`Prog.pollGo`): the stored reply of a
`wait`, the lock of a `lock` or an `rlock`, and a `yield` or a `sleep` that it records without
running.
-/
def Polled : (e : Eff) → World → e.Resp → World → Prop
  | .wait t, w, r, w' => w.exec (.poll t) = .next (some r) w'
  | .cell (.lock id), w, r, w' => w.exec (.cell (.tryLock id)) = .next (Option.map some r) w'
  | .cell (.rlock id), w, r, w' => w.exec (.cell (.tryRlock id)) = .next (Option.map some r) w'
  | .yield, w, _, w' => w' = w
  | .task .sleep, w, _, w' => w' = w
  | _, _, _, _ => False

/-- A step of an effect in a task: as it runs, or as a poll answers it. -/
def Step (e : Eff) (w : World) (r : e.Resp) (w' : World) : Prop :=
  w.exec e = .next r w' ∨ e.Polled w r w'

theorem step_draw {w w' : World} {r : Nat} (h : Step .draw w r w') :
    r = w.draw.1 ∧ w' = w.draw.2 := by
  rcases h with h | h
  · simp only [World.exec, Exec.next.injEq] at h
    exact ⟨h.1.symm, h.2.symm⟩
  · cases h

theorem step_yield {w w' : World} {r : Unit} (h : Step .yield w r w') :
    w' = w.draw.2 ∨ w' = w := by
  rcases h with h | h
  · exact .inl (World.exec_yield_next h)
  · exact .inr h

theorem step_sleep {w w' : World} {r : Unit} (h : Step (.task .sleep) w r w') :
    w' = w.draw.2 ∨ w' = w := by
  rcases h with h | h
  · exact .inl (World.exec_sleep_next h)
  · exact .inr h

/-- A step of an effect at which a poll stops: one oracle answer, or nothing. -/
theorem step_stop {e : Eff} (he : e.IsStop) {w w' : World} {r : e.Resp} (h : Step e w r w') :
    w' = w.draw.2 ∨ w' = w := by
  cases he
  · exact step_yield h
  · exact step_sleep h

end Eff

/--
What the rely-guarantee judgment asks of a cleanup that a mark pushes. A drop of the future
runs it wherever the future stands, so it is checked from every state: each effect is a step of
the guarantee `G`, a crash and a hang end as `Q` accepts, a panic only where `Q` accepts a
panic and a crash in every state (a second panic while the drop unwinds aborts), an abort only
where `Q` accepts a crash in every state, and never undefined behaviour.
-/
inductive Cleanup.RGOk {γ α : Type} (G : GRel γ) (Q : GPost γ α) : Cleanup → Prop where
  | done : RGOk G Q .done
  | panic (hp : Q.panic) (hc : ∀ s, Q.crash s) : RGOk G Q .panic
  | abort (hc : ∀ s, Q.crash s) : RGOk G Q .abort
  | div (hd : Q.div) : RGOk G Q .div
  | op (e : Eff) (k : e.Resp → Cleanup)
      (hnext : ∀ (w : World) (g : γ) r (w' : World), e.Step w r w' → ∃ g', G (w, g) (w', g'))
      (hcrash : ∀ (w : World) (g : γ) (w' : World), w.exec e = .crash w' → Q.crash (w', g))
      (hhang : ∀ w : World, w.exec e = .hang → Q.div)
      (hk : ∀ r, RGOk G Q (k r)) : RGOk G Q (.op e k)

/-- What a mark adds to a drop of its future: the cleanup of a `push`. -/
def Mark.RGOk {γ α : Type} (G : GRel γ) (Q : GPost γ α) : Mark → Prop
  | .push c => c.RGOk G Q
  | .pop => True
  | .here => True
  | .unwind => True

theorem Cleanup.RGOk.mono {γ α β : Type} {G G' : GRel γ} {Q : GPost γ α} {Q' : GPost γ β}
    (hG : ∀ s s', G s s' → G' s s') (hp : Q.panic → Q'.panic)
    (hc : ∀ s, Q.crash s → Q'.crash s) (hd : Q.div → Q'.div) {c : Cleanup}
    (h : c.RGOk G Q) : c.RGOk G' Q' := by
  induction h with
  | done => exact .done
  | panic h1 h2 => exact .panic (hp h1) fun s => hc s (h2 s)
  | abort h1 => exact .abort fun s => hc s (h1 s)
  | div h1 => exact .div (hd h1)
  | op e k hn hcr hh _ ih =>
    refine .op e k (fun w g r w' hx => ?_) (fun w g w' hx => hc _ (hcr w g w' hx))
      (fun w hx => hd (hh w hx)) ih
    obtain ⟨g', hg⟩ := hn w g r w' hx
    exact ⟨g', hG _ _ hg⟩

theorem Mark.RGOk.mono {γ α β : Type} {G G' : GRel γ} {Q : GPost γ α} {Q' : GPost γ β}
    (hG : ∀ s s', G s s' → G' s s') (hp : Q.panic → Q'.panic)
    (hc : ∀ s, Q.crash s → Q'.crash s) (hd : Q.div → Q'.div) {m : Mark}
    (h : m.RGOk G Q) : m.RGOk G' Q' := by
  cases m with
  | push c => exact Cleanup.RGOk.mono hG hp hc hd h
  | pop => trivial
  | here => trivial
  | unwind => trivial

/-- A mark that `Mark.RGOk` accepts leaves a stack of cleanups that `Cleanup.RGOk` accepts. -/
theorem Mark.step_rgOk {γ α : Type} {G : GRel γ} {Q : GPost γ α} {m : Mark}
    (hm : m.RGOk G Q) {s : List Cleanup} (hs : ∀ c ∈ s, c.RGOk G Q) :
    ∀ c ∈ m.step s, c.RGOk G Q := by
  cases m with
  | push c =>
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact hm
    · exact hs x hx
  | pop =>
    intro x hx
    cases s with
    | nil => cases hx
    | cons y t => exact hs x (List.mem_cons_of_mem _ hx)
  | here => exact hs
  | unwind => exact hs

namespace Prog

/--
The rely-guarantee judgment on a tree: `P` holds where the tree stands. Every node asks its
assertion to survive the rely. An effect is a step of the guarantee into the assertion of the
node it leads to, for every answer it may get (`Eff.Step`), and a proof chooses the ghost state
after it. A `yield` keeps the ghost state, because a poll records a yield without running it.
`ub` is only allowed where no state satisfies the assertion. A mark has no effect in a run,
and the cleanup it pushes, which a drop of the future runs, is one that `Cleanup.RGOk` accepts.
-/
inductive RG {γ α : Type} (R G : GRel γ) (Q : GPost γ α) : (GWorld γ → Prop) → Prog α → Prop where
  | ret {P : GWorld γ → Prop} (a : α) (hs : GStable R P) (h : ∀ s, P s → Q.ok a s) :
      RG R G Q P (.ret a)
  | panic {P : GWorld γ → Prop} (hs : GStable R P) (h : ∀ s, P s → Q.panic) : RG R G Q P .panic
  | ub {P : GWorld γ → Prop} (h : ∀ s, ¬ P s) : RG R G Q P .ub
  | abort {P : GWorld γ → Prop} (hs : GStable R P) (h : ∀ s, P s → Q.crash s) :
      RG R G Q P .abort
  | div {P : GWorld γ → Prop} (hs : GStable R P) (h : ∀ s, P s → Q.div) : RG R G Q P .div
  | op {P : GWorld γ → Prop} (e : Eff) (k : e.Resp → Prog α) (Pk : e.Resp → GWorld γ → Prop)
      (hs : GStable R P)
      (hnext : ∀ w g r w', P (w, g) → e.Step w r w' → ∃ g', G (w, g) (w', g') ∧ Pk r (w', g'))
      (hyield : e.IsStop → ∀ w g r w', P (w, g) → e.Step w r w' → Pk r (w', g))
      (hcrash : ∀ w g w', P (w, g) → w.exec e = .crash w' → Q.crash (w', g))
      (hhang : ∀ w g, P (w, g) → w.exec e = .hang → Q.div)
      (hk : ∀ r, RG R G Q (Pk r) (k r)) : RG R G Q P (.op e k)
  | mark {P : GWorld γ → Prop} (m : Mark) (p : Prog α) (h : RG R G Q P p)
      (hm : ∀ s, P s → m.RGOk G Q) : RG R G Q P (.mark m p)

/-- The premises of the `op` rule. -/
def OpOk {γ α : Type} (R G : GRel γ) (Q : GPost γ α) (P : GWorld γ → Prop) (e : Eff)
    (k : e.Resp → Prog α) (Pk : e.Resp → GWorld γ → Prop) : Prop :=
  GStable R P ∧
    (∀ w g r w', P (w, g) → e.Step w r w' → ∃ g', G (w, g) (w', g') ∧ Pk r (w', g')) ∧
    (e.IsStop → ∀ w g r w', P (w, g) → e.Step w r w' → Pk r (w', g)) ∧
    (∀ w g w', P (w, g) → w.exec e = .crash w' → Q.crash (w', g)) ∧
    (∀ w g, P (w, g) → w.exec e = .hang → Q.div) ∧
    ∀ r, RG R G Q (Pk r) (k r)

variable {γ α β : Type} {R G : GRel γ} {Q : GPost γ α}

theorem RG.op_inv {P : GWorld γ → Prop} {e : Eff} {k : e.Resp → Prog α}
    (h : RG R G Q P (.op e k)) : ∃ Pk, OpOk R G Q P e k Pk := by
  cases h with
  | op _ _ Pk hs hn hy hc hh hk => exact ⟨Pk, hs, hn, hy, hc, hh, hk⟩

theorem RG.ofOpOk {P : GWorld γ → Prop} {e : Eff} {k : e.Resp → Prog α}
    {Pk : e.Resp → GWorld γ → Prop} (h : OpOk R G Q P e k Pk) : RG R G Q P (.op e k) :=
  .op e k Pk h.1 h.2.1 h.2.2.1 h.2.2.2.1 h.2.2.2.2.1 h.2.2.2.2.2

/-- Every assertion of a derivable tree survives the rely. -/
theorem RG.stable {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) : GStable R P := by
  induction h with
  | ret _ hs _ => exact hs
  | panic hs _ => exact hs
  | ub h => exact fun s _ hP _ => (h s hP).elim
  | abort hs _ => exact hs
  | div hs _ => exact hs
  | op _ _ _ hs _ _ _ _ _ _ => exact hs
  | mark _ _ _ _ ih => exact ih

/--
Soundness for one task: a run from a state in the precondition ends in an outcome that the
postcondition accepts, with some ghost state. It never reaches undefined behaviour.
-/
theorem RG.run {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) {w : World} {g : γ}
    (hw : P (w, g)) :
    match p.run w with
    | .ok a w' => ∃ g', Q.ok a (w', g')
    | .panic => Q.panic
    | .ub => False
    | .crash w' => ∃ g', Q.crash (w', g')
    | .div => Q.div := by
  induction h generalizing w g with
  | ret a _ h => exact ⟨g, h _ hw⟩
  | panic _ h => exact h _ hw
  | ub h => exact h _ hw
  | abort _ h => exact ⟨g, h _ hw⟩
  | div _ h => exact h _ hw
  | op e k Pk _ hnext _ hcrash hhang _ ih =>
    rw [run_op]
    cases hx : w.exec e with
    | next r w' =>
      obtain ⟨g', _, hk⟩ := hnext w g r w' hw (.inl hx)
      exact ih r hk
    | crash w' => exact ⟨g, hcrash w g w' hw hx⟩
    | hang => exact hhang w g hw hx
  | mark m p _ _ ih => rw [run_mark]; exact ih hw

/-- A smaller rely, a larger guarantee and a weaker postcondition. -/
theorem RG.mono {R' G' : GRel γ} {Q' : GPost γ α} (hR : ∀ s s', R' s s' → R s s')
    (hG : ∀ s s', G s s' → G' s s') (hok : ∀ a s, Q.ok a s → Q'.ok a s)
    (hp : Q.panic → Q'.panic) (hc : ∀ s, Q.crash s → Q'.crash s) (hd : Q.div → Q'.div)
    {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) : RG R' G' Q' P p := by
  have st : ∀ {P : GWorld γ → Prop}, GStable R P → GStable R' P :=
    fun hs s s' hP hr => hs s s' hP (hR s s' hr)
  induction h with
  | ret a hs h => exact .ret a (st hs) fun s hP => hok a s (h s hP)
  | panic hs h => exact .panic (st hs) fun s hP => hp (h s hP)
  | ub h => exact .ub h
  | abort hs h => exact .abort (st hs) fun s hP => hc s (h s hP)
  | div hs h => exact .div (st hs) fun s hP => hd (h s hP)
  | op e k Pk hs hnext hyield hcrash hhang _ ih =>
    refine .op e k Pk (st hs) (fun w g r w' hP hx => ?_) hyield
      (fun w g w' hP hx => hc _ (hcrash w g w' hP hx)) (fun w g hP hx => hd (hhang w g hP hx)) ih
    obtain ⟨g', hg, hk⟩ := hnext w g r w' hP hx
    exact ⟨g', hG _ _ hg, hk⟩
  | mark m p _ hm ih => exact .mark m p ih fun s hP => (hm s hP).mono hG hp hc hd

/-- A weaker postcondition. -/
theorem RG.post {Q' : GPost γ α} {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p)
    (hok : ∀ a s, Q.ok a s → Q'.ok a s) (hp : Q.panic → Q'.panic)
    (hc : ∀ s, Q.crash s → Q'.crash s) (hd : Q.div → Q'.div) : RG R G Q' P p :=
  h.mono (fun _ _ h => h) (fun _ _ h => h) hok hp hc hd

/-- A stronger precondition that survives the rely. -/
theorem RG.pre {P P' : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) (hs : GStable R P')
    (himp : ∀ s, P' s → P s) : RG R G Q P' p := by
  induction h generalizing P' with
  | ret a _ h => exact .ret a hs fun s hP => h s (himp s hP)
  | panic _ h => exact .panic hs fun s hP => h s (himp s hP)
  | ub h => exact .ub fun s hP => h s (himp s hP)
  | abort _ h => exact .abort hs fun s hP => h s (himp s hP)
  | div _ h => exact .div hs fun s hP => h s (himp s hP)
  | op e k Pk _ hnext hyield hcrash hhang hk _ =>
    exact .op e k Pk hs (fun w g r w' hP hx => hnext w g r w' (himp _ hP) hx)
      (fun he w g r w' hP hx => hyield he w g r w' (himp _ hP) hx)
      (fun w g w' hP hx => hcrash w g w' (himp _ hP) hx)
      (fun w g hP hx => hhang w g (himp _ hP) hx) hk
  | mark m p _ hm ih => exact .mark m p (ih hs himp) fun s hP => hm s (himp s hP)

/--
A sequence. The second part starts from what the first part's final node asserts, which
survives the rely and implies its postcondition.
-/
theorem RG.bind {Q' : GPost γ β} {P : GWorld γ → Prop} {p : Prog α} {f : α → Prog β}
    (hp : RG R G Q P p)
    (hf : ∀ a (P' : GWorld γ → Prop), GStable R P' → (∀ s, P' s → Q.ok a s) → RG R G Q' P' (f a))
    (hpanic : Q.panic → Q'.panic) (hcrash : ∀ s, Q.crash s → Q'.crash s)
    (hdiv : Q.div → Q'.div) : RG R G Q' P (p.bind f) := by
  induction hp with
  | ret a hs h => exact hf a _ hs h
  | panic hs h => exact .panic hs fun s hP => hpanic (h s hP)
  | ub h => exact .ub h
  | abort hs h => exact .abort hs fun s hP => hcrash s (h s hP)
  | div hs h => exact .div hs fun s hP => hdiv (h s hP)
  | op e k Pk hs hnext hyield hc hh _ ih =>
    exact .op e _ Pk hs hnext hyield (fun w g w' hP hx => hcrash _ (hc w g w' hP hx))
      (fun w g hP hx => hdiv (hh w g hP hx)) ih
  | mark m p _ hm ih =>
    exact .mark m _ ih fun s hP => (hm s hP).mono (fun _ _ h => h) hpanic hcrash hdiv

/--
A tree checked against its own rely and guarantee, run inside a task with rely `R'` and
guarantee `G'`: a frame `F` that the task's rely and the tree's own steps keep holds at every
node and at the end.
-/
theorem RG.frame {R' G' : GRel γ} {F : GWorld γ → Prop} (hFR : GStable R' F)
    (hFG : GStable G F) (hR : ∀ s s', R' s s' → R s s') (hG : ∀ s s', G s s' → G' s s')
    (hGd : ∀ w g, G (w, g) (w.draw.2, g)) {P : GWorld γ → Prop} {p : Prog α}
    (h : RG R G Q P p) :
    RG R' G' { Q with ok := fun a s => F s ∧ Q.ok a s } (fun s => F s ∧ P s) p := by
  have st : ∀ {P : GWorld γ → Prop}, GStable R P → GStable R' (fun s => F s ∧ P s) :=
    fun hs s s' hP hr => ⟨hFR s s' hP.1 hr, hs s s' hP.2 (hR s s' hr)⟩
  induction h with
  | ret a hs h => exact .ret a (st hs) fun s hP => ⟨hP.1, h s hP.2⟩
  | panic hs h => exact .panic (st hs) fun s hP => h s hP.2
  | ub h => exact .ub fun s hP => h s hP.2
  | abort hs h => exact .abort (st hs) fun s hP => h s hP.2
  | div hs h => exact .div (st hs) fun s hP => h s hP.2
  | op e k Pk hs hnext hyield hcrash hhang _ ih =>
    refine .op e k (fun r s => F s ∧ Pk r s) (st hs) (fun w g r w' hP hx => ?_)
      (fun he w g r w' hP hx => ?_) (fun w g w' hP hx => hcrash w g w' hP.2 hx)
      (fun w g hP hx => hhang w g hP.2 hx) ih
    · obtain ⟨g', hg, hk⟩ := hnext w g r w' hP.2 hx
      exact ⟨g', hG _ _ hg, hFG _ _ hP.1 hg, hk⟩
    · refine ⟨?_, hyield he w g r w' hP.2 hx⟩
      rcases Eff.step_stop he hx with rfl | rfl
      · exact hFG _ _ hP.1 (hGd w g)
      · exact hP.1
  | mark m p _ hm ih =>
    exact .mark m p ih fun s hP =>
      Mark.RGOk.mono (Q := Q) (Q' := { Q with ok := fun a s => F s ∧ Q.ok a s }) hG (fun h => h)
        (fun _ h => h) (fun h => h) (hm s hP.2)

/-- A caught tree (Rust's `catch_unwind`): its returns as `some`, its panics as returns of
`none` where they happened. Its marks are the tree's own, so a drop runs what the tree owes. -/
theorem RG.catchPanic {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) :
    RG R G Q.caught P p.catchPanic := by
  induction h with
  | ret a hs h => exact .ret (some a) hs h
  | panic hs h => exact .ret none hs h
  | ub h => exact .ub h
  | abort hs h => exact .abort hs h
  | div hs h => exact .div hs h
  | op e k Pk hs hnext hyield hcrash hhang _ ih =>
    exact .op e _ Pk hs hnext hyield hcrash hhang ih
  | mark m p _ hm ih =>
    exact .mark m _ ih fun s hP =>
      Mark.RGOk.mono (Q := Q) (Q' := Q.caught) (fun _ _ h => h) id (fun _ h => h) id (hm s hP)

/-- Assertions of several derivations of one tree combine into their disjunction. -/
theorem RG.exists {p : Prog α} : ∀ {ι : Type} {P : ι → GWorld γ → Prop},
    (∀ i, RG R G Q (P i) p) → RG R G Q (fun s => ∃ i, P i s) p := by
  induction p with
  | ret a =>
    intro ι P h
    refine .ret a (fun s s' ⟨i, hP⟩ hr => ⟨i, ?_⟩) fun s ⟨i, hP⟩ => ?_
    · cases h i with | ret _ hs _ => exact hs s s' hP hr
    · cases h i with | ret _ _ hq => exact hq s hP
  | panic =>
    intro ι P h
    refine .panic (fun s s' ⟨i, hP⟩ hr => ⟨i, ?_⟩) fun s ⟨i, hP⟩ => ?_
    · cases h i with | panic hs _ => exact hs s s' hP hr
    · cases h i with | panic _ hq => exact hq s hP
  | ub =>
    intro ι P h
    exact .ub fun s ⟨i, hP⟩ => by cases h i with | ub hq => exact hq s hP
  | abort =>
    intro ι P h
    refine .abort (fun s s' ⟨i, hP⟩ hr => ⟨i, ?_⟩) fun s ⟨i, hP⟩ => ?_
    · cases h i with | abort hs _ => exact hs s s' hP hr
    · cases h i with | abort _ hq => exact hq s hP
  | div =>
    intro ι P h
    refine .div (fun s s' ⟨i, hP⟩ hr => ⟨i, ?_⟩) fun s ⟨i, hP⟩ => ?_
    · cases h i with | div hs _ => exact hs s s' hP hr
    · cases h i with | div _ hq => exact hq s hP
  | op e k ih =>
    intro ι P h
    let J := {x : ι × (e.Resp → GWorld γ → Prop) // OpOk R G Q (P x.1) e k x.2}
    have hJ : ∀ i s, P i s → ∃ j : J, j.1.1 = i := fun i _ _ =>
      let ⟨Pk, hok⟩ := (h i).op_inv
      ⟨⟨(i, Pk), hok⟩, rfl⟩
    refine .op e k (fun r s => ∃ j : J, j.1.2 r s) (fun s s' ⟨i, hP⟩ hr => ⟨i, ?_⟩) ?_ ?_ ?_ ?_
      fun r => ih r fun j => j.2.2.2.2.2.2 r
    · obtain ⟨Pk, hok⟩ := (h i).op_inv
      exact hok.1 s s' hP hr
    · intro w g r w' ⟨i, hP⟩ hx
      obtain ⟨Pk, hok⟩ := (h i).op_inv
      obtain ⟨g', hg, hk⟩ := hok.2.1 w g r w' hP hx
      exact ⟨g', hg, ⟨⟨(i, Pk), hok⟩, hk⟩⟩
    · intro he w g r w' ⟨i, hP⟩ hx
      obtain ⟨Pk, hok⟩ := (h i).op_inv
      exact ⟨⟨(i, Pk), hok⟩, hok.2.2.1 he w g r w' hP hx⟩
    · intro w g w' ⟨i, hP⟩ hx
      obtain ⟨Pk, hok⟩ := (h i).op_inv
      exact hok.2.2.2.1 w g w' hP hx
    · intro w g ⟨i, hP⟩ hx
      obtain ⟨Pk, hok⟩ := (h i).op_inv
      exact hok.2.2.2.2.1 w g hP hx
  | mark m p ih =>
    intro ι P h
    refine .mark m p (ih fun i => by cases h i with | mark _ _ hq => exact hq) ?_
    rintro s ⟨i, hP⟩
    cases h i with | mark _ _ _ hm => exact hm s hP

/-- No state satisfies the assertion: every tree is derivable. -/
theorem RG.of_false {P : GWorld γ → Prop} (hP : ∀ s, ¬ P s) (p : Prog α) : RG R G Q P p := by
  have hs : GStable R P := fun s _ h _ => (hP s h).elim
  induction p with
  | ret a => exact .ret a hs fun s h => (hP s h).elim
  | panic => exact .panic hs fun s h => (hP s h).elim
  | ub => exact .ub hP
  | abort => exact .abort hs fun s h => (hP s h).elim
  | div => exact .div hs fun s h => (hP s h).elim
  | op e k ih =>
    exact .op e k (fun _ => P) hs (fun w g _ _ h => (hP _ h).elim)
      (fun _ w g _ _ h => (hP _ h).elim)
      (fun w g _ h => (hP _ h).elim) (fun w g h => (hP _ h).elim) ih
  | mark m p ih => exact .mark m p ih fun s h => (hP s h).elim

/-! ## Drops

A drop of a future runs the stack of cleanups it owes where it stands (`Prog.cancel`). The
rules below say that for a derivable tree this stack is a run of guarantee steps that ends as
the tree's postcondition accepts, from every state of the node's assertion.
-/

/-- A cleanup that `Cleanup.RGOk` accepts, then `k`, or `kp` after a panic, as a cleanup. -/
theorem _root_.Commonware.Cleanup.RGOk.andThen {c : Cleanup} (h : c.RGOk G Q)
    {k kp : Prog Unit} (hk : k.toCleanup.RGOk G Q)
    (hkp : Q.panic → (∀ s, Q.crash s) → kp.toCleanup.RGOk G Q) :
    (c.andThen k kp).toCleanup.RGOk G Q := by
  induction h with
  | done => exact hk
  | panic h1 h2 => exact hkp h1 h2
  | abort h1 => exact .abort h1
  | div h1 => exact .div h1
  | op e f hn hcr hh _ ih => exact .op e _ hn hcr hh ih

/-- An entry of an unwind that `Cleanup.RGOk` accepts, then `k`, or `kp` after a panic. -/
theorem _root_.Commonware.Cleanup.RGOk.unwindStep {c : Cleanup} (h : c.RGOk G Q)
    {k kp : Prog Unit} (hk : k.toCleanup.RGOk G Q)
    (hkp : Q.panic → (∀ s, Q.crash s) → kp.toCleanup.RGOk G Q) :
    (c.unwindStep k kp).toCleanup.RGOk G Q := by
  cases c with
  | done => exact hk
  | div => cases h with | div h1 => exact .div h1
  | _ => exact h.andThen hk hkp

theorem _root_.Commonware.Cleanup.RGOk.unwindAll {s : List Cleanup}
    (hs : ∀ c ∈ s, c.RGOk G Q) (hp : Q.panic) (hc : ∀ x, Q.crash x) :
    (Prog.unwindAll s).toCleanup.RGOk G Q := by
  induction s with
  | nil => exact .panic hp hc
  | cons c s ih =>
    exact (hs c (List.mem_cons_self ..)).unwindStep
      (ih fun x hx => hs x (List.mem_cons_of_mem _ hx)) fun _ _ => .abort hc

/-- A stack of cleanups that `Cleanup.RGOk` accepts runs as one that it accepts. -/
theorem _root_.Commonware.Cleanup.RGOk.runAll {s : List Cleanup}
    (hs : ∀ c ∈ s, c.RGOk G Q) : (Prog.runAll s).toCleanup.RGOk G Q := by
  induction s with
  | nil => exact .done
  | cons c s ih =>
    have ht : ∀ x ∈ s, x.RGOk G Q := fun x hx => hs x (List.mem_cons_of_mem _ hx)
    exact (hs c (List.mem_cons_self ..)).andThen (ih ht) fun hp hc =>
      Cleanup.RGOk.unwindAll ht hp hc

/-- Two destructors in sequence, as a cleanup. -/
theorem _root_.Commonware.Cleanup.RGOk.bind {p : Prog Unit} {f : Unit → Prog Unit}
    (hp : p.toCleanup.RGOk G Q) (hf : (f ()).toCleanup.RGOk G Q) :
    (p.bind f).toCleanup.RGOk G Q := by
  induction p with
  | ret a => exact hf
  | panic => exact hp
  | ub => cases hp
  | abort => exact hp
  | div => exact hp
  | op e k ih =>
    cases hp with
    | op _ _ hn hcr hh hk => exact .op e _ hn hcr hh fun r => ih r (hk r)
  | mark m q ih => exact ih hp

/-- A cleanup that `Cleanup.RGOk` accepts, then `k`, or `kp` after a panic. -/
theorem RG.andThen {c : Cleanup} (h : c.RGOk G Q) {k kp : Prog Unit}
    (hk : RG R G Q.dropPost (fun _ => True) k)
    (hkp : Q.panic → (∀ s, Q.crash s) → RG R G Q.dropPost (fun _ => True) kp) :
    RG R G Q.dropPost (fun _ => True) (c.andThen k kp) := by
  have hs : GStable R (fun _ : GWorld γ => True) := fun _ _ _ _ => trivial
  induction h with
  | done => exact hk
  | panic h1 h2 => exact hkp h1 h2
  | abort h1 => exact .abort hs fun s _ => h1 s
  | div h1 => exact .div hs fun _ _ => h1
  | op e f hn hcr hh _ ih =>
    refine .op e _ (fun _ _ => True) hs (fun w g r w' _ hx => ?_)
      (fun _ _ _ _ _ _ _ => trivial) (fun w g w' _ hx => hcr w g w' hx)
      (fun w _ _ hx => hh w hx) ih
    obtain ⟨g', hg⟩ := hn w g r w' hx
    exact ⟨g', hg, trivial⟩

/-- An entry of an unwind that `Cleanup.RGOk` accepts, then `k`, or `kp` after a panic. -/
theorem RG.unwindStep {c : Cleanup} (h : c.RGOk G Q) {k kp : Prog Unit}
    (hk : RG R G Q.dropPost (fun _ => True) k)
    (hkp : Q.panic → (∀ s, Q.crash s) → RG R G Q.dropPost (fun _ => True) kp) :
    RG R G Q.dropPost (fun _ => True) (c.unwindStep k kp) := by
  have hs : GStable R (fun _ : GWorld γ => True) := fun _ _ _ _ => trivial
  cases c with
  | done => exact hk
  | div => cases h with | div h1 => exact .div hs fun _ _ => h1
  | _ => exact .mark _ _ (RG.andThen h hk hkp) fun _ _ => trivial

theorem RG.unwindAll {s : List Cleanup} (hs : ∀ c ∈ s, c.RGOk G Q) (hp : Q.panic)
    (hc : ∀ x, Q.crash x) : RG R G Q.dropPost (fun _ => True) (Prog.unwindAll s) := by
  have hst : GStable R (fun _ : GWorld γ => True) := fun _ _ _ _ => trivial
  induction s with
  | nil => exact .panic hst fun _ _ => hp
  | cons c s ih =>
    exact RG.unwindStep (hs c (List.mem_cons_self ..))
      (ih fun x hx => hs x (List.mem_cons_of_mem _ hx)) fun _ _ => .abort hst fun x _ => hc x

/-- A stack of cleanups that `Cleanup.RGOk` accepts runs from every state. -/
theorem RG.runAll {s : List Cleanup} (hs : ∀ c ∈ s, c.RGOk G Q) :
    RG R G Q.dropPost (fun _ => True) (Prog.runAll s) := by
  have hst : GStable R (fun _ : GWorld γ => True) := fun _ _ _ _ => trivial
  induction s with
  | nil => exact .ret () hst fun _ _ => trivial
  | cons c s ih =>
    have ht : ∀ x ∈ s, x.RGOk G Q := fun x hx => hs x (List.mem_cons_of_mem _ hx)
    exact RG.andThen (hs c (List.mem_cons_self ..)) (ih ht) fun hp hc => RG.unwindAll ht hp hc

/-- One entry of the unwind of a poll that handed back its state, then the rest of it. -/
private theorem RG.andThen_unwindRun_panic {β : Type} {Q : GPost γ β} {c : Cleanup}
    {s : List Cleanup} (hc0 : c.RGOk G Q) (hc : ∀ x, Q.crash x)
    (ht : RG R G Q (fun _ => True) ((Prog.unwindRun s).bind fun _ => .panic)) :
    RG R G Q (fun _ => True) ((c.andThen (Prog.unwindRun s) .abort).bind fun _ => .panic) := by
  have hst : GStable R (fun _ : GWorld γ => True) := fun _ _ _ _ => trivial
  induction hc0 with
    | done => exact ht
    | panic _ _ => exact .abort hst fun x _ => hc x
    | abort h1 => exact .abort hst fun x _ => h1 x
    | div h1 => exact .div hst fun _ _ => h1
    | op e f hn hcr hh _ ih =>
      refine .op e _ (fun _ _ => True) hst (fun w g r w' _ hx => ?_)
        (fun _ _ _ _ _ _ _ => trivial) (fun w g w' _ hx => hcr w g w' hx)
        (fun w _ _ hx => hh w hx) ih
      obtain ⟨g', hg⟩ := hn w g r w' hx
      exact ⟨g', hg, trivial⟩

/-- The unwind of a poll that handed back its state, before the panic goes on: each entry is a
cleanup that `Cleanup.RGOk` accepts, and a panic that leaves one aborts. -/
theorem RG.unwindRun_panic {β : Type} {Q : GPost γ β} {s : List Cleanup}
    (hs : ∀ c ∈ s, c.RGOk G Q) (hp : Q.panic) (hc : ∀ x, Q.crash x) :
    RG R G Q (fun _ => True) ((Prog.unwindRun s).bind fun _ => .panic) := by
  have hst : GStable R (fun _ : GWorld γ => True) := fun _ _ _ _ => trivial
  induction s with
  | nil => exact .panic hst fun _ _ => hp
  | cons c s ih =>
    have ht := ih fun x hx => hs x (List.mem_cons_of_mem _ hx)
    have hc0 := hs c (List.mem_cons_self ..)
    clear ih hs
    cases c with
    | done => exact ht
    | div => cases hc0 with | div h1 => exact .div hst fun _ _ => h1
    | _ => exact .mark _ _ (RG.andThen_unwindRun_panic hc0 hc ht) fun _ _ => trivial

/-- The stack that a drop of a derivable tree runs holds cleanups that `Cleanup.RGOk`
accepts. -/
theorem RG.owes {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) :
    ∀ {st : GWorld γ}, P st → ∀ {s : List Cleanup}, (∀ c ∈ s, c.RGOk G Q) →
      ∀ {l : List Cleanup}, p.owes s = some l → ∀ c ∈ l, c.RGOk G Q := by
  induction h with
  | div _ _ => intro _ _ _ _ _ hl; simp [Prog.owes] at hl
  | mark m p _ hm ih =>
    intro st hP s hs l hl
    cases m with
    | push c =>
      refine ih (s := c :: s) hP (fun x hx => ?_) hl
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hm st hP
      · exact hs x hx
    | pop =>
      refine ih (s := s.tail) hP (fun x hx => ?_) hl
      cases s with
      | nil => cases hx
      | cons y t => exact hs x (List.mem_cons_of_mem _ hx)
    | here =>
      simp only [Prog.owes, Option.some.injEq] at hl
      exact hl ▸ hs
    | unwind => exact ih (s := s) hP hs hl
  | _ =>
    intro _ _ _ hs _ hl
    simp only [Prog.owes, Option.some.injEq] at hl
    exact hl ▸ hs

/-- A drop of a derivable tree that is not unfolded yet ends in `div`, which `Q` accepts. -/
theorem RG.div_of_owes {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) :
    ∀ {st : GWorld γ}, P st → ∀ {s : List Cleanup}, p.owes s = none → Q.div := by
  induction h with
  | div _ hd => intro st hP _ _; exact hd st hP
  | mark m p _ _ ih =>
    intro st hP s hl
    cases m with
    | push c => exact ih (s := c :: s) hP hl
    | pop => exact ih (s := s.tail) hP hl
    | here => simp [Prog.owes] at hl
    | unwind => exact ih (s := s) hP hl
  | _ => intro _ _ _ hl; simp [Prog.owes] at hl

/-- A drop of a derivable tree, with the cleanups `s` pushed before it, from its assertion. -/
theorem RG.cancel {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) {s : List Cleanup}
    (hs : ∀ c ∈ s, c.RGOk G Q) : RG R G Q.dropPost P (p.cancel s) := by
  rw [Prog.cancel_eq_owes]
  cases hl : p.owes s with
  | none => exact .div h.stable fun st hP => h.div_of_owes hP hl
  | some l =>
    by_cases hsat : ∃ st, P st
    · obtain ⟨st, hP⟩ := hsat
      exact (RG.runAll (h.owes hP hs hl)).pre h.stable fun _ _ => trivial
    · exact RG.of_false (fun st hP => hsat ⟨st, hP⟩) _

/-- The same drop as a cleanup, from a state of the assertion. -/
theorem RG.cancel_rgOk {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) {st : GWorld γ}
    (hP : P st) {s : List Cleanup} (hs : ∀ c ∈ s, c.RGOk G Q) :
    (p.cancel s).toCleanup.RGOk G Q := by
  rw [Prog.cancel_eq_owes]
  cases hl : p.owes s with
  | none => exact .div (h.div_of_owes hP hl)
  | some l => exact Cleanup.RGOk.runAll (h.owes hP hs hl)

/-- The drop of two futures, each standing where a derivation of its own holds, with the
stacks they passed: a cleanup that the guarantee and outcomes of both accept. -/
theorem RG.dropTwo_rgOk {R1 G1 R2 G2 G' : GRel γ} {Q1 : GPost γ α} {Q2 : GPost γ β}
    {δ : Type} {Q' : GPost γ δ} (h1G : ∀ s s', G1 s s' → G' s s')
    (h2G : ∀ s s', G2 s s' → G' s s') (hp1 : Q1.panic → Q'.panic) (hp2 : Q2.panic → Q'.panic)
    (hc1 : ∀ s, Q1.crash s → Q'.crash s) (hc2 : ∀ s, Q2.crash s → Q'.crash s)
    (hd1 : Q1.div → Q'.div) (hd2 : Q2.div → Q'.div)
    {P1 : GWorld γ → Prop} {p : Prog α} (hp : RG R1 G1 Q1 P1 p) {s1 : GWorld γ} (hP1 : P1 s1)
    {sp : List Cleanup} (hsp : ∀ c ∈ sp, c.RGOk G1 Q1)
    {P2 : GWorld γ → Prop} {q : Prog β} (hq : RG R2 G2 Q2 P2 q) {s2 : GWorld γ} (hP2 : P2 s2)
    {sq : List Cleanup} (hsq : ∀ c ∈ sq, c.RGOk G2 Q2) :
    (Prog.dropTwo p sp q sq).RGOk G' Q' := by
  unfold Prog.dropTwo
  cases ha : p.owes sp with
  | none => exact .div (hd1 (hp.div_of_owes hP1 ha))
  | some a =>
    cases hb : q.owes sq with
    | none => exact .div (hd2 (hq.div_of_owes hP2 hb))
    | some b =>
      refine Cleanup.RGOk.runAll fun c hc => ?_
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl
      · exact Cleanup.RGOk.runAll fun c hc => (hp.owes hP1 hsp ha c hc).mono h1G hp1 hc1 hd1
      · exact Cleanup.RGOk.runAll fun c hc => (hq.owes hP2 hsq hb c hc).mono h2G hp2 hc2 hd2

/-- Cleanups pushed in front of a derivable tree. -/
theorem RG.pushAll {P : GWorld γ → Prop} {s : List Cleanup} (hs : ∀ c ∈ s, c.RGOk G Q)
    {t : Prog α} (ht : RG R G Q P t) : RG R G Q P (Prog.pushAll s t) := by
  induction s generalizing t with
  | nil => exact ht
  | cons c s ih =>
    exact ih (fun x hx => hs x (List.mem_cons_of_mem _ hx))
      (.mark _ _ ht fun _ _ => hs c (List.mem_cons_self ..))

end Prog

end Commonware

namespace Commonware

namespace Prog

variable {γ α β : Type}

/-- What `both sa sb` returns when its sides end in `Q1` and `Q2`. See `Prog.bothPost`. -/
def bothGPost (sa : α → Bool) (sb : β → Bool) (Q1 : GPost γ α) (Q2 : GPost γ β) :
    GPost γ (Option α × Option β) where
  ok x s := match x with
    | (some a, none) => Q1.ok a s ∧ sa a = true
    | (some a, some b) => Q1.ok a s ∧ Q2.ok b s ∧ sa a = false
    | (none, some b) => Q2.ok b s ∧ sb b = true
    | (none, none) => False
  panic := Q1.panic ∨ Q2.panic
  crash s := Q1.crash s ∨ Q2.crash s
  div := Q1.div ∨ Q2.div

/--
The side conditions of a composition under a task with rely `R` and guarantee `G`: a step of
one side is a step of the other side's rely and of `G`, a step of `R` is a step of both relies,
and all relations contain the idle steps.
-/
def Par (R G R1 G1 R2 G2 : GRel γ) : Prop :=
  (∀ s s', G1 s s' → R2 s s' ∧ G s s') ∧ (∀ s s', G2 s s' → R1 s s' ∧ G s s') ∧
    (∀ s s', R s s' → R1 s s' ∧ R2 s s') ∧ Idle R1 ∧ Idle R2 ∧ Idle G1 ∧ Idle G2 ∧ Idle G

variable {R G R1 G1 R2 G2 : GRel γ} {Q1 : GPost γ α} {Q2 : GPost γ β}

/--
`both` when the left side is at effect `e`: the induction on the right side. The right side
stands at `q0` with the stack `sq0` of the marks it passed, and the walk through the marks at
its root reaches `q` with the stack `sq`. `da` drops the left side where it stands, and `dr`
is what the run owes while the right side stands at a node.
-/
theorem RG.bothGo (sa : α → Bool) (sb : β → Bool) (hpar : Par R G R1 G1 R2 G2)
    {P1 : GWorld γ → Prop} {e : Eff}
    {left : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β)} {da : Prog Unit}
    {dr : List Cleanup → Prog β → Cleanup}
    {Pk : e.Resp → GWorld γ → Prop} (hs1 : GStable R1 P1)
    (hnext : ∀ w g r w', P1 (w, g) → e.Step w r w' → ∃ g', G1 (w, g) (w', g') ∧ Pk r (w', g'))
    (hyield : e.IsStop → ∀ w g r w', P1 (w, g) → e.Step w r w' → Pk r (w', g))
    (hcrash : ∀ w g w', P1 (w, g) → w.exec e = .crash w' → Q1.crash (w', g))
    (hhang : ∀ w g, P1 (w, g) → w.exec e = .hang → Q1.div)
    (hleft : ∀ r (P2 : GWorld γ → Prop) (sq : List Cleanup) (q : Prog β),
      (∀ c ∈ sq, c.RGOk G2 Q2) → RG R2 G2 Q2 P2 q →
      RG R G (bothGPost sa sb Q1 Q2) (fun s => Pk r s ∧ P2 s) (left r sq q))
    (hda : RG R1 G1 Q1.dropPost P1 da)
    (hdr : ∀ (P2 : GWorld γ → Prop) (sq : List Cleanup) (q : Prog β) (s : GWorld γ),
      (∀ c ∈ sq, c.RGOk G2 Q2) → RG R2 G2 Q2 P2 q → P1 s → P2 s →
      (dr sq q).RGOk G (bothGPost sa sb Q1 Q2))
    {P2 : GWorld γ → Prop} {sq0 : List Cleanup} {q0 : Prog β} (hq0 : RG R2 G2 Q2 P2 q0)
    (hsq0 : ∀ c ∈ sq0, c.RGOk G2 Q2) {sq : List Cleanup} {q : Prog β}
    (hq : RG R2 G2 Q2 P2 q) (hsq : ∀ c ∈ sq, c.RGOk G2 Q2) :
    RG R G (bothGPost sa sb Q1 Q2) (fun s => P1 s ∧ P2 s)
      (Prog.bothGo sb e left da dr sq0 q0 sq q) := by
  obtain ⟨h12, h21, hR, iR1, iR2, iG1, _, iG⟩ := hpar
  have stab : ∀ {P2 : GWorld γ → Prop}, GStable R2 P2 → GStable R (fun s => P1 s ∧ P2 s) :=
    fun hs2 s s' hP hr => ⟨hs1 s s' hP.1 (hR s s' hr).1, hs2 s s' hP.2 (hR s s' hr).2⟩
  -- The left side takes its effect, the right side stands at an assertion that survives it.
  have opLeft : ∀ {P2 : GWorld γ → Prop} (K : e.Resp → Prog (Option α × Option β)),
      GStable R2 P2 → (∀ r, RG R G (bothGPost sa sb Q1 Q2) (fun s => Pk r s ∧ P2 s) (K r)) →
      RG R G (bothGPost sa sb Q1 Q2) (fun s => P1 s ∧ P2 s) (.op e K) := by
    intro P2 K hs2 hK
    refine .op e K (fun r s => Pk r s ∧ P2 s) (stab hs2) (fun w g r w' hP hx => ?_)
      (fun he w g r w' hP hx => ?_) (fun w g w' hP hx => .inl (hcrash w g w' hP.1 hx))
      (fun w g hP hx => .inl (hhang w g hP.1 hx)) hK
    · obtain ⟨g', hg, hk⟩ := hnext w g r w' hP.1 hx
      exact ⟨g', (h12 _ _ hg).2, hk, hs2 _ _ hP.2 (h12 _ _ hg).1⟩
    · refine ⟨hyield he w g r w' hP.1 hx, ?_⟩
      rcases Eff.step_stop he hx with rfl | rfl
      · exact hs2 _ _ hP.2 (iR2.2.1 w g)
      · exact hP.2
  induction hq generalizing sq0 q0 sq with
  | @ret P2' b hs2 h2 =>
    rw [bothGo_ret]
    split
    · next hsb =>
      -- The right side stopped the run: the left side is dropped where it stands.
      have hf := RG.frame (R' := R) (G' := G) (F := fun s => P2' s)
        (fun s s' hP hr => hs2 s s' hP (hR s s' hr).2)
        (fun s s' hP hg => hs2 s s' hP (h12 s s' hg).1)
        (fun s s' hr => (hR s s' hr).1) (fun s s' hg => (h12 s s' hg).2) iG1.2.1 hda
      refine RG.pre (P := fun s => P2' s ∧ P1 s) ?_ (stab hs2) fun s hP => ⟨hP.2, hP.1⟩
      refine RG.bind (Q' := bothGPost sa sb Q1 Q2) hf
        (fun _ P' hs' himp => .mark _ _ (.ret _ hs' fun s hP => ?_) fun _ _ => trivial)
        Or.inl (fun _ => Or.inl) Or.inl
      exact (⟨h2 s (himp s hP).1, hsb⟩ : Q2.ok b s ∧ sb b = true)
    · exact opLeft _ hs2 fun r => .mark _ _ (hleft r _ _ _ hsq0 hq0) fun _ _ => trivial
  | panic hs2 h2 => exact .panic (stab hs2) fun s hP => .inr (h2 s hP.2)
  | ub h2 => exact .ub fun s hP => h2 s hP.2
  | abort hs2 h2 => exact .abort (stab hs2) fun s hP => .inr (h2 s hP.2)
  | div hs2 h2 => exact .div (stab hs2) fun s hP => .inr (h2 s hP.2)
  | @op P2' e' k' Pk' hs2 hnext2 hyield2 hcrash2 hhang2 hk2 ih =>
    rw [bothGo_op]
    refine .op .draw _ (fun _ s => P1 s ∧ P2' s) (stab hs2) (fun w g r w' hP hx => ?_)
      (fun he => by cases he) (fun w g w' _ hx => by cases hx) (fun w g _ hx => by cases hx)
      fun n => ?_
    · obtain ⟨-, rfl⟩ := Eff.step_draw hx
      exact ⟨g, iG.2.1 w g, hs1 _ _ hP.1 (iR1.2.1 w g), hs2 _ _ hP.2 (iR2.2.1 w g)⟩
    · split
      · exact opLeft _ hs2 fun r => .mark _ _ (hleft r _ _ _ hsq0 hq0) fun _ _ => trivial
      · refine .op e' _ (fun r' s => P1 s ∧ Pk' r' s) (stab hs2) (fun w g r w' hP hx => ?_)
          (fun he w g r w' hP hx => ?_) (fun w g w' hP hx => .inr (hcrash2 w g w' hP.2 hx))
          (fun w g hP hx => .inr (hhang2 w g hP.2 hx))
          fun r' => .mark _ _ (.mark _ _ (.mark _ _
            (ih r' (sq0 := sq) (q0 := k' r') (hq0 := hk2 r') (hsq0 := hsq) (sq := sq)
              (hsq := hsq)) fun _ _ => trivial)
            (fun s hP => hdr _ _ _ s hsq (hk2 r') hP.1 hP.2)) fun _ _ => trivial
        · obtain ⟨g', hg, hk⟩ := hnext2 w g r w' hP.2 hx
          exact ⟨g', (h21 _ _ hg).2, hs1 _ _ hP.1 (h21 _ _ hg).1, hk⟩
        · refine ⟨?_, hyield2 he w g r w' hP.2 hx⟩
          rcases Eff.step_stop he hx with rfl | rfl
          · exact hs1 _ _ hP.1 (iR1.2.1 w g)
          · exact hP.1
  | @mark P2' m q' _ hm ih =>
    rw [bothGo_mark]
    by_cases hsat : ∃ s, P2' s
    · obtain ⟨s0, hs0⟩ := hsat
      exact ih (sq0 := sq0) (q0 := q0) (hq0 := hq0) (hsq0 := hsq0) (sq := m.step sq)
        (hsq := Mark.step_rgOk (hm s0 hs0) hsq)
    · exact RG.of_false (fun s hP => hsat ⟨s, hP.2⟩) _

/--
`both` in one state. The left side stands at `p0` with the stack `sp0` of the marks it passed
and walks through the marks at its root to `p` with the stack `sp`. The right side stands at
`q0` with the stack `sq0`.
-/
theorem RG.bothAt (sa : α → Bool) (sb : β → Bool) (hpar : Par R G R1 G1 R2 G2)
    {P1 : GWorld γ → Prop} {sp0 : List Cleanup} {p0 : Prog α} (hp0 : RG R1 G1 Q1 P1 p0)
    (hsp0 : ∀ c ∈ sp0, c.RGOk G1 Q1) {sp : List Cleanup} {p : Prog α}
    (hp : RG R1 G1 Q1 P1 p) (hsp : ∀ c ∈ sp, c.RGOk G1 Q1) :
    ∀ {P2 : GWorld γ → Prop} {sq0 : List Cleanup} {q0 : Prog β}, RG R2 G2 Q2 P2 q0 →
      (∀ c ∈ sq0, c.RGOk G2 Q2) →
      RG R G (bothGPost sa sb Q1 Q2) (fun s => P1 s ∧ P2 s)
        (Prog.bothAt sa sb sq0 q0 sp0 p0 sp p) := by
  have hpar' := hpar
  obtain ⟨h12, h21, hR, _, _, _, iG2, _⟩ := hpar'
  have stab : ∀ {P1 P2 : GWorld γ → Prop}, GStable R1 P1 → GStable R2 P2 →
      GStable R (fun s => P1 s ∧ P2 s) :=
    fun hs1 hs2 s s' hP hr => ⟨hs1 s s' hP.1 (hR s s' hr).1, hs2 s s' hP.2 (hR s s' hr).2⟩
  have hG1 : ∀ s s', G1 s s' → G s s' := fun s s' hg => (h12 s s' hg).2
  have hG2 : ∀ s s', G2 s s' → G s s' := fun s s' hg => (h21 s s' hg).2
  have hdrop : ∀ {P1' P2' : GWorld γ → Prop} {p : Prog α} {q : Prog β} {sp sq : List Cleanup}
      {s : GWorld γ}, RG R1 G1 Q1 P1' p → P1' s → (∀ c ∈ sp, c.RGOk G1 Q1) →
      RG R2 G2 Q2 P2' q → P2' s → (∀ c ∈ sq, c.RGOk G2 Q2) →
      (Prog.dropTwo p sp q sq).RGOk G (bothGPost sa sb Q1 Q2) :=
    fun hp hP1 hsp hq hP2 hsq => RG.dropTwo_rgOk (Q' := bothGPost sa sb Q1 Q2) hG1 hG2 Or.inl
      Or.inr (fun _ => Or.inl) (fun _ => Or.inr) Or.inl Or.inr hp hP1 hsp hq hP2 hsq
  induction hp generalizing sp0 p0 sp with
  | @ret P1' a hs1 h1 =>
    intro P2 sq0 q0 hq hsq0
    simp only [Prog.bothAt]
    split
    · next hsa =>
      -- The left side stopped the run: the right side is dropped where it stands.
      have hf := RG.frame (R' := R) (G' := G) (F := fun s => P1' s)
        (fun s s' hP hr => hs1 s s' hP (hR s s' hr).1)
        (fun s s' hP hg => hs1 s s' hP (h21 s s' hg).1)
        (fun s s' hr => (hR s s' hr).2) hG2 iG2.2.1 (hq.cancel hsq0)
      refine RG.bind (Q' := bothGPost sa sb Q1 Q2) hf
        (fun _ P' hs' himp => .mark _ _ (.ret _ hs' fun s hP => ?_) fun _ _ => trivial)
        Or.inr (fun _ => Or.inr) Or.inr
      exact (⟨h1 s (himp s hP).1, hsa⟩ : Q1.ok a s ∧ sa a = true)
    · next hsa =>
      -- The left side returned: the right side runs alone with the marks it passed pushed
      -- again, the left result is framed.
      have hf := RG.frame (R' := R) (G' := G) (F := fun s => P1' s)
        (fun s s' hP hr => hs1 s s' hP (hR s s' hr).1)
        (fun s s' hP hg => hs1 s s' hP (h21 s s' hg).1)
        (fun s s' hr => (hR s s' hr).2) hG2 iG2.2.1 hq
      refine .mark _ _ (RG.pushAll
        (fun c hc => (hsq0 c hc).mono (Q' := bothGPost sa sb Q1 Q2) hG2 Or.inr (fun _ => Or.inr)
          Or.inr)
        (RG.bind (Q' := bothGPost sa sb Q1 Q2) hf (fun b P' hs' himp => .ret _ hs' fun s hP => ?_)
          Or.inr (fun _ => Or.inr) Or.inr)) fun _ _ => trivial
      obtain ⟨hF, hb⟩ := himp s hP
      exact (⟨h1 s hF, hb, by simpa using hsa⟩ : Q1.ok a s ∧ Q2.ok b s ∧ sa a = false)
  | panic hs1 h1 =>
    intro P2 sq0 q0 hq _
    exact .panic (stab hs1 hq.stable) fun s hP => .inl (h1 s hP.1)
  | ub h1 => intro P2 sq0 q0 _ _; exact .ub fun s hP => h1 s hP.1
  | abort hs1 h1 =>
    intro P2 sq0 q0 hq _
    exact .abort (stab hs1 hq.stable) fun s hP => .inl (h1 s hP.1)
  | div hs1 h1 =>
    intro P2 sq0 q0 hq _
    exact .div (stab hs1 hq.stable) fun s hP => .inl (h1 s hP.1)
  | op e k Pk hs1 hnext hyield hcrash hhang hk ih =>
    intro P2 sq0 q0 hq hsq0
    simp only [Prog.bothAt]
    refine RG.bothGo sa sb hpar hs1 hnext hyield hcrash hhang ?_ (hp0.cancel hsp0) ?_ hq hsq0
      hq hsq0
    · intro r P2' sq q hsq hq'
      refine .mark _ _ (.mark _ _ (ih r (sp0 := sp) (p0 := k r) (hp0 := hk r) (hsp0 := hsp)
        (sp := sp) (hsp := hsp) hq' hsq) fun _ _ => trivial) fun s hP => ?_
      exact hdrop (hk r) hP.1 hsp hq' hP.2 hsq
    · intro P2' sq q s hsq hq' hP1 hP2
      exact hdrop hp0 hP1 hsp0 hq' hP2 hsq
  | @mark P1' m p' _ hm ih =>
    intro P2 sq0 q0 hq hsq0
    simp only [Prog.bothAt]
    by_cases hsat : ∃ s, P1' s
    · obtain ⟨s0, hs0⟩ := hsat
      exact ih (sp0 := sp0) (p0 := p0) (hp0 := hp0) (hsp0 := hsp0) (sp := m.step sp)
        (hsp := Mark.step_rgOk (hm s0 hs0) hsp) hq hsq0
    · exact RG.of_false (fun s hP => hsat ⟨s, hP.1⟩) _

/--
Composition. Two sides whose guarantees are steps of each other's rely, run interleaved by
`both`: the pair of results satisfies `bothGPost`, for every schedule. A side that the other
side stops is dropped where it stands, and the cleanups it owes are steps of its guarantee that
end as its postcondition accepts (`Cleanup.RGOk`, checked at its marks).
-/
theorem RG.both (sa : α → Bool) (sb : β → Bool) (hpar : Par R G R1 G1 R2 G2)
    {P1 : GWorld γ → Prop} {p : Prog α} (hp : RG R1 G1 Q1 P1 p)
    {P2 : GWorld γ → Prop} {q : Prog β} (hq : RG R2 G2 Q2 P2 q) :
    RG R G (bothGPost sa sb Q1 Q2) (fun s => P1 s ∧ P2 s) (Prog.both sa sb p q) := by
  have hpar' := hpar
  obtain ⟨h12, h21, -, -, -, -, -, -⟩ := hpar'
  have hnil1 : ∀ c ∈ ([] : List Cleanup), c.RGOk G1 Q1 := fun _ h => nomatch h
  have hnil2 : ∀ c ∈ ([] : List Cleanup), c.RGOk G2 Q2 := fun _ h => nomatch h
  refine .mark _ _ (.mark _ _ (RG.bothAt sa sb hpar hp hnil1 hp hnil1 hq hnil2)
    fun _ _ => trivial) fun s hP => ?_
  exact RG.dropTwo_rgOk (Q' := bothGPost sa sb Q1 Q2) (fun s s' hg => (h12 s s' hg).2)
    (fun s s' hg => (h21 s s' hg).2) Or.inl Or.inr (fun _ => Or.inl) (fun _ => Or.inr) Or.inl
    Or.inr hp hP.1 hnil1 hq hP.2 hnil2

end Prog

end Commonware

namespace M

open Commonware Commonware.Prog

variable {γ α β : Type} {R G R1 G1 R2 G2 : GRel γ}

/-- From fuel `n₀` on, every unfolding of `m` satisfies the rely-guarantee judgment. -/
def RGAt (n₀ : Nat) (R G : GRel γ) (P : GWorld γ → Prop) (m : M α) (Q : GPost γ α) : Prop :=
  ∀ n, n₀ ≤ n → Prog.RG R G Q P (m.tree n)

/--
Soundness. A computation whose unfoldings satisfy the judgment, run alone from a state in its
precondition, has a meaning that the postcondition accepts with some ghost state. Run inside
an interleaving, the composition rules carry the same fact to the whole.
-/
theorem RGAt.wp {n₀ : Nat} {P : GWorld γ → Prop} {m : M α} {Q : GPost γ α}
    (h : m.RGAt n₀ R G P Q) {w : World} {g : γ} (hw : P (w, g)) : wp m Q.forget w := by
  unfold Commonware.wp
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    have hn' : m.run (max n n₀) w ≠ .div := by
      rw [run_stable m w (Nat.le_max_left n n₀) hn]; exact hn
    rw [result_eq_run m w _ hn']
    have hr := (h (max n n₀) (Nat.le_max_right n n₀)).run hw
    unfold run
    cases hx : (m.tree (max n n₀)).run w <;> simp only [hx, Post.holds, GPost.forget] at hr ⊢ <;>
      exact hr
  · rw [result_eq_div m w fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩]
    have hd : (m.tree n₀).run w = .div :=
      Classical.byContradiction fun hc => hex ⟨n₀, hc⟩
    have hr := (h n₀ (Nat.le_refl _)).run hw
    rw [hd] at hr
    exact hr

theorem rgAt_pure {n₀ : Nat} (a : α) {P : GWorld γ → Prop} {Q : GPost γ α} (hs : GStable R P)
    (h : ∀ s, P s → Q.ok a s) : (pure a : M α).RGAt n₀ R G P Q := fun _ _ => .ret a hs h

theorem RGAt.bind {n₀ : Nat} {P : GWorld γ → Prop} {m : M α} {f : α → M β} {Q : GPost γ α}
    {Q' : GPost γ β} (hm : m.RGAt n₀ R G P Q)
    (hf : ∀ a (P' : GWorld γ → Prop), GStable R P' → (∀ s, P' s → Q.ok a s) →
      (f a).RGAt n₀ R G P' Q')
    (hp : Q.panic → Q'.panic) (hc : ∀ s, Q.crash s → Q'.crash s) (hd : Q.div → Q'.div) :
    (m >>= f).RGAt n₀ R G P Q' :=
  fun n hn => (hm n hn).bind (fun a P' hs h => hf a P' hs h n hn) hp hc hd

/--
Composition of two tasks interleaved by `M.both`, for every schedule. The tasks make no weak
access: `M.both` shares one view between them, where a weak access is undefined behaviour.
-/
theorem RGAt.both {n₀ : Nat} (sa : α → Bool) (sb : β → Bool) (hpar : Par R G R1 G1 R2 G2)
    {P1 P2 : GWorld γ → Prop} {m : M α} {m' : M β} {Q1 : GPost γ α} {Q2 : GPost γ β}
    (hw : m.WeakFree) (hw' : m'.WeakFree)
    (hm : m.RGAt n₀ R1 G1 P1 Q1) (hm' : m'.RGAt n₀ R2 G2 P2 Q2) :
    (M.both sa sb m m').RGAt n₀ R G (fun s => P1 s ∧ P2 s) (bothGPost sa sb Q1 Q2) := by
  rw [M.both, M.noWeak_of_weakFree hw, M.noWeak_of_weakFree hw']
  exact fun n h => (hm n h).both sa sb hpar (hm' n h)

/-- What `M.join` of two sides returns: both results. -/
def joinGPost (Q1 : GPost γ α) (Q2 : GPost γ β) : GPost γ (α × β) where
  ok x s := Q1.ok x.1 s ∧ Q2.ok x.2 s
  panic := Q1.panic ∨ Q2.panic
  crash s := Q1.crash s ∨ Q2.crash s
  div := Q1.div ∨ Q2.div

/-- Composition of two tasks joined by `M.join`, for every schedule. -/
theorem RGAt.join {n₀ : Nat} (hpar : Par R G R1 G1 R2 G2) {P1 P2 : GWorld γ → Prop} {m : M α}
    {m' : M β} {Q1 : GPost γ α} {Q2 : GPost γ β} (hw : m.WeakFree) (hw' : m'.WeakFree)
    (hm : m.RGAt n₀ R1 G1 P1 Q1) (hm' : m'.RGAt n₀ R2 G2 P2 Q2) :
    (M.join m m').RGAt n₀ R G (fun s => P1 s ∧ P2 s) (joinGPost Q1 Q2) := by
  refine RGAt.bind (RGAt.both _ _ hpar hw hw' hm hm') (fun x P' hs h => ?_) id
    (fun _ => id) id
  intro n _
  rcases x with ⟨_ | a, _ | b⟩
  · exact .panic hs fun s hP => (h s hP).elim
  · exact .panic hs fun s hP => absurd (h s hP).2 (by simp)
  · exact .panic hs fun s hP => absurd (h s hP).2 (by simp)
  · exact .ret _ hs fun s hP => ⟨(h s hP).1, (h s hP).2.1⟩

/-- What `M.select` of two sides returns: the result of the side that finished first. -/
def selectGPost (Q1 : GPost γ α) (Q2 : GPost γ β) : GPost γ (α ⊕ β) where
  ok x s := match x with
    | .inl a => Q1.ok a s
    | .inr b => Q2.ok b s
  panic := Q1.panic ∨ Q2.panic
  crash s := Q1.crash s ∨ Q2.crash s
  div := Q1.div ∨ Q2.div

/-- Composition of two tasks raced by `M.select`, for every schedule. -/
theorem RGAt.select {n₀ : Nat} (hpar : Par R G R1 G1 R2 G2) {P1 P2 : GWorld γ → Prop}
    {m : M α} {m' : M β} {Q1 : GPost γ α} {Q2 : GPost γ β} (hw : m.WeakFree)
    (hw' : m'.WeakFree) (hm : m.RGAt n₀ R1 G1 P1 Q1) (hm' : m'.RGAt n₀ R2 G2 P2 Q2) :
    (M.select m m').RGAt n₀ R G (fun s => P1 s ∧ P2 s) (selectGPost Q1 Q2) := by
  refine RGAt.bind (RGAt.both _ _ hpar hw hw' hm hm') (fun x P' hs h => ?_) id
    (fun _ => id) id
  intro n _
  rcases x with ⟨_ | a, _ | b⟩
  · exact .panic hs fun s hP => (h s hP).elim
  · exact .ret _ hs fun s hP => (h s hP).1
  · exact .ret _ hs fun s hP => (h s hP).1
  · exact .ret _ hs fun s hP => absurd (h s hP).2.2 (by simp)

end M

namespace Commonware

namespace Prog

variable {γ α β : Type} {R G : GRel γ} {Q : GPost γ α}

theorem RG.dropHeres {P : GWorld γ → Prop} {p : Prog α} (h : RG R G Q P p) :
    RG R G Q P p.dropHeres := by
  induction h with
  | ret a hs h => exact .ret a hs h
  | panic hs h => exact .panic hs h
  | ub h => exact .ub h
  | abort hs h => exact .abort hs h
  | div hs h => exact .div hs h
  | op e k Pk hs hn hy hc hh hk => exact .op e k Pk hs hn hy hc hh hk
  | mark m p _ hm ih =>
    cases m with
    | push c => exact .mark _ _ ih hm
    | pop => exact .mark _ _ ih hm
    | here => exact ih
    | unwind => exact .mark _ _ ih hm

theorem RG.follow_mark {P : GWorld γ → Prop} {m : Mark} {q : Prog α} {rest : List Answer}
    (h : RG R G Q P (q.follow rest)) (hm : m.RGOk G Q) :
    RG R G Q P ((Prog.mark m q).follow rest) := by
  cases rest with
  | nil =>
    rw [Prog.follow] at h ⊢
    cases m with
    | push c => exact .mark _ _ h fun _ _ => hm
    | pop => exact .mark _ _ h fun _ _ => hm
    | here => exact h
    | unwind => exact .mark _ _ h fun _ _ => hm
  | cons a rest =>
    obtain ⟨e', r⟩ := a
    cases m with
    | push c => rw [Prog.follow]; exact .mark _ _ h fun _ _ => hm; simp
    | pop => rw [Prog.follow]; exact .mark _ _ h fun _ _ => hm; simp
    | here => rw [Prog.follow]; exact h
    | unwind => rw [Prog.follow]; exact .mark _ _ h fun _ _ => hm; simp

/--
What one poll of a derivable tree returns: its result, with an assertion that survives the
rely and implies the postcondition, or the answers recorded on the way and the rest of the
tree, derivable from an assertion that holds now.
-/
def pollGPost (R G : GRel γ) (Q : GPost γ α) (p : Prog α) (path : List Answer) :
    GPost γ (Option α × List Answer) where
  ok x s := ∃ rest, x.2 = path ++ rest ∧ match x.1 with
    | some a => ∃ P, GStable R P ∧ (∀ s', P s' → Q.ok a s') ∧ P s
    | none => ∃ P, RG R G Q P (p.follow rest) ∧ P s
  panic := Q.panic
  crash := Q.crash
  div := Q.div

theorem pollGPost_cons {e : Eff} {k : e.Resp → Prog α} (hne : ¬ e.IsStop) (r : e.Resp)
    {path : List Answer} {x : Option α × List Answer} {s : GWorld γ}
    (h : (pollGPost R G Q (k r) (path ++ [⟨e, r⟩])).ok x s) :
    (pollGPost R G Q (.op e k) path).ok x s := by
  obtain ⟨rest, hx, hr⟩ := h
  have hne' : ¬ (e = .yield ∨ e = .task .sleep) := fun h => hne (Eff.isStop_iff.mpr h)
  have hf : (Prog.op e k).follow (⟨e, r⟩ :: rest) = (k r).follow rest := by
    simp [follow, hne']
  refine ⟨⟨e, r⟩ :: rest, by simp [hx], ?_⟩
  rcases x with ⟨_ | a, xs⟩
  · obtain ⟨P', hP', hs'⟩ := hr
    exact (⟨P', hf ▸ hP', hs'⟩ : ∃ P, RG R G Q P ((Prog.op e k).follow (⟨e, r⟩ :: rest)) ∧ P s)
  · exact hr

theorem pollGPost_pending {p : Prog α} {P : GWorld γ → Prop} (hp : RG R G Q P p)
    (path : List Answer) {s : GWorld γ} (hP : P s) :
    (pollGPost R G Q p path).ok (none, path) s := by
  have h : RG R G Q P (p.follow []) := by rw [Prog.follow]; exact hp.dropHeres
  exact (⟨[], (List.append_nil path).symm, P, h, hP⟩ :
    ∃ rest, path = path ++ rest ∧ ∃ P', RG R G Q P' (p.follow rest) ∧ P' s)

/--
One poll of a derivable tree is derivable, and says what it leaves: the rest of the tree from
an assertion that holds where the poll stopped. A polled `wait`, `lock` or `rlock` takes a
step the tree's own derivation covers (`Eff.Polled`). Its scheduling draw, a poll that finds
no reply and a busy lock are idle steps.
-/
theorem RG.pollGo (iR : Idle R) (iG : Idle G) {P : GWorld γ → Prop} {p : Prog α}
    (hp : RG R G Q P p) (path : List Answer) :
    RG R G (pollGPost R G Q p path) P (pollGo p path) := by
  induction hp generalizing path with
  | ret a hs h =>
    exact .ret _ hs fun s hP => (⟨[], (List.append_nil path).symm, _, hs, h, hP⟩ :
      ∃ rest, path = path ++ rest ∧ ∃ P, GStable R P ∧ (∀ s', P s' → Q.ok a s') ∧ P s)
  | panic hs h => exact .panic hs h
  | ub h => exact .ub h
  | abort hs h => exact .abort hs h
  | div hs h => exact .div hs h
  | @mark P m q hq hm ih =>
    by_cases hsat : ∃ s, P s
    · obtain ⟨s0, hs0⟩ := hsat
      rw [Prog.pollGo]
      refine (ih path).post (Q' := pollGPost R G Q (Prog.mark m q) path) ?_ (fun h => h)
        (fun _ h => h) (fun h => h)
      rintro ⟨_ | a, xs⟩ s ⟨rest, hx, hr⟩
      · obtain ⟨P', hP', hs'⟩ := hr
        exact ⟨rest, hx, P', hP'.follow_mark (hm s0 hs0), hs'⟩
      · exact ⟨rest, hx, hr⟩
    · exact RG.of_false (fun s h => hsat ⟨s, h⟩) _
  | @op P e k Pk hs hnext hyield hcrash hhang hk ih =>
    have hwhole : RG R G Q P (.op e k) := .op e k Pk hs hnext hyield hcrash hhang hk
    have same : ¬ e.IsStop →
        Prog.pollGo (.op e k) path = (.op e fun r => Prog.pollGo (k r) (path ++ [⟨e, r⟩])) →
        RG R G (pollGPost R G Q (.op e k) path) P (Prog.pollGo (.op e k) path) := by
      intro hne hpg
      rw [hpg]
      refine .op e _ Pk hs hnext (fun he => absurd he hne) hcrash hhang fun r => ?_
      exact (ih r _).post (Q' := pollGPost R G Q (.op e k) path)
        (fun _ _ h => pollGPost_cons hne r h) (fun h => h) (fun _ h => h) (fun h => h)
    -- A scheduling draw, then a step that does not block: the polled form of a waiting effect.
    have drawThen : ∀ (K : Nat → Prog (Option α × List Answer)),
        (∀ d, RG R G (pollGPost R G Q (.op e k) path) P (K d)) →
        RG R G (pollGPost R G Q (.op e k) path) P (.op .draw K) := by
      intro K hK
      refine .op .draw K (fun _ => P) hs (fun w g r w' hP hx => ?_) (fun he => by cases he)
        (fun w g w' _ hx => by cases hx) (fun w g _ hx => by cases hx) hK
      obtain ⟨-, rfl⟩ := Eff.step_draw hx
      exact ⟨g, iG.2.1 w g, hs _ _ hP (iR.2.1 w g)⟩
    have pending : RG R G (pollGPost R G Q (.op e k) path) P (.ret (none, path)) :=
      .ret _ hs fun s hP => pollGPost_pending hwhole path hP
    cases e with
    | draw => exact same (fun h => by cases h) (by rw [Prog.pollGo])
    | emit ev => exact same (fun h => by cases h) (by rw [Prog.pollGo])
    | issue q => exact same (fun h => by cases h) (by rw [Prog.pollGo])
    | poll t => exact same (fun h => by cases h) (by rw [Prog.pollGo])
    | weak q o => exact same (fun h => by cases h) (by rw [Prog.pollGo])
    | tls key put => exact same (fun h => by cases h) (by rw [Prog.pollGo])
    | task o =>
      cases o with
      | panicking => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | sleep =>
        rw [Prog.pollGo]
        have hf : (Prog.op (.task .sleep) k).follow [⟨.task .sleep, ()⟩] = .mark .here (k ()) :=
          by simp [follow, Eff.isStop_iff]
        refine .ret _ hs fun s hP => ?_
        obtain ⟨w, g⟩ := s
        exact (⟨[⟨.task .sleep, ()⟩], rfl, Pk (),
          hf ▸ .mark _ _ (hk ()) (fun _ _ => trivial),
          hyield .sleep w g () w hP (.inr rfl)⟩ :
            ∃ rest, path ++ [⟨.task .sleep, ()⟩] = path ++ rest ∧
            ∃ P', RG R G Q P' ((Prog.op (.task .sleep) k).follow rest) ∧ P' (w, g))
    | yield =>
      rw [Prog.pollGo]
      have hf : (Prog.op .yield k).follow [⟨.yield, ()⟩] = .mark .here (k ()) := by
        simp [follow, Eff.isStop_iff]
      refine .ret _ hs fun s hP => ?_
      obtain ⟨w, g⟩ := s
      exact (⟨[⟨.yield, ()⟩], rfl, Pk (), hf ▸ .mark _ _ (hk ()) (fun _ _ => trivial),
        hyield .yield w g () w hP (.inr rfl)⟩ :
          ∃ rest, path ++ [⟨.yield, ()⟩] = path ++ rest ∧
          ∃ P', RG R G Q P' ((Prog.op .yield k).follow rest) ∧ P' (w, g))
    | wait t =>
      rw [Prog.pollGo]
      refine drawThen _ fun d => ?_
      split
      · refine .op (.poll t) _ (fun r s => match r with | some reply => Pk reply s | none => P s)
          hs (fun w g r w' hP hx => ?_) (fun he => by cases he)
          (fun w g w' _ hx => by simp [World.exec] at hx)
          (fun w g _ hx => by simp [World.exec] at hx)
          fun r => ?_
        · have hx' : w.exec (.poll t) = .next r w' := by
            rcases hx with hx | hx
            · exact hx
            · cases hx
          cases r with
          | some reply => exact hnext w g reply w' hP (.inr hx')
          | none => exact ⟨g, iG.2.2 t w g _ w' hx', hs _ _ hP (iR.2.2 t w g _ w' hx')⟩
        · cases r with
          | some reply =>
            dsimp only
            exact (ih reply _).post (Q' := pollGPost R G Q (.op _ k) path)
              (fun _ _ h => pollGPost_cons (fun h => by cases h) reply h)
                (fun h => h) (fun _ h => h)
              (fun h => h)
          | none => exact pending
      · exact pending
    | cell c =>
      cases c with
      | new v => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | get id => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | upd id u => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | tryLock id => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | unlock id v => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | tryRlock id => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | runlock id => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | downgrade id v => exact same (fun h => by cases h) (by rw [Prog.pollGo])
      | lock id =>
        rw [Prog.pollGo]
        refine drawThen _ fun d => ?_
        split
        · refine .op (.cell (.tryLock id)) _
            (fun r s => match r with
              | some (some v) => Pk (some v) s
              | some none => P s
              | none => Pk none s)
            hs (fun w g r w' hP hx => ?_) (fun he => by cases he) ?_ ?_ fun r => ?_
          · have hx' : w.exec (.cell (.tryLock id)) = .next r w' := by
              rcases hx with hx | hx
              · exact hx
              · cases hx
            match r, hx' with
            | some (some v), hx' => exact hnext w g (some v) w' hP (.inr hx')
            | none, hx' => exact hnext w g none w' hP (.inr hx')
            | some none, hx' =>
              have hw : w' = w := by
                rw [World.exec_tryLock] at hx'
                split at hx' <;> simp_all
              subst hw
              exact ⟨g, iG.1 _, hP⟩
          · intro w g w' hP hx
            rw [World.exec_tryLock] at hx
            split at hx
            · cases hx
            · cases hx
            · next heq => cases hx; exact hcrash w g _ hP heq
            · cases hx
          · intro w g _ hx
            rw [World.exec_tryLock] at hx
            split at hx <;> cases hx
          · match r with
            | some (some v) =>
              exact (ih (some v) _).post (Q' := pollGPost R G Q (.op _ k) path)
                (fun _ _ h => pollGPost_cons (fun h => by cases h) (some v) h)
                (fun h => h) (fun _ h => h)
                (fun h => h)
            | some none => exact pending
            | none =>
              exact (ih none _).post (Q' := pollGPost R G Q (.op _ k) path)
                (fun _ _ h => pollGPost_cons (fun h => by cases h) none h)
                (fun h => h) (fun _ h => h)
                (fun h => h)
        · exact pending
      | rlock id =>
        rw [Prog.pollGo]
        refine drawThen _ fun d => ?_
        split
        · refine .op (.cell (.tryRlock id)) _
            (fun r s => match r with
              | some (some v) => Pk (some v) s
              | some none => P s
              | none => Pk none s)
            hs (fun w g r w' hP hx => ?_) (fun he => by cases he) ?_ ?_ fun r => ?_
          · have hx' : w.exec (.cell (.tryRlock id)) = .next r w' := by
              rcases hx with hx | hx
              · exact hx
              · cases hx
            match r, hx' with
            | some (some v), hx' => exact hnext w g (some v) w' hP (.inr hx')
            | none, hx' => exact hnext w g none w' hP (.inr hx')
            | some none, hx' =>
              have hw : w' = w := by
                rw [World.exec_tryRlock] at hx'
                split at hx' <;> simp_all
              subst hw
              exact ⟨g, iG.1 _, hP⟩
          · intro w g w' hP hx
            rw [World.exec_tryRlock] at hx
            split at hx
            · cases hx
            · cases hx
            · next heq => cases hx; exact hcrash w g _ hP heq
            · cases hx
          · intro w g _ hx
            rw [World.exec_tryRlock] at hx
            split at hx <;> cases hx
          · match r with
            | some (some v) =>
              exact (ih (some v) _).post (Q' := pollGPost R G Q (.op _ k) path)
                (fun _ _ h => pollGPost_cons (fun h => by cases h) (some v) h)
                (fun h => h) (fun _ h => h)
                (fun h => h)
            | some none => exact pending
            | none =>
              exact (ih none _).post (Q' := pollGPost R G Q (.op _ k) path)
                (fun _ _ h => pollGPost_cons (fun h => by cases h) none h)
                (fun h => h) (fun _ h => h)
                (fun h => h)
        · exact pending

end Prog

end Commonware

namespace Commonware

open Prog

variable {γ α β : Type} {R G R1 G1 R2 G2 : GRel γ}

/-- What the body of a loop returns: the next state, which satisfies `I`, or the result. -/
def loopGPost {σ ρ : Type} (Q : GPost γ ρ) (I : σ → GWorld γ → Prop) : GPost γ (σ ⊕ ρ) where
  ok x s := match x with
    | .inl st => I st s
    | .inr r => Q.ok r s
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/-- A loop at fuel `n` whose body keeps the invariant `I`. Running out of fuel is `div`. -/
theorem RG.loopGo {σ ρ : Type} {body : σ → M (σ ⊕ ρ)} (n : Nat) {Q : GPost γ ρ}
    (I : σ → GWorld γ → Prop) (hI : ∀ st, GStable R (I st)) (hdiv : Q.div)
    (hbody : ∀ st, Prog.RG R G (loopGPost Q I) (I st) ((body st).tree n)) :
    ∀ k st, Prog.RG R G Q (I st) (rustLoop.go body n k st) := by
  intro k
  induction k with
  | zero => intro st; exact .div (hI st) fun _ _ => hdiv
  | succ k ih =>
    intro st
    refine RG.bind (hbody st) (fun x P' hs h => ?_) (fun h => h) (fun _ h => h) (fun h => h)
    cases x with
    | inl st' => exact (ih st').pre hs h
    | inr r => exact .ret r hs h

/--
A child of an in-task join at fuel `n`, as its own rely-guarantee fact sees it: a finished
child with an assertion that survives its rely and implies its postcondition, or the rest of
the future, derivable from an assertion that holds now.
-/
def ChildAt (R G : GRel γ) (Q : GPost γ α) (n : Nat) : Future.Child α → GWorld γ → Prop
  | .inl a, s => ∃ P, GStable R P ∧ (∀ s', P s' → Q.ok a s') ∧ P s
  | .inr f, s => ∃ P, Prog.RG R G Q P (f.tree n) ∧ P s

theorem ChildAt.stable {Q : GPost γ α} (n : Nat) (c : Future.Child α) :
    GStable R (ChildAt R G Q n c) := by
  cases c with
  | inl a => exact fun s s' ⟨P, hs, h, hP⟩ hr => ⟨P, hs, h, hs s s' hP hr⟩
  | inr f => exact fun s s' ⟨P, h, hP⟩ hr => ⟨P, h, h.stable s s' hP hr⟩

/-- What one poll of a child leaves, before it is wrapped as a child again. -/
def ChildMid (R G : GRel γ) (Q : GPost γ α) (n : Nat) (F : GWorld γ → Prop) :
    GPost γ (Option α × M α) where
  ok y s := F s ∧ match y.1 with
    | some a => ∃ P, GStable R P ∧ (∀ s', P s' → Q.ok a s') ∧ P s
    | none => ∃ P, Prog.RG R G Q P (y.2.tree n) ∧ P s
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/--
One poll of a child of an in-task join, inside the task: the child's own fact carries over,
and a frame `F` that the task's rely and the child's steps keep holds throughout. A poll that
panicked returns `none` where the panic happened: the frame holds there, and the child's
postcondition allowed the panic.
-/
theorem RG.childPoll {Rc Gc : GRel γ} {Qc : GPost γ α} (n : Nat) (iRc : Idle Rc)
    (iGc : Idle Gc) (hR : ∀ s s', R s s' → Rc s s') (hG : ∀ s s', Gc s s' → G s s')
    {F : GWorld γ → Prop} (hFR : GStable R F) (hFG : GStable Gc F) (c : Future.Child α) :
    Prog.RG R G (Qc.withOk fun o s => F s ∧ match o with
        | some c' => ChildAt Rc Gc Qc n c' s
        | none => Qc.panic)
      (fun s => F s ∧ ChildAt Rc Gc Qc n c s) ((Future.Child.poll c).tree n) := by
  have stF : ∀ c, GStable R (fun s => F s ∧ ChildAt Rc Gc Qc n c s) :=
    fun c s s' hP hr => ⟨hFR s s' hP.1 hr, ChildAt.stable n c s s' hP.2 (hR s s' hr)⟩
  cases c with
  | inl a => exact .ret _ (stF _) fun s hP => hP
  | inr f =>
    have key : ∀ J : {P : GWorld γ → Prop // Prog.RG Rc Gc Qc P (f.tree n)},
        Prog.RG R G (Qc.withOk fun o s => F s ∧ match o with
            | some c' => ChildAt Rc Gc Qc n c' s
            | none => Qc.panic) (fun s => F s ∧ J.1 s)
          ((Future.Child.poll (.inr f)).tree n) := by
      rintro ⟨P, hP⟩
      -- The poll, caught, inside the frame: a panic returns none where it happened.
      have h1 := (RG.catchPanic (RG.pollGo iRc iGc hP [])).frame (R' := R) (G' := G) hFR hFG
        hR hG iGc.2.1
      show Prog.RG _ _ _ _ ((((Prog.pollGo (f.tree n) []).bind fun x =>
        .ret (x.1, f.pollRest x)).catchPanic).bind _)
      rw [Prog.catchPanic_bind, Prog.bind_assoc]
      refine RG.bind h1 (fun o P' hs h => ?_) (fun h => h) (fun _ h => h) (fun h => h)
      rcases o with _ | ⟨_ | a, xs⟩
      · exact .ret _ hs fun s hp => h s hp
      · refine .ret _ hs fun s hp => ?_
        obtain ⟨hF, rest, hx, P'', hP'', hs''⟩ := h s hp
        simp only [List.nil_append] at hx
        subst hx
        exact ⟨hF, P'', hP'', hs''⟩
      · refine .ret _ hs fun s hp => ?_
        obtain ⟨hF, rest, hx, hr⟩ := h s hp
        exact ⟨hF, hr⟩
    refine (RG.exists key).pre (stF _) fun s ⟨hF, P, hP, hs⟩ => ⟨⟨P, hP⟩, hF, hs⟩

/-- What `Future.join` returns: both results. A crash at a yield between two polls is not
constrained, and the loop of polls may run forever, so `div` is accepted. -/
def joinFPost (Q1 : GPost γ α) (Q2 : GPost γ β) : GPost γ (α × β) where
  ok x s := Q1.ok x.1 s ∧ Q2.ok x.2 s
  panic := Q1.panic ∨ Q2.panic
  crash _ := True
  div := True

/-- The state of an in-task join at fuel `n`: both children's facts. -/
def JoinAt (R1 G1 R2 G2 : GRel γ) (Q1 : GPost γ α) (Q2 : GPost γ β) (n : Nat)
    (st : Future.Child α × Future.Child β) (s : GWorld γ) : Prop :=
  ChildAt R1 G1 Q1 n st.1 s ∧ ChildAt R2 G2 Q2 n st.2 s

/-- The drop of a child whose fact holds: its output's destructor, or its own drop where it
stands. -/
theorem ChildAt.drop_rgOk {Q : GPost γ α} {n : Nat} {da : α → M Unit}
    (hda : ∀ a, ((da a).tree n).toCleanup.RGOk G Q) {c : Future.Child α} {s : GWorld γ}
    (h : ChildAt R G Q n c s) : ((c.drop da).tree n).toCleanup.RGOk G Q := by
  cases c with
  | inl a => exact hda a
  | inr f =>
    obtain ⟨P, hP, hs⟩ := h
    exact hP.cancel_rgOk hs fun _ h => nomatch h

/-- The drop of the state of an in-task join whose children's facts hold. -/
theorem joinDrop_rgOk (hpar : Par R G R1 G1 R2 G2) {Q1 : GPost γ α} {Q2 : GPost γ β}
    {δ : Type} {Q' : GPost γ δ} (hp1 : Q1.panic → Q'.panic) (hp2 : Q2.panic → Q'.panic)
    (hc1 : ∀ s, Q1.crash s → Q'.crash s) (hc2 : ∀ s, Q2.crash s → Q'.crash s)
    (hd1 : Q1.div → Q'.div) (hd2 : Q2.div → Q'.div) {n : Nat} {da : α → M Unit}
    {db : β → M Unit} (hda : ∀ a, ((da a).tree n).toCleanup.RGOk G1 Q1)
    (hdb : ∀ b, ((db b).tree n).toCleanup.RGOk G2 Q2) {a : Future.Child α}
    {b : Future.Child β} {s : GWorld γ} (h1 : ChildAt R1 G1 Q1 n a s)
    (h2 : ChildAt R2 G2 Q2 n b s) :
    ((Future.joinDrop da db (a, b)).tree n).toCleanup.RGOk G Q' := by
  obtain ⟨h12, h21, -, -, -, -, -, -⟩ := hpar
  rw [Future.joinDrop, M.tree_dropBoth]
  refine Cleanup.RGOk.runAll fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact (ChildAt.drop_rgOk hda h1).mono (fun s s' hg => (h12 s s' hg).2) hp1 hc1 hd1
  · exact (ChildAt.drop_rgOk hdb h2).mono (fun s s' hg => (h21 s s' hg).2) hp2 hc2 hd2

/-- One poll of an in-task join keeps both children's facts. `da` and `db` drop an output that
the join holds when it is dropped: runs of steps of their side's guarantee (`Cleanup.RGOk`). At
a child's panic the join hands back its state, and its drop runs as one entry of the unwind
from the world where the panic happened, where the other child's fact still holds. -/
theorem RG.joinStep (n : Nat) (hpar : Par R G R1 G1 R2 G2) {Q1 : GPost γ α} {Q2 : GPost γ β}
    (da : α → M Unit) (db : β → M Unit) (hda : ∀ a, ((da a).tree n).toCleanup.RGOk G1 Q1)
    (hdb : ∀ b, ((db b).tree n).toCleanup.RGOk G2 Q2) (st : Future.Child α × Future.Child β) :
    Prog.RG R G (loopGPost (joinFPost Q1 Q2) (JoinAt R1 G1 R2 G2 Q1 Q2 n))
      (JoinAt R1 G1 R2 G2 Q1 Q2 n st)
      ((ofPollStep (Future.joinDrop da db) Future.joinPoll st).tree n) := by
  have hpar' := hpar
  obtain ⟨h12, h21, hR, iR1, iR2, iG1, iG2, iG⟩ := hpar'
  have stJ : ∀ st, GStable R (JoinAt R1 G1 R2 G2 Q1 Q2 n st) := fun st s s' hP hr =>
    ⟨ChildAt.stable n st.1 s s' hP.1 (hR s s' hr).1, ChildAt.stable n st.2 s s' hP.2 (hR s s' hr).2⟩
  -- A child that panicked is spent: its drop runs nothing, and its fact is the panic it had.
  have taken1 : Q1.panic → ∀ s, ChildAt R1 G1 Q1 n (.inr Commonware.Future.taken) s :=
    fun hq _ => ⟨fun _ => True, .panic (fun _ _ _ _ => trivial) fun _ _ => hq, trivial⟩
  have taken2 : Q2.panic → ∀ s, ChildAt R2 G2 Q2 n (.inr Commonware.Future.taken) s :=
    fun hq _ => ⟨fun _ => True, .panic (fun _ _ _ _ => trivial) fun _ _ => hq, trivial⟩
  -- A join that handed back its state: the drop of the state is one entry of the unwind.
  have unwind : ∀ (a : Future.Child α) (b : Future.Child β) (P' : GWorld γ → Prop),
      GStable R P' → (∀ s, P' s → (Q1.panic ∨ Q2.panic) ∧ ChildAt R1 G1 Q1 n a s ∧
        ChildAt R2 G2 Q2 n b s) →
      Prog.RG R G (loopGPost (joinFPost Q1 Q2) (JoinAt R1 G1 R2 G2 Q1 Q2 n)) P'
        (((M.unwindRun [Future.joinDrop da db (a, b)]).tree n).bind fun _ => .panic) := by
    intro a b P' hs h
    by_cases hne : ∃ s, P' s
    · obtain ⟨s0, hs0⟩ := hne
      obtain ⟨hq, h1, h2⟩ := h s0 hs0
      have hent := joinDrop_rgOk (Q' := loopGPost (joinFPost Q1 Q2) (JoinAt R1 G1 R2 G2 Q1 Q2 n))
        hpar Or.inl Or.inr (fun _ _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
        (fun _ => trivial) hda hdb h1 h2
      refine (RG.unwindRun_panic (fun c hc => ?_) hq (fun _ => trivial)).pre hs fun _ _ => trivial
      simp only [M.stackAt, List.map, List.mem_cons, List.not_mem_nil, or_false] at hc
      subst hc
      exact hent
    · exact RG.of_false (fun s hs => hne ⟨s, hs⟩) _
  simp only [ofPollStep, Future.joinPoll, M.tree_bind, Prog.bind_assoc]
  -- The first child's poll, the second child's assertion framed.
  have c1 := RG.childPoll (Qc := Q1) (G := G) n iR1 iG1 (fun s s' hr => (hR s s' hr).1)
    (fun s s' hg => (h12 s s' hg).2) (F := ChildAt R2 G2 Q2 n st.2)
    (fun s s' hP hr => ChildAt.stable n st.2 s s' hP (hR s s' hr).2)
    (fun s s' hP hg => ChildAt.stable n st.2 s s' hP (h12 s s' hg).1) st.1
  refine RG.bind (c1.pre (stJ st) fun s hP => ⟨hP.2, hP.1⟩) (fun o P' hs h => ?_)
    (fun h => .inl h) (fun _ _ => trivial) (fun _ => trivial)
  rcases o with _ | a
  · -- The first child panicked: the join hands back (taken, the second child).
    by_cases hq : Q1.panic
    · exact unwind _ _ P' hs fun s hP => ⟨.inl hq, taken1 hq s, (h s hP).1⟩
    · exact RG.of_false (fun s hP => hq (h s hP).2) _
  simp only [M.tree_bind, Prog.bind_assoc]
  -- The second child's poll, the first child's new assertion framed.
  have c2 := RG.childPoll (Qc := Q2) (G := G) n iR2 iG2 (fun s s' hr => (hR s s' hr).2)
    (fun s s' hg => (h21 s s' hg).2) (F := ChildAt R1 G1 Q1 n a)
    (fun s s' hP hr => ChildAt.stable n a s s' hP (hR s s' hr).1)
    (fun s s' hP hg => ChildAt.stable n a s s' hP (h21 s s' hg).1) st.2
  refine RG.bind (c2.pre hs fun s hP => ⟨(h s hP).2, (h s hP).1⟩) (fun o' P'' hs' h' => ?_)
    (fun h => by exact .inr h) (fun _ _ => trivial) (fun _ => trivial)
  rcases o' with _ | b
  · -- The second child panicked: the join hands back (the first child, taken).
    by_cases hq : Q2.panic
    · exact unwind _ _ P'' hs' fun s hP => ⟨.inr hq, (h' s hP).1, taken2 hq s⟩
    · exact RG.of_false (fun s hP => hq (h' s hP).2) _
  rcases a with x | fa <;> rcases b with y | fb
  · -- Both returned: the outputs, after a drop of the taken children that runs nothing.
    exact .ret _ hs' fun s hP => by
      obtain ⟨⟨P1, _, h1, hP1⟩, ⟨P2, _, h2, hP2⟩⟩ := h' s hP
      exact (⟨h1 s hP1, h2 s hP2⟩ : Q1.ok x s ∧ Q2.ok y s)
  all_goals
    -- Pending: the task sleeps, owing the drop of the children.
    refine .mark _ _ (.op (.task .sleep) _ (fun _ s => JoinAt R1 G1 R2 G2 Q1 Q2 n _ s) hs'
      (fun w g r w' hP hx => ?_) (fun _ w g r w' hP hx => ?_) (fun _ _ _ _ _ => trivial)
      (fun w g _ hx => ?_) fun _ => .mark _ _ (.ret _ (stJ _) fun s hP => hP) fun _ _ => trivial)
      fun s hP => ?_
    · obtain ⟨h1, h2⟩ := h' _ hP
      rcases Eff.step_sleep hx with rfl | rfl
      · exact ⟨g, iG.2.1 w g, ChildAt.stable n _ _ _ h1 (iR1.2.1 w g),
          ChildAt.stable n _ _ _ h2 (iR2.2.1 w g)⟩
      · exact ⟨g, iG.1 _, h1, h2⟩
    · obtain ⟨h1, h2⟩ := h' _ hP
      rcases Eff.step_sleep hx with rfl | rfl
      · exact ⟨ChildAt.stable n _ _ _ h1 (iR1.2.1 w g), ChildAt.stable n _ _ _ h2 (iR2.2.1 w g)⟩
      · exact ⟨h1, h2⟩
    · trivial
    · obtain ⟨h1, h2⟩ := h' _ hP
      exact joinDrop_rgOk (Q' := loopGPost (joinFPost Q1 Q2) (JoinAt R1 G1 R2 G2 Q1 Q2 n)) hpar
        Or.inl Or.inr (fun _ _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
        (fun _ => trivial) hda hdb h1 h2

end Commonware

namespace M

open Commonware Commonware.Prog

variable {γ α β : Type} {R G R1 G1 R2 G2 : GRel γ}

/--
Composition of two futures joined inside one task by `Future.join`, which polls them in turn:
each future's own fact carries over when the guarantees are steps of each other's rely.
Premises: `da` and `db`, which drop an output that a dropped join still holds, are runs of
steps of their side's guarantee that end as its postcondition accepts (`Cleanup.RGOk`).
-/
theorem RGAt.futureJoin {n₀ : Nat} (hpar : Par R G R1 G1 R2 G2) (da : α → M Unit)
    (db : β → M Unit) {P1 P2 : GWorld γ → Prop} {f : Future α} {g : Future β}
    {Q1 : GPost γ α} {Q2 : GPost γ β} (hda : ∀ a n, ((da a).tree n).toCleanup.RGOk G1 Q1)
    (hdb : ∀ b n, ((db b).tree n).toCleanup.RGOk G2 Q2) (hf : f.RGAt n₀ R1 G1 P1 Q1)
    (hg : g.RGAt n₀ R2 G2 P2 Q2) :
    (Future.join da db f g).RGAt n₀ R G (fun s => P1 s ∧ P2 s) (joinFPost Q1 Q2) := by
  intro n hn
  have hpar' := hpar
  obtain ⟨_, _, hR, _, _, _, _, _⟩ := hpar'
  have stJ : ∀ st, GStable R (JoinAt R1 G1 R2 G2 Q1 Q2 n st) := fun st s s' hP hr =>
    ⟨ChildAt.stable n st.1 s s' hP.1 (hR s s' hr).1, ChildAt.stable n st.2 s s' hP.2 (hR s s' hr).2⟩
  have hloop := RG.loopGo (Q := joinFPost Q1 Q2) n (JoinAt R1 G1 R2 G2 Q1 Q2 n) stJ trivial
    (fun st => RG.joinStep n hpar da db (fun a => hda a n) (fun b => hdb b n) st) n
    (.inr f, .inr g)
  have st12 : GStable R (fun s => P1 s ∧ P2 s) := fun s s' hP hr =>
    ⟨(hf n hn).stable s s' hP.1 (hR s s' hr).1, (hg n hn).stable s s' hP.2 (hR s s' hr).2⟩
  refine .mark _ _ (.mark _ _ (.mark _ _ (hloop.pre st12 fun s hP =>
    ⟨⟨P1, hf n hn, hP.1⟩, ⟨P2, hg n hn, hP.2⟩⟩) fun _ _ => trivial) fun _ _ => trivial)
    fun s hP => ?_
  exact joinDrop_rgOk (Q' := joinFPost Q1 Q2) hpar Or.inl Or.inr (fun _ _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial) (fun _ => trivial) (fun a => hda a n) (fun b => hdb b n)
    (⟨P1, hf n hn, hP.1⟩ : ChildAt R1 G1 Q1 n (.inr f) s)
    (⟨P2, hg n hn, hP.2⟩ : ChildAt R2 G2 Q2 n (.inr g) s)

end M
