import Commonware.LawProof.WithinCalc

/-!
# Generated code that is one program at every fuel

A poll of `m >>= g` runs `m` as an await does and then polls `g` when `m` is `M.lift p` for a
program `p` without marks whose effects never stop a poll (`M.wp_poll_lift_bind_of_within` of
`Core/Footprint.lean`). `Lifted A m` says that `m` is such a lift whose effects satisfy `A`.
Over generated code it is proved by a walk like `within_walk` with one rule less: a loop
(`rustLoop`) unfolds further with more fuel, so the walk stops there.

```text
 head of m                         rule
 pure, panic, unreachable,         a leaf: the lift of a leaf tree
 ub, abort, div
 M.cell op, M.draw                 a leaf: the lift of one effect, which must satisfy A
 a proved callee                   a leaf: its lemma f.lifted (lift_lemma f)
 m >>= f                           Lifted.bind, then f a for every a
 M.unwinding cs m                  unwinding_push while m cannot panic (WithinCalc.lean).
                                   Else Lifted.unwinding: each cleanup, then m
 let, beta, match on a ctor        whnfCore
 if, match                         split, one goal per arm
 any other constant                unfold it once (a class method: its instance's field)
```
-/

namespace Commonware.LawProof

open Commonware

/-- `m` is one program at every fuel, without marks, whose effects satisfy `A`. -/
def Lifted (A : Eff → Prop) {α : Type} (m : M α) : Prop :=
  ∃ p : Prog α, m = M.lift p ∧ p.NoMarks ∧ p.Within A

/-- An effect that never stops a poll: no wait, lock, rlock, yield or sleep. -/
def NoStop (e : Eff) : Prop :=
  (∀ t, e ≠ .wait t) ∧ (∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) ∧ e ≠ .yield ∧
    e ≠ .task .sleep

variable {A : Eff → Prop} {α β : Type}

theorem noMarks_bind {p : Prog α} {f : α → Prog β} (hp : p.NoMarks) (hf : ∀ a, (f a).NoMarks) :
    (p.bind f).NoMarks := by
  induction hp with
  | ret a => exact hf a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k _ ih => exact .op e _ ih
  | unwind p _ hr ih => exact .unwind _ ih (hr.bind f)

theorem Lifted.bind {m : M α} {f : α → M β} (hm : Lifted A m) (hf : ∀ a, Lifted A (f a)) :
    Lifted A (m >>= f) := by
  obtain ⟨p, rfl, hpn, hpw⟩ := hm
  let q := fun a => Classical.choose (hf a)
  have hq : ∀ a, f a = M.lift (q a) ∧ (q a).NoMarks ∧ (q a).Within A :=
    fun a => Classical.choose_spec (hf a)
  refine ⟨p.bind q, ?_, noMarks_bind hpn fun a => (hq a).2.1,
    Prog.Within.bind hpw fun a => (hq a).2.2⟩
  apply M.ext
  intro n
  show (p.bind fun a => (f a).tree n) = p.bind q
  congr 1
  funext a
  rw [(hq a).1]
  rfl

theorem lifted_pure (a : α) : Lifted A (pure a : M α) := ⟨.ret a, rfl, .ret a, .ret a⟩
theorem lifted_panic : Lifted A (M.panic : M α) := ⟨.panic, rfl, .panic, .panic⟩
theorem lifted_unreachable : Lifted A (M.unreachable : M α) := ⟨.panic, rfl, .panic, .panic⟩
theorem lifted_ub : Lifted A (M.ub : M α) := ⟨.ub, rfl, .ub, .ub⟩
theorem lifted_abort : Lifted A (M.abort : M α) := ⟨.abort, rfl, .abort, .abort⟩
theorem lifted_div : Lifted A (M.div : M α) := ⟨.div, rfl, .div, .div⟩

theorem lifted_cell {c : CellOp} (h : A (.cell c)) : Lifted A (M.cell c) :=
  ⟨.op (.cell c) .ret, rfl, .op _ _ fun r => .ret r, .op _ _ h fun r => .ret r⟩

theorem lifted_draw (h : A .draw) : Lifted A M.draw :=
  ⟨.op .draw .ret, rfl, .op _ _ fun r => .ret r, .op _ _ h fun r => .ret r⟩

/-- A cleanup run before continuations without marks has no marks. -/
theorem andThen_noMarks (c : Cleanup) {k kp : Prog Unit} (hk : k.NoMarks) (hkp : kp.NoMarks) :
    (c.andThen k kp).NoMarks := by
  induction c with
  | done => exact hk
  | panic => exact hkp
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e f ih => exact .op e _ ih

/-- An entry of an unwind run before continuations without marks has no marks but where the
unwind starts. -/
theorem unwindStep_noMarks (c : Cleanup) {k kp : Prog Unit} (hk : k.NoMarks) (hkp : kp.NoMarks)
    (hkr : k.NoRet) (hkpr : kp.NoRet) : (c.unwindStep k kp).NoMarks := by
  cases c with
  | done => exact hk
  | div => exact .div
  | _ => exact .unwind _ (andThen_noMarks _ hk hkp) (Cleanup.andThen_noRet _ hkr hkpr)

/-- Replacing the panics of a tree that never returns by a tree that never returns. -/
theorem noRet_onPanic {p h : Prog α} (hp : p.NoRet) (hh : h.NoRet) : (p.onPanic h).NoRet := by
  induction hp with
  | panic => exact hh
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k _ ih => exact .op e _ ih
  | mark m p _ ih => exact .mark m _ ih

/-- Replacing the panics of a tree without marks by such a tree that never returns. -/
theorem noMarks_onPanic {p h : Prog α} (hp : p.NoMarks) (hh : h.NoMarks) (hr : h.NoRet) :
    (p.onPanic h).NoMarks := by
  induction hp with
  | ret a => exact .ret a
  | panic => exact hh
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k _ ih => exact .op e _ ih
  | unwind p _ hr' ih => exact .unwind _ ih (noRet_onPanic hr' hr)

/-- An unwind has no marks but where its entries start. -/
theorem noMarks_unwindAll : ∀ s : List Cleanup, (Prog.unwindAll s).NoMarks
  | [] => .panic
  | c :: s => unwindStep_noMarks c (noMarks_unwindAll s) .abort (Prog.unwindAll_noRet s) .abort

theorem noMarks_unwindThen (s : List Cleanup) : (Prog.unwindThen s : Prog α).NoMarks :=
  noMarks_bind (noMarks_unwindAll s) fun _ => .panic

theorem noRet_unwindThen (s : List Cleanup) : (Prog.unwindThen s : Prog α).NoRet :=
  (Prog.unwindAll_noRet s).bind _

/-- Each cleanup of a list is one program at every fuel, without marks, within `A`: one
conjunct per cleanup, so that the walk over a list written out proves one goal per cleanup. -/
def AllLifted (A : Eff → Prop) : List (M Unit) → Prop
  | [] => True
  | c :: cs => Lifted A c ∧ AllLifted A cs

/-- Cleanups that are one program at every fuel make the same stack at every fuel. -/
theorem AllLifted.stackAt : ∀ {cs : List (M Unit)}, AllLifted A cs → ∀ n,
    M.stackAt cs n = M.stackAt cs 0
  | [], _, _ => rfl
  | c :: cs, ⟨⟨_, hq, _, _⟩, hs⟩, n => by
    show (c.tree n).toCleanup :: M.stackAt cs n = (c.tree 0).toCleanup :: M.stackAt cs 0
    rw [hq, AllLifted.stackAt hs n]
    rfl

theorem AllLifted.within : ∀ {cs : List (M Unit)}, AllLifted A cs →
    ∀ c ∈ M.stackAt cs 0, c.Within A
  | [], _, _, h => absurd h List.not_mem_nil
  | c :: cs, ⟨⟨_, hq, _, hw⟩, hs⟩, d, h => by
    rcases List.mem_cons.mp h with rfl | h
    · rw [hq]
      exact hw.toCleanup
    · exact AllLifted.within hs d h

/-- A computation whose panics unwind through cleanups, each one program at every fuel, is one
program at every fuel: its panics replaced by the unwind, which marks where it starts. -/
theorem Lifted.unwinding {cs : List (M Unit)} {m : M α} (hc : AllLifted A cs)
    (hm : Lifted A m) : Lifted A (M.unwinding cs m) := by
  obtain ⟨p, rfl, hpn, hpw⟩ := hm
  refine ⟨p.onPanic (Prog.unwindThen (M.stackAt cs 0)), ?_, ?_, ?_⟩
  · apply M.ext
    intro n
    show p.onPanic (Prog.unwindThen (M.stackAt cs n)) =
      p.onPanic (Prog.unwindThen (M.stackAt cs 0))
    rw [hc.stackAt n]
  · exact noMarks_onPanic hpn (noMarks_unwindThen _) (noRet_unwindThen _)
  · exact Prog.Within.onPanic hpw (Prog.Within.unwindThen hc.within)

/-- The walk's lemma for the panic of a failed `unwrap` or `expect` (`lift_known`): the `Debug`
of the value on the formatter of the message in the panic hook, then the drop of the value while
the panic unwinds, each one program at every fuel. -/
theorem _root_.Commonware.Std.Fmt.unwrapFailed.lifted {E : Type} [core.fmt.Debug E]
    [core.marker.Destruct E] (msg : String) (e : E)
    (hd : Lifted A (core.fmt.Debug.fmt e (core.fmt.Formatter.ofString (msg ++ ": "))))
    (hdrop : Lifted A (core.mem.drop_glue e)) :
    Lifted A (Commonware.Std.Fmt.unwrapFailed msg e : M α) := by
  obtain ⟨p, hp, hpn, hpw⟩ := hd
  obtain ⟨q, hq, hqn, hqw⟩ := hdrop
  show Lifted A (Commonware.Std.Fmt.inHook _ >>= fun _ => M.unwinding _ M.panic)
  refine Lifted.bind ⟨Commonware.Std.Fmt.hookTree p, ?_, Commonware.Std.Fmt.hookTree_noMarks hpn,
    Commonware.Std.Fmt.hookTree_within hpw⟩ fun _ => ⟨Prog.unwindThen [q.toCleanup], ?_,
      noMarks_bind (unwindStep_noMarks _ .panic .abort .panic .abort) fun _ => .panic, ?_⟩
  · rw [hp]
    exact M.ext fun _ => rfl
  · rw [hq]
    exact M.ext fun _ => rfl
  · exact Prog.Within.unwindThen fun c hc => by
      rw [List.mem_singleton] at hc
      subst hc
      exact hqw.toCleanup

/-! ## The tactic -/

/-- `NoStop` of one effect with constructors at its head. -/
macro "no_stop" : tactic => `(tactic| (unfold NoStop; refine ⟨fun _ h => ?_,
  fun _ => ⟨fun h => ?_, fun h => ?_⟩, fun h => ?_, fun h => ?_⟩ <;> cases h))

/-- A leaf of the walk: a goal that one lemma closes. -/
syntax "lift_leaf" : tactic

macro_rules | `(tactic| lift_leaf) => `(tactic| exact lifted_pure _)
macro_rules | `(tactic| lift_leaf) => `(tactic| exact lifted_panic)
macro_rules | `(tactic| lift_leaf) => `(tactic| exact lifted_unreachable)
macro_rules | `(tactic| lift_leaf) => `(tactic| exact lifted_ub)
macro_rules | `(tactic| lift_leaf) => `(tactic| exact lifted_abort)
macro_rules | `(tactic| lift_leaf) => `(tactic| exact lifted_div)
macro_rules | `(tactic| lift_leaf) => `(tactic| (refine lifted_cell ?_; no_stop))
macro_rules | `(tactic| lift_leaf) => `(tactic| (refine lifted_draw ?_; no_stop))

open Lean Meta Elab Tactic

/-- The computation of a goal `Lifted A m`. -/
def liftComp (t : Expr) : MetaM Expr := do
  let t ← whnfR (← instantiateMVars t)
  unless t.isAppOfArity ``Lifted 3 do throwError "lift: the goal is not Lifted"
  return t

/-- Reduce the computation by `whnfCore`: let, beta, a match or projection on a constructor. -/
elab "lift_norm" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← liftComp (← g.getType)
  let m := t.appArg!
  let m' ← whnfCore m
  if m' == m then throwError "lift_norm: no change"
  replaceMainGoal [← g.replaceTargetDefEq (mkApp t.appFn! m')]

/-- Unfold the head constant of the computation once. -/
elab "lift_unfold" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← liftComp (← g.getType)
  let some m' ← withinUnfoldHead t.appArg! | throwError "lift_unfold: nothing to unfold"
  replaceMainGoal [← g.replaceTargetDefEq (mkApp t.appFn! m')]

/-- The lemma of a proved callee: `f.lifted` for the head constant `f`. -/
elab "lift_known" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← liftComp (← g.getType)
  let .const n _ := t.appArg!.getAppFn | throwError "lift_known: no constant at the head"
  let thm := n ++ `lifted
  unless (← getEnv).contains thm do throwError "lift_known: no lemma {thm}"
  let gs ← withReducible <| g.apply (← mkConstWithFreshMVarLevels thm)
  replaceMainGoal gs

/-- One step of the walk. Fails when no rule applies. There is no rule for `rustLoop`. -/
macro "lift_step" : tactic => `(tactic| first
  | within_intro
  | with_reducible lift_leaf
  | lift_known
  | with_reducible (refine Lifted.bind ?_ fun _ => ?_)
  | unwinding_push
  | with_reducible (refine Lifted.unwinding ?_ ?_)
  | exact True.intro
  | refine And.intro ?_ ?_
  | lift_norm
  | split
  | lift_unfold)

/-- Walk the computation until no rule applies. -/
macro "lift_walk" : tactic => `(tactic| repeat' lift_step)

/-! ## One lemma per generated function

`lift_lemma f` states `Lifted NoStop (f xs)` for all parameters `xs` of `f`, proves it by
`lift_walk` and adds it as `f.lifted`, which the walk then uses for every call of `f`. A walk
that stops is an error that names each leaf.
-/

/-- The statement `Lifted NoStop (f xs)` for all parameters `xs` of `f`. -/
def liftStatement (fn : Name) : MetaM Expr := do
  let ci ← getConstInfo fn
  let f := mkConst fn (ci.levelParams.map mkLevelParam)
  forallTelescope ci.type fun xs _ => do
    let app := mkAppN f xs
    let ty ← whnfR (← inferType app)
    unless ty.isAppOfArity ``M 1 do throwError "lift_lemma: {fn} does not return M _"
    mkForallFVars xs (mkApp3 (mkConst ``Lifted) (mkConst ``NoStop) ty.appArg! app)

/-- The computation of a goal the walk stopped at, for the report. -/
def liftLeaf (g : MVarId) : MetaM MessageData := g.withContext do
  let t ← whnfR (← instantiateMVars (← g.getType))
  let e := if t.isAppOfArity ``Lifted 3 then t.appArg! else t
  return m!"{← ppExpr e}"

open Command in
elab "lift_lemma " f:ident : command => do
  let fn ← liftCoreM <| realizeGlobalConstNoOverload f
  let ci ← getConstInfo fn
  liftTermElabM do
    let s ← liftStatement fn
    let mv ← mkFreshExprMVar s
    let gs ← Tactic.run mv.mvarId! (evalTactic (← `(tactic| (intros; lift_walk))))
    unless gs.isEmpty do
      let leaves ← gs.mapM fun g => liftLeaf g
      let body := MessageData.joinSep leaves Format.line
      throwError "lift_lemma {fn}: the walk stopped at {gs.length} leaves:{indentD body}"
    let pf ← instantiateMVars mv
    let nm := fn ++ `lifted
    addDecl <| .thmDecl { name := nm, levelParams := ci.levelParams, type := s, value := pf }

end Commonware.LawProof
