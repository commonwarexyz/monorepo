import Commonware.LawProof.Vocab
import Commonware.Runtime.VisitedWithin
import Commonware.Std.FormatterLaws
import Commonware.Core.DropList

/-!
# Every effect of generated buffer code is a buffer effect

`X_within` of `Std/BufferLawsAlways.lean` says that every effect a call performs is a cell
operation or a scheduling draw (`BufEff`). Over the generated `iobuf` it is proved by walking
the generated body. The walk is the tactic `within_walk`. At each step it looks at the head of
the computation and applies one rule:

```text
 head of m                         rule
 pure, panic, unreachable,         a leaf: no effect (M.within_pure, ...). Within accepts the
 ub, abort, div                    panic, ub, abort and div leaves and asks nothing of them
 M.cell op, M.draw                 a leaf: one buffer effect (within_cell_buf, within_draw_buf),
                                   for BufRunEff an op that is no lock and no rlock
                                   (within_get_run, ..., within_draw_run)
 a proved callee                   a leaf: its lemma (within_known)
 m >>= f                           M.Within.bind, then f a for every a
 M.unwinding cs m                  unwinding_push while m cannot panic: the cleanups move into
                                   m and vanish at its leaves. Else M.within_unwinding_all:
                                   each cleanup, then m
 rustLoop body                     M.within_rustLoop, then body s for every s
 let, beta, match on a ctor        whnfCore
 if, match                         split, one goal per arm
 any other constant                unfold it once (a class method: its instance's field)
```

A goal on which no rule applies stays open, so the walk reports the exact leaf it stopped at.
`BufEff` and `BufRunEff` here have the bodies of `Commonware.Buf.BufEff` and
`Commonware.Buf.BufRunEff` in `Std/BufferLawsAlways.lean`.

`BufRunEff` is the footprint of buffer code that never stops a poll. A buffer effect is a cell
operation or a draw, and of those only a `lock` and an `rlock` stop a poll (`Eff.PollRuns` of
`Core/PollMarks.lean`).
-/

namespace Commonware.LawProof

open Commonware

/-- An effect that buffer code performs: a cell operation or a scheduling draw. -/
def BufEff : Eff → Prop
  | .cell _ => True
  | .draw => True
  | _ => False

theorem within_cell_buf (c : CellOp) : (M.cell c).Within BufEff := M.within_cell trivial

theorem within_draw_buf : M.draw.Within BufEff := M.within_draw trivial

/-- An effect of buffer code that never stops a poll: a buffer effect that is no `lock` and no
`rlock`. -/
def BufRunEff (e : Eff) : Prop := BufEff e ∧ ∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)

theorem within_cell_run {c : CellOp} (hl : ∀ id, c ≠ .lock id) (hr : ∀ id, c ≠ .rlock id) :
    (M.cell c).Within BufRunEff :=
  M.within_cell ⟨trivial, fun id =>
    ⟨fun h => hl id (Eff.cell.inj h), fun h => hr id (Eff.cell.inj h)⟩⟩

/-! The cell leaves of the walk for `BufRunEff`: one lemma per operation that is no `lock` and
no `rlock`, so that a leaf closes by unification alone. -/

theorem within_new_run (v : Val) : (M.cell (.new v)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_get_run (id : Nat) : (M.cell (.get id)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_upd_run (id : Nat) (u : CellUpd) : (M.cell (.upd id u)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_tryLock_run (id : Nat) : (M.cell (.tryLock id)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_unlock_run (id : Nat) (v : Val) : (M.cell (.unlock id v)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_tryRlock_run (id : Nat) : (M.cell (.tryRlock id)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_runlock_run (id : Nat) : (M.cell (.runlock id)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_downgrade_run (id : Nat) (v : Val) :
    (M.cell (.downgrade id v)).Within BufRunEff :=
  within_cell_run (fun _ h => nomatch h) (fun _ h => nomatch h)

theorem within_draw_run : M.draw.Within BufRunEff :=
  M.within_draw ⟨trivial, fun _ => ⟨fun h => (nomatch h), fun h => (nomatch h)⟩⟩

theorem within_buf_of_run {α : Type} {m : M α} (h : m.Within BufRunEff) : m.Within BufEff :=
  h.mono fun _ he => he.1

/-- The premise of a footprint fact whose run reaches the drop of a `Bytes` through the table
`od`: every destructor the table runs performs only buffer effects that are no lock and no
rlock. The runtime's table meets it whenever the table of the owner types it does not decode does
(`ownerDropsOver_run` of `WithinGen.lean`). So a theorem at the runtime's table assumes it of
`Commonware.RawBytes.callerOwners` alone: of the `Drop` of a caller's owner type. -/
class OwnerDropsRun (od : Commonware.RawBytes.OwnerDrops) : Prop where
  run : ∀ tag v, (Commonware.RawBytes.OwnerDrops.dropOwner (self := od) tag v).Within BufRunEff

/-- Code with buffer effects only issues no storage request. -/
theorem noIssue_of_within {α : Type} {m : M α} (h : m.Within BufEff) : m.NoIssue :=
  h.noIssue fun _ he r hr => by subst hr; exact he

/-! ## The tactic -/

/-- A leaf of the walk: a goal that one lemma closes. Extended by `macro_rules`. -/
syntax "within_leaf" : tactic

macro_rules | `(tactic| within_leaf) => `(tactic| exact M.within_pure _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact M.within_panic)
macro_rules | `(tactic| within_leaf) => `(tactic| exact M.within_unreachable)
macro_rules | `(tactic| within_leaf) => `(tactic| exact M.within_ub)
macro_rules | `(tactic| within_leaf) => `(tactic| exact M.within_abort)
macro_rules | `(tactic| within_leaf) => `(tactic| exact M.within_div)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_cell_buf _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_draw_buf)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_new_run _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_get_run _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_upd_run _ _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_tryLock_run _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_unlock_run _ _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_tryRlock_run _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_runlock_run _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_downgrade_run _ _)
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_draw_run)

open Lean Meta Elab Tactic

/-- The constants the walk never unfolds: binds and leaves have their own rules, and the
effects that are no buffer effects stay as leaves to report. -/
def withinStops : List Name :=
  [``Bind.bind, ``Pure.pure, ``M.lift, ``M.cell, ``M.draw, ``M.issue, ``M.wait,
    ``M.poll, ``M.emit, ``M.yield, ``M.sleep, ``M.panicking, ``M.panic, ``M.ub, ``M.abort,
    ``M.div, ``M.unwinding,
    ``M.unreachable, ``rustLoop]

/-- The computation of a goal `m.Within A`. -/
def withinComp (t : Expr) : MetaM Expr := do
  let t ← whnfR (← instantiateMVars t)
  unless t.isAppOfArity ``M.Within 3 do throwError "within: the goal is not M.Within"
  return t

/-- The drop of an owner through a table that an `OwnerDropsRun` premise covers: a leaf. The head
is checked first, so that every other step of the walk pays nothing for the rule. -/
elab "within_owner_drop" : tactic => withMainContext do
  let t ← withinComp (← (← getMainGoal).getType)
  unless t.appArg!.getAppFn.isConstOf ``Commonware.RawBytes.OwnerDrops.dropOwner do
    throwError "within_owner_drop: no drop through an OwnerDrops table"
  evalTactic (← `(tactic| first
    | exact OwnerDropsRun.run _ _
    | exact within_buf_of_run (OwnerDropsRun.run _ _)))

macro_rules | `(tactic| within_leaf) => `(tactic| within_owner_drop)

/-- The panic of a failed unwrap or expect: the walk goes on with the Debug of the value on the
formatter of the message, then with its drop (`Std.Fmt.within_unwrapFailed`). -/
elab "within_unwrap_failed" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← withinComp (← g.getType)
  unless t.appArg!.getAppFn.isConstOf ``Commonware.Std.Fmt.unwrapFailed do
    throwError "within_unwrap_failed: no failed unwrap"
  let thm ← mkConstWithFreshMVarLevels ``Commonware.Std.Fmt.within_unwrapFailed
  replaceMainGoal (← g.apply thm)

macro_rules | `(tactic| within_leaf) => `(tactic| within_unwrap_failed)

/-- The drop of a value with parts (`M.dropParts`): one goal per part. -/
macro_rules | `(tactic| within_leaf) => `(tactic|
  (refine M.within_dropParts ?_
   simp only [List.forall_mem_cons, List.forall_mem_map, List.not_mem_nil, false_imp_iff,
     implies_true, and_true]))
macro_rules | `(tactic| within_leaf) => `(tactic| refine And.intro ?_ ?_)

/-- Unfold the head constant of `e` once: a class method through its instance, any other
definition by delta. -/
def withinUnfoldHead (e : Expr) : MetaM (Option Expr) := do
  let .const n _ := e.getAppFn | return none
  if withinStops.contains n then return none
  if let some info ← getProjectionFnInfo? n then
    let args := e.getAppArgs
    if h : info.numParams < args.size then
      let s ← whnf args[info.numParams]
      let .const c _ := s.getAppFn | return none
      let some (.ctorInfo ci) := (← getEnv).find? c | return none
      let sargs := s.getAppArgs
      if h' : ci.numParams + info.i < sargs.size then
        let fld := sargs[ci.numParams + info.i]
        return some (mkAppN fld (args.extract (info.numParams + 1) args.size)).headBeta
    return none
  unfoldDefinition? e

/-- Reduce the computation by `whnfCore`: let, beta, a match or projection on a constructor. -/
elab "within_norm" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← withinComp (← g.getType)
  let m := t.appArg!
  let m' ← whnfCore m
  if m' == m then throwError "within_norm: no change"
  replaceMainGoal [← g.replaceTargetDefEq (mkApp t.appFn! m')]

/-- Unfold the head constant of the computation once. -/
elab "within_unfold" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← withinComp (← g.getType)
  let some m' ← withinUnfoldHead t.appArg! | throwError "within_unfold: nothing to unfold"
  replaceMainGoal [← g.replaceTargetDefEq (mkApp t.appFn! m')]

/-- The lemma of a proved callee, for the head constant `f`: `f.within_run` on a goal over
`BufRunEff`, else `f.within_buf`. -/
elab "within_known" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← withinComp (← g.getType)
  let .const n _ := t.appArg!.getAppFn | throwError "within_known: no constant at the head"
  let thm := n ++ (if t.appFn!.appArg!.isConstOf ``BufRunEff then `within_run else `within_buf)
  unless (← getEnv).contains thm do throwError "within_known: no lemma {thm}"
  let gs ← withReducible <| g.apply (← mkConstWithFreshMVarLevels thm)
  replaceMainGoal gs

/-- A hypothesis `∀ xs, (g xs).Within A` of the context, for a call of a parameter's method. -/
elab "within_hyp" : tactic => withMainContext do
  let g ← getMainGoal
  discard <| withinComp (← g.getType)
  for d in ← getLCtx do
    if d.isImplementationDetail then continue
    let s ← saveState
    try
      let gs ← withReducible <| g.apply d.toExpr
      replaceMainGoal gs
      return
    catch _ => s.restore
  throwError "within_hyp: no hypothesis applies"

/-- Introduce the binder of a goal that is syntactically a `∀`. -/
elab "within_intro" : tactic => withMainContext do
  let g ← getMainGoal
  unless (← instantiateMVars (← g.getType)).isForall do throwError "within_intro: no binder"
  let (_, g') ← g.intro1
  replaceMainGoal [g']

/-- The effects that return their response, and the leaves that end a run without a panic:
no run of one panics, so a scope of cleanups around one is the effect itself, by definition. -/
def unwindingFree : List Name :=
  [``M.cell, ``M.draw, ``M.emit, ``M.issue, ``M.yield, ``M.panicking, ``M.ub, ``M.abort, ``M.div]

/-- The drop of `none` drops nothing. -/
theorem drop_glue_none {T : Type} [core.marker.Destruct T] :
    core.mem.drop_glue (none : Option T) = (pure () : M Unit) := rfl

/-- A cleanup that runs nothing: `pure ()`, or a drop under a flag that says the place moved
(`core.mem.drop_glue_if false x`). Each is `pure ()` by definition. -/
def cleanupNone (e : Expr) : MetaM Bool := do
  let e ← whnfCore (← instantiateMVars e)
  if e.isAppOfArity ``Pure.pure 4 then return true
  return e.isAppOfArity ``core.mem.drop_glue_if 4 && (e.getArg! 2).isConstOf ``Bool.false

/-- A masked value is at most its mask, so it is below every bound above the mask. -/
theorem U64.lt_and_of_lt (x c k : U64) (h : c.toNat < k.toNat) :
    U64.lt (U64.and x c) k = true := by
  have hle : (x &&& c).toNat ≤ c.toNat := by
    rw [UInt64.toNat_and]
    exact Nat.and_le_right
  simp only [U64.lt, U64.and, RInt.lt, decide_eq_true_eq]
  show ((x &&& c).toNat : Int) < (k.toNat : Int)
  omega

/-- A masked shift amount below the width passes the range check of a shift (`RInt.shl`). -/
theorem U64.shift_ok_and {T : Type} [RInt T] (x c : U64) (h : c.toNat < RInt.bits T) :
    0 ≤ RInt.toInt (U64.and x c) ∧ RInt.toInt (U64.and x c) < (RInt.bits T : Int) := by
  have hle : (x &&& c).toNat ≤ c.toNat := by
    rw [UInt64.toNat_and]
    exact Nat.and_le_right
  show 0 ≤ ((x &&& c).toNat : Int) ∧ ((x &&& c).toNat : Int) < (RInt.bits T : Int)
  omega

/-- Proves a condition that holds for every value of its variables because each sits in a masked
value `x & c` with a mask `c` below the bound: rustc's overflow check of a shift by a masked
amount, and the range check of the shift itself. -/
macro "masked_check" : tactic => `(tactic| first
  | exact U64.lt_and_of_lt _ _ _ (by decide)
  | exact U64.shift_ok_and _ _ (by decide))

/-- A proof of `cond` by `masked_check`, or none. -/
def maskedProof (cond : Expr) : TacticM (Option Expr) := do
  let g ← mkFreshExprMVar cond
  try
    let [] ← Tactic.run g.mvarId! (evalTactic (← `(tactic| masked_check))) | return none
    return some (← instantiateMVars g)
  catch _ => return none

/-- The scopes `M.unwinding cs1 (M.unwinding cs2 (.. (M.unwinding csk m)))` of a computation:
each outer one without its statement, outermost first, and the innermost one. -/
partial def scopeLayers (u : Expr) (acc : Array Expr := #[]) : MetaM (Array Expr × Expr) := do
  let m ← whnfCore u.appArg!
  if m.isAppOfArity ``M.unwinding 3 then scopeLayers m (acc.push u.appFn!)
  else return (acc, mkApp u.appFn! m)

/-- Move the cleanups of a goal `P (M.unwinding cs m)` into `m` as far as `m` cannot panic,
so that the walk checks only cleanups that can run. It works on the innermost of nested scopes.
Cleanups that run nothing go (`cleanupNone`), and a scope without cleanups is its statement
(`M.unwinding_nil`). Around a bind each side keeps the cleanups (`M.unwinding_bind`). Around
`pure` and the leaves of `unwindingFree` they are gone. An `if` whose condition has no variables
is decided, a check on a masked value below its bound holds (`masked_check`), and another `if`
or a `match` splits. Any other constant that is no stop of the walk unfolds inside, a proved
callee too: its lemma says nothing of its panics. Fails at a panic, a loop or another stop,
where the walk checks each cleanup. -/
elab "unwinding_push" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← whnfR (← instantiateMVars (← g.getType))
  let u0 := t.appArg!
  unless u0.isAppOfArity ``M.unwinding 3 do throwError "unwinding_push: no cleanups"
  let (layers, u) ← scopeLayers u0
  let wrap (x : Expr) : Expr := layers.foldr (fun l acc => mkApp l acc) x
  -- The new innermost scope, equal by definition.
  let setDefEq (x : Expr) : TacticM Unit := do
    replaceMainGoal [← g.replaceTargetDefEq (mkApp t.appFn! (wrap x))]
  -- The new innermost scope, by an equation `pf : u = x`.
  let setEq (pf : Expr) : TacticM Unit := do
    let some (ty, _, x) := (← inferType pf).eq? | throwError "unwinding_push: no equation"
    let motive ← withLocalDeclD `x ty fun v => mkLambdaFVars #[v] (mkApp t.appFn! (wrap v))
    replaceMainGoal [← g.replaceTargetEq (mkApp t.appFn! (wrap x)) (← mkCongrArg motive pf)]
  let cs := u.appFn!.appArg!
  let m := u.appArg!
  if let some (ty, elems) := (← instantiateMVars cs).listLit? then
    let kept ← elems.filterM fun e => return !(← cleanupNone e)
    if kept.length < elems.length then
      setDefEq (mkApp (mkApp u.appFn!.appFn! (← mkListLit ty kept)) m)
      return
    if kept.isEmpty then
      setEq (← mkAppM ``M.unwinding_nil #[m])
      return
  -- Split the goal with its innermost statement in the reduced form, so that `split` sees the
  -- `if` or `match` at its head.
  let splitHere : TacticM Unit := do
    replaceMainGoal [← g.replaceTargetDefEq (mkApp t.appFn! (wrap u))]
    evalTactic (← `(tactic| split))
  if m.isLet then
    setDefEq (mkApp u.appFn! (m.letBody!.instantiate1 m.letValue!))
    return
  let .const n _ := m.getAppFn | throwError "unwinding_push: no constant at the head"
  if n == ``Bind.bind && m.getAppNumArgs == 6 then
    -- A computation without variables that is `pure v` by definition, such as a constant
    -- (`FORMAT`) or a field of one, gives its value to the rest.
    let a := m.getArg! 4
    if !a.hasFVar && !a.hasMVar then
      let v ← mkFreshExprMVar (m.getArg! 2)
      if ← isDefEq a (← mkAppOptM ``Pure.pure #[m.getArg! 0, none, m.getArg! 2, v]) then
        setDefEq (mkApp u.appFn! ((m.getArg! 5).beta #[← instantiateMVars v]))
        return
    setEq (← mkAppM ``M.unwinding_bind #[cs, a, m.getArg! 5])
  else if n == ``Pure.pure || unwindingFree.contains n then
    setDefEq m
  else if n == ``ite then
    let c := m.getArg! 1
    let args := fun h => #[some c, some (m.getArg! 2), some h, some (m.getArg! 0),
      some (m.getArg! 3), some (m.getArg! 4)]
    if !c.hasFVar && !c.hasMVar then
      -- A condition without variables is decided.
      let d ← whnfD (← mkAppOptM ``Decidable.decide #[c, m.getArg! 2])
      if d.isConstOf ``Bool.true then
        setEq (← mkCongrArg u.appFn! (← mkAppOptM ``if_pos (args (← mkDecideProof c))))
      else if d.isConstOf ``Bool.false then
        setEq (← mkCongrArg u.appFn! (← mkAppOptM ``if_neg (args (← mkDecideProof (mkNot c)))))
      else
        splitHere
    else if let some h ← maskedProof c then
      -- A check on a masked value below its bound holds, whatever the value.
      setEq (← mkCongrArg u.appFn! (← mkAppOptM ``if_pos (args h)))
    else
      splitHere
  else if n == ``dite || (← isMatcherApp m) then
    splitHere
  else if withinStops.contains n || n == ``Commonware.Std.Fmt.unwrapFailed then
    -- A failed unwrap panics: the walk checks the cleanups, then the unwrap by its leaf rule.
    throwError "unwinding_push: {n} may panic"
  else
    let some m' ← withinUnfoldHead m | throwError "unwinding_push: {n} does not unfold"
    setDefEq (mkApp u.appFn! m')

/-- One step of the walk. Fails when no rule applies. -/
macro "within_step" : tactic => `(tactic| first
  | within_intro
  | with_reducible within_leaf
  | within_known
  | within_hyp
  | with_reducible (refine M.Within.bind ?_ fun _ => ?_)
  | unwinding_push
  | with_reducible (refine M.within_unwinding_all ?_ ?_)
  | exact True.intro
  | refine And.intro ?_ ?_
  | with_reducible (refine M.within_rustLoop (fun _ => ?_) _)
  | within_norm
  | split
  | within_unfold)

/-- Walk the computation until no rule applies. -/
macro "within_walk" : tactic => `(tactic| repeat' within_step)

/-- A join point of generated code, `let bb := fun xs => body` in front of the rest: its body is
walked once, for all arguments, and the rest is walked with `bb` an opaque function that has
that fact, so each call of it is a leaf (`within_hyp`). -/
elab "within_join" : tactic => withMainContext do
  let g ← getMainGoal
  let t ← withinComp (← g.getType)
  let m := t.appArg!
  unless m.isLet && m.letValue!.isLambda do throwError "within_join: no join point"
  let v := m.letValue!
  let A := t.appFn!.appArg!
  -- The fact about a function `f` of the join point's type: every call is within `A`.
  let fact (f : Expr) : MetaM Expr := lambdaTelescope v fun xs body => do
    let β := (← whnfR (← inferType body)).appArg!
    mkForallFVars xs (← mkAppOptM ``M.Within #[β, A, mkAppN f xs])
  let p1 ← mkFreshExprSyntheticOpaqueMVar (← fact v)
  let restTy ← withLocalDeclD `bb (← inferType v) fun bb => do
    mkForallFVars #[bb] (← mkArrow (← fact bb) (mkApp t.appFn! (m.letBody!.instantiate1 bb)))
  let p2 ← mkFreshExprSyntheticOpaqueMVar restTy
  let pf := mkApp2 p2 v p1
  unless ← isDefEq (← inferType pf) (← g.getType) do throwError "within_join: no match"
  g.assign pf
  replaceMainGoal [p1.mvarId!, p2.mvarId!]

/-- The walk for code whose cleanups are within the footprint whatever the drop flags: each join
point is walked once (`within_join`), and each scope checks its cleanups once, where it stands
(`M.within_unwinding_all`), instead of at each panic of its statement. -/
macro "within_walk_joins" : tactic => `(tactic| repeat' (first
  | within_join
  | with_reducible (refine M.within_unwinding_all ?_ ?_)
  | within_step))

/-! ## Two lemmas per generated function

`within_lemma f` states `∀ xs, (f xs).Within BufRunEff` over the parameters of `f`, proves
it by `within_walk` and adds it as `f.within_run`, with its weakening `f.within_buf` to
`BufEff`. The walk then uses them for every call of `f`. With `(ownerDrops)` the statement
takes, for each `OwnerDrops` table among the parameters, the premise `OwnerDropsRun` of that
table: the walk reaches the drop of a `Bytes`, whose owner's destructor the table runs. A walk
that stops is an error that names each leaf.
-/

/-- The statement `∀ xs, (f xs).Within P`, with `[OwnerDropsRun od]` for each table `od`
among `xs` when `premise`. -/
def withinStatement (fn : Name) (premise : Bool) (P : Name) : MetaM Expr := do
  let ci ← getConstInfo fn
  let f := mkConst fn (ci.levelParams.map mkLevelParam)
  forallTelescope ci.type fun xs _ => do
    let app := mkAppN f xs
    let ty ← whnfR (← inferType app)
    unless ty.isAppOfArity ``M 1 do throwError "within_lemma: {fn} does not return M _"
    let body := mkApp3 (mkConst ``M.Within) ty.appArg! (mkConst P) app
    let tables ← if premise then
        xs.filterM fun x => do
          return (← whnfR (← inferType x)).isConstOf ``Commonware.RawBytes.OwnerDrops
      else pure #[]
    let rec withPremises (i : Nat) (hs : Array Expr) : MetaM Expr := do
      if h : i < tables.size then
        withLocalDecl `h .instImplicit (mkApp (mkConst ``OwnerDropsRun) tables[i]) fun hx =>
          withPremises (i + 1) (hs.push hx)
      else
        mkForallFVars (xs ++ hs) body
    withPremises 0 #[]

/-- Run the walk on the statement. Returns the proof and the goals it stopped at. -/
def withinProve (s : Expr) : TermElabM (Expr × List MVarId) := do
  let mv ← mkFreshExprMVar s
  let gs ← Tactic.run mv.mvarId! (evalTactic (← `(tactic| (intros; within_walk))))
  return (← instantiateMVars mv, gs)

/-- The computation of a goal the walk stopped at, for the report. -/
def withinLeaf (g : MVarId) : MetaM MessageData := g.withContext do
  let t ← whnfR (← instantiateMVars (← g.getType))
  let e := if t.isAppOfArity ``M.Within 3 then t.appArg! else t
  return m!"{← ppExpr e}"

/-- Add `f.within_run`, the statement `s` over `BufRunEff` with its proof `pf`, and
`f.within_buf` from it by `within_buf_of_run`. -/
def withinAdd (fn : Name) (premise : Bool) (s pf : Expr) : MetaM Unit := do
  let ci ← getConstInfo fn
  let run := fn ++ `within_run
  addDecl <| .thmDecl { name := run, levelParams := ci.levelParams, type := s, value := pf }
  let sb ← withinStatement fn premise ``BufEff
  let pb ← forallTelescope sb fun xs _ => do
    let h := mkAppN (mkConst run (ci.levelParams.map mkLevelParam)) xs
    mkLambdaFVars xs (← mkAppM ``within_buf_of_run #[h])
  addDecl <| .thmDecl
    { name := fn ++ `within_buf, levelParams := ci.levelParams, type := sb, value := pb }

/-- Prove `f.within_run` and `f.within_buf` for every `OwnerDrops` table, else for every table
that meets `OwnerDropsRun`. Returns `none` when proved, else the leaves of the walk with the
premise. -/
def withinTry (fn : Name) : TermElabM (Option (List MessageData)) := do
  let mut left : List MVarId := []
  for premise in [false, true] do
    let s ← withinStatement fn premise ``BufRunEff
    let (pf, gs) ← withinProve s
    if gs.isEmpty then
      withinAdd fn premise s pf
      return none
    left := gs
  return some (← left.mapM fun g => withinLeaf g)

open Command in
/-- Report mode: prove `f.within_run` and `f.within_buf` when the walk closes, log the leaves
otherwise. -/
elab "#within_try " f:ident : command => do
  let fn ← liftCoreM <| realizeGlobalConstNoOverload f
  liftTermElabM do
    match ← withinTry fn with
    | none =>
      let ty ← inferType (mkConst (fn ++ `within_run)
        ((← getConstInfo fn).levelParams.map mkLevelParam))
      let gen := !(ty.find? (·.isConstOf ``OwnerDropsRun)).isSome
      logInfo m!"WITHIN {fn}: proved{if gen then "" else " (OwnerDropsRun)"}"
    | some leaves =>
      let body := MessageData.joinSep leaves Format.line
      logInfo m!"WITHIN {fn}: stopped at {leaves.length} leaves:{indentD body}"

open Command in
elab "within_lemma " conc:("(ownerDrops) ")? f:ident : command => do
  let fn ← liftCoreM <| realizeGlobalConstNoOverload f
  liftTermElabM do
    let s ← withinStatement fn conc.isSome ``BufRunEff
    let (pf, gs) ← withinProve s
    unless gs.isEmpty do
      let leaves ← gs.mapM fun g => withinLeaf g
      let body := MessageData.joinSep leaves Format.line
      throwError "within_lemma {fn}: the walk stopped at {gs.length} leaves:{indentD body}"
    withinAdd fn conc.isSome s pf

/-! ## What the walk refuses for `BufRunEff`

Each program below can stop a poll, or reaches an effect the walk cannot classify. The walk
for `BufEff` closes it, the walk for `BufRunEff` stops at the leaf, and `within_lemma` gives it
no lemma.
-/

namespace WithinRunTest

/-- Takes the lock of a cell, through a callee whose lemma is over `BufEff` only. -/
def lockStep (id : Nat) : M Unit := do
  let _ ← M.cell (.lock id)
  pure ()

theorem lockStep.within_buf (id : Nat) : (lockStep id).Within BufEff := by within_walk

def callsLockStep : M Unit := do
  lockStep 7
  M.draw >>= fun _ => pure ()

example (id : Nat) : (M.cell (.lock id)).Within BufEff := by
  fail_if_success (apply within_buf_of_run; within_walk; done)
  within_walk

example (id : Nat) : (M.cell (.rlock id)).Within BufEff := by
  fail_if_success (apply within_buf_of_run; within_walk; done)
  within_walk

example (c : CellOp) : (M.cell c).Within BufEff := by
  fail_if_success (apply within_buf_of_run; within_walk; done)
  within_walk

example : callsLockStep.Within BufEff := by
  fail_if_success (apply within_buf_of_run; within_walk; done)
  within_walk

example (g : Nat → M Unit) (h : ∀ x, (g x).Within BufEff) (x : Nat) : (g x).Within BufEff := by
  fail_if_success (apply within_buf_of_run; within_walk; done)
  within_walk

/-- info: WITHIN Commonware.LawProof.WithinRunTest.callsLockStep: stopped at 1 leaves:
  M.cell (CellOp.lock 7) -/
#guard_msgs (whitespace := lax) in
#within_try callsLockStep

example (a : Nat) (u : CellUpd) (v : Val) :
    (do let _ ← M.cell (.get a); let _ ← M.cell (.upd a u); let _ ← M.cell (.new v); M.draw :
      M Nat).Within BufRunEff := by
  within_walk

end WithinRunTest

end Commonware.LawProof
