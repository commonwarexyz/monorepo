import Commonware.Core.Unwind

/-!
# Shapes of the hand models that the build refuses

Two rules of Rust bind every hand model of a dependency. Each rule has a shape that a model
breaks in its text, and these commands refuse that shape in every definition of the models
(the modules under `Commonware.Std` and `Commonware.Glue`, tests left out).

```text
 Rust                                       refused shape
 a panic drops what the panicking frame     a model that owns a value of a type its caller
 owns while it unwinds                      chooses, and runs outside M.unwinding a call of
                                            its caller, a call of another definition handed
                                            the caller's code but not all it owns, a panic,
                                            an assert, or a drop that another drop follows
 drop glue drops every part, also after     a destructor (core.marker.Destruct) that runs two
 the drop of one part panicked              drops one after the other, Std.dropAll, or a loop
                                            of drops (List.forM ..), outside M.dropParts
```

A model owns a value when an explicit parameter has a type with a destructor binder of the
model (`[core.marker.Destruct T]` and `T` in the parameter's type) or is a callable with state
(`Commonware.Std.FnSt`). A call of its caller is a method of a class at one of its instance
binders whose result is in `M` (a destructor is read as a drop), a call of a callable with
state (`FnSt.run`), or a call of a parameter that is a function. A call inside
`Std.Fmt.inHook` counts as guarded: a panic there aborts and unwinds nothing, and so does a
call of `Iterator.next`, `next_back` or `FnSt.run` that passes the caller's drops as
`lent`. A compiled recursion is read through its unfolding equation. The rules read the text of a model, not what
a value holds at the call: a model whose shape is right for its source (a loop of drops where
the source has no guard) or whose gap is stated is named after `except`, with its reason, where
the command runs over the whole library (Std/ModelShapesAll.lean).
-/

open Lean Meta Elab Command

namespace Commonware.Std.ModelShapes

/-- True for a module of the hand models, tests left out. -/
def modelModule (m : Name) : Bool :=
  ((`Commonware.Std).isPrefixOf m || (`Commonware.Glue).isPrefixOf m) &&
    !(m.toString.endsWith "Tests" || m.toString.endsWith "Test")

/-- The heads that drop a value, with the number of arguments of a drop: fewer is the
destructor as a function, not a drop. -/
def dropHeads : List (Name × Nat) := [(`core.mem.drop_glue, 3),
  (`core.marker.Destruct.drop_glue, 3), (`Commonware.Std.dropAll, 3),
  (`Commonware.Std.FnSt.dropNow, 3), (`Commonware.Std.dropSlice, 3), (`core.mem.drop, 3),
  (`core.mem.drop_glue_if, 4)]

/-- True when `e` is a drop: a head of `dropHeads` with all its arguments. -/
def isDrop (e : Expr) : Bool :=
  match e.getAppFn.constName? with
  | some c => dropHeads.any fun (h, n) => h == c && e.getAppNumArgs ≥ n
  | none => false

/-- The methods of a class that take the drops of their caller's unwind edge as `lent`, their
last argument: a call that passes a list runs them at its panics. -/
def lentHeads : List Name := [`core.iter.traits.iterator.Iterator.next,
  `core.iter.traits.double_ended.DoubleEndedIterator.next_back]

/-- The loops of the library whose step can be a drop: a loop of drops stops at the first panic. -/
def loopHeads : List Name := [`List.forM, `List.mapM, `List.foldlM, `Array.forM, `Array.mapM,
  `Array.foldlM, `List.forA]

/-- True when `e` is a loop of `loopHeads` that drops in its step. -/
def isDropLoop (e : Expr) : Bool :=
  match e.getAppFn.constName? with
  | some c => loopHeads.contains c && e.getAppArgs.any fun a =>
      (a.find? fun x => x.constName?.any fun n => dropHeads.any (·.1 == n)).isSome
  | none => false

/-- The heads that call a callable with state. -/
def runHeads : List Name := [`Commonware.Std.FnSt.run, `Commonware.Std.FnSt.run',
  `Commonware.Std.FnSt.run2, `Commonware.Std.FnSt.run2']

/-- True when `e` is a call of a callable with state with all its arguments: its last one is
the caller's drops, which run only while a panic of the call unwinds (Std/FnState.lean). -/
def isRun (e : Expr) : Bool :=
  match e.getAppFn.constName? with
  | some c => runHeads.contains c && e.getAppNumArgs ≥ 6
  | none => false

/-- True when `e` runs a drop outside the cleanups of `M.unwinding` and the parts of
`M.dropParts`. -/
partial def runsDrop (e : Expr) : Bool :=
  if e.isAppOfArity `M.unwinding 3 then runsDrop e.appArg!
  else if isRun e then e.getAppArgs.pop.any runsDrop
  else if e.isAppOf `M.dropParts then false
  else
    isDrop e || match e with
      | .app a b => runsDrop a || runsDrop b
      | .lam _ t b _ => runsDrop t || runsDrop b
      | .letE _ t v b _ => runsDrop t || runsDrop v || runsDrop b
      | .mdata _ b => runsDrop b
      | .proj _ _ b => runsDrop b
      | _ => false

/-- True when `e` runs a drop outside `M.unwinding`, `M.dropParts` and the panic hook: a drop
whose panic nothing in the model guards. -/
partial def runsBareDrop (e : Expr) : Bool :=
  if e.isAppOfArity `M.unwinding 3 || e.isAppOf `M.dropParts ||
    e.isAppOf `Commonware.Std.Fmt.inHook then false
  else if isRun e then e.getAppArgs.pop.any runsBareDrop
  else
    isDrop e || match e with
      | .app a b => runsBareDrop a || runsBareDrop b
      | .lam _ t b _ => runsBareDrop t || runsBareDrop b
      | .letE _ t v b _ => runsBareDrop t || runsBareDrop v || runsBareDrop b
      | .mdata _ b => runsBareDrop b
      | .proj _ _ b => runsBareDrop b
      | _ => false

/-- The sites of `e` where a panic can start outside `M.unwinding`, `M.dropParts` and the panic
hook, each as a short text. `binders` are the parameters of the definition, `owned` those it
owns. A call of a method that takes `lent` counts as guarded when the call passes a list. A call
of another definition that is handed a callable of the caller but not every owned value runs
the caller's code while the rest stays owned here. -/
partial def bareSites (binders : Array Expr) (e : Expr) (guarded : Bool)
    (owned : Array Expr := #[]) (self : Name := .anonymous) :
    StateT (Array String) MetaM Unit := do
  let f := e.getAppFn
  let args := e.getAppArgs
  let push (w : String) : StateT (Array String) MetaM Unit :=
    unless guarded do modify (·.push w)
  if let some c := f.constName? then
    if c == `M.unwinding && args.size == 3 then
      -- The cleanups run only while a panic unwinds, where a panic of theirs aborts.
      bareSites binders args[1]! true owned self
      bareSites binders args[2]! true owned self
      return
    if (c == `M.dropParts && args.size == 1) || c == `Commonware.Std.Fmt.inHook then
      for a in args do bareSites binders a true owned self
      return
    if c == `Bind.bind && args.size == 6 && runsBareDrop args[4]! && runsDrop args[5]! then
      push "a drop that another drop follows"
    if isDropLoop e then push "a loop of drops"
    -- A definition handed a callable binder: the caller's code runs inside it.
    let handed := args.filter fun a => a.isFVar && binders.contains a
    if !(runHeads.contains c) && c != self && !owned.isEmpty && !(owned.all handed.contains) then
      for a in handed do
        let t ← whnfR (← inferType a)
        if t.isForall || t.isAppOf `Commonware.Std.FnSt then
          if (← whnfR (← inferType e)).isAppOf `M then
            push s!"a call of {c} that is handed the caller's code"
          break
    -- A callable with state runs the drops it is lent where it panics (Std/FnState.lean).
    if runHeads.contains c && args.back?.all (·.isAppOf `List.nil) then
      push s!"a call of a callable ({c})"
    if c == `M.panic then push "a panic"
    if c == `massert then push "an assert"
    if let some info := (← getEnv).getProjectionFnInfo? c then
      if info.fromClass && info.numParams < args.size then
        let inst := args[info.numParams]!
        let lent := lentHeads.contains c && args.size == info.numParams + 3 &&
          !args.back!.isAppOf `List.nil
        -- A destructor is a drop, which the rule of drops reads.
        let drop := c == `core.marker.Destruct.drop_glue
        if inst.isFVar && binders.contains inst && !lent && !drop then
          if (← whnfR (← inferType e)).isAppOf `M then push s!"a call of the caller's {c}"
  else if f.isFVar && binders.contains f && args.size > 0 then
    if (← whnfR (← inferType e)).isAppOf `M then push "a call of a function parameter"
  match e with
  | .app _ _ => for a in args do bareSites binders a guarded owned self
  | .lam n t b bi =>
    withLocalDecl n bi t fun x => bareSites binders (b.instantiate1 x) guarded owned self
  | .letE _ _ v b _ =>
    bareSites binders v guarded owned self
    bareSites binders (b.instantiate1 v) guarded owned self
  | .mdata _ b => bareSites binders b guarded owned self
  | .proj _ _ b => bareSites binders b guarded owned self
  | _ => pure ()

/-- The explicit parameters that a model owns: a value of a type with a destructor binder of
the model, or a callable with state. -/
def ownedParams (xs : Array Expr) : MetaM (Array Expr) := do
  let mut destructs : Array Expr := #[]
  for x in xs do
    let d ← x.fvarId!.getDecl
    if d.binderInfo.isInstImplicit && d.type.isAppOf `core.marker.Destruct then
      destructs := destructs.push d.type.appArg!
  let mut out : Array Expr := #[]
  for x in xs do
    let d ← x.fvarId!.getDecl
    unless d.binderInfo.isExplicit do continue
    if d.type.isForall then continue
    let owned := d.type.isAppOf `Commonware.Std.FnSt ||
      destructs.any fun t => t.hasAnyFVar fun v => d.type.containsFVar v
    if owned then out := out.push x
  return out

/-- The value of a definition with its local definitions and redexes unfolded, so the join
points of `do` blocks are read in place. -/
def bodyOf (v : Expr) : MetaM Expr := do
  return (← zetaReduce v).headBeta

/-- The findings of the unwinding rule at the definition `c` with value `v`. -/
def unwindFindings (c : Name) (v : Expr) : MetaM (Array MessageData) := do
  lambdaTelescope (← bodyOf v) fun xs body => do
    let body ← Core.betaReduce body
    let owned ← ownedParams xs
    if owned.isEmpty then return #[]
    let names ← owned.mapM fun x => return (← x.fvarId!.getDecl).userName
    let ((), sites) ← (bareSites xs body false owned c).run #[]
    return sites.map fun s => m!"{.ofConstName c} owns {names.toList} and runs {s} outside \
      M.unwinding: a panic there skips the drops that Rust runs while the panic unwinds"

/-- The findings of the parts rule at the destructor `c` with value `v`. -/
def partsFindings (c : Name) (v : Expr) : MetaM (Array MessageData) := do
  lambdaTelescope (← bodyOf v) fun _ body => do
    let body ← Core.betaReduce body
    let ((), sites) ← (bareSites #[] body false).run #[]
    let mut out : Array MessageData := #[]
    if sites.contains "a drop that another drop follows" then
      out := out.push m!"{.ofConstName c} drops parts one after the other outside \
        M.dropParts: after the drop of one part panics, Rust still drops the later parts"
    if sites.contains "a loop of drops" then
      out := out.push m!"{.ofConstName c} drops elements in a loop outside M.dropParts, which \
        stops at the first panic"
    if (body.find? (·.isAppOf `Commonware.Std.dropAll)).isSome then
      out := out.push m!"{.ofConstName c} drops elements with Commonware.Std.dropAll, which \
        stops at the first panic"
    return out

/-- True for a definition whose type ends in `core.marker.Destruct _`. -/
def isDestructor (c : Name) : MetaM Bool := do
  let some info := (← getEnv).find? c | return false
  forallTelescopeReducing info.type fun _ b => return b.isAppOf `core.marker.Destruct

/-- True when the value of `c` is compiled recursion: its body is in an auxiliary definition. -/
def compiledRecursion (c : Name) (v : Expr) : Bool :=
  (v.find? fun e => e.constName?.any fun n => n.isInternal && c.isPrefixOf n).isSome

/-- The value of `c` as its source states it: for compiled recursion, the right side of its
unfolding equation, abstracted over the parameters. -/
def sourceValue (c : Name) (v : Expr) : MetaM Expr := do
  unless compiledRecursion c v do return v
  let some eqn ← getUnfoldEqnFor? c (nonRec := true) | return v
  let some info := (← getEnv).find? eqn | return v
  forallTelescope info.type fun xs eq => do
    let some (_, _, rhs) := eq.eq? | return v
    mkLambdaFVars xs rhs

/-- The findings of both rules at the definition `c`. -/
def findings (c : Name) : MetaM (Array MessageData) := do
  let some info := (← getEnv).find? c | return #[]
  let some v := (match info with
    | .defnInfo d => some d.value
    | .opaqueInfo d => some d.value
    | _ => none) | return #[]
  let v ← sourceValue c v
  if ← isDestructor c then partsFindings c v else unwindFindings c v

/-- The definitions of the models in scope, sorted by name. -/
def modelDecls : CoreM (Array Name) := do
  let env ← getEnv
  let mut out : Array Name := #[]
  for (c, _) in env.constants.map₁.toList do
    let some i := env.getModuleIdxFor? c | continue
    unless modelModule env.header.moduleNames[i.toNat]! do continue
    if c.isInternal || c == `core.mem.drop_glue then continue
    out := out.push c
  return out.qsort (·.toString < ·.toString)

end Commonware.Std.ModelShapes

open Commonware.Std.ModelShapes in
/-- `#check_model_shapes` fails for each definition of the hand models that breaks one of the
two rules of the module doc, except the definitions named after `except`. A listed definition
that breaks no rule fails too, so the list only shrinks. `#check_model_shapes N ..` checks the
definitions named instead. -/
syntax (name := checkModelShapesCmd) "#check_model_shapes" (ppSpace ident)*
  (" except" (ppSpace ident)*)? : command

open Commonware.Std.ModelShapes in
@[command_elab checkModelShapesCmd] def elabCheckModelShapes : CommandElab := fun stx => do
  let named ← stx[1].getArgs.mapM fun id => liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let skipIds := if stx[2].getNumArgs == 2 then stx[2][1].getArgs else #[]
  let skip ← skipIds.mapM fun id => liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let decls ← if named.isEmpty then liftCoreM modelDecls else pure named
  let mut stale := skip
  for c in decls do
    let found ← liftTermElabM <| findings c
    if skip.contains c then
      if found.isEmpty then
        logError m!"{.ofConstName c} is listed after except, but it breaks no rule"
      stale := stale.erase c
    else
      for m in found do logError m
  for c in stale do
    logError m!"{.ofConstName c} is listed after except, but it is no definition of the models"
  if named.isEmpty then
    logInfo m!"model shapes: {decls.size} definitions of the hand models read, {skip.size} listed"
