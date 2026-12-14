import Aeneas
import Lean.Elab.Command
import Lean.Util.CollectAxioms

/-! # Checking the claims of a Rust module and the laws of trait implementations

Trusted, and independent of the code under proof. A claim is a Rust function that returns
`bool`, extracted by Aeneas to a definition returning `Result Bool`. `#check_claims ns` fails
unless every constant directly in the namespace `ns`, which is every function of the Rust module
`ns`, is such a definition `c` with a theorem `c.holds` that depends only on Lean's standard
axioms and states exactly:

> For all arguments of `c`: if, for every argument whose type is a structure (an extracted trait
> implementation), each field that is a function into `Result` returns `ok` on every input, then
> `c` applied to the arguments returns `ok true`.

The hypotheses, one per such field, say only that the trait implementations do not panic or
loop. They include the fields of a field that is itself a structure, which is how an
implementation carries those of its parent and associated traits. A field this check does not
recognise as a function into `Result` only drops a hypothesis, which makes the statement
stronger. `claim% c` writes the statement for a `holds` theorem; the check computes it again, so
`claim%` need not be trusted.

## Laws of trait implementations

A lawful trait is a Rust trait whose name starts with `Lawful`, extracted to a structure. Its
laws are its provided methods that return `bool`: Aeneas extracts the body of the provided
method `law` of the trait `T` to `T.law.default`, which takes the implementation, and every
implementation to a definition of the structure. A required method has no such default and is
not a law. `#check_lawful ns` fails unless some definition under the namespace `ns` implements
a lawful trait, and every such definition `inst`, for every law of its trait, leaves the law's
field at its default and has a theorem `inst.law.holds` that depends only on Lean's standard
axioms and states exactly:

> For all parameters of `inst` and all arguments of the law, under the hypotheses above for
> those among them whose type is a structure: `T.law.default` applied to `inst` and the
> arguments returns `ok true`.

An implementation that overrides a law is rejected, since its theorem would no longer be about
the law of the trait. A definition counts as an implementation if its type ends in the trait's
structure, so one written in Lean must also satisfy the laws. `lawful% inst law` writes the
statement; the check computes it again.
-/

open Lean Meta Elab Term Command

namespace ClaimCheck

/-- `α` if `ty` is `Result α`, unfolding reducible definitions such as `RustM`. -/
def resultOf? (ty : Expr) : MetaM (Option Expr) := do
  let ty ← whnfR ty
  if ty.isAppOfArity ``Aeneas.Std.Result 1 then return some ty.appArg! else return none

/-- For an argument `x` whose type is a structure: for each field that is a function into
`Result`, the hypothesis that it returns `ok` on every input, and the same for each field that
is itself a structure (the implementation of a parent or associated trait). -/
partial def returns (x : Expr) : MetaM (Array Expr) := do
  let .const S _ := (← whnfR (← inferType x)).getAppFn | return #[]
  let env ← getEnv
  unless isStructure env S do return #[]
  let mut hyps := #[]
  for field in getStructureFields env S do
    let f ← mkProjection x field
    let hyp? ← forallTelescope (← inferType f) fun inputs body => do
      let some α ← resultOf? body | return none
      let isOk ← withLocalDeclD `v α fun v => do
        let ok ← mkAppOptM ``Aeneas.Std.Result.ok #[α, v]
        mkLambdaFVars #[v] (← mkEq (mkAppN f inputs) ok)
      return some (← mkForallFVars inputs (← mkAppM ``Exists #[isOk]))
    if let some hyp := hyp? then hyps := hyps.push hyp else hyps := hyps ++ (← returns f)
  return hyps

/-- For all `args`: if the trait implementations among them return, then `run` is `ok true`. -/
def holdsFor (args : Array Expr) (run : Expr) : MetaM Expr := do
  let hyps ← args.foldlM (fun hyps x => return hyps ++ (← returns x)) #[]
  let isTrue ← mkEq run
    (← mkAppOptM ``Aeneas.Std.Result.ok #[mkConst ``Bool, mkConst ``Bool.true])
  mkForallFVars args (← hyps.foldrM (fun h acc => mkArrow h acc) isTrue)

/-- The statement of the claim `c`, over the universe parameters of `c`. -/
def statement (c : Name) : MetaM Expr := do
  let info ← getConstInfo c
  forallTelescope info.type fun args body => do
    unless (← resultOf? body) == some (Lean.mkConst ``Bool) do
      throwError "claim {c} does not return `Result Bool`"
    holdsFor args (mkAppN (mkConst c (info.levelParams.map mkLevelParam)) args)

/-- `claim% c`: the statement of the claim `c`, for writing its `holds` theorem. -/
elab "claim% " c:ident : term => do
  let c ← realizeGlobalConstNoOverloadWithInfo c
  let info ← getConstInfo c
  let levels ← info.levelParams.mapM fun _ => mkFreshLevelMVar
  return (← statement c).instantiateLevelParams info.levelParams levels

/-- The ways to read the universe parameters `ours` of a theorem as the parameters `theirs` of its
claim, one to one: by position, and by name when `ours` names the same parameters. Lean names the
universes of a theorem stated with `claim%` in the order they occur in the statement, while a
claim with ten or more lists them as `u_1, u_10, u_2, ...`, so neither reading alone always
applies; either states the claim for every universe. -/
def renamings (ours theirs : List Name) : List (List Level) :=
  let byPosition := theirs.map mkLevelParam
  if ours.all theirs.contains && theirs.all ours.contains then
    [byPosition, ours.map mkLevelParam]
  else [byPosition]

/-- Fails unless `holds` is a theorem that states `expected`, written over the universe parameters
`params` and called `stated` in errors, and depends only on Lean's standard axioms. -/
def checkHolds (holds : Name) (params : List Name) (expected : Expr) (stated : MessageData) :
    CommandElabM Unit := do
  let some (.thmInfo proof) := (← getEnv).find? holds | throwError "no theorem {holds}"
  unless proof.levelParams.length == params.length &&
      (renamings proof.levelParams params).any
        (fun names => proof.type.instantiateLevelParams proof.levelParams names == expected) do
    throwError "{holds} does not state `{stated}`"
  for ax in ← collectAxioms holds do
    unless [``propext, ``Classical.choice, ``Quot.sound].contains ax do
      throwError "{holds} depends on the axiom {ax}"

/-- `#check_claims ns`: checks every claim of the namespace `ns`, as described above, and lists
them. -/
elab "#check_claims " ns:ident : command => do
  let ns := ns.getId
  let env ← getEnv
  let claims := env.constants.fold (init := #[]) fun acc n _ =>
    if n.getPrefix == ns then acc.push n else acc
  let claims := claims.qsort (·.toString < ·.toString)
  if claims.isEmpty then throwError "no claims in {ns}"
  for c in claims do
    let info ← getConstInfo c
    unless info.isDefinition do throwError "claim {c} is not a definition"
    checkHolds (c ++ `holds) info.levelParams (← liftTermElabM (statement c)) m!"claim% {c}"
  logInfo m!"checked the claims {claims.toList.map (·.getString!)}\nof {ns}"

/-- The lawful trait that the definition `inst` implements, if any: the structure its type ends
in, when the last component of that structure's name starts with `Lawful`. Projections of
structures are not implementations. -/
def lawfulTrait? (inst : Name) : MetaM (Option Name) := do
  let env ← getEnv
  let some (.defnInfo info) := env.find? inst | return none
  if inst.isInternal || env.isProjectionFn inst then return none
  forallTelescope info.type fun _ body => do
    let .const T _ := (← whnfR body).getAppFn | return none
    let .str _ last := T | return none
    return if isStructure env T && last.startsWith "Lawful" then some T else none

/-- The laws of the trait `T`: its methods that have a default `T.law.default` returning
`Result Bool`. -/
def laws (T : Name) : MetaM (Array Name) := do
  let env ← getEnv
  (getStructureFields env T).filterM fun law => do
    let some default := env.find? (T ++ law ++ `default) | return false
    forallTelescope default.type fun _ body =>
      return (← resultOf? body) == some (Lean.mkConst ``Bool)

/-- The statement of the law `law` for the implementation `inst`, over the universe parameters
of `inst`. Fails if `inst` does not use the trait's default for the law. -/
def lawStatement (inst law : Name) : MetaM Expr := do
  let info ← getConstInfo inst
  let some T ← lawfulTrait? inst | throwError "{inst} does not implement a Lawful trait"
  unless (← laws T).contains law do throwError "{law} is not a law of {T}"
  forallTelescope info.type fun params _ => do
    let impl := mkAppN (mkConst inst (info.levelParams.map mkLevelParam)) params
    let run ← instantiateMVars (← mkAppM (T ++ law ++ `default) #[impl])
    unless ← isDefEq (← mkProjection impl law) run do
      throwError "{inst} overrides the law {law}"
    forallTelescope (← inferType run) fun args _ => holdsFor (params ++ args) (mkAppN run args)

/-- `lawful% inst law`: the statement of the law `law` for the trait implementation `inst`, for
writing its `holds` theorem. -/
elab "lawful% " inst:ident law:ident : term => do
  let inst ← realizeGlobalConstNoOverloadWithInfo inst
  let info ← getConstInfo inst
  let levels ← info.levelParams.mapM fun _ => mkFreshLevelMVar
  return (← lawStatement inst law.getId).instantiateLevelParams info.levelParams levels

/-- `#check_lawful ns`: checks every law of every implementation of a lawful trait under the
namespace `ns`, as described above, and lists them. -/
elab "#check_lawful " ns:ident : command => do
  let ns := ns.getId
  let names := (← getEnv).constants.fold (init := #[]) fun acc n _ =>
    if ns.isPrefixOf n then acc.push n else acc
  let mut checked := #[]
  for inst in names.qsort (·.toString < ·.toString) do
    let some T ← liftTermElabM (lawfulTrait? inst) | continue
    let laws ← liftTermElabM (laws T)
    for law in laws do
      checkHolds (inst ++ law ++ `holds) (← getConstInfo inst).levelParams
        (← liftTermElabM (lawStatement inst law)) m!"lawful% {inst} {law}"
    checked := checked.push m!"{inst}\n  {laws.toList}"
  if checked.isEmpty then throwError "no implementation of a Lawful trait under {ns}"
  logInfo (m!"checked the laws of\n" ++ MessageData.joinSep checked.toList "\n")

end ClaimCheck
