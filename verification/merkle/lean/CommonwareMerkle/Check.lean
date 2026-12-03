import Aeneas
import Lean.Elab.Command
import Lean.Util.CollectAxioms

/-! # Checking the claims of a Rust module

Trusted, and independent of the code under proof. A claim is a Rust function that returns
`bool`, extracted by Aeneas to a definition returning `Result Bool`. `#check_claims ns` fails
unless every constant directly in the namespace `ns`, which is every function of the Rust module
`ns`, is such a definition `c` with a theorem `c.holds` that depends only on Lean's standard
axioms and states exactly:

> For all arguments of `c`: if, for every argument whose type is a structure (an extracted trait
> implementation), each field that is a function into `Result` returns `ok` on every input, then
> `c` applied to the arguments returns `ok true`.

The hypotheses, one per such field, say only that the trait implementations do not panic or
loop. A field this check does not recognise as a function into `Result` only drops a hypothesis,
which makes the statement stronger. `claim% c` writes the statement for a `holds` theorem; the
check computes it again, so `claim%` need not be trusted.
-/

open Lean Meta Elab Term Command

namespace ClaimCheck

/-- `α` if `ty` is `Result α`, unfolding reducible definitions such as `RustM`. -/
def resultOf? (ty : Expr) : MetaM (Option Expr) := do
  let ty ← whnfR ty
  if ty.isAppOfArity ``Aeneas.Std.Result 1 then return some ty.appArg! else return none

/-- For an argument `x` whose type is a structure: for each field that is a function into
`Result`, the hypothesis that it returns `ok` on every input. -/
def returns (x : Expr) : MetaM (Array Expr) := do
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
    if let some hyp := hyp? then hyps := hyps.push hyp
  return hyps

/-- The statement of the claim `c`, over the universe parameters of `c`. -/
def statement (c : Name) : MetaM Expr := do
  let info ← getConstInfo c
  forallTelescope info.type fun args body => do
    unless (← resultOf? body) == some (Lean.mkConst ``Bool) do
      throwError "claim {c} does not return `Result Bool`"
    let hyps ← args.foldlM (fun hyps x => return hyps ++ (← returns x)) #[]
    let isTrue ← mkEq (mkAppN (mkConst c (info.levelParams.map mkLevelParam)) args)
      (← mkAppOptM ``Aeneas.Std.Result.ok #[mkConst ``Bool, mkConst ``Bool.true])
    mkForallFVars args (← hyps.foldrM (fun h acc => mkArrow h acc) isTrue)

/-- `claim% c`: the statement of the claim `c`, for writing its `holds` theorem. -/
elab "claim% " c:ident : term => do
  let c ← realizeGlobalConstNoOverloadWithInfo c
  let info ← getConstInfo c
  let levels ← info.levelParams.mapM fun _ => mkFreshLevelMVar
  return (← statement c).instantiateLevelParams info.levelParams levels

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
    let holds := c ++ `holds
    let some (.thmInfo proof) := env.find? holds | throwError "claim {c} has no theorem {holds}"
    let expected ← liftTermElabM (statement c)
    let stated := proof.type.instantiateLevelParams proof.levelParams
      (info.levelParams.map mkLevelParam)
    unless proof.levelParams.length == info.levelParams.length && stated == expected do
      throwError "{holds} does not state `claim% {c}`"
    for ax in ← collectAxioms holds do
      unless [``propext, ``Classical.choice, ``Quot.sound].contains ax do
        throwError "{holds} depends on the axiom {ax}"
  logInfo m!"checked the claims {claims.toList.map (·.getString!)}\nof {ns}"

end ClaimCheck
