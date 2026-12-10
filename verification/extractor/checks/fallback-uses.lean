-- Lists every use of the fallback destructor, by module.
-- Run in verification/lean after lake build: lake env lean ../extractor/checks/fallback-uses.lean
-- Generated modules must have none. Others are listed with the type each use is at.
import Lean
import Commonware.Extracted.commonware_codec.Funs
import Commonware.Extracted.commonware_cryptography.Funs
import Commonware.Extracted.commonware_formatting.Funs
import Commonware.Extracted.commonware_utils.Funs
import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Extracted.commonware_storage.Funs
open Lean Meta Elab Command

/-- The fallback destructor instance, found by asking for the destructor of a type without one. -/
def fallbackInst : MetaM Name := do
  let e ← synthInstance (mkApp (mkConst ``core.marker.Destruct) (mkConst ``Empty))
  pure e.getAppFn.constName!

/-- Collects the type arguments at which the constant is applied inside the expression. -/
partial def usesOf (c : Name) (e : Expr) (acc : Array Expr) : Array Expr :=
  match e with
  | .app f a =>
    let acc := if f.isConstOf c then acc.push a else acc
    usesOf c a (usesOf c f acc)
  | .lam _ t b _ | .forallE _ t b _ => usesOf c b (usesOf c t acc)
  | .letE _ t v b _ => usesOf c b (usesOf c v (usesOf c t acc))
  | .mdata _ b | .proj _ _ b => usesOf c b acc
  | _ => acc

run_cmd liftTermElabM do
  let fb ← fallbackInst
  logInfo m!"fallback instance: {fb}"
  let env ← getEnv
  let mut lines : Array String := #[]
  for (n, ci) in env.constants.toList do
    let some v := ci.value? | continue
    let some idx := env.getModuleIdxFor? n | continue
    let m := env.header.moduleNames[idx.toNat]!
    unless (`Commonware).isPrefixOf m do continue
    for t in usesOf fb v #[] do
      let s := toString (← ppExpr t)
      lines := lines.push s!"{m} {n}: {s.replace "\n" " "}"
  logInfo m!"uses: {lines.size}"
  for l in lines.qsort (· < ·) do
    logInfo m!"{l}"

