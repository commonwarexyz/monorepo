import Commonware.Core.BundleCheck

/-!
# Premises about code

The bundle guard judges marked bundles. A theorem can also take a fact about code as a plain
hypothesis, such as `h : Into.into x = pure y`, or through a definition of a proposition
that is not marked. This file finds both.

```text
 operation          a constant of guarded code with a body whose result is a computation
                    (Commonware.M), or a trait method at an instance with such a field
 code premise       a hypothesis of a use site (BundleCheck.isSite: a declaration of any kind
                    of any module that can name guarded code, but generated code) whose
                    walk, by the rule of Commonware/Core/BundleGuard.lean, reaches an operation
 code law           a definition of a proposition of a module the walks look through, not
                    marked, that occurs in a hypothesis and whose walk reaches an operation
```

A value function such as a decoder may stand in a premise: it says what an input is. An
operation in a premise says what code does. Its outcome can be computed from its body, so
the premise should be a theorem.
-/

namespace Commonware.BundleGuard

open Lean Elab Command

/-- The result of the type of a constant is a computation of extracted code. -/
def isOperationType (type : Expr) : Bool :=
  type.getForallBody.getAppFn.isConstOf `M

/-- The mention is an operation with a body, or a trait method at an instance that is a
variable. -/
def Hit.isOperation (env : Environment) (h : Hit) : Bool :=
  (h.kind == .bodied || h.kind == .method) && match env.find? h.const with
    | some ci => isOperationType ci.type
    | none => false

/-- An operation as printed. A method at a variable instance is marked as such. -/
def opText (h : Hit) : String :=
  if h.kind == .method then h.text ++ " [method]" else h.text

/-- The operations that a term reaches, sorted. -/
def operationsOf (env : Environment) (marked follow : NameSet) (e : Expr) : Array String :=
  let ctx : WalkCtx := { env, marked, follow, self := .anonymous }
  let (_, s) := (visit e ctx).run {}
  sortDedup ((s.hits.toArray.filter (·.isOperation env)).map opText)

/-- One code premise: the theorem, the binder and the operations it reaches. -/
structure CodePremise where
  thm : Name
  binder : Name
  ops : Array String

/-- The code premises of one theorem. -/
def premisesOf (env : Environment) (marked follow : NameSet) (c : Name) (type : Expr) :
    Array CodePremise := Id.run do
  let mut out := #[]
  let mut t := type
  repeat
    match t with
    | .forallE n d b _ =>
      let ops := operationsOf env marked follow d
      unless ops.isEmpty do out := out.push { thm := c, binder := n, ops }
      t := b
    | _ => break
  return out

/-- The code premises of every use site (`isSite`): a declaration a person wrote, of any kind,
of any module that can name guarded code but generated code. -/
def allPremises (env : Environment) (marked follow : NameSet) : Array CodePremise :=
  let thms := (sitesOf env (guardedStart env)).map fun (c, ci) => (c, ci.type)
  let thms := thms.qsort (·.1.toString < ·.1.toString)
  thms.foldl (fun acc (c, t) => acc ++ premisesOf env marked follow c t) #[]

/-- The code laws: unmarked definitions of propositions of a module the walks look through
(`looksThrough`), whatever its name, used in a hypothesis, whose walk reaches an operation. -/
def codeLaws (env : Environment) (marked follow inHyps : NameSet) :
    Array (Name × Array String) := Id.run do
  let start := guardedStart env
  let cands := (DeclWalk.declsFrom env start).filterMap fun c =>
    if looksThrough env start c && !marked.contains c && inHyps.contains c
        && isBundleShape env c && !(privateToUserName c).isInternalDetail then
      (env.find? c).map fun ci => (c, ci.levelParams.map Level.param) else none
  let mut out := #[]
  for (c, us) in cands do
    let hits := (walkBundle env marked follow (.const c us)).1.map (·.2)
    let ops := sortDedup ((hits.filter (·.isOperation env)).map opText)
    unless ops.isEmpty do out := out.push (c, ops)
  return out.qsort (·.1.toString < ·.1.toString)

/-- Print the code laws and the code premises of every theorem and definition of proof code. -/
elab "#report_premises" : command => do
  let env ← getEnv
  let marked := bundleExt.getState env
  let follow : NameSet := (followExt.getState env).foldl (fun s f => s.insert f.1) {}
  let col := collect env marked follow
  let laws := codeLaws env marked follow col.inHyps
  let prem := allPremises env marked follow
  let mut lines := #[s!"code laws: {laws.size}"]
  for (c, ops) in laws do
    lines := lines.push s!"  LAW {c}: {", ".intercalate ops.toList}"
  lines := lines.push s!"code premises: {prem.size}"
  for p in prem do
    lines := lines.push s!"  PREM {p.thm} ({p.binder}): {", ".intercalate p.ops.toList}"
  logInfo ("\n".intercalate lines.toList)

end Commonware.BundleGuard
