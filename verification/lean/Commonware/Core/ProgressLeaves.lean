import Lean
import Commonware.Core.Conc
import Commonware.Core.Exec
import Commonware.Core.PollCell
import Commonware.Core.PollTree
import Commonware.Core.RawConc
import Commonware.Core.WeakFree
import Commonware.Runtime.Healthy
import Commonware.Runtime.HealthyOracle

/-!
# The leaves where a run goes on after a `Pending`

A Rust task that returns `Pending` is polled again only after a waker it gave is woken. The
model goes on after such a step only at a leaf whose answer the world gives, and each leaf
stands for one fact about Rust:

```text
 leaf          the world's answer                  the Rust fact it stands for
 wait t        t completes, or the process dies    a backend completes every request and
                                                   wakes the waker it was given
 yield         goes on, or the process dies        the task woke itself before its Pending
                                                   (tokio's budget check)
 a busy lock   never returns (hang)                none: no progress is claimed
 sleep         may never return (hang)             none: the Pending of a poll loop
```

A wait completes only a ticket that an issue made: `World.exec` hangs at any other ticket. A
yield is the one leaf a model writes by choice. `#check_progress_leaves L` fails unless the
definitions that write a yield, and the definitions of the models that reach one, are exactly
`L`. The world it reads:

```text
 read            every definition of the library but those of the test modules (a name that
                 ends in Test or Tests) and of the differential harnesses, and those of the file
                 that runs the check. A compiler auxiliary (a matcher, a splitter, the
                 unfolding of a recursion) counts as the declaration it belongs to
 writes a yield  a definition that is no proof and no predicate, whose value names Eff.yield
                 or M.yield: in any module read, generated code included
 reaches one     a definition of Core, Std, Glue or Runtime, no proof, no predicate and not
                 generated, whose value names one that writes a yield or reaches one, at any
                 depth. A call from generated code is a call of the Rust function that the
                 model stands for
 the meaning     yieldSemantics: M.yield, the definitions of Core that give the effect its
                 meaning, and those of the runtime model that count the polls of an effect and
                 find the request a poll waits for. They name a yield without writing one in a
                 model, and each must still name one
```

So no definition goes on after a `Pending` that wakes nothing in Rust unless it is named
there, and TRUST.md (Progress) says what wakes it.
-/

namespace Commonware.ProgressLeaves

open Lean Elab Command Meta

/-- A module the check does not read: a test module or a harness of the differential suite. -/
def testModule (m : Name) : Bool :=
  (`Commonware.Differential).isPrefixOf m || match m with
    | .str _ s => s.endsWith "Tests" || s.endsWith "Test"
    | _ => false

/-- A module of the models: the meaning of Rust, the models of the dependencies, the glue and the
runtime model. -/
def modelModule (m : Name) : Bool :=
  [`Commonware.Core, `Commonware.Std, `Commonware.Glue, `Commonware.Runtime].any (·.isPrefixOf m)

/-- A module of the generated code. -/
def generatedModule (m : Name) : Bool := (`Commonware.Extracted).isPrefixOf m

/-- The definitions that give the yield effect its meaning: in Core the primitive, the type of
the effect, the answer of the world, the poll of a run, and the rewrites of a run that keep each
yield where it is, and in the runtime model the count of the polls of an effect that find its
request in flight (Runtime/Healthy.lean) and the pending request that a poll waits for, which a
healthy oracle completes (Runtime/HealthyOracle.lean). They name a yield without writing one in
a model. -/
def yieldSemantics : List Name := [
  ``M.yield,
  ``World.exec,
  ``Commonware.Eff.ctorElimType,
  ``Commonware.instDecidableEqEff.decEq,
  ``Commonware.instDecidableIsStop,
  ``Commonware.instCellAnswer,
  ``Commonware.Eff.Polled,
  ``Commonware.Prog.pollTree,
  ``Commonware.Prog.pollPath,
  ``Commonware.Prog.pollGo,
  ``Commonware.Prog.noWeak,
  ``Commonware.Cleanup.noWeak,
  ``Commonware.Prog.retag,
  ``Commonware.Cleanup.retag,
  ``Commonware.Prog.unweak,
  ``World.missOf,
  ``World.pollIdx]

/-- The declaration a compiler auxiliary belongs to: a private name without its prefix, and a
matcher, a splitter or another internal part without its last component. -/
def userName (c : Name) : Name := Id.run do
  let mut n := privateToUserName c
  for _ in [:8] do
    let aux := n.isInternalDetail || match n with
      | .str _ s => s == "splitter"
      | _ => false
    if aux && !n.getPrefix.isAnonymous then n := n.getPrefix else break
  return n

/-- What the check knows of one declaration, by its user name. -/
structure Decl where
  module : Name
  /-- Its value or the value of one of its auxiliaries names Eff.yield or M.yield. -/
  yields : Bool := false
  /-- The user names of the constants its values name. -/
  refs : NameSet := {}

/-- The definitions the check reads, by user name. Lean's recursors and noConfusion restate a
type and run nothing, and a matcher only names the constructors it matches. -/
def readDecls (env : Environment) : NameMap Decl := Id.run do
  let ys := #[``Commonware.Eff.yield, ``M.yield]
  let mut out : NameMap Decl := {}
  for (c, info) in env.constants.toList do
    -- A declaration of the file that runs the check is read as part of that module.
    let m := match env.getModuleIdxFor? c with
      | some i => env.header.moduleNames[i.toNat]!
      | none => env.mainModule
    let own := env.getModuleIdxFor? c |>.isNone
    unless (`Commonware).isPrefixOf m && (own || !testModule m) do continue
    -- A matcher and its splitter name the constructors of the type they match, as data.
    if isAuxRecursor env c || isNoConfusion env c || isRecCore env c || isMatcherCore env c ||
        c matches .str _ "splitter" then
      continue
    let some v := (match info with
      | .defnInfo d => some d.value
      | .opaqueInfo d => some d.value
      | _ => none) | continue
    let u := userName c
    -- The module of a declaration and its auxiliaries is the module of the declaration.
    let um := (env.getModuleIdxFor? u).map (env.header.moduleNames[·.toNat]!) |>.getD m
    let d := (out.find? u).getD { module := um }
    let used := v.getUsedConstants
    out := out.insert u { d with
      yields := d.yields || used.any ys.contains
      refs := used.foldl (fun s x => s.insert (userName x)) d.refs }
  return out

/-- Whether declaration `u` neither runs nor stands for code: a theorem, or a definition whose
type ends in a proposition. -/
def inert (u : Name) : MetaM Bool := do
  match (← getEnv).find? u with
  | some (.thmInfo _) => return true
  | some ci => forallTelescopeReducing ci.type fun _ b => return b.isProp
  | none => return false

/-- The definitions that write a yield, then those of the models that reach one, and how many
definitions were read. -/
def yieldLeaves : MetaM (Array Name × Nat) := do
  let env ← getEnv
  let decls := readDecls env
  let sem := yieldSemantics
  let mut writers : Array Name := #[]
  let mut back : NameMap (Array Name) := {}
  for (u, d) in decls do
    if sem.contains u || (← inert u) then continue
    if d.yields then writers := writers.push u
    if modelModule d.module && !generatedModule d.module then
      for r in d.refs do
        back := back.insert r (((back.find? r).getD #[]).push u)
  let mut found : NameSet := {}
  let mut todo := writers
  while !todo.isEmpty do
    let c := todo.back!
    todo := todo.pop
    if found.contains c then continue
    found := found.insert c
    todo := todo ++ (back.find? c).getD #[]
  return (found.toArray.qsort (·.toString < ·.toString), decls.size)

/-- The entries of `yieldSemantics` that no longer name a yield. -/
def staleSemantics : MetaM (Array Name) := do
  let env ← getEnv
  let decls := readDecls env
  return yieldSemantics.toArray.filter fun u => match decls.find? u with
    | some d => !d.yields
    | none => true

/-- `#check_progress_leaves L`: the definitions that write a yield, and the definitions of the
models that reach one, are exactly `L`. -/
syntax (name := checkProgressLeavesCmd) "#check_progress_leaves" (ppSpace ident)* : command

@[command_elab checkProgressLeavesCmd] def elabCheckProgressLeaves : CommandElab := fun stx => do
  let listed ← stx[1].getArgs.mapM fun id => liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let (found, read) ← liftTermElabM yieldLeaves
  for c in found do
    unless listed.contains c do
      logError m!"{.ofConstName c} writes a yield or is a model that reaches one, where the run \
        goes on without a wake from outside the task: name it in #check_progress_leaves, and say \
        on the trust page what wakes the task in Rust"
  for c in listed do
    unless found.contains c do
      logError m!"{.ofConstName c} is listed in #check_progress_leaves, but it neither writes a \
        yield nor is a model that reaches one"
  for c in ← liftTermElabM staleSemantics do
    logError m!"{.ofConstName c} is listed in yieldSemantics, but it no longer names a yield"
  logInfo m!"progress leaves: {read} definitions read, {found.size} listed"

end Commonware.ProgressLeaves
