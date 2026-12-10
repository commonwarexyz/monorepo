import Commonware.Proofs.MetadataRealDrops
import Commonware.Core.Tactics

/-!
# The basic blocks of `write_next_version` as definitions

The generated `Inner.write_next_version.closure_0` binds its basic blocks with `let`. A proof
about one block needs that block as a term. `let_value% c x` reads the value of the `let`
named `x` out of the body of the constant `c`, so each block becomes a definition whose body
is the generated code itself. A block that calls another block calls its definition.

```text
 body        prefix, skip decision                         storage.rs:371-394
   bb13      state update, patch loop                      397-422
     bb38    overwrite or rewrite                          425, 502
       bb58  one write of the whole copy                   446-454
       bb123 the sync of the overwrite path                482-490
       bb171 the handle after an overwrite                 492-499
       bb456 the exit of the overwrite path                500
       bb209 second loop of the rewrite, checksum, writes  529-578
       bb282 the started sync of a pipelined rewrite       552
       bb405 the handle after a rewrite                    580-585
       bb440 the error exit of a rewrite
   bb460     the return
```

`closure_eq` states that the generated function is `Piece.body`. It holds by unfolding.
-/

namespace Commonware.Proofs.Metadata.Real

open Lean Meta Elab Term in
/-- The variables of `scope` that `v` depends on. None of them may be a `let` variable. -/
private def deps (scope : Array Expr) (v : Expr) : MetaM (Array Expr) := do
  let mut st := collectFVars {} v
  let mut used : Array Expr := #[]
  for x in scope.reverse do
    if st.fvarSet.contains x.fvarId! then
      let d ← x.fvarId!.getDecl
      if d.isLet then throwError "a block depends on the local definition {d.userName}"
      used := used.push x
      st := collectFVars st d.type
  return used.reverse

open Lean Meta Elab Term in
/-- The definition `pre.n` of the block that `let n := v` binds, applied to what `v` depends on,
when that definition exists. -/
private def blockOf? (pre n : Name) (scope : Array Expr) (v : Expr) : MetaM (Option Expr) := do
  if (← getEnv).contains (pre ++ n) then
    return some (mkAppN (mkConst (pre ++ n)) (← deps scope v))
  return none

open Lean Meta Elab Term in
/-- `e` with every `let` that binds a defined block replaced by that definition. -/
private partial def useBlocks (pre : Name) (scope : Array Expr) (e : Expr) : MetaM Expr := do
  match e with
  | .letE n t v b _ =>
    if let some c ← blockOf? pre n scope v then
      return ← useBlocks pre scope (b.instantiate1 c)
    let v ← useBlocks pre scope v
    withLetDecl n t v fun x => do
      mkLetFVars #[x] (← useBlocks pre (scope.push x) (b.instantiate1 x)) (usedLetOnly := false)
  | .lam n t b bi =>
    withLocalDecl n bi t fun x => do
      mkLambdaFVars #[x] (← useBlocks pre (scope.push x) (b.instantiate1 x))
  | .app f a => return mkApp (← useBlocks pre scope f) (← useBlocks pre scope a)
  | .mdata d b => return mkMData d (← useBlocks pre scope b)
  | .proj s i b => return mkProj s i (← useBlocks pre scope b)
  | _ => return e

open Lean Meta Elab Term in
/-- The value of the first `let` named `target` in `e`, as a closed function over the
definitions of the blocks it calls. -/
private partial def findLet (pre target : Name) (e : Expr) (scope : Array Expr) :
    MetaM (Option Expr) := do
  match e with
  | .letE n t v b _ =>
    if n == target then
      let v ← useBlocks pre scope v
      return some (← mkLambdaFVars (← deps scope v) v)
    if let some r ← findLet pre target v scope then return some r
    if let some c ← blockOf? pre n scope v then
      return ← findLet pre target (b.instantiate1 c) scope
    withLetDecl n t v fun x => findLet pre target (b.instantiate1 x) (scope.push x)
  | .lam n t b bi =>
    withLocalDecl n bi t fun x => findLet pre target (b.instantiate1 x) (scope.push x)
  | .app f a =>
    if let some r ← findLet pre target f scope then return some r
    findLet pre target a scope
  | .mdata _ b => findLet pre target b scope
  | .proj _ _ b => findLet pre target b scope
  | _ => return none

open Lean Meta Elab Term in
/-- `let_value% c x`: the value of the `let` named `x` in the body of the constant `c`. The
blocks it calls must be defined before, as `Piece.<name>` in this namespace. -/
elab "let_value% " c:ident x:ident : term => do
  let cname ← realizeGlobalConstNoOverloadWithInfo c
  let some val := (← getConstInfo cname).value? | throwError "{cname} has no body"
  let pre := `Commonware.Proofs.Metadata.Real.Piece
  let some r ← findLet pre x.getId val #[] | throwError "{cname} binds no {x.getId}"
  return r

open Lean Meta Elab Term in
/-- `let_body% c`: the body of the constant `c` over the definitions of its blocks. -/
elab "let_body% " c:ident : term => do
  let cname ← realizeGlobalConstNoOverloadWithInfo c
  let some val := (← getConstInfo cname).value? | throwError "{cname} has no body"
  let pre := `Commonware.Proofs.Metadata.Real.Piece
  lambdaTelescope val fun xs body => do mkLambdaFVars xs (← useBlocks pre xs body)

open commonware_storage.metadata.storage (Inner)

/-- The return. -/
noncomputable def Piece.bb460 := let_value% Inner.write_next_version.closure_0 bb460
/-- The exit of the overwrite path: the frozen copy drops when its flag says it is still owned. -/
noncomputable def Piece.bb456 := let_value% Inner.write_next_version.closure_0 bb456
/-- The handle after an overwrite. -/
noncomputable def Piece.bb171 := let_value% Inner.write_next_version.closure_0 bb171
/-- The sync of the overwrite path. -/
noncomputable def Piece.bb123 := let_value% Inner.write_next_version.closure_0 bb123
/-- The write of the whole copy on the overwrite path. -/
noncomputable def Piece.bb58 := let_value% Inner.write_next_version.closure_0 bb58
/-- The error exit of a rewrite: the frozen new copy and the new lengths map drop. -/
noncomputable def Piece.bb440 := let_value% Inner.write_next_version.closure_0 bb440
/-- The handle after a rewrite. -/
noncomputable def Piece.bb405 := let_value% Inner.write_next_version.closure_0 bb405
/-- The started sync of a pipelined rewrite. -/
noncomputable def Piece.bb282 := let_value% Inner.write_next_version.closure_0 bb282
/-- The rewrite from the second loop on. -/
noncomputable def Piece.bb209 := let_value% Inner.write_next_version.closure_0 bb209
/-- The overwrite path or the rewrite path, by the flag the patch loop leaves. -/
noncomputable def Piece.bb38 := let_value% Inner.write_next_version.closure_0 bb38
/-- The commit proper: everything after the skip decision. -/
noncomputable def Piece.bb13 := let_value% Inner.write_next_version.closure_0 bb13
/-- The whole function: the prefix and the skip decision, then `bb13`. -/
noncomputable def Piece.body := let_body% Inner.write_next_version.closure_0

/-- The generated function is its body over the block definitions. -/
theorem closure_eq (s : InnerS) (pipelined : Bool) (lent : List (InnerS → M Unit)) :
    Inner.write_next_version.closure_0 s pipelined lent = Piece.body s pipelined lent := rfl

end Commonware.Proofs.Metadata.Real
