import Lean
import Commonware.Core.Monad

/-!
# Which generated code the differential cases run

Reached, in COVERAGE.md, is read off the code. This file measures what runs. The command

```text
 #executed_run main ["arg", ...] "arms file" "marks file"
```

runs the harness entry `main` on the arguments with every generated function instrumented, and
writes one line to the marks file each time a marked point runs. The instrumented code is a
copy, made from the elaborated terms of the environment, so the harness itself is unchanged:

```text
 constants of main's cone                     copy
 a generated function (names-funs.txt)        renamed, its body and every arm marked
 a constant whose code names a renamed one    renamed, unmarked
 any other constant                           not copied, called as is
```

A mark is `exec <function> e` on entry and `exec <function> <arm>` for an arm of a branch: each
alternative of an `if`, a `cond`, or a `match` with two or more alternatives. A mark around a
computation of `M` fires when its program is unfolded, which is when a run reaches it, not
when the value is built. Any other mark fires when its value is computed. The arms file lists
each generated function of the cone with its number and its arm count:

```text
 <number> <function> <arms>
```

The copies are added without the kernel check and compiled as unsafe definitions: they exist
only for this run. A case passes under the copies exactly when it passes under the harness:
a mark returns what it wraps.
-/

namespace Commonware.Differential.Executed

open Lean Meta Elab Command

/-- Prints the mark `k` when the value is computed. -/
@[never_extract, noinline] def mark {α : Type u} (k : String) (f : Unit → α) : α :=
  dbgTrace k f

/-- Prints the mark `k` each time the program of `m` is unfolded. -/
@[never_extract] def markM {α : Type} (k : String) (m : M α) : M α :=
  ⟨fun n => dbgTrace k fun _ => m.tree n, m.mono⟩

/-- The constant whose code runs for `c`: its `implemented_by` target, or the recursive body of
a `partial` definition, or `c` itself. -/
def codeOf (env : Environment) (c : Name) : Name :=
  match Compiler.getImplementedBy? env c with
  | some n => n
  | none => if env.contains (Compiler.mkUnsafeRecName c) then Compiler.mkUnsafeRecName c else c

/-- The value of a definition or opaque constant. -/
def valueOf? : ConstantInfo → Option Expr
  | .defnInfo v => some v.value
  | .opaqueInfo v => some v.value
  | _ => none

/-- The definition a reference names: the recursive body of a `partial` definition counts as the
definition. -/
def base : Name → Name
  | .str p "_unsafe_rec" => p
  | n => n

/-- The constants the code of `c` names. -/
def codeRefs (env : Environment) (c : Name) : Array Name :=
  match env.find? (codeOf env c) >>= valueOf? with
  | some v => v.getUsedConstants.map base
  | none => #[]

/-- Every constant of a module under `Commonware` that the code of the roots names, directly or
through others, callees before callers. -/
partial def cone (env : Environment) (roots : Array Name) : Array Name := Id.run do
  let opens (c : Name) : Bool :=
    match env.getModuleIdxFor? c with
    | some i => (`Commonware).isPrefixOf env.header.moduleNames[i.toNat]!
    | none => true
  let mut seen : NameSet := {}
  let mut out : Array Name := #[]
  -- An explicit stack of (constant, children expanded).
  let mut stack : Array (Name × Bool) := roots.reverse.map (·, false)
  while h : stack.size > 0 do
    let (c, done) := stack[stack.size - 1]
    stack := stack.pop
    if done then
      out := out.push c
      continue
    if seen.contains c || !opens c then continue
    seen := seen.insert c
    stack := stack.push (c, true)
    for d in codeRefs env c do
      unless seen.contains d do stack := stack.push (d, false)
  return out

/-- The generated functions, from the lists the extractor writes. -/
def generatedFunctions : IO NameSet := do
  let mut out : NameSet := {}
  for d in ← System.FilePath.readDir "Commonware/Extracted" do
    let file := d.path / "names-funs.txt"
    unless ← file.pathExists do continue
    for line in ← IO.FS.lines file do
      if line.isEmpty || line.startsWith "#" then continue
      out := out.insert line.toName
  return out

/-- The name of the copy of `c`. -/
def copyName (c : Name) : Name := (`Commonware.Differential.Executed.copy).append c

/-- The constants to copy: the generated functions of the cone and every constant of the cone
whose code names one of them, directly or through others. -/
def toCopy (env : Environment) (cone : Array Name) (gen : NameSet) : NameSet := Id.run do
  let mut set : NameSet := cone.foldl (fun s c => if gen.contains c then s.insert c else s) {}
  let mut changed := true
  while changed do
    changed := false
    for c in cone do
      if set.contains c then continue
      if (codeRefs env c).any set.contains then
        set := set.insert c
        changed := true
  return set

/-- Rename every copied constant in `e`. -/
def rename (copied : NameSet) (e : Expr) : Expr :=
  e.replace fun
    | .const n ls => if copied.contains (base n) then some (.const (copyName (base n)) ls) else none
    | _ => none

/-- Wrap `b` so that the mark `k` fires when it runs. -/
def wrap (k : String) (b : Expr) : MetaM Expr := do
  let ty ← inferType b
  let ty' ← whnfR ty
  if ty'.isAppOfArity ``M 1 then
    return mkApp3 (mkConst ``markM) ty'.appArg! (toExpr k) b
  if ← isProp ty then return b
  let some u := (← getLevel ty).dec | return b
  return mkApp3 (mkConst ``mark [u]) ty (toExpr k) (mkLambda `_ .default (mkConst ``Unit) b)

/-- Mark each arm of a branch. The counter numbers the arms of one function. -/
def markArms (fn : Nat) (x : Expr) : StateRefT Nat MetaM (Option Expr) := do
  let arm (b : Expr) : StateRefT Nat MetaM Expr := do
    let i ← modifyGet fun n => (n, n + 1)
    wrap s!"exec {fn} {i}" b
  let under (n : Nat) (alt : Expr) : StateRefT Nat MetaM Expr :=
    lambdaBoundedTelescope alt n fun ys b => do mkLambdaFVars ys (← arm b)
  let args := x.getAppArgs
  if x.isAppOf ``ite && args.size ≥ 5 then
    let t ← arm args[3]!
    let e ← arm args[4]!
    return some (mkAppN x.getAppFn (args.set! 3 t |>.set! 4 e))
  if x.isAppOf ``dite && args.size ≥ 5 then
    let t ← under 1 args[3]!
    let e ← under 1 args[4]!
    return some (mkAppN x.getAppFn (args.set! 3 t |>.set! 4 e))
  if x.isAppOf ``cond && args.size ≥ 4 then
    let t ← arm args[2]!
    let e ← arm args[3]!
    return some (mkAppN x.getAppFn (args.set! 2 t |>.set! 3 e))
  if let some app ← matchMatcherApp? x (alsoCasesOn := true) then
    if app.alts.size < 2 then return none
    let mut alts := #[]
    for h : i in [0:app.alts.size] do
      alts := alts.push (← under (app.altNumParams[i]!) app.alts[i])
    return some { app with alts }.toExpr
  return none

/-- The instrumented code of a generated function: its entry and every arm marked. Returns the
number of arms. -/
def instrument (fn : Nat) (v : Expr) : MetaM (Expr × Nat) := do
  let (e, n) ← (lambdaTelescope v fun xs body => do
    let body ← transform body (post := fun x => do
      match ← markArms fn x with
      | some y => return .done y
      | none => return .done x)
    mkLambdaFVars xs (← wrap s!"exec {fn} e" body)).run 0
  return (e, n)

/-- Copy the cone of `root`, instrument its generated functions, compile the copies, and write
the arms file. Returns the name of the copy of the root. -/
def copyCone (root : Name) (armsFile : String) : CoreM Name := do
  let env ← getEnv
  let gen ← generatedFunctions
  let cone := cone env #[root]
  let copied := toCopy env cone gen
  let mut arms := ""
  let mut fn := 0
  for c in cone do
    unless copied.contains c do continue
    let env ← getEnv
    let some ci := env.find? (codeOf env c) | throwError "no constant {codeOf env c}"
    let some v := valueOf? ci | throwError "{c}: no value to copy"
    let v := rename copied v
    let (v, n) ← if gen.contains c then (instrument fn v).run' else pure (v, 0)
    if gen.contains c then
      arms := arms ++ s!"{fn} {c} {n}\n"
      fn := fn + 1
    let some orig := env.find? c | throwError "no constant {c}"
    let decl := Declaration.defnDecl {
      name := copyName c, levelParams := orig.levelParams, type := orig.type, value := v,
      hints := .opaque, safety := .unsafe }
    try
      withOptions (fun o => (o.setBool `debug.skipKernelTC true).setBool `Elab.async false) do
        addDecl decl
        compileDecl decl
    catch e => throwError "copy of {c}: {e.toMessageData}"
  IO.FS.writeFile armsFile arms
  return copyName root

/-- Run a copied entry on its arguments. -/
unsafe def runCopyUnsafe (n : Name) (args : List String) : CoreM UInt32 := do
  let f ← IO.ofExcept <| (← getEnv).evalConst (List String → IO UInt32) (← getOptions) n
  f args

@[implemented_by runCopyUnsafe]
opaque runCopy (n : Name) (args : List String) : CoreM UInt32

/-- `#executed_run main ["arg", ...] "arms file" "marks file"`: see the module doc. Fails when
the harness fails under the copies. -/
syntax (name := executedRun) "#executed_run " ident " [" str,* "] " str str : command

/-- While the copy runs, standard error, where the marks print, points at the marks file. Lean
holds the output of a command until the command ends, and the async cases print millions of
marks. -/
@[command_elab executedRun] def elabExecutedRun : CommandElab := fun stx => do
  let root ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo stx[1]
  let args := (stx[3].getSepArgs.map fun s => s.isStrLit?.getD "").toList
  let some armsFile := stx[5].isStrLit? | throwError "arms file expected"
  let some marksFile := stx[6].isStrLit? | throwError "marks file expected"
  let rc ← liftCoreM do
    let copy ← copyCone root armsFile
    let marks ← IO.FS.Handle.mk marksFile .write
    try IO.withStderr (.ofHandle marks) (runCopy copy args) finally marks.flush
  unless rc = 0 do throwError "the harness failed under the copies: exit code {rc}"

end Commonware.Differential.Executed
