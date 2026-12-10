import Lean
import Commonware.Core.SorryGuard

/-!
# Lean's instance search in generated files

Generated code passes every instance of a Rust trait by name: `(self := N)` at a method of the
class, or `letI` around the head of a call. This module makes the build enforce it. Each
generated file runs `extracted_no_search` before its first declaration and `extracted_end`
after its last one:

```text
 where            command                     effect
 file start       extracted_no_search B1 ..   every imported instance of a Rust class is hidden,
                  | C1 .. | D1 ..             except the bridges B1 .. and the instances
                                              tagged extracted_bridge. C1 .. are the open
                                              classes, D1 .. the classes of the models, that
                                              the file end admits
 after instance   attribute [-instance] N     the file's own instance N is hidden too
 file end         extracted_end               fails while an instance of the file is still
                                              visible, a declaration takes an instance of a
                                              class that is not guarded and not named, or an
                                              imported generated module is not guarded,
                                              records the module as guarded
```

So an instance argument that generated code does not name fails to elaborate where it is used.
Hiding is local to the file: a module that imports it sees every instance.
verification/extractor/tests/guard_mutants.py checks this on mutants of a generated file: a
name removed fails, an extra instance fails, and hand instances of high priority change no
declaration of the file.

A class stands for a Rust trait when the first component of its name starts with a lower-case
letter (a crate: core, alloc, bytes, commonware_codec, ...). `Commonware.Std.MemSize`, the
layout rustc gives a type, counts too. The projection of a class to a parent class stays
visible: it only gives an instance that is already in scope.

`Commonware.Std.TypeEq A B` states that two types are the same. Hand models and bridges take
it, and Lean's search fills it in generated code. Its instances are hidden as well, except the
identity, a bridge: so the search can only cast a value to a type that is the same type.

Three classes of Lean give generated code its meaning where Rust has an impl: `Ord` orders the
keys of a collection model, `DecidableEq` decides Lean's `=` with which a model compares keys,
and `OfNat` gives a literal its value. They are hidden too, except the canonical instances
that guard.rs lists as bridges (`UInt64.instOrd`, `instDecidableEqString`, ..) and the
`DecidableEq` that a generated type derives, tagged `extracted_bridge`. A key type without
one, such as a type with an `Ord` impl of its own, fails to elaborate.

The other classes declared under `Commonware` (`Cell`, `Awaitable`, `ItemDrop`, ..) stand for
how a model stores, polls or drops a value. Lean's search fills them in generated files and in
the models, so no two instances of one of them may meet one goal (`checkUnique`): each
generated file checks the instances it sees, and Core/LibraryChecks.lean checks the whole
library (`#check_unique_instances`). The order of the imports then chooses nothing. Two
instances of different priorities may meet one goal: Lean tries the higher first, and the end
of a generated file fails where the code took the lower one at a goal that the higher one
meets (`checkFallback`), so there the goal alone chooses the instance.

The hand models are not guarded. The extractor reads from the binders of a model which
destructors it runs, and each call binds them by name. In a model file Lean's search fills a
missing destructor with the fallback of Std/CoreData.lean, an uninterpreted drop, and the call
would bind nothing. A model may also name a destructor that no call binds: `unknown_drop`, or
`Destruct.none`, which runs nothing. So `#check_model_drops` refuses a model that drops a
value of a type its caller chooses in any of these ways. Core/LibraryChecks.lean runs it on
every module under `Commonware.Std` and `Commonware.Glue`, and Core/ModelDropsTest.lean shows
it fail. It does not decide whether a model that drops nothing leaves out a drop that Rust
runs: Lean writes `&T` and `T` as one type, so `def f {T} (x : T) : M Unit := pure ()` is
right for `fn f<T>(x: &T)` and wrong for `fn f<T>(x: T)`. Only the Rust signature, which the
extractor reads at each call, tells them apart.

```text
 model                                               check
 def f {T} [core.marker.Destruct T] (x : T) :=       passes: each call binds the destructor
   core.mem.drop_glue x                                of T
 def f {T} (x : T) := core.mem.drop_glue x           fails: the fallback at T
 def f (x : Fixed) := core.mem.drop_glue x           passes: the type is fixed
 def f {T} (x : T) := Commonware.Std.unknown_drop x  fails: no call binds that drop
 def f {T} (x : T) := @drop_glue T Destruct.none x   fails: the drop of T runs nothing
 instance {T} : Destruct (Shared T) :=               passes: an instance is the destructor a
   ⟨Commonware.Std.unknown_drop⟩                       call binds, and it states it is unknown
```
-/

namespace Commonware.Extracted.Guard

open Lean Elab Command Meta

/-- True for a class whose instances generated code must name. -/
def rustClass (c : Name) : Bool :=
  c == `Commonware.Std.MemSize ||
    match c.getRoot with
    | .str _ s => s.front.isLower
    | _ => false

/-- True for `Commonware.Std.TypeEq`: its one bridge is the identity at `TypeEq A A`. -/
def castClass (c : Name) : Bool := c == `Commonware.Std.TypeEq

/-- True for a class of Lean whose instance gives generated code its meaning where Rust has an
impl: the order of a key of a collection model (`Ord`), its equality (`DecidableEq`, which
decides Lean's `=`), and the value of a literal (`OfNat`). Only the canonical instances that
guard.rs lists as bridges stay visible, each with why it agrees with every Rust type Lean
writes as its type. -/
def leanClass (c : Name) : Bool := c == `Ord || c == `OfNat || c == `DecidableEq

/-- True for a class whose instances Lean's search must not choose in generated code. -/
def guardedClass (c : Name) : Bool := rustClass c || castClass c || leanClass c

/-- True for a type that is a guarded class at its arguments. `DecidableEq A` unfolds to
`Decidable (a = b)`, so a `Decidable` of an equation counts as `DecidableEq`. -/
def guardedType (t : Expr) : Bool :=
  t.getAppFn.constName?.any guardedClass || (t.isAppOfArity `Decidable 1 && t.appArg!.isAppOf `Eq)

/-- True for the instance entry of a guarded class, by its discrimination tree keys. -/
def guardedEntry (e : InstanceEntry) : Bool :=
  match e.keys[0]?, e.keys[1]? with
  | some (DiscrTree.Key.const `Decidable _), some (DiscrTree.Key.const `Eq _) => true
  | some (DiscrTree.Key.const c _), _ => guardedClass c
  | _, _ => false

/-- The modules whose generated declarations were elaborated with the instances of Rust
classes hidden, from `extracted_no_search` to `extracted_end`. -/
initialize guarded : SimplePersistentEnvExtension Name NameSet ←
  registerSimplePersistentEnvExtension {
    addEntryFn := fun s n => s.insert n
    addImportedFn := fun as => as.foldl (fun s a => a.foldl (fun s n => s.insert n) s) {} }

/-- Fails unless the declaration `n` can be a bridge: its type ends in a guarded class and each
of its instance binders is of a guarded class. In a generated file such a binder finds only an
instance the code names (a letI, a binder of the definition) or another bridge, so the bridge
only gives that instance at another class. -/
def checkBinders (n : Name) : MetaM Unit := do
  let some info := (← getEnv).find? n | throwError "unknown bridge {n}"
  forallTelescopeReducing info.type fun xs body => do
    unless guardedType body do
      throwError "the bridge {n} gives {body}, which is no instance of a Rust class"
    for x in xs do
      if (← x.fvarId!.getBinderInfo).isInstImplicit then
        let t ← inferType x
        unless guardedType t do
          throwError "the bridge {n} takes the instance {t} of a class that stands for no Rust \
            trait: Lean's search could fill it with an instance that no generated code names"

/-- An instance of a guarded class that Lean's search may use in generated code: one that only
gives a class from an instance binder of another class, the class of a bound that fixes
associated types (`Read.Cfg_Unit K` gives `Read K`), or the `DecidableEq` that a generated
type derives, whose Lean `=` is the `==` Rust derives (emit_types.rs plain_eq). The tag checks
the binders of the instance where it is set (`checkBinders`). -/
initialize bridgeAttr : TagAttribute ←
  registerTagAttribute `extracted_bridge
    "an instance that only gives a class from an instance binder of another class"
    (validate := fun n => (checkBinders n).run')

/-- True for an instance that generated code must not find by search: one of a Rust class that
is no generated bridge and not the projection of a class to a parent class. -/
def hides (env : Environment) (name : Name) (e : InstanceEntry) : Bool :=
  guardedEntry e && !(env.getProjectionFnInfo? name).any (·.fromClass) &&
    !bridgeAttr.hasTag env name

/-- Fails unless the instance `n` is a bridge: an instance of a Rust class whose every instance
binder is of a Rust class (`checkBinders`). -/
def checkBridge (n : Name) : CommandElabM Unit := do
  let env ← getEnv
  let some e := (instanceExtension.getState env).instanceNames.find? n
    | throwError "the bridge {n} is no instance"
  unless hides env n e do
    throwError "the bridge {n} is no instance of a Rust class"
  liftTermElabM <| checkBinders n

/-- The conclusion of the type of the instance n, its binders made metavariables. -/
def instHead (n : Name) : MetaM Expr := do
  let (_, _, body) ← forallMetaTelescopeReducing (← getConstInfo n).type
  pure body

/-- True for a class of the hand models or the core that stands for a Rust behaviour (the
encoding of a cell, the poll of a future, the drop of an item): declared under `Commonware`,
not guarded and not a proposition. Lean's search fills its instance arguments in generated
files, so each goal of it must meet one visible instance (`checkUnique`). -/
def uniqueClass (c : Name) : MetaM Bool := do
  unless c.getRoot == `Commonware && !guardedClass c do return false
  let some info := (← getEnv).find? c | return false
  forallTelescopeReducing info.type fun _ b => return !b.isProp

/-- Fails when two visible instances of a class of `uniqueClass` with one priority meet one
goal: their heads unify, so the order of the imports would choose between them. Of two with
different priorities Lean tries the higher first, and `checkFallback` refuses a generated use
of the lower one at a goal that the higher one meets. Returns the number of classes checked. -/
def checkUnique : CommandElabM Nat := liftTermElabM do
  let s := instanceExtension.getState (← getEnv)
  let mut byClass : Std.HashMap Name (Array (Name × InstanceEntry)) := {}
  for (n, e) in s.instanceNames.toList do
    if let some (DiscrTree.Key.const c _) := e.keys[0]? then
      byClass := byClass.insert c ((byClass.getD c #[]).push (n, e))
  let mut found : Array (String × String) := #[]
  let mut classes := 0
  for (c, insts) in byClass.toList do
    unless ← uniqueClass c do continue
    classes := classes + 1
    for i in [0:insts.size] do
      for j in [i+1:insts.size] do
        let (a, ea) := insts[i]!
        let (b, eb) := insts[j]!
        if ea.priority != eb.priority then continue
        let meet ← withNewMCtxDepth do
          let ha ← instHead a
          let hb ← instHead b
          withReducible (isDefEq ha hb)
        if meet then
          found := found.push (if a.toString < b.toString then (a.toString, b.toString)
            else (b.toString, a.toString))
  unless found.isEmpty do
    let pairs := (found.qsort (fun x y => x.1 < y.1 || (x.1 == y.1 && x.2 < y.2))).toList.map
      fun (a, b) => s!"{a} and {b}"
    throwError m!"instances of a class that Lean's search fills in generated files meet one \
      goal, so the order of the imports would choose between them: {pairs}"
  return classes

/-- Fails when a declaration of this file uses an instance of a class of the models at a goal
that an instance of a higher priority meets by its head. Lean's search tried that one first
and fell back when an argument of it was missing, so what the code names, not the goal, would
choose the instance. -/
def checkFallback : CommandElabM Unit := liftTermElabM do
  let env ← getEnv
  let s := instanceExtension.getState env
  let mut byClass : Std.HashMap Name (Array (Name × Nat)) := {}
  for (n, e) in s.instanceNames.toList do
    if let some (DiscrTree.Key.const c _) := e.keys[0]? then
      byClass := byClass.insert c ((byClass.getD c #[]).push (n, e.priority))
  let found ← IO.mkRef (#[] : Array MessageData)
  for (d, info) in env.constants.map₂.toList do
    let some v := info.value? | continue
    let _ ← Meta.transform v (pre := fun x => do
      if let some f := x.getAppFn.constName? then
        if let some e := s.instanceNames.find? f then
          if let some (DiscrTree.Key.const c _) := e.keys[0]? then
            if (← uniqueClass c) then
              let ty ← try inferType x catch _ => pure (mkSort 0)
              for (g, p) in byClass.getD c #[] do
                if p ≤ e.priority then continue
                let meet ← withNewMCtxDepth do
                  let (_, _, h) ← forallMetaTelescopeReducing (← getConstInfo g).type
                  try withReducible (isDefEq h ty) catch _ => pure false
                if meet then
                  found.modify (·.push m!"{f} at {ty} in {d}, where {g} meets the goal")
      return .continue)
  let found ← found.get
  unless found.isEmpty do
    throwError m!"generated code takes an instance of a class of the models where Lean's \
      search fell back from one of a higher priority that meets the goal: {found.toList}"

/-- The mark that `extracted_no_search` leaves for `extracted_end` of the same file. -/
def startMark (m : Name) : Name := .str m "extracted_no_search"

/-- The mark that `extracted_no_search` leaves for `extracted_end` for each open class it
names. -/
def openMark (m c : Name) : Name := .str (.str m "extracted_open") c.toString

/-- The open classes that `extracted_no_search` named in the module `m`. -/
def openClasses (env : Environment) (m : Name) : NameSet :=
  (guarded.getEntries env).foldl (init := {}) fun s n => match n with
    | .str p c => if p == .str m "extracted_open" then s.insert c.toName else s
    | _ => s

/-- The mark that `extracted_no_search` leaves for `extracted_end` for each class of the models
it names. -/
def modelMark (m c : Name) : Name := .str (.str m "extracted_model") c.toString

/-- The classes of the models that `extracted_no_search` named in the module `m`. -/
def modelClasses (env : Environment) (m : Name) : NameSet :=
  (guarded.getEntries env).foldl (init := {}) fun s n => match n with
    | .str p c => if p == .str m "extracted_model" then s.insert c.toName else s
    | _ => s

/-- True for a class of propositions: its instances carry no data, so which one Lean's search
finds changes no value. -/
def propClass (c : Name) : MetaM Bool := do
  let some info := (← getEnv).find? c | return false
  forallTelescopeReducing info.type fun _ b => return b.isProp

/-- Fails when a declaration of this file uses an instance that Lean's search gave it of a class
that is not guarded, not a class of propositions and neither one of the open classes nor one of
the classes of the models that the file names (extractor/src/guard.rs OPEN_CLASSES and
MODEL_CLASSES). A hidden instance is not in the search, so whatever the file names of a guarded
class passes, and so does the projection of a class to a parent class, which gives an instance
already in scope. So the two lists hold every class of data whose instances generated code takes
from Lean's search, and `#check_open_classes` fails on a row no generated module uses. -/
def checkOpen (opens models : NameSet) : CommandElabM Unit := liftTermElabM do
  let env ← getEnv
  let s := instanceExtension.getState env
  let mut found : Std.HashMap Name (Name × Name) := {}
  for (d, info) in env.constants.map₂.toList do
    for e in [info.type] ++ info.value?.toList do
      for f in e.getUsedConstants do
        let some entry := s.instanceNames.find? f | continue
        if guardedEntry entry || (env.getProjectionFnInfo? f).any (·.fromClass) then continue
        let some (DiscrTree.Key.const c _) := entry.keys[0]? | continue
        if opens.contains c || models.contains c || (← propClass c) then continue
        found := found.insert f (c, d)
  unless found.isEmpty do
    let items := found.toList.map fun (f, c, d) => m!"{f} of {c} in {d}"
    throwError m!"generated code takes from Lean's search instances of classes that guard.rs \
      OPEN_CLASSES and MODEL_CLASSES do not list: {items}"

/-- Hides every instance of a guarded class in the rest of the file, except the bridges it
names (extractor/src/guard.rs BRIDGES), then checks the classes of the models
(`checkUnique`). A bridge that the file does not import is skipped: Lean's search cannot find
it here either. The classes named after the first `|` are the open classes, those after the
second the classes of the models (guard.rs OPEN_CLASSES and MODEL_CLASSES), which
`extracted_end` admits. -/
syntax (name := noSearch) "extracted_no_search" (ppSpace ident)* (" | " (ppSpace ident)*)?
  (" | " (ppSpace ident)*)? : command

@[command_elab noSearch] def elabNoSearch : CommandElab := fun stx => do
  let mut bridges : NameSet := {}
  for id in stx[1].getArgs do
    unless (← getEnv).contains id.getId do continue
    let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    checkBridge n
    bridges := bridges.insert n
  let env ← getEnv
  let s := instanceExtension.getState env
  let mut hidden := s
  for (name, e) in s.instanceNames.toList do
    if hides env name e && !bridges.contains name then
      hidden := hidden.eraseCore name
  modifyEnv fun env => instanceExtension.modifyState env fun _ => hidden
  -- A default instance applies at a goal stuck on a metavariable without Lean's search, so
  -- hiding cannot reach it: only a bridge may be the default instance of a guarded class.
  for (c, insts) in (defaultInstanceExtension.getState env).defaultInstances do
    if guardedClass c then
      for (n, _) in insts do
        unless bridges.contains n do
          throwError m!"{n} is a default instance of {c}: Lean applies it in generated code \
            without the search the guard hides, so only a bridge may be one"
  let _ ← checkUnique
  let m ← getMainModule
  modifyEnv fun env => guarded.addEntry env (startMark m)
  if stx[2].getNumArgs > 0 then
    for id in stx[2][1].getArgs do
      modifyEnv fun env => guarded.addEntry env (openMark m id.getId)
  if stx[3].getNumArgs > 0 then
    for id in stx[3][1].getArgs do
      modifyEnv fun env => guarded.addEntry env (modelMark m id.getId)

/-- Fails when an instance of a Rust class that this file declares is visible to Lean's search,
when the file did not start with `extracted_no_search`, when a declaration of the file takes
an instance of a class that is neither guarded, nor of the models, nor open (`checkOpen`), or
when it imports a generated module (under `Commonware.Extracted`) that did not end with
`extracted_end`. Then records the module.
The last generated file of each crate imports the others of the crate and the crates it uses,
so every generated module is checked. -/
syntax (name := noSearchEnd) "extracted_end" : command

@[command_elab noSearchEnd] def elabEnd : CommandElab := fun _ => do
  let env ← getEnv
  let m ← getMainModule
  unless (guarded.getEntries env).contains (startMark m) do
    throwError "this generated file does not hide the instances of Rust classes: \
      extracted_no_search must come before its first declaration"
  let s := instanceExtension.getState env
  let mut visible : Array Name := #[]
  for (name, e) in s.instanceNames.toList do
    if (env.getModuleIdxFor? name).isNone && hides env name e then
      visible := visible.push name
  unless visible.isEmpty do
    throwError m!"instances of Rust classes that this file declares stay visible to Lean's \
      search: {visible.toList}"
  let _ ← checkUnique
  checkFallback
  checkOpen (openClasses env m) (modelClasses env m)
  let done := guarded.getState env
  let unguarded := env.header.moduleNames.filter fun n =>
    (`Commonware.Extracted).isPrefixOf n && !done.contains n
  unless unguarded.isEmpty do
    throwError m!"generated modules imported here were not elaborated under the guard: \
      {unguarded.toList}"
  modifyEnv fun env => guarded.addEntry env m

/-- `#check_unique_instances` runs `checkUnique` on every instance in scope. In
Core/LibraryChecks.lean, which imports the whole library, no hand model or proof can then meet
a goal of a class of the models with two instances whose choice the imports decide. -/
syntax (name := checkUniqueCmd) "#check_unique_instances" : command

@[command_elab checkUniqueCmd] def elabCheckUnique : CommandElab := fun _ => do
  let n ← checkUnique
  logInfo m!"unique instances: checked the classes of the models ({n})"

/-- The fallback destructor of Std/CoreData.lean. Generated files erase it. -/
def fallbackDestructor : Name := `Commonware.Std.instDestructUnknown

/-- True for a module of the hand models: the models of the dependencies the extractor reads,
and the glue that instances of generated traits call. -/
def modelModule (m : Name) : Bool :=
  (`Commonware.Std).isPrefixOf m || (`Commonware.Glue).isPrefixOf m

/-- True for a definition whose type ends in `core.marker.Destruct _`: an instance that states
what the drop of a type runs. Such an instance may state that it is unknown. -/
def destructInstance (c : Name) : MetaM Bool := do
  let some info := (← getEnv).find? c | return false
  forallTelescopeReducing info.type fun _ b => return b.isAppOf `core.marker.Destruct

/-- The type whose drop `e` decides without a destructor that a caller binds, with what it
does instead: the fallback, `unknown_drop` (uninterpreted) or `Destruct.none` (nothing). -/
def hiddenDrop (e : Expr) : Option (Expr × String) :=
  let f := e.getAppFn
  if f.isConstOf fallbackDestructor && e.getAppNumArgs == 1 then
    some (e.appArg!, "with the fallback destructor")
  else if f.isConstOf `Commonware.Std.unknown_drop && e.getAppNumArgs ≥ 1 then
    some (e.getArg! 0, "with Commonware.Std.unknown_drop, an uninterpreted drop")
  else if f.isConstOf `core.marker.Destruct.none && e.getAppNumArgs == 1 then
    some (e.appArg!, "with core.marker.Destruct.none, which runs nothing")
  else none

/-- Logs an error at each type that the value of the definition `c` drops without a destructor
that its caller binds and that depends on a variable of the value: with the fallback, with
`unknown_drop` or with `Destruct.none`. An instance of `core.marker.Destruct` may state that
its drop is unknown: it is the destructor a caller binds. -/
def modelDropFindings (c : Name) (value : Expr) : MetaM (Array MessageData) := do
  let stating ← destructInstance c
  let found ← IO.mkRef (#[] : Array MessageData)
  let _ ← Meta.transform value (pre := fun e => do
    if let some (t, how) := hiddenDrop e then
      let unknown := e.getAppFn.isConstOf `Commonware.Std.unknown_drop
      if t.hasFVar && !(stating && unknown) then
        -- The message keeps the local context, which names the variables of the type.
        let msg ← addMessageContext m!"the model {.ofConstName c} drops a value of {t}, a type \
          its caller chooses, {how}. Take that destructor as a binder \
          [core.marker.Destruct ..]: the extractor reads it and binds it at each call"
        found.modify (·.push msg)
    return .continue)
  found.get

/-- Logs the findings of `modelDropFindings` as errors. -/
def checkModelDrops (c : Name) (value : Expr) : MetaM Unit := do
  for m in ← modelDropFindings c value do
    logError m

/-- `#check_open_classes` fails when a class that the generated files in scope name as open or as
a class of the models (extractor/src/guard.rs OPEN_CLASSES and MODEL_CLASSES) is taken from
Lean's search by no declaration of any of them, but for the classes named after `except`, which
only another configuration of the extraction takes (and which fail here once one is taken).
`checkOpen` fails a generated file that takes
an instance of a class of data neither guarded nor named, so in Core/LibraryChecks.lean, which
imports every generated module, the two lists are exactly the classes outside the guard whose
instances generated code takes from the search. -/
syntax (name := checkOpenClassesCmd) "#check_open_classes" (" except" (ppSpace ident)*)? :
  command

@[command_elab checkOpenClassesCmd] def elabCheckOpenClasses : CommandElab := fun stx => do
  -- A class after except is one that only another configuration of the extraction takes.
  let unused : List Name :=
    if stx[1].getNumArgs > 0 then stx[1][1].getArgs.toList.map (·.getId) else []
  let env ← getEnv
  let s := instanceExtension.getState env
  -- The classes the files name: the marks that `extracted_no_search` leaves.
  let mut named : NameSet := {}
  for n in (guarded.getState env).toList do
    if let .str (.str _ k) c := n then
      if k == "extracted_open" || k == "extracted_model" then named := named.insert c.toName
  let mut used : NameSet := {}
  for (d, info) in env.constants.map₁.toList do
    let some idx := env.getModuleIdxFor? d | continue
    unless (`Commonware.Extracted).isPrefixOf env.header.moduleNames[idx]! do continue
    for e in [info.type] ++ info.value?.toList do
      for f in e.getUsedConstants do
        let some entry := s.instanceNames.find? f | continue
        if (env.getProjectionFnInfo? f).any (·.fromClass) then continue
        let some (DiscrTree.Key.const c _) := entry.keys[0]? | continue
        used := used.insert c
  if named.isEmpty then
    throwError "no generated module in scope names its open classes"
  let stale := named.toList.filter fun c => !used.contains c && !unused.contains c
  unless stale.isEmpty do
    throwError m!"rows of guard.rs OPEN_CLASSES or MODEL_CLASSES that no generated module \
      takes an instance of: {stale}"
  let kept := unused.filter fun c => used.contains c || !named.contains c
  unless kept.isEmpty do
    throwError m!"classes listed after except that a generated module here takes, or that no \
      row names: {kept}"

/-- `#check_model_drops` fails for each definition of the hand models (a module under
`Commonware.Std` or `Commonware.Glue`) that drops a value of a type its caller chooses without
taking its destructor as a binder (`checkModelDrops`), except the definitions named after
`except`, each a known gap of the models that the trust page lists. `#check_model_drops N ..`
checks the definitions named instead. -/
syntax (name := checkModelDropsCmd) "#check_model_drops" (ppSpace ident)*
  (" except" (ppSpace ident)*)? : command

@[command_elab checkModelDropsCmd] def elabCheckModelDrops : CommandElab := fun stx => do
  let env ← getEnv
  let named ← stx[1].getArgs.mapM fun id => liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  -- The optional part is the atom except and the names, side by side.
  let skipIds := if stx[2].getNumArgs == 2 then stx[2][1].getArgs else #[]
  let skip ← skipIds.mapM fun id => liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  -- The declarations Lean derives from a structure or an inductive type (casesOn, recOn,
  -- noConfusion, internal constructors) restate its fields and run nothing.
  let derived (c : Name) : Bool :=
    c.isInternal || isAuxRecursor env c || isNoConfusion env c || isRecCore env c
  let decls := if named.isEmpty then
      (env.constants.map₁.toList.filterMap fun (c, _) =>
        (env.getModuleIdxFor? c).bind fun i =>
          let model := modelModule env.header.moduleNames[i.toNat]!
          if model && !derived c then some c else none).toArray
    else named
  let mut read : Nat := 0
  let mut stale := skip
  for c in decls.qsort (·.toString < ·.toString) do
    let value? := match env.find? c with
      | some (.defnInfo d) => some d.value
      | some (.opaqueInfo d) => some d.value
      | _ => none
    if let some v := value? then
      read := read + 1
      let found ← liftTermElabM <| modelDropFindings c v
      if skip.contains c then
        -- A listed gap that the check no longer finds must leave the list.
        if found.isEmpty then
          logError m!"{.ofConstName c} is listed after except, but the check finds no drop \
            in it to excuse"
        stale := stale.erase c
      else
        for m in found do
          logError m
  for c in stale do
    logError m!"{.ofConstName c} is listed after except, but it is no definition of the models"
  if named.isEmpty then
    logInfo m!"model drops: {read} definitions of the hand models read, {skip.size} listed gaps"

/-- The type variables that the hand model `c` takes values of by value, in an explicit binder,
and whose destructor no binder of it takes: neither `[core.marker.Destruct X]` with `X` naming the
variable, nor an instance of a class of the models (`Commonware.Std.IntoItems I T`) whose
instances take one. A model that drops such a value cannot run its destructor. -/
def byValueWithoutDestructor (c : Name) : MetaM (Array Name) := do
  let some info := (← getEnv).find? c | return #[]
  forallTelescopeReducing info.type fun xs _ => do
    let mut vars : Array Expr := #[]
    for x in xs do
      if (← inferType x).isSort then vars := vars.push x
    let mut out : Array Name := #[]
    for v in vars do
      let mut byValue := false
      let mut covered := false
      for x in xs do
        let d ← x.fvarId!.getDecl
        let t := d.type
        if d.binderInfo.isInstImplicit then
          let head := t.getAppFn.constName?.getD .anonymous
          let models := head.getRoot == `Commonware && !guardedClass head
          if (head == `core.marker.Destruct || models) && t.containsFVar v.fvarId! then
            covered := true
        else if d.binderInfo.isExplicit && !t.isForall && t.containsFVar v.fvarId! then
          byValue := true
      if byValue && !covered then
        out := out.push (← v.fvarId!.getUserName)
    return out

/-- `#list_model_by_value` lists each definition of the hand models (`modelModule`), not an
instance, that takes a value of a type variable by value without a binder for its destructor
(`byValueWithoutDestructor`). Each is a model that either never drops such a value or skips its
destructor: the owner of the model says which. -/
syntax (name := listModelByValueCmd) "#list_model_by_value" : command

@[command_elab listModelByValueCmd] def elabListModelByValue : CommandElab := fun _ => do
  let env ← getEnv
  let mut lines : Array String := #[]
  for (c, info) in env.constants.map₁.toList do
    let some i := env.getModuleIdxFor? c | continue
    unless modelModule env.header.moduleNames[i.toNat]! do continue
    unless info matches .defnInfo _ do continue
    if (← liftCoreM (Meta.isInstance c)) || c.isInternal then continue
    let vars ← liftTermElabM <| byValueWithoutDestructor c
    unless vars.isEmpty do
      lines := lines.push s!"{c} : {vars.toList}"
  let sorted := lines.qsort (· < ·)
  logInfo m!"models that take a value of a type variable without its destructor: \
    {sorted.size}\n{"\n".intercalate sorted.toList}"

end Commonware.Extracted.Guard
