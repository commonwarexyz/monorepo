import Commonware.Core.SorryGuard
import Commonware.Core.DeclWalk

/-!
# Hypothesis bundle guard

A hypothesis bundle is a structure, a class or a definition of a proposition that theorems
take as an assumption. It stands for code that has no body in Lean. When that code gets a
body, the bundle still builds. If its facts are then false, every theorem that takes it is
vacuous. So a fact about code with a body must be a theorem. The check fails the build when
a marked bundle states a fact about such code.

```text
 @[hyp_bundle] structure Laws ..              mark a bundle at its declaration
 attribute [hyp_bundle] Laws                  mark it from another module
 bundle_mark Laws Env                         the same in a registry: an unknown name fails
 bundle_exception Laws c d "why"              Laws may mention c and d. _ is every bundle,
                                               [A, B] is each of A and B
 bundle_pending Laws c d "date" "owner" "why" known violations: a warning, no error
 bundle_follow c "why"                        c is a wrapper: the check looks through it
 #check_bundles                               check every marked bundle, print the report
```

## The rule

Guarded code is what modules under `Commonware.Extracted` and `Commonware.Std` declare. The use
sites are the declarations a person wrote, of every kind, of every module that Lean numbers at
or after the first module of guarded code, other than generated code (`BundleCheck.isSite`),
whatever the name of the module: proof code (modules under `Commonware.Proofs` and
`Commonware.Glue`) and every other module that can name guarded code. A module numbered before
cannot.

The check walks the fields of a structure or class and the body of a definition, with the
arguments of the bundle in place of its parameters. It does so at the declaration, where
the parameters are variables, and at every use: each application of a marked bundle inside
a hypothesis of a use site, also behind the definitions it looks through. The walk unfolds the
definitions, and follows the structures into their fields, of every module that is not guarded
code and that Lean numbers after the first module of guarded code (`looksThrough`): proof code,
and also a wrapper of guarded code in any other module, whatever its name. A module numbered
before cannot name guarded code. The walk reduces a projection of a record to its field. What
remains are mentions of guarded constants:

```text
 mention                                           verdict
 axiom or opaque constant                          no body, listed
 trait method, the instance is a variable          no body, listed
 trait method at an instance of guarded code,      no body, listed
   the field is an opaque constant
 trait method at an instance of guarded code,      body, fails
   any other field
 definition or theorem                             body, fails
 field of a record constant of guarded code        body, fails
 type, proposition, constructor, field access,     no operation, skipped. A definition
   associated type, casesOn and its kin              among them is unfolded
 irreducible proposition of guarded code (the      no operation, skipped, not unfolded:
   law vocabulary of Std/BufferLaws*.lean)           the laws give its meaning
 instance of guarded code passed as an argument    skipped, judged where a method is taken
 method of a class of Lean (BEq, Inhabited)        skipped
   at an instance of guarded code
```

A trait is a class that guarded code declares. A trait method applied to a concrete
instance counts as the field of that instance. The uninterpreted value `Opaque.pick` of a
generated instance and a declared operation are opaque constants, so such a method has no
body. Any other field is a body.

A mention with a body passes only with an exception or a pending entry for that bundle and
constant. An exception is for a premise about a value, such as a size bound, or for a
constant that only states the fact, such as the right side of an equation. A pending entry
is a violation that its owner still has to turn into a theorem. An entry for a trait method
names the method and covers every instance. An entry covers the declaration and every use.

## Limits

A hypothesis is a leading binder of the statement of a use site, or a premise nested in its
conclusion: the domain of an implication or of a universal quantifier under any connective,
existential or other application (`BundleCheck.nestedPremises`). A bundle elsewhere in the
conclusion, such as a side of an iff or the argument of a negation, is what the statement
claims, not a premise. A premise that is written out in a statement, without a marked bundle,
is not seen. The walk is syntactic: it does not infer types and treats every bound variable as
a variable.
-/

namespace Commonware.BundleGuard

open Lean

/-- Modules of generated and of modelled code. -/
def guardedRoots : List Name := [`Commonware.Extracted, `Commonware.Std]

/-- Modules of proofs. Their definitions are unfolded and their theorems are use sites. -/
def proofRoots : List Name := [`Commonware.Proofs, `Commonware.Glue]

/-- The uninterpreted value of generated instances. Its third argument is its tag. -/
def pickName : Name := `Commonware.Std.Opaque.pick

/-- The module that declares a constant (`DeclWalk.moduleOf`). -/
def moduleOf (env : Environment) (c : Name) : Name := DeclWalk.moduleOf env c

/-- The module is one of the roots or below one. -/
def under (roots : List Name) (m : Name) : Bool := roots.any (·.isPrefixOf m)

/-- The number Lean gives the first module of guarded code. Lean numbers each module after those
it imports, so a module numbered before it cannot name guarded code. -/
def guardedStart (env : Environment) : Nat :=
  let ms := env.header.moduleNames
  ((List.range ms.size).filter fun i => under guardedRoots ms[i]!).min?.getD ms.size

/-- The walks look through the constant: its module is not guarded code and can name guarded
code (`guardedStart` is `start`). Proof code is such a module, and so is every other one, of
whatever name, that comes after guarded code: a definition there that wraps guarded code is
unfolded, a structure there is followed into its fields. The module being built counts as the
last one. -/
def looksThrough (env : Environment) (start : Nat) (c : Name) : Bool :=
  !under guardedRoots (moduleOf env c) && DeclWalk.indexOf env c > start

/-! ## Marks and lists -/

/-- The marked bundles. -/
initialize bundleExt : SimplePersistentEnvExtension Name NameSet ←
  registerSimplePersistentEnvExtension {
    addEntryFn := NameSet.insert
    addImportedFn := fun ass => ass.foldl (fun s as => as.foldl NameSet.insert s) {}
  }

/-- An entry of the exception list. An anonymous bundle stands for every bundle. -/
structure Allowed where
  bundle : Name
  const : Name
  reason : String
  deriving Inhabited

/-- An entry of the pending list. -/
structure Pending where
  bundle : Name
  const : Name
  date : String
  owner : String
  reason : String
  deriving Inhabited

/-- The exception list. -/
initialize allowedExt : SimplePersistentEnvExtension Allowed (Array Allowed) ←
  registerSimplePersistentEnvExtension {
    addEntryFn := Array.push
    addImportedFn := fun ass => ass.foldl (· ++ ·) #[]
  }

/-- The pending list. -/
initialize pendingExt : SimplePersistentEnvExtension Pending (Array Pending) ←
  registerSimplePersistentEnvExtension {
    addEntryFn := Array.push
    addImportedFn := fun ass => ass.foldl (· ++ ·) #[]
  }

/-- The wrappers of guarded code that the check looks through, each with its reason. -/
initialize followExt : SimplePersistentEnvExtension (Name × String) (Array (Name × String)) ←
  registerSimplePersistentEnvExtension {
    addEntryFn := Array.push
    addImportedFn := fun ass => ass.foldl (· ++ ·) #[]
  }

/-- A structure, a class or a definition whose result is a proposition. -/
def isBundleShape (env : Environment) (n : Name) : Bool :=
  match env.find? n with
  | some (.inductInfo _) => true
  | some (.defnInfo v) => v.type.getForallBody.isProp
  | _ => false

/-- Marks a structure, a class or a definition of a proposition as a hypothesis bundle. -/
initialize registerBuiltinAttribute {
  name := `hyp_bundle
  descr := "hypothesis bundle: #check_bundles checks what it assumes"
  applicationTime := .afterTypeChecking
  add := fun decl stx kind => do
    Attribute.Builtin.ensureNoArgs stx
    unless kind == .global do throwError "hyp_bundle is a global attribute"
    unless isBundleShape (← getEnv) decl do
      throwError "{decl} is no structure, class or definition of a proposition"
    modifyEnv (bundleExt.addEntry · decl)
}

open Elab Command

/-- The constant an entry names, by its full name. An unknown name is an error: an owner who
removes or renames a declaration updates the registry in the same change. -/
def known (id : Syntax) : CommandElabM (Option Name) := do
  if (← getEnv).contains id.getId then return some id.getId
  logErrorAt id m!"bundle guard: no constant {id.getId}. Remove or rename this entry."
  return none

/-- `bundle_mark A B` marks bundles from a registry, by their full names. -/
elab "bundle_mark " ids:ident+ : command => do
  for id in ids do
    let some n ← known id | continue
    unless isBundleShape (← getEnv) n do
      throwErrorAt id "{n} is no structure, class or definition of a proposition"
    modifyEnv (bundleExt.addEntry · n)

/-- `bundle_exception B c d "why"` lets bundle `B` mention the constants `c` and `d`, which
have a body. `_` for `B` means every bundle. The reason says why the premise is about a
value and not about what an operation does. -/
elab "bundle_exception " b:(ident <|> hole) cs:ident+ why:str : command => do
  let bundle ← if b.raw.isIdent then
      let some n ← known b | return
      pure n
    else pure .anonymous
  for c in cs do
    let some const ← known c | continue
    modifyEnv (allowedExt.addEntry · { bundle, const, reason := why.getString })

/-- `bundle_exception [A, B] c d "why"` is `bundle_exception` for each of the bundles. -/
elab "bundle_exception " "[" bs:ident,+ "]" cs:ident+ why:str : command => do
  for b in bs.getElems do
    let some bundle ← known b | continue
    for c in cs do
      let some const ← known c | continue
      modifyEnv (allowedExt.addEntry · { bundle, const, reason := why.getString })

/-- `bundle_pending B c d "date" "owner" "why"` records known violations: bundle `B`
states facts about `c` and `d`, which have a body. The check warns and does not fail. -/
elab "bundle_pending " b:ident cs:ident+ date:str owner:str why:str : command => do
  let some bundle ← known b | return
  for c in cs do
    let some const ← known c | continue
    let entry : Pending := {
      bundle, const, date := date.getString, owner := owner.getString, reason := why.getString }
    modifyEnv (pendingExt.addEntry · entry)

/-- `bundle_follow c "why"` makes the check look through `c`, a definition or instance of
guarded code that only forwards to a trait method. -/
elab "bundle_follow " c:ident why:str : command => do
  let some const ← known c | return
  modifyEnv (followExt.addEntry · (const, why.getString))

/-! ## What a term mentions -/

/-- How a mention counts. -/
inductive Kind where
  /-- An axiom or an opaque constant. -/
  | bodiless
  /-- A trait method at an instance that is a variable. -/
  | method
  /-- A trait method at an instance of guarded code whose field is an opaque constant. -/
  | uninterpreted
  /-- A definition, a theorem, or a trait method at an instance with any other field. -/
  | bodied
  deriving BEq, Hashable

/-- One mention: the constant, and for a method at a concrete instance that instance. -/
structure Hit where
  const : Name
  inst : Option Name := none
  kind : Kind
  deriving BEq, Hashable

/-- The result of a type is a sort: the constant names a type or a proposition. -/
def resultIsSort (type : Expr) : Bool := type.getForallBody.isSort

/-- The head of the result type is a class: the constant is an instance. -/
def isInstanceConst (env : Environment) (type : Expr) : Bool :=
  match type.getForallBody.getAppFn with
  | .const n _ => isClass env n
  | _ => false

/-- Lean recorded a source range for the declaration: a command of a source file declared it.
Lean records none for what it derives. -/
def hasRange (env : Environment) (c : Name) : Bool :=
  (declRangeExt.find? env c).isSome || (declRangeExt.find? (level := .server) env c).isSome

/-- The longest proper prefix of the name that is a declaration. A private name tries the
prefixes of its private form, then those of its user name. -/
def prefixOwner? (env : Environment) (c : Name) : Option Name :=
  go c.getPrefix <|> (if isPrivateName c then go (privateToUserName c).getPrefix else none)
where
  go : Name → Option Name
    | .anonymous => none
    | n@(.str p _) => if (env.find? n).isSome then some n else go p
    | n@(.num p _) => if (env.find? n).isSome then some n else go p

/--
The constant is the default value of a field of a structure or class, as Lean records it: the
default the structure declares (`S.f._default`) or the one it inherits from a parent
(`S.f._inherited_default`), the two that `getEffectiveDefaultFnForField?` returns. Lean gives
it no source range, but its value is code that a structure declaration wrote: a trait method
with a default body, a field with a default value. The default of a private field of a public
structure carries the private prefix of the field.
-/
def isFieldDefault (env : Environment) (c : Name) : Bool :=
  match c with
  | .str (.str s f) suffix =>
    let s := if isPrivateName s && !isStructure env s then privateToUserName s else s
    (suffix == "_default" || suffix == "_inherited_default") && isStructure env s &&
      getEffectiveDefaultFnForField? env s (.mkSimple f) == some c
  | _ => false

/-- The declaration Lean derived the constant from: the inductive type of a constructor or a
recursor, the structure of a projection, and for a declaration without a source range the
longest proper prefix of its name that is a declaration, since Lean names what it derives
after its owner. None for a written declaration, for a field default (`isFieldDefault`), and
for a declaration without a range whose name extends no declaration. -/
def ownerStep? (env : Environment) (c : Name) : Option Name :=
  match env.find? c with
  | some (.ctorInfo v) => some v.induct
  | some (.recInfo v) => some v.getMajorInduct
  | some _ =>
    match env.getProjectionFnInfo? c with
    | some info => match env.find? info.ctorName with
      | some (.ctorInfo v) => some v.induct
      | _ => some info.ctorName
    | none => if hasRange env c || isFieldDefault env c then none else prefixOwner? env c
  | none => none

/-- Lean derived the constant from another declaration (`ownerStep?`): a constructor, a
recursor, a projection, or what Lean makes up for a declaration (a matcher, an equation lemma,
an eliminator, an auxiliary definition). A command decides nothing here by the name it
gives. -/
def derived (env : Environment) (c : Name) : Bool := (ownerStep? env c).isSome

/-- The chain of owners of a constant, from the constant to the written declaration it belongs
to. The chain is short: each step goes to a shorter name or to an inductive type. -/
def ownerChain (env : Environment) (c : Name) : List Name := Id.run do
  let mut out := [c]
  let mut x := c
  for _ in [0:64] do
    match ownerStep? env x with
    | some o =>
      out := o :: out
      x := o
    | none => break
  return out.reverse

/-- The written declaration a constant belongs to: itself when written, else the end of its
chain of owners. -/
def ownerOf (env : Environment) (c : Name) : Name := ((ownerChain env c).getLast?).getD c

/-- Lean derived the constant with an inductive type, the written declaration it belongs to: a
constructor, a recursor, a projection, an eliminator, a no-confusion principle. What Lean
derives from a definition, such as a matcher, belongs to that definition. -/
def derivedOfType (env : Environment) (c : Name) : Bool :=
  derived env c && env.find? (ownerOf env c) matches some (.inductInfo _)

/-- Put arguments in place of the leading binders of a type. -/
def instForall (e : Expr) (ps : Array Expr) : Expr := Id.run do
  let mut e := e
  for p in ps do
    match e with
    | .forallE _ _ b _ => e := b.instantiate1 p
    | _ => break
  return e

/--
Reduce a term in structure position to a constructor application. Definitions of every
module are unfolded. Returns the constructor, its arguments and the definitions of guarded
code that were unfolded, the last one first.
-/
partial def resolveStruct (env : Environment) (s : Expr) (fuel : Nat := 64)
    (via : List Name := []) : Option (ConstructorVal × Array Expr × List Name) :=
  match fuel with
  | 0 => none
  | fuel + 1 =>
    let s := s.consumeMData.headBeta
    let args := s.getAppArgs
    let field (r : ConstructorVal × Array Expr × List Name) (i : Nat) (rest : Array Expr) :=
      let (ctor, fields, via) := r
      if ctor.numParams + i < fields.size then
        resolveStruct env (mkAppN fields[ctor.numParams + i]! rest) fuel via
      else none
    match s.getAppFn with
    | .const c us =>
      match env.find? c with
      | some (.ctorInfo cv) => some (cv, args, via)
      | some (.defnInfo dv) =>
        match env.getProjectionFnInfo? c with
        | some pi =>
          if h : pi.numParams < args.size then
            match resolveStruct env args[pi.numParams] fuel via with
            | some r => field r pi.i (args.extract (pi.numParams + 1) args.size)
            | none => none
          else none
        | none =>
          if dv.levelParams.length != us.length then none else
          let via := if under guardedRoots (moduleOf env c) then c :: via else via
          resolveStruct env ((dv.value.instantiateLevelParams dv.levelParams us).beta args)
            fuel via
      | _ => none
    | .proj _ i s' =>
      match resolveStruct env s' fuel via with
      | some r => field r i args
      | none => none
    | _ => none

/-- The term is a variable, or a projection of one. -/
partial def rootIsVar (env : Environment) (e : Expr) : Bool :=
  match e.consumeMData with
  | .bvar _ | .fvar _ => true
  | .proj _ _ s => rootIsVar env s
  | e@(.app ..) =>
    match e.getAppFn with
    | .const c _ =>
      match env.getProjectionFnInfo? c with
      | some pi =>
        let args := e.getAppArgs
        if h : pi.numParams < args.size then rootIsVar env args[pi.numParams] else false
      | none => false
    | _ => false
  | _ => false

/-- The field of an instance is an opaque constant of guarded code, applied or not. -/
def isUninterpreted (env : Environment) (e : Expr) : Bool :=
  let rec body : Expr → Expr
    | .lam _ _ b _ => body b
    | .mdata _ b => body b
    | e => e
  match (body e.headBeta).getAppFn with
  | .const c _ =>
    under guardedRoots (moduleOf env c) &&
      (env.find? c matches some (.opaqueInfo _) | some (.axiomInfo _))
  | _ => false

/-- What one walk has seen. -/
structure WalkState where
  seen : Std.HashSet Expr := {}
  seenInd : NameSet := {}
  hits : Std.HashSet Hit := {}
  /-- Applications of other marked bundles. -/
  nested : Std.HashSet Expr := {}

/-- What a walk reads. -/
structure WalkCtx where
  env : Environment
  /-- `guardedStart` of `env`. -/
  start : Nat := guardedStart env
  marked : NameSet
  /-- Definitions of guarded code that the walk looks through. -/
  follow : NameSet
  /-- The bundle that is walked. -/
  self : Name

abbrev WalkM := ReaderT WalkCtx (StateM WalkState)

/-- Record a mention. -/
def hit (h : Hit) : WalkM Unit := modify fun s => { s with hits := s.hits.insert h }

mutual

/-- Collect what a term mentions. Bound variables stay loose: they count as variables. -/
partial def visit (e : Expr) : WalkM Unit := do
  if (← get).seen.contains e then return
  modify fun s => { s with seen := s.seen.insert e }
  match e with
  | .mdata _ b => visit b
  | .forallE _ d b _ | .lam _ d b _ => visit d; visit b
  | .letE _ t v b _ => visit t; visit v; visit (b.instantiate1 v)
  | .proj _ i s =>
    let ctx ← read
    match resolveStruct ctx.env s with
    | some (ctor, fields, via) =>
      if via.all ctx.follow.contains then visit fields[ctor.numParams + i]!
      else for g in via do hit { const := g, kind := .bodied }
    | none => visit s
  | .app .. | .const .. =>
    let args := e.getAppArgs
    match e.getAppFn with
    | .const c us => visitConst c us args
    | f@(.lam ..) => visit (f.beta args)
    | f => visit f; args.forM visit
  | _ => pure ()

/-- One constant with its arguments. -/
partial def visitConst (c : Name) (us : List Level) (args : Array Expr) : WalkM Unit := do
  let ctx ← read
  let env := ctx.env
  let some ci := env.find? c | args.forM visit
  let guarded := under guardedRoots (moduleOf env c)
  let through := looksThrough env ctx.start c
  -- Another marked bundle is a use of that bundle. Its own walk judges it.
  if ctx.marked.contains c && c != ctx.self then
    modify fun s => { s with nested := s.nested.insert (mkAppN (.const c us) args) }
    return
  if let some pi := env.getProjectionFnInfo? c then
    -- The parameters of a projection repeat the type of its record and are not walked.
    let trait := pi.fromClass && guarded && !resultIsSort ci.type
    if h : pi.numParams < args.size then
      let rest := args.extract (pi.numParams + 1) args.size
      match resolveStruct env args[pi.numParams] with
      | some (ctor, fields, via) =>
        let fld := mkAppN fields[ctor.numParams + pi.i]! rest
        match via.reverse.find? (!ctx.follow.contains ·) with
        | none => visit fld
        | some inst =>
          if trait then
            let kind := if isUninterpreted env fld then Kind.uninterpreted else Kind.bodied
            hit { const := c, inst, kind }
          else if !pi.fromClass then
            hit { const := inst, kind := .bodied }
          rest.forM visit
      | none =>
        if trait && rootIsVar env args[pi.numParams] then hit { const := c, kind := .method }
        visit args[pi.numParams]
        rest.forM visit
    else if trait then
      hit { const := c, kind := .method }
    return
  match ci with
  | .defnInfo dv =>
    -- An irreducible proposition of guarded code is law vocabulary: the laws about it give its
    -- meaning, not its body. It is neither unfolded nor an operation.
    let vocab := guarded && resultIsSort dv.type &&
      getReducibilityStatusCore env c == .irreducible
    let unfold := through || ctx.follow.contains c || (guarded && resultIsSort dv.type && !vocab)
    if unfold && dv.levelParams.length == us.length then
      visit ((dv.value.instantiateLevelParams dv.levelParams us).beta args)
      return
    if guarded && !vocab && !isInstanceConst env dv.type && !derivedOfType env c then
      hit { const := c, kind := .bodied }
  | .thmInfo _ => if guarded then hit { const := c, kind := .bodied }
  | .opaqueInfo ov =>
    -- An opaque constant of a module the walk looks through wraps its value as a definition
    -- does: a statement cannot unfold it, so what it mentions is what it stands for.
    if (through || ctx.follow.contains c) && ov.levelParams.length == us.length then
      visit ((ov.value.instantiateLevelParams ov.levelParams us).beta args)
      return
    if guarded && !resultIsSort ci.type then
      let c := match (args[2]? : Option Expr) with
        | some (Expr.lit (Literal.strVal tag)) => if c == pickName then Name.str c tag else c
        | _ => c
      hit { const := c, kind := .bodiless }
  | .axiomInfo _ =>
    if guarded && !resultIsSort ci.type then
      -- An uninterpreted value is named by its tag.
      let c := match (args[2]? : Option Expr) with
        | some (Expr.lit (Literal.strVal tag)) => if c == pickName then Name.str c tag else c
        | _ => c
      hit { const := c, kind := .bodiless }
  | .inductInfo iv =>
    if through then
      if iv.ctors.length == 1 && !iv.isRec && iv.numParams ≤ args.size
          && iv.levelParams.length == us.length then
        if let some (.ctorInfo cv) := env.find? iv.ctors[0]! then
          visitFields (instForall (cv.type.instantiateLevelParams cv.levelParams us)
            (args.extract 0 iv.numParams))
      else if !(← get).seenInd.contains c then
        modify fun s => { s with seenInd := s.seenInd.insert c }
        for ctorName in iv.ctors do
          if let some (.ctorInfo cv) := env.find? ctorName then visitFields cv.type
  | _ => pure ()
  args.forM visit

/-- The binder types of a constructor type. Its result names the type again. -/
partial def visitFields (t : Expr) : WalkM Unit := do
  if let .forallE _ d b _ := t then
    visit d
    visitFields b

end

/-- Replace the loose bound variables of a term by free variables, in order of occurrence.
Two copies of one hypothesis under different binders become the same term. -/
partial def canon (e : Expr) : Expr :=
  let rec go (e : Expr) (depth : Nat) : StateM (Std.HashMap Nat Nat) Expr := do
    if e.looseBVarRange ≤ depth then return e
    match e with
    | .bvar i =>
      let m ← get
      let id ← match m[i - depth]? with
        | some id => pure id
        | none => do set (m.insert (i - depth) m.size); pure m.size
      return .fvar ⟨.num `_bundle_var id⟩
    | .app f a => return .app (← go f depth) (← go a depth)
    | .lam n d b bi => return .lam n (← go d depth) (← go b (depth + 1)) bi
    | .forallE n d b bi => return .forallE n (← go d depth) (← go b (depth + 1)) bi
    | .letE n t v b nd =>
      return .letE n (← go t depth) (← go v depth) (← go b (depth + 1)) nd
    | .mdata d b => return .mdata d (← go b depth)
    | .proj s i b => return .proj s i (← go b depth)
    | e => return e
  (go e 0 |>.run {}).1

/--
The mentions of one application of a bundle, each with the field that has it, and the
applications of other marked bundles inside. Parameters without an argument are variables.
The types of parameters are not walked: they are no facts of the bundle.
-/
def walkBundle (env : Environment) (marked follow : NameSet) (app : Expr) :
    Array (Name × Hit) × Array Expr := Id.run do
  let .const b us := app.getAppFn | return (#[], #[])
  let args := app.getAppArgs
  let ctx : WalkCtx := { env, marked, follow, self := b }
  let param (i : Nat) : Expr := args[i]?.getD (.fvar ⟨.num `_bundle_param i⟩)
  let mut out : Array (Name × Hit) := #[]
  let mut nested : Std.HashSet Expr := {}
  let run (field : Name) (e : Expr) (out : Array (Name × Hit)) (nested : Std.HashSet Expr) :=
    let (_, s) := (visit e ctx).run {}
    (s.hits.fold (fun out h => out.push (field, h)) out, s.nested.fold (·.insert ·) nested)
  match env.find? b with
  | some (.inductInfo iv) =>
    for ctorName in iv.ctors do
      let some (.ctorInfo cv) := env.find? ctorName | continue
      let mut t := instForall (cv.type.instantiateLevelParams cv.levelParams us)
        ((Array.range iv.numParams).map param)
      -- One walk for each field. Earlier fields stay bound variables.
      repeat
        match t with
        | .forallE n d body _ =>
          (out, nested) := run (if iv.ctors.length == 1 then n else ctorName ++ n) d out nested
          t := body
        | _ => break
  | some (.defnInfo dv) =>
    let mut v := (dv.value.instantiateLevelParams dv.levelParams us).beta args
    let mut i := args.size
    repeat
      match v with
      | .lam _ _ body _ => v := body.instantiate1 (param i); i := i + 1
      | _ => break
    (out, nested) := run `body v out nested
  | _ => pure ()
  return (out, nested.toArray)

end Commonware.BundleGuard
