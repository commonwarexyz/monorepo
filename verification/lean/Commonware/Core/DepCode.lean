import Commonware.Core.RestsOn

/-!
# Code of dependencies without a model

Generated code calls the code of another crate through a hand model, or, where no model exists,
through a declaration the extractor writes in its place. Such a declaration says nothing: a proof
cannot unfold it, and a run of the model panics there (the `Inhabited` value of `M` is a panic)
where Rust returns.

```text
 item                     in generated code                            example
 a method of an impl      Opaque.pick "tag" in the stub instance of    "<std::iter::StepBy<I> as
                          the impl, read through its field              std::iter::Iterator>::next"
 a function               an opaque declaration of another crate      core::iter::traits::iterator::
                          whose type is no type former                  Iterator::step_by
```

The extractor refuses both forms with the source location of the use (stubgen.rs `no_model`,
overlap.rs `resolve`): a call of a function of another crate that no hand model defines, and a
use of an impl of another crate whose instance would leave a method uninterpreted. The stub
instance of such an impl is still written, and no generated function names it.

`#headlines` fails when a generated function names an item, when the statement of a listed
theorem, or the code of a module of the differential harness (`Commonware.Differential`, which
runs generated code on the cases of verification/differential), reaches an item, each unless
`pendingDepCode` names it, and when an item of `pendingDepCode` is in no generated declaration.
TRUST.md lists every item that a generated function names, with those functions, the listed
theorems whose statement reaches it and the modules of the harness whose code reaches it, and
counts the stub instances that no generated function names.
-/

namespace Commonware.TrustReport

open Lean Commonware.BundleGuard

/-- The items, as `depCode` names them, that a listed theorem or the differential harness may
still reach, each with what removes it. The list only shrinks. -/
def pendingDepCode : Array (String × String) := #[]

/-- A type former: a declaration whose type ends in a sort. -/
def isTypeFormer (t : Expr) : Bool := t.getForallBody.isSort

/-- The code of another crate that a generated declaration stands for without a model, with the
declaration that holds it: an opaque function, or the tags of `Opaque.pick` in the stub instance
of an impl. `tags` gives the tags that count. -/
def depItems (env : Environment) (c : Name) (ci : ConstantInfo) (tags : Array String) :
    Array String := Id.run do
  unless layerOf (moduleOf env c) == .generated do return #[]
  let u := privateToUserName c
  let mut out := #[]
  if roleOf env c ci == .bodiless && c != pickName &&
      !u.getRoot.toString.startsWith "commonware_" && !isTypeFormer ci.type then
    out := out.push (rustPath u)
  if (refs ci false).contains pickName && !(holderCrate c).startsWith "commonware_" then
    out := out ++ tags.map fun t => s!"\"{t}\""
  return out

/-- The items of `depItems` that a cone reaches: the opaque functions in it, and the tags that a
member of it reads (`reachedTags`). -/
def depCode (env : Environment) (cone : NameSet) : Array String := Id.run do
  let projs := projReads env cone
  let mut out := #[]
  for c in cone do
    let some ci := env.find? c | continue
    out := out ++ depItems env c ci (reachedTags env cone projs ci)
  return sortDedup out

/-- Every item that generated code holds, with the declaration that holds it and the generated
functions that name that declaration, in the order of the items. -/
def depCodeIndex (env : Environment) : Array (String × Name × Array Name) := Id.run do
  let mut holders : Array (String × Name) := #[]
  let mut users : Std.HashMap Name (Array Name) := {}
  for (c, ci) in env.constants.toList do
    unless layerOf (moduleOf env c) == .generated do continue
    for item in depItems env c ci (tagsOf ci) do holders := holders.push (item, c)
    if roleOf env c ci == .function then
      for d in refs ci false do users := users.insert d ((users.getD d #[]).push c)
  let sorted := holders.qsort fun a b => a.1 < b.1
  return sorted.map fun (item, h) =>
    (item, h, ((users.getD h #[]).qsort (·.toString < ·.toString)))

/-- The items that a generated function names through the declaration that holds them and that
`pendingDepCode` does not name, each with those functions: each is an error of `#headlines`. -/
def unpendingNamed (env : Environment) : Array (String × Array Name) :=
  ((depCodeIndex env).filter fun (item, _, us) =>
    !us.isEmpty && !pendingDepCode.any (·.1 == item)).map fun (item, _, us) => (item, us)

/-- The lines of the section of TRUST.md about the code of dependencies without a model: each
item that a generated function names, what holds it, those functions, the listed theorems whose
statement reaches it, the modules of the differential harness whose code reaches it and, for a
pending item, what removes it, then the count of the stub instances that no generated function
names. `reached` gives the listed theorems by item, `diff` the modules by item. -/
def depCodeLines (env : Environment) (reached diff : Std.HashMap String (Array Name)) :
    Array String := Id.run do
  let (index, unnamed) := (depCodeIndex env).partition fun (_, _, us) => !us.isEmpty
  let mut out := #["", s!"## Code of dependencies without a model: {index.size}", "",
    "Each declaration that a generated function names in place of the code of another crate,",
    "which has no model (Commonware/Core/DepCode.lean): a proof cannot unfold it and a run of the",
    "model panics there. The extractor refuses such a call or use at its source location",
    "(stubgen.rs no_model), and the build fails on an item here that is not pending. With the",
    "generated functions that name it, the listed theorems whose statement reaches it, the",
    "modules of the differential harness whose code reaches it, and what removes a pending one.",
    "", "```text"]
  for (item, holder, us) in index do
    out := out.push item
    out := out.push s!"  held by    {rustPath (privateToUserName holder)}"
    out := out ++ wrapWords 2 ("reached by " ++ (if us.isEmpty then "no generated function"
      else ", ".intercalate (us.map (rustPath ∘ privateToUserName)).toList))
    let ts := reached.getD item #[]
    out := out ++ wrapWords 2 ("statements " ++ (if ts.isEmpty then "none"
      else ", ".intercalate (ts.map toString).toList))
    let ms := diff.getD item #[]
    out := out ++ wrapWords 2 ("differential " ++ (if ms.isEmpty then "none"
      else ", ".intercalate (ms.map toString).toList))
    if let some (_, plan) := pendingDepCode.find? (·.1 == item) then
      out := out ++ wrapWords 2 ("pending    " ++ plan)
  if index.isEmpty then out := out.push "none"
  let holders := sortDedup (unnamed.map fun (_, h, _) => rustPath (privateToUserName h))
  return out ++ #["```", "",
    "Stub instances of impls of other crates that leave a method uninterpreted and that no",
    s!"generated function names: {holders.size} ({unnamed.size} methods). The extractor refuses",
    "every use of such an impl (overlap.rs resolve)."]

/-- The modules of the differential harness (`Commonware.Differential`), whose code runs generated
code on the cases of verification/differential. -/
def diffModules (env : Environment) : Array Name :=
  env.header.moduleNames.filter (`Commonware.Differential).isPrefixOf

/-- For each module of the differential harness, the items of `depItems` that its code reaches:
the cone of its declarations through the definitions of the library, as a run of a case goes. -/
def diffDepCode (env : Environment) : Array (Name × Array String) := Id.run do
  let mods := diffModules env
  let mut roots : Std.HashMap Name (Array Name) := {}
  for (c, _) in env.constants.toList do
    let m := moduleOf env c
    if mods.contains m then roots := roots.insert m ((roots.getD m #[]).push c)
  let opens := fun c => (`Commonware).isPrefixOf (moduleOf env c)
  return mods.map fun m => (m, depCode env (closure env false opens (roots.getD m #[])))

/-- The modules of the harness by item, from `diffDepCode`. -/
def diffReached (dep : Array (Name × Array String)) : Std.HashMap String (Array Name) :=
  dep.foldl (init := {}) fun acc (m, items) =>
    items.foldl (init := acc) fun acc d => acc.insert d ((acc.getD d #[]).push m)

/-- The pending items that no generated declaration holds: each is an error of `#headlines`. -/
def stalePendingDepCode (env : Environment) : Array String :=
  let held := (depCodeIndex env).map (·.1)
  (pendingDepCode.map (·.1)).filter (!held.contains ·)

end Commonware.TrustReport
