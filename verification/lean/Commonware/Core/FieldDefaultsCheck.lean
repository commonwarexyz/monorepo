import Commonware.Core.TrustReport
import Commonware.Std.Bytes
import Commonware.Std.CoreTraits

/-!
# Field defaults are written code

Lean records the default value of a field of a structure or class as a declaration without a
source range, named after the field: `S.f._default` for a default that `S` declares and
`S.f._inherited_default` for one that `S` takes from a parent
(`Lean.getEffectiveDefaultFnForField?`). Its value is code that a structure declaration wrote,
such as a trait method with a default body. So the bundle guard and the trust report treat it
as a written declaration of the module that declares the structure
(`BundleGuard.isFieldDefault`).

The check below runs over every declaration this module sees. It fails the build when a field
default is treated as derived or as an auxiliary declaration, when a default that Lean records
for a field of a structure is not recognized as one, when one of the four trait defaults of
Std/Bytes.lean and Std/CoreTraits.lean is not a function of its module, and when the defaults
of the structures below are not recognized.
-/

namespace Commonware.FieldDefaultsCheck

/-- A structure with a field default. -/
structure Base where
  g : Nat → Nat := fun x => x + 1

/-- A structure that overrides the default of a parent field: `Over.g._default`. -/
structure Over extends Base where
  g := fun x => x + 99

/-- A structure that inherits the default of a parent field: `Inherit.g._inherited_default`. -/
structure Inherit extends Base where
  extra : Nat := 0

end Commonware.FieldDefaultsCheck

open Lean Elab Command Commonware in
run_cmd do
  let env ← getEnv
  let mut hidden : Array Name := #[]
  let mut found : Nat := 0
  let mut unrecognized : Array Name := #[]
  for (c, ci) in env.constants.map₁.toList ++ env.constants.map₂.toList do
    if BundleGuard.isFieldDefault env c then
      found := found + 1
      if BundleGuard.derived env c || TrustReport.roleOf env c ci == .aux then
        hidden := hidden.push c
    if let .inductInfo _ := ci then
      if isStructure env c then
        for f in getStructureFieldsFlattened env c (includeSubobjectFields := false) do
          if let some d := getEffectiveDefaultFnForField? env c f then
            unless BundleGuard.isFieldDefault env d do unrecognized := unrecognized.push d
  unless hidden.isEmpty do
    throwError "field defaults hidden as derived ({hidden.size}): {hidden}"
  unless unrecognized.isEmpty do
    throwError "field defaults Lean records that isFieldDefault misses \
      ({unrecognized.size}): {unrecognized}"
  let written : List (Name × Name) :=
    [(`bytes.buf.buf_impl.Buf.try_copy_to_slice._default, `Commonware.Std.Bytes),
     (`bytes.buf.buf_impl.Buf.copy_to_slice._default, `Commonware.Std.Bytes),
     (`bytes.buf.buf_impl.Buf.copy_to_bytes._default, `Commonware.Std.Bytes),
     (`core.cmp.PartialEq.ne._default, `Commonware.Std.CoreTraits)]
  for (c, m) in written do
    match env.find? c with
    | some ci =>
      unless TrustReport.roleOf env c ci == .function && BundleGuard.moduleOf env c == m do
        throwError "{c} is not a function of {m}"
    | none => throwError "{c} is missing"
  let tests : List Name :=
    [`Commonware.FieldDefaultsCheck.Base.g._default,
     `Commonware.FieldDefaultsCheck.Over.g._default,
     `Commonware.FieldDefaultsCheck.Inherit.g._inherited_default,
     `Commonware.FieldDefaultsCheck.Inherit.extra._default]
  for c in tests do
    unless (env.find? c).isSome && BundleGuard.isFieldDefault env c &&
        !BundleGuard.derived env c do
      throwError "{c} is not recognized as a written field default"
  logInfo m!"field defaults: {found}, hidden: 0"
