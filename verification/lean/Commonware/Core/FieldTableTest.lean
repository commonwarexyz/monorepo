import Commonware.Extracted.commonware_utils.Types

/-!
# Tests of the field table guard

The linter of Core/FieldTable.lean runs on this module as on every other one. Each test below
names a member of the generated structure `ResidentSlot`, which verification/fields.toml does
not list, and `#guard_msgs` fails the build unless the linter refuses it with the message
shown. The tests after them name members of `Indexed`, which the table lists, and pass. The
last test tags `ResidentSlot` from this module, which Lean refuses: only the module that
declares a structure can tag it. A test is an `example`, which adds no declaration.
-/

namespace Commonware.FieldTable.Test

open commonware_utils.cache commonware_utils.futures.try_join_all

-- A field read by dot notation.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : Usize := s.prev

-- A field read by its full name, inside a tactic block.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : Usize := by exact ResidentSlot.next s

-- An update.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) (n : Usize) : ResidentSlot := { s with next := n }

-- An anonymous constructor.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (a b c : Usize) : ResidentSlot := ⟨a, b, c⟩

-- A destructuring rcases, which the info tree records only as the term it assigns.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : True := by
  rcases s with ⟨a, b, c⟩
  trivial

-- obtain.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : True := by
  obtain ⟨a, b, c⟩ := s
  trivial

-- cases without alternatives.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : True := by
  cases s
  trivial

-- The constructor tactic.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (a : Usize) : ResidentSlot := by
  constructor
  all_goals exact a

-- A simp argument that the proof does not use.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
set_option linter.unusedSimpArgs false in
example (n : Nat) : n = n := by simp [ResidentSlot.prev]

-- An anonymous constructor pattern of intro.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example : ResidentSlot → True := by
  intro ⟨_, _, _⟩
  trivial

-- A pattern of fun.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example : ResidentSlot → Usize := fun ⟨a, _, _⟩ => a

-- A match on the constructor by its short name.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : Usize :=
  match s with
  | .mk a _ _ => a

-- The casesOn of the structure, applied by hand.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : Usize := ResidentSlot.casesOn s fun a _ _ => a

-- induction without alternatives.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : True := by
  induction s
  trivial

-- A let pattern.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (s : ResidentSlot) : Usize :=
  let ⟨a, _, _⟩ := s
  a

-- Structure instance notation that builds a value by field names.
/--
error: commonware_utils.cache.ResidentSlot is a generated structure that
verification/fields.toml does not list: naming its fields, its constructor or a recursor ties
the proof to the Rust names and order of the fields. Add its section to the table
-/
#guard_msgs (whitespace := lax) in
example (a b c : Usize) : ResidentSlot :=
    { prev := a, next := b, location_and_admission := c }

-- Naming the type alone names no member and passes.
#guard_msgs in
example (s : ResidentSlot) : ResidentSlot := s

-- The members of a listed structure pass: a field, an update, a constructor, a destructuring.
#guard_msgs in
example {F : Type} (s : Indexed F) (i : Usize) : Indexed F × Usize × Indexed F :=
  ({ s with index := i }, s.index, ⟨s.future, i⟩)

#guard_msgs in
example {F : Type} (s : Indexed F) : True := by
  obtain ⟨f, i⟩ := s
  trivial

-- Only the module that declares a structure can tag it.
/--
error: Cannot add attribute `[fields_table]` to declaration `ResidentSlot` because it is in an
imported module
-/
#guard_msgs (whitespace := lax) in
attribute [fields_table] ResidentSlot

end Commonware.FieldTable.Test
