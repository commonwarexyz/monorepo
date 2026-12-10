import Commonware.Core.Prelude
import Commonware.Core.Cells
import Commonware.Std.CoreTraits
import Commonware.Std.Format

/-!
# Hand models of `alloc`

`String`, the global allocator, `Box` and the entries of a `BTreeMap`. The formatting
machinery of `alloc` (`format!`) is in Std/Formatter.lean.
-/

/-- `String`. -/
abbrev alloc.string.String := _root_.String

/-- The global allocator. It carries no state. -/
structure alloc.alloc.Global where
  deriving DecidableEq, Repr, Inhabited

/-- A cell holds the global allocator as the unit value: it has one value. -/
instance : Commonware.Cell alloc.alloc.Global where
  enc _ := Commonware.Val.unit
  dec _ := some ⟨⟩
  dec_enc _ := rfl

/-- The `Display` text of a value with default options (Std/Format.lean). -/
@[irreducible] def Commonware.Std.display {T : Type} [Commonware.Std.Fmt.Display T] (x : T) :
    String :=
  Commonware.Std.Fmt.Display.text x

/--
`BTreeMap<K, V, A>`. Entries are kept as a list. Lookup is uninterpreted until the map
operations the proofs need are modelled.
-/
structure alloc.collections.btree.map.BTreeMap (K : Type) (V : Type) (A : Type) where
  entries : List (K × V)

instance {K V A : Type} : Inhabited (alloc.collections.btree.map.BTreeMap K V A) := ⟨⟨[]⟩⟩

/-- The value stored under a borrowed key. Uninterpreted. -/
opaque Commonware.Std.btreeGet {K V A Q : Type} :
    alloc.collections.btree.map.BTreeMap K V A → Q → Option V

/-- `Box::new`: "Allocates memory on the heap and then places `x` into it." A box is its
content. -/
def alloc.boxed.Box_Global.new {T : Type} (x : T) : M T :=
  pure x

/-- `Clone for String`: "Returns a duplicate of the value." A string is its text. -/
instance alloc.string.instCloneString : core.clone.Clone alloc.string.String := ⟨fun x => pure x⟩

/-- A `BTreeMap` drops its entries in key order, each key before its value. -/
instance _root_.instDestructBTreeMap {K : Type} {V : Type} {A : Type} [core.marker.Destruct K] [core.marker.Destruct V] :
    core.marker.Destruct (alloc.collections.btree.map.BTreeMap K V A) where
  drop_glue m := Commonware.Std.dropSlice m.entries

instance {K V A : Type} [core.marker.Destruct K] [core.marker.Destruct V]
    [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V] :
    Commonware.Std.QuietDrop (alloc.collections.btree.map.BTreeMap K V A) :=
  ⟨fun m => Commonware.Std.dropSlice_quiet m.entries⟩
