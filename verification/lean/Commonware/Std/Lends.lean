import Commonware.Core.Prelude

/-!
# What a handle leaves in the place it borrows

A handle is a value that keeps a mutable borrow of a place without a visible reference: a
map entry, an extracting iterator, an adapter around one (DESIGN.md 4.4). Its Lean value
holds the state of what it borrows. Extracted code reads the place back from the handle when
the handle is made and after every write to the handle variable.

```text
 Rust                                  Lean
 let it = m.extract_if(.., p);         let it ← BTreeMap.extract_if m .. p
                                       let m ← Lends.lends it
 it.next();                            let (x, it) ← Iterator.next it
                                       let m ← Lends.lends it
```

The contract of `lends h` is the borrowed place as it would be if `h` were dropped now.
The handle type fixes the type of the place, so a model that gives back the wrong
collection does not elaborate. The extractor rejects a handle type without an instance.

A handle type that does not fix the type of its place has no instance, since the place type
is an output of the class. std's `hash_map::OccupiedEntry<'a, K, V, A>` borrows a
`HashMap<K, V, S, A>` and does not name its hasher `S`. Its model defines instead a function
`H.lends` with the same contract, generic in what the handle type does not fix, and the
extractor states the type of the place at each read-back:

```text
 let m <- (std.collections.hash.map.OccupiedEntry.lends e : M (HashMap K V S A))
```
-/

/-- What a handle of type `H` leaves in the place of type `S` that it borrows. -/
class Commonware.Std.Lends (H : Type) (S : outParam Type) where
  lends : H → M S

/-- A `Result` of two handles on the same place holds one of them and lends what it lends
(`HashTable::find_entry` returns an occupied or an absent entry of the table it borrows). -/
instance Commonware.Std.instLendsResult {H₁ H₂ S : Type} [Commonware.Std.Lends H₁ S]
    [Commonware.Std.Lends H₂ S] : Commonware.Std.Lends (core.result.Result H₁ H₂) S where
  lends
    | .Ok h => Commonware.Std.Lends.lends h
    | .Err h => Commonware.Std.Lends.lends h
