import Commonware.Std.CoreData
import Commonware.Std.Lends
import Commonware.Std.Formatter

/-!
# Hand model of the state of hashbrown's `HashTable`

`hashbrown::HashTable<T, A>` (hashbrown-0.17.1 src/table.rs) is "a low-level hash table with
explicit hashing": the caller hands every operation the hash of the element. It wraps a
`RawTable<T, A>` (src/raw.rs), an array of buckets with one control byte each
(src/control/tag.rs). The model is that array, in index order:

```text
 Rust (RawTableInner)              model
 bucket_mask + 1 buckets           buckets.size
 ctrl[i] = EMPTY                   buckets[i] = .empty
 ctrl[i] = DELETED (a tombstone)   buckets[i] = .deleted
 ctrl[i] = top 7 bits of hash h,   buckets[i] = .full tag x
   element x in bucket i
 growth_left                       growthLeft
 items                             the number of full buckets
 alloc : A                         nothing (see below)
```

Index order is also the order of the table's iterators and of its drop (`RawIter`,
`drop_elements`), and with the hashes it decides which elements an operation compares.

The allocator is not part of the model. Built here without the `nightly` and `allocator-api2`
features, hashbrown keeps its `Allocator` trait private (src/alloc.rs), so `A` is its `Global`,
a unit struct, for every caller.

No function of the table has a model: each one stays an uninterpreted declaration of the
extracted crate that calls it, a function of this state.
-/

namespace Commonware.Std.HashTable

/-- One bucket of a hashbrown table: empty, a tombstone, or full with the top seven bits of the
hash of its element and the element. -/
inductive Bucket (T : Type) where
  | empty
  | deleted
  | full (tag : U8) (value : T)

/-- The elements of the full buckets, in index order. -/
def Bucket.values {T : Type} : List (Bucket T) → List T
  | [] => []
  | .full _ x :: rest => x :: values rest
  | _ :: rest => values rest

/-- A cell holds a bucket as its constructor and its fields. -/
instance instCellBucket {T : Type} [Commonware.Cell T] : Commonware.Cell (Bucket T) where
  enc
    | .empty => Commonware.Val.ctor 0 []
    | .deleted => Commonware.Val.ctor 1 []
    | .full tag x => Commonware.Val.ctor 2 [Commonware.Cell.enc tag, Commonware.Cell.enc x]
  dec v :=
    match Commonware.Val.unctor v with
    | some (0, []) => some .empty
    | some (1, []) => some .deleted
    | some (2, [a, b]) => do
      let tag ← Commonware.Cell.dec a
      let x ← Commonware.Cell.dec b
      pure (.full tag x)
    | _ => none
  dec_enc := by cell_dec_enc

end Commonware.Std.HashTable

/-- `hashbrown::alloc::inner::Global`: the unit struct that allocates through the global
allocator of std (src/alloc.rs). -/
structure hashbrown.alloc.inner.Global where
  deriving DecidableEq, Repr

/-- `Global` holds nothing: its drop does nothing. -/
instance hashbrown.alloc.inner.Global.instDestruct :
    core.marker.Destruct hashbrown.alloc.inner.Global where
  drop_glue _ := pure ()

instance : @Commonware.Std.QuietDrop hashbrown.alloc.inner.Global
    hashbrown.alloc.inner.Global.instDestruct := ⟨fun _ => rfl⟩

/-- A cell holds `Global` as unit. -/
instance instCellHashbrownGlobal : Commonware.Cell hashbrown.alloc.inner.Global where
  enc _ := .unit
  dec _ := some ⟨⟩
  dec_enc _ := rfl

/-- `hashbrown::HashTable<T, A>`: its buckets in index order, and the number of empty buckets it
may still fill before it grows. -/
structure hashbrown.table.HashTable (T : Type) (A : Type) where
  buckets : Array (Commonware.Std.HashTable.Bucket T)
  growthLeft : Usize

/-- Dropping a table drops the element of each full bucket in index order (`drop_elements`),
then frees the buckets. -/
instance _root_.instDestructHashTable {T A : Type} [core.marker.Destruct T] :
    core.marker.Destruct (hashbrown.table.HashTable T A) where
  drop_glue t := Commonware.Std.dropAll (Commonware.Std.HashTable.Bucket.values t.buckets.toList)

instance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :
    Commonware.Std.QuietDrop (hashbrown.table.HashTable T A) :=
  ⟨fun _ => Commonware.Std.dropAll_quiet _⟩

/-- A cell holds a table as its buckets and its growth budget. -/
instance instCellHashTable {T A : Type} [Commonware.Cell T] :
    Commonware.Cell (hashbrown.table.HashTable T A) where
  enc t := Commonware.Cell.enc (t.buckets, t.growthLeft)
  dec v := (Commonware.Cell.dec (T := Array (Commonware.Std.HashTable.Bucket T) × Usize) v).map
    fun p => ⟨p.1, p.2⟩
  dec_enc t := by cases t; simp

/-- `hashbrown::hash_table::OccupiedEntry<'a, T, A>` (src/table.rs): the table it borrows and the
index of a full bucket. -/
structure hashbrown.table.OccupiedEntry (T : Type) (A : Type) where
  table : hashbrown.table.HashTable T A
  index : Usize

/-- `hashbrown::hash_table::VacantEntry<'a, T, A>` (src/table.rs): the table it borrows, the index
of a free bucket and the tag an insert stores there. -/
structure hashbrown.table.VacantEntry (T : Type) (A : Type) where
  table : hashbrown.table.HashTable T A
  index : Usize
  tag : U8

/-- `hashbrown::hash_table::AbsentEntry<'a, T, A>` (src/table.rs): the table it borrows. -/
structure hashbrown.table.AbsentEntry (T : Type) (A : Type) where
  table : hashbrown.table.HashTable T A

/-- An entry holds no change of its own: dropped now, it leaves the table as it holds it. -/
instance instLendsOccupiedEntry {T A : Type} : Commonware.Std.Lends
    (hashbrown.table.OccupiedEntry T A) (hashbrown.table.HashTable T A) := ⟨fun e => pure e.table⟩

instance instLendsVacantEntry {T A : Type} : Commonware.Std.Lends
    (hashbrown.table.VacantEntry T A) (hashbrown.table.HashTable T A) := ⟨fun e => pure e.table⟩

instance instLendsAbsentEntry {T A : Type} : Commonware.Std.Lends
    (hashbrown.table.AbsentEntry T A) (hashbrown.table.HashTable T A) := ⟨fun e => pure e.table⟩

/-- An entry drops nothing: the table it borrows is not its to drop. -/
instance _root_.instDestructOccupiedEntry {T A : Type} :
    core.marker.Destruct (hashbrown.table.OccupiedEntry T A) := ⟨fun _ => pure ()⟩

instance _root_.instDestructVacantEntry {T A : Type} :
    core.marker.Destruct (hashbrown.table.VacantEntry T A) := ⟨fun _ => pure ()⟩

instance _root_.instDestructAbsentEntry {T A : Type} :
    core.marker.Destruct (hashbrown.table.AbsentEntry T A) := ⟨fun _ => pure ()⟩

/-- `impl<T: Debug, A: Allocator> Debug for AbsentEntry<'_, T, A>` (src/table.rs 2511-2515):
`f.write_str("AbsentEntry")`. It reads neither the table nor its elements. -/
instance core.fmt.instDebugAbsentEntry {T A : Type} :
    core.fmt.Debug (hashbrown.table.AbsentEntry T A) :=
  ⟨fun _ f => f.write_str "AbsentEntry"⟩
