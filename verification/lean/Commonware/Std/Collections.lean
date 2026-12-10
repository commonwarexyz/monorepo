import Commonware.Std.Iter
import Commonware.Std.CoreOps

/-!
# Hand models of `BTreeMap` and `Vec`

A `BTreeMap` is its list of entries in key order (`Alloc.lean`). Every operation below keeps
that list strictly ascending when it starts so (`CollectionsLaws.lean`), and on such a list
a linear search finds exactly the entry the tree search of `alloc` finds. A `Vec` is its
contents (`WriteBack.lean`).

```text
 BTreeMap  entries [(k0, v0), ..., (km, vm)]   k0 < ... < km under Lean Ord K
 Keys      the keys not yet yielded            next = front, next_back = back
 Entry     the map and the key, until VacantEntry::insert writes the map back
```

Keys are compared with the Lean `Ord` of the key type, the convention of `ordOf` in
`CoreInst.lean`. The extractor refuses a call at a key type whose `Ord` is not std's
(integers, `bool`, `char`, strings), where the Lean `Ord` and Rust's could differ or Rust's
could run code of its own (extractor/src/exact.rs, evidence).
-/

namespace Commonware.Std.Collections

/-- `K: Borrow<Q>` as map lookups use it. Rust: "`Eq`, `Ord` and `Hash` must be equivalent
for borrowed and owned values". Only the identity borrow is modelled. -/
class Borrows (K : Type) (Q : Type) where
  view : K → Q

/-- `impl<T> Borrow<T> for T`. -/
instance {K : Type} : Borrows K K := ⟨id⟩

variable {K V Q : Type}

/-- Whether the stored key `k` matches the looked up key `q`: `q.cmp(k.borrow()) == Equal`. -/
def hits [Ord Q] [Borrows K Q] (q : Q) (k : K) : Bool :=
  compare q (Borrows.view k) == .eq

/-- The value stored under `q`. -/
def lookup [Ord Q] [Borrows K Q] (q : Q) (l : List (K × V)) : Option V :=
  (l.find? (fun e => hits q e.1)).map Prod.snd

/-- Insert in key order. An equal key keeps its stored key and gets the new value. -/
def insertEntry [Ord K] (k : K) (v : V) : List (K × V) → Option V × List (K × V)
  | [] => (none, [(k, v)])
  | (k', v') :: t =>
    match compare k k' with
    | .lt => (none, (k, v) :: (k', v') :: t)
    | .eq => (some v', (k', v) :: t)
    | .gt => let r := insertEntry k v t; (r.1, (k', v') :: r.2)

/-- Remove the entry stored under `q` and return its value. -/
def removeEntry [Ord Q] [Borrows K Q] (q : Q) : List (K × V) → Option V × List (K × V)
  | [] => (none, [])
  | (k', v') :: t =>
    if hits q k' then (some v', t)
    else let r := removeEntry q t; (r.1, (k', v') :: r.2)

/-- Keep the elements the predicate accepts, calling it once per element in order. An element
it rejects is dropped before the next call. -/
def retainList {T : Type} [core.marker.Destruct T] (f : T → M Bool) : List T → M (List T)
  | [] => pure []
  | x :: t => do
    let keep ← f x
    if keep then
      let rest ← retainList f t
      pure (x :: rest)
    else
      core.mem.drop_glue x
      retainList f t

/-- The elements the predicate accepts, when the destructor of the others does nothing. -/
theorem retainList_eq {T : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T]
    (f : T → M Bool) (l : List T) :
    retainList f l = (match l with
      | [] => pure []
      | x :: t => do
        let keep ← f x
        let rest ← retainList f t
        pure (if keep then x :: rest else rest)) := by
  cases l with
  | nil => rfl
  | cons x t =>
    simp only [retainList]
    congr 1
    funext keep
    cases keep <;> simp

end Commonware.Std.Collections

open Commonware.Std.Collections

/-! ## `BTreeMap` -/

/-- `BTreeMap::new`: "Makes a new, empty `BTreeMap`. Does not allocate anything on its own." -/
def alloc.collections.btree.map.BTreeMap_Global.new {K : Type} {V : Type} :
    M (alloc.collections.btree.map.BTreeMap K V alloc.alloc.Global) :=
  pure ⟨[]⟩

/-- `BTreeMap::insert`: "Inserts a key-value pair into the map. If the map did not have this
key present, `None` is returned. If the map did have this key present, the value is
updated, and the old value is returned. The key is not updated, though". The key that is
not stored is dropped before the value is replaced (`entry` drops it). -/
def alloc.collections.btree.map.BTreeMap.insert {K : Type} {V : Type} {A : Type} [Ord K]
    [core.marker.Destruct K]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : K) (value : V) :
    M (Option V × alloc.collections.btree.map.BTreeMap K V A) :=
  let r := insertEntry key value self.entries
  match r.1 with
  | some _ => do core.mem.drop_glue key; pure (r.1, ⟨r.2⟩)
  | none => pure (r.1, ⟨r.2⟩)

theorem alloc.collections.btree.map.BTreeMap.insert_eq_drop {K V A : Type} [Ord K]
    [core.marker.Destruct K] (self : alloc.collections.btree.map.BTreeMap K V A) (key : K)
    (value : V) :
    alloc.collections.btree.map.BTreeMap.insert self key value =
      (let r := insertEntry key value self.entries
      match r.1 with
      | some _ => do core.mem.drop_glue key; pure (r.1, ⟨r.2⟩)
      | none => pure (r.1, ⟨r.2⟩)) := rfl

theorem alloc.collections.btree.map.BTreeMap.insert_eq {K V A : Type} [Ord K]
    [core.marker.Destruct K] [Commonware.Std.QuietDrop K]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : K) (value : V) :
    alloc.collections.btree.map.BTreeMap.insert self key value =
      (let r := insertEntry key value self.entries
      pure (r.1, ⟨r.2⟩)) := by
  simp only [alloc.collections.btree.map.BTreeMap.insert]
  split <;> simp

/-- `BTreeMap::remove`: "Removes a key from the map, returning the value at the key if the
key was previously in the map." The stored key of the removed entry is dropped. -/
def alloc.collections.btree.map.BTreeMap.remove {K : Type} {V : Type} {A : Type} {Q : Type}
    [Ord Q] [Borrows K Q] [core.marker.Destruct K]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : Q) :
    M (Option V × alloc.collections.btree.map.BTreeMap K V A) :=
  let r := removeEntry key self.entries
  match self.entries.find? (fun e => hits key e.1) with
  | some e => do core.mem.drop_glue e.1; pure (r.1, ⟨r.2⟩)
  | none => pure (r.1, ⟨r.2⟩)

theorem alloc.collections.btree.map.BTreeMap.remove_eq_drop {K V A Q : Type} [Ord Q]
    [Borrows K Q] [core.marker.Destruct K] (self : alloc.collections.btree.map.BTreeMap K V A)
    (key : Q) :
    alloc.collections.btree.map.BTreeMap.remove self key =
      (let r := removeEntry key self.entries
      match self.entries.find? (fun e => hits key e.1) with
      | some e => do core.mem.drop_glue e.1; pure (r.1, ⟨r.2⟩)
      | none => pure (r.1, ⟨r.2⟩)) := rfl

theorem alloc.collections.btree.map.BTreeMap.remove_eq {K V A Q : Type} [Ord Q] [Borrows K Q]
    [core.marker.Destruct K] [Commonware.Std.QuietDrop K]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : Q) :
    alloc.collections.btree.map.BTreeMap.remove self key =
      (let r := removeEntry key self.entries
      pure (r.1, ⟨r.2⟩)) := by
  simp only [alloc.collections.btree.map.BTreeMap.remove]
  split <;> simp

/-- `BTreeMap::len`: "Returns the number of elements in the map." A real map holds fewer
than 2^64 entries, the same bound `core.slice.raw_len` relies on. -/
def alloc.collections.btree.map.BTreeMap.len {K : Type} {V : Type} {A : Type}
    (self : alloc.collections.btree.map.BTreeMap K V A) : M Usize :=
  pure ⟨self.entries.length.toUInt64⟩

/-- `BTreeMap::last_key_value`: "Returns the last key-value pair in the map. The key in this
pair is the maximum key in the map." -/
def alloc.collections.btree.map.BTreeMap.last_key_value {K : Type} {V : Type} {A : Type}
    (self : alloc.collections.btree.map.BTreeMap K V A) : M (Option (K × V)) :=
  pure self.entries.getLast?

/-- `btree_map::Keys`: "An iterator over the keys of a `BTreeMap`." The keys not yet yielded
from either end. -/
structure alloc.collections.btree.map.Keys (K : Type) (V : Type) where
  rest : List K

/-- `BTreeMap::keys`: "Gets an iterator over the keys of the map, in sorted order." -/
def alloc.collections.btree.map.BTreeMap.keys {K : Type} {V : Type} {A : Type}
    (self : alloc.collections.btree.map.BTreeMap K V A) : M (alloc.collections.btree.map.Keys K V) :=
  pure ⟨self.entries.map Prod.fst⟩

/-- `Keys::next`: the smallest key not yet yielded. -/
instance _root_.instIteratorKeys {K : Type} {V : Type} : core.iter.traits.iterator.Iterator (alloc.collections.btree.map.Keys K V) where
  Item := K
  next ks _ := pure (ks.rest.head?, ⟨ks.rest.tail⟩)
  size_hint ks := Commonware.Std.Iter.exactHint ks.rest.length

/-- `Keys::next_back`: the largest key not yet yielded. -/
instance _root_.instDoubleEndedIteratorKeys {K : Type} {V : Type} : core.iter.traits.double_ended.DoubleEndedIterator (alloc.collections.btree.map.Keys K V) where
  next_back ks _ := pure (ks.rest.getLast?, ⟨ks.rest.dropLast⟩)

/-- `btree_map::IntoIter`: "An owning iterator over the entries of a `BTreeMap`, sorted by
key." The entries not yet yielded. -/
structure alloc.collections.btree.map.IntoIter (K : Type) (V : Type) (A : Type) where
  rest : List (K × V)

/-- The drop of a `btree_map::IntoIter` drops the entries not yet yielded in key order, each
key before its value (`Drop for IntoIter`, `drop_key_val`). -/
instance instDestructBTreeIntoIter {K V A : Type} [core.marker.Destruct K]
    [core.marker.Destruct V] :
    core.marker.Destruct (alloc.collections.btree.map.IntoIter K V A) where
  drop_glue it := Commonware.Std.dropSlice it.rest

/-- `impl IntoIterator for BTreeMap`: the entries in key order. -/
instance alloc.collections.btree.map.instIntoIteratorBTreeMap {K : Type} {V : Type} {A : Type} : core.iter.traits.collect.IntoIterator (alloc.collections.btree.map.BTreeMap K V A) where
  Item := (K × V)
  IntoIter := (alloc.collections.btree.map.IntoIter K V A)
  into_iter m := pure ⟨m.entries⟩

/-- `btree_map::IntoIter::next`: the entry with the smallest key not yet yielded. -/
instance _root_.instIteratorIntoIter {K : Type} {V : Type} {A : Type} : core.iter.traits.iterator.Iterator (alloc.collections.btree.map.IntoIter K V A) where
  Item := (K × V)
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.rest.length

/-! ## Entries -/

/-- `btree_map::VacantEntry`: "A view into a vacant entry in a `BTreeMap`." The borrowed map
and the key, which the map does not hold. -/
structure alloc.collections.btree.map.entry.VacantEntry (K : Type) (V : Type) (A : Type) where
  map : alloc.collections.btree.map.BTreeMap K V A
  key : K

/-- `btree_map::OccupiedEntry`: "A view into an occupied entry in a `BTreeMap`." The borrowed
map and the key as the map stores it. -/
structure alloc.collections.btree.map.entry.OccupiedEntry (K : Type) (V : Type) (A : Type) where
  map : alloc.collections.btree.map.BTreeMap K V A
  key : K

/-- `btree_map::Entry`: "A view into a single entry in a map, which may either be vacant or
occupied." -/
inductive alloc.collections.btree.map.entry.Entry (K : Type) (V : Type) (A : Type) where
  | Vacant (_0 : (alloc.collections.btree.map.entry.VacantEntry K V A))
  | Occupied (_0 : (alloc.collections.btree.map.entry.OccupiedEntry K V A))

/-- `BTreeMap::entry`: "Gets the given key's corresponding entry in the map for in-place
manipulation." Making the entry does not change the map. An occupied entry keeps the stored
key, and the given one is dropped. -/
def alloc.collections.btree.map.BTreeMap.entry {K : Type} {V : Type} {A : Type} [Ord K]
    [core.marker.Destruct K]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : K) :
    M (alloc.collections.btree.map.entry.Entry K V A) :=
  match self.entries.find? (fun e => hits key e.1) with
  | some e => do core.mem.drop_glue key; pure (.Occupied ⟨self, e.1⟩)
  | none => pure (.Vacant ⟨self, key⟩)

theorem alloc.collections.btree.map.BTreeMap.entry_eq_drop {K V A : Type} [Ord K]
    [core.marker.Destruct K] (self : alloc.collections.btree.map.BTreeMap K V A) (key : K) :
    alloc.collections.btree.map.BTreeMap.entry self key =
      (match self.entries.find? (fun e => hits key e.1) with
      | some e => do core.mem.drop_glue key; pure (.Occupied ⟨self, e.1⟩)
      | none => pure (.Vacant ⟨self, key⟩)) := rfl

theorem alloc.collections.btree.map.BTreeMap.entry_eq {K V A : Type} [Ord K]
    [core.marker.Destruct K] [Commonware.Std.QuietDrop K]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : K) :
    alloc.collections.btree.map.BTreeMap.entry self key =
      pure (match self.entries.find? (fun e => hits key e.1) with
        | some e => .Occupied ⟨self, e.1⟩
        | none => .Vacant ⟨self, key⟩) := by
  simp only [alloc.collections.btree.map.BTreeMap.entry]
  split <;> simp

/-- `VacantEntry::insert`: "Sets the value of the entry with the `VacantEntry`'s key, and
returns a mutable reference to it." The reference is the value and a write-back that
stores a new value under the key in the borrowed map (DESIGN.md 4.4). -/
def alloc.collections.btree.map.entry.VacantEntry.insert {K : Type} {V : Type} {A : Type} [Ord K]
    (self : alloc.collections.btree.map.entry.VacantEntry K V A) (value : V) :
    M (V × (V → M (alloc.collections.btree.map.BTreeMap K V A))) :=
  pure (value, fun v => pure ⟨(insertEntry self.key v self.map.entries).2⟩)

/-- The map an entry borrows. -/
def Commonware.Std.Collections.entryMap {K V A : Type}
    (e : alloc.collections.btree.map.entry.Entry K V A) :
    alloc.collections.btree.map.BTreeMap K V A :=
  match e with
  | .Vacant v => v.map
  | .Occupied o => o.map

/-- An entry leaves the map as it was: making it changes nothing, and dropping it neither
inserts nor removes. `VacantEntry::insert` writes through its own write-back. -/
instance {K V A : Type} : Commonware.Std.Lends (alloc.collections.btree.map.entry.Entry K V A)
    (alloc.collections.btree.map.BTreeMap K V A) where
  lends e := pure (entryMap e)

instance {K V A : Type} :
    Commonware.Std.Lends (alloc.collections.btree.map.entry.VacantEntry K V A)
    (alloc.collections.btree.map.BTreeMap K V A) where
  lends e := pure e.map

instance {K V A : Type} :
    Commonware.Std.Lends (alloc.collections.btree.map.entry.OccupiedEntry K V A)
    (alloc.collections.btree.map.BTreeMap K V A) where
  lends e := pure e.map

theorem alloc.collections.btree.map.entry.Entry.lends_eq {K V A : Type}
    (e : alloc.collections.btree.map.entry.Entry K V A) :
    Commonware.Std.Lends.lends e = pure (entryMap e) := rfl

/-! ## `extract_if` -/

namespace Commonware.Std.Collections

/-- Whether a key lies below the start bound of a range. -/
def belowStart {K : Type} [Ord K] (lo : core.ops.range.Bound K) (k : K) : Bool :=
  match lo with
  | .Included s => compare k s == .lt
  | .Excluded s => compare k s != .gt
  | .Unbounded => false

/-- Whether a key lies within the end bound of a range. -/
def withinEnd {K : Type} [Ord K] (hi : core.ops.range.Bound K) (k : K) : Bool :=
  match hi with
  | .Included e => compare k e != .gt
  | .Excluded e => compare k e == .lt
  | .Unbounded => true

/-- One call of `ExtractIf::next` over the entries before the cursor (`done`) and from it.
Each visited entry inside the range goes to the predicate, which returns its verdict and the
new value. The first entry it takes is the item. An entry past the end of the range ends the
iteration and every entry from it on stays. The predicate runs under `lent`, the drops of the
caller of `next`, on the split at the entry it gets. A predicate that changes the value it
borrows and then panics leaves the changed value in the map, which the model does not have: the
drops see the value from before the predicate. -/
def extractNext {K V R : Type} [Ord K] [core.ops.range.RangeBounds R K] (range : R)
    (pred : K → V → M (Bool × V)) (lent : List (List (K × V) × List (K × V) → M Unit)) :
    List (K × V) → List (K × V) → M (Option (K × V) × List (K × V) × List (K × V))
  | done, [] => pure (none, done, [])
  | done, (k, v) :: t => do
    let hi ← core.ops.range.RangeBounds.end_bound range
    if withinEnd hi k then
      let (take, v) ← Commonware.Std.Iter.unwindingAt lent (done, (k, v) :: t) (pred k v)
      if take then pure (some (k, v), done, t)
      else extractNext range pred lent (done ++ [(k, v)]) t
    else pure (none, done ++ (k, v) :: t, [])

end Commonware.Std.Collections

/-- `btree_map::ExtractIf`: "An iterator produced by calling `extract_if` on BTreeMap." The
borrowed map split at the cursor: `done` holds the entries before it in key order (below the
range, or kept by the predicate with the value it left), `rest` the entries not visited
yet. `F` is the type of the closure, which in Lean is `pred`. -/
structure alloc.collections.btree.map.ExtractIf (K : Type) (V : Type) (R : Type) (F : Type)
    (A : Type) where
  done : List (K × V)
  rest : List (K × V)
  range : R
  pred : K → V → M (Bool × V)

/-- `BTreeMap::extract_if`: "Creates an iterator that visits elements (key-value pairs) in the
specified range in ascending key order and uses a closure to determine if an element should
be removed." Making it moves the cursor to the start of the range and changes nothing. -/
def alloc.collections.btree.map.BTreeMap.extract_if {K : Type} {V : Type} {A : Type} {R : Type}
    [Ord K] [core.ops.range.RangeBounds R K]
    (self : alloc.collections.btree.map.BTreeMap K V A) (range : R)
    (pred : K → V → M (Bool × V)) :
    M (alloc.collections.btree.map.ExtractIf K V R (K → V → M (Bool × V)) A) :=
  match self.entries with
  | [] => pure ⟨[], [], range, pred⟩
  | es => do
    let lo ← core.ops.range.RangeBounds.start_bound range
    let (below, rest) := es.span (fun e => belowStart lo e.1)
    pure ⟨below, rest, range, pred⟩

theorem alloc.collections.btree.map.BTreeMap.extract_if_eq {K V A R : Type} [Ord K]
    [core.ops.range.RangeBounds R K] (self : alloc.collections.btree.map.BTreeMap K V A)
    (range : R) (pred : K → V → M (Bool × V)) :
    alloc.collections.btree.map.BTreeMap.extract_if self range pred =
      (match self.entries with
      | [] => pure ⟨[], [], range, pred⟩
      | es => do
        let lo ← core.ops.range.RangeBounds.start_bound range
        let (below, rest) := es.span (fun e => belowStart lo e.1)
        pure ⟨below, rest, range, pred⟩) := rfl

/-- `ExtractIf::next`: "If the closure returns `true`, the element is removed from the map
and yielded. If the closure returns `false` ... the element remains in the map and will not
be yielded." -/
instance _root_.instIteratorExtractIfOfOrdOfRangeBounds {K V R F A : Type} [Ord K] [core.ops.range.RangeBounds R K] :
    core.iter.traits.iterator.Iterator (alloc.collections.btree.map.ExtractIf K V R F A) where
  Item := (K × V)
  next it lent := do
    let (x, done, rest) ← extractNext it.range it.pred
      (lent.map fun l s => l { it with done := s.1, rest := s.2 }) it.done it.rest
    pure (x, { it with done, rest })
  size_hint it := pure (0, some (Commonware.Std.Iter.usz (it.done.length + it.rest.length)))

theorem alloc.collections.btree.map.ExtractIf.next_eq {K V R F A : Type} [Ord K]
    [core.ops.range.RangeBounds R K] (it : alloc.collections.btree.map.ExtractIf K V R F A) :
    core.iter.traits.iterator.Iterator.next it = (do
      let (x, done, rest) ← extractNext it.range it.pred [] it.done it.rest
      pure (x, { it with done, rest })) := rfl

/-- "If the returned `ExtractIf` is not exhausted ... then the remaining elements will be
retained." Dropping it leaves every entry it did not yield. -/
instance {K V R F A : Type} : Commonware.Std.Lends (alloc.collections.btree.map.ExtractIf K V R F A)
    (alloc.collections.btree.map.BTreeMap K V A) where
  lends it := pure ⟨it.done ++ it.rest⟩

theorem alloc.collections.btree.map.ExtractIf.lends_eq {K V R F A : Type}
    (it : alloc.collections.btree.map.ExtractIf K V R F A) :
    Commonware.Std.Lends.lends it = pure (⟨it.done ++ it.rest⟩ :
      alloc.collections.btree.map.BTreeMap K V A) := rfl


/-! ## `Vec` -/

/-- `Vec::new`: "Constructs a new, empty `Vec<T>`. The vector will not allocate until
elements are pushed onto it." -/
def alloc.vec.Vec_Global.new {T : Type} : M (alloc.vec.Vec T alloc.alloc.Global) :=
  pure #[]

/-- `Default for Vec`: "Creates an empty `Vec<T>`." -/
instance alloc.vec.instDefaultVec {T : Type} : core.default.Default (alloc.vec.Vec T alloc.alloc.Global) :=
  ⟨alloc.vec.Vec_Global.new⟩

/-- `Vec::push`: "Appends an element to the back of a collection. Panics if the new capacity
exceeds `isize::MAX` bytes." The panic is modelled where the length would pass `usize::MAX`:
there a zero-sized `T`, whose capacity is `usize::MAX`, panics. Any other `T` panics only when
the doubled capacity passes `isize::MAX` bytes, so only from a vector of more than `2 ^ 62`
bytes, larger than the address space of any 64-bit target. A failed allocation aborts the
process in Rust and has no outcome here. Assumed: every allocation succeeds and stays below
`2 ^ 62` bytes. `push` owns `value` until it is written, so the panic drops it while it
unwinds (alloc/src/vec/mod.rs `push_mut`: `grow_one` runs before the write). -/
def alloc.vec.Vec.push {T : Type} {A : Type} [core.marker.Destruct T] (self : alloc.vec.Vec T A)
    (value : T) : M (Unit × alloc.vec.Vec T A) :=
  if self.size + 1 < 2 ^ 64 then pure ((), Array.push self value)
  else M.unwinding [core.mem.drop_glue value] M.panic

/-- `Vec::pop`: "Removes the last element from a vector and returns it, or `None` if it is
empty." -/
def alloc.vec.Vec.pop {T : Type} {A : Type} (self : alloc.vec.Vec T A) :
    M (Option T × alloc.vec.Vec T A) :=
  pure (Array.back? self, Array.pop self)

/-- `Vec::len`: "Returns the number of elements in the vector". -/
def alloc.vec.Vec.len {T : Type} {A : Type} (self : alloc.vec.Vec T A) : M Usize :=
  pure (core.slice.raw_len self)

/-- `Vec::is_empty`: "Returns `true` if the vector contains no elements." -/
def alloc.vec.Vec.is_empty {T : Type} {A : Type} (self : alloc.vec.Vec T A) : M Bool :=
  pure (self.size == 0)

/-- `Vec::clear`: "Clears the vector, removing all values." The values are dropped in order
(`ptr::drop_in_place` of the whole slice). -/
def alloc.vec.Vec.clear {T : Type} {A : Type} [core.marker.Destruct T] (self : alloc.vec.Vec T A) :
    M (Unit × alloc.vec.Vec T A) := do
  Commonware.Std.dropSlice self.toList
  pure ((), #[])

theorem alloc.vec.Vec.clear_eq_drop {T A : Type} [core.marker.Destruct T]
    (self : alloc.vec.Vec T A) :
    alloc.vec.Vec.clear self = (do Commonware.Std.dropSlice self.toList; pure ((), #[])) := rfl

theorem alloc.vec.Vec.clear_eq {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T]
    (self : alloc.vec.Vec T A) : alloc.vec.Vec.clear self = pure ((), #[]) := by
  simp [alloc.vec.Vec.clear]

/-- `Vec::truncate`: "Shortens the vector, keeping the first `len` elements and dropping the
rest." "If `len` is greater or equal to the vector's current length, this has no effect." The
dropped elements go in order. -/
def alloc.vec.Vec.truncate {T : Type} {A : Type} [core.marker.Destruct T]
    (self : alloc.vec.Vec T A) (len : Usize) : M (Unit × alloc.vec.Vec T A) := do
  Commonware.Std.dropSlice (self.toList.drop len.val.toNat)
  pure ((), self.take len.val.toNat)

theorem alloc.vec.Vec.truncate_eq {T A : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] (self : alloc.vec.Vec T A) (len : Usize) :
    alloc.vec.Vec.truncate self len = pure ((), self.take len.val.toNat) := by
  simp [alloc.vec.Vec.truncate]

/-- `Vec::as_slice`: "Extracts a slice containing the entire vector." -/
def alloc.vec.Vec.as_slice {T : Type} {A : Type} (self : alloc.vec.Vec T A) : M (Array T) :=
  pure self

/-- `Vec::retain`: "Retains only the elements specified by the predicate. In other words,
remove all elements `e` for which `f(&e)` returns `false`. This method operates in place,
visiting each element exactly once in the original order, and preserves the order of the
retained elements." A rejected element is dropped before the next call of `f`. -/
def alloc.vec.Vec.retain {T : Type} {A : Type} [core.marker.Destruct T]
    (self : alloc.vec.Vec T A) (f : T → M Bool) : M (Unit × alloc.vec.Vec T A) := do
  let kept ← retainList f self.toList
  pure ((), kept.toArray)

/-- `vec::IntoIter`: "An iterator that moves out of a vector." The elements not yet
yielded. -/
structure alloc.vec.into_iter.IntoIter (T : Type) (A : Type) where
  rest : List T

/-- `impl IntoIterator for Vec`: "Creates a consuming iterator, that is, one that moves each
value out of the vector (from start to end)." -/
instance alloc.vec.instIntoIteratorVec {T : Type} {A : Type} : core.iter.traits.collect.IntoIterator (alloc.vec.Vec T A) where
  Item := T
  IntoIter := (alloc.vec.into_iter.IntoIter T A)
  into_iter v := pure ⟨v.toList⟩

/-- "The remaining elements are dropped" when a `vec::IntoIter` is dropped, in order. -/
instance _root_.instDestructIntoIter {T A : Type} [core.marker.Destruct T] :
    core.marker.Destruct (alloc.vec.into_iter.IntoIter T A) where
  drop_glue it := Commonware.Std.dropSlice it.rest

instance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :
    Commonware.Std.QuietDrop (alloc.vec.into_iter.IntoIter T A) :=
  ⟨fun it => Commonware.Std.dropSlice_quiet it.rest⟩

/-- `vec::IntoIter::next`: the first element not yet yielded. -/
instance _root_.instIteratorIntoIter_1 {T : Type} {A : Type} : core.iter.traits.iterator.Iterator (alloc.vec.into_iter.IntoIter T A) where
  Item := T
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.rest.length

/-! ## Lookups -/

/-- Replace the value of the entry stored under `q`. -/
def Commonware.Std.Collections.setEntry {K V Q : Type} [Ord Q] [Commonware.Std.Collections.Borrows K Q]
    (q : Q) (v : V) : List (K × V) → List (K × V)
  | [] => []
  | (k', v') :: t =>
    if Commonware.Std.Collections.hits q k' then (k', v) :: t
    else (k', v') :: Commonware.Std.Collections.setEntry q v t

/-- `BTreeMap::get`: "Returns a reference to the value corresponding to the key." -/
def alloc.collections.btree.map.BTreeMap.get {K : Type} {V : Type} {A : Type} {Q : Type}
    [Ord Q] [Borrows K Q]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : Q) : M (Option V) :=
  pure (lookup key self.entries)

/-- `BTreeMap::get_mut`: "Returns a mutable reference to the value corresponding to the
key." The value, and a write-back that stores a new value under the key (DESIGN.md 4.4). -/
def alloc.collections.btree.map.BTreeMap.get_mut {K : Type} {V : Type} {A : Type} {Q : Type}
    [Ord Q] [Borrows K Q]
    (self : alloc.collections.btree.map.BTreeMap K V A) (key : Q) :
    M (Option V × (V → M (alloc.collections.btree.map.BTreeMap K V A))) :=
  pure (lookup key self.entries, fun v => pure ⟨setEntry key v self.entries⟩)
