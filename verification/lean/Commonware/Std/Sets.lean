import Commonware.Std.Collections
import Commonware.Std.FnState

/-!
# Hand models of `BTreeSet` and `HashMap`, and more of `BTreeMap`

```text
 BTreeSet  items [t0, ..., tm]                 t0 < ... < tm under Lean Ord T
 HashMap   entries [(k0, v0), ..., (km, vm)]   keys pairwise different, in insertion order
```

A `HashMap` finds a key with the Lean equality of the key type and never hashes. The
extractor refuses a key type whose `Eq` or `Hash` is neither std's nor derived over plain
data, and a hasher other than std's or ahash's `RandomState` (extractor/src/exact.rs,
evidence). Its order is not a Rust order, so no iterator over a `HashMap` is modelled. A shared reference is its referent, so
iterating `&map` is iterating a copy of the map.
-/

open Commonware.Std.Collections

/-! ## `BTreeMap` -/

/-- `BTreeMap::clear`: "Clears the map, removing all elements." The map is dropped: its
entries in key order, each key before its value. -/
def alloc.collections.btree.map.BTreeMap.clear {K : Type} {V : Type} {A : Type}
    [core.marker.Destruct K] [core.marker.Destruct V]
    (self : alloc.collections.btree.map.BTreeMap K V A) :
    M (Unit × alloc.collections.btree.map.BTreeMap K V A) := do
  Commonware.Std.dropSlice self.entries
  pure ((), ⟨[]⟩)

theorem alloc.collections.btree.map.BTreeMap.clear_eq {K V A : Type} [core.marker.Destruct K]
    [core.marker.Destruct V] [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V]
    (self : alloc.collections.btree.map.BTreeMap K V A) :
    alloc.collections.btree.map.BTreeMap.clear self = pure ((), ⟨[]⟩) := by
  simp [alloc.collections.btree.map.BTreeMap.clear]

namespace Commonware.Std.Collections

/-- Keep the entries the predicate accepts. It is called once per entry in order, and may
change the value it is given. A rejected entry is dropped, key then value, before the next
call. -/
def retainEntries {K V : Type} [core.marker.Destruct K] [core.marker.Destruct V]
    (f : K → V → M (Bool × V)) : List (K × V) → M (List (K × V))
  | [] => pure []
  | (k, v) :: t => do
    let (keep, v) ← f k v
    if keep then
      let rest ← retainEntries f t
      pure ((k, v) :: rest)
    else
      core.mem.drop_glue k
      core.mem.drop_glue v
      retainEntries f t

end Commonware.Std.Collections

/-- `BTreeMap::retain`: "Retains only the elements specified by the predicate. In other
words, remove all pairs `(k, v)` for which `f(&k, &mut v)` returns `false`. The elements
are visited in ascending key order." -/
def alloc.collections.btree.map.BTreeMap.retain {K : Type} {V : Type} {A : Type}
    [core.marker.Destruct K] [core.marker.Destruct V]
    (self : alloc.collections.btree.map.BTreeMap K V A) (f : K → V → M (Bool × V)) :
    M (Unit × alloc.collections.btree.map.BTreeMap K V A) := do
  pure ((), ⟨← Commonware.Std.Collections.retainEntries f self.entries⟩)

namespace Commonware.Std.Collections

/-- `retainEntries` with a callable that has state: the state threads through the calls in
entry order, and the callable comes back after the last one. A call that panics drops the
callable as it left it: the call gets that drop as its lent (Std/FnState.lean). -/
def retainEntriesSt {K V S : Type} [core.marker.Destruct K] [core.marker.Destruct V]
    (f : Commonware.Std.FnSt S (S → K → V → M (Bool × S × V))) :
    List (K × V) →
      M (List (K × V) × Commonware.Std.FnSt S (S → K → V → M (Bool × S × V)))
  | [] => pure ([], f)
  | (k, v) :: t => do
    let (keep, f, v) ← Commonware.Std.FnSt.run2' f k v (lent := [fun f => f.dropNow])
    if keep then
      let (rest, f) ← retainEntriesSt f t
      pure ((k, v) :: rest, f)
    else
      core.mem.drop_glue k
      core.mem.drop_glue v
      retainEntriesSt f t

end Commonware.Std.Collections

/-- `BTreeMap::retain` with a callable that has state (alloc btree/map.rs:
`self.extract_if(.., |k, v| !f(k, v)).for_each(drop)`): the entries in ascending key order,
each rejected entry dropped, key then value, before the next call, then the callable dropped
(`retain` owns it). The callable comes back with the state its last call left, from which the
caller reads a borrowed place. A panic of a call drops the callable as the call left it, then
goes on (`retainEntriesSt`). -/
def alloc.collections.btree.map.BTreeMap.retain'lend {K V A S : Type}
    [core.marker.Destruct K] [core.marker.Destruct V]
    (self : alloc.collections.btree.map.BTreeMap K V A)
    (f : Commonware.Std.FnSt S (S → K → V → M (Bool × S × V))) :
    M (Unit × alloc.collections.btree.map.BTreeMap K V A ×
      Commonware.Std.FnSt S (S → K → V → M (Bool × S × V))) := do
  let (entries, f) ← Commonware.Std.Collections.retainEntriesSt f self.entries
  f.dropNow
  pure ((), ⟨entries⟩, f)

theorem alloc.collections.btree.map.BTreeMap.retain'lend_eq {K V A S : Type}
    [core.marker.Destruct K] [core.marker.Destruct V]
    (self : alloc.collections.btree.map.BTreeMap K V A)
    (f : Commonware.Std.FnSt S (S → K → V → M (Bool × S × V))) :
    alloc.collections.btree.map.BTreeMap.retain'lend self f = (do
      let (entries, f) ← Commonware.Std.Collections.retainEntriesSt f self.entries
      f.dropNow
      pure ((), ⟨entries⟩, f)) := rfl

/-- `btree_map::Iter`: "An iterator over the entries of a `BTreeMap`." It borrows the map: the
entries not yet yielded, in key order. Its items are pairs of references, so neither its drop nor
the drop of an item runs anything. -/
structure alloc.collections.btree.map.Iter (K : Type) (V : Type) where
  rest : List (K × V)

/-- `btree_map::Iter::next`: the entry with the smallest key not yet yielded. -/
instance instIteratorBTreeMapIter {K : Type} {V : Type} :
    core.iter.traits.iterator.Iterator (alloc.collections.btree.map.Iter K V) where
  Item := (K × V)
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.rest.length

instance instDestructBTreeMapIter {K V : Type} :
    core.marker.Destruct (alloc.collections.btree.map.Iter K V) :=
  ⟨fun _ => pure ()⟩

instance {K V : Type} : Commonware.Std.QuietDrop (alloc.collections.btree.map.Iter K V) :=
  ⟨fun _ => rfl⟩

instance {K V : Type} : Commonware.Std.ItemDrop (alloc.collections.btree.map.Iter K V) :=
  ⟨fun _ => pure ()⟩

/-- `impl IntoIterator for &BTreeMap`: `self.iter()`, the entries in key order. -/
instance _root_.instRefBTreeMapIter {K V A : Type} :
    core.iter.traits.collect.IntoIterator.Ref (alloc.collections.btree.map.BTreeMap K V A)
      (alloc.collections.btree.map.Iter K V) :=
  ⟨fun m => pure ⟨m.entries⟩⟩

/-! ## `BTreeSet` -/

/-- `BTreeSet<T, A>`: its elements in ascending order. -/
structure alloc.collections.btree.set.BTreeSet (T : Type) (A : Type) where
  items : List T

namespace Commonware.Std.Collections

/-- Insert in order. An equal element stays and the list is unchanged. -/
def insertItem {T : Type} [Ord T] (x : T) : List T → Bool × List T
  | [] => (true, [x])
  | y :: t =>
    match compare x y with
    | .lt => (true, x :: y :: t)
    | .eq => (false, y :: t)
    | .gt => let r := insertItem x t; (r.1, y :: r.2)

end Commonware.Std.Collections

/-- `BTreeSet::new`: "Makes a new, empty `BTreeSet`." -/
def alloc.collections.btree.set.BTreeSet_Global.new {T : Type} :
    M (alloc.collections.btree.set.BTreeSet T alloc.alloc.Global) :=
  pure ⟨[]⟩

/-- `BTreeSet::insert`: "Adds a value to the set. Returns whether the value was newly
inserted." "If the set already contained an equal value, returns `false`, and the entry is
not updated." The value that is not stored is dropped. -/
def alloc.collections.btree.set.BTreeSet.insert {T : Type} {A : Type} [Ord T]
    [core.marker.Destruct T]
    (self : alloc.collections.btree.set.BTreeSet T A) (value : T) :
    M (Bool × alloc.collections.btree.set.BTreeSet T A) :=
  let r := insertItem value self.items
  if r.1 then pure (r.1, ⟨r.2⟩) else do core.mem.drop_glue value; pure (r.1, ⟨r.2⟩)

theorem alloc.collections.btree.set.BTreeSet.insert_eq {T A : Type} [Ord T]
    [core.marker.Destruct T] [Commonware.Std.QuietDrop T]
    (self : alloc.collections.btree.set.BTreeSet T A) (value : T) :
    alloc.collections.btree.set.BTreeSet.insert self value =
      (let r := insertItem value self.items
      pure (r.1, ⟨r.2⟩)) := by
  simp only [alloc.collections.btree.set.BTreeSet.insert]
  split <;> simp

/-- `BTreeSet::is_empty`: "Returns `true` if the set contains no elements." -/
def alloc.collections.btree.set.BTreeSet.is_empty {T : Type} {A : Type}
    (self : alloc.collections.btree.set.BTreeSet T A) : M Bool :=
  pure self.items.isEmpty

/-- `BTreeSet::clear`: "Clears the set, removing all elements." They are dropped in order. -/
def alloc.collections.btree.set.BTreeSet.clear {T : Type} {A : Type} [core.marker.Destruct T]
    (self : alloc.collections.btree.set.BTreeSet T A) :
    M (Unit × alloc.collections.btree.set.BTreeSet T A) := do
  Commonware.Std.dropSlice self.items
  pure ((), ⟨[]⟩)

theorem alloc.collections.btree.set.BTreeSet.clear_eq {T A : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] (self : alloc.collections.btree.set.BTreeSet T A) :
    alloc.collections.btree.set.BTreeSet.clear self = pure ((), ⟨[]⟩) := by
  simp [alloc.collections.btree.set.BTreeSet.clear]

/-- `btree_set::Iter`: "An iterator over the items of a `BTreeSet`." The elements not yet
yielded. -/
structure alloc.collections.btree.set.Iter (T : Type) where
  rest : List T

/-- `BTreeSet::iter`: "Gets an iterator that visits the elements in the `BTreeSet` in
ascending order." -/
def alloc.collections.btree.set.BTreeSet.iter {T : Type} {A : Type}
    (self : alloc.collections.btree.set.BTreeSet T A) : M (alloc.collections.btree.set.Iter T) :=
  pure ⟨self.items⟩

/-- `btree_set::Iter::next`: the smallest element not yet yielded. -/
instance _root_.instIteratorIter {T : Type} : core.iter.traits.iterator.Iterator (alloc.collections.btree.set.Iter T) where
  Item := T
  next it _ := pure (it.rest.head?, ⟨it.rest.tail⟩)
  size_hint it := Commonware.Std.Iter.exactHint it.rest.length

/-! ## `HashMap` -/

/-- `std::hash::RandomState`: the default hasher state. The model does not hash. -/
structure std.hash.random.RandomState where
  deriving DecidableEq, Repr

/-- A cell holds the hasher state of the model, which is empty, as unit. -/
instance instCellStdRandomState : Commonware.Cell std.hash.random.RandomState where
  enc _ := .unit
  dec _ := some ⟨⟩
  dec_enc _ := rfl

/-- `HashMap<K, V, S, A>`: its entries, with pairwise different keys. -/
structure std.collections.hash.map.HashMap (K : Type) (V : Type) (S : Type) (A : Type) where
  entries : List (K × V)

/-- A cell holds a `HashMap` as its entries. -/
instance instCellHashMap {K V S A : Type} [Commonware.Cell K] [Commonware.Cell V] :
    Commonware.Cell (std.collections.hash.map.HashMap K V S A) where
  enc m := Commonware.Cell.enc m.entries
  dec v := (Commonware.Cell.dec (T := List (K × V)) v).map fun e => ⟨e⟩
  dec_enc m := by cases m; simp

namespace Commonware.Std.Collections

variable {K V Q : Type}

/-- The value stored under a key that equals `q`. -/
def find [DecidableEq Q] [Borrows K Q] (q : Q) (l : List (K × V)) : Option V :=
  (l.find? (fun e => Borrows.view e.1 = q)).map Prod.snd

/-- Store `v` under `k`. An equal key keeps its stored key and gets the new value. -/
def putEntry [DecidableEq K] (k : K) (v : V) : List (K × V) → Option V × List (K × V)
  | [] => (none, [(k, v)])
  | (k', v') :: t =>
    if k' = k then (some v', (k', v) :: t)
    else let r := putEntry k v t; (r.1, (k', v') :: r.2)

/-- Replace the value of the entry whose key equals `q`. -/
def replaceEntry [DecidableEq Q] [Borrows K Q] (q : Q) (v : V) : List (K × V) → List (K × V)
  | [] => []
  | (k', v') :: t =>
    if Borrows.view k' = q then (k', v) :: t else (k', v') :: replaceEntry q v t

/-- The entries before the one whose key equals `q`, that entry, and the entries after it. -/
def splitKey [DecidableEq Q] [Borrows K Q] (q : Q) :
    List (K × V) → Option (List (K × V) × (K × V) × List (K × V))
  | [] => none
  | e :: t =>
    if Borrows.view e.1 = q then some ([], e, t)
    else (splitKey q t).map fun r => (e :: r.1, r.2.1, r.2.2)

end Commonware.Std.Collections

/-- `HashMap::new`: "Creates an empty `HashMap`." -/
def std.collections.hash.map.HashMap_RandomState_Global.new {K : Type} {V : Type} :
    M (std.collections.hash.map.HashMap K V std.hash.random.RandomState alloc.alloc.Global) :=
  pure ⟨[]⟩

/-- `HashMap::with_capacity`: "Creates an empty `HashMap` with at least the specified
capacity." The capacity is not modelled. std documents no panic. The table panics with "Hash
table capacity overflow" when a table for `_capacity` entries does not fit in `isize::MAX`
bytes. That panic is not modelled. Assumed: every requested table fits. -/
def std.collections.hash.map.HashMap_RandomState_Global.with_capacity {K : Type} {V : Type}
    (_capacity : Usize) :
    M (std.collections.hash.map.HashMap K V std.hash.random.RandomState alloc.alloc.Global) :=
  pure ⟨[]⟩

/-- `HashMap::get`: "Returns a reference to the value corresponding to the key." -/
def std.collections.hash.map.HashMap.get {K : Type} {V : Type} {S : Type} {A : Type} {Q : Type}
    [DecidableEq Q] [Borrows K Q]
    (self : std.collections.hash.map.HashMap K V S A) (key : Q) : M (Option V) :=
  pure (find key self.entries)

/-- `HashMap::get_mut`: "Returns a mutable reference to the value corresponding to the
key." The value, and a write-back that stores a new value under the key (DESIGN.md 4.4). -/
def std.collections.hash.map.HashMap.get_mut {K : Type} {V : Type} {S : Type} {A : Type} {Q : Type}
    [DecidableEq Q] [Borrows K Q]
    (self : std.collections.hash.map.HashMap K V S A) (key : Q) :
    M (Option V × (V → M (std.collections.hash.map.HashMap K V S A))) :=
  pure (find key self.entries, fun v => pure ⟨replaceEntry key v self.entries⟩)

/-- `HashMap::insert`: "Inserts a key-value pair into the map. If the map did not have this
key present, `None` is returned. If the map did have this key present, the value is
updated, and the old value is returned. The key is not updated, though". The key that is
not stored is dropped after the value is replaced. -/
def std.collections.hash.map.HashMap.insert {K : Type} {V : Type} {S : Type} {A : Type}
    [DecidableEq K] [core.marker.Destruct K]
    (self : std.collections.hash.map.HashMap K V S A) (key : K) (value : V) :
    M (Option V × std.collections.hash.map.HashMap K V S A) :=
  let r := putEntry key value self.entries
  match r.1 with
  | some _ => do core.mem.drop_glue key; pure (r.1, ⟨r.2⟩)
  | none => pure (r.1, ⟨r.2⟩)

theorem std.collections.hash.map.HashMap.insert_eq {K V S A : Type} [DecidableEq K]
    [core.marker.Destruct K] [Commonware.Std.QuietDrop K]
    (self : std.collections.hash.map.HashMap K V S A) (key : K) (value : V) :
    std.collections.hash.map.HashMap.insert self key value =
      (let r := putEntry key value self.entries
      pure (r.1, ⟨r.2⟩)) := by
  simp only [std.collections.hash.map.HashMap.insert]
  split <;> simp

/-- `HashMap::remove`: "Removes a key from the map, returning the value at the key if the key
was previously in the map." The other entries keep their order. The stored key is dropped once
the entry is out of the map (hashbrown-0.17.1 src/map.rs 1956-1965: `remove_entry`, then the
key of the pair it returns). -/
def std.collections.hash.map.HashMap.remove {K : Type} {V : Type} {S : Type} {A : Type}
    {Q : Type} [DecidableEq Q] [Borrows K Q] [core.marker.Destruct K]
    (self : std.collections.hash.map.HashMap K V S A) (key : Q) :
    M (Option V × std.collections.hash.map.HashMap K V S A) :=
  match splitKey key self.entries with
  | some (b, (k, v), a) => do core.mem.drop_glue k; pure (some v, ⟨b ++ a⟩)
  | none => pure (none, self)

theorem std.collections.hash.map.HashMap.remove_eq {K V S A Q : Type} [DecidableEq Q]
    [Borrows K Q] [core.marker.Destruct K] [Commonware.Std.QuietDrop K]
    (self : std.collections.hash.map.HashMap K V S A) (key : Q) :
    std.collections.hash.map.HashMap.remove self key =
      pure (match splitKey key self.entries with
        | some (b, (_, v), a) => (some v, ⟨b ++ a⟩)
        | none => (none, self)) := by
  simp only [std.collections.hash.map.HashMap.remove]
  split <;> simp

/-- A `BTreeSet` drops its elements in order. -/
instance _root_.instDestructBTreeSet {T : Type} {A : Type} [core.marker.Destruct T] :
    core.marker.Destruct (alloc.collections.btree.set.BTreeSet T A) where
  drop_glue s := Commonware.Std.dropSlice s.items

instance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :
    Commonware.Std.QuietDrop (alloc.collections.btree.set.BTreeSet T A) :=
  ⟨fun s => Commonware.Std.dropSlice_quiet s.items⟩

/-- A `HashMap` drops its entries. Rust drops them in table order, which the model does not
have: the entries drop in the order of the model list. -/
instance _root_.instDestructHashMap {K : Type} {V : Type} {S : Type} {A : Type} [core.marker.Destruct K]
    [core.marker.Destruct V] : core.marker.Destruct (std.collections.hash.map.HashMap K V S A) where
  drop_glue m := Commonware.Std.dropAll m.entries

instance {K V S A : Type} [core.marker.Destruct K] [core.marker.Destruct V]
    [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V] :
    Commonware.Std.QuietDrop (std.collections.hash.map.HashMap K V S A) :=
  ⟨fun m => Commonware.Std.dropAll_quiet m.entries⟩

/-! ## Entries of a `HashMap` -/

/-- `hash_map::OccupiedEntry<'a, K, V, A>`: "A view into an occupied entry in a `HashMap`." The
entries of the map it borrows, split around its own: those before it, its key as the map stores
it with its value, and those after it. `present` is false once `remove` took it out. -/
structure std.collections.hash.map.OccupiedEntry (K : Type) (V : Type) (A : Type) where
  before : List (K × V)
  entry : K × V
  after : List (K × V)
  present : Bool

/-- `hash_map::VacantEntry<'a, K, V, A>`: "A view into a vacant entry in a `HashMap`." The
entries of the map it borrows and the key, which the map does not hold. -/
structure std.collections.hash.map.VacantEntry (K : Type) (V : Type) (A : Type) where
  entries : List (K × V)
  key : K

/-- `hash_map::Entry<'a, K, V, A>`: "A view into a single entry in a map, which may either be
vacant or occupied." -/
inductive std.collections.hash.map.Entry (K : Type) (V : Type) (A : Type) where
  | Occupied (_0 : std.collections.hash.map.OccupiedEntry K V A)
  | Vacant (_0 : std.collections.hash.map.VacantEntry K V A)

/-- The entries of the map that an occupied entry borrows, in their order. -/
def Commonware.Std.Collections.occupiedEntries {K V A : Type}
    (e : std.collections.hash.map.OccupiedEntry K V A) : List (K × V) :=
  e.before ++ (if e.present then [e.entry] else []) ++ e.after

/-- `HashMap::entry`: "Gets the given key's corresponding entry in the map for in-place
manipulation." Making the entry does not change the map. An occupied entry keeps the key the map
stores, and the given key is dropped before `entry` returns (hashbrown-0.17.1
src/rustc_entry.rs 35-54). A vacant entry holds the given key. It first reserves room for one
more entry, which can fail only as an allocation does (TRUST.md, Allocation). -/
def std.collections.hash.map.HashMap.entry {K : Type} {V : Type} {S : Type} {A : Type}
    [DecidableEq K] [core.marker.Destruct K]
    (self : std.collections.hash.map.HashMap K V S A) (key : K) :
    M (std.collections.hash.map.Entry K V A) :=
  match splitKey key self.entries with
  | some (b, e, a) => do core.mem.drop_glue key; pure (.Occupied ⟨b, e, a, true⟩)
  | none => pure (.Vacant ⟨self.entries, key⟩)

theorem std.collections.hash.map.HashMap.entry_eq {K V S A : Type} [DecidableEq K]
    [core.marker.Destruct K] [Commonware.Std.QuietDrop K]
    (self : std.collections.hash.map.HashMap K V S A) (key : K) :
    std.collections.hash.map.HashMap.entry self key =
      pure (match splitKey key self.entries with
        | some (b, e, a) => .Occupied ⟨b, e, a, true⟩
        | none => .Vacant ⟨self.entries, key⟩) := by
  simp only [std.collections.hash.map.HashMap.entry]
  split <;> simp

/-- `OccupiedEntry::get`: "Gets a reference to the value in the entry." -/
def std.collections.hash.map.OccupiedEntry.get {K : Type} {V : Type} {A : Type}
    (self : std.collections.hash.map.OccupiedEntry K V A) : M V :=
  pure self.entry.2

/-- `OccupiedEntry::insert`: "Sets the value of the entry, and returns the entry's old value."
The stored key stays (hashbrown-0.17.1 src/rustc_entry.rs 494-496). -/
def std.collections.hash.map.OccupiedEntry.insert {K : Type} {V : Type} {A : Type}
    (self : std.collections.hash.map.OccupiedEntry K V A) (value : V) :
    M (V × std.collections.hash.map.OccupiedEntry K V A) :=
  pure (self.entry.2, { self with entry := (self.entry.1, value) })

/-- `OccupiedEntry::remove`: "Takes the value out of the entry, and returns it." The entry leaves
the map, then its stored key is dropped (hashbrown-0.17.1 src/rustc_entry.rs 392-394, 516-518).
The value, and the entry as `remove` leaves it, from which the caller reads the map back
(DESIGN.md 4.4). -/
def std.collections.hash.map.OccupiedEntry.remove'lend {K : Type} {V : Type} {A : Type}
    [core.marker.Destruct K] (self : std.collections.hash.map.OccupiedEntry K V A) :
    M (V × std.collections.hash.map.OccupiedEntry K V A) := do
  core.mem.drop_glue self.entry.1
  pure (self.entry.2, { self with present := false })

/-- `OccupiedEntry::remove` where nothing reads the map back: the value of `remove'lend`. Its
binders are those the extractor binds at a call of either form. -/
def std.collections.hash.map.OccupiedEntry.remove {K : Type} {V : Type} {A : Type}
    [core.marker.Destruct K] (self : std.collections.hash.map.OccupiedEntry K V A) : M V := do
  let (v, _) ← std.collections.hash.map.OccupiedEntry.remove'lend self
  pure v

/-- An occupied entry owns nothing: the entries it holds are the map's. -/
instance _root_.instDestructHashMapOccupiedEntry {K V A : Type} :
    core.marker.Destruct (std.collections.hash.map.OccupiedEntry K V A) := ⟨fun _ => pure ()⟩

/-- A vacant entry owns the key it was made with and drops it. -/
instance _root_.instDestructHashMapVacantEntry {K V A : Type} [core.marker.Destruct K] :
    core.marker.Destruct (std.collections.hash.map.VacantEntry K V A) where
  drop_glue e := core.mem.drop_glue e.key

/-- An entry drops what its variant owns. -/
instance _root_.instDestructHashMapEntry {K V A : Type} [core.marker.Destruct K] :
    core.marker.Destruct (std.collections.hash.map.Entry K V A) where
  drop_glue
    | .Occupied e => core.mem.drop_glue e
    | .Vacant e => core.mem.drop_glue e

/-- What an occupied entry leaves in the map it borrows (Std/Lends.lean): its entries, where
`insert` changed its value and `remove` took it out. The entry's type does not name the map's
hasher `S`, which the model does not hold, so this is a function at every `S`, not an instance
of `Lends`. -/
def std.collections.hash.map.OccupiedEntry.lends {K V S A : Type}
    (e : std.collections.hash.map.OccupiedEntry K V A) :
    M (std.collections.hash.map.HashMap K V S A) :=
  pure ⟨occupiedEntries e⟩

/-- What a vacant entry leaves in the map it borrows: the map as it was, since dropping the entry
inserts nothing. -/
def std.collections.hash.map.VacantEntry.lends {K V S A : Type}
    (e : std.collections.hash.map.VacantEntry K V A) :
    M (std.collections.hash.map.HashMap K V S A) :=
  pure ⟨e.entries⟩

/-- What an entry leaves in the map it borrows: what its variant leaves. -/
def std.collections.hash.map.Entry.lends {K V S A : Type}
    (e : std.collections.hash.map.Entry K V A) : M (std.collections.hash.map.HashMap K V S A) :=
  match e with
  | .Occupied o => std.collections.hash.map.OccupiedEntry.lends o
  | .Vacant v => std.collections.hash.map.VacantEntry.lends v

/-! ## `AHashMap` -/

/-- `ahash::RandomState`: the hasher state. The model does not hash. -/
structure ahash.random_state.RandomState where
  deriving DecidableEq, Repr

/-- A cell holds the hasher state of the model, which is empty, as unit. -/
instance instCellAhashRandomState : Commonware.Cell ahash.random_state.RandomState where
  enc _ := .unit
  dec _ := some ⟨⟩
  dec_enc _ := rfl

/-- `ahash::AHashMap<K, V, S>`: "A HashMap using RandomState to hash the items." It wraps a
std `HashMap` and dereferences to it. -/
structure ahash.hash_map.AHashMap (K : Type) (V : Type) (S : Type) where
  map : std.collections.hash.map.HashMap K V S alloc.alloc.Global

/-- A cell holds an `AHashMap` as the map it wraps. -/
instance instCellAHashMap {K V S : Type} [Commonware.Cell K] [Commonware.Cell V] :
    Commonware.Cell (ahash.hash_map.AHashMap K V S) where
  enc m := Commonware.Cell.enc m.map
  dec v := (Commonware.Cell.dec (T := std.collections.hash.map.HashMap K V S alloc.alloc.Global)
    v).map fun m => ⟨m⟩
  dec_enc m := by cases m; simp

/-- `Default for AHashMap`: an empty map. The random seed of the hasher is not modelled. -/
def ahash.hash_map.AHashMap.default {K V S : Type} : M (ahash.hash_map.AHashMap K V S) :=
  pure ⟨⟨[]⟩⟩

theorem ahash.hash_map.AHashMap.default_eq {K V S : Type} :
    ahash.hash_map.AHashMap.default (K := K) (V := V) (S := S) = pure ⟨⟨[]⟩⟩ := rfl

instance _root_.instDefaultAHashMapRandomState {K V : Type} :
    core.default.Default (ahash.hash_map.AHashMap K V ahash.random_state.RandomState) :=
  ⟨ahash.hash_map.AHashMap.default⟩

/-- `Default for ahash::RandomState` (ahash-0.8.12 src/random_state.rs 371-376, 234-238):
`RandomState::new()`, random keys. The model does not hash, so the state holds nothing. With the
`runtime-rng` feature the first call in a process reads the operating system's random source and
panics when that read fails (`getrandom::fill` then `expect`, lines 70-80). Like a failed
allocation, a failed random source is outside the model (TRUST.md, Allocation). -/
instance _root_.instDefaultAhashRandomState : core.default.Default ahash.random_state.RandomState :=
  ⟨pure ⟨⟩⟩

/-- The hash of a value under a `RandomState` (ahash-0.8.12 src/specialize.rs 29-33): a hasher
built from the state's keys, fed by the value's `Hash`, then `finish`. The keys are random and the
model's state does not hold them, so the hash is uninterpreted: a theorem holds for every hash. -/
opaque Commonware.Std.ahashOf {T : Type} : ahash.random_state.RandomState → T → U64

/-- `RandomState::hash_one` (ahash-0.8.12 src/random_state.rs 352-358): the hash of `x`
(`T::get_hash(&x, self)`), and `x`, which the call owns, drops before it returns. -/
def ahash.random_state.RandomState.hash_one {T : Type} [core.marker.Destruct T]
    (self : ahash.random_state.RandomState) (x : T) : M U64 := do
  let h := Commonware.Std.ahashOf self x
  core.mem.drop_glue x
  pure h

/-- `AHashMap::new` (ahash-0.8.12 src/hash_map.rs 53-58): "This creates a hashmap using
RandomState::new", an empty map. -/
def ahash.hash_map.AHashMap_RandomState.new {K V : Type} :
    M (ahash.hash_map.AHashMap K V ahash.random_state.RandomState) :=
  pure ⟨⟨[]⟩⟩

theorem ahash.hash_map.AHashMap_RandomState.new_eq {K V : Type} :
    ahash.hash_map.AHashMap_RandomState.new (K := K) (V := V) = pure ⟨⟨[]⟩⟩ := rfl

/-- `Deref for AHashMap`: the wrapped map. -/
instance _root_.instDerefAHashMap {K V S : Type} : core.ops.deref.Deref (ahash.hash_map.AHashMap K V S) where
  Target := std.collections.hash.map.HashMap K V S alloc.alloc.Global
  deref m := pure m.map

/-- `DerefMut for AHashMap`: the wrapped map, and the wrapper of a new map. -/
instance _root_.instDerefMutAHashMap {K V S : Type} : core.ops.deref.DerefMut (ahash.hash_map.AHashMap K V S) where
  deref_mut m := pure (m.map, fun h => pure ⟨h⟩)

/-- An `AHashMap` drops its wrapped map. -/
instance _root_.instDestructAHashMap {K V S : Type} [core.marker.Destruct K] [core.marker.Destruct V] :
    core.marker.Destruct (ahash.hash_map.AHashMap K V S) where
  drop_glue m := core.mem.drop_glue m.map

instance {K V S : Type} [core.marker.Destruct K] [core.marker.Destruct V]
    [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V] :
    Commonware.Std.QuietDrop (ahash.hash_map.AHashMap K V S) :=
  ⟨fun m => Commonware.Std.QuietDrop.drop_eq m.map⟩

/-- `AHashMap::get` (ahash-0.8.12 src/hash_map.rs 102-108): `HashMap::get` of the wrapped map. -/
def ahash.hash_map.AHashMap.get {K : Type} {V : Type} {S : Type} {Q : Type} [DecidableEq Q]
    [Borrows K Q] (self : ahash.hash_map.AHashMap K V S) (k : Q) : M (Option V) :=
  std.collections.hash.map.HashMap.get self.map k

/-- `AHashMap::insert` (ahash-0.8.12 src/hash_map.rs 185-187): `HashMap::insert` of the wrapped
map. -/
def ahash.hash_map.AHashMap.insert {K : Type} {V : Type} {S : Type} [DecidableEq K]
    [core.marker.Destruct K] (self : ahash.hash_map.AHashMap K V S) (k : K) (v : V) :
    M (Option V × ahash.hash_map.AHashMap K V S) := do
  let (r, m) ← std.collections.hash.map.HashMap.insert self.map k v
  pure (r, ⟨m⟩)

/-- `AHashMap::remove` (ahash-0.8.12 src/hash_map.rs 269-275): `HashMap::remove` of the wrapped
map. -/
def ahash.hash_map.AHashMap.remove {K : Type} {V : Type} {S : Type} {Q : Type} [DecidableEq Q]
    [Borrows K Q] [core.marker.Destruct K] (self : ahash.hash_map.AHashMap K V S) (k : Q) :
    M (Option V × ahash.hash_map.AHashMap K V S) := do
  let (r, m) ← std.collections.hash.map.HashMap.remove self.map k
  pure (r, ⟨m⟩)
