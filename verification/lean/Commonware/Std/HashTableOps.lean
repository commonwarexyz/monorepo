import Commonware.Std.HashTable
import Commonware.Std.WriteBack
import Commonware.Core.Loop

/-!
# hashbrown's `HashTable`: find, find_entry, insert_unique, OccupiedEntry::remove

The functions of `hashbrown::HashTable` (hashbrown-0.17.1 src/table.rs) that look up, insert and
remove an element, over the state of Std/HashTable.lean (its buckets in index order). Each follows
the source of src/raw.rs: the probe sequence, the control bytes of a group, when the table grows and
how, and which bucket a removed element leaves `EMPTY` or `DELETED`. So the model calls the caller's
`eq` and `hasher` on the same elements in the same order as hashbrown.

A group is `Group::WIDTH` control bytes from a bucket on, read past the last bucket from the copy of
the first ones that the table keeps after them (`set_ctrl`, src/raw.rs 2564-2601):

```text
 n >= W buckets   ctrl[0..n] | copy of ctrl[0..W]           group at p: buckets p, p+1, .. mod n
 n <  W buckets   ctrl[0..n] | EMPTY x (W - n) | ctrl[0..n]   group at p: p..n-1, EMPTY.., 0..p-1
```

A lookup starts at the group of `hash mod n` and moves on by W, 2W, 3W, .. buckets (src/raw.rs
75-91, 2448-2456). In a group it calls `eq` on the buckets whose tag is the top seven bits of the
hash, lowest first, and stops at the first `true`, or after a group that has an `EMPTY` byte.

Which group code runs depends on the target (src/control/group/mod.rs): SSE2 on x86 and x86_64 (16
bytes), NEON on little endian aarch64 (8 bytes), and else the generic code over a `u64` (8 bytes),
whose tag match may also report a byte that differs from the tag only in its lowest bit
(src/control/group/generic.rs 92-101). The model does not fix the target: `target` is one of the
four, uninterpreted. Compiled code runs SSE2.

What the model leaves out: a failed allocation, which aborts the process (handle_alloc_error). The
caller's `eq` and `hasher` own nothing whose drop runs code: the extractor refuses any other
callable given to a model (extractor/src/discards.rs check_closures). -/

namespace Commonware.Std.HashTable

/-! ## Control bytes and groups -/

/-- The control byte of a bucket (src/control/tag.rs 6-20): `EMPTY` is 0xFF, `DELETED` is 0x80, and
a full bucket holds its tag. -/
def Bucket.ctrl {T : Type} : Bucket T → Nat
  | .empty => 0xFF
  | .deleted => 0x80
  | .full tag _ => tag.toNat

/-- `Tag::full(hash)` (src/control/tag.rs 36-48) on a 64-bit target: the top seven bits. -/
def tagOf (hash : U64) : Nat := hash.toNat >>> 57

/-- The group code of a target (src/control/group/mod.rs 1-44). -/
inductive Group where
  /-- x86 and x86_64 with SSE2: 16 bytes, an exact tag match. -/
  | sse2
  /-- aarch64 little endian with NEON: 8 bytes, an exact tag match. -/
  | neon
  /-- Any other 64-bit target: 8 bytes in a `u64` of the target's byte order. -/
  | generic (littleEndian : Bool)
  deriving DecidableEq, Repr

instance : Inhabited Group := ⟨.sse2⟩

/-- `Group::WIDTH`. -/
def Group.width : Group → Nat
  | .sse2 => 16
  | .neon => 8
  | .generic _ => 8

/-- The group code of the target the program runs on. Uninterpreted: a theorem about the model holds
on every target only when it holds for each of the four. -/
opaque target : Group

/-- A `u64` from bytes, the first one lowest. -/
def wordLE : List Nat → Nat
  | [] => 0
  | b :: rest => b + 256 * wordLE rest

/-- `repeat(tag)`: the byte in each of the eight bytes of a `u64`. -/
def bytes8 (b : Nat) : Nat := wordLE (List.replicate 8 b)

/-- The generic `match_tag` (src/control/group/generic.rs 92-101) on a loaded word: the high bit of
each byte that "may have the given value". -/
def genericMatch (word tag : Nat) : Nat :=
  let cmp := word ^^^ bytes8 tag
  ((cmp + 2 ^ 64 - bytes8 1) % 2 ^ 64) &&& (2 ^ 64 - 1 - cmp) &&& bytes8 0x80

/-- The positions in a group whose byte matches the tag, lowest first (`BitMaskIter`). -/
def Group.matchTag (g : Group) (grp : List Nat) (tag : Nat) : List Nat :=
  match g with
  | .generic le =>
    let m := genericMatch (wordLE (if le then grp else grp.reverse)) tag
    (List.range 8).filter fun i => m.testBit (8 * (if le then i else 7 - i) + 7)
  | _ => (List.range grp.length).filter fun i => grp.getD i 0 == tag

/-- The positions of `EMPTY` bytes in a group, lowest first (`match_empty`, exact on every target).
-/
def matchEmpty (grp : List Nat) : List Nat :=
  (List.range grp.length).filter fun i => grp.getD i 0 == 0xFF

/-- The positions of `EMPTY` or `DELETED` bytes, lowest first (`match_empty_or_deleted`). -/
def matchSpecial (grp : List Nat) : List Nat :=
  (List.range grp.length).filter fun i => 0x80 ≤ grp.getD i 0

/-- The control byte at position `k < n + W` of the array of `n` control bytes and its trailing
copy. -/
def ctrlAt (c : Array Nat) (w k : Nat) : Nat :=
  let byte (i : Nat) : Nat := c.getD i 0xFF
  if k < c.size then byte k
  else if c.size < w then (if k < w then 0xFF else byte (k - w))
  else byte (k - c.size)

/-- `Group::load(ctrl(pos))`: the W bytes from `pos` on. -/
def groupAt (w : Nat) (c : Array Nat) (pos : Nat) : List Nat :=
  (List.range w).map fun i => ctrlAt c w (pos + i)

/-- `leading_zeros` of a mask of a group, in bytes: how many bytes at its end are not in it. -/
def leadingZeros (w : Nat) (ps : List Nat) : Nat :=
  match ps.max? with
  | some p => w - 1 - p
  | none => w

/-- `trailing_zeros`: how many bytes at its start are not in it. -/
def trailingZeros (w : Nat) (ps : List Nat) : Nat :=
  match ps.min? with
  | some p => p
  | none => w

/-! ## Probing -/

/-- A table of this shape is a hashbrown table: a power of two of buckets, each full bucket with a
tag below 0x80. A `RawTable` has no other state, so an operation on any other is undefined. -/
def shaped {T : Type} (b : Array (Bucket T)) : Bool :=
  b.size != 0 && (b.size &&& (b.size - 1)) == 0 &&
    b.all fun | .full tag _ => tag.toNat < 0x80 | _ => true

/-- `ProbeSeq::move_next` (src/raw.rs 82-91): the stride grows by W and the position moves by it. -/
def nextProbe (w mask : Nat) (p : Nat × Nat) : Nat × Nat :=
  ((p.1 + p.2 + w) &&& mask, p.2 + w)

/-- `eq` on the elements of the buckets `is`, in order, up to the first it holds of. A bucket that
holds no element is undefined: the tag match reports only full bytes. -/
def eqFirst {T : Type} (b : Array (Bucket T)) (eq : T → M Bool) : List Nat → M (Option Nat)
  | [] => pure none
  | i :: rest =>
    match b[i]? with
    | some (.full _ x) => do
      if (← eq x) then pure (some i) else eqFirst b eq rest
    | _ => M.ub

/-- `find_inner` (src/raw.rs 2008-2034): along the probe sequence of `hash`, `eq` on each element
whose tag matches, the bucket of the first it holds of, or none after a group with an `EMPTY` byte.
A table without such a byte is probed forever, as a release build of hashbrown does. -/
def findIndex {T : Type} (g : Group) (b : Array (Bucket T)) (hash : U64) (eq : T → M Bool) :
    M (Option Nat) :=
  let c := b.map Bucket.ctrl
  let mask := b.size - 1
  rustLoop (fun (p : Nat × Nat) => do
      let grp := groupAt g.width c p.1
      let hit ← eqFirst b eq ((g.matchTag grp (tagOf hash)).map fun bit => (p.1 + bit) &&& mask)
      match hit with
      | some i => pure (Sum.inr (some i))
      | none =>
        if matchEmpty grp = [] then pure (Sum.inl (nextProbe g.width mask p))
        else pure (Sum.inr none))
    (hash.toNat &&& mask, 0)

/-- The probe of `find_insert_index` (src/raw.rs 1951-1975, 1748-1758), with fuel: the lowest
`EMPTY` or `DELETED` byte of the first group on the probe sequence that has one. -/
def insertSlotGo (w mask : Nat) (c : Array Nat) : Nat → Nat × Nat → Option Nat
  | 0, _ => none
  | fuel + 1, p =>
    match (matchSpecial (groupAt w c p.1)).head? with
    | some bit => some ((p.1 + bit) &&& mask)
    | none => insertSlotGo w mask c fuel (nextProbe w mask p)

/-- `find_insert_index` with `fix_insert_index` (src/raw.rs 1709-1721). In a table of fewer buckets
than W the byte found can be padding, whose bucket is full: then the lowest `EMPTY` or `DELETED` of
the first W bytes. The groups of the probe sequence cover the table, so `n + 1` loads find such a
byte when there is one. A table without one is probed forever. -/
def insertSlot (w : Nat) (c : Array Nat) (hash : U64) : M Nat :=
  match insertSlotGo w (c.size - 1) c (c.size + 1) (hash.toNat &&& (c.size - 1), 0) with
  | none => M.div
  | some i =>
    if c.getD i 0xFF < 0x80 then
      match (matchSpecial (groupAt w c 0)).head? with
      | some j => if j < c.size then pure j else M.ub
      | none => M.ub
    else pure i

/-! ## Growth -/

/-- `bucket_mask_to_capacity` (src/raw.rs 182-189): how many elements fit before the table grows. -/
def capacityOf (mask : Nat) : Nat := if mask < 8 then mask else (mask + 1) / 8 * 7

/-- `min_cap` of `capacity_to_buckets` (src/raw.rs 132-136), the match on `(Group::WIDTH, size)`
read by the size first: W decides it only for an element of at most three bytes, so a run at an
uninterpreted target goes on for every other element (`minCapFor_eq` is the match in its order). -/
def minCapFor (w size : Nat) : Nat :=
  if size ≤ 1 then (if w = 16 then 14 else if w = 8 then 7 else 3)
  else if size ≤ 3 then (if w = 16 then 7 else 3)
  else 3

/-- `minCapFor` is the match of the source, `(16, 0..=1) => 14`, `(16, 2..=3) | (8, 0..=1) => 7`,
`_ => 3`, in that order. -/
theorem minCapFor_eq (w size : Nat) :
    minCapFor w size =
      if w = 16 ∧ size ≤ 1 then 14
      else if (w = 16 ∧ 2 ≤ size ∧ size ≤ 3) ∨ (w = 8 ∧ size ≤ 1) then 7
      else 3 := by
  unfold minCapFor
  by_cases h1 : size ≤ 1 <;> by_cases h3 : size ≤ 3 <;> by_cases h16 : w = 16 <;>
    by_cases h8 : w = 8 <;> simp [h1, h3, h16, h8] <;> omega

/-- `capacity_to_buckets` (src/raw.rs 104-160) for a capacity that is not 0, with W and the size of
an element: none when `cap * 8` overflows. -/
def bucketsFor (w size cap : Nat) : Option Nat :=
  if cap < 15 then
    let c := max (minCapFor w size) cap
    some (if c < 4 then 4 else if c < 8 then 8 else 16)
  else if 2 ^ 64 ≤ cap * 8 then none
  else some (Nat.nextPowerOfTwo (cap * 8 / 7))

/-- `TableLayout::calculate_layout_for` (src/raw.rs 196-235) succeeds: the elements, then the
control bytes and their copy at the next multiple of W, take at most `isize::MAX` bytes. hashbrown
aligns the control bytes to the larger of W and the element's alignment. The extractor refuses an
element type aligned to more than 8 bytes, the smallest W (exact.rs), so that larger one is W. -/
def layoutFitsAt (w size buckets : Nat) : Bool :=
  let off := (size * buckets + w - 1) / w * w
  size * buckets + w - 1 < 2 ^ 64 && off + buckets + w ≤ 2 ^ 63 - 1 - (w - 1)

/-- `layoutFitsAt`, read so that W decides it only near `isize::MAX`: elements and control bytes of
at most `2 ^ 63 - 47` bytes fit at every W of a target (`layoutFits_eq`), so a run at an
uninterpreted target goes on below that bound. -/
def layoutFits (w size buckets : Nat) : Bool :=
  decide (size * buckets + buckets + 47 ≤ 2 ^ 63) || layoutFitsAt w size buckets

/-- At the W of each of the four targets, `layoutFits` is `layoutFitsAt`. -/
theorem layoutFits_eq (g : Group) (size buckets : Nat) :
    layoutFits g.width size buckets = layoutFitsAt g.width size buckets := by
  unfold layoutFits layoutFitsAt
  by_cases h : size * buckets + buckets + 47 ≤ 2 ^ 63
  · have hw : g.width = 16 ∨ g.width = 8 := by cases g <;> simp [Group.width]
    generalize size * buckets = sb at *
    rcases hw with hw | hw <;> rw [hw]
    · have := Nat.div_mul_le_self (sb + 16 - 1) 16
      simp [h]
      omega
    · have := Nat.div_mul_le_self (sb + 8 - 1) 8
      simp [h]
      omega
  · simp [h]

/-- A table while it grows: control bytes and the element of each bucket. In an in-place rehash a
`DELETED` byte marks an element not yet put in place (src/raw.rs 2984-3070). -/
structure Work (T : Type) where
  ctrl : Array Nat
  vals : Array (Option T)

/-- The elements of a working table at `DELETED` bytes, in index order. -/
def Work.pending {T : Type} (r : Work T) : List T :=
  (List.range r.ctrl.size).filterMap fun i =>
    if r.ctrl.getD i 0 == 0x80 then (r.vals[i]?).join else none

/-- The buckets of a working table. -/
def Work.buckets {T : Type} (r : Work T) : Array (Bucket T) :=
  (List.range r.ctrl.size).toArray.map fun i =>
    let c := r.ctrl.getD i 0xFF
    if c < 0x80 then
      match (r.vals[i]?).join with
      | some x => .full (UInt8.ofNat c) x
      | none => .empty
    else if c == 0x80 then .deleted else .empty

/-- The loop of `rehash_in_place` for the element at `i` (src/raw.rs 3010-3062), with fuel. Its hash
picks a bucket. In the group of its probe sequence it is in, it stays. Else it moves to an `EMPTY`
bucket, or swaps with the element not yet in place of a `DELETED` one, which is then put in place
from `i`. A panic of `hasher` drops the elements not yet in place, in index order (the guard of
src/raw.rs 2994-3008). Each swap puts one element in place, so the fuel never runs out. -/
def placeGo {T : Type} [core.marker.Destruct T] (w : Nat) (hasher : T → M U64) (i : Nat) :
    Nat → Work T → M (Work T)
  | 0, _ => M.div
  | fuel + 1, r => do
    let some x := (r.vals[i]?).join | M.ub
    let hash ← M.unwinding (r.pending.map core.mem.drop_glue) (hasher x)
    let n := r.ctrl.size
    let j ← insertSlot w r.ctrl hash
    let p0 := hash.toNat &&& (n - 1)
    let probeIndex (pos : Nat) : Nat := ((pos + n - p0) % n) / w
    if probeIndex i = probeIndex j then
      pure { r with ctrl := r.ctrl.set! i (tagOf hash) }
    else if r.ctrl.getD j 0 == 0xFF then
      pure ⟨(r.ctrl.set! j (tagOf hash)).set! i 0xFF, (r.vals.set! j (some x)).set! i none⟩
    else
      placeGo w hasher i fuel
        ⟨r.ctrl.set! j (tagOf hash), (r.vals.set! i ((r.vals[j]?).join)).set! j (some x)⟩

/-- The outer loop of `rehash_in_place`: each bucket in index order whose element is not yet in
place. -/
def rehashGo {T : Type} [core.marker.Destruct T] (w : Nat) (hasher : T → M U64) :
    List Nat → Work T → M (Work T)
  | [], r => pure r
  | i :: rest, r => do
    let r ← if r.ctrl.getD i 0 == 0x80 then placeGo w hasher i (r.ctrl.size + 2) r else pure r
    rehashGo w hasher rest r

/-- The loop of `resize_inner` (src/raw.rs 2885-2925): each element in index order, its hash, and
the first `EMPTY` bucket of the new table on its probe sequence. A panic of `hasher` frees the new
table and leaves every element in the old one. -/
def resizeGo {T : Type} (w : Nat) (hasher : T → M U64) : List T → Work T → M (Work T)
  | [], r => pure r
  | x :: rest, r => do
    let hash ← hasher x
    let j ← insertSlot w r.ctrl hash
    resizeGo w hasher rest ⟨r.ctrl.set! j (tagOf hash), r.vals.set! j (some x)⟩

/-- `reserve(1, hasher)` when no growth is left (src/raw.rs 909-1022, `reserve_rehash_inner`
2739-2780): a table at most half full is rehashed in place, any other moves to a new table with room
for one more element. A capacity or a layout past `isize::MAX` panics ("Hash table capacity
overflow"). -/
def reserveOne {T A : Type} [core.marker.Destruct T] [Commonware.Std.MemSize T]
    (g : Group) (t : hashbrown.table.HashTable T A)
    (hasher : T → M U64) : M (hashbrown.table.HashTable T A) := do
  let w := g.width
  let n := t.buckets.size
  let items := (Bucket.values t.buckets.toList).length
  let full := capacityOf (n - 1)
  if 2 ^ 64 ≤ items + 1 then M.panic
  else if items + 1 ≤ full / 2 then do
    let r ← rehashGo w hasher (List.range n)
      ⟨t.buckets.map fun | .full _ _ => 0x80 | _ => 0xFF,
        t.buckets.map fun | .full _ x => some x | _ => none⟩
    pure ⟨r.buckets, ⟨UInt64.ofNat (full - items)⟩⟩
  else
    match bucketsFor w (Commonware.Std.MemSize.bytes T) (max (items + 1) (full + 1)) with
    | none => M.panic
    | some nb =>
      if layoutFits w (Commonware.Std.MemSize.bytes T) nb then do
        let r ← resizeGo w hasher (Bucket.values t.buckets.toList)
          ⟨Array.replicate nb 0xFF, Array.replicate nb none⟩
        pure ⟨r.buckets, ⟨UInt64.ofNat (capacityOf (nb - 1) - items)⟩⟩
      else M.panic

end Commonware.Std.HashTable


/-! ## The operations, for a group code -/

namespace Commonware.Std.HashTable

/-- The search of `find` and `find_entry` with group code `g`: the bucket found, if any. -/
def lookup {T A : Type} (g : Group) (self : hashbrown.table.HashTable T A) (hash : U64)
    (eq : T → M Bool) : M (Option Nat) :=
  if shaped self.buckets then findIndex g self.buckets hash eq else M.ub

/-- `insert_unique` with group code `g` (`hashbrown.table.HashTable.insert_unique`). -/
def insertWith {T A : Type} [core.marker.Destruct T] [Commonware.Std.MemSize T]
    (g : Group) (self : hashbrown.table.HashTable T A) (hash : U64)
    (value : T) (hasher : T → M U64) : M (hashbrown.table.OccupiedEntry T A) :=
  if shaped self.buckets then do
    let w := g.width
    let c := self.buckets.map Bucket.ctrl
    let i ← insertSlot w c hash
    let (t, i) ← if self.growthLeft.val.toNat = 0 ∧ c.getD i 0 = 0xFF then do
        let t ← M.unwinding [core.mem.drop_glue value] (reserveOne g self hasher)
        let i ← insertSlot w (t.buckets.map Bucket.ctrl) hash
        pure (t, i)
      else pure (self, i)
    let old := (t.buckets.map Bucket.ctrl).getD i 0
    let left := if old = 0xFF then t.growthLeft.val.toNat - 1 else t.growthLeft.val.toNat
    pure ⟨⟨t.buckets.set! i (.full (UInt8.ofNat (tagOf hash)) value), ⟨UInt64.ofNat left⟩⟩,
      ⟨UInt64.ofNat i⟩⟩
  else M.ub

/-- `OccupiedEntry::remove` with group code `g` (`hashbrown.table.OccupiedEntry.remove`). -/
def removeWith {T A : Type} (g : Group) (self : hashbrown.table.OccupiedEntry T A) :
    M (T × hashbrown.table.VacantEntry T A) :=
  let b := self.table.buckets
  let i := self.index.val.toNat
  if shaped b then
    match b[i]? with
    | some (.full tag x) =>
      let w := g.width
      let n := b.size
      let c := b.map Bucket.ctrl
      let before := matchEmpty (groupAt w c ((i + n * w - w) % n))
      let after := matchEmpty (groupAt w c i)
      let left := self.table.growthLeft.val.toNat
      let (k, left) : Bucket T × Nat :=
        if w ≤ leadingZeros w before + trailingZeros w after then (.deleted, left)
        else (.empty, left + 1)
      pure (x, ⟨⟨b.set! i k, ⟨UInt64.ofNat left⟩⟩, self.index, tag⟩)
    | _ => M.ub
  else M.ub

end Commonware.Std.HashTable

/-! ## The functions of `hashbrown` -/

/-- `HashTable::find` (src/table.rs 228-230, src/raw.rs 1192-1222): "Returns a reference to an entry
in the table with the given hash and which satisfies the equality function passed." The element of
the first bucket on the probe sequence of `hash` whose tag matches and that `eq` holds of, or none
(`Std.HashTable.findIndex`). The table does not change. -/
def hashbrown.table.HashTable.find {T A : Type} (self : hashbrown.table.HashTable T A)
    (hash : U64) (eq : T → M Bool) : M (Option T) := do
  match ← Commonware.Std.HashTable.lookup Commonware.Std.HashTable.target self hash eq with
  | none => pure none
  | some i =>
    match self.buckets[i]? with
    | some (.full _ x) => pure (some x)
    | _ => M.ub

theorem hashbrown.table.HashTable.find_eq {T A : Type} (self : hashbrown.table.HashTable T A)
    (hash : U64) (eq : T → M Bool) :
    hashbrown.table.HashTable.find self hash eq = (do
      match ← Commonware.Std.HashTable.lookup Commonware.Std.HashTable.target self hash eq with
      | none => pure none
      | some i =>
        match self.buckets[i]? with
        | some (.full _ x) => pure (some x)
        | _ => M.ub) := rfl

/-- `HashTable::find_entry` (src/table.rs 304-317): the same search as `find`, and the entry of the
bucket it found (`Ok`), or the table (`Err` of an `AbsentEntry`). The table does not change. -/
def hashbrown.table.HashTable.find_entry {T A : Type} (self : hashbrown.table.HashTable T A)
    (hash : U64) (eq : T → M Bool) :
    M (core.result.Result (hashbrown.table.OccupiedEntry T A) (hashbrown.table.AbsentEntry T A)) :=
  do
  match ← Commonware.Std.HashTable.lookup Commonware.Std.HashTable.target self hash eq with
  | some i => pure (.Ok ⟨self, ⟨UInt64.ofNat i⟩⟩)
  | none => pure (.Err ⟨self⟩)

theorem hashbrown.table.HashTable.find_entry_eq {T A : Type}
    (self : hashbrown.table.HashTable T A) (hash : U64) (eq : T → M Bool) :
    hashbrown.table.HashTable.find_entry self hash eq = (do
      match ← Commonware.Std.HashTable.lookup Commonware.Std.HashTable.target self hash eq with
      | some i => pure (.Ok ⟨self, ⟨UInt64.ofNat i⟩⟩)
      | none => pure (.Err ⟨self⟩)) := rfl

/-- `HashTable::insert_unique` (src/table.rs 701-713, src/raw.rs 1024-1036, 1139-1190, 2458-2465):
"Inserts an element into the HashTable with the given hash value, but without checking whether an
equivalent element already exists within the table." The first `EMPTY` or `DELETED` bucket on the
probe sequence. When it is `EMPTY` and no growth is left, the table grows first
(`Std.HashTable.reserveOne`, which calls `hasher`) and the bucket is found again. A panic there
drops `value`. Filling an `EMPTY` bucket takes one from the growth left.

The size of `T` decides how many buckets a new table has and when its layout is too large
(`MemSize`). A panic of `hasher` in an in-place rehash leaves the table changed: the elements
not yet in place are dropped. -/
def hashbrown.table.HashTable.insert_unique {T A : Type} [core.marker.Destruct T]
    [Commonware.Std.MemSize T]
    (self : hashbrown.table.HashTable T A) (hash : U64) (value : T) (hasher : T → M U64) :
    M (hashbrown.table.OccupiedEntry T A) :=
  Commonware.Std.HashTable.insertWith Commonware.Std.HashTable.target self hash value hasher

theorem hashbrown.table.HashTable.insert_unique_eq {T A : Type} [core.marker.Destruct T]
    [Commonware.Std.MemSize T]
    (self : hashbrown.table.HashTable T A) (hash : U64) (value : T) (hasher : T → M U64) :
    hashbrown.table.HashTable.insert_unique self hash value hasher =
      Commonware.Std.HashTable.insertWith Commonware.Std.HashTable.target self hash value hasher :=
  rfl

/-- `OccupiedEntry::remove` (src/table.rs 2081-2092, src/raw.rs 806-814, 3224-3283): "Takes the
value out of the entry, and returns it", with the vacant entry of its bucket and tag. The bucket
becomes `DELETED` when a run of W bytes without `EMPTY` passes over it (a probe may have gone on
past it), else `EMPTY`, which gives one more growth. Never panics. -/
def hashbrown.table.OccupiedEntry.remove {T A : Type} (self : hashbrown.table.OccupiedEntry T A) :
    M (T × hashbrown.table.VacantEntry T A) :=
  Commonware.Std.HashTable.removeWith Commonware.Std.HashTable.target self

theorem hashbrown.table.OccupiedEntry.remove_eq {T A : Type}
    (self : hashbrown.table.OccupiedEntry T A) :
    hashbrown.table.OccupiedEntry.remove self =
      Commonware.Std.HashTable.removeWith Commonware.Std.HashTable.target self := rfl

namespace Commonware.Std.HashTable

/-- `HashTable::new` (src/table.rs 70-77, `RawTableInner::NEW` src/raw.rs 1486-1492): the empty
singleton, one bucket mask of 0 over a static group of `EMPTY` bytes, and no growth left. -/
def newTable {T A : Type} : hashbrown.table.HashTable T A := ⟨#[.empty], ⟨0⟩⟩

/-- `HashTable::with_capacity` (src/table.rs 90-97, src/raw.rs 1615-1660): the singleton for 0, else
the buckets of `capacity_to_buckets`, all `EMPTY`, with their capacity as growth. A capacity or
layout past `isize::MAX` panics. -/
def withCapacity {T A : Type} [Commonware.Std.MemSize T] (g : Group)
    (cap : Nat) : M (hashbrown.table.HashTable T A) :=
  if cap = 0 then pure newTable
  else
    match bucketsFor g.width (Commonware.Std.MemSize.bytes T) cap with
    | none => M.panic
    | some nb =>
      if layoutFits g.width (Commonware.Std.MemSize.bytes T) nb
      then pure ⟨Array.replicate nb .empty, ⟨UInt64.ofNat (capacityOf (nb - 1))⟩⟩
      else M.panic

end Commonware.Std.HashTable


/-- `HashTable::new` (src/table.rs 55-77): "Creates an empty HashTable. The hash table is initially
created with a capacity of 0, so it will not allocate until it is first inserted into." -/
def hashbrown.table.HashTable_Global.new {T : Type} :
    M (hashbrown.table.HashTable T hashbrown.alloc.inner.Global) :=
  pure Commonware.Std.HashTable.newTable

theorem hashbrown.table.HashTable_Global.new_eq {T : Type} :
    hashbrown.table.HashTable_Global.new (T := T) = pure Commonware.Std.HashTable.newTable := rfl

/-- `HashTable::with_capacity` (src/table.rs 79-95): "Creates an empty HashTable with the specified
capacity" (`Std.HashTable.withCapacity` at the target's group code). The size of `T` decides how
many buckets it has and when its layout is too large ("Hash table capacity overflow"). -/
def hashbrown.table.HashTable_Global.with_capacity {T : Type} [Commonware.Std.MemSize T]
    (capacity : Usize) : M (hashbrown.table.HashTable T hashbrown.alloc.inner.Global) :=
  Commonware.Std.HashTable.withCapacity Commonware.Std.HashTable.target capacity.val.toNat

theorem hashbrown.table.HashTable_Global.with_capacity_eq {T : Type} [Commonware.Std.MemSize T]
    (capacity : Usize) :
    hashbrown.table.HashTable_Global.with_capacity (T := T) capacity =
      Commonware.Std.HashTable.withCapacity Commonware.Std.HashTable.target capacity.val.toNat :=
  rfl
