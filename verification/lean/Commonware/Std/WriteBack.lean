import Commonware.Std.CoreTraits
import Commonware.Std.Alloc

/-!
# Models of functions that return a mutable reference

Such a model returns the current referent and a write-back function. The function takes a
new referent and gives the new value of the borrowed argument. Extracted code applies it
after every write through the reference (DESIGN.md section 4.4).

```text
 Rust   fn index_mut(&mut self, i) -> &mut T
 Lean   index_mut self i : M (T × (T → M Self))
```
-/

/-- `Vec<T, A>` is its contents. -/
abbrev alloc.vec.Vec (T : Type) (A : Type) := Array T

/-- `Deref for Vec<T>`: the contents as a slice. -/
instance _root_.instDerefVec {T A : Type} : core.ops.deref.Deref (alloc.vec.Vec T A) where
  Target := Array T
  deref v := pure v

/--
`core::ops::DerefMut`: "Used for mutable dereferencing operations, like in `*v = 1;`." The
referent comes with its write-back (DESIGN.md 4.4).
-/
class core.ops.deref.DerefMut (Self : Type) [core.ops.deref.Deref Self] where
  deref_mut : Self →
    M (core.ops.deref.Deref.Target Self × (core.ops.deref.Deref.Target Self → M Self))

/-- `Deref for String`: the text as a `str`. -/
instance _root_.instDerefString : core.ops.deref.Deref alloc.string.String where
  Target := String
  deref s := pure s

/-- `Option::as_mut`: the option itself, and a write-back that stores a new payload. -/
def core.option.Option.as_mut {T : Type} (self : Option T) :
    M (Option T × (T → M (Option T))) :=
  pure (self, fun v => pure (some v))

/-- `core::ops::IndexMut<Idx>`. The element type is the `Output` of `Index`, as in Rust. -/
class core.ops.index.IndexMut (Self : Type) (Idx : Type) [core.ops.index.Index Self Idx] where
  index_mut : Self → Idx →
    M (core.ops.index.Index.Output Self Idx × (core.ops.index.Index.Output Self Idx → M Self))

/-- `v[i]` on a vector. Panics when the index is out of bounds. -/
instance alloc.vec.instIndexUsize {T A : Type} : core.ops.index.Index (alloc.vec.Vec T A) Usize where
  Output := T
  index v i := core.slice.index_usize v i

/-- The element `v[i]` of a vector drops as a `T`. Instance search does not reduce `Output`, so
this states it for the projection. -/
instance alloc.vec.instDestructIndexOutputUsize {T A : Type} [core.marker.Destruct T] :
    core.marker.Destruct (core.ops.index.Index.Output (alloc.vec.Vec T A) Usize) :=
  inferInstanceAs (core.marker.Destruct T)

/-- `&mut v[i]` on a vector. Panics when the index is out of bounds. -/
instance alloc.vec.instIndexMutUsize {T A : Type} : core.ops.index.IndexMut (alloc.vec.Vec T A) Usize where
  index_mut v i := do
    let x ← core.slice.index_usize v i
    pure (x, fun new => core.slice.set_usize v i new)

/--
The write-back of a mutable sub-slice `&mut a[first..stop]`: the new sub-slice goes back in
place. A sub-slice cannot change its length, so a model that returns another length panics.
-/
def Commonware.Std.spliceBack {T : Type} (a : Array T) (first stop : Nat) (new : Array T) :
    M (Array T) := do
  massert (decide (new.size = stop - first))
  pure (a.extract 0 first ++ new ++ a.extract stop a.size)

/-- `&mut a[..end]`. Panics when `end` is past the end. -/
instance core.slice.instIndexMutRangeTo {T : Type} : core.ops.index.IndexMut (Array T) (core.ops.range.RangeTo Usize) where
  index_mut a r := do
    let x ← core.ops.index.Index.index a r
    pure (x, Commonware.Std.spliceBack a 0 r.end.val.toNat)

/-- `&mut a[start..]`. Panics when `start` is past the end. -/
instance core.slice.instIndexMutRangeFrom {T : Type} : core.ops.index.IndexMut (Array T) (core.ops.range.RangeFrom Usize) where
  index_mut a r := do
    let x ← core.ops.index.Index.index a r
    pure (x, Commonware.Std.spliceBack a r.start.val.toNat a.size)

/-- `&mut a[start..end]`. Panics when the range is reversed or ends past the end. -/
instance core.slice.instIndexMutRange {T : Type} : core.ops.index.IndexMut (Array T) (core.ops.range.Range Usize) where
  index_mut a r := do
    let x ← core.ops.index.Index.index a r
    pure (x, Commonware.Std.spliceBack a r.start.val.toNat r.end.val.toNat)

/-- `&mut a[..]`: the whole slice. The new slice goes back as a whole. -/
instance core.slice.instIndexMutRangeFull {T : Type} : core.ops.index.IndexMut (Array T) core.ops.range.RangeFull where
  index_mut a _ := pure (a, Commonware.Std.spliceBack a 0 a.size)

/-- `&mut a[..=end]`. Panics when `end` is not an index of the slice. -/
instance core.slice.instIndexMutRangeToInclusive {T : Type} : core.ops.index.IndexMut (Array T) (core.ops.range.RangeToInclusive Usize) where
  index_mut a r := do
    let x ← core.ops.index.Index.index a r
    pure (x, Commonware.Std.spliceBack a 0 (r.end.val.toNat + 1))

/--
`DerefMut for Vec<T>`: the contents as a mutable slice. The slice that comes back is the
new contents. A slice cannot change its length, so every model that writes through one keeps
the length.
-/
instance _root_.instDerefMutVec {T A : Type} : core.ops.deref.DerefMut (alloc.vec.Vec T A) where
  deref_mut v := pure (v, fun a => pure a)

/-- The mutable slice of a vector is the vector, and writing it back replaces the contents. -/
theorem alloc.vec.Vec.deref_mut_eq {T A : Type} (v : alloc.vec.Vec T A) :
    core.ops.deref.DerefMut.deref_mut v = pure (v, fun a => pure a) := rfl


/--
The size in bytes of a value of `T` in memory, where the model knows it. A type without an
instance of its own has an unknown size.
-/
class Commonware.Std.MemSize (T : Type) where
  bytes : Nat

/-- The size of a type that has no `MemSize` instance of its own. Uninterpreted. -/
opaque Commonware.Std.unknownSize (T : Type) : Nat

instance (priority := low) _root_.instMemSize {T : Type} : Commonware.Std.MemSize T := ⟨Commonware.Std.unknownSize T⟩
instance _root_.instMemSizeU8 : Commonware.Std.MemSize U8 := ⟨1⟩
instance _root_.instMemSizeU16 : Commonware.Std.MemSize U16 := ⟨2⟩
instance _root_.instMemSizeU32 : Commonware.Std.MemSize U32 := ⟨4⟩
instance _root_.instMemSizeU64 : Commonware.Std.MemSize U64 := ⟨8⟩
instance _root_.instMemSizeUsize : Commonware.Std.MemSize Usize := ⟨8⟩

/--
`Vec::with_capacity`: "Constructs a new, empty `Vec<T>` with at least the specified
capacity." "Panics if the new capacity exceeds `isize::MAX` bytes." The capacity is not part
of the model, and a failed allocation is not modelled.
-/
def alloc.vec.Vec_Global.with_capacity {T : Type} [Commonware.Std.MemSize T] (capacity : Usize) :
    M (alloc.vec.Vec T alloc.alloc.Global) :=
  if capacity.val.toNat * Commonware.Std.MemSize.bytes T < 2 ^ 63 then pure #[] else M.panic

theorem alloc.vec.Vec_Global.with_capacity_eq {T : Type} [Commonware.Std.MemSize T]
    (capacity : Usize) :
    alloc.vec.Vec_Global.with_capacity (T := T) capacity
      = if capacity.val.toNat * Commonware.Std.MemSize.bytes T < 2 ^ 63 then pure #[]
        else M.panic := rfl

/-- A capacity below `2^59` elements of a `u64` vector is within `isize::MAX` bytes. -/
theorem alloc.vec.Vec_Global.with_capacity_u64 (capacity : Usize)
    (h : capacity.val.toNat < 2 ^ 59) :
    alloc.vec.Vec_Global.with_capacity (T := U64) capacity = pure #[] := by
  have h' : capacity.val.toNat * Commonware.Std.MemSize.bytes U64 < 2 ^ 63 := by
    show capacity.val.toNat * 8 < 2 ^ 63
    omega
  simp [alloc.vec.Vec_Global.with_capacity_eq, h']

/--
The capacity a vector of `n` elements of `s` bytes each can report, for the oracle answer
`d`. `Vec` documents "A vector with zero-sized elements will always have a capacity of
usize::MAX". Otherwise the capacity is at least the length, and the allocation is at most
`isize::MAX` bytes: every way to grow a vector "Panics if the new capacity exceeds
`isize::MAX` bytes", and `from_raw_parts` requires "The size of `T` times the capacity (ie.
the allocated size in bytes) needs to be the same size as the pointer was allocated with",
which an allocation keeps within `isize::MAX`. The answer ranges over that whole interval.
-/
def Commonware.Std.vecCapacity (n s d : Nat) : Nat :=
  if s = 0 then 2 ^ 64 - 1
  else if (2 ^ 63 - 1) / s ≤ n then n
  else n + d % ((2 ^ 63 - 1) / s - n + 1)

/--
`Vec::capacity`: "Returns the total number of elements the vector can hold without
reallocating." The value model of a vector does not hold its capacity, so one oracle answer
picks it within the range `Commonware.Std.vecCapacity` states. Two reads of one vector draw
two answers, which can differ where Rust's cannot. The extractor allows a second read only
where it passes the first answer on (DESIGN.md 4.7, hard error 10).
-/
def alloc.vec.Vec.capacity {T A : Type} [Commonware.Std.MemSize T] (self : alloc.vec.Vec T A) :
    M Usize := do
  let d ← M.draw
  pure ⟨(Commonware.Std.vecCapacity self.size (Commonware.Std.MemSize.bytes T) d).toUInt64⟩

theorem alloc.vec.Vec.capacity_eq {T A : Type} [Commonware.Std.MemSize T]
    (self : alloc.vec.Vec T A) :
    alloc.vec.Vec.capacity self
      = M.draw >>= fun d => pure
          ⟨(Commonware.Std.vecCapacity self.size (Commonware.Std.MemSize.bytes T) d).toUInt64⟩ :=
  rfl

/-- A byte vector of at most `isize::MAX` bytes reports a capacity between its length and
`isize::MAX`. -/
theorem Commonware.Std.vecCapacity_u8 (n d : Nat) (h : n ≤ 2 ^ 63 - 1) :
    n ≤ Commonware.Std.vecCapacity n 1 d ∧ Commonware.Std.vecCapacity n 1 d ≤ 2 ^ 63 - 1 := by
  unfold Commonware.Std.vecCapacity
  simp only [Nat.one_ne_zero, if_false, Nat.div_one]
  split
  · omega
  · have := Nat.mod_lt d (show 2 ^ 63 - 1 - n + 1 > 0 by omega)
    omega

/--
`Vec::reserve`: "Reserves capacity for at least `additional` more elements." "Panics if the new
capacity exceeds `isize::MAX` bytes." The panic is modelled where the length plus
`additional` passes `usize::MAX` or its size in bytes reaches `2^63`. Rust can also panic when
doubling a capacity of more than `2^62` bytes, which needs that much memory first, and a
failed allocation is not modelled.
-/
def alloc.vec.Vec.reserve {T A : Type} [Commonware.Std.MemSize T] (self : alloc.vec.Vec T A)
    (additional : Usize) : M (Unit × alloc.vec.Vec T A) :=
  let need := self.size + additional.val.toNat
  if need < 2 ^ 64 ∧ need * Commonware.Std.MemSize.bytes T < 2 ^ 63 then pure ((), self)
  else M.panic

theorem alloc.vec.Vec.reserve_eq {T A : Type} [Commonware.Std.MemSize T]
    (self : alloc.vec.Vec T A) (additional : Usize) :
    alloc.vec.Vec.reserve self additional
      = if self.size + additional.val.toNat < 2 ^ 64
          ∧ (self.size + additional.val.toNat) * Commonware.Std.MemSize.bytes T < 2 ^ 63
        then pure ((), self) else M.panic := rfl

/-- `Arc::new`: "Constructs a new `Arc<T>`." An `Arc` is its content. -/
def alloc.rcs.arc.Arc_Global.new {T : Type} (data : T) : M T :=
  pure data

theorem alloc.rcs.arc.Arc_Global.new_eq {T : Type} (data : T) :
    alloc.rcs.arc.Arc_Global.new data = pure data := rfl

namespace Commonware.Std.VecClone

/-- The clones of `rest` after those already `made`, in order (`<[T]>::to_vec`). A panic of a
clone drops the clones made so far, first to last, each its own stack entry (the vector's drop
glue, after `DropGuard` set its length), and goes on. -/
def cloneAll {T : Type} [core.clone.Clone T] [core.marker.Destruct T] :
    List T → List T → M (List T)
  | made, [] => pure made
  | made, x :: rest => do
    let y ← M.unwinding [M.dropParts (made.map core.mem.drop_glue)] (core.clone.Clone.clone x)
    cloneAll (made ++ [y]) rest

/-- Values whose clone is a copy clone to themselves, after those already made. -/
theorem cloneAll_pure {T : Type} [core.clone.Clone T] [core.marker.Destruct T]
    (h : ∀ x : T, core.clone.Clone.clone x = pure x) (made l : List T) :
    cloneAll made l = pure (made ++ l) := by
  induction l generalizing made with
  | nil => simp [cloneAll]
  | cons x rest ih => simp [cloneAll, h, ih]

end Commonware.Std.VecClone

/-- `<[T]>::to_vec` (alloc/src/slice.rs `to_vec_in`): "Copies `self` into a new `Vec`." Each
element is cloned, in order. When a clone panics, `DropGuard` sets the length to the clones made
so far, and the vector drops them first to last while the panic unwinds (`VecClone.cloneAll`).
The capacity is the length of a slice that exists, so it never overflows. -/
def alloc.slice.Slice.to_vec {T : Type} [core.clone.Clone T] [core.marker.Destruct T]
    (self : Array T) : M (alloc.vec.Vec T alloc.alloc.Global) := do
  pure (← Commonware.Std.VecClone.cloneAll [] self.toList).toArray

/-- For a type whose clone is a copy the new vector holds the same elements. -/
theorem alloc.slice.Slice.to_vec_eq {T : Type} [core.clone.Clone T] [core.marker.Destruct T]
    (h : ∀ x : T, core.clone.Clone.clone x = pure x) (self : Array T) :
    alloc.slice.Slice.to_vec self = pure self := by
  simp [alloc.slice.Slice.to_vec, Commonware.Std.VecClone.cloneAll_pure h]
