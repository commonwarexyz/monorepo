import Commonware.Std.Bytes
import Commonware.Std.Count
import Commonware.Std.WriteBack

/-!
# `bytes::Bytes` over raw memory

`bytes` is a dependency whose buffers are unsafe code over function-pointer vtables. It is
modelled here directly, after the source of `bytes` 1.12.1 (`src/bytes.rs`). A `Bytes` is
what Rust stores: a pointer into raw memory, a length, and what keeps the memory alive.

```text
 Bytes { ptr, len, kind }
 kind     Rust vtable                       count         at count 0
 static   STATIC_VTABLE (from_static, new)  none          nothing
 heap     PROMOTABLE_*, SHARED (Vec, Box)   Atomic Usize  dealloc of the buffer
 owner    Owned<T> (from_owner)             Atomic Usize  the owner's destructor, by tag
```

The count is one atomic cell shared by the clones, so clone and drop are one step each, as
`fetch_add` and `fetch_sub` in `bytes`. The vtable choice of `bytes` between promotable and
shared storage is not modelled: both count from 1, and nothing outside `bytes` sees the
difference. The capacity of the buffer behind a `heap` view is the layout that frees it. A
`Bytes` reader sees only `ptr..ptr+len`.

The destructor of an owner is generated code of the crate that calls `from_owner`, which a
crate below it cannot name. So `drop` takes the destructors as a function from a type tag
and an encoded owner to the drop, which generated code receives as an instance argument.

`Kind` and `Bytes` themselves are in `Std/BytesRep.lean`, below `Std/Bytes.lean`, so that its
`Buf` class can name them. The `BufMut` class is in `Std/Bytes.lean`.
-/

namespace Commonware.RawBytes

open Commonware Commonware.Raw Commonware.Sync

/-- A kind as it is stored. -/
def Kind.toSum : Kind → Unit ⊕ ((Ptr × Layout × Atomic Usize) ⊕ (Nat × Val × Atomic Usize))
  | .static => .inl ()
  | .heap b l c => .inr (.inl (b, l, c))
  | .owner t v c => .inr (.inr (t, v, c))

/-- The kind that `toSum` stored. -/
def Kind.ofSum : Unit ⊕ ((Ptr × Layout × Atomic Usize) ⊕ (Nat × Val × Atomic Usize)) → Kind
  | .inl _ => .static
  | .inr (.inl (b, l, c)) => .heap b l c
  | .inr (.inr (t, v, c)) => .owner t v c

@[simp] theorem Kind.ofSum_toSum (k : Kind) : Kind.ofSum k.toSum = k := by cases k <;> rfl

instance : Cell Kind where
  enc k := Cell.enc k.toSum
  dec v := (Cell.dec v).map Kind.ofSum
  dec_enc k := by simp

/-- A `Bytes` in a cell: the external storage of an `IoBuf` record holds one. -/
instance : Cell Bytes where
  enc b := Cell.enc (b.ptr, b.len, b.kind)
  dec v := (Cell.dec v).map fun (t : Ptr × Nat × Kind) => Bytes.mk t.1 t.2.1 t.2.2
  dec_enc b := by simp

namespace Kind

/-- The count cell, if the kind has one. -/
def count? : Kind → Option (Atomic Usize)
  | .static => none
  | .heap _ _ c => some c
  | .owner _ _ c => some c

end Kind

namespace Bytes

/-- `Bytes::copy_from_slice(data)`: `data.to_vec().into()` (bytes.rs 347-349). `to_vec` makes a
vector whose capacity is its length (alloc slice.rs, `Vec::with_capacity(s.len())`), so an
empty slice gives `Bytes::new`. -/
def copyFromSlice (v : Array U8) : M Bytes := fromVecCap v v.size

/--
`From<Vec<u8>> for Bytes` (bytes.rs 947-982). The value model of a vector does not hold its
capacity, so one oracle answer picks it, as `Vec::capacity` does (`Std.vecCapacity`: from the
length up to `isize::MAX`). An empty vector with spare capacity gives a counted empty view of
its buffer, not `Bytes::new`. A capacity that the caller read before is not passed on, so the
two answers can differ where Rust's cannot.
-/
def fromVec (v : Array U8) : M Bytes := do
  let d ← M.draw
  fromVecCap v (Commonware.Std.vecCapacity v.size 1 d)

/-- `Bytes::from_static(slice)`: the address of the static slice, nothing counted. -/
def fromStatic (v : Array U8) : M Bytes := do
  let p ← staticSlice v
  pure ⟨p, v.size, .static⟩

/-- `new_empty_with_ptr`: an empty static view at an address, without provenance. -/
def emptyAt (address : Nat) : Bytes := ⟨.addr address, 0, .static⟩

/-- `Bytes::len`. -/
def length (b : Bytes) : Usize := usize b.len

/-- `Bytes::is_empty`. -/
def isEmpty (b : Bytes) : Bool := b.len == 0

/-- `<[u8]>::as_ptr` of `&*b`: `Deref` makes the slice from `ptr` and `len`. -/
def asPtr (b : Bytes) : Ptr := b.ptr

/-- `Deref` and `AsRef<[u8]>`: `slice::from_raw_parts(ptr, len)`. -/
def asRef (b : Bytes) : M (Array U8) := fromRawParts b.ptr b.len

/--
`Clone`: one `fetch_add` on the count, and `abort` when the old count is above
`usize::MAX >> 1` (`owned_clone`, `shallow_clone_arc`). A count of 0 is a freed storage, so
reading it is undefined.
-/
def clone (b : Bytes) : M Bytes :=
  match b.kind.count? with
  | none => pure b
  | some c => do
    Commonware.Std.Count.retain c
    pure b

/--
`Drop`: one `fetch_sub` on the count. The drop that takes it from 1 to 0 frees a heap
buffer with its layout, or runs the destructor of the owner through `drops tag value`.
-/
def drop (drops : Nat → Val → M Unit) (b : Bytes) : M Unit :=
  match b.kind with
  | .static => pure ()
  | .heap base l c => do
    if ← Commonware.Std.Count.release c then dealloc base l else pure ()
  | .owner tag v c => do
    if ← Commonware.Std.Count.release c then drops tag v else pure ()

/--
`Bytes::slice(range)`, with the range resolved to its first index and its end (`none` is the
length). `crate::range` panics unless `begin <= end <= len`. An empty range gives an empty
view at `ptr.wrapping_add(begin)`. Otherwise a clone moves its pointer by `begin`.
-/
def slice (b : Bytes) (first : Nat) (stop : Option Nat) : M Bytes := do
  let stop := stop.getD b.len
  massert (decide (first ≤ stop))
  massert (decide (stop ≤ b.len))
  if stop = first then pure (emptyAt ((b.ptr.address + first) % 2 ^ 64))
  else do
    let r ← clone b
    let p ← add r.ptr first
    pure { r with ptr := p, len := stop - first }

/--
`From<Bytes> for Vec<u8>`: the bytes, then the drop of `b`. `bytes` reuses a unique buffer
instead of copying, which changes only the capacity of the vector, a number the `Vec` model
leaves open.
-/
def toVec (drops : Nat → Val → M Unit) (b : Bytes) : M (Array U8) := do
  let v ← asRef b
  drop drops b
  pure v

@[simp] theorem clone_static (p : Ptr) (n : Nat) : clone ⟨p, n, .static⟩ = pure ⟨p, n, .static⟩ :=
  rfl

@[simp] theorem drop_static (drops : Nat → Val → M Unit) (p : Ptr) (n : Nat) :
    drop drops ⟨p, n, .static⟩ = pure () := rfl

/-- An empty range has no effect but its two checks: no clone, no count. -/
theorem slice_empty (b : Bytes) (i : Nat) (h : i ≤ b.len) :
    slice b i (some i) = pure (emptyAt ((b.ptr.address + i) % 2 ^ 64)) := by
  simp [slice, massert, h]

end Bytes

/--
The destructors of the owners of `Bytes::from_owner`, by type tag: the drop that takes the
count of an `owner` kind to 0 runs `dropOwner tag value`. The crate that calls
`from_owner` gives the instance (its generated `ownerDrops`). Generated code of every crate
takes it as an instance argument wherever it drops a `Bytes`, so a theorem about a crate
below the runtime holds for every instance.
-/
class OwnerDrops where
  dropOwner : Nat → Val → M Unit

/--
The destructors of the owner types that no generated table decodes: a caller's type given to
`Bytes::from_owner`, or one of a crate that is not generated. Rust runs that type's `Drop`, which
the model does not know: each is the uninterpreted `Std.unknown_drop` of the tag and the owner.
The table of a crate runs them at every tag it does not decode.
-/
def callerOwners : OwnerDrops := ⟨fun tag v => Commonware.Std.unknown_drop (tag, v)⟩

/-- `Drop for Bytes`: `Bytes.drop` with the destructors of the owners. -/
instance _root_.Commonware.RawBytes.instDestructBytesOfOwnerDrops [OwnerDrops] : core.marker.Destruct Bytes := ⟨Bytes.drop OwnerDrops.dropOwner⟩

namespace Bytes

/--
`Bytes::from_owner(owner)`: the owner moves into a box counted from 1, then the view is the
slice its `as_ref` returns, at that slice's address. `asRefAt` is the generated companion of
the owner type's `as_ref`: the same body, ending in `fromRawPartsAt` where `as_ref` ends in
`from_raw_parts`. `tag` names the owner type for `drop`. Until `as_ref` returns, a `Bytes`
with an empty view holds the box (bytes.rs `from_owner`: "We rely on Bytes's Drop impl to clean
up memory should `.as_ref()` panic"), so a panic of `as_ref` unwinds through its drop: the count
goes from 1 to 0 and the destructor of the owner runs, by its tag.
-/
def fromOwner {T : Type} [Cell T] [OwnerDrops] (asRefAt : T → M (Ptr × Nat)) (tag : Nat)
    (owner : T) : M Bytes := do
  let c ← Atomic.new (⟨1⟩ : Usize)
  let held : Bytes := ⟨Ptr.dangling 1, 0, .owner tag (Cell.enc owner) c⟩
  let (p, n) ← M.unwinding [drop OwnerDrops.dropOwner held] (asRefAt owner)
  pure ⟨p, n, held.kind⟩

end Bytes

end Commonware.RawBytes

