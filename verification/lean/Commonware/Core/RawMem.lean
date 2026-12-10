import Commonware.Core.RawPtr
import Commonware.Core.Loop

/-!
# Raw memory: allocations as cells of the world

Each allocation is one cell of the world that holds an `Alloc`. Byte allocations keep one
`Option U8` per byte: `none` is a byte that was never written. A typed allocation holds one
encoded value and the tag of its Rust type: what `Box::into_raw` put there.

```text
 Rust                                       meaning here           undefined when
 alloc(l), alloc_zeroed(l)                  alloc l zeroed         l invalid or size 0
 dealloc(p, l)                              dealloc p l            p is not the base of a live
                                                                   heap allocation made with l
 handle_alloc_error(l)                      M.abort                never
 p.add(n), p.sub(n)                         add p n, sub p n       n > 0 and the allocation is
                                                                   dead or the result outside it
 slice::from_raw_parts(p, n): &[u8]         fromRawParts p n       null, or n > 0 and a byte
                                                                   dead, out of bounds or unwritten
 slice::from_raw_parts_mut(p, n)            fromRawPartsMut p n    as above, or n > 0 read-only
 ptr::write_bytes(p, v, n)                  writeBytes p v n       null, or n > 0 and not
                                                                   live, writable, in bounds
 copy_nonoverlapping(s.as_ptr(), p, n)      copyFromValue s p n    n > s.len, or as writeBytes
 copy_nonoverlapping(p, d.as_mut_ptr(), n)  copyToValue p d n      n > d.len, or as
                                                                   from_raw_parts
 Vec::as_mut_ptr on a forgotten Vec         adoptVec v cap         v.len > cap
 <[u8]>::as_ptr on a &'static [u8]          staticSlice v          v longer than isize::MAX
                                                                   (no such slice exists),
                                                                   writes and dealloc through it
 Box::into_raw(b)                           boxIntoRaw ty x l      l invalid (no type has it)
 &*p, NonNull::as_ref                       derefShared ty p       not the start of a live value
                                                                   of type ty
 a use of that reference (field, atomic)    touch ty p             as derefShared
 NonNull::drop_in_place(p)                  dropInPlace ty p drop  as derefShared, or read-only
 atomic::fence(o)                           fence o                never (panics on Relaxed)
 AtomicPtr::compare_exchange                ptrCompareExchange     never (panics on a failure
                                                                   ordering Release or AcqRel)
```

Zero-sized accesses follow `core::ptr`: "For memory accesses of size zero, every non-null
pointer is valid for reads/writes". A zero-sized `Box` allocates nothing.

What this does not check, each a limit of the semantics stated with its evidence in the design
notes: data races on plain bytes and weak memory (every operation is one effect in one
sequentially consistent order), the aliasing rules of Stacked and Tree Borrows (a slice value
is a copy without provenance, so a `copy_nonoverlapping` between a slice value and an
overlapping raw region is not seen), and allocation failure (`alloc` never fails, as the
std `Vec` model). Live allocations may get overlapping addresses: no reached code compares
addresses of two live allocations, and the overlap only adds behaviours.
-/

namespace Commonware.Raw

open Commonware.Sync

/-- The digits of a list of characters in base 0x110000, below a leading 1. -/
def typeTagDigits : List Char → Nat
  | [] => 1
  | c :: cs => typeTagDigits cs * 0x110000 + c.toNat

/--
The tag of a Rust data type in typed memory, from its crate name and def path, for example
`typeTag "commonware_runtime::iobuf::owner::Record"`. Distinct paths have distinct tags
(`typeTag_inj`), so two types never share one.
-/
def typeTag (path : String) : Nat := typeTagDigits path.toList

private theorem char_toNat_lt (c : Char) : c.toNat < 0x110000 := by
  have h := c.valid
  simp only [Char.toNat]
  unfold UInt32.isValidChar Nat.isValidChar at h
  omega

private theorem typeTagDigits_pos (l : List Char) : 1 ≤ typeTagDigits l := by
  cases l with
  | nil => simp [typeTagDigits]
  | cons c cs =>
    have := typeTagDigits_pos cs
    simp only [typeTagDigits]
    omega

private theorem typeTagDigits_inj : ∀ {a b : List Char}, typeTagDigits a = typeTagDigits b → a = b
  | [], [], _ => rfl
  | [], d :: ds, h => by
    have := typeTagDigits_pos ds
    simp only [typeTagDigits] at h
    omega
  | c :: cs, [], h => by
    have := typeTagDigits_pos cs
    simp only [typeTagDigits] at h
    omega
  | c :: cs, d :: ds, h => by
    simp only [typeTagDigits] at h
    have hc := char_toNat_lt c
    have hd := char_toNat_lt d
    have h1 : c.toNat = d.toNat := by omega
    have h2 : typeTagDigits cs = typeTagDigits ds := by omega
    have : c = d := Char.ext (UInt32.toNat_inj.mp h1)
    rw [this, typeTagDigits_inj h2]

/-- Two paths have one tag only if they are one path. -/
@[simp] theorem typeTag_inj {a b : String} : typeTag a = typeTag b ↔ a = b :=
  ⟨fun h => String.toList_inj.mp (typeTagDigits_inj h), fun h => h ▸ rfl⟩

/-- What an allocation holds: bytes, or one typed value with its type tag. -/
inductive Content where
  | bytes (b : List (Option U8))
  /--
  `v = none` after `drop_in_place`. `ty` names the Rust type: the extractor gives each boxed
  type `typeTag` of its def path.
  -/
  | typed (ty : Nat) (v : Option Val)
  deriving DecidableEq, Repr, Inhabited

/--
One allocation. `heap` marks memory of the global allocator, which `dealloc` may free. A
read-only allocation is memory that Rust only reaches through shared references.
-/
structure Alloc where
  base : Nat
  layout : Layout
  live : Bool
  writable : Bool
  heap : Bool
  content : Content
  deriving DecidableEq, Repr, Inhabited


/-- An allocation as it is stored: a nest of pairs and sums. -/
def Alloc.toTuple (x : Alloc) :
    Nat × Layout × Bool × Bool × Bool × (List (Option U8) ⊕ (Nat × Option Val)) :=
  (x.base, x.layout, x.live, x.writable, x.heap,
    match x.content with
    | .bytes b => .inl b
    | .typed ty v => .inr (ty, v))

/-- The allocation that `toTuple` stored. -/
def Alloc.ofTuple
    (t : Nat × Layout × Bool × Bool × Bool × (List (Option U8) ⊕ (Nat × Option Val))) :
    Alloc :=
  { base := t.1, layout := t.2.1, live := t.2.2.1, writable := t.2.2.2.1, heap := t.2.2.2.2.1,
    content := match t.2.2.2.2.2 with
      | .inl b => .bytes b
      | .inr (ty, v) => .typed ty v }

@[simp] theorem Alloc.ofTuple_toTuple (x : Alloc) : Alloc.ofTuple x.toTuple = x := by
  cases x with
  | mk b l lv w h c => cases c <;> rfl

instance : Cell Alloc where
  enc x := Cell.enc x.toTuple
  dec v := (Cell.dec v).map Alloc.ofTuple
  dec_enc x := by simp

/-- The allocation of a cell. Allocation cells are only made here, so they always decode. -/
def load (a : Nat) : M Alloc := readCell a

/-- Replace the allocation of a cell. -/
def store (a : Nat) (x : Alloc) : M Unit := do
  let _ ← swapCell a x
  pure ()

/--
A base address for an allocation of layout `l` (`l.size > 0`, valid), from an oracle answer
`k`: a multiple of the alignment in `[align, usize::MAX - size]`. So `base != 0` and
`base + size <= usize::MAX`, as `core::ptr` guarantees, and every such base is possible.
-/
def place (l : Layout) (k : Nat) : Nat :=
  l.align * (1 + k % max ((usizeMax - l.size) / l.align) 1)

/-- A new allocation cell with a drawn base. Returns the pointer to its first byte. -/
def fresh (l : Layout) (writable heap : Bool) (c : Content) : M Ptr := do
  let base := place l (← M.draw)
  let a ← newCell ({ base, layout := l, live := true, writable, heap, content := c } : Alloc)
  pure (.into a base l.size 0)

/--
`alloc` and `alloc_zeroed`: "undefined behavior can result if the caller does not ensure that
layout has non-zero size". Fresh bytes are never written, or zero for `alloc_zeroed`.
-/
def alloc (l : Layout) (zeroed : Bool) : M Ptr :=
  if l.valid && 0 < l.size then
    fresh l true true (.bytes (List.replicate l.size (if zeroed then some 0 else none)))
  else M.ub

/--
`dealloc(ptr, layout)`: "ptr must denote a block of memory currently allocated via this
allocator, and layout must be the same layout that was used to allocate that block". A
zero-sized layout never denotes an allocated block.
-/
def dealloc (p : Ptr) (l : Layout) : M Unit := do
  match p with
  | .into a b s 0 =>
    let x ← load a
    if x.live && x.heap && x.base == b && x.layout == l && s == l.size && 0 < l.size then
      store a { x with live := false, content := .bytes [] }
    else M.ub
  | _ => M.ub

/-- `alloc::handle_alloc_error`: "The default behavior is to print a message to standard error
and abort the process". -/
def handleAllocError {α : Type} (_ : Layout) : M α := M.abort

/--
`p.add(n)` on a byte pointer: "If the computed offset is non-zero, then self must be derived
from a pointer to some allocation, and the entire memory range between self and the result
must be in bounds of that allocation". An allocation is a live one: Miri reports arithmetic on
a freed allocation. A zero offset is allowed on any pointer.
-/
def add (p : Ptr) (n : Nat) : M Ptr :=
  if n = 0 then pure p
  else
    match p with
    | .into a b s o => do
      if (← load a).live && o + n ≤ s then pure (.into a b s (o + n)) else M.ub
    | .addr _ => M.ub

/-- `p.sub(n)` on a byte pointer, with the condition of `add`. -/
def sub (p : Ptr) (n : Nat) : M Ptr :=
  if n = 0 then pure p
  else
    match p with
    | .into a b s o => do
      if (← load a).live && n ≤ o then pure (.into a b s (o - n)) else M.ub
    | .addr _ => M.ub

/-- The stored bytes `[off, off + n)` of a live byte allocation, `none` when out of bounds. -/
def Alloc.region (x : Alloc) (off n : Nat) : Option (List (Option U8)) :=
  match x.content with
  | .bytes bs => if x.live && off + n ≤ bs.length then some ((bs.drop off).take n) else none
  | .typed _ _ => none

/-- Every byte was written: the bytes, else `none`. -/
def allInit : List (Option U8) → Option (List U8)
  | [] => some []
  | b :: bs => do
    let x ← b
    let xs ← allInit bs
    pure (x :: xs)

/-- The stored bytes of `[p, p + n)`. A zero-sized read needs only a non-null pointer. -/
def readRegion (p : Ptr) (n : Nat) : M (List (Option U8)) :=
  if n = 0 then (if p.isNull then M.ub else pure [])
  else
    match p with
    | .into a _ _ o => do
      match (← load a).region o n with
      | some r => pure r
      | none => M.ub
    | .addr _ => M.ub

/-- Store `data` at `p`: live, writable and large enough. A zero-sized write needs only a
non-null pointer. -/
def writeRegion (p : Ptr) (data : List (Option U8)) : M Unit :=
  if data.isEmpty then (if p.isNull then M.ub else pure ())
  else
    match p with
    | .into a _ _ o => do
      let x ← load a
      match x.content with
      | .bytes bs =>
        if x.live && x.writable && o + data.length ≤ bs.length then
          store a { x with content := .bytes (bs.take o ++ data ++ bs.drop (o + data.length)) }
        else M.ub
      | .typed _ _ => M.ub
    | .addr _ => M.ub

/--
`slice::from_raw_parts(p, n)` for `u8`: "data must be non-null", "valid for reads for
len * size_of::<T>() many bytes" and "must point to len consecutive properly initialized
values of type T". The slice value is a copy, so a byte that was never written is undefined
behaviour here, where the reference is made.
-/
def fromRawParts (p : Ptr) (n : Nat) : M (Array U8) := do
  if n > isizeMax then M.ub
  else
    match allInit (← readRegion p n) with
    | some v => pure v.toArray
    | none => M.ub

/--
`slice::from_raw_parts_mut(p, n)` for `u8`: the bytes, as `fromRawParts`, and the write-back
that stores the slice when the borrow ends. A non-empty slice needs writable memory. A slice
keeps its length, so a write-back of another length cannot happen and is undefined behaviour.
-/
def fromRawPartsMut (p : Ptr) (n : Nat) : M (Array U8 × (Array U8 → M Unit)) := do
  let v ← fromRawParts p n
  if n = 0 then pure (v, fun w => if w.size = 0 then pure () else M.ub)
  else
    match p with
    | .into a _ _ _ => do
      if !(← load a).writable then M.ub
      else pure (v, fun w => if w.size = n then writeRegion p (w.toList.map some) else M.ub)
    | .addr _ => M.ub

/-- `ptr::write_bytes(p, v, n)` for `u8`: "dst must be valid for writes of count bytes". -/
def writeBytes (p : Ptr) (v : U8) (n : Nat) : M Unit :=
  writeRegion p (List.replicate n (some v))

/--
`copy_nonoverlapping(src.as_ptr(), dst, n)` where `src` is a slice value: "src must be valid for
reads of count bytes", "dst must be valid for writes of count bytes".
-/
def copyFromValue (src : Array U8) (dst : Ptr) (n : Nat) : M Unit :=
  if n ≤ src.size then writeRegion dst ((src.toList.take n).map some) else M.ub

/--
`copy_nonoverlapping(src, dst.as_mut_ptr(), n)` where `dst` is a mutable slice value: the new
value of `dst`. A byte that was never written cannot be stored in a `[u8]` value, so it is
undefined behaviour here. Rust only makes the later read of that byte undefined.
-/
def copyToValue (src : Ptr) (dst : Array U8) (n : Nat) : M (Array U8) := do
  if n ≤ dst.size then
    match allInit (← readRegion src n) with
    | some v => pure (v.toArray ++ dst.extract n dst.size)
    | none => M.ub
  else M.ub

/--
`Vec::<u8>::as_mut_ptr` on a vector that is never used again (it sits in `ManuallyDrop`): its
buffer becomes a heap allocation of `cap` bytes at alignment 1, which the new owner frees with
that layout. `Vec` documents: "the `Vec::capacity` method returns a value that is at least the
requested capacity and not more than the allocated capacity", and a vector of capacity 0 does
not allocate. Bytes past the length were never written. A vector without capacity owns no
allocation and its pointer is dangling.
-/
def adoptVec (v : Array U8) (cap : Nat) : M Ptr :=
  if v.size ≤ cap && cap ≤ isizeMax then
    if cap = 0 then pure (Ptr.dangling 1)
    else
      fresh ⟨cap, 1⟩ true true (.bytes (v.toList.map some ++ List.replicate (cap - v.size) none))
  else M.ub

/--
`Box::into_raw(Box::new(x))` for a value of the type with tag `ty` and layout `l`: a heap
allocation that holds `x`. `Box` documents: "For non-zero-sized values, a `Box<T, A>` will
use its allocator of type `A` for its allocation", "For zero-sized values, a `Box<T, A>` may
use any sufficiently aligned non-null pointer". So a zero-sized box allocates nothing: its
pointer is dangling. The layout of every Rust type is valid ("size, when rounded up to the
nearest multiple of align, must not overflow isize"), so an invalid `l` names no type.
-/
def boxIntoRaw {T : Type} [Cell T] (ty : Nat) (x : T) (l : Layout) : M Ptr :=
  if l.valid then
    if l.size = 0 then pure (Ptr.dangling l.align)
    else fresh l true true (.typed ty (some (Cell.enc x)))
  else M.ub

/--
`<[u8]>::as_ptr` on a slice of type `&'static [u8]`, as `IoBuf::from_static` and
`Bytes::from_static` take it. The memory lives for the rest of the program, and "the memory
the pointer (non-transitively) points to is never written to". So a fresh read-only
allocation outside the heap holds the bytes: a write or a `dealloc` through the pointer is
undefined. An empty slice gives a dangling pointer: every non-null pointer is valid for an
access of size zero. Rust may give equal slices one address. Here each call gets its own, and
no reached code compares such addresses. A slice has at most `isize::MAX` bytes
(`slice::from_raw_parts`: "the total size of the slice must be no larger than isize::MAX"), so
a longer array is no slice.
-/
def staticSlice (v : Array U8) : M Ptr :=
  if v.size ≤ isizeMax then
    if v.size = 0 then pure (Ptr.dangling 1)
    else fresh ⟨v.size, 1⟩ false false (.bytes (v.toList.map some))
  else M.ub

/--
The value of type `ty` that `p` points to: "the pointer must be properly aligned", "it must be
dereferenceable" and "must point to a valid value of type T". Only the start of a boxed value
is supported: the extractor rejects a raw pointer to a field.
-/
def readTyped {T : Type} [Cell T] (ty : Nat) (p : Ptr) : M (Nat × Alloc × T) := do
  match p with
  | .into a b _ 0 =>
    let x ← load a
    match x.live, x.base == b, x.content with
    | true, true, .typed ty' (some v) =>
      if ty' = ty then
        match Cell.dec v with
        | some t => pure (a, x, t)
        | none => M.ub
      else M.ub
    | _, _, _ => M.ub
  | _ => M.ub

/--
`&*p` and `NonNull::as_ref`: a shared borrow of a typed allocation is a copy of its value. A
cell inside the value (an atomic) is a handle, so later changes to it are seen through the
copy. The copy does not check that the value outlives the reference: `touch` does, at each
use.
-/
def derefShared {T : Type} [Cell T] (ty : Nat) (p : Ptr) : M T := do
  let (_, _, t) ← readTyped (T := T) ty p
  pure t

/--
A use of a reference that `derefShared ty p` made: a read of a field, or an atomic operation
on a cell inside the value. The value must still be valid where the reference is used
("the pointer must point to a valid value of type T" for the whole lifetime of the borrow),
so the extractor keeps such a reference as the pair `(p, ty)` and emits `touch ty p` before
each use. Undefined when `p` is no longer the start of a live value with tag `ty`.
-/
def touch (ty : Nat) (p : Ptr) : M Unit := do
  match p with
  | .into a b _ 0 =>
    let x ← load a
    match x.live, x.base == b, x.content with
    | true, true, .typed ty' (some _) => if ty' = ty then pure () else M.ub
    | _, _, _ => M.ub
  | _ => M.ub

/--
`NonNull::drop_in_place`: "ptr must be valid for both reads and writes" and point to a valid
value. Runs the destructor of the value and leaves the memory without a value.
-/
def dropInPlace {T : Type} [Cell T] (ty : Nat) (p : Ptr) (drop : T → M Unit) : M Unit := do
  let (a, x, t) ← readTyped (T := T) ty p
  if x.writable then
    store a { x with content := .typed ty none }
    drop t
  else M.ub

/-- `atomic::fence`: "Panics if order is Relaxed". Every operation is sequentially consistent
here, so a fence orders nothing more. -/
def fence (order : AtomicOrdering) : M Unit := massert (order != .Relaxed)

/--
`AtomicPtr::compare_exchange`: one step that stores `new` when the address in the cell equals
the address of `current`. Rust compares pointers by address. It panics when the failure
ordering is `Release` or `AcqRel`.
-/
def ptrCompareExchange (c : Atomic Ptr) (current new : Ptr)
    (_success failure : AtomicOrdering) : M (core.result.Result Ptr Ptr) := do
  massert failure.validLoad
  match ← M.cell (.upd c.id (.casFst (.int current.address) (Cell.enc new))) with
  | none => M.panic
  | some v =>
    let old ← decode (T := Ptr) (some v)
    if old.address = current.address then pure (.Ok old) else pure (.Err old)

end Commonware.Raw
