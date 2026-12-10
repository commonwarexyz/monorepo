import Commonware.Core.RawMem

/-!
# Write-only byte regions and slices that keep their address

Rows that `Core/RawMem.lean` does not have. Both are meanings of core and `bytes` items.

```text
 Rust                                          meaning here                undefined when
 UninitSlice::from_raw_parts_mut(p, n)         UninitSlice.fromRawPartsMut n > isize::MAX, null,
                                                                           n > 0 and not live,
                                                                           writable, in bounds
 &mut s[a..b] on &mut UninitSlice              UninitSlice.index           never (panics out of
                                                                           range)
 UninitSlice::copy_from_slice(src)             UninitSlice.copyFromSlice   as copyFromValue
 UninitSlice::new(&mut [u8])                   UninitSlice.ofMutSlice      never
 the slice that an as_ref body returns to      fromRawPartsAt p n          as fromRawParts
 Bytes::from_owner, with its address
 a use of a reference made by &*p, also    Ref.get                     not the start of a live
 after a projection, a downcast or a return                             value of the tag, or a
                                                                        variant it does not have
```

An `UninitSlice` is a pointer and a length. Its bytes need not be written: the type is
`[MaybeUninit<u8>]`, and every write through it stores initialised bytes. `UninitSlice::new`
borrows a `&mut [u8]` value. Here that value moves into a fresh writable allocation for the
time of the borrow, and the end of the borrow reads it back and frees the allocation. The
borrow is exclusive, so nothing else can see the bytes in between.

```text
 &mut [u8] value v --ofMutSlice--> region [ v ] --writes--> region [ v' ] --end--> value v'
                                   (live)                                 (dead)
```
-/

namespace Commonware.Raw

/--
The slice that `slice::from_raw_parts(p, n)` makes, with the pointer it was made from. Same
rule as `fromRawParts`. The extractor emits it only for the slice that an `AsRef<[u8]>` body
returns when `Bytes::from_owner` calls it, since `Bytes` keeps the address of that slice.
-/
def fromRawPartsAt (p : Ptr) (n : Nat) : M (Ptr × Nat) := do
  let _ ← fromRawParts p n
  pure (p, n)

/-- `bytes::buf::UninitSlice` behind a `&mut`: the first byte and the length. -/
structure UninitSlice where
  ptr : Ptr
  len : Nat
  deriving DecidableEq, Repr, Inhabited

namespace UninitSlice

/--
`UninitSlice::from_raw_parts_mut(ptr, len)` builds `slice::from_raw_parts_mut` over
`MaybeUninit<u8>`: "data must be non-null", "valid for both reads and writes for
len * size_of::<T>() many bytes", and "the total size len * size_of::<T>() of the slice must be
no larger than isize::MAX". The bytes need not be initialised. An empty region needs only a
non-null pointer.
-/
def fromRawPartsMut (p : Ptr) (n : Nat) : M UninitSlice := do
  if n > isizeMax then M.ub
  else if n = 0 then (if p.isNull then M.ub else pure ⟨p, 0⟩)
  else
    match p with
    | .into a _ _ o => do
      let x ← load a
      match x.content with
      | .bytes bs =>
        if x.live && x.writable && o + n ≤ bs.length then pure ⟨p, n⟩ else M.ub
      | .typed _ _ => M.ub
    | .addr _ => M.ub

/-- `UninitSlice::len`. -/
def length (s : UninitSlice) : Usize := usize s.len

/-- `UninitSlice::as_mut_ptr`. -/
def asMutPtr (s : UninitSlice) : Ptr := s.ptr

/--
`&mut s[a..b]`: the index impls of `UninitSlice` index the `[MaybeUninit<u8>]` inside, which
panics unless `a <= b <= len`. The result starts `a` bytes further.
-/
def index (s : UninitSlice) (a b : Nat) : M UninitSlice := do
  massert (decide (a ≤ b))
  massert (decide (b ≤ s.len))
  let p ← add s.ptr a
  pure ⟨p, b - a⟩

/--
`UninitSlice::copy_from_slice(src)`: "Panics if self.len() != src.len()". Then a
`copy_nonoverlapping` from the slice value into the region.
-/
def copyFromSlice (s : UninitSlice) (src : Array U8) : M Unit := do
  massert (decide (s.len = src.size))
  copyFromValue src s.ptr src.size

/--
`UninitSlice::new(&mut [u8])`: the slice value goes into a fresh writable allocation that is
not of the heap, so no `dealloc` can free it. The second component ends the borrow: it reads
the bytes back as the new value of the slice and frees the allocation, so a later use of the
region is undefined. An empty slice gives a dangling region.
-/
def ofMutSlice (v : Array U8) : M (UninitSlice × M (Array U8)) := do
  if v.size = 0 then pure (⟨Ptr.dangling 1, 0⟩, pure #[])
  else
    let p ← fresh ⟨v.size, 1⟩ true false (.bytes (v.toList.map some))
    pure (⟨p, v.size⟩, do
      let w ← fromRawParts p v.size
      match p with
      | .into a _ _ _ => do
        let x ← load a
        store a { x with live := false, content := .bytes [] }
        pure w
      | .addr _ => M.ub)

/--
The bytes of a region of `ofMutSlice` while the borrow lasts, read without ending it: what
the slice holds now. A drop of a future that waits while the region is live hands them to the
cleanups of the lender of the slice, then the end of the borrow runs (extractor views.rs). An
empty region reads nothing.
-/
def peek (s : UninitSlice) : M (Array U8) :=
  if s.len = 0 then pure #[] else fromRawParts s.ptr s.len

end UninitSlice

/--
A shared reference that `&*p` or `NonNull::as_ref` made from a raw pointer to a boxed value of
type `R` with tag `tag`, narrowed to a part of type `T` by field projections (`&r.refs`) and
enum downcasts (`&r.storage as External`). Rust requires the value to stay valid for the whole
borrow, so every use reads it again and checks that it is still live (`get`). A function that
returns such a reference returns this value, so the check follows the reference to the caller
(`Owner::refs`, `Owner::storage`). A downcast is partial: `none` is a value of another variant.
-/
structure Ref (R T : Type) where
  ptr : Ptr
  tag : Nat
  proj : R → Option T

namespace Ref

/-- `&*p`: the reference to the whole value. -/
def ofPtr {R : Type} (tag : Nat) (p : Ptr) : Ref R R := ⟨p, tag, some⟩

/-- `&r.f`: a field projection, which reads nothing. -/
def field {R T U : Type} (r : Ref R T) (f : T → U) : Ref R U :=
  ⟨r.ptr, r.tag, fun v => (r.proj v).map f⟩

/-- `&(r as V).f`: a field of one enum variant, which reads nothing. `f` is `none` on the
other variants. -/
def variant {R T U : Type} (r : Ref R T) (f : T → Option U) : Ref R U :=
  ⟨r.ptr, r.tag, fun v => (r.proj v).bind f⟩

/--
A use of the reference: the part, read from a value that must still be live. MIR reaches a
downcast only after testing the discriminant, and a place of a variant the value does not
have is undefined in Rust. So a wrong variant is undefined here too, never a default value.
-/
def get {R T : Type} [Cell R] (r : Ref R T) : M T := do
  let v ← derefShared (T := R) r.tag r.ptr
  match r.proj v with
  | some t => pure t
  | none => M.ub

end Ref

end Commonware.Raw
