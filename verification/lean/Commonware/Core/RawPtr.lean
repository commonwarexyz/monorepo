import Commonware.Core.Sync

/-!
# Raw pointers: the meaning of Rust pointer values

The pointer values that Commonware's unsafe code uses. Memory is in `Core/RawMem.lean`, and so
is every operation whose rule depends on memory (`add`, `sub`, accesses). A pointer names an
allocation, it never carries bytes.

```text
 Ptr = addr n                 no provenance. null is addr 0. ptr::without_provenance_mut n,
                              NonNull::dangling, a packed owner descriptor
     | into a base size off   provenance of allocation a (a cell of the world). base and
                              size are fixed facts of a, off is the byte offset

 Rust                                   meaning here
 *mut T, *const T, NonNull<T>           Ptr (casts between them are the identity)
 ptr::null_mut()                        addr 0
 ptr::without_provenance_mut(n)         addr n
 p.addr(), p as usize                   base + off, or n
 p.is_null()                            address = 0
 NonNull::new(p)                        none when null
 NonNull::new_unchecked(p)              undefined behaviour when null
 NonNull::dangling()                    addr (align_of T)
```

Every allocation satisfies what `core::ptr` guarantees: `base != 0`, `base + size <= usize::MAX`,
`size <= isize::MAX` (`Raw.place`). So an address is below 2^64 and `addrOf` never wraps. No
int-to-pointer cast with provenance exists in the code, so exposing an address has no effect.
-/

namespace Commonware.Raw

/-- `isize::MAX` on the 64-bit target, the bound of every allocation size. -/
def isizeMax : Nat := 2 ^ 63 - 1

/-- `usize::MAX` on the 64-bit target, the bound of every address. -/
def usizeMax : Nat := 2 ^ 64 - 1

/--
`core::alloc::Layout`: a size and an alignment. `valid` is what `Layout::from_size_align` checks:
"align must not be zero, align must be a power of two, size, when rounded up to the nearest
multiple of align, must not overflow isize".
-/
structure Layout where
  size : Nat
  align : Nat
  deriving DecidableEq, Repr, Inhabited

namespace Layout

/-- The conditions of `Layout::from_size_align`. -/
def valid (l : Layout) : Bool :=
  0 < l.align && l.align &&& (l.align - 1) == 0 && l.size + (l.align - 1) ≤ isizeMax

end Layout

/-- `core::alloc::LayoutError`: the parameters of a layout were out of range. -/
structure LayoutError where
  deriving DecidableEq, Repr, Inhabited

namespace Layout

/-- `Layout::from_size_align`: `Err` when the conditions fail. -/
def fromSizeAlign (size align : Nat) : core.result.Result Layout LayoutError :=
  if (Layout.mk size align).valid then .Ok ⟨size, align⟩ else .Err {}

/-- `Layout::from_size_align_unchecked`: "The caller must ensure that `Layout::from_size_align`
would return `Ok`". Undefined behaviour otherwise. -/
def fromSizeAlignUnchecked (size align : Nat) : M Layout :=
  match fromSizeAlign size align with
  | .Ok l => pure l
  | .Err _ => M.ub

/-- `Layout::array::<u8>(n)`: n bytes at alignment 1. -/
def arrayU8 (n : Nat) : core.result.Result Layout LayoutError := fromSizeAlign n 1

/-- `Layout::size`. A valid layout has a size below `isize::MAX`. -/
def sizeU (l : Layout) : Usize := ⟨l.size.toUInt64⟩

/-- `Layout::align`. A valid layout has an alignment of at most 2^63. -/
def alignU (l : Layout) : Usize := ⟨l.align.toUInt64⟩

end Layout

/-- A raw pointer value. See the module docs. -/
inductive Ptr where
  | addr (n : Nat)
  | into (alloc base size off : Nat)
  deriving DecidableEq, Repr, Inhabited

namespace Ptr

/-- The address: what `addr()` and `p as usize` return. -/
def address : Ptr → Nat
  | addr n => n
  | into _ b _ o => b + o

/-- `ptr::null_mut()`. -/
def null : Ptr := addr 0

/-- `is_null`: the address is 0. -/
def isNull (p : Ptr) : Bool := p.address == 0

/-- `NonNull::<T>::dangling()`: "a dangling, but well-aligned" pointer. -/
def dangling (align : Nat) : Ptr := addr align

/-- `NonNull::new`: `None` for a null pointer. -/
def nonNull? (p : Ptr) : Option Ptr := if p.isNull then none else some p

/-- `NonNull::new_unchecked`: "ptr must be non-null". -/
def nonNullUnchecked (p : Ptr) : M Ptr := if p.isNull then M.ub else pure p

/-- A pointer as it is stored: an address, or the four numbers of a provenance pointer. -/
def toSum : Ptr → Nat ⊕ (Nat × Nat × Nat × Nat)
  | addr n => .inl n
  | into a b s o => .inr (a, b, s, o)

/-- The pointer that `toSum` stored. -/
def ofSum : Nat ⊕ (Nat × Nat × Nat × Nat) → Ptr
  | .inl n => addr n
  | .inr (a, b, s, o) => into a b s o

@[simp] theorem ofSum_toSum (p : Ptr) : ofSum (toSum p) = p := by cases p <;> rfl

end Ptr

/--
A pointer in a cell: the content of an `AtomicPtr` and a field of a boxed record. The address
comes first, so that a compare-exchange can compare addresses in one step
(`CellUpd.casFst`), as Rust compares pointers. A stored pair decodes only when its first
component is the address of its pointer. So the address that a compare-exchange compares is
the address of the pointer that a load of the same cell answers.
-/
instance : Cell Ptr where
  enc p := .pair (.int p.address) (Cell.enc p.toSum)
  dec
    | .pair a v => ((Cell.dec v).map Ptr.ofSum).filter fun p => a == .int p.address
    | _ => none
  dec_enc p := by simp

/-- A value that decodes as the pointer `p` holds the address of `p` first. -/
theorem Ptr.dec_some_pair {v : Val} {p : Ptr} (h : (Cell.dec v : Option Ptr) = some p) :
    ∃ s, v = .pair (.int p.address) s := by
  match v, h with
  | .pair a s, h =>
    have h' := Option.filter_eq_some_iff.mp h
    exact ⟨s, by simpa using h'.2⟩

/-- `Layout` in a cell, as its two numbers. -/
instance : Cell Layout where
  enc l := Cell.enc (l.size, l.align)
  dec v := (Cell.dec v).map fun (p : Nat × Nat) => Layout.mk p.1 p.2
  dec_enc l := by simp

/-- A `usize` from a number at most `usize::MAX`: an address or a size. -/
def usize (n : Nat) : Usize := ⟨n.toUInt64⟩

/-- `p.addr()` and `p as usize`. Addresses are at most `usize::MAX` (`Raw.place`). -/
def addrOf (p : Ptr) : Usize := usize p.address

end Commonware.Raw
