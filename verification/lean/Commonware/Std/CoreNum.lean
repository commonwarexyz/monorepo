import Commonware.Core.Prelude

/-!
# Hand models of integer methods and slices

`[T; N]`, `[T]` and `Vec<T>` are all `Array T`. A length is a `Usize`.
-/

/-- `u64::checked_add`: `None` on overflow. -/
def core.num.U64.checked_add (self rhs : U64) : M (Option U64) :=
  pure (if self.toNat + rhs.toNat < 2 ^ 64 then some (self + rhs) else none)

theorem core.num.U64.checked_add_eq (self rhs : U64) :
    core.num.U64.checked_add self rhs
      = pure (if self.toNat + rhs.toNat < 2 ^ 64 then some (self + rhs) else none) := rfl

/-- `u64::checked_mul`: `None` on overflow. -/
def core.num.U64.checked_mul (self rhs : U64) : M (Option U64) :=
  pure (if self.toNat * rhs.toNat < 2 ^ 64 then some (self * rhs) else none)

theorem core.num.U64.checked_mul_eq (self rhs : U64) :
    core.num.U64.checked_mul self rhs
      = pure (if self.toNat * rhs.toNat < 2 ^ 64 then some (self * rhs) else none) := rfl

/-- `u64::saturating_sub`: zero instead of underflow. -/
def core.num.U64.saturating_sub (self rhs : U64) : M U64 :=
  pure (if rhs ≤ self then self - rhs else 0)

theorem core.num.U64.saturating_sub_eq (self rhs : U64) :
    core.num.U64.saturating_sub self rhs = pure (if rhs ≤ self then self - rhs else 0) := rfl

/-- `u64::is_multiple_of`. Zero is a multiple only of zero. -/
def core.num.U64.is_multiple_of (self rhs : U64) : M Bool :=
  pure (if rhs == 0 then self == 0 else self % rhs == 0)

theorem core.num.U64.is_multiple_of_eq (self rhs : U64) :
    core.num.U64.is_multiple_of self rhs
      = pure (if rhs == 0 then self == 0 else self % rhs == 0) := rfl

/-- `u32::is_power_of_two`. -/
def core.num.U32.is_power_of_two (self : U32) : M Bool :=
  pure (self != 0 && (self &&& (self - 1)) == 0)

theorem core.num.U32.is_power_of_two_eq (self : U32) :
    core.num.U32.is_power_of_two self = pure (self != 0 && (self &&& (self - 1)) == 0) := rfl

/-- Length of a slice as the extractor reads it from slice metadata. -/
def core.slice.raw_len {T : Type} (a : Array T) : Usize :=
  ⟨a.size.toUInt64⟩

/-- `<[T]>::len`. -/
def core.slice.Slice.len {T : Type} (self : Array T) : M Usize :=
  pure (core.slice.raw_len self)

theorem core.slice.Slice.len_eq {T : Type} (self : Array T) :
    core.slice.Slice.len self = pure (core.slice.raw_len self) := rfl

/-- `a[i]` as a read. Panics when the index is out of bounds. -/
def core.slice.index_usize {T : Type} (a : Array T) (i : Usize) : M T :=
  match a[i.val.toNat]? with
  | some x => pure x
  | none => M.panic

theorem core.slice.index_usize_eq {T : Type} (a : Array T) (i : Usize) :
    core.slice.index_usize a i
      = (match a[i.val.toNat]? with
        | some x => pure x
        | none => M.panic) := rfl

/-- `a[i] = v`. Panics when the index is out of bounds. -/
def core.slice.set_usize {T : Type} (a : Array T) (i : Usize) (v : T) : M (Array T) :=
  if h : i.val.toNat < a.size then pure (a.set i.val.toNat v h) else M.panic

theorem core.slice.set_usize_eq {T : Type} (a : Array T) (i : Usize) (v : T) :
    core.slice.set_usize a i v
      = if h : i.val.toNat < a.size then pure (a.set i.val.toNat v h) else M.panic := rfl

/--
A `&mut [T]` used as a value: the array it borrows and the start of the window that the
reference still covers. Writers such as `BufMut for &mut [u8]` advance `start`.

```text
 backing  [ written | window still referenced ]
                    ^ start
```
-/
structure core.slice.MutSlice (T : Type) where
  backing : Array T
  start : Nat

/-- The reference to a whole array. -/
def core.slice.MutSlice.new {T : Type} (a : Array T) : core.slice.MutSlice T :=
  ⟨a, 0⟩

/-- The window that the reference still covers, as a slice. -/
def core.slice.MutSlice.view {T : Type} (s : core.slice.MutSlice T) : Array T :=
  s.backing.extract s.start s.backing.size

/-- `usize::checked_add`: `None` on overflow. -/
def core.num.Usize.checked_add (self rhs : Usize) : M (Option Usize) :=
  let s := self.val.toNat + rhs.val.toNat
  pure (if s < 2 ^ 64 then some ⟨s.toUInt64⟩ else none)

theorem core.num.Usize.checked_add_eq (self rhs : Usize) :
    core.num.Usize.checked_add self rhs
      = pure (if self.val.toNat + rhs.val.toNat < 2 ^ 64
          then some ⟨(self.val.toNat + rhs.val.toNat).toUInt64⟩ else none) := rfl

/-- `usize::saturating_sub`: the difference, or zero when it would be negative. -/
def core.num.Usize.saturating_sub (self rhs : Usize) : M Usize :=
  pure ⟨self.val - (if rhs.val ≤ self.val then rhs.val else self.val)⟩

theorem core.num.Usize.saturating_sub_eq (self rhs : Usize) :
    core.num.Usize.saturating_sub self rhs
      = pure ⟨self.val - (if rhs.val ≤ self.val then rhs.val else self.val)⟩ := rfl

/-- `usize::saturating_add`: "Saturating integer addition. Computes `self + rhs`, saturating
at the numeric bounds instead of overflowing." The bound of `usize` is `2 ^ 64 - 1`. -/
def core.num.Usize.saturating_add (self rhs : Usize) : M Usize :=
  pure ⟨(min (self.val.toNat + rhs.val.toNat) (2 ^ 64 - 1)).toUInt64⟩

theorem core.num.Usize.saturating_add_eq (self rhs : Usize) :
    core.num.Usize.saturating_add self rhs
      = pure ⟨(min (self.val.toNat + rhs.val.toNat) (2 ^ 64 - 1)).toUInt64⟩ := rfl

/-- `usize::is_multiple_of`: "Returns `true` if `self` is an integer multiple of `rhs`". Zero
is a multiple of zero only. -/
def core.num.Usize.is_multiple_of (self rhs : Usize) : M Bool :=
  pure (if rhs.val = 0 then self.val == 0 else self.val % rhs.val == 0)

theorem core.num.Usize.is_multiple_of_eq (self rhs : Usize) :
    core.num.Usize.is_multiple_of self rhs
      = pure (if rhs.val = 0 then self.val == 0 else self.val % rhs.val == 0) := rfl

/-- `usize::div_ceil`: the quotient rounded up. "This function will panic if `rhs` is zero." -/
def core.num.Usize.div_ceil (self rhs : Usize) : M Usize :=
  if rhs.val = 0 then M.panic
  else pure ⟨self.val / rhs.val + (if self.val % rhs.val = 0 then 0 else 1)⟩

theorem core.num.Usize.div_ceil_eq (self rhs : Usize) :
    core.num.Usize.div_ceil self rhs
      = if rhs.val = 0 then M.panic
        else pure ⟨self.val / rhs.val + (if self.val % rhs.val = 0 then 0 else 1)⟩ := rfl

/-- `u64::div_ceil`. -/
def core.num.U64.div_ceil (self rhs : U64) : M U64 :=
  if rhs = 0 then M.panic
  else pure (self / rhs + (if self % rhs = 0 then 0 else 1))

theorem core.num.U64.div_ceil_eq (self rhs : U64) :
    core.num.U64.div_ceil self rhs
      = if rhs = 0 then M.panic
        else pure (self / rhs + (if self % rhs = 0 then 0 else 1)) := rfl

/-- `u64::checked_sub`: `None` when the result would be negative. -/
def core.num.U64.checked_sub (self rhs : U64) : M (Option U64) :=
  pure (if rhs ≤ self then some (self - rhs) else none)

theorem core.num.U64.checked_sub_eq (self rhs : U64) :
    core.num.U64.checked_sub self rhs
      = pure (if rhs ≤ self then some (self - rhs) else none) := rfl

/--
`usize::checked_next_multiple_of`: "the smallest value greater than or equal to `self` that
is a multiple of `rhs`. Returns `None` if `rhs` is zero or the operation would result in
overflow."
-/
def core.num.Usize.checked_next_multiple_of (self rhs : Usize) : M (Option Usize) :=
  if rhs.val = 0 then pure none
  else
    let r := self.val.toNat % rhs.val.toNat
    let next := if r = 0 then self.val.toNat else self.val.toNat + (rhs.val.toNat - r)
    pure (if next < 2 ^ 64 then some ⟨next.toUInt64⟩ else none)

theorem core.num.Usize.checked_next_multiple_of_eq (self rhs : Usize) :
    core.num.Usize.checked_next_multiple_of self rhs
      = if rhs.val = 0 then pure none
        else
          let r := self.val.toNat % rhs.val.toNat
          let next := if r = 0 then self.val.toNat else self.val.toNat + (rhs.val.toNat - r)
          pure (if next < 2 ^ 64 then some ⟨next.toUInt64⟩ else none) := rfl

/-- `[T]::is_empty`. -/
def core.slice.Slice.is_empty {T : Type} (self : Array T) : M Bool :=
  pure (self.size == 0)

theorem core.slice.Slice.is_empty_eq {T : Type} (self : Array T) :
    core.slice.Slice.is_empty self = pure (self.size == 0) := rfl

/-- `[T]::split_at`: the two parts at `mid`. "Panics if `mid > len`." -/
def core.slice.Slice.split_at {T : Type} (self : Array T) (mid : Usize) : M (Array T × Array T) :=
  if mid.val.toNat ≤ self.size then
    pure (self.extract 0 mid.val.toNat, self.extract mid.val.toNat self.size)
  else M.panic

theorem core.slice.Slice.split_at_eq {T : Type} (self : Array T) (mid : Usize) :
    core.slice.Slice.split_at self mid
      = if mid.val.toNat ≤ self.size then
          pure (self.extract 0 mid.val.toNat, self.extract mid.val.toNat self.size)
        else M.panic := rfl

/--
`[T]::copy_from_slice`: "Copies all elements from `src` into `self`". "This function will
panic if the two slices have different lengths." The new slice comes back after the result.
-/
def core.slice.Slice.copy_from_slice {T : Type} (self : Array T) (src : Array T) :
    M (Unit × Array T) :=
  if self.size = src.size then pure ((), src) else M.panic

theorem core.slice.Slice.copy_from_slice_eq {T : Type} (self : Array T) (src : Array T) :
    core.slice.Slice.copy_from_slice self src
      = if self.size = src.size then pure ((), src) else M.panic := rfl


/--
`u64::saturating_mul`: "Saturating integer multiplication. Computes `self * rhs`, saturating
at the numeric bounds instead of overflowing."
-/
def core.num.U64.saturating_mul (self rhs : U64) : M U64 :=
  pure (if self.toNat * rhs.toNat < 2 ^ 64 then self * rhs else 18446744073709551615)

theorem core.num.U64.saturating_mul_eq (self rhs : U64) :
    core.num.U64.saturating_mul self rhs
      = pure (if self.toNat * rhs.toNat < 2 ^ 64 then self * rhs else 18446744073709551615) :=
  rfl

/--
`usize::next_multiple_of`: "Calculates the smallest value greater than or equal to `self` that
is a multiple of `rhs`." "This function will panic if `rhs` is zero." "On overflow, this
function will panic if overflow checks are enabled". Extraction runs with overflow checks on.
-/
def core.num.Usize.next_multiple_of (self rhs : Usize) : M Usize :=
  if rhs.val = 0 then M.panic
  else
    let r := self.val.toNat % rhs.val.toNat
    let next := if r = 0 then self.val.toNat else self.val.toNat + (rhs.val.toNat - r)
    if next < 2 ^ 64 then pure ⟨next.toUInt64⟩ else M.panic

theorem core.num.Usize.next_multiple_of_eq (self rhs : Usize) :
    core.num.Usize.next_multiple_of self rhs
      = if rhs.val = 0 then M.panic
        else
          let r := self.val.toNat % rhs.val.toNat
          let next := if r = 0 then self.val.toNat else self.val.toNat + (rhs.val.toNat - r)
          if next < 2 ^ 64 then pure ⟨next.toUInt64⟩ else M.panic := rfl

/-- `[T]::first`: "Returns the first element of the slice, or `None` if it is empty." -/
def core.slice.Slice.first {T : Type} (self : Array T) : M (Option T) :=
  pure self[0]?

theorem core.slice.Slice.first_eq {T : Type} (self : Array T) :
    core.slice.Slice.first self = pure self[0]? := rfl

/--
`[T]::sort_unstable`: "Sorts the slice in ascending order without preserving the initial order
of equal elements." The model is a merge sort under the Lean `Ord`. It is right for a type
whose equal elements are identical, such as the integers: for any other type Rust may leave
equal elements in another order, and the extractor rejects such a call (`exact.rs`). The
sorted slice comes back after the result.
-/
def core.slice.Slice.sort_unstable {T : Type} [Ord T] (self : Array T) : M (Unit × Array T) :=
  pure ((), (self.toList.mergeSort fun x y => compare x y != .gt).toArray)

theorem core.slice.Slice.sort_unstable_eq {T : Type} [Ord T] (self : Array T) :
    core.slice.Slice.sort_unstable self
      = pure ((), (self.toList.mergeSort fun x y => compare x y != .gt).toArray) := rfl

/-- The sorted slice holds the elements of the slice it was given. -/
theorem core.slice.Slice.sort_unstable_perm {T : Type} [Ord T] (self : Array T) :
    ∃ a', core.slice.Slice.sort_unstable self = pure ((), a') ∧ a'.toList.Perm self.toList :=
  ⟨_, rfl, by simpa using List.mergeSort_perm self.toList _⟩


/--
`u64::wrapping_add`: "Wrapping (modular) addition. Computes `self + rhs`, wrapping around at
the boundary of the type."
-/
def core.num.U64.wrapping_add (self rhs : U64) : M U64 :=
  pure (self + rhs)

theorem core.num.U64.wrapping_add_eq (self rhs : U64) :
    core.num.U64.wrapping_add self rhs = pure (self + rhs) := rfl

/--
`u64::wrapping_mul`: "Wrapping (modular) multiplication. Computes `self * rhs`, wrapping
around at the boundary of the type."
-/
def core.num.U64.wrapping_mul (self rhs : U64) : M U64 :=
  pure (self * rhs)

theorem core.num.U64.wrapping_mul_eq (self rhs : U64) :
    core.num.U64.wrapping_mul self rhs = pure (self * rhs) := rfl

/--
`usize::saturating_mul` (core/src/num/uint_macros.rs 2679-2684): "Saturating integer
multiplication. Computes `self * rhs`, saturating at the numeric bounds instead of overflowing."
-/
def core.num.Usize.saturating_mul (self rhs : Usize) : M Usize :=
  pure (if self.val.toNat * rhs.val.toNat < 2 ^ 64 then self * rhs else ⟨18446744073709551615⟩)

theorem core.num.Usize.saturating_mul_eq (self rhs : Usize) :
    core.num.Usize.saturating_mul self rhs
      = pure (if self.val.toNat * rhs.val.toNat < 2 ^ 64 then self * rhs
        else ⟨18446744073709551615⟩) := rfl

/--
`usize::next_power_of_two` (core/src/num/uint_macros.rs 3989-4019): "Returns the smallest power of
two greater than or equal to `self`." Past `2^63` there is none: "it panics in debug mode and the
return value is wrapped to 0 in release mode". The function inherits the overflow checks of its
caller (`rustc_inherit_overflow_checks`), and extraction runs with overflow checks on.
-/
def core.num.Usize.next_power_of_two (self : Usize) : M Usize :=
  if self.val.toNat ≤ 2 ^ 63 then pure ⟨(Nat.nextPowerOfTwo self.val.toNat).toUInt64⟩
  else M.panic

theorem core.num.Usize.next_power_of_two_eq (self : Usize) :
    core.num.Usize.next_power_of_two self
      = if self.val.toNat ≤ 2 ^ 63 then pure ⟨(Nat.nextPowerOfTwo self.val.toNat).toUInt64⟩
        else M.panic := rfl

/--
`<[T]>::reverse` (core/src/slice/mod.rs 979-1020): "Reverses the order of elements in the slice,
in place." It swaps the two halves element by element and calls no code of the element type.
-/
def core.slice.Slice.reverse {T : Type} (self : Array T) : M (Unit × Array T) :=
  pure ((), self.reverse)

theorem core.slice.Slice.reverse_eq {T : Type} (self : Array T) :
    core.slice.Slice.reverse self = pure ((), self.reverse) := rfl
