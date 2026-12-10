import Commonware.Core.RawMem
import Commonware.Core.RawUninit
import Commonware.Std.BytesRaw
import Commonware.Core.Wp
import Commonware.Core.Footprint
import Commonware.Std.Collections

/-!
# Counterexamples that the memory semantics must get right

Each section is a Rust program, the rule of the Rust documentation it turns on, and what the
model does with it, computed. These are permanent
tests of `Core/RawMem.lean` and of the outcomes in `Core/Run.lean`: a change of the semantics
that breaks one of them changes what Rust means here.

The programs run on `World.init`. The oracle answers of a run are the list given to
`World.init`: the first one places the first allocation.
-/

namespace Commonware.Raw.Counterexamples

open Commonware Commonware.Raw Commonware.Sync

variable {α : Type}

/- The examples that make a `Bytes` with `from_owner` hold for every table of owner destructors:
none of them panics in `as_ref`, where the table would run. -/
variable [Commonware.RawBytes.OwnerDrops]

/-- A run that does not run out of fuel shows the meaning. -/
theorem result_of_run {m : M α} {w : World} (n : Nat) {o : Outcome α} (h : m.run n w = o)
    (ho : o ≠ .div) : m.result w = o := by
  rw [M.result_eq_run m w n (h ▸ ho), h]

/-- The value of a normal return, if the outcome is one. -/
def okVal : Outcome α → Option α
  | .ok a _ => some a
  | _ => none

/-- Type tags of the examples. -/
def tyU8 : Nat := 1
def tyU64 : Nat := 2
def tyUnit : Nat := 3
def tyRecord : Nat := 4

/-! ## Undefined behaviour is not a panic -/

/-- The post that accepts every outcome but a normal return with a false claim. -/
def lax : Post α := { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True }

/--
A defensive panic is accepted by a post that accepts panics: `IoBufMut::put` checks
`cnt > writable` and panics before it copies (buf.rs, `panic_advance`).
-/
theorem panic_accepted (w : World) : wp (M.panic : M α) lax w := by simp [lax]

/-- Undefined behaviour is rejected by that same post: deleting the check above is a bug that
no `wp` fact can hide. -/
theorem ub_rejected (w : World) : ¬ wp (M.ub : M α) lax w := by simp

/-! ## `process::abort` is a crash where it happens -/

/-- `std::process::abort` ends the process at the current world. -/
theorem abort_crashes (w : World) : (M.abort : M α).result w = .crash w := M.result_abort w

/-- A post that rejects crashes rejects an abort: `Owner::clone_shared` aborts on a count past
`MAX_REFCOUNT`, so a theorem with the default crash component proves that it does not. -/
theorem abort_rejected (w : World) : ¬ wp (M.abort : M α) { ok := fun _ _ => True } w := by
  simp

/-! ## Typed allocations check the type -/

/--
`Box::into_raw(Box::new(0u8))`, cast to `*mut u64` and read: "the pointer must point to a valid
value of type T". Undefined behaviour.
-/
def confuse : M U64 := do
  let p ← boxIntoRaw tyU8 (0 : U8) ⟨1, 1⟩
  derefShared (T := U64) tyU64 p

theorem confuse_ub : confuse.result (World.init []) = .ub := result_of_run 10 rfl nofun

/-- The same read at the right type returns the value. -/
def readBack : M U8 := do
  let p ← boxIntoRaw tyU8 (7 : U8) ⟨1, 1⟩
  derefShared (T := U8) tyU8 p

theorem readBack_ok : okVal (readBack.run 10 (World.init [])) = some 7 := rfl

/-- A read after `drop_in_place` finds no value: undefined behaviour. -/
def readDropped : M U8 := do
  let p ← boxIntoRaw tyU8 (7 : U8) ⟨1, 1⟩
  dropInPlace (T := U8) tyU8 p fun _ => pure ()
  derefShared (T := U8) tyU8 p

theorem readDropped_ub : readDropped.result (World.init []) = .ub := result_of_run 10 rfl nofun

/-- A pointer whose base is not the base of its allocation does not point to the value. -/
def readOffBase : M U8 := do
  let p ← boxIntoRaw tyU8 (7 : U8) ⟨1, 1⟩
  match p with
  | .into a b s o => derefShared (T := U8) tyU8 (.into a (b + 1) s o)
  | .addr _ => pure 0

theorem readOffBase_ub : readOffBase.result (World.init []) = .ub := result_of_run 10 rfl nofun

/-- `drop_in_place` needs memory "valid for both reads and writes": read-only memory is not. -/
def dropReadOnly : M Unit := do
  let p ← fresh ⟨1, 1⟩ false true (.typed tyU8 (some (Cell.enc (7 : U8))))
  dropInPlace (T := U8) tyU8 p fun _ => pure ()

theorem dropReadOnly_ub : dropReadOnly.result (World.init []) = .ub := result_of_run 10 rfl nofun

/-! ## A reference is checked where it is used -/

/--
`Owner::refs` hands out `&'a AtomicUsize` into the record, and the caller must bound it by the
record's liveness. Here `release_record` frees the record, then `refs.fetch_add(1)`: the
reference outlived the record, undefined behaviour in Rust. The atomic is a cell of its own,
so without a check at the use the model returns normally. With `touch` before the use, as the
extractor emits it for every use of a reference that `&*p` made, the model reaches undefined
behaviour.
-/
def refsAfterFree (checked : Bool) : M Usize := do
  let refs : Atomic Usize := ⟨← newCell (1 : Usize)⟩
  let p ← boxIntoRaw tyRecord refs.id ⟨8, 8⟩
  let id ← derefShared (T := Nat) tyRecord p
  dealloc p ⟨8, 8⟩
  if checked then touch tyRecord p
  Atomic.fetch_add (⟨id⟩ : Atomic Usize) 1

/-- Without the check: the run returns the old count. The limit that `touch` closes. -/
theorem refsAfterFree_unchecked : okVal ((refsAfterFree false).run 10 (World.init [])) =
    some 1 := rfl

theorem refsAfterFree_ub : (refsAfterFree true).result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- Through a live record the same use is defined. -/
def refsLive : M Usize := do
  let refs : Atomic Usize := ⟨← newCell (1 : Usize)⟩
  let p ← boxIntoRaw tyRecord refs.id ⟨8, 8⟩
  let id ← derefShared (T := Nat) tyRecord p
  touch tyRecord p
  Atomic.fetch_add (⟨id⟩ : Atomic Usize) 1

theorem refsLive_ok : okVal (refsLive.run 10 (World.init [])) = some 1 := rfl

/-! ## A zero-sized box owns no memory -/

/--
`Box::into_raw(Box::new(()))` then `dealloc` with `Layout::new::<()>()`: `Box::new(())` does not
allocate, and `dealloc` needs "a block of memory currently allocated". Undefined behaviour.
-/
def zstDealloc : M Unit := do
  let p ← boxIntoRaw tyUnit () ⟨0, 1⟩
  dealloc p ⟨0, 1⟩

theorem zstDealloc_ub : zstDealloc.result (World.init []) = .ub := result_of_run 10 rfl nofun

/-! ## Pointer arithmetic needs a live allocation -/

/--
`alloc` 8 bytes, `dealloc` them, then `p.add(1)`: "self must be derived from a pointer to some
allocation, and the entire memory range between self and the result must be in bounds of that
allocation". The allocation is gone. Undefined behaviour, never dereferenced.
-/
def addAfterFree (n : Nat) : M Ptr := do
  let p ← alloc ⟨8, 1⟩ false
  dealloc p ⟨8, 1⟩
  add p n

theorem addAfterFree_ub : (addAfterFree 1).result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- A zero offset is allowed on any pointer. -/
theorem addAfterFree_zero : okVal ((addAfterFree 0).run 10 (World.init [])) =
    some (.into 0 1 8 0) := rfl

/-! ## A footprint is about effects, a `wp` fact about meaning -/

/--
`p.add(n)` reads the allocation and has no meaning when it is dead (`addAfterFree_ub`). Its
only effect is that read, so it is within the footprint of cell operations: a footprint fact
holds of every memory row, also where the row has no meaning.
-/
theorem add_within (p : Ptr) (n : Nat) : (add p n).Within fun e => ∃ c, e = .cell c := by
  unfold add load readCell
  split
  · exact M.within_pure _
  · split
    · refine ((M.within_cell ⟨_, rfl⟩).bind fun v => ?_).bind fun x => ?_
      · unfold decode
        split
        · split
          · exact M.within_pure _
          · exact M.within_panic
        · exact M.within_panic
      · exact M.within_ite _ (M.within_pure _) M.within_ub
    · exact M.within_ub

/-- `p.add(1)` on a live allocation of 8 bytes. -/
def addLive : M Ptr := do
  let p ← alloc ⟨8, 1⟩ false
  add p 1

theorem addLive_ok : okVal (addLive.run 10 (World.init [])) = some (.into 0 1 8 1) := rfl

/-- So a `wp` fact holds from this world: the meaning comes from the world, not the effects. -/
theorem addLive_wp : wp addLive lax (World.init []) := by
  obtain ⟨a, w', h⟩ : ∃ a w', addLive.run 10 (World.init []) = .ok a w' := ⟨_, _, rfl⟩
  rw [wp_def, result_of_run 10 h nofun]
  trivial

/-! ## A relaxed fence panics -/

/-- `fence(Ordering::Relaxed)`: "Panics if order is Relaxed". -/
theorem fence_relaxed (w : World) : (fence .Relaxed).result w = .panic := by
  simp [fence, massert, M.result_panic]

/-- Any other fence returns. -/
theorem fence_acquire (w : World) : (fence .Acquire).result w = .ok () w := by
  simp [fence, massert]

/-! ## Pointer compare-exchange is one step that compares addresses -/

/--
An `AtomicPtr` that holds a pointer into an allocation, compared with a pointer that has the
same address and no provenance: Rust compares addresses, so the exchange succeeds. It is one
cell operation (`CellUpd.casFst`), so no other task can come between the compare and the store.
-/
def casByAddress : M (core.result.Result Ptr Ptr) := do
  let p ← alloc ⟨8, 1⟩ false
  let c : Sync.Atomic Ptr := ⟨← newCell p⟩
  ptrCompareExchange c (.addr p.address) .null .AcqRel .Acquire

theorem casByAddress_ok : okVal (casByAddress.run 10 (World.init [])) =
    some (.Ok (.into 0 1 8 0)) := rfl

/-- "Panics if failure is Release, AcqRel". -/
def casBadOrder : M (core.result.Result Ptr Ptr) := do
  let c : Sync.Atomic Ptr := ⟨← newCell Ptr.null⟩
  ptrCompareExchange c .null .null .SeqCst .Release

theorem casBadOrder_panics : casBadOrder.result (World.init []) = .panic :=
  result_of_run 10 rfl nofun

/-! ## Where allocations are placed -/

/--
`core::ptr` guarantees only `base != 0`, `base + size <= usize::MAX` and `size <= isize::MAX`.
So an address at or above 2^63 is possible, and the model has a run with one: no proof can
conclude that an allocation lies below 2^63.
-/
theorem alloc_high : okVal ((alloc ⟨1, 1⟩ false).run 10 (World.init [2 ^ 63])) =
    some (.into 0 (2 ^ 63 + 1) 1 0) := rfl

/-- Every placement is a nonzero multiple of the alignment that ends at or below `usize::MAX`. -/
theorem place_bounds {l : Layout} (hv : l.valid = true) (hs : 0 < l.size) (k : Nat) :
    0 < place l k ∧ place l k % l.align = 0 ∧ place l k + l.size ≤ usizeMax := by
  simp only [Layout.valid, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hv
  obtain ⟨⟨ha, -⟩, hsz⟩ := hv
  have hm : 1 ≤ (usizeMax - l.size) / l.align := by
    rw [Nat.le_div_iff_mul_le ha]
    simp only [isizeMax, usizeMax] at hsz ⊢
    omega
  have hmax : max ((usizeMax - l.size) / l.align) 1 = (usizeMax - l.size) / l.align :=
    Nat.max_eq_left hm
  unfold place
  rw [hmax]
  refine ⟨Nat.mul_pos ha (by omega), Nat.mul_mod_right _ _, ?_⟩
  have hk : 1 + k % ((usizeMax - l.size) / l.align) ≤ (usizeMax - l.size) / l.align := by
    have := Nat.mod_lt k (Nat.lt_of_lt_of_le Nat.zero_lt_one hm)
    omega
  have h1 := Nat.mul_le_mul_left l.align hk
  have h2 := Nat.mul_div_le (usizeMax - l.size) l.align
  have h3 : l.size ≤ usizeMax := by simp only [isizeMax, usizeMax] at hsz ⊢; omega
  omega

/-! ## Zero-sized accesses -/

/--
"For memory accesses of size zero, every non-null pointer is valid for reads/writes": a
zero-length slice at a freed address is `&[]`.
-/
def emptyAfterFree : M (Array U8) := do
  let p ← alloc ⟨1, 1⟩ false
  dealloc p ⟨1, 1⟩
  fromRawParts p 0

theorem emptyAfterFree_ok : okVal (emptyAfterFree.run 10 (World.init [])) = some #[] := rfl

/-- `slice::from_raw_parts(null, 0)`: "data must be non-null ... even for zero-length slices". -/
theorem emptyAtNull_ub : (fromRawParts .null 0).result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- "The total size `len * size_of::<T>()` of the slice must be no larger than `isize::MAX`". -/
theorem sliceTooLong_ub :
    (fromRawParts (Ptr.dangling 1) (isizeMax + 1)).result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- `write_bytes(p, v, 0)` on a freed pointer writes nothing and is defined. -/
def writeNoneAfterFree : M Unit := do
  let p ← alloc ⟨1, 1⟩ false
  dealloc p ⟨1, 1⟩
  writeBytes p 0 0

theorem writeNoneAfterFree_ok : okVal (writeNoneAfterFree.run 10 (World.init [])) = some () :=
  rfl

/-- `Vec::new().as_mut_ptr()` is dangling: no allocation, no undefined behaviour. -/
theorem adoptEmpty_ok : okVal ((adoptVec #[] 0).run 10 (World.init [])) =
    some (Ptr.dangling 1) := rfl

/-! ## Unwritten bytes -/

/-- A slice over a byte that was never written: "properly initialized values". Undefined. -/
def readFresh (zeroed : Bool) : M (Array U8) := do
  let p ← alloc ⟨1, 1⟩ zeroed
  fromRawParts p 1

theorem readFresh_ub : (readFresh false).result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- The same slice over zeroed memory is the zero byte. -/
theorem readFresh_zeroed : okVal ((readFresh true).run 10 (World.init [])) = some #[0] := rfl

/-! ## A `&'static [u8]` -/

/-- `IoBuf::from_static(b"abc").as_ref()`: the pointer of a static slice reads its bytes. -/
def staticRead : M (Array U8) := do
  let p ← staticSlice #[97, 98, 99]
  fromRawParts p 3

theorem staticRead_ok : okVal (staticRead.run 10 (World.init [])) = some #[97, 98, 99] := rfl

/-- A write through it: "never written to ... using this pointer". Undefined behaviour. -/
def staticWrite : M Unit := do
  let p ← staticSlice #[97]
  writeBytes p 0 1

theorem staticWrite_ub : staticWrite.result (World.init []) = .ub := result_of_run 10 rfl nofun

/-- A `dealloc` of it: the memory is not a block of the allocator. Undefined behaviour. -/
def staticDealloc : M Unit := do
  let p ← staticSlice #[97]
  dealloc p ⟨1, 1⟩

theorem staticDealloc_ub : staticDealloc.result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- An empty static slice: a dangling pointer, valid for an access of size zero. -/
theorem staticEmpty_ok :
    okVal ((staticSlice #[] >>= fun p => fromRawParts p 0).run 10 (World.init [])) = some #[] :=
  rfl

/-! ## Discarding elements must run their destructors -/

/-- A value whose destructor has an effect: dropping it appends one note to the trace. -/
structure Noisy where
  id : Nat

instance : core.marker.Destruct Noisy := ⟨fun x => M.emit (.note "drop" [x.id])⟩

/--
`v.clear()` on `vec![Noisy(1)]`: "Clears the vector, removing all values", and Rust
runs the destructor of each removed value. The model of `Vec::clear` in `Std/Collections.lean`
runs it too: the trace gains the note of the dropped value.
-/
theorem vecClear_runs_destructor :
    (alloc.vec.Vec.clear (A := Unit) #[Noisy.mk 1]).result (World.init []) =
      .ok ((), #[]) ((World.init []).emit (.note "drop" [1])) := by
  have h : (alloc.vec.Vec.clear (A := Unit) #[Noisy.mk 1]).run 1 (World.init []) =
      .ok ((), #[]) ((World.init []).emit (.note "drop" [1])) := rfl
  rw [M.result_eq_run _ _ 1 (by rw [h]; intro hc; cases hc), h]


/-- `let r = unsafe { &*p }; let a = &r.0;` then the box is freed and `a` is used: undefined at
the use, because `Ref.get` reads the value again. -/
def refUseAfterFree : M U8 := do
  let p ← boxIntoRaw tyU8 ((5 : U8), (6 : U8)) ⟨2, 1⟩
  let r : Ref (U8 × U8) U8 := (Ref.ofPtr tyU8 p).field (·.1)
  dealloc p ⟨2, 1⟩
  r.get

theorem refUseAfterFree_ub : refUseAfterFree.result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- The same use while the box lives gives the field. -/
def refUseLive : M U8 := do
  let p ← boxIntoRaw tyU8 ((5 : U8), (6 : U8)) ⟨2, 1⟩
  let r : Ref (U8 × U8) U8 := (Ref.ofPtr tyU8 p).field (·.2)
  r.get

theorem refUseLive_ok : okVal (refUseLive.run 10 (World.init [])) = some 6 := rfl

/-- `let Some(Storage::External(inner)) = owner.storage()`: a reference to a field of one
variant. Here the boxed value is `inl 7`, as `Native`, and the use reads the `inr` field. -/
def refWrongVariant (right : Bool) : M U8 := do
  let p ← boxIntoRaw tyU8 (Sum.inl (7 : U8) : U8 ⊕ U8) ⟨2, 1⟩
  let r : Ref (U8 ⊕ U8) U8 := (Ref.ofPtr tyU8 p).variant fun
    | .inl x => if right then some x else none
    | .inr x => if right then none else some x
  r.get

/-- A downcast to the variant the value has reads its field. -/
theorem refVariant_ok : okVal ((refWrongVariant true).run 10 (World.init [])) = some 7 := rfl

/-- A downcast to another variant is undefined, never a default value. -/
theorem refWrongVariant_ub : (refWrongVariant false).result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- Two reads of `Vec::capacity` on one vector draw two answers. With the answers 1 and 0 an
empty vector reports capacity 1 and then 0, which Rust never does. So the extractor allows one
read per vector, on a vector that is forgotten right after. -/
def vecCapacityTwice : M (Usize × Usize) := do
  let v : alloc.vec.Vec U8 alloc.alloc.Global := #[]
  let a ← alloc.vec.Vec.capacity v
  let b ← alloc.vec.Vec.capacity v
  pure (a, b)

theorem vecCapacityTwice_disagrees :
    okVal (vecCapacityTwice.run 10 (World.init [1, 0])) = some (usize 1, usize 0) := rfl

/-! ## Write-only regions (`UninitSlice`) -/

/-- `IoBufMut::default().chunk_mut()`: a dangling pointer and length 0. "For memory accesses of
size zero, every non-null pointer is valid". Defined. -/
theorem uninitEmpty_ok :
    okVal ((UninitSlice.fromRawPartsMut (Ptr.dangling 1) 0).run 10 (World.init [])) =
      some ⟨Ptr.dangling 1, 0⟩ := rfl

/-- The same at a null pointer: "data must be non-null". Undefined. -/
theorem uninitNull_ub : (UninitSlice.fromRawPartsMut .null 0).result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-- A fresh block that nothing wrote is a valid `UninitSlice` (its type is
`[MaybeUninit<u8>]`), where `from_raw_parts_mut` over `u8` is undefined (`readFresh_ub`). -/
def uninitFresh : M UninitSlice := do
  let p ← alloc ⟨4, 1⟩ false
  UninitSlice.fromRawPartsMut p 4

theorem uninitFresh_ok : (okVal (uninitFresh.run 10 (World.init []))).isSome = true := rfl

/-- Writing through the region and then reading the bytes: what the patched paged reader does
(`chunk_mut`, a copy into it, `advance_mut`, a read). -/
def uninitWriteRead : M (Array U8) := do
  let p ← alloc ⟨4, 1⟩ false
  let s ← UninitSlice.fromRawPartsMut p 4
  let t ← s.index 1 3
  t.copyFromSlice #[7, 8]
  fromRawParts (← add p 1) 2

theorem uninitWriteRead_ok : okVal (uninitWriteRead.run 10 (World.init [])) = some #[7, 8] :=
  rfl

/-- `copy_from_slice` with another length: "Panics if self.len() != src.len()". -/
def uninitWrongLen : M Unit := do
  let p ← alloc ⟨4, 1⟩ false
  let s ← UninitSlice.fromRawPartsMut p 4
  s.copyFromSlice #[1]

theorem uninitWrongLen_panics : uninitWrongLen.result (World.init []) = .panic :=
  result_of_run 10 rfl nofun

/-- `UninitSlice::new(&mut buf)`, a write through it, and the end of the borrow: the value
gets the new bytes. -/
def uninitOfValue : M (Array U8) := do
  let (s, back) ← UninitSlice.ofMutSlice #[1, 2, 3]
  let t ← s.index 2 3
  t.copyFromSlice #[9]
  back

theorem uninitOfValue_ok : okVal (uninitOfValue.run 10 (World.init [])) = some #[1, 2, 9] := rfl

/-- A use of that region after the borrow ended. Undefined. -/
def uninitAfterBorrow : M Unit := do
  let (s, back) ← UninitSlice.ofMutSlice #[1, 2, 3]
  let _ ← back
  s.copyFromSlice #[4, 5, 6]

theorem uninitAfterBorrow_ub : uninitAfterBorrow.result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

/-! ## `Bytes` over raw memory -/

open Commonware.RawBytes in
/-- `let b: Bytes = io.into(); b.as_ref()` for a native view (`Bytes::from_owner` of a
`BytesOwner`): the bytes are read through the view's own block, at the address the owner's
`as_ref` returns. The companion `fromRawPartsAt` gives that address. -/
def ownerRead : M (Array U8) := do
  let p ← alloc ⟨4, 1⟩ false
  writeBytes p 5 4
  let b ← Bytes.fromOwner (fun (v : Ptr × Nat) => fromRawPartsAt v.1 v.2) 9 (p, 4)
  b.asRef

theorem ownerRead_ok : okVal (ownerRead.run 10 (World.init [])) = some #[5, 5, 5, 5] := rfl

open Commonware.RawBytes in
/-- The last drop of a heap `Bytes` frees its buffer, so a read through a copy of the handle
afterwards is undefined: the count is what keeps the memory alive. -/
def bytesReadAfterDrop : M (Array U8) := do
  let b ← Bytes.fromVec #[1, 2]
  b.drop (fun _ _ => pure ())
  b.asRef

theorem bytesReadAfterDrop_ub : bytesReadAfterDrop.result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

open Commonware.RawBytes in
/-- With a clone alive, the same read is defined. -/
def bytesReadAfterOneDrop : M (Array U8) := do
  let b ← Bytes.fromVec #[1, 2]
  let c ← b.clone
  b.drop (fun _ _ => pure ())
  c.asRef

theorem bytesReadAfterOneDrop_ok :
    okVal (bytesReadAfterOneDrop.run 10 (World.init [])) = some #[1, 2] := rfl

open Commonware.RawBytes in
/-- A drop more than there are handles: the count is at 0, the storage is freed. Undefined. -/
def bytesDoubleDrop : M Unit := do
  let b ← Bytes.fromVec #[1, 2]
  b.drop (fun _ _ => pure ())
  b.drop (fun _ _ => pure ())

theorem bytesDoubleDrop_ub : bytesDoubleDrop.result (World.init []) = .ub :=
  result_of_run 10 rfl nofun

open Commonware.RawBytes in
/-- The last drop of a `from_owner` share runs the owner's destructor once, by its tag: here
it appends a note with the tag to the trace. -/
def ownerDropRuns : M Unit := do
  let b ← Bytes.fromOwner (fun (v : Ptr × Nat) => pure v) 9 (Ptr.dangling 1, 0)
  let c ← b.clone
  let drops : Nat → Val → M Unit := fun tag _ => M.emit (.note "owner drop" [tag])
  b.drop drops
  c.drop drops

theorem ownerDropRuns_once :
    (match ownerDropRuns.run 10 (World.init []) with
      | .ok _ w => w.trace.length
      | _ => 0) = 1 := rfl

open Commonware.RawBytes in
/-- `Bytes::slice` of a heap view: the sub-bytes, one count more. -/
def bytesSlice : M (Array U8) := do
  let b ← Bytes.fromVec #[1, 2, 3, 4]
  let s ← b.slice 1 (some 3)
  s.asRef

theorem bytesSlice_ok : okVal (bytesSlice.run 10 (World.init [])) = some #[2, 3] := rfl

open Commonware.RawBytes in
/-- A clone from a count above `usize::MAX >> 1` aborts, a crash. -/
def bytesCloneAbort : M Bytes := do
  let c ← Atomic.new (usize (isizeMax + 1))
  Bytes.clone ⟨Ptr.dangling 1, 0, .heap (Ptr.dangling 1) ⟨1, 1⟩ c⟩

theorem bytesCloneAbort_crash :
    (match bytesCloneAbort.run 10 (World.init []) with | .crash _ => true | _ => false) = true :=
  rfl

open Commonware.RawBytes in
/-- `inner.slice(offset..offset + len)` of a non-empty range clones, so it aborts from the count
`isize::MAX + 1` too: the external branch of `From<IoBuf> for Bytes` with slice-ref.patch. -/
def bytesSliceAbort : M Bytes := do
  let b ← Bytes.fromVec #[1, 2, 3]
  match b.kind.count? with
  | some c =>
    let _ ← c.fetch_add (usize isizeMax)
    b.slice 1 (some 2)
  | none => pure b

theorem bytesSliceAbort_crash :
    (match bytesSliceAbort.run 10 (World.init []) with | .crash _ => true | _ => false) = true :=
  rfl

end Commonware.Raw.Counterexamples
