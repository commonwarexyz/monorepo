import Commonware.LawProof.Clone
import Commonware.LawProof.CountShape

/-!
# A record word takes the record path of the generated code

The generated code tells the three kinds of owner word apart by the address alone
(`Owner::is_empty`, `Owner::descriptor`, owner.rs): null is empty, bit 0 set is a descriptor,
anything else is a record. `Rep` (`Core/RawRep.lean`) reads a word as a record only when the
record sits at a positive even base, as `Raw.place` puts every record. So on every word that
`Rep` reads as a record the generated code takes the record path (`is_empty_record`,
`descriptor_record`), and `descriptor_eq` gives the dispatch for every word.

The world below moves the record of `Clone.lean` to the odd base 9. The generated clone, slice
and drop read its word as a descriptor and reach undefined behaviour there (`odd_clone_ub`,
`odd_slice_ub`, `odd_drop_ub`), and `Rep` rejects the buffer (`odd_not_bufs`). So no law
of the clone, the slice or the drop of `IoBuf` is refuted by it.

```text
 cell  what
 0     heap block of 8 bytes, 4 written
 1     count of the record: 1
 2     native record of block 0, at base 9 (odd)
 3     owner cell of the IoBuf: the record pointer, address 9
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## What `Rep` says of a record word -/

/-- A record word names a live, writable heap allocation with the record layout, at a positive
even base, with the size of that layout. -/
theorem recordAt_alloc {D' : Decoders} {w : World} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : recordAt D' w word = some (r, rec)) :
    ∃ b s x, word = .into r b s 0 ∧ allocOf w r = some x ∧ x.live = true ∧ x.base = b ∧
      x.heap = true ∧ x.writable = true ∧ x.layout = D'.recordLayout ∧
      s = D'.recordLayout.size ∧ 0 < b ∧ b % 2 = 0 := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec h
  simp only [recordAt] at h
  cases hx : allocOf w r with
  | none => rw [hx] at h; cases h
  | some x =>
    rw [hx] at h
    simp only at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hc
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨hl, hb⟩, hh⟩, hw⟩, hlay⟩, hs⟩, hpos⟩, hev⟩, -⟩, -⟩ := hc
      exact ⟨b, s, x, rfl, rfl, hl, hb, hh, hw, hlay, hs, hpos, hev⟩
    · cases h

/-! ## The dispatch of the generated code -/

/-- Bit 0 of a `usize` is the low bit of the number: the truncation to 64 bits keeps it. -/
theorem usize_and_one_toNat (n : Nat) : (Usize.and (usize n) 1).val.toNat = n % 2 := by
  show (n.toUInt64 &&& (1 : UInt64)).toNat = n % 2
  rw [UInt64.toNat_and]
  have h1 : (1 : UInt64).toNat = 2 ^ 1 - 1 := rfl
  rw [h1, Nat.and_two_pow_sub_one_eq_mod]
  show (UInt64.ofNat n).toNat % 2 ^ 1 = n % 2
  rw [UInt64.toNat_ofNat']
  omega

theorem usize_bit0 (n : Nat) : (Usize.and (usize n) 1 != (0 : Usize)) = decide (n % 2 = 1) := by
  have h := usize_and_one_toNat n
  rcases Nat.mod_two_eq_zero_or_one n with e | e
  · have h0 : Usize.and (usize n) 1 = (0 : Usize) := by
      cases hx : Usize.and (usize n) 1 with
      | mk v =>
        rw [hx] at h
        congr 1
        apply UInt64.toNat_inj.mp
        simp only at h
        rw [h, e]
        rfl
    simp [h0, e]
  · have h0 : Usize.and (usize n) 1 ≠ (0 : Usize) := by
      intro hx
      rw [hx, e] at h
      exact absurd h (by decide)
    simp [h0, e]

/-- The generated `Owner::descriptor`: a descriptor exactly when bit 0 of the address is set.
Ok only: no panic, no undefined behaviour, no cell read. -/
theorem descriptor_eq (o : Owner) :
    Owner.descriptor o = pure (if o._0.address % 2 = 1 then some ⟨addrOf o._0⟩ else none) := by
  unfold Owner.descriptor
  simp only [core.bool.Bool.then_some_eq, pure_bind, addrOf, usize_bit0, decide_eq_true_eq]

/-- The generated `Owner::is_empty`: the address is 0. Ok only. -/
theorem is_empty_eq (o : Owner) : Owner.is_empty o = pure (o._0.address == 0) := by
  unfold Owner.is_empty
  simp only [Ptr.isNull]

/-- On a word that `Rep` reads as a record, the generated `Owner::is_empty` answers false. -/
theorem is_empty_record {D' : Decoders} {w : World} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : recordAt D' w word = some (r, rec)) : Owner.is_empty ⟨word⟩ = pure false := by
  obtain ⟨b, s, x, rfl, -, -, -, -, -, -, -, hb, -⟩ := recordAt_alloc h
  rw [is_empty_eq]
  simp only [Ptr.address, Nat.add_zero]
  congr 1
  simpa using Nat.pos_iff_ne_zero.mp hb

/-- On a word that `Rep` reads as a record, the generated `Owner::descriptor` answers none: the
clone, the slice and the drop of a buffer with that word take the record path. -/
theorem descriptor_record {D' : Decoders} {w : World} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : recordAt D' w word = some (r, rec)) : Owner.descriptor ⟨word⟩ = pure none := by
  obtain ⟨b, s, x, rfl, -, -, -, -, -, -, -, -, hev⟩ := recordAt_alloc h
  rw [descriptor_eq]
  simp [Ptr.address, hev]

/-! ## A record at an odd base -/

/-- The world of the clone example with the record moved to base 9. -/
def oddWorld : World :=
  let x : Alloc := (allocOf cloneWorld 2).getD default
  (cloneWorld.setCell 2 ⟨Cell.enc ({ x with base := 9 } : Alloc), .free⟩).setCell 3
    ⟨Cell.enc (Ptr.into 2 9 40 0), .free⟩

/-- Whether an outcome is undefined behaviour. -/
def isUb {α : Type} : Outcome α → Bool
  | .ub => true
  | _ => false

theorem odd_clone_ub : isUb ((core.clone.Clone.clone cloneBuf).run 60 oddWorld) = true := by
  decide

theorem odd_slice_ub :
    isUb ((IoBuf.slice cloneBuf core.ops.range.RangeFull.mk).run 60 oddWorld) = true := by
  decide

theorem odd_drop_ub :
    isUb ((core.marker.Destruct.drop_glue cloneBuf).run 60 oddWorld) = true := by
  decide

/-- A program that reaches undefined behaviour at `w` meets no postcondition there. -/
theorem not_wp_of_ub {α : Type} {m : M α} {w : World} {n : Nat}
    (h : isUb (m.run n w) = true) (Q : Post α) : ¬ wp m Q w := fun hw => by
  have hu : m.run n w = .ub := by
    revert h; cases m.run n w <;> simp [isUb]
  have hq := wp_of_run hw (by rw [hu]; exact fun e => nomatch e)
  rw [hu] at hq
  exact hq

/-- `Rep` of an `IoBuf` whose owner cell holds a word that names no record. -/
theorem repH_buf_none {D' : Decoders} {v : World} {p : Ptr} {n : Nat} {c : Atomic Ptr}
    {a b s o : Nat} (hc : cellAs (T := Ptr) v c.id = some (.into a b s o))
    (hr : recordAt D' v (.into a b s o) = none) : repH D' v (.buf p n c) = false := by
  unfold repH repBuf repBufCore
  simp [hc, hr]

/-- The buffer with its record at base 9 is not valid: `Rep` reads its word as no record. -/
theorem odd_not_bufs : ¬ Bufs oddWorld [.buf cloneBuf] := by
  rintro ⟨⟨i, g, ⟨hinv, -, -⟩, -, rest, hp⟩, -⟩
  have hmem : (Handle.buf cloneBuf).h ∈ g.handles := by
    have : (i, (Handle.buf cloneBuf).h) ∈ g.held := hp.subset (by simp [entries, Handle.parts])
    exact List.mem_map.mpr ⟨_, this, rfl⟩
  have hrep := (inv_parts hinv).1 _ hmem
  have hcell : cloneBuf.owner._0.id = 3 := by decide
  have hw : cellAs (T := Ptr) (cellsLess D (cellsOf oddWorld) g.over) cloneBuf.owner._0.id =
      some (.into 2 9 40 0) := by
    rw [cellAs_ptr_cellsLess, hcell]
    decide
  have hr : recordAt D (cellsLess D (cellsOf oddWorld) g.over) (.into 2 9 40 0) = none := by
    rw [recordAt_shape (allocOf_cellsLess D oddWorld g.over)]
    decide
  rw [show (Handle.buf cloneBuf).h = .buf cloneBuf.ptr cloneBuf.len.val.toNat cloneBuf.owner._0
    from rfl, repH_buf_none hw hr] at hrep
  cases hrep

end Commonware.LawProof
