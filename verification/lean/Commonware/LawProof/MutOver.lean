import Commonware.LawProof.CountOdd
import Commonware.LawProof.CountLive

/-!
# No reference past the limit counts in the record of an `IoBufMut`

`Live` (`Core/RawConcRep.lean`) checks `Inv` with every reference past the limit taken back.
The generated release of an `IoBufMut` reads the raw count and panics unless it is at most 1
(`Owner::release_record`). So a reference past the limit that counts in the record of a held
`IoBufMut` would make its drop panic, though `Inv` sees the count 1. No run reaches that state:
only `try_into_mut` makes an `IoBufMut` of a shared record, and it reads the raw count.
`overApart` in `Live` says so, and `raw_count_mut` turns it into the fact the drop needs.

The world below is that state: a native record with count 2, one `IoBufMut` held by task 0,
and a reference past the limit held by task 1.

```text
 cell  what
 0     heap block of 8 bytes, 4 written
 1     count of the record: 2
 2     native record of block 0
```

`Inv` and `OverOk` hold there and only `overApart` rejects it (`mutOver_only_apart`), the
buffer is not valid (`mutOver_not_bufs`), and the generated drop panics (`mutOver_drop_panics`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## The raw count of a held `IoBufMut`'s record -/

/-- No reference past the limit counts in the record that a held `IoBufMut` names. -/
theorem overIn_mut {w : World} {g : Ghost} (hl : Live D (w, g)) {p : Ptr} {n cap : Nat}
    {word : Ptr} {r : Nat} {rec : RecordV} (hm : H.bufMut p n cap word ∈ g.handles)
    (hrec : recordAt D w word = some (r, rec)) : overIn D (cellsOf w) g.over rec.refs.id = 0 := by
  have hap := (Bool.and_eq_true _ _).mp hl.2.1
  have hk : rec.refs.id ∈ mutCounts D (cellsOf w) g.handles :=
    List.mem_filterMap.mpr ⟨_, hm, by simp only; rw [show recordAt D (cellsOf w) word =
      recordAt D w word from rfl, hrec]; rfl⟩
  unfold overIn
  rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
  intro e he hc
  have h2 := (overApart_mem hap.2 he).2.1
  simp only [beq_iff_eq] at hc
  simp only [hc, Option.all_some] at h2
  simp [hk] at h2

/-- The raw count of the record of a held `IoBufMut` is the count `Inv` reads. -/
theorem raw_count_mut {w : World} {g : Ghost} (hl : Live D (w, g)) {p : Ptr} {n cap : Nat}
    {word : Ptr} {r : Nat} {rec : RecordV} (hm : H.bufMut p n cap word ∈ g.handles)
    (hrec : recordAt D w word = some (r, rec)) :
    countAt w rec.refs = countAt (cellsLess D (cellsOf w) g.over) rec.refs := by
  rw [countAt_cellsLess, overIn_mut hl hm hrec]
  cases countAt w rec.refs <;> rfl

/-- `Rep` of an `IoBufMut` with a record word: the record counts 1 and keeps the block of the
view. -/
theorem repMut_count {D' : Decoders} {v : World} {p : Ptr} {n cap : Nat} {word : Ptr} {r : Nat}
    {rec : RecordV} (h : repMut D' v p n cap word = true)
    (hrec : recordAt D' v word = some (r, rec)) :
    countAt v rec.refs = some 1 ∧
      ∃ base l, rec.storage = .native base l ∧ nativeView v base l p n (some cap) = true := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hrec
  unfold repMut at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨-, h⟩ := h
  simp only [hrec] at h
  obtain ⟨refs, st⟩ := rec
  cases st with
  | native base l =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    exact ⟨h.1, base, l, rfl, h.2⟩
  | external _ => cases h

/-! ## The state that `overApart` rejects -/

/-- A block of 8 bytes, 4 written, behind a generated native record whose count is 2. -/
def mutOverSetup : M IoBufMut := do
  let p ← alloc ⟨8, 1⟩ false
  writeBytes p 7 4
  let o ← Owner.with_refs (.Native p ⟨8, 1⟩) (2 : Usize)
  pure { ptr := p, len := 4, cap := 8, owner := o }

/-- The world the setup leaves. -/
def mutOverWorld : World :=
  match mutOverSetup.run 60 World.init with
  | .ok _ w => w
  | _ => World.init

/-- The buffer the setup makes. -/
def mutOverBuf : IoBufMut :=
  match mutOverSetup.run 60 World.init with
  | .ok b _ => b
  | _ => ⟨.null, 0, 0, ⟨.null⟩⟩

/-- The record of the buffer. -/
def mutOverRec : RecordV :=
  ((recordAt D mutOverWorld mutOverBuf.owner._0).map (·.2)).getD default

/-- Task 0 holds the buffer, task 1 a reference to its record past the limit. -/
def mutOverGhost : Ghost :=
  ⟨[(0, (Handle.mut mutOverBuf).h)], [(1, .token mutOverBuf.owner._0)]⟩

/-- `Inv` with the reference taken back, and `OverOk`, hold. Only `overApart` rejects it. -/
theorem mutOver_only_apart :
    Inv D (cellsLess D (cellsOf mutOverWorld) mutOverGhost.over) mutOverGhost.handles = true ∧
      OverOk (mutOverWorld, mutOverGhost) ∧
      overApart D (cellsOf mutOverWorld) mutOverGhost = false :=
  ⟨by decide, by simp [OverOk, mutOverGhost, taskBound], by decide⟩

/-- Whether an outcome is a panic. -/
def isPanic {α : Type} : Outcome α → Bool
  | .panic => true
  | _ => false

/-- The generated drop of the buffer panics there: the record count it reads is 2. -/
theorem mutOver_drop_panics :
    isPanic ((core.mem.drop_glue mutOverBuf).run 60 mutOverWorld) = true := by
  decide

/-- The buffer is not valid there, under any ghost: the raw count 2 is the count `Inv` reads. -/
theorem mutOver_not_bufs : ¬ Bufs mutOverWorld [.mut mutOverBuf] := by
  rintro ⟨⟨i, g, hl, -, rest, hp⟩, -⟩
  have hmem : (Handle.mut mutOverBuf).h ∈ g.handles := by
    have : (i, (Handle.mut mutOverBuf).h) ∈ g.held := hp.subset (by simp [entries, Handle.parts])
    exact List.mem_map.mpr ⟨_, this, rfl⟩
  have hrec : recordAt D mutOverWorld mutOverBuf.owner._0 = some (2, mutOverRec) := by decide
  have hrecL : recordAt D (cellsLess D (cellsOf mutOverWorld) g.over) mutOverBuf.owner._0 =
      some (2, mutOverRec) := by
    rw [recordAt_shape (allocOf_cellsLess D mutOverWorld g.over)]; exact hrec
  have hrep : repMut D (cellsLess D (cellsOf mutOverWorld) g.over) mutOverBuf.ptr
      mutOverBuf.len.val.toNat mutOverBuf.cap.val.toNat mutOverBuf.owner._0 = true :=
    (inv_parts hl.1).1 _ hmem
  have h1 := (repMut_count hrep hrecL).1
  rw [← raw_count_mut hl hmem hrec] at h1
  have h2 : countAt mutOverWorld mutOverRec.refs = some 2 := by decide
  rw [h1] at h2
  cases h2

end Commonware.LawProof
