import Commonware.LawProof.Reads

/-!
# `Clone for IoBuf` over the generated `iobuf`: the frame clause is false

The law `clone` of `Std/BufferLawsOps.lean` says that a clone keeps every cell of the footprint
of the cloned handle (`Keeps (foot w (.buf b :: hs)) w w'`). The generated clone adds one to the
count cell of the record (`Owner::clone_shared`, a `fetch_add`) or promotes a descriptor into a
new record and swaps it into the owner cell (`OwnerCell::promote`). Both cells are in the
footprint of `b`. So the clause is false of the generated code, already for a handle that is
valid alone.

The counterexample below runs the generated `IoBuf::clone` on a buffer of 4 written bytes
whose owner word is a native record with one reference: the count cell goes from 1 to 2.

What stays true (to be proved, see the result file): `Unmoved (.buf b :: hs) w w'` (clone
writes no view block), and `Stays (foot w [.buf b]) w w'` (only cells that `b` reaches change).
`Keeps (foot w hs) w w'` is false as well when `hs` holds a clone of `b`: the two share the
count cell.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- A block of 8 bytes, 4 of them written, behind a generated native record with one reference
and a generated owner cell holding the record. Cells: 0 block, 1 count, 2 record, 3 owner. -/
def cloneSetup : M IoBuf := do
  let p ← alloc ⟨8, 1⟩ false
  writeBytes p 7 4
  let o ← Owner.new (.Native p ⟨8, 1⟩)
  let c ← OwnerCell.new o
  pure ⟨p, 4, c⟩

/-- The world the setup leaves. -/
def cloneWorld : World :=
  match cloneSetup.run 60 World.init with
  | .ok _ w => w
  | _ => World.init

/-- The buffer the setup makes. -/
def cloneBuf : IoBuf :=
  match cloneSetup.run 60 World.init with
  | .ok b _ => b
  | _ => ⟨.null, 0, ⟨⟨0⟩⟩⟩

/-- The ghost in which task 0 holds that buffer. -/
def cloneGhost : Ghost := ⟨[(0, (Handle.buf cloneBuf).h)], []⟩

/-- The buffer is valid alone. -/
theorem clone_bufs : BufsAt cloneWorld [.buf cloneBuf] 0 cloneGhost :=
  ⟨⟨by decide, by decide, by simp [OverOk, cloneGhost]⟩, by simp [OverBy, cloneGhost], [],
    List.Perm.refl _⟩

/-- The count cell of the record is in the footprint of the buffer. -/
theorem clone_count_in_foot : 1 ∈ foot cloneWorld [.buf cloneBuf] := by decide

/-- The generated clone returns, and the count cell has changed. -/
def cloneChanges : Bool :=
  match (core.clone.Clone.clone cloneBuf).run 60 cloneWorld with
  | .ok _ w' => decide (w'.cells[1]? ≠ cloneWorld.cells[1]?)
  | _ => false

theorem cloneChanges_true : cloneChanges = true := by decide

/--
The law `clone` as stated is false of the generated `IoBuf::clone`: for a buffer that is valid
alone, the normal return does not keep the footprint of the cloned buffer.
-/
theorem clone_keeps_false :
    Bufs cloneWorld [.buf cloneBuf] ∧
      ¬ wp (core.clone.Clone.clone cloneBuf)
        { ok := fun c w' => Bufs w' [.buf c, .buf cloneBuf]
            ∧ view w' (.buf c) = view cloneWorld (.buf cloneBuf)
            ∧ Keeps (foot cloneWorld [.buf cloneBuf]) cloneWorld w'
            ∧ Unmoved [.buf cloneBuf] cloneWorld w'
          crash := fun w' => w' = cloneWorld } cloneWorld := by
  refine ⟨⟨⟨0, cloneGhost, clone_bufs⟩, canons_nil.cons trivial⟩, fun h => ?_⟩
  have hc := cloneChanges_true
  unfold cloneChanges at hc
  split at hc
  · rename_i c w' hr
    have hnd : (core.clone.Clone.clone cloneBuf).run 60 cloneWorld ≠ .div := by
      rw [hr]; exact fun e => nomatch e
    have hq := wp_of_run h hnd
    rw [hr] at hq
    obtain ⟨-, -, ⟨-, hk⟩, -⟩ := hq
    exact (of_decide_eq_true hc) (hk 1 clone_count_in_foot)
  · cases hc

end Commonware.LawProof
