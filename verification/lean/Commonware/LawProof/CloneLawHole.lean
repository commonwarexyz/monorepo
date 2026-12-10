import Commonware.LawProof.CloneLaw

/-!
# A pointer cell whose stored address is not the address of its pointer

A pointer cell stores the pointer's address and then the pointer (`Cell Ptr`, Core/RawPtr.lean).
The generated `OwnerCell::promote` compares the stored address (`ptrCompareExchange`, one step)
and then the address of the pointer it read back. A stored pair decodes only when its first
component is the address of its pointer, so `Rep` rejects an owner cell where the two disagree.
Every write of the model stores `Cell.enc`, so no run reaches such a cell.

```text
 cell 0   block of 8 bytes, 4 written            view of b: bytes 0..4, tail 4
 cell 1   owner cell of b: stored address, then the descriptor (size 8, align 1, tail 4)

 stored address    cell 1 decodes as        Bufs [b]
 0                 no pointer               false   hole_rejected
 the descriptor    the descriptor           true    hole_agrees
```

The first world is why the decoding checks the address. Were `b` valid there, the generated
clone would answer Ok without a store: the compare-exchange compares address 0 with the
descriptor and fails, and the pointer read back has the descriptor's address. The new handle's
record and the descriptor of `b` would then both claim block 0.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The descriptor of a block of 8 bytes at alignment 1 whose view leaves a tail of 4. -/
def holeDesc : Nat := 8 * 2 ^ 24 + 4 * 2 ^ 7 + 1

/-- A block of 8 bytes, 4 written, and an owner cell that stores `a` beside the descriptor. -/
def holeSetup (a : Int) : M IoBuf := do
  let p ← alloc ⟨8, 1⟩ false
  writeBytes p 7 4
  let c ← M.cell (.new (.pair (.int a) (Cell.enc (Ptr.addr holeDesc).toSum)))
  pure ⟨p, 4, ⟨⟨c⟩⟩⟩

/-- The world the setup leaves. -/
def holeWorld (a : Int) : World :=
  match (holeSetup a).run 60 World.init with
  | .ok _ w => w
  | _ => World.init

/-- The buffer the setup makes. -/
def holeBuf (a : Int) : IoBuf :=
  match (holeSetup a).run 60 World.init with
  | .ok b _ => b
  | _ => ⟨.null, 0, ⟨⟨0⟩⟩⟩

/-- The ghost in which task 0 holds that buffer. -/
def holeGhost (a : Int) : Ghost := ⟨[(0, (Handle.buf (holeBuf a)).h)], []⟩

/-- With address 0 stored beside the descriptor, the owner cell decodes as no pointer. -/
theorem hole_cell_none : cellAs (T := Ptr) (holeWorld 0) (holeBuf 0).owner._0.id = none := by
  decide

/-- A buffer whose owner cell stores an address other than its pointer's is not valid. -/
theorem hole_rejected : ¬ Bufs (holeWorld 0) [.buf (holeBuf 0)] := by
  rintro ⟨⟨i, g, hb⟩, -⟩
  have hr := rep_of_bufsAt hb (List.mem_singleton_self _)
  change (cellAs (T := Ptr) (lessOf (holeWorld 0) g) (holeBuf 0).owner._0.id).any _ = true at hr
  rw [lessOf_cellAs, hole_cell_none] at hr
  cases hr

/-- The nearest world that passes: the owner cell stores the descriptor's own address. -/
theorem hole_agrees : Bufs (holeWorld holeDesc) [.buf (holeBuf holeDesc)] :=
  ⟨⟨0, holeGhost holeDesc, ⟨by decide, by decide, by simp [OverOk, holeGhost]⟩,
    by simp [OverBy, holeGhost], [], List.Perm.refl _⟩, by canons⟩

end Commonware.LawProof
