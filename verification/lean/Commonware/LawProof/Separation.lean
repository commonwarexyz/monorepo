import Commonware.LawProof.Writes

/-!
# A sole block lies in the footprint of no other handle

A block that one handle owns alone (`soleAlloc`: a descriptor block, the block of an `IoBufMut`)
changes under writes of that handle only. So no other handle may reach it. `footH`
(`Core/RawConcRep.lean`) names the allocation of every view a handle reaches, also of an empty
view and of a view inside a record or a share. `Inv` (`Core/RawRep.lean`, `disjoint`) keeps all of
those out of every sole block (`viewAllocs`).

```text
 cell  what                                      reached by
 0     heap block of an IoBufMut b, descriptor   b (its sole block)
 1     count of the record                       h
 2     external record keeping Bytes(ptr = block h
       0, len 0, static)
 3     owner cell of an IoBuf h with an empty    h
       view without provenance
```

Without the inner views in `disjoint` both handles of this table are valid together, cell 0 is in
`foot w [h]`, and `put_slice` of `b` writes cell 0, so the frame clause of the law `put` fails.
`sep_rejected` checks that `Inv` rejects the table.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The two handles of the module docs. -/
def sepSetup : M (IoBufMut × IoBuf) := do
  let p ← alloc ⟨8, 1⟩ false
  let o ← Owner.new (.External ⟨p, 0, .static⟩)
  let c ← OwnerCell.new o
  pure (⟨p, (0 : Usize), (8 : Usize), ⟨.addr (8 * 2 ^ 24 + 1)⟩⟩, ⟨.addr 1, (0 : Usize), c⟩)

/-- The world the setup leaves. -/
def sepWorld : World :=
  match sepSetup.run 60 World.init with
  | .ok _ w => w
  | _ => World.init

/-- The `IoBufMut` the setup makes. -/
def sepMut : IoBufMut :=
  match sepSetup.run 60 World.init with
  | .ok r _ => r.1
  | _ => ⟨.null, 0, 0, ⟨.null⟩⟩

/-- The `IoBuf` the setup makes. -/
def sepBuf : IoBuf :=
  match sepSetup.run 60 World.init with
  | .ok r _ => r.2
  | _ => ⟨.null, 0, ⟨⟨0⟩⟩⟩

/-- The ghost in which task 0 holds both handles. -/
def sepGhost : Ghost := ⟨[(0, (Handle.mut sepMut).h), (0, (Handle.buf sepBuf).h)], []⟩

/-- The configuration is rejected: no ghost in which task 0 holds both handles makes the counting
layer hold. -/
theorem sep_rejected : ¬ Live D (sepWorld, sepGhost) := by
  intro h
  exact absurd h.1 (by decide)

/-- The block of the `IoBufMut` is in the footprint of the `IoBuf`. -/
theorem sep_in_foot : 0 ∈ foot sepWorld [.buf sepBuf] := by decide

end Commonware.LawProof
