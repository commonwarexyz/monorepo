import Commonware.LawProof.MutOver

/-!
# An empty view without provenance holds no pointer that names an allocation

`within q m p n` (`Core/RawRep.lean`) decides when a view lies inside another: the view of a
`from_owner` share inside its owner's view, the view of an `IoBuf` inside the `Bytes` its
external record keeps. When the outer view is empty and has no provenance, an inner view must be
empty and have none either. Without that, a share of an empty owner could point into any
allocation, such as the record of an `IoBufMut`, and the drop of that `IoBufMut` would free a
cell of the share's footprint. Rust never makes such a share: `from_owner` takes the owner's own
pointer, `Bytes::slice` gives an empty slice no provenance (`RawBytes.emptyAt`), and
`into_bytes` is never called on an empty `IoBuf` (`Drops.into_bytes_empty`).

The setup below makes that share. Its record cell is in its footprint and the generated drop of
the `IoBufMut` changes that cell (`esChanges_true`). `Rep` rejects the share (`es_not_bufs`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- An `IoBufMut` over a record, and a share of an empty owner whose own empty view points at
that record. -/
def esSetup : M (IoBufMut × RawBytes.Bytes) := do
  let p ← alloc ⟨8, 1⟩ false
  writeBytes p 7 4
  let o ← Owner.with_refs (.Native p ⟨8, 1⟩) (1 : Usize)
  let y ← Bytes.fromOwner BytesOwner.as_ref_at ownerTag
    (BytesOwner.mk ⟨.null⟩ (Ptr.dangling 1) (0 : Usize))
  pure ({ ptr := p, len := 4, cap := 8, owner := o }, { y with ptr := o._0 })

/-- The world of the setup. -/
def esWorld : World :=
  match esSetup.run 60 World.init with
  | .ok _ w => w
  | _ => World.init

/-- The `IoBufMut` of the setup. -/
def esMut : IoBufMut :=
  match esSetup.run 60 World.init with
  | .ok b _ => b.1
  | _ => ⟨.null, 0, 0, ⟨.null⟩⟩

/-- The share of the setup. -/
def esBytes : RawBytes.Bytes :=
  match esSetup.run 60 World.init with
  | .ok b _ => b.2
  | _ => RawBytes.Bytes.new

/-- The record cell is in the footprint of the share. -/
theorem es_rec_in_foot : 2 ∈ foot esWorld [.bytes esBytes] := by decide

/-- The generated drop of the `IoBufMut` returns and changes the record cell. -/
def esChanges : Bool :=
  match (core.mem.drop_glue esMut).run 60 esWorld with
  | .ok _ w' => decide (w'.cells[2]? ≠ esWorld.cells[2]?)
  | _ => false

theorem esChanges_true : esChanges = true := by decide

/-- The two buffers are not valid together, under any ghost: `Rep` rejects the share, whose
empty view has provenance inside an owner view that has none. -/
theorem es_not_bufs : ¬ Bufs esWorld [.mut esMut, .bytes esBytes] := by
  rintro ⟨⟨i, g, ⟨hinv, -, -⟩, -, rest, hp⟩, -⟩
  have hmem : (Handle.bytes esBytes).h ∈ g.handles := by
    have : (i, (Handle.bytes esBytes).h) ∈ g.held := hp.subset (by simp [entries, Handle.parts])
    exact List.mem_map.mpr ⟨_, this, rfl⟩
  have hrep := (inv_parts hinv).1 _ hmem
  have hb : esBytes = ⟨.into 2 8 40 0, 0, .owner ownerTag
      (Cell.enc (BytesOwner.mk ⟨.null⟩ (Ptr.dangling 1) (0 : Usize))) ⟨3⟩⟩ := by decide
  have hd : D.owner ownerTag (Cell.enc (BytesOwner.mk ⟨.null⟩ (Ptr.dangling 1) (0 : Usize))) =
      some ⟨.null, Ptr.dangling 1, 0⟩ := by decide
  rw [show (Handle.bytes esBytes).h = .bytes esBytes from rfl, hb] at hrep
  unfold repH repBytes at hrep
  simp only [hd] at hrep
  simp [within, noProv, Ptr.dangling] at hrep

end Commonware.LawProof
