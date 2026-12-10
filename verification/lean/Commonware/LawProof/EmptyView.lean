import Commonware.LawProof.MutOver

/-!
# An empty view that owns nothing lies in no heap block and no record

`Rep` (`Core/RawRep.lean`) accepts an empty view under an empty owner word only with a dangling
pointer or in a `'static` region. The generated code makes every such view by `IoBuf::default`,
`Bytes::new` or a `'static` slice. Without that clause `Rep` accepted the state below: an empty
`IoBuf` whose pointer lies in the record of an `IoBufMut`. The generated drop of the
`IoBufMut` frees that record, a cell in the footprint of the `IoBuf`, so the law `drop_mut`
(`Keeps (foot w hs)`) failed there.

```text
 cell  what
 0     heap block of 8 bytes, 4 written, held by the IoBufMut
 1     count of the record: 1
 2     native record of block 0, at base 8
 3     owner cell of the IoBuf: empty word. Its pointer is the record pointer, length 0
```

`ev_rec_in_foot` and `evChanges_true` show the cell and the write, and `ev_not_bufs` that the
state is not valid now.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- An `IoBufMut` over a native record, and an empty `IoBuf` with an empty word whose pointer
is the record pointer. -/
def evSetup : M (IoBufMut × IoBuf) := do
  let p ← alloc ⟨8, 1⟩ false
  writeBytes p 7 4
  let o ← Owner.with_refs (.Native p ⟨8, 1⟩) (1 : Usize)
  let c ← OwnerCell.new ⟨.null⟩
  pure ({ ptr := p, len := 4, cap := 8, owner := o }, { ptr := o._0, len := 0, owner := c })

/-- The world the setup leaves. -/
def evWorld : World :=
  match evSetup.run 60 World.init with
  | .ok _ w => w
  | _ => World.init

/-- The `IoBufMut` of the setup. -/
def evMut : IoBufMut :=
  match evSetup.run 60 World.init with
  | .ok b _ => b.1
  | _ => ⟨.null, 0, 0, ⟨.null⟩⟩

/-- The empty `IoBuf` of the setup. -/
def evBuf : IoBuf :=
  match evSetup.run 60 World.init with
  | .ok b _ => b.2
  | _ => ⟨.null, 0, ⟨⟨0⟩⟩⟩

/-- The record cell is in the footprint of the empty view. -/
theorem ev_rec_in_foot : 2 ∈ foot evWorld [.buf evBuf] := by decide

/-- The generated drop of the `IoBufMut` returns and frees the record cell. -/
def evChanges : Bool :=
  match (core.mem.drop_glue evMut).run 60 evWorld with
  | .ok _ w' => decide (w'.cells[2]? ≠ evWorld.cells[2]?)
  | _ => false

theorem evChanges_true : evChanges = true := by decide

/-- The two buffers are not valid together, under any ghost: `Rep` rejects the empty view. -/
theorem ev_not_bufs : ¬ Bufs evWorld [.mut evMut, .buf evBuf] := by
  rintro ⟨⟨i, g, hl, -, rest, hp⟩, -⟩
  have hmem : (Handle.buf evBuf).h ∈ g.handles := by
    have : (i, (Handle.buf evBuf).h) ∈ g.held := hp.subset (by simp [entries, Handle.parts])
    exact List.mem_map.mpr ⟨_, this, rfl⟩
  have hrep := (inv_parts hl.1).1 _ hmem
  have hw : cellAs (T := Ptr) (cellsLess D (cellsOf evWorld) g.over) evBuf.owner._0.id =
      some (.addr 0) := by
    rw [cellAs_ptr_cellsLess]; decide
  have hs : staticView (cellsLess D (cellsOf evWorld) g.over) evBuf.ptr 0 = false := by
    rw [staticView_shape (allocOf_cellsLess D evWorld g.over)]; decide
  have hp0 : noProv evBuf.ptr = false := by decide
  have hn : evBuf.ptr.isNull = false := by decide
  have hl0 : evBuf.len.val.toNat = 0 := by decide
  rw [show (Handle.buf evBuf).h = .buf evBuf.ptr evBuf.len.val.toNat evBuf.owner._0 from rfl,
    hl0] at hrep
  unfold repH repBuf repBufCore at hrep
  simp [hw, hs, hp0, hn, recordAt] at hrep

end Commonware.LawProof
