import Commonware.LawProof.Reads

/-!
# Drops of the buffer types run their generated destructors

The configuration roots the `Drop` impls of `runtime/src/iobuf`: `IoBuf`, `IoBufMut` and
`BytesOwner`. So the destructor of each buffer type is its generated `Drop::drop`, which the
extractor wires as the type's `Destruct` instance. A type that holds a buffer takes that
destructor as an instance argument, and every use in the generated code finds the wired
instance, not the uninterpreted fallback `Std.unknown_drop`.

```text
 value dropped      what runs
 IoBuf              IoBuf::drop: drop_view, then release_unique when it returns true
 IoBufMut           IoBufMut::drop: release_unique over the whole capacity
 BytesOwner         BytesOwner::drop: release_view, reached from Bytes::drop through the
                    OwnerDrops instance at the owner's type tag
 another owner      Std.unknown_drop: the table has BytesOwner only (ownerDrops_other)
 freeze of len 0    IoBufMut::drop, then IoBuf::default
 Bytes::from(b)     for an empty b: Bytes::new, then IoBuf::drop
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The destructor of a generated `IoBuf` is its generated `Drop::drop`. -/
theorem drop_glue_buf (b : IoBuf) :
    core.mem.drop_glue b = (do let (_, _) ← IoBuf.Drop.drop b; pure ()) := rfl

/-- The destructor of a generated `IoBufMut` is its generated `Drop::drop`. -/
theorem drop_glue_mut (b : IoBufMut) :
    core.mem.drop_glue b = (do let (_, _) ← IoBufMut.Drop.drop b; pure ()) := rfl

/-- The destructor of a generated `BytesOwner` is its generated `Drop::drop`. -/
theorem drop_glue_owner [OwnerDrops] (o : BytesOwner) :
    core.mem.drop_glue o = (do let (_, _) ← BytesOwner.Drop.drop o; pure ()) := rfl

/-- The last drop of a `from_owner` share with the owner tag runs the generated destructor of
the decoded `BytesOwner`. Inside it the last drop of another such share runs the uninterpreted
`Std.unknown_drop`. -/
theorem ownerDrops_owner (v : Val) :
    commonware_runtime.ownerDrops.dropOwner ownerTag v =
      (letI : OwnerDrops := Commonware.RawBytes.callerOwners
       match (Cell.dec v : Option BytesOwner) with
       | some o => core.mem.drop_glue o
       | none => M.ub) := rfl

/-- The runtime's table decodes one owner type, `BytesOwner`: the last drop of a `from_owner`
share whose owner has any other tag runs the uninterpreted `Std.unknown_drop` of the tag and the
owner's encoding. A `Bytes` that a crate which is not generated made by `from_owner` over a
type of its own is such a share: Rust runs that owner's `Drop`, which the model does not know,
so a fact holds of a run that drops one only when it holds for every such destructor. Premise:
the tag is not that of `BytesOwner`. -/
theorem ownerDrops_other (tag : Nat) (v : Val) (h : tag ≠ ownerTag) :
    commonware_runtime.ownerDrops.dropOwner tag v = Commonware.Std.unknown_drop (tag, v) := by
  have h' : ¬tag = typeTag "commonware_runtime::iobuf::owner::BytesOwner" := h
  show (if tag = typeTag "commonware_runtime::iobuf::owner::BytesOwner" then _
    else Commonware.Std.unknown_drop (tag, v)) = Commonware.Std.unknown_drop (tag, v)
  simp only [h', ite_false]

/-- `IoBufMut::freeze` of an empty buffer runs its destructor, then makes `IoBuf::default`. -/
theorem freeze_empty (b : IoBufMut) (h : b.len = 0) :
    IoBufMut.freeze b = (do
      core.mem.drop_glue b
      IoBuf.Default.default) := by
  unfold IoBufMut.freeze
  simp only [h, BEq.rfl, ite_true, M.unwinding_pure, core.mem.drop_glue_if, Bool.false_eq_true,
    ↓reduceIte, M.unwinding_cons_pure, M.unwinding_nil]
  rfl

/-- `From<IoBuf> for Bytes` of an empty buffer makes an empty `Bytes` and runs the buffer's
destructor. -/
theorem into_bytes_empty (b : IoBuf) (h : b.len = 0) :
    core.convert.From.«from» (Self := RawBytes.Bytes) b = (do
      core.mem.drop_glue b
      pure RawBytes.Bytes.new) := by
  show Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» b = _
  unfold Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» IoBuf.is_empty
  simp only [h, BEq.rfl, ite_true, pure_bind, M.unwinding_pure]

end Commonware.LawProof
