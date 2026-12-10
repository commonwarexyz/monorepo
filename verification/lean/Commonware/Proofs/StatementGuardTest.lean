import Commonware.Proofs.Interface.StatementGuard

/-!
# The interface guard refuses statements over private code

Each theorem below states something through code that rustc does not export, one way each, and
`#interface_statements_refused` refuses it. The class they attack: a statement whose meaning
depends on private code, whatever the path from the statement to it (Core/InterfaceGuard.lean).
The ways: a private field read directly, through definitions of the proof layer, by a match, by
a constructor, by a definition that returns a structure of a Spec module, by a coercion, by a
notation and by a raw projection; an internal function named directly or through an operations
record; the private types themselves, also in the field of a structure of the proof layer; an
impl at a private type, named or through the method of its trait; the size Lean derives for a
public type with private fields; a definition of the runtime boundary that is no instance; a
model of Std that imports generated code. Three statements over public code are accepted. This
module is outside `Proofs/Interface`, so the theorems are tests, not interface statements.
-/

namespace Commonware.Proofs.Interface.Guard.Test

open Commonware Commonware.Runtime
open Commonware.Proofs.Metadata (Ops realOps MError)
open Commonware.Proofs.Metadata.Real
open Commonware.Proofs.Interface.Metadata
open Commonware.Proofs.Interface.Metadata.Real
open commonware_storage.metadata.storage (Metadata)

/-- A private field read directly. -/
theorem privateField (s : Store) (h : s._0.partition = "") : s._0.partition = "" := h

/-- The partition of a handle, one definition of the proof layer away. -/
def partOf (s : Store) : String := s._0.partition

/-- The partition, two definitions away. -/
def partOf2 (s : Store) : String := partOf s

/-- A private field behind two definitions. -/
theorem viaWrapper (s : Store) (h : partOf2 s = "") : partOf2 s = "" := h

/-- The constructor of the handle. -/
theorem viaCtor (s : Store) (i : InnerS) (h : s = ⟨i⟩) : s = ⟨i⟩ := h

/-- A generated function outside the public API (`Inner::get`, internal in visibility.txt)
named directly. -/
theorem viaFunction (i : InnerS) (k : U64)
    (h : commonware_storage.metadata.storage.Inner.get i k = pure none) :
    commonware_storage.metadata.storage.Inner.get i k = pure none := h

/-- A function outside the public API through the operations record. -/
theorem viaInternalField (s : Store) (x : Future (core.result.Result Unit MError × Store))
    (h : (realOps Storage U64 V64 Unit).wait_for_sync s = pure x) :
    (realOps Storage U64 V64 Unit).wait_for_sync s = pure x := h

/-- A match on the handle. -/
theorem viaMatch (s : Store) (h : (match s with | ⟨i⟩ => i.partition) = "") :
    (match s with | ⟨i⟩ => i.partition) = "" := h

/-- An operations record that is not one: a field holds a function of the proof layer that reads a
private field. -/
noncomputable def fakeOps : Ops Store (commonware_runtime.utils.handle.Handle Unit) Storage U64 V64
    Unit :=
  { realOps Storage U64 V64 Unit with get := fun s k => pure (stagedOf s._0 k) }

/-- A statement through the fake operations record. -/
theorem viaFakeOps (s : Store) (k : U64) (h : fakeOps.get s k = pure none) :
    fakeOps.get s k = pure none := h

/-- The relation of the instance named directly instead of through `realSpec.Rep`. -/
theorem viaRep (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w) :
    RealRep a s w := h

/-! ## Known ways past the guard

A definition of the proof layer that returns a structure of a Spec module, a coercion, the
projection of an operations record, an instance generated for a private type, a notation, and
the private types themselves. -/

/-- A view built from private fields by a definition of the proof layer. -/
def viewOfFields (s : Store) : View U64 V64 Unit where
  cfg := ⟨s._0.partition, ()⟩
  map := fun _ => none
  synced := fun _ => none
  room := s._0.state.cursor.val.toNat + s._0.state.next_version.toNat

/-- Private fields through a definition that returns a structure of a Spec module. -/
theorem viaSpecStructure (s : Store) : (viewOfFields s).room = (viewOfFields s).room := rfl

/-- A view of a private field, as a coercion. -/
def coeView (s : Store) : View U64 V64 Unit where
  cfg := ⟨s._0.partition, ()⟩
  map := fun _ => none
  synced := fun _ => none
  room := s._0.state.key_order_changed.toNat

instance instCoeStoreView : Coe Store (View U64 V64 Unit) := ⟨coeView⟩

/-- A private field through a coercion. -/
theorem viaCoercion (s : Store) :
    (s : View U64 V64 Unit).room = (s : View U64 V64 Unit).room := rfl

/-- An operations record whose field holds a generated function outside the public API. -/
structure PrivateOps where
  writeNext : InnerS → Bool →
    M (Future (core.result.Result (commonware_runtime.utils.handle.Handle Unit)
        commonware_runtime.Error × InnerS))

/-- The record at `Inner::write_next_version`. -/
noncomputable def privateOps : PrivateOps where
  writeNext s p := commonware_storage.metadata.storage.Inner.write_next_version s p

/-- An internal function through the projection of an operations record. -/
theorem viaOpsProjection (i : InnerS) :
    privateOps.writeNext i false = privateOps.writeNext i false := rfl

/-- The destructor generated for the private `Wrapper`. -/
theorem viaGeneratedInstance (w : commonware_storage.metadata.storage.Wrapper Blob U64) :
    (letI : core.marker.Destruct (commonware_storage.metadata.storage.Wrapper Blob U64) :=
      commonware_storage.metadata.storage.Wrapper.instDestruct
     core.mem.drop_glue w) =
    (letI : core.marker.Destruct (commonware_storage.metadata.storage.Wrapper Blob U64) :=
      commonware_storage.metadata.storage.Wrapper.instDestruct
     core.mem.drop_glue w) := rfl

/-- A view of the private version counter. -/
def nextVersionView (s : Store) : View U64 V64 Unit where
  cfg := ⟨s._0.partition, ()⟩
  map := fun _ => none
  synced := fun _ => none
  room := s._0.state.next_version.toNat

set_option quotPrecheck false in
local notation:max "privNextVersion " s:arg => (nextVersionView s).room

/-- A private field through a notation. -/
theorem viaNotation (s : Store) : privNextVersion s = privNextVersion s := rfl

/-- The private types of the store named in a statement. -/
theorem viaPrivateTypes (_ : InnerS) (_ : commonware_storage.metadata.storage.State Blob U64)
    (_ : commonware_storage.metadata.storage.Wrapper Blob U64) : True := trivial

/-! ## Impls at private types

An instance that stands for an impl whose type is private, named directly or through the
method of its trait. -/

/-- `Drop` of `BytesOwner`, a private struct of the buffers. -/
theorem viaDropImpl :
    (commonware_runtime.«commonware_runtime::iobuf::owner::{impl#5}» :
      core.ops.drop.Drop commonware_runtime.iobuf.owner.BytesOwner) =
    commonware_runtime.«commonware_runtime::iobuf::owner::{impl#5}» := rfl

/-- `From<Owner> for Descriptor`, two private types. -/
theorem viaFromImpl :
    (commonware_runtime.«commonware_runtime::iobuf::owner::{impl#2}» :
      core.convert.From commonware_runtime.iobuf.owner.Owner
        commonware_runtime.iobuf.owner.Descriptor) =
    commonware_runtime.«commonware_runtime::iobuf::owner::{impl#2}» := rfl

/-- `Read` of `Checksum`, a private struct of the paged buffer. -/
theorem viaReadImpl :
    (commonware_runtime.«commonware_runtime::utils::buffer::paged::{impl#4}» :
      commonware_codec.codec.Read commonware_runtime.utils.buffer.paged.Checksum) =
    commonware_runtime.«commonware_runtime::utils::buffer::paged::{impl#4}» := rfl

/-- `Write` of `Checksum` through the method of the trait. -/
theorem viaWriteImpl {B : Type} [bytes.buf.buf_mut.BufMut B]
    (c : commonware_runtime.utils.buffer.paged.Checksum) (b : B) (x : Unit × B)
    (h : commonware_codec.codec.Write.write
      (self := commonware_runtime.«commonware_runtime::utils::buffer::paged::{impl#3}») c b
      = pure x) :
    commonware_codec.codec.Write.write
      (self := commonware_runtime.«commonware_runtime::utils::buffer::paged::{impl#3}») c b
      = pure x := h

/-- The destructor generated for `Inner`, the private state of the store. -/
theorem viaDestructImpl {E K V : Type} [commonware_runtime.Storage E]
    [core.marker.Destruct E] [core.marker.Destruct K] [core.marker.Destruct V]
    [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
    (i : commonware_storage.metadata.storage.Inner E K V)
    (h : core.marker.Destruct.drop_glue
      (self := commonware_storage.metadata.storage.Inner.instDestruct) i = pure ()) :
    core.marker.Destruct.drop_glue
      (self := commonware_storage.metadata.storage.Inner.instDestruct) i = pure () := h

/-! ## Seven more ways: each meets one rule of the guard

A projection written as `Expr.proj`, a private type in a field of a structure of the proof
layer, the `SizeOf` that Lean derives for a public type with private fields, a definition of
the runtime boundary that is no instance, a model of Std that imports generated code, and a
method of the models' `Cell` at a generated instance, taken in the statement or by a definition
the instance is handed to. -/

/-- The first field of a structure as `Expr.proj`, which names no constant. -/
elab "proj0% " t:term:max : term => do
  let e ← Lean.Elab.Term.elabTerm t none
  let ty ← Lean.Meta.whnf (← Lean.Meta.inferType e)
  let some s := ty.getAppFn.constName? | Lean.throwError "proj0%: not a structure"
  return Lean.mkProj s 0 e

/-- The private field of the handle, read by `Expr.proj`. -/
theorem viaRawProjection (s : Store) (h : proj0% s = proj0% s) : proj0% s = proj0% s := h

/-- A structure of the proof layer with a field of a private type. -/
structure Holder where
  inner : InnerS

/-- A private type through the field of a structure. -/
theorem viaFieldType (h : Holder) : h = h := rfl

/-- The size Lean derives for the handle, which counts its private fields. -/
theorem viaSizeOf (s : Store) : sizeOf s = sizeOf s := rfl

/-- The bit of the private field of the write options, which the runtime boundary reads. -/
theorem viaBoundaryHelper (o : commonware_runtime.WriteOptions) :
    Commonware.Glue.syncBit o = Commonware.Glue.syncBit o := rfl

/-- The chunks of a buffer list, which the model reads through its private variants. -/
theorem viaStdModel (io : commonware_runtime.iobuf.bufs.IoBufs) :
    Commonware.Buf.chunksOf io = Commonware.Buf.chunksOf io := rfl

/-- The encoding of a buffer into a cell of the world: a method of the models' `Cell`, taken at the
generated instance for `IoBuf`, a public type with private fields. -/
theorem viaCellMethod (b : commonware_runtime.iobuf.buf.IoBuf) :
    Commonware.Cell.enc b = Commonware.Cell.enc b := rfl

/-- The encoding of a buffer through a definition of the proof layer that takes the instance. -/
def encodeWith (inst : Commonware.Cell commonware_runtime.iobuf.buf.IoBuf)
    (b : commonware_runtime.iobuf.buf.IoBuf) : Commonware.Val :=
  @Commonware.Cell.enc _ inst b

/-- The generated instance handed to a definition of the proof layer, which takes its method. -/
theorem viaViewArgument (b : commonware_runtime.iobuf.buf.IoBuf) :
    encodeWith inferInstance b = encodeWith inferInstance b := rfl

/-! ## Controls: statements the guard accepts -/

/-- The destructor of the handle, a public type. -/
theorem pubDestruct {E K V : Type} [commonware_runtime.Storage E]
    [core.marker.Destruct E] [core.marker.Destruct K] [core.marker.Destruct V]
    [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
    (m : commonware_storage.metadata.storage.Metadata E K V)
    (h : core.marker.Destruct.drop_glue
      (self := commonware_storage.metadata.storage.Metadata.instDestruct) m = pure ()) :
    core.marker.Destruct.drop_glue
      (self := commonware_storage.metadata.storage.Metadata.instDestruct) m = pure () := h

/-- `Default` of `IoBuf`, a public type. -/
theorem pubDefault :
    (commonware_runtime.«commonware_runtime::iobuf::buf::{impl#7}» :
      core.default.Default commonware_runtime.iobuf.buf.IoBuf) =
    commonware_runtime.«commonware_runtime::iobuf::buf::{impl#7}» := rfl

/-- `Metadata::get` on the store of the model storage, through a definition of the proof
layer that names public code only. -/
def getOf (s : Store) (k : U64) : M (Option V64) :=
  commonware_storage.metadata.storage.Metadata.get s k

/-- A public function of the store through a definition of the proof layer. -/
theorem pubFunction (s : Store) (k : U64) (h : getOf s k = pure none) : getOf s k = pure none := h

end Commonware.Proofs.Interface.Guard.Test

#interface_statements_refused
  Commonware.Proofs.Interface.Guard.Test.privateField
  Commonware.Proofs.Interface.Guard.Test.viaWrapper
  Commonware.Proofs.Interface.Guard.Test.viaCtor
  Commonware.Proofs.Interface.Guard.Test.viaFunction
  Commonware.Proofs.Interface.Guard.Test.viaInternalField
  Commonware.Proofs.Interface.Guard.Test.viaMatch
  Commonware.Proofs.Interface.Guard.Test.viaFakeOps
  Commonware.Proofs.Interface.Guard.Test.viaRep
  Commonware.Proofs.Interface.Guard.Test.viaSpecStructure
  Commonware.Proofs.Interface.Guard.Test.viaCoercion
  Commonware.Proofs.Interface.Guard.Test.viaOpsProjection
  Commonware.Proofs.Interface.Guard.Test.viaGeneratedInstance
  Commonware.Proofs.Interface.Guard.Test.viaNotation
  Commonware.Proofs.Interface.Guard.Test.viaPrivateTypes
  Commonware.Proofs.Interface.Guard.Test.viaDropImpl
  Commonware.Proofs.Interface.Guard.Test.viaFromImpl
  Commonware.Proofs.Interface.Guard.Test.viaReadImpl
  Commonware.Proofs.Interface.Guard.Test.viaWriteImpl
  Commonware.Proofs.Interface.Guard.Test.viaDestructImpl
  Commonware.Proofs.Interface.Guard.Test.viaRawProjection
  Commonware.Proofs.Interface.Guard.Test.viaFieldType
  Commonware.Proofs.Interface.Guard.Test.viaSizeOf
  Commonware.Proofs.Interface.Guard.Test.viaBoundaryHelper
  Commonware.Proofs.Interface.Guard.Test.viaStdModel
  Commonware.Proofs.Interface.Guard.Test.viaCellMethod
  Commonware.Proofs.Interface.Guard.Test.viaViewArgument

#interface_statements
  Commonware.Proofs.Interface.Guard.Test.pubDestruct
  Commonware.Proofs.Interface.Guard.Test.pubDefault
  Commonware.Proofs.Interface.Guard.Test.pubFunction
