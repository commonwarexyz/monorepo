import Commonware.Core.Result
import Commonware.Runtime.Disk

/-!
# Storage requests and replies

A storage operation is a request that is issued, stays pending, and completes later with a
reply. This file is the first-order vocabulary shared by the effect signature of `Core` and the
disk semantics of `Runtime`.
-/

namespace Commonware.Runtime

/--
Errors of the storage model.

`injected c` stands for every failure a runtime may report at will. The other constructors are
the failures that storage code tells apart. They are returned exactly under the conditions the
backends return them.
-/
inductive Error where
  | injected (code : Nat)
  | partitionNameInvalid
  | partitionMissing
  | blobMissing
  | blobInsufficientLength
  | offsetOverflow
  | blobVersionMismatch
  | blobAlreadyOpen
  /--
  The request names a handle that no open of this run returned. Rust code cannot issue such a
  request: a handle does not outlive its run. No variant of `commonware_runtime::Error` maps
  to this constructor.
  -/
  | invalidHandle
  deriving DecidableEq, Repr, Inhabited

/-- Result of a storage operation. -/
abbrev Res (α : Type) := core.result.Result α Error

/-- A blob handle: the index of a file object of the disk. -/
structure Blob where
  id : Nat
  deriving DecidableEq, Repr, Inhabited

/-- The storage handle. All storage state is in the world. -/
structure Storage where
  deriving DecidableEq, Repr, Inhabited

/-- A storage operation as submitted to the runtime. `id` is a blob handle. -/
inductive Request where
  | open (partition : String) (name : Bytes) (vlo vhi : Nat)
  | remove (partition : String) (name : Option Bytes)
  | scan (partition : String)
  | read (id : Nat) (offset len : Nat)
  | write (id : Nat) (offset : Nat) (bytes : Bytes) (sync : Bool)
  | resize (id : Nat) (len : Nat)
  | sync (id : Nat)
  | close (id : Nat)
  deriving DecidableEq, Repr, Inhabited

/--
Whether a request takes effect at its issue. A close is the drop of the last handle of an
open. A drop cannot suspend and performs no I/O (`storage/pending.rs`: "Dropping a handle
performs no I/O"), so a close is never pending and never awaited.
-/
@[simp] def Request.instant : Request → Bool
  | .close _ => true
  | _ => false

/-- What a completed request returns. Each request kind uses one constructor. -/
inductive Reply where
  | unit (r : Res Unit)
  | bytes (r : Res Bytes)
  | opened (r : Res (Blob × Nat × Nat))
  | names (r : Res (List Bytes))
  deriving DecidableEq, Repr, Inhabited

/-- The error a reply reports, if any. -/
def Reply.error? : Reply → Option Error
  | .unit (.Err e) | .bytes (.Err e) | .opened (.Err e) | .names (.Err e) => some e
  | _ => none

/-- Whether the reply reports success. -/
def Reply.isOk : Reply → Bool
  | .unit (.Ok _) | .bytes (.Ok _) | .opened (.Ok _) | .names (.Ok _) => true
  | _ => false

end Commonware.Runtime
