import Commonware.Glue.OpLaws
import Commonware.Std.Prelude
import Commonware.Std.HandleDrop

/-!
# Destructors

Extracted code calls `core.mem.drop_glue x` where Rust drops a value whose destructor the
extractor cannot see through. `Destruct T` is the model side: what dropping a `T` does.

```text
 type                                   Destruct.drop
 integers, Bool, Unit, String, errors   pure ()            plain data
 Option, pair, Result, Array            the parts, in order
 Runtime.Storage                        pure ()            the handle carries no state
 Runtime.Blob                           Blob.close         releases the lease of the open
 Future a                               M.cancel           what it owns where it stands
 Handle T                               M.cancel of its    what it waits for goes on
                                        future
```

The drop of a blob handle is a close. A Rust `Blob` is one open and is not `Clone`: owners share
it through `Arc`. The translation counts every `Arc` whose content's drop runs code
(`Std/Arc.lean`), so the close runs at the release of the last `Arc` of the open.

`core.mem.drop_glue` is uninterpreted at a type without a drop model. `DropsAs T` is the
hypothesis that it is the model destructor at `T`. A theorem about code that drops lists one
`[DropsAs T]` per dropped type, and `drop_glue_eq` then rewrites every drop.
`DropsAs.satisfiable` shows the hypothesis at one type is consistent with any constant of the
type of `drop_glue`. A handle needs no such hypothesis: `Std/HandleDrop.lean` gives it its
drop model, so `drop_glue` of a handle is `Handle.drop` (`drop_glue_handle`).
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- What dropping a value of type `T` does. -/
class Destruct (T : Type) where
  drop : T → M Unit

/-- A type whose values drop without any effect. -/
class PlainDrop (T : Type) [Destruct T] : Prop where
  drop_eq : ∀ x : T, Destruct.drop x = pure ()

attribute [simp, wp_simps] PlainDrop.drop_eq

/-- Declare plain data: the destructor does nothing. -/
macro "plain_drop " t:term : command =>
  `(instance : Destruct $t := ⟨fun _ => pure ()⟩
    instance : PlainDrop $t := ⟨fun _ => rfl⟩)

plain_drop Unit
plain_drop Bool
plain_drop Nat
plain_drop U8
plain_drop U16
plain_drop U32
plain_drop U64
plain_drop Usize
plain_drop I8
plain_drop I16
plain_drop I32
plain_drop I64
plain_drop Isize
plain_drop String
plain_drop Commonware.Erased
plain_drop Runtime.Storage
plain_drop Runtime.Error
plain_drop core.io.error.Error
plain_drop core.num.error.TryFromIntError
plain_drop alloc.alloc.Global

/--
A future drops where it stands: it runs the destructors that its scope marks owe there
(`M.cancel`). The requests it issued stay pending.
-/
instance {α : Type} : Destruct (Future α) := ⟨M.cancel⟩

/--
A `Handle` drops its completion future where it stands (`Std/HandleDrop.lean`): it runs what
that future owes there, and the requests it issued stay pending. `Blob::start_sync` (runtime
lib.rs:1025): "It continues even if the returned `Handle` is dropped." A handle whose future
owes nothing drops without effect (`drop_ready`, and the handles of the runtime in
`Glue/ReadManyLaws.lean`).
-/
instance {T : Type} : Destruct (commonware_runtime.utils.handle.Handle T) :=
  ⟨commonware_runtime.utils.handle.Handle.drop⟩

/-- The drop of a handle is the cancel of its future. -/
@[simp] theorem drop_handle {T : Type} (h : commonware_runtime.utils.handle.Handle T) :
    Destruct.drop h = M.cancel h.fut := rfl

/-- The destructor of extracted code at a handle is its drop model. -/
@[simp] theorem drop_glue_handle {T : Type} (h : commonware_runtime.utils.handle.Handle T) :
    core.mem.drop_glue h = Destruct.drop h := rfl

/-- A ready handle (`Handle::ready`) drops without effect: its future is a value. -/
@[simp] theorem drop_ready {T : Type} (r : core.result.Result T commonware_runtime.Error) :
    Destruct.drop (⟨pure r⟩ : commonware_runtime.utils.handle.Handle T) = pure () :=
  M.ext fun _ => rfl

/-- The drop of the last handle of an open releases its lease. -/
instance : Destruct Blob := ⟨Blob.close⟩

@[simp] theorem drop_blob (b : Blob) : Destruct.drop b = b.close := rfl

instance {T : Type} [Destruct T] : Destruct (Option T) where
  drop
    | some x => Destruct.drop x
    | none => pure ()

instance {T : Type} [Destruct T] [PlainDrop T] : PlainDrop (Option T) where
  drop_eq x := by cases x <;> simp [Destruct.drop]

instance {A B : Type} [Destruct A] [Destruct B] : Destruct (A × B) where
  drop x := do Destruct.drop x.1; Destruct.drop x.2

instance {A B : Type} [Destruct A] [Destruct B] [PlainDrop A] [PlainDrop B] :
    PlainDrop (A × B) where
  drop_eq x := by simp [Destruct.drop]

instance {T E : Type} [Destruct T] [Destruct E] : Destruct (core.result.Result T E) where
  drop
    | .Ok x => Destruct.drop x
    | .Err e => Destruct.drop e

instance {T E : Type} [Destruct T] [Destruct E] [PlainDrop T] [PlainDrop E] :
    PlainDrop (core.result.Result T E) where
  drop_eq x := by cases x <;> simp [Destruct.drop]

/-- Drop the elements of a list, first to last. -/
def dropList {T : Type} [Destruct T] : List T → M Unit
  | [] => pure ()
  | x :: rest => do Destruct.drop x; dropList rest

theorem dropList_plain {T : Type} [Destruct T] [PlainDrop T] (l : List T) :
    dropList l = pure () := by
  induction l with
  | nil => rfl
  | cons x rest ih => simp [dropList, ih]

/-- A vector or array drops its elements in order. -/
instance {T : Type} [Destruct T] : Destruct (Array T) := ⟨fun a => dropList a.toList⟩

instance {T : Type} [Destruct T] [PlainDrop T] : PlainDrop (Array T) where
  drop_eq a := dropList_plain a.toList

/-! ## The opaque destructor of extracted code -/

/-- The hypothesis that `core.mem.drop_glue` at type `T` is the model destructor of `T`. -/
class DropsAs (T : Type) [Destruct T] : Prop where
  eq : ∀ x : T, core.mem.drop_glue x = Destruct.drop x

@[simp, wp_simps] theorem drop_glue_eq {T : Type} [Destruct T] [DropsAs T] (x : T) :
    core.mem.drop_glue x = Destruct.drop x := DropsAs.eq x

@[simp, wp_simps] theorem drop_glue_if_eq {T : Type} [Destruct T] [DropsAs T] (flag : Bool)
    (x : T) : core.mem.drop_glue_if flag x = if flag then Destruct.drop x else pure () := by
  simp only [core.mem.drop_glue_if, drop_glue_eq]

/--
`DropsAs T` is consistent: some function of the type of `drop_glue` is the model destructor
at `T`. Hypotheses at several types are jointly consistent when the types differ or their
destructors agree.
-/
theorem DropsAs.satisfiable (T : Type) [Destruct T] :
    ∃ g : (U : Type) → U → M Unit, ∀ x : T, g T x = Destruct.drop x := by
  classical
  refine ⟨fun U x => if h : U = T then Destruct.drop (cast h x) else pure (), fun x => ?_⟩
  simp

/-- The drop of plain data is a no-op: it returns at once in the same world. -/
theorem wp_drop_glue_plain {T : Type} [Destruct T] [PlainDrop T] [DropsAs T] (x : T)
    (Q : Post Unit) (w : World) : wp (core.mem.drop_glue x) Q w = Q.ok () w := by
  simp only [drop_glue_eq, PlainDrop.drop_eq, wp_pure]

/--
The drop of the last handle of an open is `Blob.close`: on an idle world the lease is released
at once. No answer is used and the process cannot die at the drop.
-/
theorem wp_drop_glue_blob [DropsAs Blob] {w : World} (hi : w.pending = []) (hf : w.Fresh)
    (b : Blob) (Q : Post Unit) :
    wp (core.mem.drop_glue b) Q w = Q.ok () (w.closed b.id) := by
  rw [drop_glue_eq, drop_blob, wp_close hi hf]

/-- A close releases a held lease and changes nothing else. -/
theorem closed_disk_held {w : World} {b : Blob} {f : File} (hg : w.disk.files[b.id]? = some f)
    (hl : f.lease = .held) :
    (w.closed b.id).disk = w.disk.setFile b.id { f with lease := .released } := by
  simp only [World.closed_disk, Disk.completeClose, hg, hl, ite_true]

/--
The drop of a future that owes nothing where it stands (no scope mark at its root, as a ticket
future) runs nothing: no effect, no answer consumed, same world.
-/
theorem wp_drop_glue_future {α : Type} (fut : Future α)
    (h : ∀ n, (fut.tree n).cancel [] = .ret ()) (Q : Post Unit) (w : World) :
    wp (core.mem.drop_glue fut) Q w = Q.ok () w := by
  show wp (M.cancel fut) Q w = _
  have : M.cancel fut = pure () := M.ext h
  rw [this, wp_pure]

/-- A ticket future owes nothing: its drop runs nothing. -/
@[simp] theorem cancel_awaitUnit (t : Nat) : M.cancel (awaitUnit t) = pure () :=
  M.ext fun _ => rfl

/--
A sync handle that is dropped leaves its request pending: starting a sync and dropping the
handle is exactly the issue of the sync request.
-/
theorem start_sync_then_drop (b : Blob) :
    (do let fut ← b.start_sync; Destruct.drop fut) = (do let _ ← b.startSyncTicket; pure ()) := by
  simp only [Blob.start_sync, bind_assoc, pure_bind]
  show (do let x ← b.startSyncTicket; M.cancel (awaitUnit x)) = _
  simp only [cancel_awaitUnit]

end Commonware.Glue
