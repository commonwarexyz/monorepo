import Commonware.Proofs.CheckpointCommit
import Commonware.Proofs.Durability
import Commonware.Proofs.FixedRecoveryHelpers
import Commonware.Proofs.MetadataFrame

/-!
# The fixed journal: vocabulary of the ordering claims

The ordering claims of DESIGN.md section 8 are stated over the world: over the crash states
of every world a journal method can stop in. Two views of a crash state `d` matter.

```text
 C.durable home d      the checkpoint entries a reopen loads (contract of Metadata)
   wmOf e                the recovery watermark, clearOf e the target of a clear in progress
 Backed d n            a recovery on d finds every item below position n in the blobs
```

The laws of the blob set that hold at the model storage are theorems of
`JournalModel.lean` and `JournalModelDrop.lean` (`Model.start_sync_spec`, `Model.await_spec`,
`Model.drop_writable`, `Model.drop_checkpoint`): a return keeps the stores opened with `home`
usable in a world at rest, a crash keeps old checkpoint entries and the backing of what the
blob set knew durable. A one relation law `stepPost (BlobStep ..)` for the destructor of a blob
handle is false there (`R3Pub.drop_blob_not_blobStep`).

```text
 step                          checkpoint entries of crash states      backing
 BlobStep     sync, await      old                                     never lost
 StoreKept    clear            old                                     may be lost
 checkpoint commit             old, new or torn (commitPostSafe)       never lost (sync_frame)
```
-/

namespace Commonware.Proofs.Journal

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.journal.durability (Barrier)
open commonware_runtime.utils.handle (Handle)
open commonware_storage.metadata (Config)

/-- The conjunction of two postconditions. -/
def Post.and {α : Type} (Q₁ Q₂ : Post α) : Post α where
  ok a w := Q₁.ok a w ∧ Q₂.ok a w
  panic := Q₁.panic ∧ Q₂.panic
  crash w := Q₁.crash w ∧ Q₂.crash w
  div := Q₁.div ∧ Q₂.div

/-- Two facts about one computation on one world hold together. -/
theorem wp_and {α : Type} {m : M α} {Q₁ Q₂ : Post α} {w : World} (h₁ : wp m Q₁ w)
    (h₂ : wp m Q₂ w) : wp m (Post.and Q₁ Q₂) w := by
  unfold wp at h₁ h₂ ⊢
  cases hm : m.result w <;> rw [hm] at h₁ h₂ <;> first | exact h₁.elim | exact ⟨h₁, h₂⟩

/-- The watermark of the entries, if one is recorded, is at most `b`. -/
def WmLe (e : CpEntries) (b : U64) : Prop := ∀ n, wmOf e = some n → RInt.toInt n ≤ RInt.toInt b

theorem WmLe.mono {e : CpEntries} {b b' : U64} (h : WmLe e b) (hb : RInt.toInt b ≤ RInt.toInt b') :
    WmLe e b' := fun n hn => Int.le_trans (h n hn) hb

/-- Backing that every crash state of `w` has, every crash state of `w'` has. -/
def BackedKept (Backed : Disk → U64 → Prop) (w w' : World) : Prop :=
  ∀ n, CrashSafe (fun d => Backed d n) w → CrashSafe (fun d => Backed d n) w'

theorem BackedKept.refl (Backed : Disk → U64 → Prop) (w : World) : BackedKept Backed w w :=
  fun _ h => h

theorem BackedKept.trans {Backed : Disk → U64 → Prop} {w₁ w₂ w₃ : World}
    (h₁ : BackedKept Backed w₁ w₂) (h₂ : BackedKept Backed w₂ w₃) : BackedKept Backed w₁ w₃ :=
  fun n h => h₂ n (h₁ n h)

theorem Old.trans {X : Type} {view : Disk → X} {w₁ w₂ w₃ : World} (h₁ : Old view w₁ w₂)
    (h₂ : Old view w₂ w₃) : Old view w₁ w₃ := by
  intro d₃ hd₃
  obtain ⟨d₂, hd₂, e₂⟩ := h₂ d₃ hd₃
  obtain ⟨d₁, hd₁, e₁⟩ := h₁ d₂ hd₂
  exact ⟨d₁, hd₁, e₂.trans e₁⟩

section steps

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  (C : Contract (realOps E U64 VecU64 Unit)) (home : Config Unit)

/--
A step that leaves the checkpoint store alone: its handles stay usable and every crash state
shows checkpoint entries that a crash state before the step showed.
-/
def StoreKept (w w' : World) : Prop :=
  (∀ s : Store E, C.Live s w → C.Live s w') ∧ Old (C.durable home) w w'

/-- A step that leaves the checkpoint store alone and loses no backing. -/
def BlobStep (Backed : Disk → U64 → Prop) (w w' : World) : Prop :=
  StoreKept C home w w' ∧ BackedKept Backed w w'

theorem StoreKept.refl (w : World) : StoreKept C home w w := ⟨fun _ h => h, Old.refl _ w⟩

theorem BlobStep.refl (Backed : Disk → U64 → Prop) (w : World) : BlobStep C home Backed w w :=
  ⟨StoreKept.refl C home w, BackedKept.refl Backed w⟩

variable {C home}

theorem StoreKept.trans {w₁ w₂ w₃ : World} (h₁ : StoreKept C home w₁ w₂)
    (h₂ : StoreKept C home w₂ w₃) : StoreKept C home w₁ w₃ :=
  ⟨fun s hs => h₂.1 s (h₁.1 s hs), Old.trans h₁.2 h₂.2⟩

theorem BlobStep.trans {Backed : Disk → U64 → Prop} {w₁ w₂ w₃ : World}
    (h₁ : BlobStep C home Backed w₁ w₂) (h₂ : BlobStep C home Backed w₂ w₃) :
    BlobStep C home Backed w₁ w₃ :=
  ⟨h₁.1.trans h₂.1, h₁.2.trans h₂.2⟩

end steps

section env

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  (C : Contract (realOps E U64 VecU64 Unit)) (home : Config Unit)

/--
The postcondition of a step of the opaque parts: the relation `R` holds between the world
before and the world the step returns or dies in, and `ok` holds of a normal return. The
step does not panic and does not diverge.
-/
def stepPost {α : Type} (R : World → World → Prop) (w : World) (ok : α → World → Prop) :
    Post α where
  ok a w' := R w w' ∧ ok a w'
  crash w' := R w w'

/-- The frame of a checkpoint commit on the blobs: wherever it stops, no backing is lost. -/
def framePost (α : Type) (Backed : Disk → U64 → Prop) (w : World) : Post α where
  ok _ w' := BackedKept Backed w w'
  panic := True
  crash w' := BackedKept Backed w w'
  div := True

end env

/--
Dropping a barrier has no effect: a `u64` and one observer of a shared completion.
`SyncCompletion` (storage lib.rs:20-21): "dropping one neither cancels the sync nor consumes
its result". The generated destructor of `Barrier` runs nothing.
-/
theorem drop_barrier (b : Barrier) : core.mem.drop_glue b = pure () := rfl

/--
The clause `sync_frame` from the frame of a commit (`Contract.sync_frame`), for any store
contract: a commit loses no backing when backing is local to one partition other than the
store's. `linksAgree` holds on every reachable disk.
-/
theorem framePost_of_syncFrame {S H E K V Cc : Type} [DecidableEq K] {ops : Ops S H E K V Cc}
    {ct : Contract ops} {Backed : Disk → U64 → Prop} {q : String}
    (hI : ∀ n, Disk.LocalTo q fun d => Backed d n) {s : S} {w : World} (hlive : ct.Live s w)
    (hroom : 0 < (ct.abs s).headroom) (hfit : ct.Fits s) (hl : w.disk.linksAgree)
    (hq : q ≠ ct.part (ct.abs s).home) :
    wp (ct.syncF s) (framePost _ Backed w) w :=
  ct.syncFrame.family (I := fun n d => Backed d n) hI hlive hroom hfit hl hq

end Commonware.Proofs.Journal
