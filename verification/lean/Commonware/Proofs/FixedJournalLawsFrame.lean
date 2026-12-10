import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.MetadataFrame
import Commonware.Proofs.Glue.JournalEnv
import Commonware.Glue.Reach
import Commonware.Glue.Fresh

/-!
# The frame of a checkpoint commit at the real store

The journal proofs take the frame of a checkpoint commit as a hypothesis: a commit of the
store loses no backing of the blobs (`framePost`). The contract of the store has the clause
`sync_frame`, which needs two facts the journal hypothesis does not carry: the disk of the
world has `linksAgree`, and the backing is local to a partition other than the store's.

`storeContract N` (`MetadataRealStore.lean`) is the contract of the extracted store at the
model storage. A live handle of it knows `linksAgree` of the disk of its world. So
`syncFrame_la` is the frame of a commit in the shape the journal proofs assume, with no
premise on the world beyond a live handle. It holds for every `N`: the room an open asks for
does not change the live handles.
-/

namespace Commonware.Proofs.Journal

open Commonware Commonware.Runtime

/-- Backing that is a conjunction is kept when each conjunct is kept. -/
theorem BackedKept.and {B₁ B₂ : Disk → U64 → Prop} {w w' : World} (h₁ : BackedKept B₁ w w')
    (h₂ : BackedKept B₂ w w') : BackedKept (fun d n => B₁ d n ∧ B₂ d n) w w' :=
  fun n h d hd => ⟨h₁ n (fun d hd => (h d hd).1) d hd, h₂ n (fun d hd => (h d hd).2) d hd⟩

/-- The frame of a commit for a backing predicate that is a conjunction. -/
theorem framePost_and {α : Type} {m : M α} {B₁ B₂ : Disk → U64 → Prop} {w : World}
    (h₁ : wp m (framePost α B₁ w) w) (h₂ : wp m (framePost α B₂ w) w) :
    wp m (framePost α (fun d n => B₁ d n ∧ B₂ d n) w) w :=
  wp_mono (wp_and h₁ h₂) (fun _ _ h => h.1.and h.2) (fun _ => trivial) (fun _ h => h.1.and h.2)
    (fun _ => trivial)

end Commonware.Proofs.Journal

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Journal
open commonware_storage.metadata (Config)

variable {N : Nat}

/--
The frame of a checkpoint commit at the extracted store, in the shape the journal proofs
assume. Wherever `sync` on a live store opened with `home` stops, every backing that all
crash states had before the commit, all crash states still have. It assumes that the backing
is local to one partition `q` other than the partition of the store, that the store has room
for a commit and that its staged entries fit one commit. It assumes nothing else about the
world: `linksAgree` is part of `Live` of `storeContract N`.
-/
theorem syncFrame_la
    (home : Config Unit) {q : String} (hq : q ≠ home.partition)
    {Backed : Disk → U64 → Prop} (hI : ∀ n, Disk.LocalTo q fun d => Backed d n) :
    ∀ s w, (storeContract N).Live s w → ((storeContract N).abs s).home = home →
      0 < ((storeContract N).abs s).headroom → (storeContract N).Fits s →
      wp ((storeContract N).syncF s) (Journal.framePost _ Backed w) w := by
  intro s w hlive hhome hroom hfit
  refine framePost_of_syncFrame hI hlive hroom hfit hlive.2 ?_
  rw [hhome]
  exact hq

/--
The frame of a checkpoint commit for a backing that is a conjunction of a predicate local to
partition `q₁` and a predicate local to partition `q₂`, both other than the partition of the
store. The journal keeps its blobs in two such partitions. The other premises are those of
`syncFrame_la`.
-/
theorem syncFrame_la₂
    (home : Config Unit) {q₁ q₂ : String} (hq₁ : q₁ ≠ home.partition)
    (hq₂ : q₂ ≠ home.partition) {B₁ B₂ : Disk → U64 → Prop}
    (hI₁ : ∀ n, Disk.LocalTo q₁ fun d => B₁ d n) (hI₂ : ∀ n, Disk.LocalTo q₂ fun d => B₂ d n) :
    ∀ s w, (storeContract N).Live s w → ((storeContract N).abs s).home = home →
      0 < ((storeContract N).abs s).headroom → (storeContract N).Fits s →
      wp ((storeContract N).syncF s) (Journal.framePost _ (fun d n => B₁ d n ∧ B₂ d n) w) w :=
  fun s w hlive hhome hroom hfit =>
    framePost_and (syncFrame_la home hq₁ hI₁ s w hlive hhome hroom hfit)
      (syncFrame_la home hq₂ hI₂ s w hlive hhome hroom hfit)

end Commonware.Proofs.Metadata.Real
