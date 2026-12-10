import Commonware.Proofs.MetadataContract
import Commonware.Runtime.WorldFrameLaws
import Commonware.Core.TicketsOk

/-!
# The frame of a metadata store

Two clauses about storage operations of other components, stated for every contract as
propositions:

```text
 clause       says                                               holds
 SyncFrame    a commit that fits keeps every crash invariant     for every contract with its
              local to a partition other than the store's       own part (Contract.syncFrame)
 OpenRoom n   a store that init returns in an openable world     an assumption. The generated
              has room for n commits                             store has it at storeContract n
```

`SyncFrame.family` gives the clause for a family of invariants at once, which is the shape
"no backing is lost" of the journal proofs.
-/

namespace Commonware.Proofs.Metadata

open Commonware Commonware.Runtime
open commonware_storage.metadata (Config)

variable {S H E K V C : Type} [DecidableEq K] {ops : Ops S H E K V C} {ct : Contract ops}

/-! ## The frame of a commit and the room at open -/

/--
The frame of a commit for the partition map `part`: wherever `sync` on a live store whose
staged entries fit one commit (`Fits`) stops, a crash invariant that is local to a partition
other than `part` of its configuration and held before the commit still holds. The field
`Contract.sync_frame` is this clause for the own `part` of the contract.
-/
def SyncFrame (ct : Contract ops) (part : Config C → String) : Prop :=
  ∀ (s : S) (w : World) (q : String) (I : Disk → Prop), ct.Live s w →
    0 < (ct.abs s).headroom → ct.Fits s → w.disk.linksAgree → q ≠ part (ct.abs s).home →
    Disk.LocalTo q I → CrashSafe I w →
    wp (ct.syncF s) { ok := fun _ w' => CrashSafe I w', panic := True,
                      crash := fun w' => CrashSafe I w', div := True } w

/-- Every contract has the frame of a commit for its own partition map. -/
theorem Contract.syncFrame (ct : Contract ops) : SyncFrame ct ct.part := ct.sync_frame

/--
Room at open. A store that `init` returns in a world that admits an open (`Openable`) has
room for `n` commits. `headroom` counts the commits left before the version counter overflows
(metadata/storage.rs:383), and `initPost` says nothing about it. The real store opens with
headroom 0 when the newest copy on disk has version `u64::MAX - 1`: `init` sets
`next_version` to that version plus 1 (storage.rs:126), and the next commit panics when
`next_version + 1` overflows (storage.rs:383).
-/
def OpenRoom (ct : Contract ops) (n : Nat) : Prop :=
  ∀ (ctx : E) (cfg : Config C) (w : World), ct.Openable cfg w → wp (ct.initF ctx cfg)
    { ok := fun r _ => ∀ s, r = .Ok s → n ≤ (ct.abs s).headroom, panic := True,
      crash := fun _ => True, div := True } w

/--
The frame of a commit for a family of invariants that are local to one other partition:
wherever the commit stops, each invariant that held in every crash state before still holds
in every crash state. With `I n d` read as "disk `d` backs every item below `n`" this says
that a commit loses no backing.
-/
theorem SyncFrame.family {part : Config C → String} (h : SyncFrame ct part) {ι : Type}
    {I : ι → Disk → Prop} {q : String} (hI : ∀ i, Disk.LocalTo q (I i)) {s : S} {w : World}
    (hlive : ct.Live s w) (hroom : 0 < (ct.abs s).headroom) (hfit : ct.Fits s)
    (hl : w.disk.linksAgree) (hq : q ≠ part (ct.abs s).home) :
    wp (ct.syncF s)
      { ok := fun _ w' => ∀ i, CrashSafe (I i) w → CrashSafe (I i) w', panic := True,
        crash := fun w' => ∀ i, CrashSafe (I i) w → CrashSafe (I i) w', div := True } w := by
  have h' := fun i hi => h s w q (I i) hlive hroom hfit hl hq (hI i) hi
  unfold wp at h' ⊢
  cases hr : (ct.syncF s).result w with
  | ok a w' =>
    intro i hi
    have hx := h' i hi
    rw [hr] at hx
    exact hx
  | panic => trivial
  | ub =>
    have hx := h s w q (fun _ => True) hlive hroom hfit hl hq (fun _ _ _ _ => trivial)
      (fun _ _ => trivial)
    unfold wp at hx
    rw [hr] at hx
    exact hx
  | crash w' =>
    intro i hi
    have hx := h' i hi
    rw [hr] at hx
    exact hx
  | div => trivial

end Commonware.Proofs.Metadata
