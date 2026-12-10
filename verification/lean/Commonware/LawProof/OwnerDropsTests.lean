import Commonware.LawProof.WithinGen

/-!
# The premise on the destructors of owners: met at the runtime's table, refused where it fails

`OwnerDropsRun od` (`WithinCalc.lean`) is the premise of every footprint fact whose run may
drop a `Bytes`: each destructor that the table `od` runs performs only cell operations that
are no lock and no rlock, or draws. The runtime's generated table runs the destructor of its own
owner type, `BytesOwner`, and hands every other tag to the table it is built over.

```text
 table                                          OwnerDropsRun   theorem
 ownerDropsOver quietOwners (generated)         holds           ownerDropsOver_quiet_run
 lockingOwners: each destructor locks           fails           not_run_locking
 ownerDropsOver lockingOwners (generated)       fails           not_run_over_locking
```

The first shows that the premise can hold at the generated table. The other two show that it
excludes something: a caller whose owner type's `Drop` takes a lock, which Rust runs at the last
drop of the buffer and which can stop a poll there.
-/

namespace Commonware.LawProof.OwnerDropsTests

open Commonware

/-- A table whose every destructor takes the lock of cell 0, as the `Drop` of a caller's owner
type that locks a mutex does. -/
@[reducible] def lockingOwners : RawBytes.OwnerDrops :=
  ⟨fun _ _ => do let _ ← M.cell (.lock 0); pure ()⟩

/-- No destructor of `lockingOwners` stays within the effects that never stop a poll. -/
theorem locking_not_within (tag : Nat) (v : Val) :
    ¬ (RawBytes.OwnerDrops.dropOwner (self := lockingOwners) tag v).Within BufRunEff := by
  intro h
  have h0 : Prog.Within BufRunEff (.op (.cell (.lock 0)) fun _ => .ret ()) := h 0
  cases h0 with
  | op _ _ he _ => exact (he.2 0).1 rfl

/-- The premise refuses a table whose destructor locks. -/
theorem not_run_locking : ¬ OwnerDropsRun lockingOwners :=
  fun h => locking_not_within 0 default (h.run 0 default)

/-- The runtime's table over a caller whose owner type's `Drop` locks fails the premise: at a
tag that it does not decode, such as that of a caller's type, it runs the caller's destructor. -/
theorem not_run_over_locking :
    ¬ OwnerDropsRun (commonware_runtime.ownerDropsOver lockingOwners) := by
  intro h
  have hne : Raw.typeTag "caller::Owner" ≠
      Raw.typeTag "commonware_runtime::iobuf::owner::BytesOwner" := by
    decide
  have heq : RawBytes.OwnerDrops.dropOwner
      (self := commonware_runtime.ownerDropsOver lockingOwners) (Raw.typeTag "caller::Owner")
      default =
      RawBytes.OwnerDrops.dropOwner (self := lockingOwners) (Raw.typeTag "caller::Owner")
      default := by
    show (if Raw.typeTag "caller::Owner" =
      Raw.typeTag "commonware_runtime::iobuf::owner::BytesOwner" then _ else _) = _
    rw [ite_eq_right hne]
  exact locking_not_within _ default (heq ▸ h.run (Raw.typeTag "caller::Owner") default)

end Commonware.LawProof.OwnerDropsTests
