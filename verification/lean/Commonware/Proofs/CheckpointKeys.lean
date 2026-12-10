import Commonware.Proofs.CheckpointAsync

/-!
# A checkpoint uses three keys

A checkpoint writes only the keys 1, 2 and 3 (`Checkpoint.lean`). `CpKeys e` says that the
entries `e` have no other key. The empty store has it and every entry function keeps it, so
a store that only a checkpoint writes keeps it from the first open on.

```text
 noEntries                          CpKeys
 lowered, persisted, clearStaged,   CpKeys e -> CpKeys (f e ...)
 clearFinished, raised
 Ok of a commit, a started advance  the returned checkpoint stages CpKeys entries again
 Ok of wait_for_sync                staged entries unchanged
 Ok of open                         staged = durable entries of a crash state before
```
-/

namespace Commonware.Proofs.Checkpoint

open Commonware Commonware.Runtime Commonware.Proofs.Metadata
open commonware_storage.journal.contiguous.checkpoint

/-- Every key with an entry is 1, 2 or 3. -/
def CpKeys (e : CpEntries) : Prop := ∀ k, e k ≠ none → k = 1 ∨ k = 2 ∨ k = 3

theorem cpKeys_noEntries : CpKeys noEntries := fun _ h => absurd rfl h

/-- Setting one of the three keys keeps `CpKeys`. -/
theorem CpKeys.setKey {e : CpEntries} (h : CpKeys e) {k : U64} (hk : k = 1 ∨ k = 2 ∨ k = 3)
    (v : Option VecU64) : CpKeys (Metadata.setKey e k v) := by
  intro k' hk'
  by_cases he : k' = k
  · exact he ▸ hk
  · rw [setKey_other _ _ _ _ he] at hk'
    exact h k' hk'

/-- Removing a key keeps `CpKeys`. -/
theorem CpKeys.setKey_none {e : CpEntries} (h : CpKeys e) (k : U64) :
    CpKeys (Metadata.setKey e k none) := by
  intro k' hk'
  by_cases he : k' = k
  · subst he
    rw [setKey_same] at hk'
    exact absurd rfl hk'
  · rw [setKey_other _ _ _ _ he] at hk'
    exact h k' hk'

theorem CpKeys.lowered {e : CpEntries} (h : CpKeys e) (limit : U64) :
    CpKeys (Checkpoint.lowered e limit) := by
  unfold Checkpoint.lowered
  split
  · split
    · exact h.setKey (by decide) _
    · exact h
  · exact h

theorem CpKeys.persisted {e : CpEntries} (h : CpKeys e) (ipb b wm : U64) :
    CpKeys (Checkpoint.persisted e ipb b wm) :=
  (h.setKey (by decide) _).setKey (by decide) _

theorem CpKeys.clearStaged {e : CpEntries} (h : CpKeys e) (target : U64) :
    CpKeys (Checkpoint.clearStaged e target) :=
  (h.lowered target).setKey (by decide) _

theorem CpKeys.clearFinished {e : CpEntries} (h : CpKeys e) (ipb target : U64) :
    CpKeys (Checkpoint.clearFinished e ipb target) :=
  (h.setKey_none 2).persisted ipb target target

theorem CpKeys.raised {e : CpEntries} (h : CpKeys e) (wm : U64) :
    CpKeys (Checkpoint.raised e wm) :=
  h.setKey (by decide) _

/-! ## Carrying the invariant across calls -/

section posts

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  {C : Contract (realOps E U64 VecU64 Unit)}

/-- After Ok of a commit the returned checkpoint stages the committed entries. -/
theorem commitPost_cpKeys {cp cp' : Checkpoint E} {w w' : World} {new : CpEntries} {crc : Prop}
    (hpost : (commitPost C cp w new crc).ok (.Ok cp') w') (hnew : CpKeys new) :
    CpKeys (C.abs cp'.metadata).staged := by
  rw [hpost.2.1]
  exact hnew

/-- After Ok of a started advance the returned checkpoint stages the new entries. -/
theorem startedPost_cpKeys {cp : Checkpoint E} {x : Checkpoint E × SyncHandle} {w w' : World}
    {new : CpEntries} {crc : Prop} (hpost : (startedPost C cp w new crc).ok (.Ok x) w')
    (hnew : CpKeys new) : CpKeys (C.abs x.1.metadata).staged := by
  rw [hpost.2.1]
  exact hnew

/-- After Ok of a commit the returned checkpoint stages the committed entries. -/
theorem commitPostSafe_cpKeys {cp cp' : Checkpoint E} {w w' : World} {new : CpEntries}
    {bad : Disk → Prop} (hpost : (commitPostSafe C cp w new bad).ok (.Ok cp') w')
    (hnew : CpKeys new) : CpKeys (C.abs cp'.metadata).staged := by
  rw [hpost.2.1]
  exact hnew

/-- After Ok of a started advance the returned checkpoint stages the new entries. -/
theorem startedPostSafe_cpKeys {cp : Checkpoint E} {x : Checkpoint E × SyncHandle}
    {w w' : World} {new : CpEntries} {bad : Disk → Prop}
    (hpost : (startedPostSafe C cp w new bad).ok (.Ok x) w') (hnew : CpKeys new) :
    CpKeys (C.abs x.1.metadata).staged := by
  rw [hpost.2.1]
  exact hnew

/-- `wait_for_sync` returns a checkpoint with the same staged entries. -/
theorem waitedPost_cpKeys {cp : Checkpoint E} {r : core.result.Result Unit JError × Checkpoint E}
    {w w' : World} (hpost : (waitedPost C cp w).ok r w') (hk : CpKeys (C.abs cp.metadata).staged) :
    CpKeys (C.abs r.2.metadata).staged := by
  rw [hpost.2.1]
  exact hk

/-- After Ok of `open` the checkpoint stages `CpKeys` entries when every crash state of the
world before shows durable entries with `CpKeys`. -/
theorem openedPost_cpKeys {cfg : commonware_storage.metadata.Config Unit} {cp : Checkpoint E}
    {w w' : World} (hpost : (openedPost C cfg w).ok (.Ok cp) w')
    (hold : CrashSafe (fun d => CpKeys (C.durable cfg d)) w) :
    CpKeys (C.abs cp.metadata).staged := by
  obtain ⟨d, hd, heq⟩ := hpost.2.2.2.2
  rw [heq]
  exact hold d hd

end posts

end Commonware.Proofs.Checkpoint
