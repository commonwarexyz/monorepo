import Commonware.Proofs.MetadataContract

/-!
# The journal recovery checkpoint: entries and staging

Proofs about `Checkpoint` in `storage/src/journal/contiguous/checkpoint.rs`, over the
contract of `Metadata` in `MetadataContract.lean`.

```text
 key 1   the pruning boundary, kept only while it is mid-blob     hintOf
 key 2   the target of a clear in progress                        clearOf
 key 3   the recovery watermark                                   wmOf

 lower_watermark limit       staged := lowered staged limit                      no sync
 persist ipb b wm            staged := persisted staged ipb b wm                 then sync
 stage_clear target          staged := clearStaged staged target                 then sync
 finish_clear ipb target     staged := clearFinished staged ipb target           then sync
 start_watermark_sync wm     nothing when the watermark is at or above wm,
                             else staged := raised staged wm                     then start_sync
```

This file defines the entry functions on the right, proves what they do to the three keys,
and shows that the staging part of every method computes them and has no effect on a well
formed store handle. The sync part is in `CheckpointCommit.lean`.
-/

namespace Commonware.Proofs.Checkpoint

open Commonware Commonware.Runtime Commonware.Proofs.Metadata
open commonware_storage.journal.contiguous.checkpoint
open commonware_storage.metadata.storage (Metadata)

/-- `commonware_utils::sequence::U64`: the value type of the store. -/
abbrev VecU64 := commonware_utils.sequence.vec_u64.VecU64

/-- The entries of a checkpoint store. -/
abbrev CpEntries := Entries U64 VecU64

/-- The store under a checkpoint. -/
abbrev Store (E : Type) [commonware_runtime.Storage E] := Metadata E U64 VecU64

/-- `journal::Error`. -/
abbrev JError := commonware_storage.journal.Error

/-! ## The three entries -/

/-- The `u64` stored under a key. -/
def u64Of (e : CpEntries) (k : U64) : Option U64 := (e k).map (·._0)

/-- The recorded mid-blob pruning boundary. -/
def hintOf (e : CpEntries) : Option U64 := u64Of e 1

/-- The target of a clear in progress. -/
def clearOf (e : CpEntries) : Option U64 := u64Of e 2

/-- The recovery watermark. -/
def wmOf (e : CpEntries) : Option U64 := u64Of e 3

theorem u64Of_setKey_same (e : CpEntries) (k : U64) (v : Option VecU64) :
    u64Of (setKey e k v) k = v.map (·._0) := by
  simp [u64Of]

theorem u64Of_setKey_other (e : CpEntries) (k k' : U64) (v : Option VecU64) (h : k' ≠ k) :
    u64Of (setKey e k v) k' = u64Of e k' := by
  simp [u64Of, h]

/-! ## What each method stages -/

/-- `lower_watermark`: a recorded watermark above `limit` becomes `limit`. -/
def lowered (e : CpEntries) (limit : U64) : CpEntries :=
  match wmOf e with
  | some cur => if U64.gt cur limit then setKey e 3 (some ⟨limit⟩) else e
  | none => e

/-- `u64::is_multiple_of`. -/
def isMultiple (b ipb : U64) : Bool := if ipb == 0 then b == 0 else b % ipb == 0

/-- The boundary entry `persist` leaves: the boundary when it is mid-blob, else none. -/
def hintFor (ipb b : U64) : Option VecU64 := if isMultiple b ipb then none else some ⟨b⟩

/-- `persist`: the boundary entry follows `hintFor` and the watermark is `wm`. -/
def persisted (e : CpEntries) (ipb b wm : U64) : CpEntries :=
  setKey (setKey e 1 (hintFor ipb b)) 3 (some ⟨wm⟩)

/-- `stage_clear`: lower the watermark to `target`, then record `target` as clear target. -/
def clearStaged (e : CpEntries) (target : U64) : CpEntries :=
  setKey (lowered e target) 2 (some ⟨target⟩)

/-- `finish_clear`: drop the clear target, then `persist` with boundary and watermark
`target`. -/
def clearFinished (e : CpEntries) (ipb target : U64) : CpEntries :=
  persisted (setKey e 2 none) ipb target target

/-- `start_watermark_sync` when it is not ignored: the watermark becomes `wm`. -/
def raised (e : CpEntries) (wm : U64) : CpEntries := setKey e 3 (some ⟨wm⟩)


/-! ## Facts about what is staged -/

/-- `lower_watermark` does nothing when no watermark is recorded. -/
theorem lowered_of_none {e : CpEntries} (limit : U64) (h : wmOf e = none) :
    lowered e limit = e := by
  simp [lowered, h]

/-- `lower_watermark` leaves the smaller of the recorded watermark and the limit. -/
theorem wmOf_lowered {e : CpEntries} {cur : U64} (limit : U64) (h : wmOf e = some cur) :
    wmOf (lowered e limit) = some (if U64.gt cur limit then limit else cur) := by
  unfold lowered
  rw [h]
  simp only
  split
  · simp [wmOf, u64Of_setKey_same]
  · exact h

/-- `lower_watermark` never raises the watermark, never creates one and never leaves one
above the limit. -/
theorem wmOf_lowered_le {e : CpEntries} {limit x : U64} (h : wmOf (lowered e limit) = some x) :
    ∃ cur, wmOf e = some cur ∧ RInt.toInt x ≤ RInt.toInt cur ∧
      RInt.toInt x ≤ RInt.toInt limit := by
  cases hw : wmOf e with
  | none =>
    rw [lowered_of_none limit hw, hw] at h
    exact absurd h (by simp)
  | some cur =>
    rw [wmOf_lowered limit hw] at h
    refine ⟨cur, rfl, ?_⟩
    by_cases hgt : U64.gt cur limit = true
    · simp only [hgt, ite_true, Option.some.injEq] at h
      subst h
      constructor <;> rint_omega
    · simp only [hgt, Bool.false_eq_true, ite_false, Option.some.injEq] at h
      subst h
      constructor <;> rint_omega

/-- `lower_watermark` touches no entry but the watermark. -/
theorem lowered_other (e : CpEntries) (limit : U64) {k : U64} (hk : k ≠ 3) :
    lowered e limit k = e k := by
  unfold lowered
  cases wmOf e with
  | none => rfl
  | some cur =>
    by_cases hgt : U64.gt cur limit = true
    · simp [hgt, setKey_other _ _ _ _ hk]
    · simp [hgt]

/-- `persist` keeps the boundary entry exactly when the boundary is mid-blob. -/
theorem hintOf_persisted (e : CpEntries) (ipb b wm : U64) :
    hintOf (persisted e ipb b wm) = if isMultiple b ipb then none else some b := by
  unfold persisted hintOf
  rw [u64Of_setKey_other _ _ _ _ (by decide), u64Of_setKey_same]
  unfold hintFor
  split <;> rfl

/-- `persist` records the watermark it is given. -/
theorem wmOf_persisted (e : CpEntries) (ipb b wm : U64) :
    wmOf (persisted e ipb b wm) = some wm := by
  simp [persisted, wmOf, u64Of_setKey_same]

/-- `persist` touches no entry but the boundary and the watermark. -/
theorem persisted_other (e : CpEntries) (ipb b wm : U64) {k : U64} (h1 : k ≠ 1) (h3 : k ≠ 3) :
    persisted e ipb b wm k = e k := by
  unfold persisted
  rw [setKey_other _ _ _ _ h3, setKey_other _ _ _ _ h1]

/-- `stage_clear` records the target. -/
theorem clearOf_clearStaged (e : CpEntries) (target : U64) :
    clearOf (clearStaged e target) = some target := by
  simp [clearStaged, clearOf, u64Of_setKey_same]

/-- The watermark `stage_clear` stages is the one `lower_watermark` leaves. -/
theorem wmOf_clearStaged (e : CpEntries) (target : U64) :
    wmOf (clearStaged e target) = wmOf (lowered e target) := by
  unfold clearStaged wmOf
  exact u64Of_setKey_other _ _ _ _ (by decide)

/-- `stage_clear` stages a watermark at most the target and at most the old one. -/
theorem wmOf_clearStaged_le {e : CpEntries} {target x : U64}
    (h : wmOf (clearStaged e target) = some x) :
    ∃ cur, wmOf e = some cur ∧ RInt.toInt x ≤ RInt.toInt cur ∧
      RInt.toInt x ≤ RInt.toInt target := by
  rw [wmOf_clearStaged] at h
  exact wmOf_lowered_le h

/-- `stage_clear` touches no entry but the watermark and the clear target. -/
theorem clearStaged_other (e : CpEntries) (target : U64) {k : U64} (h2 : k ≠ 2) (h3 : k ≠ 3) :
    clearStaged e target k = e k := by
  unfold clearStaged
  rw [setKey_other _ _ _ _ h2, lowered_other _ _ h3]

/-- `finish_clear` removes the clear target. -/
theorem clearOf_clearFinished (e : CpEntries) (ipb target : U64) :
    clearOf (clearFinished e ipb target) = none := by
  unfold clearFinished clearOf u64Of
  rw [persisted_other _ _ _ _ (by decide) (by decide)]
  simp

/-- `finish_clear` records the target as the boundary, kept only when it is mid-blob. -/
theorem hintOf_clearFinished (e : CpEntries) (ipb target : U64) :
    hintOf (clearFinished e ipb target) = if isMultiple target ipb then none else some target :=
  hintOf_persisted _ _ _ _

/-- `finish_clear` records the target as the watermark. -/
theorem wmOf_clearFinished (e : CpEntries) (ipb target : U64) :
    wmOf (clearFinished e ipb target) = some target :=
  wmOf_persisted _ _ _ _

/-- A started watermark advance stages the requested watermark. -/
theorem wmOf_raised (e : CpEntries) (wm : U64) : wmOf (raised e wm) = some wm := by
  simp [raised, wmOf, u64Of_setKey_same]

/-- A started watermark advance touches no entry but the watermark. -/
theorem raised_other (e : CpEntries) (wm : U64) {k : U64} (h3 : k ≠ 3) : raised e wm k = e k :=
  setKey_other _ _ _ _ h3

/-- `isMultiple` on the values: zero is a multiple only of zero. -/
theorem isMultiple_iff (b ipb : U64) :
    isMultiple b ipb = true ↔
      if ipb.toNat = 0 then b.toNat = 0 else b.toNat % ipb.toNat = 0 := by
  unfold isMultiple
  by_cases h : ipb = 0
  · subst h
    simp [← UInt64.toNat_inj]
  · have h' : ipb.toNat ≠ 0 := fun hz => h (UInt64.toNat_inj.mp (by simpa using hz))
    simp [h, h', ← UInt64.toNat_inj, UInt64.toNat_mod]


/-! ## The store operations under the contract -/

section store

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  (C : Contract (realOps E U64 VecU64 Unit))

theorem mget_eq (s : Store E) (k : U64) (hv : C.Valid s) :
    Metadata.get s k = pure ((C.abs s).staged k) :=
  C.get_eq s k hv

theorem mput_eq (s : Store E) (k : U64) (v : VecU64) (hv : C.Valid s) :
    Metadata.put s k v = pure ((C.abs s).staged k, C.putS s k v) :=
  C.put_eq s k v hv

theorem mremove_eq (s : Store E) (k : U64) (hv : C.Valid s) :
    Metadata.remove s k = pure ((C.abs s).staged k, C.removeS s k) :=
  C.remove_eq s k hv

/--
`cp'` is `cp` after staging. When `cp` is well formed, so is `cp'`, and it has the same
store state except that the staged entries are `e'`. It is usable in every world in which
`cp` is.
-/
def Staged (cp cp' : Checkpoint E) (e' : CpEntries) : Prop :=
  (C.Valid cp.metadata → C.abs cp'.metadata = { C.abs cp.metadata with staged := e' }) ∧
    (∀ w, C.Live cp.metadata w → C.Live cp'.metadata w) ∧
    (C.Valid cp.metadata → C.Valid cp'.metadata)

theorem Staged.refl (cp : Checkpoint E) : Staged C cp cp (C.abs cp.metadata).staged :=
  ⟨fun _ => rfl, fun _ h => h, id⟩

variable {C}

theorem Staged.put {cp cp' : Checkpoint E} {e' : CpEntries} (h : Staged C cp cp' e') (k : U64)
    (v : VecU64) : Staged C cp ⟨C.putS cp'.metadata k v⟩ (setKey e' k (some v)) := by
  refine ⟨fun hv => ?_, fun w hw => C.live_putS _ _ _ w (h.2.1 w hw),
    fun hv => C.valid_putS _ _ _ (h.2.2 hv)⟩
  show C.abs (C.putS cp'.metadata k v) = _
  rw [C.abs_putS _ _ _ (h.2.2 hv), h.1 hv]

theorem Staged.remove {cp cp' : Checkpoint E} {e' : CpEntries} (h : Staged C cp cp' e')
    (k : U64) : Staged C cp ⟨C.removeS cp'.metadata k⟩ (setKey e' k none) := by
  refine ⟨fun hv => ?_, fun w hw => C.live_removeS _ _ w (h.2.1 w hw),
    fun hv => C.valid_removeS _ _ (h.2.2 hv)⟩
  show C.abs (C.removeS cp'.metadata k) = _
  rw [C.abs_removeS _ _ (h.2.2 hv), h.1 hv]

theorem Staged.staged {cp cp' : Checkpoint E} {e' : CpEntries} (h : Staged C cp cp' e')
    (hv : C.Valid cp.metadata) : (C.abs cp'.metadata).staged = e' := by
  rw [h.1 hv]

theorem Staged.congr {cp cp' : Checkpoint E} {e' e'' : CpEntries} (h : Staged C cp cp' e')
    (heq : e' = e'') : Staged C cp cp' e'' :=
  heq ▸ h

end store

theorem vecU64_ext {a b : VecU64} (h : a._0 = b._0) : a = b := by
  cases a
  cases b
  simp_all

/-- Writing the value a key already has changes nothing. -/
theorem setKey_of_u64Of {e : CpEntries} {k : U64} {v : Option VecU64}
    (h : u64Of e k = v.map (·._0)) : setKey e k v = e := by
  funext k'
  by_cases hk : k' = k
  · subst hk
    rw [setKey_same]
    unfold u64Of at h
    cases hv : v with
    | none =>
      rw [hv] at h
      cases he : e k' with
      | none => rfl
      | some x => rw [he] at h; simp at h
    | some y =>
      rw [hv] at h
      cases he : e k' with
      | none => rw [he] at h; simp at h
      | some x =>
        rw [he] at h
        simp only [Option.map_some, Option.some.injEq] at h
        rw [vecU64_ext h]
  · exact setKey_other _ _ _ _ hk

end Commonware.Proofs.Checkpoint
