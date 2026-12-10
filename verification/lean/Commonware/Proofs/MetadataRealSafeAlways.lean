import Commonware.Proofs.MetadataRealSafe
import Commonware.Proofs.MetadataRealSyncAlways

/-!
# Crash safety of the generated `sync` and `start_sync` in every visited world

`sync_safe` and `start_sync_safe` (MetadataRealSafe.lean) state crash safety at the outcome:
Ok, Err, and the world of a crash. The theorems here state it in every world the run passes
through, with every fuel, also for runs that never return (`M.Always`, Runtime/Visited.lean):

```text
 every crash state d' of every visited world      safeI s w d'
   old      durableAt d' = durableAt d for a crash state d of the start world w
   new      durableAt d' = the staged entries
   tornAt   the target blob holds a torn image of this commit whose CRC-32C verifies
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open commonware_storage.metadata.storage (Metadata)

variable {s : Store} {w : World}

/-- The crash clause of `sync_safe` and `start_sync_safe` on one crash state. -/
abbrev safeI (s : Store) (w : World) : Disk → Prop :=
  OldNewAt (durableAt (absOf s).home) w (absOf s).staged (tornAt s w)

/-- The torn states of the commit that `sync` or `start_sync` starts meet `safeI`, from
the world in which the commit starts: `w` itself, or a world after the await of the kept
completion that keeps the buffers of the copies (`hk`). -/
theorem torn_safeI {s1 : Store} {w1 : World} (h1 : s1 = s ∨ s1 = quietS s)
    (hi : LiveIdle s1 w1) (hsh : Shrinks w w1)
    (hk : ∀ d, CollisionOn w1 s1._0 d ↔ CollisionOn w s._0 d) :
    ∀ v, Tame v → CrashOf s1 w1 v (Allowed w1 s1._0) → CrashSafe (safeI s w) v := by
  intro v _ h d hd
  have hw := hk d
  rcases h1 with rfl | rfl
  · rcases (h.shows hi).oldOrNewOr hi d hd with ⟨d0, hd0, he⟩ | he | hb
    · exact .inl ⟨d0, hsh d0 hd0, he⟩
    · exact .inr (.inl he)
    · exact .inr (.inr (hw.mp hb))
  · rcases (h.shows hi).oldOrNewOr hi d hd with ⟨d0, hd0, he⟩ | he | hb
    · exact .inl ⟨d0, hsh d0 hd0, he⟩
    · exact .inr (.inl he)
    · exact .inr (.inr (hw.mp hb))

/--
`sync_safe` in every visited world, and the reopen. Every crash state of every world
`Metadata::sync` passes through shows the entries from before, or the staged entries, or
carries on the target blob a torn image of this commit whose CRC-32C verifies, that is neither
copy and that is chosen at reopen (it wins the version race or does not decode). From a world
in which every crash state reopens the store, every crash state of every visited world and of
every outcome also reopens it, up to that torn image (`CollisionOn`, the disk form of
`tornAt`: `tornAt_iff`). A disk on which `Metadata::init` returns `Error::Corruption` shows
no such image, so no outcome leaves one (`sync_safe_opens_rejects_corrupt`).

Premises: `Live s w` (idle, busy or failed handle), room for one more version, at most 240
entries (`Small`, a limit of the proofs), a tame start world (well formed disk, pending
writes on handles of this run). The second part also takes: every crash state of the start
world reopens the store (`LiveIdle.opens` gives it for an idle handle). Its size clause, each
copy shorter than 2^63 bytes, holds on every crash state of a reachable disk
(`opens_iff_of_sizeOk`).

* Ok `s'`: as `sync_safe`. With the reopen premise every crash state reopens the store.
* Err: nothing is in flight, and every crash state is old, new, or `tornAt s w`. With the
  reopen premise it reopens or shows the collision.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  is old, new, or `tornAt s w`. With the reopen premise it reopens or shows the collision.
* divergence: none.
-/
theorem sync_safe_v
    (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0)
    (ht : Tame w) :
    wpv (SafeAt (safeI s w)) (Metadata.sync.closure_0 s)
      (syncPostSafe absOf inflightIn durableAt Live tornAt s w) w ∧
    (CrashSafe (Opens s._0.partition) w →
      wpv (SafeAt fun d => safeI s w d ∧ opensRI w s d) (Metadata.sync.closure_0 s)
        (syncPostSafe absOf inflightIn durableAt Live tornAt s w) w ∧
      wp (Metadata.sync.closure_0 s)
        (errIdle (closedPost (Opens s._0.partition) (CollisionOn w s._0))) w) := by
  have h1 : wpv (SafeAt (safeI s w)) (Metadata.sync.closure_0 s)
      (syncPostSafe absOf inflightIn durableAt Live tornAt s w) w :=
    ⟨sync_safe s w hl hroom hfit, sync_live_always s w hl hroom hfit ht
      (fun d hd => .inl ⟨d, hd, rfl⟩) fun _ _ hc hi hsh hk => torn_safeI hc hi hsh hk⟩
  refine ⟨h1, fun hst => ?_⟩
  have h2 := sync_opens_v s w hl hroom hfit ht hst
  exact ⟨⟨h1.1, (h1.2.and h2.2).mono fun _ h =>
    ⟨h.1.1, fun d hd => ⟨h.1.2 d hd, h.2.2 d hd⟩⟩⟩, h2.1⟩

/-- A crash state of a world whose disk holds two copies `#[0]` and whose one pending request
is a sync holds the same copies. -/
theorem copyBytes_corrupt_pending {part : String} {v : World} {t id m : Nat}
    (hd : v.disk = diskWith2 part #[0] #[0]) (hp : v.pending = [⟨t, .sync id, m⟩]) {d : Disk}
    (hc : crashStates v d) (i : Nat) (hi : i < 2) : copyBytes d part i = #[0] := by
  have hcd := (crashStates_sync_pending hp d).mp hc
  rw [hd] at hcd
  obtain ⟨cuts, pickF, bare, parts, rfl⟩ := hcd
  have hf : (Disk.crash cuts pickF bare parts (diskWith2 part #[0] #[0])).files =
      (diskWith2 part #[0] #[0]).files := by
    simp [diskWith2, Disk.crash, Disk.claimed, File.crash, File.resolve]
  have h01 := copyBytes_diskWith2 part #[0] #[0]
  unfold copyBytes Disk.find Disk.lookup at h01 ⊢
  rw [hf]
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · exact h01.1
  · exact h01.2

/--
The Err and crash clauses and the visited worlds of the reopen part of `sync_safe_v` reject a
world whose two copies fail validation: there `Metadata::init` returns `Error::Corruption`,
and no torn image of the commit verifies. The clauses of `syncPostSafe` alone accept that
world when nothing is staged. The Err clause rejects it also for its pending sync alone.

Premises: the world `v` holds the copies `#[0]` and `#[0]` in the partition of `s` and one
pending sync. A statement about predicates, no outcomes.
-/
theorem sync_safe_opens_rejects_corrupt (s : Store) (w v : World) {t id m : Nat}
    (hd : v.disk = diskWith2 s._0.partition #[0] #[0]) (hp : v.pending = [⟨t, .sync id, m⟩])
    (e : MError) :
    ¬(errIdle (closedPost (α := Store) (Opens s._0.partition) (CollisionOn w s._0))).ok
        (.Err e) v ∧
      ¬(closedPost (α := Store) (E := MError) (Opens s._0.partition)
        (CollisionOn w s._0)).crash v ∧
      ¬SafeAt (opensRI w s) v := by
  have hno : ∀ d, crashStates v d → ¬(Opens s._0.partition d ∨ CollisionOn w s._0 d) := by
    intro d hc h
    have h0 := copyBytes_corrupt_pending hd hp hc 0 (by decide)
    have h1 := copyBytes_corrupt_pending hd hp hc 1 (by decide)
    rcases h with ⟨hre, -⟩ | hcol
    · rw [h0, h1] at hre
      exact hre (by decide)
    · have hv := hcol.1.verifies
      rw [copyBytes_corrupt_pending hd hp hc _ (tgt_lt_two s._0)] at hv
      exact absurd hv.1 (by decide)
  obtain ⟨d, hc⟩ := crashStates_nonempty v
  exact ⟨fun h => hno d hc (h.1 d hc), fun h => hno d hc (h d hc), fun h => hno d hc (h.2 d hc)⟩

/--
`start_sync_safe` in every visited world. Every crash state of every world
`Metadata::start_sync` passes through shows the entries from before, or the staged entries,
or carries on the target blob a torn image of this commit whose CRC-32C verifies and that is
chosen at reopen (it wins the version race or does not decode).

Premises: those of `sync_safe_v`.

* Ok `(s', h)`: as `start_sync_safe`.
* Err: every crash state is old, new, or `tornAt s w`.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  is old, new, or `tornAt s w`.
* divergence: none.
-/
theorem start_sync_safe_v
    (hl : Live s w) (hroom : 0 < (absOf s).headroom)
    (hfit : Small s._0) (ht : Tame w) :
    wpv (SafeAt (safeI s w)) (Metadata.start_sync.closure_0 s)
      (startPostSafe absOf inflightIn durableAt Live tornAt s w) w :=
  ⟨start_sync_safe s w hl hroom hfit, start_live_always s w hl hroom hfit ht
    (fun d hd => .inl ⟨d, hd, rfl⟩) fun _ _ h1 hi hsh hk => torn_safeI h1 hi hsh hk⟩

end Commonware.Proofs.Metadata.Real
