import Commonware.Proofs.MetadataRealMain
import Commonware.Proofs.MetadataRealStore

/-!
# Crash safety of the generated `sync` and `start_sync`, with no checksum premise

The theorems of this file are about the generated bodies `Metadata.sync.closure_0` and
`Metadata.start_sync.closure_0` of `storage::metadata::Metadata<E, u64, VecU64>` at the model
storage. They take no premise about the checksum and no hypothesis bundle: the rule of
`write_next_version` is the theorem `writeRule`.

A commit writes the new copy over the older of the two blobs. A crash can leave a torn image
of that write. The store tells a torn image from a copy by the checksum alone, so one event is
outside every guarantee. It is named in the conclusion, per crash disk:

```text
 crash disk d' after an Err or a crash        what d' shows (durableAt)
 old                                          the entries some crash disk of w showed
 new                                          the staged entries of the handle
 tornAt s w d'                                the target blob holds a torn image of this
                                              commit whose CRC-32C verifies and that is
                                              neither copy (Collides, from its bytes),
                                              and a reopen of d' takes it (TakesReopen)
```

`tornAt s w d'` is `CollisionAt s._0 (copiesOf w s._0) d'`. It is defined from the bytes of the
old copy as the world `w` of the call shows them, the new copy and the blob on `d'`, and the
function `crc32` that the generated code calls. It is not a
free predicate. For a checksum that is affine over GF(2) a commit that changes 34 or more body
bytes has a torn image that verifies and is neither copy (`MetadataRealCollisionAffine.lean`).

The premises are those of `realContract` (`MetadataRealMain.lean`):

```text
 premise                      meaning
 Live s w                     the handle is well formed and its blobs are on the disk. The
                              world holds no request but the store's own (single owner)
 0 < (absOf s).headroom       the version counter can count one more commit
 Small s._0                   at most 240 entries: one blob page. A limit of the proof, the
                              multi-page write of write_next_version is not covered
```

The `storeContract n` forms add `linksAgree` of the disk to `Live`, as `storeContract n`
does.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Metadata)

variable (s : Store) (w : World)

/--
After `sync` returns or dies, every crash disk shows the entries from before, or the staged
entries, or carries on the target blob a torn image of this commit whose CRC-32C verifies and
that is neither copy.

Premises: `Live s w`, room for one more version, at most 240 entries (`Small`, a limit of the
proof).

* Ok `s'`: `s'` is live, has the same staged entries and partition, nothing in flight, at most
  one version less of room, and every crash disk of the final world shows the staged entries.
* Err: nothing is in flight, and every crash disk of the final world is old, new, or
  `tornAt s w`.
* panic: none.
* crash: every crash disk is old, new, or `tornAt s w`.
* divergence: none.
-/
theorem sync_safe (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0) :
    wp (Metadata.sync.closure_0 s)
      (syncPostSafe absOf inflightIn durableAt Live tornAt s w) w :=
  syncSafe_of_real (sync_real_idle writeRule s w hl hroom hfit)

/--
After `start_sync` returns or dies, every crash disk shows the entries from before, or the
staged entries, or carries on the target blob a torn image of this commit whose CRC-32C
verifies and that is neither copy.

Premises: `Live s w`, room for one more version, at most 240 entries (`Small`, a limit of the
proof).

* Ok `(s', h)`: `s'` is live with the same staged entries and partition and at most one
  version less of room. Either the commit is in flight and every crash disk of the final world
  is old, new, or `tornAt s w`, or nothing is in flight and every crash disk shows the staged
  entries.
* Err: nothing is in flight, and every crash disk of the final world is old, new, or
  `tornAt s w`.
* panic: none.
* crash: every crash disk is old, new, or `tornAt s w`.
* divergence: none.
-/
theorem start_sync_safe (hl : Live s w) (hroom : 0 < (absOf s).headroom) (hfit : Small s._0) :
    wp (Metadata.start_sync.closure_0 s)
      (startPostSafe absOf inflightIn durableAt Live tornAt s w) w :=
  startSafe_of_real (start_real writeRule s w hl hroom hfit)

/-- `Live` of `storeContract n`: a live handle on a disk with `linksAgree`. -/
abbrev LiveL (s : Store) (w : World) : Prop := Live s w ∧ w.disk.linksAgree

/--
`sync_safe` for `storeContract n`: after `sync` returns or dies, every crash disk shows the
entries from before, the staged entries, or a verifying torn image of this commit.

Premises: `Live s w` and `linksAgree` of the disk, room for one more version, at most 240
entries (a limit of the proof).

* Ok `s'`: as `sync_safe`, and the final disk has `linksAgree`.
* Err: nothing is in flight, and every crash disk of the final world is old, new, or
  `tornAt s w`.
* panic: none.
* crash: every crash disk is old, new, or `tornAt s w`.
* divergence: none.
-/
theorem sync_safe_store (hl : LiveL s w) (hroom : 0 < (absOf s).headroom)
    (hfit : Small s._0) :
    wp (Metadata.sync.closure_0 s)
      (syncPostSafe absOf inflightIn durableAt LiveL tornAt s w) w := by
  refine wp_mono (wp_with_stable stable_linksAgree hl.2 (sync_safe s w hl.1 hroom hfit)) ?_ id
    (fun _ h => h.1) id
  intro r w' h
  cases r with
  | Ok s' => exact ⟨⟨h.1.1, h.2⟩, h.1.2⟩
  | Err e => exact h.1

/--
`start_sync_safe` for `storeContract n`: after `start_sync` returns or dies, every crash disk
shows the entries from before, the staged entries, or a verifying torn image of this commit.

Premises: `Live s w` and `linksAgree` of the disk, room for one more version, at most 240
entries (a limit of the proof).

* Ok `(s', h)`: as `start_sync_safe`, and the final disk has `linksAgree`.
* Err: nothing is in flight, and every crash disk of the final world is old, new, or
  `tornAt s w`.
* panic: none.
* crash: every crash disk is old, new, or `tornAt s w`.
* divergence: none.
-/
theorem start_sync_safe_store (hl : LiveL s w) (hroom : 0 < (absOf s).headroom)
    (hfit : Small s._0) :
    wp (Metadata.start_sync.closure_0 s)
      (startPostSafe absOf inflightIn durableAt LiveL tornAt s w) w := by
  refine wp_mono
    (wp_with_stable stable_linksAgree hl.2 (start_sync_safe s w hl.1 hroom hfit)) ?_ id
    (fun _ h => h.1) id
  intro r w' h
  cases r with
  | Ok x => exact ⟨⟨h.1.1, h.2⟩, h.1.2⟩
  | Err e => exact h.1

/-- `sync_safe` in the field names of `realContract`: its field `sync_safe`. -/
theorem sync_safe_contract
    (hl : realContract.Live s w)
    (hroom : 0 < (realContract.abs s).headroom) (hfit : realContract.Fits s) :
    wp (realContract.syncF s)
      (syncPostSafe realContract.abs realContract.inflight
        realContract.durable realContract.Live tornAt s w) w :=
  sync_safe s w hl hroom hfit

/-- `start_sync_safe` in the field names of `realContract`: its field `start_sync_safe`. -/
theorem start_sync_safe_contract
    (hl : realContract.Live s w)
    (hroom : 0 < (realContract.abs s).headroom) (hfit : realContract.Fits s) :
    wp (realContract.startF s)
      (startPostSafe realContract.abs realContract.inflight
        realContract.durable realContract.Live tornAt s w) w :=
  start_sync_safe s w hl hroom hfit

/-- `sync_safe_store` in the field names of `storeContract n`. -/
theorem sync_safe_storeContract
    (n : Nat) (hl : (storeContract n).Live s w)
    (hroom : 0 < ((storeContract n).abs s).headroom) (hfit : (storeContract n).Fits s) :
    wp ((storeContract n).syncF s)
      (syncPostSafe (storeContract n).abs (storeContract n).inflight
        (storeContract n).durable (storeContract n).Live
        tornAt s w) w :=
  sync_safe_store s w hl hroom hfit

/-- `start_sync_safe_store` in the field names of `storeContract n`. -/
theorem start_sync_safe_storeContract
    (n : Nat) (hl : (storeContract n).Live s w)
    (hroom : 0 < ((storeContract n).abs s).headroom) (hfit : (storeContract n).Fits s) :
    wp ((storeContract n).startF s)
      (startPostSafe (storeContract n).abs (storeContract n).inflight
        (storeContract n).durable (storeContract n).Live
        tornAt s w) w :=
  start_sync_safe_store s w hl hroom hfit

end Commonware.Proofs.Metadata.Real
