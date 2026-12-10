import Commonware.Proofs.MetadataRealRetain
import Commonware.Proofs.MetadataRealDestroyClause
import Commonware.Proofs.MetadataRealHealthy
import Commonware.Proofs.MetadataRealVersions
import Commonware.Proofs.MetadataRealDestroyHealthy
import Commonware.Proofs.MetadataRealStarted
import Commonware.Proofs.MetadataRealStartHealthy
import Commonware.Proofs.MetadataRealPinV

/-!
# The generated Metadata meets its interface

`realSpecFull` is the instance of `Spec` (`Interface/MetadataSpec.lean`) at the public functions
of the generated `Metadata<E, u64, VecU64>` on the model storage (`realPubOps`). It is
`realCreated`: the clauses of `Safety` (`realSpec`), and the anchor that `Metadata::init` on a
storage with no blob returns, on a healthy run, a handle of a store with no entry
(`init_empty_clause`, `MetadataRealHealthy.lean`). And on a healthy run `init` of a disk that
reopens and whose blobs have the default version (`init_ok_clause`,
`MetadataRealInitHealthy.lean`), `sync`, `put_sync` and `upsert_sync` (`sync_ok_clause` and its
siblings, `MetadataRealSyncHealthy.lean`) return Ok. Its fields are definitions over the
generated store, and its clauses are the theorems of the `MetadataReal*` files.

`init_ok` needs the versions: `Storage::open` opens only a blob of the default version, and on
a disk whose blob "left" has version 1 `init` returns `BlobVersionMismatch` on every healthy run
(`init_ok_needs_versions`). No call of the store makes a blob of another version
(`init_versions`, `sync_versions`).

```text
 field       here                                   from
 Rep         LiveIdle, the staged entries, the      MetadataRealInv, MetadataRealStoreR
             partition, room, crash states reopen
 load        durableAt: the valid copy with the     MetadataRealInv
             higher version
 Opens       Opens: no corruption error, no panic   MetadataRealInv
 roomOf      2^64 - 2 - the higher copy version     MetadataRealInitMain (next_version)
 Fits        at most 240 keys: one blob page        MetadataRealInv (Small)
 Torn        tornAt: a torn image of the commit     MetadataRealCopies, MetadataRealCollision
             whose CRC-32C verifies, chosen at
             reopen
 TornCut     tornCutAt: a prefix of such a torn     MetadataRealCut
             image, chosen at reopen
 torn_crc    the target copy of tornAt verifies     MetadataRealClauses (torn_clause)
 Cut         CutC: the copies after resets of the   MetadataRealCut
             copies that fail validation, each
             stopped at any length
 init        init_safe_v, init_cut_v                MetadataRealInitMain, MetadataRealCut
 init_empty  the healthy walk of init on a storage  MetadataRealHealthy
             with no blob: two opens of free
             names, two loads of no byte
 init_ok     the healthy walk of init on a disk     MetadataRealInitHealthy
             that reopens: opens, loads, a reset
 sync_ok     the healthy walk of a commit, also     MetadataRealSyncHealthy
             for put_sync and upsert_sync
 start_sync_ok
             the healthy walk of a pipelined        MetadataRealSyncHealthy,
             commit, then the wait of the one       MetadataRealStartHealthy
             pending sync
 retain      retain_eq: the accepted entries        MetadataRealRetain
 destroy     destroy_idle                           MetadataRealDestroy
 destroy_ok  the healthy walk of destroy: closes,   MetadataRealDestroyHealthy
             two removes of linked names, the
             partition
 sync        sync_safe_v, sync_cut_always           MetadataRealSafeAlways, MetadataRealCut
 get, put,   get_eq, put_eq, remove_eq              MetadataRealPure, MetadataRealPure2
 remove
 reboot      crash_reboot_bytes                     MetadataRealInitOpenable
 sync_pin    the clause, then sync_pin_cut_real: a  MetadataRealPinV, MetadataRealPin
             crash state a cut of which is
             tornCutAt holds a copy torn in the
             world it is in, the cut a prefix
```

`Fits` is a limit of the proofs: a commit of more than one page joins several writes
(storage.rs, `try_join_all` in `write_next_version`), which is not proved. A cut of a crash
state of a commit can reach the new copy (`shrink_reset_moves`), so a cut reopens to the
synced entries or to the entries of the commit, or holds a prefix of a torn image of the commit
whose CRC-32C verifies (`crashOf_cut_or`).

`Torn` and `TornCut` are the scope of the clauses: a disk on which torn or cut bytes happen to
end in their own CRC-32C is reached only through a checksum coincidence, out of scope by the
owner's rule. They hold nothing else: `no_resurrect_real` shows that every handle a run reaches
shows two copies that load, since `init` resets a copy that fails validation before it returns,
so no leftover of an interrupted commit can be made whole by a later torn write. The least
member of `TornCut` is `cut_inside_new_run`: a reset stops inside the new copy where its last
four bytes are the CRC-32C of the bytes before them, and the open after it loads one of the two
committed entries and none of the synced ones.

`realPinned` is the instance of `Pinned`: `realCreated`, and in every world that `sync`,
`put_sync`, `upsert_sync` or `start_sync` passes through, every cut of every crash state
reopens to the synced entries or to the entries of the commit, or holds a copy that passes the
check and is a prefix of a copy that the crash state holds torn in that world (`PinV`).
`script_real`, `script_then_open_real` and `prefix_then_open_real` are stated over it.
-/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-! ## The instance -/

/-- The public functions of the generated `Metadata<E, u64, VecU64>`. The key, value and
configuration types are fixed to `U64`, `VecU64` and `Unit`: the three type arguments are not
used. -/
def realPubOps (E : Type) (_K _V _C : Type) [commonware_runtime.Storage E]
    [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] [core.marker.Destruct E]
    [core.marker.Destruct (commonware_runtime.Storage.Blob E)] :
    PubOps (Metadata E U64 commonware_utils.sequence.vec_u64.VecU64) E U64
      commonware_utils.sequence.vec_u64.VecU64 Unit where
  init := Metadata.init (K := U64) (V := commonware_utils.sequence.vec_u64.VecU64)
  get := Metadata.get
  put := Metadata.put
  remove := Metadata.remove
  sync := Metadata.sync
  start_sync := Metadata.start_sync
  destroy := Metadata.destroy
  get_mut := Metadata.get_mut
  clear := Metadata.clear
  put_sync := Metadata.put_sync
  upsert := Metadata.upsert
  upsert_sync := Metadata.upsert_sync
  keys := Metadata.keys
  retain L := Metadata.retain (Lend_S := L)

/--
The generated `Metadata<E, u64, VecU64>` on the model storage meets the safety layer of the
interface (`Safety`, `Interface/MetadataSpec.lean`), for every world and every oracle. Alone it
says nothing (`Safety.vacuous`): `realCreated` is the claim. The name is the one the journal's
instance reads (`JournalRealClauses`).

Its choices: `Fits` is at most 240 keys (one blob page, a limit of the proofs), `Torn` is a torn
image of the commit whose CRC-32C verifies and that a reopen takes (`tornAt`), `TornCut` a
prefix of one (`tornCutAt`), both the scope of the clauses (a checksum coincidence), `Cut` the
copies after resets of the copies that fail validation, each stopped at any length (`CutC`).
-/
noncomputable def realSpec
    : Safety (realPubOps Storage U64 V64 Unit) where
  Rep := RealRepD
  load := durableAt
  Opens := opensC
  roomOf := roomAt
  Fits := Fits240
  Torn := tornAt
  TornCut := tornCutAt
  Cut := cutC
  Started := RealStarted
  rep_safe := rep_clauseD
  torn_crc := torn_clauseD
  cut_refl _ d := CutC.refl _ d
  cut_trans _ _ _ _ h1 h2 := CutC.trans h1 h2
  init_spec := init_clauseD
  get_spec := get_clauseD
  put_spec := put_clauseD
  remove_spec := remove_clauseD
  sync_spec := sync_clauseD
  reboot_spec := reboot_clause
  dflt := ⟨0⟩
  clear_spec := clear_clauseD
  get_mut_spec := get_mut_clauseD
  put_sync_spec := put_sync_clauseD
  upsert_spec := upsert_clauseD
  upsert_sync_spec := upsert_sync_clauseD
  keys_spec := keys_clauseD
  retain_spec a s w L st p h hk := retain_clauseD a s w L st p h hk
  destroy_spec := destroy_clauseD
  start_sync_spec := start_sync_clauseD
  started_safe := started_safe_clause
  await_spec := await_clauseD
  sync_started_spec := sync_started_clauseD

/--
The generated `Metadata<E, u64, VecU64>` on the model storage meets `Created`: the clauses of
`Safety`, and `Metadata::init` in a new run on a storage with no blob returns, on a healthy
run, a handle of a store with no entry (`init_empty_clause`). So the handle of that run stands
for a view (`Created.fresh_handle`), and every clause applies from it.
-/
noncomputable def realCreated
    : Created (realPubOps Storage U64 V64 Unit) where
  toSafety := realSpec
  rep_tape := rep_tape_clauseD
  fresh_run := ⟨⟨⟩, ⟨"p", ()⟩, by simp [validPartition], by first | decide | simp | rfl⟩
  fits_one := fits_one_clause
  init_empty ctx cfg τ hv hp := init_empty_clauseD ctx cfg τ hv hp

/--
The generated `Metadata<E, u64, VecU64>` on the model storage meets `Spec`: `realCreated`, and on a
healthy run `init` of a disk that reopens and whose blobs have the default version
(`init_ok_clause`), `sync`, `put_sync` and `upsert_sync` (`sync_ok_clause` and its siblings),
`destroy` (`destroy_ok_clause`), and `start_sync` then the await of its handle (the safety
clauses by `Safety.startAwait_safe`, the healthy walk by `start_await_wph`) return Ok and never
crash or diverge. And `init`, `sync`,
`put_sync` and `upsert_sync` make no blob of another version than the default one
(`init_versions`, `sync_versions` and their siblings, `MetadataRealVersions.lean`).
-/
noncomputable def realSpecFull
    : Spec (realPubOps Storage U64 V64 Unit) where
  toCreated := realCreated
  init_ok ctx cfg w d τ ht hd ho hdv hv hp := init_ok_clause ctx cfg w d τ ht hd ho hdv hv hp
  sync_ok := sync_ok_clauseD
  put_sync_ok := put_sync_ok_clauseD
  upsert_sync_ok := upsert_sync_ok_clauseD
  start_sync_ok a s w h hf hr :=
    okPost_of_wph (realSpec.startAwait_safe h hf hr) id (start_await_wph a s w h hf hr)
  destroy_ok := destroy_ok_clauseD
  init_empty_versions := init_empty_always
  init_versions ctx cfg w hi hf hwf hs hdv := init_versions_clause ctx cfg w hi hf hwf hs hdv
  sync_versions a s w part h hf hr hs := sync_versions_clauseD a s w part h hf hr hs
  put_sync_versions a s w k v part h hf hr hs :=
    put_sync_versions_clauseD a s w k v part h hf hr hs
  upsert_sync_versions a s w k g d part h hf hr hs :=
    upsert_sync_versions_clauseD a s w k g d part h hf hr hs

/--
The generated `Metadata<E, u64, VecU64>` on the model storage meets `Pinned`: `realCreated`,
and in every world that `sync`, `put_sync`, `upsert_sync` or `start_sync` passes through,
every cut of every crash state reopens to the synced entries or to the entries of the commit, or
holds a copy that passes the check of a reopen and is a prefix of a copy that the crash state
holds torn in that world (`sync_pinV_clauseD` and its siblings, `MetadataRealPinV.lean`).
-/
noncomputable def realPinned : Pinned (realPubOps Storage U64 V64 Unit) where
  toCreated := realCreated
  sync_pin a s w h hf hr := (sync_pinV_clauseD a s w h hf hr).2
  put_sync_pin := put_sync_pinV_clauseD
  upsert_sync_pin := upsert_sync_pinV_clauseD
  start_sync_pin := start_pinV_clauseD

/-! ## The statements at the generated store -/

/--
A script of public calls on the generated store, run from a handle.

The generated store has an instance `sp` of `Pinned`: its handles stand for views, the one
that `Metadata::init` returns on a storage with no blob among them (`Created.fresh_handle`).
Its scope is at most 240 keys at each sync.

Premises: the handle stands for view `a` (`sp.Rep a s w`). Every `sync` of the script sees
entries that fit and room for a commit (`ScriptOk`).
- Ok: the handle stands for the view at the end of the script.
- Err (a sync failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: in every world the run passes through, every cut of every crash state, the crash
  state among them, reopens to the synced entries or the entries of a point of the script, or
  holds a copy that passes the check of a reopen and is a prefix of a copy that the crash state
  holds torn in that world (`PinV`): a write the crash tore, or what an open's reset of it left,
  whose bytes happen to pass the check. The bound reads the world and the disks only, not the
  instance's `Torn` or `TornCut`.
-/
theorem script_real
    : ∃ sp : Pinned (realPubOps Storage U64 V64 Unit), sp.Fits = Fits240 ∧
    ∀ {a : View U64 V64 Unit} {s : Store} {w : World}, sp.Rep a s w →
      ∀ (p : List (Call U64 V64)), ScriptOk sp.Fits a p →
        wpv (fun v => sp.ScriptCrash a p v ∧ PinV sp.Opens sp.load sp.Cut a.cfg (a.trace p) v)
          ((realPubOps Storage U64 V64 Unit).runScript p s) (sp.scriptPost a p) w :=
  ⟨realPinned, rfl, fun h p hp =>
    ⟨(realPinned.script_pinned h p hp).1,
      (realPinned.script h p hp).2.and (realPinned.script_pinned h p hp).2⟩⟩

/--
A script on the generated store, a crash at any point, and `Metadata::init` in the next run.

The generated store has an instance `sp` of `Pinned`, as for `script_real`. Premises: as
`script_real`.
- Ok: the handle stands for the view at the end of the script.
- Err (a sync failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- In every world the run passes through, every crash state `d` has a point `b` of the script
  that explains it: `d` reopens to the synced entries or the entries of `b`, or holds a torn
  image of a commit from `b` (`TornOf`). Every disk that opens of `d` in later runs leave when
  they crash does too, or holds a prefix of such a torn image (`TornCutOf`). When `d` reopens
  to `m`, `Metadata::init` on `d` returns, if Ok, a handle whose entries and synced entries
  are `m`. And, read from the world and the disks alone (`PinV`): `d` and every disk that
  opens of `d` leave when they crash (each a cut of `d`) reopen to the synced entries or the
  entries of a point of the script, or hold a copy that passes the check of a reopen and is a
  prefix of a copy that `d` holds torn in that world: a write the crash tore, or what an open's
  reset of it left, that passes the check. A checksum coincidence makes such a copy, and so do
  some crash states that need none: `TornAt` counts some whole outcomes as torn
  (`Proofs/JournalTornScope.lean`).

The bound does not depend on the instance: the lax twin, whose exceptions are every disk that
passes the check and every disk, met the statement without it (`script_then_open_real_lax`) and
cannot widen it (`lax_pin_refused`). A point of the script can be the start: a crash after a
sync that returned Ok may reopen to the entries before it as far as this statement says.
`prefix_then_open_real` rules that out.
-/
theorem script_then_open_real (ctx : Storage) :
    ∃ sp : Pinned (realPubOps Storage U64 V64 Unit), sp.Fits = Fits240 ∧
      ∀ {a : View U64 V64 Unit} {s : Store} {w : World}, sp.Rep a s w →
        ∀ (p : List (Call U64 V64)), ScriptOk sp.Fits a p →
          wpv (fun v => sp.CrashThenOpen ctx a.cfg (a.trace p) sp.TornOf sp.TornCutOf v ∧
              PinV sp.Opens sp.load sp.Cut a.cfg (a.trace p) v)
            ((realPubOps Storage U64 V64 Unit).runScript p s) (sp.scriptPost a p) w :=
  ⟨realPinned, rfl, fun h p hp => realPinned.script_then_open_pinned ctx h p hp⟩

/--
A script on the generated store at the point it speaks of: once a prefix returned Ok, no crash
rolls back past it.

The generated store has an instance `sp` of `Pinned`, as for `script_real`. Premises: the
handle stands for view `a` (`sp.Rep a s w`), the script `q ++ [c]` is in scope (`ScriptOk`),
and the run of the prefix `q` from `s` in `w` returned Ok with `s1` in `w1`.
- The handle `s1` stands for the view `b` at the end of `q`.
- At `w1` every cut of every crash state reopens to the synced entries of `b`, with no
  exception.
- In every world the next call `c` from `s1` passes through, also on a run that never returns:
  every crash state is explained by `b` or by a view of `c` as in `script_then_open_real`, and
  every cut of every crash state reopens to the synced entries or the entries of `b` or of a
  view of `c`, or holds a copy that passes the check of a reopen and is a prefix of a copy that
  the crash state holds torn in that world (`PinV`). After a sync of `q` that returned Ok, so,
  no crash state reopens to the entries before it, but for such a copy.
- Ok, Err, panic, divergence of `c`: as in `script_real`.
-/
theorem prefix_then_open_real (ctx : Storage) :
    ∃ sp : Pinned (realPubOps Storage U64 V64 Unit), sp.Fits = Fits240 ∧
      ∀ {a : View U64 V64 Unit} {s : Store} {w : World}, sp.Rep a s w →
        ∀ (q : List (Call U64 V64)) (c : Call U64 V64), ScriptOk sp.Fits a (q ++ [c]) →
          ∀ {s1 : Store} {w1 : World},
            ((realPubOps Storage U64 V64 Unit).runScript q s).result w = .ok (.Ok s1) w1 →
            sp.Rep (a.final q) s1 w1 ∧
              SafeAt (Settled sp.Cut a.cfg (Reopens sp.Opens sp.load a.cfg (a.final q).synced))
                w1 ∧
              ((realPubOps Storage U64 V64 Unit).runScript [c] s1).Always (fun v =>
                sp.CrashThenOpen ctx a.cfg ((a.final q).trace [c]) sp.TornOf sp.TornCutOf v ∧
                  PinV sp.Opens sp.load sp.Cut a.cfg ((a.final q).trace [c]) v) w1 :=
  ⟨realPinned, rfl, fun h q c hq _ _ hr => realPinned.prefix_then_open ctx h q c hq hr⟩

/--
No leftover of an interrupted commit survives an open, so no torn write can make one whole: in
every crash state of the world of a handle of the generated store, each blob of the partition
holds no byte or bytes that end in the CRC-32C of the bytes before them.

The generated store has an instance `sp` of `Created`, as for `script_real`. Premises: the
handle stands for view `a` (`sp.Rep a s w`).
- Every crash state `d` of `w`: each of the two blobs is empty or passes the checksum.

`Metadata::init` truncates a copy that fails validation to zero and syncs before it returns,
and every commit writes whole copies. So the torn image of a commit (the exception `Torn` of
`realCreated`) is a crash content of a write over a whole copy, and it passes the checksum only by
a coincidence, out of scope by the owner's rule. The disk of a resurrected commit (an
interrupted commit whose write landed all but its first eight bytes, kept by an open, then made
whole by the eight bytes of the next commit's torn write) is unreachable.
-/
theorem no_resurrect_real :
    ∃ sp : Created (realPubOps Storage U64 V64 Unit), sp.Fits = Fits240 ∧
      ∀ {a : View U64 V64 Unit} {s : Store} {w : World}, sp.Rep a s w →
        ∀ d, crashStates w d → ∀ n ∈ blobNames,
          blobBytes d a.cfg.partition n = #[] ∨ CrcEnds (blobBytes d a.cfg.partition n) := by
  refine ⟨realCreated, rfl, fun {a s w} h d hd n hn => ?_⟩
  have key : ∀ i, i < 2 → blobBytes d a.cfg.partition (nameOf i) = #[] ∨
      CrcEnds (blobBytes d a.cfg.partition (nameOf i)) := fun i hi => by
    obtain ⟨he, hl⟩ := no_resurrectD h d hd i hi
    have hv := empty_or_verifies_of_loads hl
    rw [← he] at hv
    exact hv
  simp only [blobNames, List.mem_cons, List.not_mem_nil, or_false] at hn
  rcases hn with rfl | rfl
  · exact key 0 (by decide)
  · exact key 1 (by decide)

/-! ## The premises of the statements hold at the generated code -/

/--
The premises of `script_real` and `script_then_open_real` hold at the generated store. The
instance is the one both statements are proved with; every instance of `Created`, so of
`Pinned`, has the same witness (`Created.script_witness`).

Premises: none.
- `Metadata::init` in a new run on a storage with no blob returns Ok with `s` on an oracle `τ`,
  `s` stands for a view `a`, and the script that puts `v` at `k` and syncs is in scope.
-/
theorem script_premises_real
    : ∃ sp : Pinned (realPubOps Storage U64 V64 Unit),
    sp.Fits = Fits240 ∧ ∀ (k : U64) (v : V64),
      ∃ (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat) (s : Store) (w' : World)
        (a : View U64 V64 Unit),
        (call ((realPubOps Storage U64 V64 Unit).init ctx cfg)).result (reboot .empty τ) =
          .ok (.Ok s) w' ∧ sp.Rep a s w' ∧ ScriptOk sp.Fits a [.put k v, .sync] :=
  ⟨realPinned, rfl, fun k v => realCreated.script_witness k v⟩

/--
The premises of `prefix_then_open_real` hold at the generated store with a prefix whose commit
returned Ok. The instance is the one the statement is proved with; every instance of `Spec` has
the same witness (`Spec.sync_prefix_witness`).

Premises: none.
- A handle `s` of view `a` in world `w` (the one `Metadata::init` returns on a storage with no
  blob, on an oracle on which the commit is healthy), the script `[.put k v, .sync, .get k]` in
  scope, and the run of `[.put k v, .sync]` from `s` in `w` returns Ok with `s1` in `w1`.
-/
theorem prefix_premises_real
    : ∃ sp : Pinned (realPubOps Storage U64 V64 Unit),
    sp.Fits = Fits240 ∧ ∀ (k : U64) (v : V64),
      ∃ (a : View U64 V64 Unit) (s : Store) (w : World) (s1 : Store) (w1 : World),
        sp.Rep a s w ∧ ScriptOk sp.Fits a ([.put k v, .sync] ++ [.get k]) ∧
          ((realPubOps Storage U64 V64 Unit).runScript [.put k v, .sync] s).result w =
            .ok (.Ok s1) w1 :=
  ⟨realPinned, rfl, fun k v => realSpecFull.sync_prefix_witness k v⟩

/--
`start_sync` and the await of its handle return Ok on a run of the generated store: from the
handle that `Metadata::init` returns on a storage with no blob, after a put of `k -> v`, a run
of `start_sync` returns Ok with a store and a handle that stand for the started commit, the
await of that handle returns Ok, and every crash state of the world it leaves reopens to
`k -> v` alone. So the premise `Started` of `await_spec` and `sync_started_spec` holds at a
run of the generated code. The instance is the one the clauses are proved with. Every instance
of `Spec` has the same witness (`Spec.start_await_witness`).

Premises: none.
- `start_sync` from `s` in `w` returns Ok with `(s', h)`, and `Started a s' h w'`.
- The await of `h` from `w'` returns Ok in `w''`, where `s'` stands for the view after a sync,
  and every cut of every crash state reopens to `k -> v` alone.
-/
theorem start_sync_put_real
    : ∃ sp : Spec (realPubOps Storage U64 V64 Unit),
    sp.Fits = Fits240 ∧ ∀ (k : U64) (v : V64),
      ∃ (s s' : Store) (h : SyncHandle) (w w' w'' : World) (a : View U64 V64 Unit),
        sp.Rep a s w ∧ a.map = setKey (fun _ => none) k (some v) ∧
        (call ((realPubOps Storage U64 V64 Unit).start_sync s)).result w =
          .ok (.Ok (s', h)) w' ∧ sp.Started a s' h w' ∧
        (commonware_runtime.utils.handle.Handle.await h).result w' = .ok (.Ok ()) w'' ∧
        sp.Rep (a.step .sync) s' w'' ∧
        SafeAt (Settled sp.Cut a.cfg (Reopens sp.Opens sp.load a.cfg a.map)) w'' :=
  ⟨realSpecFull, rfl, fun k v => realSpecFull.start_await_witness k v⟩

/--
The premises of `no_resurrect_real` hold at the generated store, and `Rep` of `realCreated`
holds of a handle that a run returns. The instance is the one the statements are proved with;
every instance of `Created` has the same witness (`Created.fresh_handle`).

Premises: none.
- `Metadata::init` in a new run on a storage with no blob returns Ok with `s` on an oracle `τ`,
  `s` stands for a view `a`, and the world of the handle has a crash state `d`.
-/
theorem resurrect_premises_real
    : ∃ sp : Created (realPubOps Storage U64 V64 Unit),
    sp.Fits = Fits240 ∧
      ∃ (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat) (s : Store) (w' : World)
        (a : View U64 V64 Unit) (d : Disk),
        (call ((realPubOps Storage U64 V64 Unit).init ctx cfg)).result (reboot .empty τ) =
          .ok (.Ok s) w' ∧ sp.Rep a s w' ∧ crashStates w' d := by
  refine ⟨realCreated, rfl, ?_⟩
  obtain ⟨ctx, cfg, τ, s, w', hr, -, a, -, -, -, -, hrep⟩ := realCreated.fresh_handle
  obtain ⟨d, hd⟩ := crashStates_nonempty w'
  exact ⟨ctx, cfg, τ, s, w', a, d, hr, hrep, hd⟩


/--
The premises of `init_ok` hold at the generated store on a disk that holds a commit, and the
reopen it promises runs. On the handle of a fresh store, `put k v` and `sync` on a healthy
machine, then a crash: every crash state `d` reopens to the entry `k ↦ v`, its blobs have the
default version, and `Metadata::init` in the next run on `d` returns, on a healthy run, a handle
that stands for that entry, staged and synced. The instance is the one `realSpecFull` the
statements are proved with.

Premises: none.
-/
theorem reopen_put_real
    : ∃ sp : Spec (realPubOps Storage U64 V64 Unit), sp.Fits = Fits240 ∧
    ∀ (k : U64) (v : V64), ∃ (ctx : Storage) (cfg : Config Unit) (w : World), Tame w ∧
      ∀ d, crashStates w d →
        sp.Opens cfg d ∧ DefaultVersions cfg.partition d ∧ validPartition cfg.partition = true ∧
        sp.load cfg d = setKey (fun _ => none) k (some v) ∧
        ∃ (τ : Nat → Nat) (s' : Store) (w' : World),
          (call ((realPubOps Storage U64 V64 Unit).init ctx cfg)).result (reboot d τ) =
            .ok (.Ok s') w' ∧
          sp.Rep ⟨cfg, setKey (fun _ => none) k (some v),
            setKey (fun _ => none) k (some v), sp.roomOf cfg d⟩ s' w' := by
  refine ⟨realSpecFull, rfl, fun k v => ?_⟩
  obtain ⟨ctx, cfg, τ, s, w, hrun, hv, a, hcfg, hmap, -, hroom, hrep⟩ :=
    realSpecFull.fresh_handle
  obtain ⟨s1, -, h1⟩ := realSpecFull.put_spec a s w k v hrep
  have hf : Fits240 (a.step (.put k v)).map := by
    show Fits240 (setKey a.map k (some v))
    rw [hmap]
    exact fits_one_clause k v
  obtain ⟨τ1, s2, w2, hrun1, h2⟩ :=
    realSpecFull.sync_runs h1 hf (by simp only [View.step]; omega)
  have hdv0 : SafeAt (DefaultVersions cfg.partition) w := init_empty_versions ctx cfg τ hrun
  have h1' : RealRepD (a.step (.put k v)) s1 (w.withTape τ1) := rep_tape_clauseD _ s1 w τ1 h1
  have hdv2 : SafeAt (DefaultVersions cfg.partition) w2 := by
    have h := sync_versions_repD h1' hf (by simp only [View.step]; omega)
      (fun d hd => by
        simp only [View.step]; rw [hcfg]
        exact hdv0.2 d ((crashStates_congr rfl rfl d).mp hd)) hrun1
    simp only [View.step] at h
    rw [hcfg] at h
    exact h
  have hcfg2 : ((a.step (.put k v)).step .sync).cfg = cfg := by simp [View.step, hcfg]
  have hsyn2 : ((a.step (.put k v)).step .sync).synced = setKey (fun _ => none) k (some v) := by
    simp [View.step, hmap]
  obtain ⟨ht2, hc2⟩ := rep_clauseD _ s2 w2 h2
  refine ⟨ctx, cfg, w2, ht2, fun d hd => ?_⟩
  have hre := hc2 d hd d (CutC.refl _ _)
  rw [hcfg2, hsyn2] at hre
  obtain ⟨τ2, s3, w3, hrun2, h3⟩ := realSpecFull.reopen_runs ctx h2 hd
    (by rw [hcfg2]; exact hdv2.2 d hd) (by rw [hcfg2]; exact hv.1) (by rw [hcfg2]; exact hv.2)
  rw [hcfg2, hsyn2] at h3
  rw [hcfg2] at hrun2
  exact ⟨hre.1, hdv2.2 d hd, hv.1, hre.2, τ2, s3, w3, hrun2, h3⟩

/-! ## Blob versions -/

/--
No run of the generated store makes a blob of another version than the default one: every disk
that runs of `Metadata<E, u64, Vec<u64>>` leave on a storage that no other code writes, in the
scope of the clauses (`Written`), holds under the names of the store blobs of version 0 or
without a version only. A run there is a new run on such a disk, starting from a storage with no
blob: `init`, a script of public calls in scope, a crash anywhere. So `DefaultVersions`, a
premise of `init_ok`, restricts only disks that other code wrote, where it is needed
(`init_ok_needs_versions`).

The generated store has an instance `sp` of `Spec` (`realSpecFull`), and every instance meets
the conclusion (`Spec.versions_of_written`). `written_put_real` shows written disks with a
commit, over two runs.

Premises: `Written sp cfg d`.
- `DefaultVersions cfg.partition d`.
-/
theorem versions_default_of_run
    : ∃ sp : Spec (realPubOps Storage U64 V64 Unit),
    sp.Fits = Fits240 ∧ ∀ (ctx : Storage) (cfg : Config Unit) (d : Disk),
      Written sp.toSafety ctx cfg d → DefaultVersions cfg.partition d :=
  ⟨realSpecFull, rfl, fun _ _ _ h => realSpecFull.versions_of_written h⟩

/--
The premises of `versions_default_of_run` hold at the generated store, over two runs. Run 1 on a
storage with no blob: `init`, `put k v` and `sync` on a healthy machine, then a crash. Run 2
on that crash state: `init`, then a crash. Its crash state `d` is `Written`, reopens, and
loads the entry of `k` with value `v`, so its blobs have the default version. The instance is
`realSpecFull`, the one the statements are proved with.

Premises: none.
-/
theorem written_put_real
    : ∃ sp : Spec (realPubOps Storage U64 V64 Unit), sp.Fits = Fits240 ∧
    (∀ (ctx : Storage) (cfg : Config Unit) (d : Disk), Written sp.toSafety ctx cfg d →
      DefaultVersions cfg.partition d) ∧
    ∀ (k : U64) (v : V64), ∃ (ctx : Storage) (cfg : Config Unit) (d : Disk),
      Written sp.toSafety ctx cfg d ∧ sp.Opens cfg d ∧
        sp.load cfg d = setKey (fun _ => none) k (some v) := by
  refine ⟨realSpecFull, rfl, fun _ _ _ h => realSpecFull.versions_of_written h, fun k v => ?_⟩
  obtain ⟨ctx, cfg, hv⟩ : ∃ (ctx : Storage) (cfg : Config Unit),
      validPartition cfg.partition = true ∧ cfg.partition.utf8ByteSize ≤ 255 :=
    ⟨⟨⟩, ⟨"p", ()⟩, by simp [validPartition], by decide⟩

  -- Run 1 on a healthy oracle: init returns a handle of no entry.
  obtain ⟨τ, hH⟩ := M.healthy_exists
    ((realPubOps Storage U64 V64 Unit).session ctx cfg [.put k v, .sync])
    (reboot .empty fun _ => 0)
  rw [Created.reboot_withTape] at hH
  unfold PubOps.session at hH
  have hI := realSpecFull.init_empty ctx cfg τ hv.1 hv.2
  have hIH := hH.left
  unfold wp at hI
  cases hr : (call ((realPubOps Storage U64 V64 Unit).init ctx cfg)).result (reboot .empty τ) with
  | panic => rw [hr] at hI; exact hI.elim
  | ub => rw [hr] at hI; exact hI.elim
  | crash w1 => rw [hr] at hI; exact absurd hIH hI
  | div => rw [hr] at hI; exact absurd hIH hI
  | ok r w1 =>
  rw [hr] at hI
  cases r with
  | Err e => exact absurd hIH hI
  | Ok s =>
  obtain ⟨a, hcfg, hmap, -, hroom, hrep⟩ := hI

  -- put k v, then sync on the healthy oracle: Ok.
  obtain ⟨s1, hput, h1⟩ := realSpecFull.put_spec a s w1 k v hrep
  have hf : Fits240 (a.step (.put k v)).map := by
    show Fits240 (setKey a.map k (some v))
    rw [hmap]
    exact fits_one_clause k v
  have hroom1 : 0 < (a.step (.put k v)).room := by
    show 0 < a.room
    have h2 : 2 ^ 64 - 2 ≤ a.room := hroom
    omega
  have hH2 : M.Healthy
      ((realPubOps Storage U64 V64 Unit).runScript [.put k v, .sync] s) w1 := hH.right hr
  simp only [PubOps.runScript] at hH2
  rw [hput, pure_bind] at hH2
  dsimp only at hH2
  have hSH := hH2.left
  have hso := realSpecFull.sync_ok (a.step (.put k v)) s1 w1 h1 hf hroom1
  have hss := (realSpecFull.sync_spec (a.step (.put k v)) s1 w1 h1 hf hroom1).1
  unfold wp at hso hss
  cases hr2 : (call ((realPubOps Storage U64 V64 Unit).sync s1)).result w1 with
  | panic => rw [hr2] at hss; exact hss.elim
  | ub => rw [hr2] at hss; exact hss.elim
  | crash w2 => rw [hr2] at hso; exact absurd hSH hso
  | div => rw [hr2] at hss; exact hss.elim
  | ok r2 w2 =>
  rw [hr2] at hso hss
  cases r2 with
  | Err e => obtain ⟨t, ht⟩ := hso hSH; cases ht
  | Ok s2 =>

  -- The run passes through the world of the commit, whose crash states load the entry of k.
  have hres : ((realPubOps Storage U64 V64 Unit).session ctx cfg [.put k v, .sync]).result
      (reboot .empty τ) = .ok (.Ok s2) w2 := by
    unfold PubOps.session
    rw [M.result_bind, hr]
    dsimp only
    simp only [PubOps.runScript]
    rw [hput, pure_bind]
    dsimp only
    rw [M.result_bind, hr2]
    exact M.result_pure _ _
  have hvis := M.visits_of_result_ok hres
  obtain ⟨ht2, hc2⟩ := realSpecFull.rep_safe _ s2 w2 hss
  obtain ⟨d1, hd1⟩ := crashStates_nonempty w2
  have hre1 := hc2 d1 hd1 d1 (realSpecFull.cut_refl _ _)
  have hcfg2 : ((a.step (.put k v)).step .sync).cfg = cfg := by simp [View.step, hcfg]
  have hsyn2 : ((a.step (.put k v)).step .sync).synced = setKey (fun _ => none) k (some v) := by
    simp [View.step, hmap]
  rw [hcfg2, hsyn2] at hre1
  have hw1 : Written realSpecFull.toSafety ctx cfg d1 := by
    refine Written.run Written.empty ⟨τ, w2, [.put k v, .sync], .inl rfl, fun s' w' h' => ?_,
      hvis, hd1⟩
    rw [hr] at h'
    cases h'
    exact ⟨a, hrep, hf, hroom1, trivial⟩

  -- Run 2 on that crash state: init, then a crash where it starts.
  obtain ⟨hwf, hcr⟩ := realSpecFull.reboot_spec cfg w2 d1 (fun _ => 0) ht2 hd1 hre1.1
  have hopen : CrashSafe (realSpecFull.Opens cfg) (reboot d1 fun _ => 0) :=
    fun d' hd' => (hcr d' hd').1
  have hinit := (realSpecFull.init_spec ctx cfg (reboot d1 fun _ => 0) rfl
    (World.fresh_reboot d1 _) hwf hopen).1
  obtain ⟨d2, hd2⟩ := crashStates_nonempty (reboot d1 fun _ => 0)
  have hw2 : Written realSpecFull.toSafety ctx cfg d2 := by
    refine Written.run hw1 ⟨fun _ => 0, _, [], .inr hopen, fun s' w' h' => ?_,
      M.visits_start _ _, hd2⟩
    obtain ⟨d0, -, hrep0⟩ := wp_ok_of_result hinit h'
    exact ⟨_, hrep0, trivial⟩
  obtain ⟨ho2, hl2, -, -⟩ := hcr d2 hd2
  exact ⟨ctx, cfg, d2, hw2, ho2, hl2.trans hre1.2⟩

end Commonware.Proofs.Interface.Metadata.Real
