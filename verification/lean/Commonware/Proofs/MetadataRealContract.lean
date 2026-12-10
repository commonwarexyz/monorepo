import Commonware.Proofs.MetadataRealPure2
import Commonware.Proofs.MetadataRealLive
import Commonware.Proofs.MetadataRealLiveDestroy
import Commonware.Proofs.MetadataRealStartRun
import Commonware.Proofs.MetadataRealWaitRun
import Commonware.Proofs.MetadataRealFrameBufs
import Commonware.Proofs.MetadataRealInitMain
import Commonware.Proofs.MetadataRealCopies
import Commonware.Proofs.MetadataRealPin

/-!
# The extracted Metadata meets its contract

`realContract` is the instance of `Contract` (`MetadataContract.lean`) for the extracted
`Metadata<E, u64, VecU64>` at the model storage of `Commonware/Glue`.

```text
 contract field        real store                              proved in
 abs, durable, part    absOf, durableOf, the partition         MetadataRealInv
 inflight              inflightIn: entries of the copy at the  MetadataRealCopies
                       cursor, from the bytes of the world
 Valid, Live           Valid, Live (idle, busy or failed)      MetadataRealInv, MetadataRealBusy
 get, put, remove      pure map operations                     MetadataRealPure
 Fits                  at most 240 entries (Small)             premise, not proved in general
 Torn                  tornAt: a verifying torn image of the   exception inside Err and crash,
                       commit on the target blob, against the  not a premise
                       copy the world of the call shows
 sync_safe             sync_real, syncSafe_of_real             MetadataRealSync, MetadataRealLive
 sync_frame            sync_frame_real                         MetadataRealFrame
 start_sync_safe       start_real, startSafe_of_real           MetadataRealStartRun
 sync_pin,             sync_pin_real, start_pin_real: the      MetadataRealPin,
 start_sync_pin        exception torn in every visited world   MetadataRealCommitWorlds
 wait_for_sync         wait_real                               MetadataRealWaitRun
 destroy               destroy_real                            MetadataRealDestroy, LiveDestroy
 Openable              Openable                                premise of init
 ResetSafe             ResetHarmless                           premise inside Err and crash of init,
                       false after a cut shrinking commit      MetadataRealShrink
 init                  init_harmless, from init_safe           MetadataRealInitMain
 buffer frames         sync_bufs, start_bufs, wait_bufs,       MetadataRealFrameBufs,
                       destroy_bufs, init_bufs                 MetadataRealInitMain
```

`sync_real` and `start_real` have no premise about the checksum. Their posts name the
exception per crash state: the collision on the target blob (`CollisionOn`). They read the
copies in the world of the call (`inflightOf`, `CollisionOn`), which is what the contract reads
(`inflightIn`, `tornAt`): `inflightIn_eq` and `tornAt_iff` of `MetadataRealCopies.lean` hold by
definition.
`syncSafe_of_real` and `startSafe_of_real` put them in the words of the contract
(`syncPostSafe`, `startPostSafe`): the fields `sync_safe` and `start_sync_safe`. The
guarded `Contract.sync_spec` and `Contract.start_sync_spec` follow under `Contract.Crc`,
which `CrcOk` implies here (`CrcOk.not_collisionOn`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-- The durable entries of the real store for a configuration. -/
def durableAt (cfg : Config Unit) (d : Disk) : Entries U64 V64 := durableOf cfg.partition d

theorem home_eq {s s' : Store} (h : s'._0.partition = s._0.partition) :
    (absOf s').home = (absOf s).home := by
  simp only [absOf, h]

theorem staged_eq {s s' : Store} (h : s'._0.map = s._0.map) :
    (absOf s').staged = (absOf s).staged := by
  show stagedOf s'._0 = stagedOf s._0
  unfold stagedOf
  rw [h]

/-- The exception the posts of the store name, read in the world of the call. -/
theorem tornAt_of_collision {s : Store} {w : World} {d : Disk} (h : CollisionOn w s._0 d) :
    tornAt s w d :=
  (tornAt_iff s w d).mpr h

/-- The post of `sync` without a proviso, in the words of the contract. -/
theorem syncSafe_of_real {s : Store} {w : World} {m : M (core.result.Result Store MError)}
    (h : wp m (errIdle (syncPostU s w)) w) :
    wp m (syncPostSafe absOf inflightIn durableAt Live tornAt s w) w := by
  refine wp_mono h ?_ id (fun _ h => h.mono fun _ => tornAt_of_collision) id
  intro r w' hr
  cases r with
  | Ok s' =>
    obtain ⟨⟨hl, hm, hp, hh, hc⟩, -⟩ := hr
    exact ⟨.inl hl, staged_eq hm, home_eq hp, (inflightIn_eq _ _).trans hl.inflight, hh, hc⟩
  | Err e => exact ⟨hr.1.mono fun _ => tornAt_of_collision, hr.2 e rfl⟩

/-- The post of `start_sync` without a proviso, in the words of the contract. -/
theorem startSafe_of_real {s : Store} {w : World}
    {m : M (core.result.Result (Store × SyncHandle) MError)} (h : wp m (startPostU s w) w) :
    wp m (startPostSafe absOf inflightIn durableAt Live tornAt s w) w := by
  refine wp_mono h ?_ id (fun _ h => h.mono fun _ => tornAt_of_collision) id
  intro r w' hr
  cases r with
  | Ok x =>
    obtain ⟨hl, hm, hp, hh, hc⟩ := hr
    refine ⟨hl, staged_eq hm, home_eq hp, hh, hc.imp ?_ ?_⟩
    · exact fun h => ⟨(inflightIn_eq _ _).trans h.1, h.2.mono fun _ => tornAt_of_collision⟩
    · exact fun h => ⟨(inflightIn_eq _ _).trans h.1, h.2⟩
  | Err e => exact ⟨hr.1.mono fun _ => tornAt_of_collision, hr.2⟩

/-- The post of `wait_for_sync` in the words of the contract. -/
theorem waitPost_of_real {s : Store} {w : World}
    {m : M (core.result.Result Unit MError × Store)} (h : wp m (waitPostReal s w) w) :
    wp m (waitPost absOf inflightIn durableAt Live s w) w := by
  refine wp_mono h ?_ id (fun _ h => h) id
  intro r w' hr
  obtain ⟨hl, hm, hp, hh, ho, hc⟩ := hr
  refine ⟨hl, staged_eq hm, home_eq hp, hh, ho, ?_⟩
  simp only [inflightIn_eq]
  exact hc

/-- The post of `init` in the words of the contract. -/
theorem initPost_of_real {cfg : Config Unit} {w : World}
    {m : M (core.result.Result Store MError)} (h : wp m (initPostHarmless cfg w) w) :
    wp m (initPost absOf inflightIn durableAt Live (fun cfg w => ResetHarmless cfg.partition w)
      cfg w) w := by
  refine wp_mono h ?_ id (fun _ h => h) id
  intro r w' hr
  cases r with
  | Ok s =>
    obtain ⟨hl, hp, hc, d, hd, he, _⟩ := hr
    refine ⟨.inl hl, ?_, (inflightIn_eq _ _).trans hl.inflight, hc, d, hd, he⟩
    cases cfg
    simp only [absOf]
    rw [hp]
  | Err e => exact hr.2

/-- The rule of `init` that `MetadataRealInitMain.lean` proves (`init_harmless`). -/
def InitRule : Prop :=
  ∀ (ctx : Storage) (cfg : Config Unit) (w : World), Openable cfg.partition w →
    wp (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostHarmless cfg w) w

/--
The extracted store meets the contract, given the rule of `write_next_version` and the rule
of `init`.
-/
noncomputable def contractOf
    (hw : WriteRule) (hinit : InitRule) :
    Contract (realOps Storage U64 V64 Unit) where
  abs := absOf
  inflight := inflightIn
  durable := durableAt
  part cfg := cfg.partition
  Live := Live
  Valid s := ∃ cb, ValidAt s._0 cb
  valid_of_live := valid_of_live
  handles s := bufsOf s._0
  get_eq s k _ := get_eq s k
  putS := putS
  put_eq s k v hv := put_eq s k v hv.choose_spec
  abs_putS s k v hv := absOf_putS s k v hv.choose_spec
  live_putS := live_putS
  valid_putS s k v hv := ⟨_, valid_putS s k v hv.choose_spec⟩
  removeS := removeS
  remove_eq s k _ := remove_eq s k
  abs_removeS s k hv := absOf_removeS s k hv.choose_spec
  live_removeS := live_removeS
  valid_removeS s k hv := ⟨_, valid_removeS s k hv.choose_spec⟩
  Fits s := Small s._0
  Torn := tornAt
  syncF := Metadata.sync.closure_0
  sync_eq := sync_call
  sync_safe s w hl hr hf := syncSafe_of_real (sync_real_idle hw s w hl hr hf)
  sync_frame s w q I hl hr hf hla hq hI hs :=
    sync_frame_real hw s w q I hl hr hf hla hq hI hs
  sync_bufs _ _ _ hl hr hf hb := sync_bufs hl hr hf hb
  startF := Metadata.start_sync.closure_0
  start_sync_eq _ := rfl
  start_sync_safe s w hl hr hf := startSafe_of_real (start_real hw s w hl hr hf)
  start_bufs _ _ _ hl hr hf hb := start_bufs hl hr hf hb
  sync_pin s w hl hr hf ht := sync_pin_real s w hl hr hf ht
  start_sync_pin s w hl hr hf ht := start_pin_real s w hl hr hf ht
  waitF := Metadata.wait_for_sync.closure_0
  wait_eq _ := rfl
  wait_spec s w hl := waitPost_of_real (wait_real s w hl)
  wait_bufs _ _ _ hl hb := wait_bufs hl hb
  destroyF := Metadata.destroy.closure_0
  destroy_eq := destroy_call
  destroy_spec s w hl := destroy_real s w hl
  destroy_bufs _ _ _ hl hb := destroy_bufs hl hb
  Openable cfg w := Openable cfg.partition w
  ResetSafe cfg w := ResetHarmless cfg.partition w
  initF := Metadata.init.closure_0 (K := U64) (V := V64)
  init_eq _ _ := rfl
  init_spec ctx cfg w ho := initPost_of_real (hinit ctx cfg w ho)
  init_bufs ctx cfg w _ ho hb := init_bufs ctx cfg w ho hb

end Commonware.Proofs.Metadata.Real
