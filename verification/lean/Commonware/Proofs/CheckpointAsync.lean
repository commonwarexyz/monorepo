import Commonware.Proofs.CheckpointCommit
import Commonware.Std.HandleLaws
import Commonware.Std.FormatAlloc

/-!
# The journal recovery checkpoint: started advances, open and destroy

```text
 start_watermark_sync wm
   watermark at or above wm    returns the same checkpoint and a ready handle, no effect
   otherwise                   stages wm, then Metadata::start_sync:
                                 Ok        the staged entries are in flight, or
                                           nothing was to write and every crash
                                           state shows them                     startedPostSafe
                                 Err, die  every crash state shows old entries or the
                                           staged ones, or is the exception C.Torn

 wait_for_sync                 writes nothing. Ok: the entries that were in flight are
                               what every crash state shows                         waitedPost
 open                          Metadata::init on the partition named after the prefix,
                               in a world that admits an open
 destroy                       Metadata::destroy: old entries or the empty store
```

The handle of an ignored request is `readyOk`, the handle `Handle::ready(Ok(()))` builds.
Awaiting it returns Ok, or the process dies at the yield of the receiver's budget check. It
changes nothing but the oracle position (`readyOk_await`).
-/

namespace Commonware.Proofs.Checkpoint

open Commonware Commonware.Runtime Commonware.Proofs.Metadata
open commonware_storage.journal.contiguous.checkpoint
open commonware_storage.metadata.storage (Metadata)

/-- `commonware_runtime::Handle<()>`: the handle of a started sync. -/
abbrev SyncHandle := commonware_runtime.utils.handle.Handle Unit

/-- The handle `Handle::ready(Ok(()))` builds: the receiver of a channel that holds Ok. -/
def readyOk : SyncHandle := ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩

/-- Awaiting `readyOk`: the budget check, which can yield once, where the process can die,
then Ok. Nothing but the oracle position changes. -/
theorem readyOk_await (Q : Post (core.result.Result Unit commonware_runtime.Error)) (w : World) :
    wp (commonware_runtime.utils.handle.Handle.await readyOk) Q w =
      if w.draw.1 = 0 then Q.ok (.Ok ()) w.draw.2
      else if w.draw.2.draw.1 = 1 then Q.crash w.draw.2.draw.2
      else Q.ok (.Ok ()) w.draw.2.draw.2 :=
  commonware_runtime.utils.handle.Handle.wp_await_ready _ Q w

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  (C : Contract (realOps E U64 VecU64 Unit))

theorem mstart_eq (s : Store E) : Metadata.start_sync s = pure (C.startF s) :=
  C.start_sync_eq s

theorem mwait_eq (s : Store E) : Metadata.wait_for_sync s = pure (C.waitF s) := C.wait_eq s

theorem mdestroy_eq (s : Store E) : Metadata.destroy s = pure (C.destroyF s) := C.destroy_eq s

theorem minit_eq (ctx : E) (cfg : commonware_storage.metadata.Config Unit) :
    Metadata.init (K := U64) (V := VecU64) ctx cfg = pure (C.initF ctx cfg) :=
  C.init_eq ctx cfg

/-- The checkpoint a started watermark advance syncs: one `put` of the watermark. -/
def raiseS (cp : Checkpoint E) (wm : U64) : Checkpoint E := ⟨C.putS cp.metadata 3 ⟨wm⟩⟩

theorem staged_raiseS (cp : Checkpoint E) (wm : U64) :
    Staged C cp (raiseS C cp wm) (raised (C.abs cp.metadata).staged wm) :=
  (Staged.refl C cp).put 3 ⟨wm⟩

/--
What a started watermark advance that stages `new` can leave, with no proviso. On Ok either
the entries are in flight and every crash state shows old entries or `new` or is a disk on
which `bad` holds, or there was nothing to write: nothing is in flight and every crash state
shows `new`. On an error or a crash every crash state shows old entries or `new`, or `bad`
holds on it.
-/
def startedPostSafe (cp : Checkpoint E) (w : World) (new : CpEntries) (bad : Disk → Prop) :
    Post (core.result.Result (Checkpoint E × SyncHandle) JError) where
  ok r w' :=
    match r with
    | .Ok x =>
      C.Live x.1.metadata w' ∧ (C.abs x.1.metadata).staged = new ∧
        (C.abs x.1.metadata).home = (C.abs cp.metadata).home ∧
        (C.abs cp.metadata).headroom ≤ (C.abs x.1.metadata).headroom + 1 ∧
        ((C.inflight x.1.metadata w' = some new ∧ OldOrNewOr (durableOf C cp) w w' new bad) ∨
          (C.inflight x.1.metadata w' = none ∧
            CrashSafe (fun d => durableOf C cp d = new) w'))
    | .Err _ => OldOrNewOr (durableOf C cp) w w' new bad
  crash w' := OldOrNewOr (durableOf C cp) w w' new bad

/--
`startedPostSafe` with every exception clause guarded by `crc`, the CRC proviso of the commit.
On Ok either the entries are in flight and, given `crc`, every crash state shows old entries
or `new`, or there was nothing to write: nothing is in flight and every crash
state shows `new`. On an error or a crash, given `crc`, every crash state shows old entries
or `new`.
-/
def startedPost (cp : Checkpoint E) (w : World) (new : CpEntries) (crc : Prop) :
    Post (core.result.Result (Checkpoint E × SyncHandle) JError) where
  ok r w' :=
    match r with
    | .Ok x =>
      C.Live x.1.metadata w' ∧ (C.abs x.1.metadata).staged = new ∧
        (C.abs x.1.metadata).home = (C.abs cp.metadata).home ∧
        (C.abs cp.metadata).headroom ≤ (C.abs x.1.metadata).headroom + 1 ∧
        ((C.inflight x.1.metadata w' = some new ∧
            (crc → OldOrNew (durableOf C cp) w w' new)) ∨
          (C.inflight x.1.metadata w' = none ∧
            CrashSafe (fun d => durableOf C cp d = new) w'))
    | .Err _ => crc → OldOrNew (durableOf C cp) w w' new
  crash w' := crc → OldOrNew (durableOf C cp) w w' new

section programs

/--
`start_watermark_sync` ignores a watermark at or below the current one: it returns the same
checkpoint with a ready handle, stages nothing and has no effect on the world. A drop of the
future before its first poll drops `cp`.
-/
theorem start_watermark_sync_ignored (cp : Checkpoint E) {wm cur : U64}
    (hcur : wmOf (C.abs cp.metadata).staged = some cur)
    (hge : RInt.toInt wm ≤ RInt.toInt cur) (hv : C.Valid cp.metadata) :
    Checkpoint.start_watermark_sync.closure_0 cp wm =
      M.onDrop (core.mem.drop_glue cp) (pure (.Ok (cp, readyOk))) := by
  have hgeb : U64.ge cur wm = true := by rint_norm; exact hge
  unfold Checkpoint.start_watermark_sync.closure_0 readyOk
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, watermark_eq C _ hv, pure_bind, hcur, hgeb,
    ite_true,
    commonware_runtime.utils.handle.Handle.ready_eq]

/-- A watermark above the current one, or a first one, is staged and `start_sync` runs. A drop
of the future before its first poll drops `cp`. -/
theorem start_watermark_sync_eq (cp : Checkpoint E) {wm : U64}
    (hlt : ∀ cur, wmOf (C.abs cp.metadata).staged = some cur → RInt.toInt cur < RInt.toInt wm)
    (hv : C.Valid cp.metadata) :
    Checkpoint.start_watermark_sync.closure_0 cp wm = M.onDrop (core.mem.drop_glue cp)
      (C.startF (raiseS C cp wm).metadata >>= fun r =>
        pure (match r with
          | .Ok x => .Ok (⟨x.1⟩, x.2)
          | .Err e => .Err (.Metadata e))) := by
  unfold Checkpoint.start_watermark_sync.closure_0 raiseS
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, watermark_eq C _ hv, pure_bind]
  congr 1
  cases hw : wmOf (C.abs cp.metadata).staged with
  | none =>
    simp only [Bool.false_eq_true, ite_false, into_eq, mput_eq C _ _ _ hv, mstart_eq C, pure_bind,
      Future.await]
    congr 1
    funext r
    cases r <;> rfl
  | some cur =>
    have hgeb : U64.ge cur wm = false := by
      have := hlt cur hw
      rint_norm
      omega
    simp only [hgeb, Bool.false_eq_true, ite_false, into_eq, mput_eq C _ _ _ hv, mstart_eq C,
      pure_bind, Future.await]
    congr 1
    funext r
    cases r <;> rfl

/--
A watermark advance that is not ignored stages the watermark and starts a sync. On Ok the
new entries are in flight and the handle remembers them, or nothing was to write and every
crash state shows them. In every world it can leave every crash state shows old entries or
the new entries, or is the exception `C.Torn` of the commit.
-/
theorem start_watermark_sync_safe (cp : Checkpoint E) {wm : U64}
    (hlt : ∀ cur, wmOf (C.abs cp.metadata).staged = some cur → RInt.toInt cur < RInt.toInt wm)
    {w : World} (hlive : C.Live cp.metadata w) (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (raiseS C cp wm).metadata) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (startedPostSafe C cp w (raised (C.abs cp.metadata).staged wm)
        (C.Torn (raiseS C cp wm).metadata w)) w := by
  have hv := C.valid_of_live _ _ hlive
  rw [start_watermark_sync_eq C cp hlt hv, wp_onDrop, wp_bind]
  have hs := staged_raiseS C cp wm
  have habs := hs.1 hv
  have hsp := C.start_sync_safe (raiseS C cp wm).metadata w (hs.2.1 w hlive)
    (by rw [habs]; exact hroom) hfit
  refine wp_mono hsp ?_ id ?_ id
  · intro r w' hr
    cases r with
    | Ok x =>
      simp only [startPostSafe, habs] at hr
      simp only [Post.bind_ok, wp_pure, startedPostSafe]
      exact hr
    | Err e =>
      simp only [startPostSafe, habs] at hr
      simp only [Post.bind_ok, wp_pure, startedPostSafe]
      exact hr.1
  · intro w' hcr
    simp only [startPostSafe, habs] at hcr
    exact hcr

/--
`start_watermark_sync_safe` guarded by the CRC proviso of the advance. Kept for the fixed
journal proofs. The guard is not known to hold for the real store on large
commits (`not_crcOk_of_affine`).
-/
theorem start_watermark_sync_started (cp : Checkpoint E) {wm : U64}
    (hlt : ∀ cur, wmOf (C.abs cp.metadata).staged = some cur → RInt.toInt cur < RInt.toInt wm)
    {w : World} (hlive : C.Live cp.metadata w) (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (raiseS C cp wm).metadata) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (startedPost C cp w (raised (C.abs cp.metadata).staged wm)
        (C.Crc (raiseS C cp wm).metadata w)) w := by
  refine wp_mono (start_watermark_sync_safe C cp hlt hlive hroom hfit) ?_ id
    (fun _ hr hc => hr.oldOrNew fun d _ => hc d) id
  intro r w' hr
  cases r with
  | Ok x =>
    obtain ⟨h1, h2, h3, h4, h5⟩ := hr
    exact ⟨h1, h2, h3, h4,
      h5.imp (fun h => ⟨h.1, fun hc => h.2.oldOrNew fun d _ => hc d⟩) id⟩
  | Err e => exact fun hc => hr.oldOrNew fun d _ => hc d

/--
Every world `start_watermark_sync` can leave, ignored or not: every crash state shows old
entries or the staged entries with the requested watermark, or is the exception `C.Torn` of
the advance.
-/
theorem start_watermark_sync_crash (cp : Checkpoint E) (wm : U64) {w : World}
    (hlive : C.Live cp.metadata w) (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (raiseS C cp wm).metadata) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      { ok := fun _ w' => OldOrNewOr (durableOf C cp) w w' (raised (C.abs cp.metadata).staged wm)
          (C.Torn (raiseS C cp wm).metadata w)
        crash := fun w' => OldOrNewOr (durableOf C cp) w w'
          (raised (C.abs cp.metadata).staged wm) (C.Torn (raiseS C cp wm).metadata w) } w := by
  by_cases hig : ∃ cur, wmOf (C.abs cp.metadata).staged = some cur ∧
      RInt.toInt wm ≤ RInt.toInt cur
  · obtain ⟨cur, hcur, hge⟩ := hig
    rw [start_watermark_sync_ignored C cp hcur hge (C.valid_of_live _ _ hlive), wp_onDrop,
      wp_pure]
    exact ((Old.refl _ w).oldOrNew _).orBad _
  · have hlt : ∀ cur, wmOf (C.abs cp.metadata).staged = some cur →
        RInt.toInt cur < RInt.toInt wm :=
      fun cur hcur => Int.lt_of_not_ge fun hge => hig ⟨cur, hcur, hge⟩
    refine wp_mono (start_watermark_sync_safe C cp hlt hlive hroom hfit) ?_ id ?_ id
    · intro r w' hr
      cases r with
      | Ok x =>
        rcases hr.2.2.2.2 with ⟨-, h⟩ | ⟨-, h⟩
        · exact h
        · exact (OldOrNew.of_new h).orBad _
      | Err e => exact hr
    · intro w' hcr
      exact hcr

/-! ## wait_for_sync -/

/--
What `Checkpoint::wait_for_sync` can leave. It writes nothing. On Ok the entries a started
advance staged are what every crash state shows. On an error the checkpoint is unchanged.
-/
def waitedPost (cp : Checkpoint E) (w : World) :
    Post (core.result.Result Unit JError × Checkpoint E) where
  ok r w' :=
    C.Live r.2.metadata w' ∧ (C.abs r.2.metadata).staged = (C.abs cp.metadata).staged ∧
      (C.abs r.2.metadata).home = (C.abs cp.metadata).home ∧
      (C.abs r.2.metadata).headroom = (C.abs cp.metadata).headroom ∧
      Old (durableOf C cp) w w' ∧
      match r.1 with
      | .Ok _ =>
        C.inflight r.2.metadata w' = none ∧
          ∀ e, C.inflight cp.metadata w = some e →
            CrashSafe (fun d => durableOf C cp d = e) w'
      | .Err _ => C.inflight r.2.metadata w' = C.inflight cp.metadata w
  crash w' := Old (durableOf C cp) w w'

/--
`Checkpoint::wait_for_sync` waits for a started advance and writes nothing: every crash
state of every world it can leave shows old entries. After Ok the advance is durable.
-/
theorem wait_for_sync_spec (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w) :
    wp (Checkpoint.wait_for_sync.closure_0 cp) (waitedPost C cp w) w := by
  unfold Checkpoint.wait_for_sync.closure_0
  simp only [List.map_nil, M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    mwait_eq C,
    pure_bind, Future.await, wp_bind]
  refine wp_mono (C.wait_spec cp.metadata w hlive) ?_ id ?_ id
  · rintro ⟨res, m⟩ w' hr
    cases res with
    | Ok u =>
      show wp (pure (.Ok u, ⟨m⟩)) (waitedPost C cp w) w'
      rw [wp_pure]
      exact hr
    | Err e =>
      show wp (pure (.Err (.Metadata e), ⟨m⟩)) (waitedPost C cp w) w'
      rw [wp_pure]
      exact hr
  · intro w' hcr
    exact hcr

/-! ## open -/

/--
What `Checkpoint::open` with store configuration `cfg` can leave. On Ok the checkpoint
stages what one crash state of the world before showed, and every crash state of the world
after shows the same. On an error or a crash, given the reset proviso `ResetSafe`, every
crash state shows what a crash state of the world before showed.
-/
def openedPost (cfg : commonware_storage.metadata.Config Unit) (w : World) :
    Post (core.result.Result (Checkpoint E) JError) where
  ok r w' :=
    match r with
    | .Ok cp =>
      C.Live cp.metadata w' ∧ (C.abs cp.metadata).home = cfg ∧
        C.inflight cp.metadata w' = none ∧
        CrashSafe (fun d => C.durable cfg d = (C.abs cp.metadata).staged) w' ∧
        ∃ d, crashStates w d ∧ (C.abs cp.metadata).staged = C.durable cfg d
    | .Err _ => C.ResetSafe cfg w → Old (C.durable cfg) w w'
  crash w' := C.ResetSafe cfg w → Old (C.durable cfg) w w'

/--
`Checkpoint::open` opens the store of the partition `{p}-metadata` for the prefix `p`.
Premise: the world admits an open of that store (`Openable`). Ok: the checkpoint stages the
durable entries. Err: given the reset proviso no durable entry of that store changes. Panic:
never. Crash: as Err. Divergence: never. The partition is the text the generated `format!`
builds (`Commonware.Std.Fmt.format_metadata`).
-/
theorem open_spec (context : E) (partition_prefix : String) (w : World)
    (ho : C.Openable ⟨partition_prefix ++ "-metadata", ()⟩ w) :
    wp (Checkpoint.«open».closure_0 context partition_prefix)
      (openedPost C ⟨partition_prefix ++ "-metadata", ()⟩ w) w := by
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_singleton, Commonware.Std.Fmt.new_display_str, core.fmt.Arguments.new,
    Commonware.Std.Fmt.format_metadata, core.hint.must_use, minit_eq C, pure_bind, Future.await,
    M.onDrop_pure_bind, wp_onDrop, wp_bind]
  refine wp_mono (C.init_spec context _ w ?ho) ?ok id ?crash id
  case ok =>
    intro r w' hr
    cases r with
    | Ok m =>
      show wp (pure (.Ok ⟨m⟩)) (openedPost C _ w) w'
      rw [wp_pure]
      exact hr
    | Err e =>
      show wp (pure (.Err (.Metadata e))) (openedPost C _ w) w'
      rw [wp_pure]
      exact hr
  case crash =>
    intro w' hcr
    exact hcr
  case ho => exact ho

/-! ## destroy -/

/--
What `Checkpoint::destroy` can leave. On Ok every crash state shows the empty store. On an
error or a crash every crash state shows old entries or the empty store.
-/
def destroyedPost (cp : Checkpoint E) (w : World) : Post (core.result.Result Unit JError) where
  ok r w' :=
    match r with
    | .Ok _ => CrashSafe (fun d => durableOf C cp d = noEntries) w'
    | .Err _ => OldOrNew (durableOf C cp) w w' noEntries
  crash w' := OldOrNew (durableOf C cp) w w' noEntries

/--
`Checkpoint::destroy` removes the store. No crash state of any world it can leave shows
entries other than old ones or none.
-/
theorem destroy_spec (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w) :
    wp (Checkpoint.destroy.closure_0 cp) (destroyedPost C cp w) w := by
  unfold Checkpoint.destroy.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, wp_onDrop, mdestroy_eq C, pure_bind,
    Future.await, wp_bind]
  refine wp_mono (C.destroy_spec cp.metadata w hlive) ?_ id ?_ id
  · intro r w' hr
    cases r with
    | Ok u =>
      show wp (pure (.Ok ())) (destroyedPost C cp w) w'
      rw [wp_pure]
      exact hr
    | Err e =>
      show wp (pure (.Err (.Metadata e))) (destroyedPost C cp w) w'
      rw [wp_pure]
      exact hr
  · intro w' hcr
    exact hcr

end programs

end Commonware.Proofs.Checkpoint
