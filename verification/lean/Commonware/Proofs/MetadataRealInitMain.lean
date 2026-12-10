import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealInitPick

/-!
# `init` of the real metadata store

```text
 world        w ---open left---> w1 ---open right---> w2 ---loads---> w4 ---reset---> w5
 crash        every crash state shows the bytes        the same crash   old entries, under
 states       of a crash state of w, under every name  states as w2     the reset proviso

 Ok           the handle is live, every crash state shows its staged entries, and one
              crash state of w shows them: the one with the cuts the opens made
 Err, crash   every crash state shows what a crash state of w shows, or a stopped reset:
              a verifying proper prefix of the copy that failed validation (OldOrStop)
```

`init_safe` is the theorem, with no proviso. `init_harmless` and `init_real` are its forms
under the reset provisos `ResetHarmless` and `ResetSafe`, which are false after a cut
shrinking commit (`not_resetHarmless`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded Metadata)

/-- `Inner::init` meets `innerPost` on every openable world next to valid handles `hs` of other
owners, and keeps in every world it passes through every fact `V` about worlds that its steps
keep (`InitSteps`). -/
theorem inner_init_v {V : World → Prop} (ctx : Storage) (cfg : Config Unit) (w : World)
    {hs : List Buf.Handle} (ho : Openable cfg.partition w) (hI : InitSteps V cfg.partition w)
    (hs0 : V w) (hb : Buf.Bufs w hs) :
    wpv V (Inner.init.closure_0 (K := U64) (V := V64) ctx cfg)
      (innerPost cfg.partition hs w) w := by
  have hr : Ready w := ⟨ho.idle, ho.fresh, ho.wf⟩
  have hF0 : InitBufs hs w [] w := InitBufs.start hb
  unfold Inner.init.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrops_pure_bind, wpv_onDrops,
    wpv_withDrops, M.onDrop_pure_bind, wpv_onDrop, wpv_withDrop, pure_bind,
    deref_string, blob_names, index_name0, index_name1,
    storage_open, show Usize.lt 0 2 = true from rfl, show Usize.lt 1 2 = true from rfl,
    massert_true, wpv_bind, core.mem.drop_glue_if, Bool.false_eq_true, ite_false,
    ite_true, drop_glue_config, drop_glue_context, drop_glue_blob, drop_glue_loaded, drop_glue_map,
    drop_glue_codec_config]
  refine wpv_open_copy hr ctx cfg.partition 0
    (hI.open_ ctx 0 w (by decide) hr (Old.refl _ _) hs0) _ ?_ ?_ ?_
  · intro w' hO
    exact OldOrStop.of_old (Old.durable hO)
  · intro e w1 hr1 hO _ hc1 hv1
    simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, from_runtime]
    exact exit0_v hr1 (OldOrStop.of_old (Old.durable hO)) hv1 (hF0.cells hc1) _
  · intro b0 bytes0 w1 hr1 hO1 _ hc1 hv1 hH0 keep0
    have hF1 := hF0.cells hc1
    simp only [Post.bindV_ok, wpv_withDrops, core.ops.try_trait.Try.branch, pure_bind, wpv_bind]
    refine wpv_open_copy hr1 ctx cfg.partition 1
      (hI.open_ ctx 1 w1 (by decide) hr1 hO1 hv1) _ ?_ ?_ ?_
    · intro w' hO
      exact OldOrStop.of_old (Old.durable (Old.trans hO1 hO))
    · intro e w2 hr2 hO hK2 hc2 hv2
      simp only [Post.bindV_ok, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, from_runtime]
      exact exit_close_v hr2 (OldOrStop.of_old (Old.durable (Old.trans hO1 hO)))
        (hI.close b0 w2 hr2 (hK2.own hH0.own) hv2) (hF1.cells hc2) _
        (fun w' hr' E _ hv' hF' => exit0_v hr' E hv' hF' _)
    · intro b1 bytes1 w2 hr2 hO2 _ hc2 hv2 hH1 keep1
      have hF2 := hF1.cells hc2
      have hH0' := keep1 0 b0 bytes0 (by decide) hH0
      have hO : Old bytesAt w w2 := Old.trans hO1 hO2
      have hE2 : OldOrStop cfg.partition w w2 := OldOrStop.of_old (Old.durable hO)
      obtain ⟨d0, hd0, hb0, hb1⟩ : ∃ d0, crashStates w d0 ∧
          copyBytes d0 cfg.partition 0 = bytes0 ∧ copyBytes d0 cfg.partition 1 = bytes1 := by
        obtain ⟨d2, hd2⟩ := crashed_exists w2.disk
        obtain ⟨d0, hd0, he⟩ := hO d2 ((crashStates_idle hr2.idle _).mpr hd2)
        refine ⟨d0, hd0, ?_, ?_⟩
        · rw [copyBytes_eq_bytesAt, ← he]; exact hH0'.crashed hd2
        · rw [copyBytes_eq_bytesAt, ← he]; exact hH1.crashed hd2
      have hfit0 : bytes0.size < 2 ^ 64 := hb0 ▸ ho.fits d0 hd0 0 (by decide)
      have hfit1 : bytes1.size < 2 ^ 64 := hb1 ▸ ho.fits d0 hd0 1 (by decide)
      have hroom0 : (copyOf bytes0).1.toNat + 1 < 2 ^ 64 := hb0 ▸ ho.room d0 hd0 0 (by decide)
      have hroom1 : (copyOf bytes1).1.toNat + 1 < 2 ^ 64 := hb1 ▸ ho.room d0 hd0 1 (by decide)
      have hwit : ∃ d0, crashStates w d0 ∧ copyBytes d0 cfg.partition 0 = bytes0 ∧
          copyBytes d0 cfg.partition 1 = bytes1 := ⟨d0, hd0, hb0, hb1⟩
      simp only [Post.bindV_ok, wpv_withDrops, pure_bind, wpv_bind,
        Inner.load]
      refine wpv_mono_v (load_spec_v hI hr2 hv2 hH0' hF2.1 hF2.2.1.1 _ (u64_toNat hfit0) 0) ?_
        False.elim ?_ False.elim
      · rintro r w3 ⟨hr3, hc3, hK3, hb3, hco3, hfo3, hres⟩ hv3
        have hE3 : OldOrStop cfg.partition w w3 := hE2.calm hc3
        have hF3 := hF2.step hb3 hco3 hfo3
        cases r with
        | Err e =>
          simp only [Post.bindV_ok, pure_bind, residual_keep]
          exact exit_close_v hr3 hE3 (hI.close b1 w3 hr3 (hK3.own hH1.own) hv3) hF3 _
            (fun w' hr' E _ hv' hF' => exit0_v hr' E hv' hF' _)
        | Ok ld0 =>
          obtain ⟨hd3, hl0⟩ := hres
          rw [← hd3] at hH0' hH1
          simp only [Post.bindV_ok, wpv_withDrops, pure_bind, wpv_bind]
          refine wpv_mono_v (load_spec_v hI hr3 hv3 hH1 hF3.1 hF3.2.1.1 _ (u64_toNat hfit1) 1) ?_
            False.elim ?_ False.elim
          · rintro r w4 ⟨hr4, hc4, hK4, hb4, hco4, hfo4, hres⟩ hv4
            have hE4 : OldOrStop cfg.partition w w4 := hE3.calm hc4
            have hB4 : Old bytesAt w w4 := Old.trans hO (hc3.trans hc4).old
            have hown0 : OwnIdx cfg.partition w4.disk b0.id := hK4.own hH0'.own
            have hF4 := hF3.step hb4 hco4 hfo4
            cases r with
            | Err e =>
              simp only [Post.bindV_ok, pure_bind, residual_keep]
              cases ld0 with
              | Valid m0 wr0 =>
                obtain ⟨-, -, -, -, hb, -⟩ := hl0
                exact exit_wrap_v hI hr4 hE4 (hI.close wr0.blob w4 hr4 (hb ▸ hown0) hv4) hF4 _
                  (fun w' hr' E _ hv' hF' => exit0_v hr' E hv' hF' _)
              | Invalid b0' =>
                obtain ⟨-, rfl⟩ := hl0
                exact exit_close_v hr4 hE4 (hI.close b0' w4 hr4 hown0 hv4) hF4 _
                  (fun w' hr' E _ hv' hF' => exit0_v hr' E hv' hF' _)
            | Ok ld1 =>
              obtain ⟨hd4, hl1⟩ := hres
              rw [← hd4] at hH0' hH1
              cases ld0 with
              | Invalid b0' =>
                obtain ⟨himg0, rfl⟩ := hl0
                cases ld1 with
                | Invalid b1' =>
                  obtain ⟨-, rfl⟩ := hl1
                  simp only [Post.bindV_ok, pure_bind, core.convert.Into.into,
                    core.convert.From.from]
                  exact exit_close_v hr4 hE4 (hI.close b1' w4 hr4 hH1.own hv4) hF4 _
                    (fun w' hr' E hK' hv' hF' => exit_close_v hr' E
                      (hI.close b0' w' hr' (hK'.own hH0'.own) hv') hF' _
                      (fun w'' hr'' E' _ hv'' hF'' => exit0_v hr'' E' hv'' hF'' _))
                | Valid m1 wr1 =>
                  simp only [Post.bindV_ok, wpv_withDrops, pure_bind, Inner.normalize, wpv_bind]
                  refine wpv_mono_v (normalize_invalid_v hI hr4 hB4 hv4 hF4.1 hF4.2.1.1 hH0' hH1
                    (by decide) (by decide) (by decide) himg0) ?_ False.elim ?_ False.elim
                  · rintro r w5 ⟨hr5, hO5, hK5, hb5, hco5, hfo5, hres⟩ hv5
                    have hE5 : OldOrStop cfg.partition w w5 := OldOrStop.of_bytes hB4 hO5
                    have hF5 := hF4.step hb5 hco5 hfo5
                    cases r with
                    | Err e =>
                      simp only [Post.bindV_ok, pure_bind, residual_keep]
                      obtain ⟨-, -, -, -, hb, -⟩ := hl1
                      exact exit_wrap_v hI hr5 hE5
                        (hI.close wr1.blob w5 hr5 (hb ▸ hK5.own hH1.own) hv5) hF5 _
                        (fun w' hr' E _ hv' hF' => exit0_v hr' E hv' hF' _)
                    | Ok mw =>
                      obtain ⟨m, wr⟩ := mw
                      obtain ⟨hm, hwb, hwv, hwm, hview, hH0'', hH1''⟩ := hres
                      have hv1' : Buf.view w5 (.mut wr1.data) = some bytes1 :=
                        (hF4.view hco5 (List.mem_cons_self ..)).trans hl1.view
                      simp only [Post.bindV_ok, wpv_withDrops_bind, Future.await, pure_bind,
                        normalize_valid, M.onDrop_bind, wpv_onDrop, M.onDrops_bind, wpv_onDrops]
                      exact wpv_finishCode ctx hr5 hv5 (Final.of_reset hH0'' himg0 hm hwb hwv hwm)
                        (Final.of_valid hH1'' hl1) hroom0 hroom1 hwit
                        (fun h => hl1.not_invalid h.2) hF5 hview hv1'
                  · intro w' hO'
                    exact OldOrStop.of_bytes hB4 hO'
              | Valid m0 wr0 =>
                cases ld1 with
                | Invalid b1' =>
                  obtain ⟨himg1, rfl⟩ := hl1
                  simp only [Post.bindV_ok, wpv_withDrops_bind, Future.await, pure_bind,
                    Inner.normalize, normalize_valid, M.onDrop_bind, wpv_onDrop, M.onDrops_bind,
                    wpv_onDrops]
                  rw [wpv_bind]
                  refine wpv_mono_v (normalize_invalid_v hI hr4 hB4 hv4 hF4.1 hF4.2.1.1 hH1 hH0'
                    (by decide) (by decide) (by decide) himg1) ?_ False.elim ?_ False.elim
                  · rintro r w5 ⟨hr5, hO5, hK5, hb5, hco5, hfo5, hres⟩ hv5
                    have hE5 : OldOrStop cfg.partition w w5 := OldOrStop.of_bytes hB4 hO5
                    have hF5 := hF4.step hb5 hco5 hfo5
                    cases r with
                    | Err e =>
                      simp only [Post.bindV_ok, pure_bind, residual_keep]
                      obtain ⟨-, -, -, -, hb, -⟩ := hl0
                      exact exit_wrap_v hI hr5 hE5
                        (hI.close wr0.blob w5 hr5 (hb ▸ hK5.own hH0'.own) hv5) hF5 _
                        (fun w' hr' E _ hv' hF' => exit0_v hr' E hv' hF' _)
                    | Ok mw =>
                      obtain ⟨m, wr⟩ := mw
                      obtain ⟨hm, hwb, hwv, hwm, hview, hH1'', hH0''⟩ := hres
                      have hv0' : Buf.view w5 (.mut wr0.data) = some bytes0 :=
                        (hF4.view hco5 (List.mem_cons_self ..)).trans
                          ((hF3.view hco4 (List.mem_cons_self ..)).trans hl0.view)
                      simp only [Post.bindV_ok, pure_bind]
                      exact wpv_finishCode ctx hr5 hv5 (Final.of_valid hH0'' hl0)
                        (Final.of_reset hH1'' himg1 hm hwb hwv hwm) hroom0 hroom1 hwit
                        (fun h => hl0.not_invalid h.1) (hF5.perm (List.Perm.swap _ _ _)) hv0' hview
                  · intro w' hO'
                    exact OldOrStop.of_bytes hB4 hO'
                | Valid m1 wr1 =>
                  have hv0' : Buf.view w4 (.mut wr0.data) = some bytes0 :=
                    (hF3.view hco4 (List.mem_cons_self ..)).trans hl0.view
                  simp only [Post.bindV_ok, wpv_withDrops_bind, Future.await, pure_bind,
                    Inner.normalize, normalize_valid, M.onDrop_bind, wpv_onDrop, M.onDrops_bind,
                    wpv_onDrops]
                  exact wpv_finishCode ctx hr4 hv4 (Final.of_valid hH0' hl0)
                    (Final.of_valid hH1 hl1) hroom0 hroom1 hwit
                    (fun h => hl0.not_invalid h.1) (hF4.perm (List.Perm.swap _ _ _)) hv0' hl1.view
          · intro w' hc
            exact hE3.calm hc.1
      · intro w' hc
        exact hE2.calm hc.1

/-- `Inner::init` meets `innerPost` on every openable world. -/
theorem inner_init (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) :
    wp (Inner.init.closure_0 (K := U64) (V := V64) ctx cfg) (innerPost cfg.partition [] w) w :=
  (inner_init_v ctx cfg w ho (InitSteps.true _ w) trivial (Buf.bufs_nil w)).wp

/-- What `init` can leave, with no proviso. On Ok the handle is live, stages what one crash
state of the world before showed, every crash state shows that, and its next version is one
above the version of a copy of that crash state. The buffer of each copy shows the bytes of
that copy in that crash state, or none when it failed validation. On Err nothing is pending.
On Err and at every crash each crash state shows what a crash state before showed, or a
stopped reset of a copy that failed validation (`OldOrStop`). -/
def initPostSafe (cfg : Config Unit) (w : World) :
    Post (core.result.Result Store MError) where
  ok r w' :=
    match r with
    | .Ok s =>
      LiveIdle s w' ∧ s._0.partition = cfg.partition ∧
        CrashSafe (fun d => durableOf cfg.partition d = stagedOf s._0) w' ∧
        ∃ d, crashStates w d ∧ stagedOf s._0 = durableOf cfg.partition d ∧ (∃ i, i < 2 ∧
          s._0.state.next_version.toNat = (copyOf (copyBytes d cfg.partition i)).1.toNat + 1) ∧
          reopenOf (copyBytes d cfg.partition 0) (copyBytes d cfg.partition 1) =
            .ok s._0.map.entries ∧
          ∀ i, i < 2 → copiesOf w' s._0 i = copyBytes d cfg.partition i ∨
            (image (copyBytes d cfg.partition i) = .invalid ∧ copiesOf w' s._0 i = #[])
    | .Err _ => w'.pending = [] ∧ OldOrStop cfg.partition w w'
  crash w' := OldOrStop cfg.partition w w'

/-- `init_safe` for every fact `V` about worlds that the requests of `init` keep
(`InitSteps`): `V` holds in every world the run of `Metadata::init` passes through. -/
theorem init_v {V : World → Prop} (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) (hI : InitSteps V cfg.partition w) (hs0 : V w) :
    wpv V (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostSafe cfg w) w := by
  unfold Metadata.init.closure_0
  simp only [wpv_onDrops, M.onDrops_pure_bind, M.onDrop_pure_bind,
    wpv_onDrop, Inner.init,
    pure_bind, wpv_bind]
  refine wpv_mono_v (inner_init_v ctx cfg w ho hI hs0 (Buf.bufs_nil w)) ?_ False.elim
    (fun _ h => h) False.elim
  intro r w' h hv
  cases r with
  | Ok s =>
    simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
      alloc.boxed.Box_Global.new, wpv_pure]
    exact ⟨h.2.2.2, hv⟩
  | Err e =>
    simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind, residual_keep, wpv_pure]
    exact ⟨h.2.2.2, hv⟩

/--
`init` returns a live handle on the durable entries, or fails or dies leaving every crash
state as before up to a stopped reset.

Premises: `Openable`: nothing pending, a well formed disk, each copy shorter than 2^64 bytes,
no copy of version `u64::MAX`.

* Ok `s`: `s` is live and idle, stages the durable entries of one crash state of the world
  before, every crash state of the final world shows them, and the next version is one above
  the version of a copy of that crash state. The decoder `reopenOf` of the two copies of that
  crash state returns exactly the entries of `s`. The buffer of each copy shows the bytes of
  that copy in that crash state, or none when it failed validation.
* Err: nothing is pending, and every crash state shows the durable entries of a crash state
  before, or is a stopped reset: one copy is a nonempty proper prefix that verifies of a copy
  that failed validation, the other copy unchanged (`ResetStop`).
* panic: none.
* crash: every crash state as for Err.
* divergence: none.

A stopped reset changes what a reopen loads after a cut shrinking commit
(`shrink_reset_moves`).
-/
theorem init_safe (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) :
    wp (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostSafe cfg w) w :=
  (init_v ctx cfg w ho (InitSteps.true _ w) trivial).wp

/--
`init_safe` in every visited world. `Metadata::init` returns a live handle on the durable
entries, or fails or dies, and in every crash state of every world it passes through the
store shows what a crash state before showed, up to a stopped reset.

Premises: `Openable`: nothing pending, a well formed disk, each copy shorter than 2^64
bytes, no copy of version `u64::MAX`.

* Ok `s`: as `init_safe`.
* Err: as `init_safe`.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  shows the durable entries of a crash state before, or is a stopped reset: one copy is a
  nonempty proper prefix that verifies of a copy that failed validation, the other copy
  unchanged (`stopI`, `ResetStop`).
* divergence: none.
-/
theorem init_safe_v (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) :
    wpv (SafeAt (stopI cfg.partition w)) (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg)
      (initPostSafe cfg w) w :=
  init_v ctx cfg w ho (InitSteps.stop _ w)
    (safeAt_stop ⟨ho.idle, ho.fresh, ho.wf⟩ (OldOrStop.of_old fun d hd => ⟨d, hd, rfl⟩))

/-- `initPostSafe` with the error and crash clauses guarded by the reset proviso
`ResetHarmless` instead of the stopped reset. The proviso is false after a cut shrinking
commit (`not_resetHarmless`), where these clauses say nothing. -/
def initPostHarmless (cfg : Config Unit) (w : World) :
    Post (core.result.Result Store MError) where
  ok r w' :=
    match r with
    | .Ok s =>
      LiveIdle s w' ∧ s._0.partition = cfg.partition ∧
        CrashSafe (fun d => durableOf cfg.partition d = stagedOf s._0) w' ∧
        ∃ d, crashStates w d ∧ stagedOf s._0 = durableOf cfg.partition d ∧ ∃ i, i < 2 ∧
          s._0.state.next_version.toNat = (copyOf (copyBytes d cfg.partition i)).1.toNat + 1
    | .Err _ =>
      w'.pending = [] ∧ (ResetHarmless cfg.partition w → Old (durableOf cfg.partition) w w')
  crash w' := ResetHarmless cfg.partition w → Old (durableOf cfg.partition) w w'

/--
`init_safe` with the error and crash clauses guarded by `ResetHarmless`. OldOrStop for
`realContract` and the fixed journal proofs. The guard is false after a cut shrinking commit
(`not_resetHarmless`).
-/
theorem init_harmless (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) :
    wp (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostHarmless cfg w) w := by
  refine wp_mono (init_safe ctx cfg w ho) ?_ False.elim (fun _ h hs => h.old_of_harmless hs)
    False.elim
  intro r w' h
  cases r with
  | Ok s =>
    obtain ⟨hl, hp, hc, d, hd, he, hi, -⟩ := h
    exact ⟨hl, hp, hc, d, hd, he, hi⟩
  | Err e => exact ⟨h.1, fun hs => h.2.old_of_harmless hs⟩

/--
`init` meets `initPostReal` on every openable world: `init_harmless` under the reset
proviso of the contract, which implies the weaker one.
-/
theorem init_real (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) :
    wp (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostReal cfg w) w := by
  refine wp_mono (init_harmless ctx cfg w ho) ?_ False.elim
    (fun _ h hs => h hs.harmless) False.elim
  intro r w' h
  cases r with
  | Ok s =>
    obtain ⟨hl, hp, hc, d, hd, he, _⟩ := h
    exact ⟨hl, hp, hc, d, hd, he⟩
  | Err e => exact fun hs => h.2 hs.harmless

/--
The buffer frame of `init`: next to valid handles `hs` of other owners, the buffers of the
copies of the handle it returns are valid with them, and it leaves them alone.

Premises: `Openable` as for `init_safe`, and `hs` valid in the world before.

* Ok `s`: the buffers of the copies of `s` and `hs` are valid together, the cells `hs`
  reach keep their values but for shared reference counts (`Spared`), `hs` show the same
  bytes, no cell of the world before changed, and the buffers of `s` reach only new cells.
* Err: the same for `hs` alone.
* panic, crash, divergence: not stated here (`init_safe` states them).
-/
theorem init_bufs (ctx : Storage) (cfg : Config Unit) (w : World) {hs : List Buf.Handle}
    (ho : Openable cfg.partition w) (hb : Buf.Bufs w hs) :
    wp (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg)
      (bufsPost hs w [] (resOwn fun s => bufsOf s._0)) w := by
  unfold Metadata.init.closure_0
  simp only [wp_onDrops, M.onDrops_pure_bind, M.onDrop_pure_bind, wp_onDrop,
    Inner.init,
    pure_bind, wp_bind]
  refine wp_mono (inner_init_v ctx cfg w ho (InitSteps.true _ w) trivial hb).wp ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨hB, hco, hfo, -⟩
  have hk : Buf.Keeps (Buf.foot w hs) w w' :=
    ⟨hco.1, fun i hi => hco.2 i (Buf.foot_lt hb i hi) List.not_mem_nil⟩
  have hco' : Buf.CellsOut (Buf.foot w []) w w' := by rw [Buf.foot_nil]; exact hco
  have hfo' : ∀ out, Buf.FootFrom [] w w' out → Buf.FootFrom (Buf.foot w []) w w' out := by
    intro out h; rw [Buf.foot_nil]; exact h
  cases r with
  | Ok s =>
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      alloc.boxed.Box_Global.new, wp_pure]
    exact ⟨hB, Buf.spared_of_keeps hk, (Buf.frame hb hk).2, hco', hfo' _ hfo⟩
  | Err e =>
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, residual_keep, wp_pure]
    exact ⟨hB, Buf.spared_of_keeps hk, (Buf.frame hb hk).2, hco', hfo' _ hfo⟩

/-- Calling `init` runs nothing: it returns the future that `init_real` is about. -/
theorem init_call (ctx : Storage) (cfg : Config Unit) :
    Metadata.init (K := U64) (V := V64) ctx cfg =
      pure (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) := rfl

end Commonware.Proofs.Metadata.Real
