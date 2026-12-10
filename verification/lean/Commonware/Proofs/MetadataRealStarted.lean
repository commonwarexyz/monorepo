import Commonware.Proofs.MetadataRealDone

/-!
# `start_sync` at the generated store: the started commit and its handle

```text
 start_sync s      await a kept completion, then write_next_version with pipelined = true
   Ok (s', h)      RealStarted a s' h: the sync of a.map is in flight with the handle of its
                   ticket (busy), or it failed (failed), or nothing was written and h is
                   Handle::ready (ready)
 await h           busy: the wait of the ticket. Ok: the store keeps a completion whose reply
                   is Ok (RealRepD of the view after a sync). Err: failed. ready: Ok at once
```

The handle that `start_sync` returns awaits the ticket of the sync whose completion the
store keeps (storage.rs:585-593), so awaiting it is the wait of that ticket
(`completion_fut`). It issues nothing: the crash states of every world it reaches are crash
states of the world before (`noIssue_syncHandle_fut`).
-/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

variable {a : View U64 V64 Unit} {s : Store} {w : World}

/-- The store `s` and the handle `h` that `start_sync` returned on a handle of view `a`, in
world `w`. The store stages `a.map` in the partition of `a`, has room for the commits after
this one, and every crash state is one of the commit. Then one of three: the sync is in flight
with the commit of the staged entries at the cursor (busy), or it failed (failed), or nothing
was written and the store stands for the view after a sync (ready). -/
def RealStarted (a : View U64 V64 Unit) (s : Store) (h : SyncHandle) (w : World) : Prop :=
  stagedOf s._0 = a.map ∧ s._0.partition = a.cfg.partition ∧ a.room ≤ (absOf s).headroom + 1 ∧
    SafeAt (CommitCrash opensC durableAt cutC a (TornAfter RealRepD tornAt a)
      (TornAfter RealRepD tornCutAt a)) w ∧
    ((∃ t f, BusyAt s w t f ∧ h = syncHandle t ∧ inflightOf s w = some a.map) ∨
      (∃ t f e, FailedAt s w t f e ∧ h = syncHandle t) ∨
      (RealRep (a.step .sync) s w ∧ h = readyHandle))

/-- A world one oracle answer later has the crash states of `w`. -/
theorem safeAt_skip {P : Disk → Prop} (h : SafeAt P w) (n : Nat) : SafeAt P (w.skip n) :=
  ⟨Tame.congr (w := w) rfl rfl h.1, fun d hd => h.2 d ((crashStates_congr rfl rfl d).mp hd)⟩

/-- Two kept completions of the same future come from the same handle. -/
theorem syncHandle_eq_of_completion {t t' : Nat} (h : completionOf t = completionOf t') :
    syncHandle t = syncHandle t' := by
  unfold completionOf at h
  injection h with h1
  simp only [syncHandle] at h1 ⊢
  rw [h1]

/-- The exception of the commit of an idle handle is an exception of every handle of its view. -/
theorem commitCrash_after {x : Store} {v v' : World} (hx : RealRepD a x v)
    (h : SafeAt (CommitCrash opensC durableAt cutC a (tornAt x v) (tornCutAt x v)) v') :
    SafeAt (CommitCrash opensC durableAt cutC a (TornAfter RealRepD tornAt a)
      (TornAfter RealRepD tornCutAt a)) v' :=
  ⟨h.1, fun d hd => ⟨((h.2 d hd).1).imp_right (Or.imp_right fun ht => ⟨x, v, hx, ht⟩),
    fun d' hd' => ((h.2 d hd).2 d' hd').imp_right (Or.imp_right fun ht => ⟨x, v, hx, ht⟩)⟩⟩

/-- The facts of the visited worlds of a commit from an idle handle, in the words of the
interface: every crash state reopens to the synced or the staged entries, or holds the torn
image, and every cut of it reopens to them or holds a prefix of the torn image. -/
theorem commitCrash_of_facts (h : RealRep a s w) {v : World}
    (hv : SafeAt (fun d => (safeI s w d ∧ opensRI w s d) ∧ CutSafe s w d) v) :
    SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)) v := by
  obtain ⟨hi, hm, hp, -, -, hc⟩ := h
  have hpart : (absOf s).home.partition = a.cfg.partition := by simp [absOf, hp]
  have hsyn : curEntries w s._0 = a.synced := by
    obtain ⟨d0, hd0⟩ := hi.crashState
    have h2 := (hc d0 hd0).2
    rw [← h2]
    show curEntries w s._0 = durableOf a.cfg.partition d0
    rw [← hp, hi.durable hd0]
    rfl
  obtain ⟨htv, hcv⟩ := hv
  refine ⟨htv, fun d hd => ⟨?_, fun d' hd' => ?_⟩⟩
  · obtain ⟨⟨hsafe, hor⟩, -⟩ := hcv d hd
    rcases hor with hod | hcol
    · have hdur := durableAt_part hpart d
      have hod' : opensC a.cfg d := by
        show Opens a.cfg.partition d
        rw [← hp]
        exact hod
      rcases hsafe with ⟨d0, hd0, he⟩ | he | ht'
      · refine .inl ⟨hod', ?_⟩
        rw [← hdur, he, durableAt_part hpart d0]
        exact (hc d0 hd0).2
      · refine .inr (.inl ⟨hod', ?_⟩)
        rw [← hdur, he]
        exact hm
      · exact .inr (.inr ht')
    · exact .inr (.inr ((tornAt_iff s w d).mpr hcol))
  · rcases (hcv d hd).2 d' (by rw [hp]; exact hd') with ⟨ho, he⟩ | ⟨ho, he⟩ | ht'
    · refine .inl ⟨by show Opens a.cfg.partition d'; rw [← hp]; exact ho, ?_⟩
      show durableOf a.cfg.partition d' = a.synced
      rw [← hp, he, hsyn]
    · refine .inr (.inl ⟨by show Opens a.cfg.partition d'; rw [← hp]; exact ho, ?_⟩)
      show durableOf a.cfg.partition d' = a.map
      rw [← hp, he, hm]
    · exact .inr (.inr ht')

/-- `start_sync` from an idle handle of view `a` whose entries fit one page, with room. -/
theorem start_clauseI
    (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)))
      (Metadata.start_sync.closure_0 s)
      (startPost opensC durableAt RealStarted cutC a (tornAt s w) (tornCutAt s w)) w := by
  have ha := h
  obtain ⟨hi, hm, hp, hroom, ht, hc⟩ := h
  have hsmall : Small s._0 := small_of_fits hi.valid (hm ▸ hf)
  have hh : 0 < (absOf s).headroom := by omega
  have hA1 : (Metadata.start_sync.closure_0 s).Always (SafeAt (safeI s w)) w :=
    (start_sync_safe_v (.inl hi) hh hsmall ht).2
  have hA2 : (Metadata.start_sync.closure_0 s).Always (SafeAt (opensRI w s)) w :=
    start_idle_always s w hi hh hsmall ht fun _ _ hcr _ hd => crashOf_opens_or hi hcr hh hsmall hd
  have hA3 : (Metadata.start_sync.closure_0 s).Always (SafeAt (CutSafe s w)) w :=
    start_idle_always s w hi hh hsmall ht fun _ _ hcr _ hd _ hd' =>
      crashOf_cut_or hi hcr hh hsmall hd hd'
  have hA : (Metadata.start_sync.closure_0 s).Always
      (SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w))) w :=
    ((hA1.and hA2).and hA3).mono fun _ h =>
      commitCrash_of_facts ha ⟨h.1.1.1, fun d hd => ⟨⟨h.1.1.2 d hd, h.1.2.2 d hd⟩, h.2.2 d hd⟩⟩
  have hw := wpv_withV ⟨start_real_handle writeRule s w (.inl hi) hh hsmall, hA⟩
  refine wpv_mono hw ?_ id (fun _ h => h.2) id (fun _ h => h)
  rintro r w' ⟨hr', hv⟩
  cases r with
  | Err e => exact ⟨hv, hr'.1.2⟩
  | Ok x =>
    obtain ⟨⟨hl', hmap, hpart, hhead, hin⟩, hsh⟩ := hr'
    have hst : stagedOf x.1._0 = a.map := by
      show (fun k => Std.Collections.lookup k x.1._0.map.entries) = a.map
      rw [hmap]
      exact hm
    refine ⟨hst, hpart.trans hp, by omega, commitCrash_after (.inl ha) hv, ?_⟩
    rcases hsh x rfl with ⟨hq, hx2⟩ | ⟨t, hq, hx2⟩
    · have hli := hl'.idle_of_none hq
      rcases hin with ⟨hin, -⟩ | ⟨-, hcs⟩
      · simp [inflightOf, hq] at hin
      refine .inr (.inr ⟨⟨hli, hst, hpart.trans hp, ?_, hv.1, fun d hd => ⟨?_, ?_⟩⟩, hx2⟩)
      · show a.room - 1 ≤ (absOf x.1).headroom
        omega
      · show Opens a.cfg.partition d
        rw [← hp, ← hpart]
        exact hli.opens d hd
      · show durableOf a.cfg.partition d = a.map
        rw [← hp, ← hm]
        exact hcs d hd
    · rcases hl' with hi' | ⟨t', f, hb⟩ | ⟨t', f, e, hx⟩
      · rw [hi'.quiet] at hq
        cases hq
      · have he : syncHandle t' = syncHandle t := syncHandle_eq_of_completion
          (Option.some.inj (hb.started.stored.symm.trans hq))
        rcases hin with ⟨hin, -⟩ | ⟨hin, -⟩
        · refine .inl ⟨t', f, hb, hx2.trans he.symm, ?_⟩
          rw [hin, hm]
        · simp [inflightOf, hq] at hin
      · have he : syncHandle t' = syncHandle t := syncHandle_eq_of_completion
          (Option.some.inj (hx.started.stored.symm.trans hq))
        exact .inr (.inl ⟨t', f, e, hx, hx2.trans he.symm⟩)

/-- `start_sync` on a handle of `RealRepD`: a done handle first awaits its completion. -/
theorem start_sync_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)))
      (call ((realOps Storage U64 V64 Unit).start_sync s))
      (startPost opensC durableAt RealStarted cutC a (tornAt s w) (tornCutAt s w)) w := by
  show wpv _ (Metadata.start_sync.closure_0 s) _ w
  rcases h with h | ⟨t, hd, h⟩
  · exact start_clauseI a s w h hf hr
  · have hk := start_clauseI a (quietS s) (w.skip 1) (h.skip 1) hf hr
    rw [tornAt_quiet_skip, tornCutAt_quiet_skip] at hk
    have hw : wpv (SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)))
        (startSyncSome s (completionOf t))
        (startPost opensC durableAt RealStarted cutC a (tornAt s w) (tornCutAt s w)) w :=
      wpv_await_done hd.idle hd.reply _ (commitCrash_of_rep h _ _)
        (commitCrash_of_rep (h.skip 1) _ _) (commitCrash_of_rep (h.skip 1) _ _) hk
    exact ⟨by rw [start_sync_some hd.stored]; exact hw.1,
      (always_start_sync_some hd.stored).mpr hw.2⟩

/-- Every crash state of a started commit is one of the commit. -/
theorem started_safe_clause (a : View U64 V64 Unit) (s : Store) (h : SyncHandle) (w : World)
    (hs : RealStarted a s h w) :
    SafeAt (CommitCrash opensC durableAt cutC a (TornAfter RealRepD tornAt a)
      (TornAfter RealRepD tornCutAt a)) w :=
  hs.2.2.2.1

/-- What the await of the completion of a busy store leaves, before the facts of the visited
worlds are added. -/
abbrev awaitedRaw (s : Store) (w : World) (t : Nat) : Post (RRes Unit) where
  ok r w' := match r with
    | .Ok _ => DoneAt s w' t ∧ LiveIdle (quietS s) w' ∧ curEntries w' s._0 = curEntries w s._0
    | .Err _ => ∃ f e, FailedAt s w' t f e
  panic := False
  crash _ := True
  div := False

/-- The await of the completion of a busy store: the process dies with the sync in flight, or
the sync completes Ok and the store is done, or it fails and the store keeps the failure. -/
theorem await_busy_raw {t : Nat} {f : File} (hb : BusyAt s w t f) :
    wp (completionOf t).fut (awaitedRaw s w t) w := by
  have h := hb.wp_completion pure (awaitedRaw s w t)
  rw [bind_pure] at h
  rw [h]
  by_cases h1 : w.tape w.pos = 1
  · simp only [h1, ite_true]
  · simp only [h1, ite_false]
    by_cases h0 : w.tape w.pos = 0
    · simp only [h0, ite_true, wp_pure]
      refine ⟨⟨hb.started.stored, rfl, ?_⟩, hb.liveIdle h0, rfl⟩
      rw [afterWait_reply hb.unanswered, soleCompletion_sync_ok hb.started.mine.file
        hb.started.mine.held hb.started.mine.name h0]
    · simp only [h0, ite_false, wp_pure]
      exact ⟨f, _, hb.failed h0⟩

/-- Awaiting the handle of a started commit, at `RealStarted`. -/
theorem await_clauseD (a : View U64 V64 Unit) (s : Store) (h : SyncHandle) (w : World)
    (hs : RealStarted a s h w) :
    wp (commonware_runtime.utils.handle.Handle.await h)
      (awaitPost RealRepD opensC durableAt RealStarted cutC a s h (TornAfter RealRepD tornAt a)
        (TornAfter RealRepD tornCutAt a)) w := by
  obtain ⟨hm, hp, hroom, hsafe, hcase⟩ := hs
  rcases hcase with ⟨t, f, hb, rfl, hin⟩ | ⟨t, f, e, hx, rfl⟩ | ⟨hrep, rfl⟩
  · show wp (completionOf t).fut _ w
    have hV := (wpv_withV ((noIssue_syncHandle_fut t).wpv hsafe (await_busy_raw hb))).1
    refine wp_mono hV ?_ id (fun _ h => h.2) id
    rintro r w' ⟨hq, hv⟩
    cases r with
    | Ok u =>
      obtain ⟨hd, hli, hce⟩ := hq
      have hcur : curEntries w s._0 = a.map := by
        simp only [inflightOf, hb.started.stored, Option.isSome_some, ite_true,
          Option.some.injEq] at hin
        exact hin
      refine .inr ⟨t, hd, hli, hm, hp, ?_, hv.1, fun d hd' => ⟨?_, ?_⟩⟩
      · show a.room - 1 ≤ (absOf s).headroom
        omega
      · show Opens a.cfg.partition d
        rw [← hp]
        exact hli.opens d hd'
      · show durableOf a.cfg.partition d = a.map
        rw [← hp, ← hcur, ← hce]
        exact hli.durable hd'
    | Err e =>
      obtain ⟨f', e', hx⟩ := hq
      exact ⟨hm, hp, hroom, hv, .inr (.inl ⟨t, f', e', hx, rfl⟩)⟩
  · show wp (completionOf t).fut _ w
    have h1 := hx.wp_completion pure (awaitPost RealRepD opensC durableAt RealStarted cutC a s
      (syncHandle t) (TornAfter RealRepD tornAt a) (TornAfter RealRepD tornCutAt a))
    rw [bind_pure] at h1
    rw [h1]
    by_cases ht1 : w.tape w.pos = 1
    · simp only [ht1, ite_true]
      exact safeAt_skip hsafe 1
    · simp only [ht1, ite_false, wp_pure]
      exact ⟨hm, hp, hroom, safeAt_skip hsafe 1, .inr (.inl ⟨t, f, e, hx.skip, rfl⟩)⟩
  · exact commonware_runtime.utils.handle.Handle.wp_await_ready_of
      (fun n => .inl (hrep.skip n)) (fun n => safeAt_skip hsafe n)

/-! ## The next sync of a started commit -/

/-- What the await of the completion of a store whose sync failed leaves: never Ok. -/
abbrev failedRaw (s : Store) (t : Nat) : Post (RRes Unit) where
  ok r w' := match r with
    | .Ok _ => False
    | .Err _ => ∃ f e, FailedAt s w' t f e
  panic := False
  crash _ := True
  div := False

/-- The await of the completion of a store whose sync failed: the process dies, or the stored
error. -/
theorem await_failed_raw {t : Nat} {f : File} {e : Error} (hx : FailedAt s w t f e) :
    wp (completionOf t).fut (failedRaw s t) w := by
  have h := hx.wp_completion pure (failedRaw s t)
  rw [bind_pure] at h
  rw [h]
  by_cases h1 : w.tape w.pos = 1
  · simp only [h1, ite_true]
  · simp only [h1, ite_false, wp_pure]
    exact ⟨f, e, hx.skip⟩

/-- The crash states of the started commit are crash states of the started commit or of the
next one. -/
theorem started_then {v : World}
    (h : SafeAt (CommitCrash opensC durableAt cutC a (TornAfter RealRepD tornAt a)
      (TornAfter RealRepD tornCutAt a)) v) :
    SafeAt (CommitCrash opensC durableAt cutC a (TornThen RealRepD tornAt a)
      (TornThen RealRepD tornCutAt a)) v :=
  ⟨h.1, fun d hd => ⟨((h.2 d hd).1).imp_right (Or.imp_right Or.inl),
    fun d' hd' => ((h.2 d hd).2 d' hd').imp_right (Or.imp_right Or.inl)⟩⟩

/-- The crash states of a commit from a handle of the view after the started commit are crash
states of the next commit. -/
theorem next_commitCrash {x : Store} {v v' : World} (hx : RealRepD (a.step .sync) x v)
    (h : SafeAt (CommitCrash opensC durableAt cutC (a.step .sync) (tornAt x v) (tornCutAt x v))
      v') :
    SafeAt (CommitCrash opensC durableAt cutC a (TornThen RealRepD tornAt a)
      (TornThen RealRepD tornCutAt a)) v' := by
  refine ⟨h.1, fun d hd => ⟨?_, fun d' hd' => ?_⟩⟩
  · rcases (h.2 d hd).1 with h1 | h1 | h1
    · exact .inr (.inl h1)
    · exact .inr (.inl h1)
    · exact .inr (.inr (.inr ⟨x, v, hx, h1⟩))
  · rcases (h.2 d hd).2 d' hd' with h1 | h1 | h1
    · exact .inr (.inl h1)
    · exact .inr (.inl h1)
    · exact .inr (.inr (.inr ⟨x, v, hx, h1⟩))

/-- The handle of a ticket whose reply is stored Ok, with nothing pending, reports Ok. -/
theorem reportsOk_of_stored {t : Nat} {v : World} (hp : v.pending = [])
    (hr : v.reply? t = some (.unit (.Ok ()))) : ReportsOk (syncHandle t) v := by
  show wp (completionOf t).fut _ v
  rw [← bind_pure (completionOf t).fut]
  exact wp_await_done hp hr pure trivial (by rw [wp_pure])

/-- The ready handle reports Ok. -/
theorem reportsOk_ready (v : World) : ReportsOk readyHandle v :=
  commonware_runtime.utils.handle.Handle.wp_await_ready_of (fun _ => rfl) (fun _ => trivial)

/-- No computation changes the reply of a completed ticket: a `wp` fact keeps it at a return. -/
theorem wp_keep_reply {α : Type} {m : M α} {Q : Post α} {v : World} {t : Nat} {x : Reply}
    (hr : v.reply? t = some x) (h : wp m Q v) :
    wp m { Q with ok := fun r v' => Q.ok r v' ∧ v'.reply? t = some x } v := by
  unfold wp at h ⊢
  cases hres : m.result v with
  | ok r v' =>
    rw [hres] at h
    obtain ⟨n, hn⟩ := M.exists_run_eq_result (m := m) (w := v)
      (by rw [hres]; exact fun h => nomatch h)
    rw [hres] at hn
    exact ⟨h, M.run_reply_stable m n v v' r t x hr hn⟩
  | panic => rw [hres] at h; exact h
  | ub => rw [hres] at h; exact h
  | crash v' => rw [hres] at h; exact h
  | div => rw [hres] at h; exact h

/-- The idle store after the Ok completion of a busy store stands for the view after a sync. -/
theorem rep_after_done {t : Nat} {f : File} {w1 : World} (hb : BusyAt s w t f)
    (hm : stagedOf s._0 = a.map) (hp : s._0.partition = a.cfg.partition)
    (hroom : a.room ≤ (absOf s).headroom + 1) (hin : inflightOf s w = some a.map)
    (hli : LiveIdle (quietS s) w1) (hce : curEntries w1 s._0 = curEntries w s._0) (ht : Tame w1) :
    RealRep (a.step .sync) (quietS s) w1 := by
  have hcur : curEntries w s._0 = a.map := by
    simp only [inflightOf, hb.started.stored, Option.isSome_some, ite_true,
      Option.some.injEq] at hin
    exact hin
  refine ⟨hli, hm, hp, ?_, ht, fun d hd' => ⟨?_, ?_⟩⟩
  · show a.room - 1 ≤ (absOf s).headroom
    omega
  · show Opens a.cfg.partition d
    rw [← hp]
    exact hli.opens d hd'
  · show durableOf a.cfg.partition d = a.map
    rw [← hp, ← hcur, ← hce]
    exact hli.durable hd'

/-- The next commit from the done store, in the words of the post of a sync after a started
commit: its crash states, and an Ok that leaves the handle of the ticket reporting Ok. -/
theorem sync_next_done
    {t : Nat} {w1 : World} (hd : DoneAt s w1 t)
    (hrep : RealRep (a.step .sync) (quietS s) w1) (hf : Fits240 a.map) (hr : 1 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a (TornThen RealRepD tornAt a)
        (TornThen RealRepD tornCutAt a)))
      (Metadata.sync.closure_0 (quietS s))
      (syncStartedPost RealRepD opensC durableAt cutC a (syncHandle t) (TornThen RealRepD tornAt a)
        (TornThen RealRepD tornCutAt a)) w1 := by
  have hold := sync_clause (a.step .sync) (quietS s) w1 hrep hf (by simp only [View.step]; omega)
  have hkeep := wp_keep_reply hd.reply hold.1
  refine wpv_mono ⟨hkeep, hold.2⟩ ?_ id (fun v hv => next_commitCrash (.inl hrep) hv) id
    (fun v hv => next_commitCrash (.inl hrep) hv)
  intro r w' hq
  cases r with
  | Ok s' =>
    obtain ⟨hR, hreply⟩ := hq
    exact ⟨.inl hR, reportsOk_of_stored hR.1.idle hreply⟩
  | Err e => exact ⟨next_commitCrash (.inl hrep) hq.1.1, hq.1.2⟩

/-- The error path of a sync on a store whose started sync failed: the store is dropped and
nothing is written. -/
theorem sync_next_failed
    {t : Nat} {f : File} {e : Error} {w1 : World}
    (e' : commonware_runtime.Error)
    (hx : FailedAt s w1 t f e) (hv : SafeAt (CommitCrash opensC durableAt cutC a
      (TornThen RealRepD tornAt a) (TornThen RealRepD tornCutAt a)) w1) (h : SyncHandle) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a (TornThen RealRepD tornAt a)
        (TornThen RealRepD tornCutAt a)))
      (core.mem.drop_glue s >>= fun _ =>
        pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e')))
      (syncStartedPost RealRepD opensC durableAt cutC a h (TornThen RealRepD tornAt a)
        (TornThen RealRepD tornCutAt a)) w1 := by
  let Qr : Post (core.result.Result Store MError) :=
    { ok := fun r v' => r = .Err (.Runtime e') ∧ v'.pending = [], panic := False,
      crash := fun _ => True, div := False }
  have hraw : wp (core.mem.drop_glue s >>= fun _ =>
      pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e'))) Qr w1 := by
    rw [wp_bind]
    exact wp_drop_shrinks_idle (Shrinks.refl w1) ⟨t, f, e, hx⟩ _ fun v' _ =>
      ⟨fun hi => by simp only [Post.bind_ok, wp_pure]; exact ⟨rfl, hi⟩, trivial⟩
  have hl1 : Live s w1 := .inr (.inr ⟨t, f, e, hx⟩)
  have hw := wpv_withV ⟨hraw, drop_err_always s _ hl1.valid.two hl1.shows.bufs hv⟩
  refine wpv_mono hw ?_ (fun h => h.elim) (fun _ h => h.2) (fun h => h.elim) (fun _ h => h)
  rintro r v' ⟨⟨rfl, hi⟩, hV⟩
  exact ⟨hV, hi⟩

/-- `sync` on the store of a started commit. The store awaits the ticket of the started sync
first: the process dies with the crash states of the started commit, or the sync failed and the
store is dropped with nothing written, or it completed and the store commits again from the
view after it, and the handle of the ticket reports Ok. -/
theorem sync_started_clauseD
    (a : View U64 V64 Unit) (s : Store) (h : SyncHandle) (w : World)
    (hs : RealStarted a s h w) (hf : Fits240 a.map) (hr : 1 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a (TornThen RealRepD tornAt a)
        (TornThen RealRepD tornCutAt a)))
      (call ((realOps Storage U64 V64 Unit).sync s))
      (syncStartedPost RealRepD opensC durableAt cutC a h (TornThen RealRepD tornAt a)
        (TornThen RealRepD tornCutAt a)) w := by
  obtain ⟨hm, hp, hroom, hsafe, hcase⟩ := hs
  have hV0 := started_then hsafe
  show wpv _ (Metadata.sync.closure_0 s) _ w
  rcases hcase with hbusy | hfail | ⟨hrep, rfl⟩
  · obtain ⟨t, f, hb, rfl, hin⟩ := hbusy
    have hpend := hb.started.stored
    suffices hw : wpv _ (syncSome s (completionOf t)) _ w from
      ⟨by rw [sync_some hpend]; exact hw.1, (always_sync_some hpend).mpr hw.2⟩
    rw [wpv_bind]
    refine (noIssue_syncHandle_fut t).wpv hV0 ?_
    have hraw := (wpv_withV ((noIssue_syncHandle_fut t).wpv hV0 (await_busy_raw hb))).1
    refine wp_mono hraw ?_ (fun h => h.elim) (fun _ h => h.2) (fun h => h.elim)
    rintro r w1 ⟨hq, hv1⟩
    cases r with
    | Ok u =>
      obtain ⟨hd, hli, hce⟩ := hq
      exact sync_next_done hd (rep_after_done hb hm hp hroom hin hli hce hv1.1) hf hr
    | Err e =>
      obtain ⟨f', e'', hx⟩ := hq
      exact sync_next_failed e hx hv1 _
  · obtain ⟨t, f, e, hx, rfl⟩ := hfail
    have hpend := hx.started.stored
    suffices hw : wpv _ (syncSome s (completionOf t)) _ w from
      ⟨by rw [sync_some hpend]; exact hw.1, (always_sync_some hpend).mpr hw.2⟩
    rw [wpv_bind]
    refine (noIssue_syncHandle_fut t).wpv hV0 ?_
    have hraw := (wpv_withV ((noIssue_syncHandle_fut t).wpv hV0 (await_failed_raw hx))).1
    refine wp_mono hraw ?_ (fun h => h.elim) (fun _ h => h.2) (fun h => h.elim)
    rintro r w1 ⟨hq, hv1⟩
    cases r with
    | Ok u => exact hq.elim
    | Err e2 =>
      obtain ⟨f', e'', hx'⟩ := hq
      exact sync_next_failed e2 hx' hv1 _
  · have hold := sync_clause (a.step .sync) s w hrep hf (by simp only [View.step]; omega)
    refine wpv_mono hold ?_ id (fun v hv => next_commitCrash (.inl hrep) hv) id
      (fun v hv => next_commitCrash (.inl hrep) hv)
    intro r w' hq
    cases r with
    | Ok s' => exact ⟨.inl hq, reportsOk_ready w'⟩
    | Err e => exact ⟨next_commitCrash (.inl hrep) hq.1, hq.2⟩

/-! ## Facts of the relation the statements read -/

/-- Every crash state of the world of a handle reopens to its synced entries. -/
theorem RealRepD.reopens (h : RealRepD a s w) :
    SafeAt (Reopens opensC durableAt a.cfg a.synced) w := by
  rcases h with h | ⟨t, -, h⟩
  · exact h.2.2.2.2
  · exact h.2.2.2.2

/-- `no_resurrect` at `RealRepD`: the copies a crash state shows are those the handle keeps. -/
theorem no_resurrectD (h : RealRepD a s w) :
    ∀ d, crashStates w d → ∀ i, i < 2 →
      copyBytes d a.cfg.partition i = copiesOf w s._0 i ∧ Loads (copiesOf w s._0 i) := by
  rcases h with h | ⟨t, -, h⟩
  · exact no_resurrect h
  · have h2 := no_resurrect h
    rw [show copiesOf w (quietS s)._0 = copiesOf w s._0 from copiesOf_congr fun _ => rfl] at h2
    exact h2

/-- `sync_versions_rep` at `RealRepD`. -/
theorem sync_versions_repD
    {s' : Store} {w' : World} (h : RealRepD a s w) (hf : Fits240 a.map)
    (hr : 0 < a.room) (hs : CrashSafe (DefaultVersions a.cfg.partition) w)
    (hrun : (Metadata.sync.closure_0 s).result w = .ok (.Ok s') w') :
    SafeAt (DefaultVersions a.cfg.partition) w' :=
  (sync_versions_clauseD a s w a.cfg.partition h hf hr
    ⟨(rep_clauseD a s w h).1, hs⟩).result_ok hrun

end Commonware.Proofs.Interface.Metadata.Real
