import Commonware.Proofs.PagedWriterPathSync
import Commonware.Proofs.PagedWriterClient
import Commonware.Proofs.MetadataRealBusy
import Commonware.Std.HandleLaws
import Commonware.Runtime.HealthyOracle

/-!
# Healthy runs of the sync path of the paged writer

On a healthy run (`M.Healthy`, `Runtime/Healthy.lean`) no storage request fails, the process is
not killed and every sleeping task is woken. The safety lemmas of the writer's sync path (`wp`
facts in continuation style) allow an error at every request, since an unhealthy oracle can fail
any of them. The lemmas here are their healthy twins (`wph`, a fact on every healthy run):

```text
 lemma                    program                         on a healthy run
 wph_completion           await of a stored completion    Ok: a sync in flight completes
                                                          without injected failure, a stored
                                                          reply is Ok by premise
 wph_waitPending          SyncState::wait_for_pending     Ok with the waited state
 wph_wait_for_sync        Writer::wait_for_sync           Ok with the waited state
 wph_await_ready          await of a ready handle         its result: the budget yield does
                                                          not kill the process
 wph_await_handle         await of a handle that          Ok: a ready handle, or the
                          start_sync returns              completion of the sync it started
```

A stored reply is a premise: a sync whose reply failed stays stored in the sync state of the
writer, and a later wait on a healthy run returns that error (`NoFail` excludes it).

Marks change no run (`M.healthy_erase`, `wph_congr_erase`), so a twin may drop the drop scopes
of the generated code as the safety lemmas do.
-/

namespace Commonware.Prog

open Commonware.Runtime

variable {α : Type}

/-- The marks of a program take no effect: its run is healthy exactly when the run without
them is. -/
theorem stepsOk_erase (p : Prog α) (w : World) : p.erase.StepsOk w ↔ p.StepsOk w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [erase, StepsOk]
    constructor
    · rintro ⟨h1, h2⟩
      refine ⟨h1, ?_⟩
      split
      · rename_i r w' hx
        rw [hx] at h2
        exact (ih r w').mp h2
      · trivial
    · rintro ⟨h1, h2⟩
      refine ⟨h1, ?_⟩
      split
      · rename_i r w' hx
        rw [hx] at h2
        exact (ih r w').mpr h2
      · trivial
  | mark m p ih => exact ih w
  | _ => exact Iff.rfl

/-- The marks of a program add no poll that misses. -/
theorem misses_erase (p : Prog α) (w : World) : p.erase.misses w = p.misses w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [erase, misses]
    congr 1
    split <;> simp_all
  | mark m p ih => exact ih w
  | _ => rfl

/-- A healthy run of a tree with some panics replaced passes only healthy steps of the tree:
a replacement adds steps after a panic, and a panic has none. -/
theorem PanicExt.stepsOk {p p' : Prog α} (h : PanicExt p p') {w : World} (hs : p'.StepsOk w) :
    p.StepsOk w := by
  induction h generalizing w with
  | op e k k' _ ih =>
    simp only [StepsOk] at hs ⊢
    refine ⟨hs.1, ?_⟩
    have h2 := hs.2
    cases hx : w.exec e with
    | next r w' => rw [hx] at h2; exact ih r h2
    | _ => trivial
  | mark m p p' _ ih => exact ih hs
  | panic q => trivial
  | _ => exact hs

/-- Replaced panics add no poll that misses before them. -/
theorem PanicExt.misses_le {p p' : Prog α} (h : PanicExt p p') (w : World) :
    p.misses w ≤ p'.misses w := by
  induction h generalizing w with
  | op e k k' _ ih =>
    simp only [misses]
    refine Nat.add_le_add_left ?_ _
    cases w.exec e with
    | next r w' => exact ih r w'
    | _ => exact Nat.le_refl _
  | mark m p p' _ ih => exact ih w
  | panic q => exact Nat.zero_le _
  | _ => exact Nat.le_refl _

end Commonware.Prog

namespace M

open Commonware Commonware.Runtime

variable {α : Type}

/-- A run is healthy exactly when the run of the program without its marks is. -/
theorem healthy_erase (m : M α) (w : World) : m.erase.Healthy w ↔ m.Healthy w := by
  unfold Healthy
  simp only [tree_erase, Prog.stepsOk_erase, Prog.misses_erase]

/-- A healthy run of `m'` is a healthy run of `m` when `m'` is `m` up to cleanups on its
unwind paths. -/
theorem UnwLe.healthy {m m' : M α} (h : M.UnwLe m m') {w : World} (hH : m'.Healthy w) :
    m.Healthy w := by
  obtain ⟨hs, B, hb⟩ := hH
  refine ⟨fun n => ?_, B, fun n => ?_⟩
  · rw [← Prog.stepsOk_erase]
    exact (h.ext n).stepsOk ((Prog.stepsOk_erase _ w).mpr (hs n))
  · rw [← Prog.misses_erase]
    exact Nat.le_trans ((h.ext n).misses_le w) (by rw [Prog.misses_erase]; exact hb n)

end M

namespace Commonware

open Commonware.Runtime

variable {α : Type}

/-- `wph` sees a program only through its run without marks. -/
theorem wph_congr_erase {m m' : M α} (he : m.erase = m'.erase) (Q : Post α) (w : World) :
    wph m Q w ↔ wph m' Q w := by
  unfold wph
  rw [← M.healthy_erase m, ← M.healthy_erase m', he, wp_congr_erase he]

/-- `wph` of `m` for a post that allows no panic holds of `m'`, which is `m` up to cleanups
on its unwind paths: on a healthy run that meets the post the cleanups never run. -/
theorem _root_.M.UnwLe.wph {m m' : M α} (h : M.UnwLe m m') {Q : Post α} {w : World}
    (hQ : ¬ Q.panic) (hm : wph m Q w) : wph m' Q w := fun hH => by
  have hwp := hm (h.healthy hH)
  exact h.wp_of (M.result_ne_panic_of_wp hwp hQ) hwp

/-- A call and the await of its future, each under cleanups, for a post that allows no panic:
on a healthy run that meets the post the cleanups never run. -/
theorem wph_unwinding_call_await {γ β : Type} {cs ds es : List (M Unit)} {X : M (Future γ)}
    {k : γ → M β} {Q : Post β} {w : World} (hQ : ¬ Q.panic)
    (h : wph (X >>= fun fut => M.withDrops es fut >>= k) Q w) :
    wph (M.unwinding cs X >>= fun fut => M.unwinding ds (M.withDrops es fut) >>= k) Q w :=
  (M.UnwLe.bind (.unwinding cs X) fun _ => .bind (.unwinding ds _) fun _ => .refl _).wph hQ h

end Commonware

namespace Commonware.Proofs.PagedSync

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.utils.handle (Handle)
open Commonware.Proofs.Paged (Plain)
open Commonware.Proofs.Metadata.Real (soleCompletion afterWait)

variable {w : World} {id : Nat} {f : File} {nm : BlobName}

/-- A sync of a handle with a name that completes without injected failure replies Ok. -/
theorem complete_sync_ok {d : Disk} (hf : d.handle? id = some f) (hn : f.name.isSome)
    (mark : Nat) (inflight : List Request) (choice : Nat → Nat) :
    (d.complete (.sync id) mark none inflight choice).1 = .unit (.Ok ()) := by
  have hn' : f.name.isNone = false := by cases h : f.name <;> simp_all
  simp [Disk.complete, Disk.completeSync, hf, hn']

/-- The post of an await that returns Ok. Never a panic, a crash or divergence. -/
def okUnit : Post (RRes Unit) where
  ok r _ := r = .Ok ()

/-- The post of a call that returns `r`. Never a panic, a crash or divergence. -/
def okIs {T : Type} (r : T) : Post T where
  ok x _ := x = r

/--
The await of the completion that a sync state stores returns Ok on a healthy run.

Premises: `Held` and `SyncRel` of the blob in the state `Pending c`, and a reply stored for
the ticket of `c` is Ok.
- Ok: always, on a healthy run. Err, panic, crash, divergence: never on a healthy run. A sync in
  flight is completed by the wait with answer 0 (`World.execOk_wait_single`): no injected
  failure, and a sync of a handle with a name replies Ok.
-/
theorem wph_completion {c : Completion} (hh : Held id f nm w)
    (hrel : SyncRel id f w (.Pending c))
    (hdone : ∀ t r, c = completionOf t → w.reply? t = some (.unit r) → r = .Ok ()) :
    wph c._0.fut okUnit w := by
  cases hrel with
  | busy t hb hn =>
    show wph (syncHandle t).fut okUnit w
    intro hH
    rw [handle_fut] at hH ⊢
    have hex : w.ExecOk (.wait t) := M.Healthy.op_bind (e := .wait t) hH
    have h0 : w.tape w.pos = 0 := (World.execOk_wait_single hb).mp hex
    rw [Commonware.Proofs.Metadata.Real.wp_wait_single_bind hb hn]
    simp only [h0, Nat.zero_ne_one, ↓reduceIte]
    have hs : (soleCompletion w (.sync id) (f.base + f.log.length)).1 = .unit (.Ok ()) := by
      unfold soleCompletion
      rw [h0]
      exact complete_sync_ok hh.plain.handle (by rw [hh.plain.name]; rfl) _ _ _
    rw [hs, replyTail_ok, wp_pure]
    rfl
  | done t r hi hr hne hlog =>
    show wph (syncHandle t).fut okUnit w
    intro hH
    rw [handle_fut] at hH ⊢
    have hex : w.ExecOk (.wait t) := M.Healthy.op_bind (e := .wait t) hH
    have h0 : w.tape w.pos = 0 := by
      have h2 := hex.2.1
      simpa [hi, World.background, World.draw] using h2
    rw [Commonware.Proofs.Metadata.Real.wp_wait_stored_bind hi hr]
    simp only [h0, Nat.zero_ne_one, ↓reduceIte]
    rw [hdone t r rfl hr, replyTail_ok, wp_pure]
    rfl

/-- The post of a wait for the pending sync of state `s` that returns Ok with the waited state.
Never a panic, a crash or divergence. -/
def okWait (s : SyncState) : Post (RRes Unit × SyncState) where
  ok x _ := x = (.Ok (), waited s)

/--
`SyncState::wait_for_pending` returns Ok with the waited state on a healthy run.

Premises: `Held` and `SyncRel` of the blob in state `s`, and a reply stored for the ticket of
`s` is Ok.
- Ok `(Ok, waited s)`: always, on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_waitPending {s : SyncState} (lent : List (SyncState → M Unit)) (hh : Held id f nm w)
    (hrel : SyncRel id f w s)
    (hdone : ∀ t r, s = .Pending (completionOf t) → w.reply? t = some (.unit r) → r = .Ok ()) :
    wph (waitPending s lent) (okWait s) w := by
  refine (waitPending_unwLe_nil s lent).wph (fun h => h) ?_
  cases s with
  | Clean =>
    rw [wph_congr_erase (m' := pure (.Ok (), SyncState.Clean)) (by simp [waitPending])]
    exact wph_pure rfl
  | Dirty =>
    rw [wph_congr_erase (m' := pure (.Ok (), SyncState.Dirty)) (by simp [waitPending])]
    exact wph_pure rfl
  | Pending c =>
    rw [wph_congr_erase (m' := c._0.fut >>= fun r => match r with
        | .Ok _ => pure (.Ok (), SyncState.Clean)
        | .Err e => pure (.Err e, SyncState.Pending c)) (by
        simp only [waitPending, List.map_nil, M.unwinding_nil, M.erase_onDrops, M.erase_bind,
          M.erase_withDrops]
        congr 1)]
    refine wph_bind (wph_mono (wph_completion hh hrel fun t r ht hr => hdone t r (by rw [ht]) hr)
      ?_ False.elim (fun _ h => h.elim) False.elim)
    intro r w' hr
    cases hr
    exact wph_pure rfl

/-- At a healthy run of the budget check of a ready handle, a draw that is not 0 is followed by
a yield at which the process does not die. -/
theorem healthy_coopYield {β : Type} {k : Unit → M β} {w : World}
    (h : (Handle.coopYield >>= k).Healthy w) (hd : w.draw.1 ≠ 0) : w.draw.2.draw.1 ≠ 1 := by
  have h1 : Handle.coopYield.Healthy w := h.left
  unfold Handle.coopYield at h1
  have hr : (M.draw).result w = .ok w.draw.1 w.draw.2 :=
    M.result_op_ok.mpr (by simp [World.exec])
  have h2 := M.Healthy.right h1 hr
  rw [ite_eq_right_iff.mpr (fun h => absurd h hd)] at h2
  exact (M.healthy_op .yield _).mp h2

/-- The await of a ready handle returns its result on a healthy run: the yield of the budget
check does not kill the process there. Never an error, a panic, a crash or divergence. -/
theorem wph_await_ready {T : Type} [core.marker.Destruct T]
    (r : core.result.Result T commonware_runtime.Error) (w : World) :
    wph (Handle.await ⟨Handle.readyFut r⟩) (okIs r) w := by
  intro hH
  have he : (Handle.await ⟨Handle.readyFut r⟩).erase =
      (Handle.coopYield >>= fun _ => pure r).erase := by
    simp only [Handle.await_mk, Handle.readyFut, M.erase_onDrop, M.erase_bind, M.erase_withDrop]
  rw [← M.healthy_erase, he, M.healthy_erase] at hH
  rw [Handle.wp_await_ready]
  split
  · rfl
  · rename_i hd
    rw [ite_eq_right_iff.mpr (fun h => absurd h (healthy_coopYield hH hd))]
    rfl

/--
The await of the handle that `Writable::start_sync` returns for the tail, in the scope of its
async block, returns Ok on a healthy run.

Premises: the handle is the one of the tail's sync state (`HandleOf`), `Held` and `SyncRel` of
the tail blob in that state, and a reply stored for the ticket of that state is Ok.
- Ok: always, on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_await_handle {hd : commonware_runtime.utils.handle.Handle Unit} {st : SyncState}
    (hho : HandleOf hd st) (hh : Held id f nm w) (hrel : SyncRel id f w st)
    (hdone : ∀ t r, st = .Pending (completionOf t) → w.reply? t = some (.unit r) → r = .Ok ()) :
    wph (Handle.await ⟨M.onDrop (pure ()) hd.fut⟩) okUnit w := by
  have he : (Handle.await ⟨M.onDrop (pure ()) hd.fut⟩).erase = (Handle.await hd).erase := by
    simp only [Handle.await_mk, M.erase_onDrop]
    rfl
  rw [wph_congr_erase he]
  cases st with
  | Clean =>
    have hd' : hd = ⟨Handle.readyFut (.Ok ())⟩ := hho
    subst hd'
    exact wph_await_ready (.Ok ()) w
  | Dirty => exact hho.elim
  | Pending c =>
    have hd' : hd = ⟨c._0.fut⟩ := hho
    subst hd'
    exact wph_completion hh hrel fun t r ht hr => hdone t r (by rw [ht]) hr

end Commonware.Proofs.PagedSync

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged.writer (Writer)

variable {w : World} {id : Nat} {f : File} {nm : BlobName}
variable {Phase : Type} [core.marker.Destruct Blob]

/--
`Writer::wait_for_sync` returns Ok with the waited sync state on a healthy run.

Premises: `Held` and `SyncRel` of the blob in the writer's sync state, and a reply stored for
the ticket of that state is Ok.
- Ok: the writer with sync state `waited s.sync_state`, always on a healthy run.
- Err, panic, crash, divergence: never on a healthy run.
-/
theorem wph_wait_for_sync (s : Writer Blob Phase) (hh : Held id f nm w)
    (hrel : SyncRel id f w s.sync_state)
    (hdone : ∀ t r, s.sync_state = .Pending (completionOf t) → w.reply? t = some (.unit r) →
      r = .Ok ()) :
    wph (Writer.wait_for_sync.closure_0 s)
      (okIs (.Ok { s with sync_state := waited s.sync_state })) w := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  refine (wph_congr_erase (m' := _) (by rw [M.erase_onDrop]) _ _).mpr ?_
  refine wph_bind (wph_mono (wph_waitPending _ hh hrel hdone) ?_ False.elim
    (fun _ h => h.elim) False.elim)
  intro x w' hx
  cases hx
  exact wph_pure rfl

end Commonware.Proofs.PagedInv

/-! ## Composition and marks on healthy runs -/

namespace Commonware

open Commonware.Runtime

variable {α β : Type}

/-- A `wp` fact about `m`, then a healthy run of each continuation from where `m` returned, is
a healthy run of `m >>= f`. -/
theorem wph_bind_wp {m : M α} {f : α → M β} {P : Post α} {Q : Post β} {w : World}
    (h : wp m P w) (hk : ∀ a w', P.ok a w' → wph (f a) Q w')
    (hp : P.panic → Q.panic) (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) :
    wph (m >>= f) Q w :=
  wph_bind (wph_of_wp (wp_mono h (fun a w' ha => hk a w' ha) hp hc hd))

/-- `wph_bind_wp` for a first step under the cleanups of its unwind edge. The `wp` fact of the
step allows no panic, so the cleanups never run. -/
theorem wph_bind_wp_unw {cs : List (M Unit)} {m : M α} {f : α → M β} {P : Post α}
    {Q : Post β} {w : World} (h : wp m P w) (hk : ∀ a w', P.ok a w' → wph (f a) Q w')
    (hp : P.panic → False) (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) :
    wph (M.unwinding cs m >>= f) Q w :=
  wph_bind (wph_of_wp (M.wp_unwinding_of_noPanic cs m _ w
    (wp_mono h (fun a w' ha => hk a w' ha) hp hc hd)))

/-- The cleanups an unstarted body owes are marks: they change no healthy run. -/
theorem wph_onDrops (cs : List (M Unit)) (m : M α) (Q : Post α) (w : World) :
    wph (M.onDrops cs m) Q w ↔ wph m Q w :=
  wph_congr_erase (by rw [M.erase_onDrops]) Q w

/-- The cleanups an await owes are marks: they change no healthy run. -/
theorem wph_call_await_drops {γ : Type} (X : M (Future γ)) (cs : List (M Unit)) (k : γ → M β)
    (Q : Post β) (w : World) :
    wph (X >>= fun fut => M.withDrops cs fut >>= k) Q w ↔
      wph ((X >>= fun fut => Future.await fut) >>= k) Q w :=
  wph_congr_erase (by simp only [M.erase_bind, M.erase_withDrops, bind_assoc, Future.await]) Q w

/-- A postcondition that accepts no outcome holds of no run. -/
theorem wp_none {m : M α} {w : World} (h : wp m { ok := fun _ _ => False } w) : False := by
  unfold wp at h
  cases hm : m.result w <;> rw [hm] at h <;> exact h

end Commonware

namespace Commonware.Proofs.PagedSync

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open Commonware.Proofs.Paged (Plain)

variable {w : World} {id : Nat} {f : File} {nm : BlobName}

/-! ## One request of the blob on a healthy run -/

/-- On a healthy run a request issued in an idle world and then awaited completes with the
oracle answer 0: no injected failure, and the process does not die there. -/
theorem tape_zero_awaitUnit (hi : w.pending = []) (req : Request) (hr : req.instant = false)
    (hH : (M.issue req >>= fun t => awaitUnit t).Healthy w) : w.tape w.pos = 0 := by
  have h2 := M.Healthy.right hH (M.result_op_ok.mpr (World.exec_issue_idle hi req hr))
  unfold awaitUnit awaitReply at h2
  exact (World.execOk_wait_single (w := { w with
      pending := [⟨w.next, req, w.disk.mark req⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next req] }) rfl).mp (M.Healthy.op_bind h2.left)

/-- A nonempty write inside the file limit, of a handle with a name, that completes without
injected failure replies Ok. -/
theorem complete_write_ok {d : Disk} (hf : d.handle? id = some f) (hn : f.name.isSome)
    {off : Nat} {bytes : Bytes} (sync : Bool) (hb : bytes.size ≠ 0)
    (hr : off + dataOffset + bytes.size ≤ fileMax) (mark : Nat) (inflight : List Request)
    (choice : Nat → Nat) :
    (d.complete (.write id off bytes sync) mark none inflight choice).1 = .unit (.Ok ()) := by
  have hn' : f.name.isNone = false := by cases h : f.name <;> simp_all
  have hr' : ¬ fileMax < off + dataOffset + bytes.size := by omega
  simp [Disk.complete, Disk.completeWrite, hf, hn', hb, hr']

/-- No sync of the state failed: a reply stored for the ticket of a `Pending` state is Ok. -/
def NoFailSt (s : SyncState) (w : World) : Prop :=
  ∀ t r, s = .Pending (completionOf t) → w.reply? t = some (.unit r) → r = .Ok ()

/-- A state that is not `Pending` holds no failure. -/
theorem noFailSt_of_ne {s : SyncState} (h : ∀ c, s ≠ .Pending c) (w : World) : NoFailSt s w :=
  fun _ _ hs _ => absurd hs (h _)

theorem noFailSt_waited (s : SyncState) (w : World) : NoFailSt (waited s) w :=
  noFailSt_of_ne (fun c h => by cases s <;> simp [waited] at h) w

theorem noFailSt_written (o : commonware_runtime.WriteOptions) (w : World) :
    NoFailSt (written o) w :=
  noFailSt_of_ne (fun c h => by unfold written at h; split at h <;> simp at h) w

/-- A step that keeps the requests done keeps `NoFailSt`. -/
theorem NoFailSt.rest {s : SyncState} {w' : World} (h : NoFailSt s w)
    (hr : PagedTip.Laws.Rest w w') : NoFailSt s w' := by
  obtain ⟨-, -, hdn, -⟩ := hr
  intro t r hs hrep
  exact h t r hs (by simp only [World.reply?, hdn] at hrep ⊢; exact hrep)

/-- `NoFailSt` does not read the oracle. -/
theorem NoFailSt.withTape {s : SyncState} (h : NoFailSt s w) (τ : Nat → Nat) :
    NoFailSt s (w.withTape τ) := h

/--
`SyncState::wait_for_pending` on a healthy run, in continuation form: Ok with the waited state.

Premises: `Held` and `SyncRel` of the blob in state `s`, no stored failure (`NoFailSt`).
`hok`: the waited state and a settled file, with the cells of the start.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_waitPending_cps {s : SyncState} (hh : Held id f nm w) (hrel : SyncRel id f w s)
    (hnf : NoFailSt s w) (Q : Post (RRes Unit × SyncState))
    (hok : ∀ w' f', Held id f' nm w' → SyncRel id f' w' (waited s) → Settled f f' →
      w'.cells = w.cells → Q.ok (.Ok (), waited s) w') :
    wph (waitPending s) Q w := by
  have h1 : wp (waitPending s)
      { ok := fun x w' => x = (.Ok (), waited s) → Q.ok x w', crash := fun _ => True } w :=
    PagedFoot.wp_cells (PagedFoot.within_waitPending_io (id := id) (PagedFoot.tkOk_of_rel hrel))
      (wp_waitPending hh hrel _ (fun _ _ _ => trivial)
        (fun e w' _ _ _ _ h => by simp at h)
        (fun w' f' hh' hrel' hset hcl _ => hok w' f' hh' hrel' hset hcl))
  refine wph_mono (wph_and_wp h1 (wph_waitPending [] hh hrel hnf)) (fun x w' h => ?_)
    (fun h => h.2.elim) (fun _ h => h.2.elim) (fun h => h.2.elim)
  exact h.1 h.2

end Commonware.Proofs.PagedSync


namespace Commonware.Proofs.PagedSync.Laws

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedFoot (OwnBlob wp_cells within_blob_sync)
open Commonware.Proofs.PagedFoot (within_waitPending_io tkOk_of_rel)
open Commonware.Proofs.PagedTip.Laws (Rest wp_seq)
open Commonware.Proofs.PagedInv (held_rest syncRel_rest)

variable {w : World} {id : Nat} {f : File} {nm : BlobName} {bytes : Bytes}

/-! ## The requests of the write path on a healthy run -/

/--
`wp_blob_write` on a healthy run: the write replies Ok.

Premises: those of `wp_blob_write`. `hok`: an idle world with the cells of the start in which
the write is logged with its SYNC bit.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_blob_write {b : Blob} {io : IoBufs} {hs : List Handle} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hio : Bufs w (.bufs io :: hs)) (hv : view w (.bufs io) = some bytes)
    (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) (Q : Post (RRes Unit))
    (hok : ∀ w', w'.cells = w.cells → w'.pending = [] →
      Held b.id { f with log := f.log ++ [.write offset.toNat bytes (syncBit o)] } nm w' →
      Q.ok (.Ok ()) w') :
    wph (do
        let fut ← commonware_runtime.Blob.write_at b offset io o
        Future.await fut) Q w := by
  rw [blob_write_at_world, pure_bind]
  show wph (pure io >>= fun io => Buf.ioBytes io >>= fun bytes =>
    writeFut b offset bytes (syncBit o)) Q w
  rw [pure_bind]
  refine wph_bind_wp (Buf.ioBytes_spec hio) ?_ False.elim (fun _ h => h.elim) False.elim
  rintro bytes' w' ⟨hw', hv'⟩
  subst w'
  rw [hv, Option.some.injEq] at hv'
  subst hv'
  intro hH
  have h0 : w.tape w.pos = 0 :=
    tape_zero_awaitUnit hi (.write b.id offset.toNat bytes (syncBit o)) rfl hH.left
  rw [wp_writeFut hi hh.fresh hh.handle_ne]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr'
  have hc : (w.completion (.write b.id offset.toNat bytes (syncBit o))).1 = .unit (.Ok ()) := by
    unfold World.completion
    rw [h0]
    exact complete_write_ok hh.plain.handle (by rw [hh.plain.name]; rfl) _ hb hr _ _ _
  rw [hc] at hr'
  cases hr'
  refine hok _ rfl hi ⟨hh.fresh.after _, diskStable_wellFormed _ _ _ _ _ _ hh.wf, ?_⟩
  rw [World.after_disk, Commonware.Proofs.Paged.completion_write_ok hh.plain hb hr hc]
  exact hh.plain.logMuts _

/--
`wp_blob_sync` on a healthy run: the sync replies Ok.

Premises: nothing pending and `Held`. `hok`: an idle world in which the file is settled.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_blob_sync {b : Blob} (hi : w.pending = []) (hh : Held b.id f nm w)
    (Q : Post (RRes Unit))
    (hok : ∀ w', w'.pending = [] → Held b.id (f.settle f.log.length) nm w' →
      w'.cells = w.cells → Q.ok (.Ok ()) w') :
    wph (do let fut ← commonware_runtime.Blob.sync b; Future.await fut) Q w := by
  rw [blob_sync, pure_bind]
  intro hH
  have h0 : w.tape w.pos = 0 := tape_zero_awaitUnit hi (.sync b.id) rfl hH.left
  show wp (syncFut b) Q w
  rw [wp_syncFut hi hh.fresh hh.handle_ne]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr'
  have hmark : w.disk.mark (.sync b.id) = f.base + f.log.length := by
    simp [Disk.mark, hh.plain.file]
  unfold World.completion at hr'
  have hs := complete_sync_ok hh.plain.handle (by rw [hh.plain.name]; rfl)
    (w.disk.mark (.sync b.id)) [] (fun j => w.tape (w.pos + 1 + j))
  rw [h0] at hr'
  rw [show World.fateOf 0 = none from rfl, hs] at hr'
  cases hr'
  rcases complete_sync_cases hh.plain.handle (w.disk.mark (.sync b.id)) none []
      (fun j => w.tape (w.pos + 1 + j)) with ⟨_, h2⟩ | ⟨e, h1, _, _⟩
  · refine hok _ hi ⟨hh.fresh.after _, diskStable_wellFormed _ _ _ _ _ _ hh.wf, ?_⟩ rfl
    rw [World.after_disk]
    unfold World.completion
    rw [h0, show World.fateOf 0 = none from rfl, h2, hmark, Nat.add_sub_cancel_left]
    exact plain_setFile hh.plain hh.plain.name hh.plain.settled hh.plain.committed rfl
  · rw [hs] at h1
    cases h1

end Commonware.Proofs.PagedSync.Laws


namespace Commonware.Proofs.PagedSync.Laws

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip.Laws (Rest)
open Commonware.Proofs.PagedInv (held_rest syncRel_rest)

variable {w : World} {id : Nat} {f : File} {nm : BlobName} {bytes : Bytes}

/--
`SyncState::write_at` on a healthy run (`wp_writeAt`): Ok, with the state `written o`.

Premises: those of `wp_writeAt` for the Ok path, and no stored failure (`NoFailSt`). `hok`: as
in `wp_writeAt`.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_writeAt {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {b : Blob} {s : SyncState} {hs : List Handle}
    {ks : List Nat} (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (hnf : NoFailSt s w)
    (bufs : Impl1)
    (hinto : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.convert.Into.into (T := IoBufs) bufs)
        { ok := fun io w₂ => Bufs w₂ (.bufs io :: hs) ∧ view w₂ (.bufs io) = some bytes
            ∧ Keeps (foot w hs) w w₂ ∧ Keeps ks w w₂ ∧ Rest w₁ w₂ } w₁)
    (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) (Q : Post (RRes Unit × SyncState))
    (hok : ∀ w' f', Bufs w' hs → Keeps (foot w hs) w w' → Keeps ks w w' →
      Held b.id f' nm w' →
      SyncRel b.id f' w' (written o) →
      f'.visible = applyWrite f.visible offset.toNat bytes →
      (∀ c, Cuts f' c →
        if syncBit o then Landed f offset.toNat bytes c else Torn f offset.toNat bytes c) →
      Q.ok (.Ok (), written o) w') {lent : List (SyncState → M Unit)} :
    wph (writeAt s b offset bufs o lent) Q w := by
  -- The write never panics on a healthy run, so the post may refuse a panic. Then neither the
  -- cleanups lent to the write nor the drop of `bufs` lent to the wait run.
  suffices h : ∀ Q' : Post (RRes Unit × SyncState), (∀ a w', Q.ok a w' → Q'.ok a w') →
      ¬ Q'.panic → wph (writeAt s b offset bufs o) Q' w from
    wph_mono ((writeAt_unwLe s b offset bufs o lent).wph (fun h => h)
      (h { Q with panic := False } (fun _ _ h => h) id)) (fun _ _ h => h) False.elim
      (fun _ h => h) id
  intro Q hokQ hQ
  unfold writeAt
  simp only [List.map_nil, M.unwinding_nil]
  rw [wph_onDrops]
  refine wph_bind ((waitPending_unwLe_nil s _).wph hQ
    (wph_waitPending_cps hh hrel hnf _ fun w₁ f₁ hh₁ hrel₁ hset hc₁ => ?_))
  have hi₁ := hrel₁.idle_waited
  show wph (do
    let io ← core.convert.Into.into (T := IoBufs) bufs
    if syncBit o then
      match waited s with
      | .Clean => do
        let r ← M.withDrops (pure () :: [])
          (← commonware_runtime.Blob.write_at b offset io o)
        pure (r, .Clean)
      | .Dirty => do
        let r ← M.withDrops (pure () :: [])
          (← commonware_runtime.Blob.write_at b offset io (withoutSync o))
        match r with
        | .Err e => pure (.Err e, .Dirty)
        | .Ok _ => do
          let r2 ← M.withDrops (pure () :: [])
            (← commonware_runtime.Blob.sync b)
          match r2 with
          | .Err e => pure (.Err e, .Dirty)
          | .Ok _ => pure (.Ok (), .Clean)
      | .Pending _ => M.unwinding [core.mem.drop_glue io] M.panic
    else do
      let r ← M.withDrops (pure () :: [])
        (← commonware_runtime.Blob.write_at b offset io o)
      match r with
      | .Err e => pure (.Err e, waited s)
      | .Ok _ => pure (.Ok (), .Dirty)) Q w₁
  refine wph_bind_wp (hinto w₁ hc₁) ?_ False.elim (fun _ h => h.elim) False.elim
  rintro io w₂ ⟨hio, hv, hk₂, hks₂, hr₂⟩
  have hfr : ∀ w', w'.cells = w₂.cells →
      Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Keeps ks w w' := fun w' hc =>
    ⟨(Buf.frame (w' := w') (forget hio) (keeps_of_cells hc)).1, keeps_cells hk₂ hc,
      keeps_cells hks₂ hc⟩
  have hh₂ := held_rest hh₁ hr₂
  have hi₂ : w₂.pending = [] := by rw [hr₂.2.1]; exact hi₁
  cases hsb : syncBit o with
  | false =>
    have hw : written o = .Dirty := by simp [written, hsb]
    simp only [Bool.false_eq_true, ite_false]
    rw [wph_call_await_drops]
    refine wph_bind (wph_blob_write hi₂ hh₂ hio hv hb offset hr o _ fun w₃ hc₃ hi₃ hh₃ => ?_)
    show wph (pure (.Ok (), .Dirty)) Q w₃
    refine wph_pure ?_
    have ⟨hb₃, hk₃, hks₃⟩ := hfr w₃ hc₃
    have := hok w₃ _ hb₃ hk₃ hks₃ hh₃ (hw ▸ .dirty hi₃)
      (by rw [visible_log_write, hset.1])
      (fun c hc => by
        have h := cuts_log_write _ _ _ c hc
        rw [hsb] at h ⊢
        exact h.settled hset)
    rw [hw] at this; exact hokQ _ _ this
  | true =>
    have hw : written o = .Clean := by simp [written, hsb]
    simp only [ite_true]
    have hcl : ∀ (w' : World) (g : File), Bufs w' hs → Keeps (foot w hs) w w' →
        Keeps ks w w' → Held b.id g nm w' → w'.pending = [] →
        (∀ m ∈ g.log, m.pinned = true) → g.visible = applyWrite f₁.visible offset.toNat bytes →
        (∀ c, Cuts g c → Landed f₁ offset.toNat bytes c) → Q.ok (.Ok (), .Clean) w' := by
      intro w' g hb' hk' hks' hg hi' hpin hvis hcuts
      have := hok w' g hb' hk' hks' hg (hw ▸ .clean hi' hpin) (by rw [hvis, hset.1])
        (fun c hc => by rw [hsb]; exact (hcuts c hc).settled hset)
      rw [hw] at this; exact hokQ _ _ this
    have hrel₂ := syncRel_rest hrel₁ hr₂
    have hclean : (∀ m ∈ f₁.log, m.pinned = true) →
        wph (do
          let r ← M.withDrops (pure () :: [])
            (← commonware_runtime.Blob.write_at b offset io o)
          pure (r, SyncState.Clean)) Q w₂ := by
      intro hpin
      rw [wph_call_await_drops]
      refine wph_bind (wph_blob_write hi₂ hh₂ hio hv hb offset hr o _ fun w₃ hc₃ hi₃ hh₃ => ?_)
      show wph (pure (.Ok (), .Clean)) Q w₃
      refine wph_pure ?_
      have ⟨hb₃, hk₃, hks₃⟩ := hfr w₃ hc₃
      refine hcl w₃ _ hb₃ hk₃ hks₃ hh₃ hi₃ (fun m hm => ?_)
        (visible_log_write _ _ _) (fun c hc => ?_)
      · rcases List.mem_append.mp hm with h | h
        · exact hpin m h
        · rw [List.mem_singleton.mp h]
          exact hsb
      · have h := cuts_log_write _ _ _ c hc
        rwa [hsb] at h
    cases s with
    | Clean => cases hrel₂ with | clean _ hpin => exact hclean hpin
    | Pending c => cases hrel₂ with | clean _ hpin => exact hclean hpin
    | Dirty =>
      show wph (do
          let r ← M.withDrops (pure () :: [])
            (← commonware_runtime.Blob.write_at b offset io (withoutSync o))
          match r with
          | .Err e => pure (.Err e, SyncState.Dirty)
          | .Ok _ => do
            let r2 ← M.withDrops (pure () :: [])
              (← commonware_runtime.Blob.sync b)
            match r2 with
            | .Err e => pure (.Err e, SyncState.Dirty)
            | .Ok _ => pure (.Ok (), SyncState.Clean)) Q w₂
      rw [wph_call_await_drops]
      refine wph_bind (wph_blob_write hi₂ hh₂ hio hv hb offset hr (withoutSync o) _
        fun w₃ hc₃ hi₃ hh₃ => ?_)
      rw [syncBit_withoutSync] at hh₃
      show wph (do
          let r2 ← M.withDrops (pure () :: [])
            (← commonware_runtime.Blob.sync b)
          match r2 with
          | .Err e => pure (.Err e, SyncState.Dirty)
          | .Ok _ => pure (.Ok (), SyncState.Clean)) Q w₃
      rw [wph_call_await_drops]
      refine wph_bind (wph_blob_sync hi₃ hh₃ _ fun w₄ hi₄ hh₄ hc₄ => ?_)
      show wph (pure (.Ok (), SyncState.Clean)) Q w₄
      refine wph_pure ?_
      have hs := settle_all { f₁ with log := f₁.log ++ [.write offset.toNat bytes false] }
      have ⟨hb₄, hk₄, hks₄⟩ := hfr w₄ (hc₄.trans hc₃)
      refine hcl w₄ _ hb₄ hk₄ hks₄ hh₄ hi₄ (by rw [hs.1]; simp)
        (by rw [File.visible_settle, visible_log_write]) (fun c hc => ?_)
      rw [(cuts_of_log_nil hs.1 c).mp hc, hs.2, visible_log_write]
      exact ⟨_, Cuts.visible f₁, rfl⟩

end Commonware.Proofs.PagedSync.Laws


namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedImage
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Buf (Bufs Keeps Spared Unmoved foot keeps_of_cells keeps_mono foot_mono
  spared_of_keeps spared_refl)

section step

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/--
`Ready.wp_write` on a healthy run: the write of the page handle `io` returns Ok.

Premises: `Ready`, `io` valid with `hs` and showing the page image, the tip's handles among
`hs`, and no stored failure in the writer's sync state. `hok`: as in `Ready.wp_write`.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem Ready.wph_write (h : Ready s w g) (sync : Bool) {io : IoBufs} {hs : List Buf.Handle}
    (hio : Bufs w (.bufs io :: hs))
    (hv : Buf.view w (.bufs io) = some (imgOf s (tipOf w s) s.durable_page_state))
    {ks : List Nat} (hown : ∀ x ∈ handles s, x ∈ hs) (hnf : NoFailSt s.sync_state w)
    (Q : Post (RRes Unit × SyncState))
    (hok : ∀ w2 g2, Bufs w2 hs → Keeps (foot w hs) w w2 → Keeps ks w w2 →
      Inv (wrote s (tipOf w s) sync) w2 g2 → g2.nm = g.nm →
      dataOf w2 (wrote s (tipOf w s) sync) g2.f = dataOf w s g.f →
      syncedLen (psOf s) g ≤ syncedLen (psOf s) g2 →
      (AllFull s g.f.visible → AllFull (wrote s (tipOf w s) sync) g2.f.visible) →
      (∀ i, i < cpOf s → pageAt (psOf s) g2.f.visible i = pageAt (psOf s) g.f.visible i) →
      CrashSafe (FileIn s.blob.val.id g.nm (Dur (psOf s) g)) w2 →
      Q.ok (.Ok (), (wrote s (tipOf w s) sync).sync_state) w2)
    {lent : List (SyncState → M Unit)} :
    wph (writeAt s.sync_state s.blob (offOf s) io (optOf sync) lent) Q w := by
  have hoff : (offOf s).toNat = cpOf s * (psOf s + 12) := offOf_toNat s h.fits.off_lt
  have himg := h.img_size s.durable_page_state
  have hin := h.in_file
  have hkt : ∀ {w2 : World}, Keeps (foot w hs) w w2 → Keeps (foot w (handles s)) w w2 :=
    fun hk => keeps_mono hk (foot_mono hown)
  refine PagedSync.Laws.wph_writeAt (hs := hs) (ks := s.blob.strong.id :: ks) h.inv.held
    h.inv.rel hnf io
    (fun w₁ h1 => ?_) (by rw [himg]; omega) (offOf s)
    (by rw [hoff, himg]; exact hin) (optOf sync) _
    (fun w2 f2 hb2 hk2 hks2 hh2 hrel2 hv2 hcuts => ?_)
  · -- The conversion into `IoBufs` is the identity.
    show wp (pure io) _ w₁
    rw [wp_pure]
    obtain ⟨hb₁, hu₁⟩ := Buf.frame hio (keeps_of_cells h1)
    exact ⟨hb₁, by rw [hu₁ _ (by simp), hv], keeps_of_cells h1, keeps_of_cells h1,
      PagedTip.Laws.Rest.refl w₁⟩
  · rw [hoff] at hv2 hcuts
    have hk2' := hkt hk2
    have hcnt : CountKept s w w2 := CountKept.of_cell h.inv.shape.tip.bufs hk2'
      (keeps_mono hks2 fun _ hc => by simp_all)
    have hks2' : Keeps ks w w2 := keeps_mono hks2 fun _ hc => List.mem_cons_of_mem _ hc
    cases sync with
    | false =>
      rw [written_unsync] at hrel2 ⊢
      have hc2 : ∀ c, Cuts f2 c →
          Torn g.f (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state) c := by
        intro c hc
        have := hcuts c hc
        rwa [show syncBit (optOf false) = false from syncBit_two] at this
      exact hok w2 { g with f := f2 } hb2 hk2 hks2' (h.inv_unsynced hk2' hcnt hh2 hrel2 hv2 hc2) rfl
        (h.data_wrote false hk2' hv2) (Nat.le_refl _)
        (fun hfull => by
          show AllFull (wrote s (tipOf w s) false) f2.visible
          rw [hv2]
          exact h.full_wrote _ false hfull)
        (h.pages_wrote hv2)
        ((hrel2.crashSafe_iff hh2.plain).mpr fun c hc => h.dur_torn (hc2 c hc))
    | true =>
      rw [written_sync] at hrel2 ⊢
      have hc2 : ∀ c, Cuts f2 c →
          Torn g.f (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state) c := by
        intro c hc
        have := hcuts c hc
        rw [show syncBit (optOf true) = true from syncBit_three] at this
        exact this.torn
      exact hok w2 _ hb2 hk2 hks2' (h.inv_synced hk2' hcnt hh2 hrel2 hv2) rfl
        (h.data_wrote true hk2' hv2)
        (h.synced_wrote f2)
        (fun hfull => by
          show AllFull (wrote s (tipOf w s) true) f2.visible
          rw [hv2]
          exact h.full_wrote _ true hfull)
        (h.pages_wrote hv2)
        ((hrel2.crashSafe_iff hh2.plain).mpr fun c hc => h.dur_torn (hc2 c hc))

end step

end Commonware.Proofs.PagedInv


namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedImage
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Buf (Bufs Keeps Spared Unmoved foot keeps_of_cells keeps_mono foot_mono
  spared_of_keeps spared_refl)

section flush

variable {Phase : Type}

/-- The post of a flush on a healthy run: Ok, and no failure stored in the writer it returns. -/
def flushOk (x : RRes Bool × Writer Blob Phase) (w' : World) : Prop :=
  (∃ b, x.1 = .Ok b) ∧ NoFailSt x.2.sync_state w'

/--
`flush_partial_wp` on a healthy run: `flush_internal` with less than one page buffered returns
Ok.

Premises: those of `flush_partial_wp`, and no stored failure in the writer's sync state.
- Ok: always on a healthy run, with no failure stored in the writer it returns (`flushOk`).
- Err, panic, crash, divergence: never there.
-/
theorem flush_partial_wph (s : Writer Blob Phase) (w : World) (g : Ghost) (hinv : Inv s w g)
    (hsm : SmallTip s) (hfit : Fits s) (hnf : NoFailSt s.sync_state w) (wpp sync : Bool)
    {hs : List Buf.Handle} (hb : Bufs w (handles s ++ hs))
    {lent : List (Writer Blob Phase → M Unit)} :
    wph (Writer.flush_internal.closure_0 s wpp sync lent) { ok := flushOk } w := by
  have hsh := hinv.shape
  have hlt := hsm.len_lt hsh
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, has_flush_work_eq s wpp hsh.ps_pos, pure_bind, M.unwinding_pure]
  rw [wph_onDrops]
  cases hw : workB s wpp with
  | false =>
    simp only [Bool.false_eq_true, ite_false]
    exact wph_pure ⟨⟨false, rfl⟩, hnf⟩
  | true =>
    rw [workB_small hsh hsm, Bool.and_eq_true] at hw
    obtain ⟨rfl, hd⟩ := hw
    obtain ⟨hpos, hdirty⟩ := dirtyB_small hsh hd
    simp only [ite_true, SyncState.wait_for_pending, pure_bind, wait_for_pending_eq,
      Future.await, M.unwinding_pure]
    refine wph_bind ((waitPending_unwLe_nil _ _).wph (fun h => h)
      (wph_waitPending_cps hinv.held hinv.rel hnf _ fun w1 f1 hh1 hrel1 hset hcl1 => ?_))
    obtain ⟨g1, hr, -, -, -, -⟩ :=
      ready_after_wait hinv hsm hfit hpos hdirty hh1 hrel1 hset hcl1
    have hpsU : (⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩ : Usize) = psU s := rfl
    have hne := psU_ne_zero s hsh.ps_pos
    have hdiv : Usize.div s.buffer.len (psU s) = pure (0 : Usize) := by
      rw [PagedTip.udiv _ _ (by rw [un_psU]; exact Nat.ne_of_gt hsh.ps_pos), un_psU,
        Nat.div_eq_of_lt hlt]
      rfl
    dsimp only [Post.bindH]
    simp only [core.ops.try_trait.Try.branch, pure_bind, is_clean_eq, M.unwinding_pure]
    cases hc : cleanB (waited s.sync_state) <;>
      simp only [Bool.false_eq_true, ite_false, ite_true, WriterEnv.page_size, widen_usize_eq,
        pure_bind, PagedTip.len_eq, hpsU, hne, massert, Bool.not_false, hdiv, PathEnv.as_ref,
        M.unwinding_pure, core.option.Option.as_ref]
    all_goals (
      obtain ⟨hsh1, -⟩ := hsh.of_cells hcl1
      obtain ⟨hb1, -⟩ := Buf.frame hb (keeps_of_cells hcl1)
      have hti := hsh1.tip.with hb1
      refine wph_bind_wp (PagedTip.Laws.drain_small_wp hti
        (by rw [hsh.tip_ps]; exact hlt)) ?_ False.elim (fun _ => False.elim) False.elim
      rintro ⟨d, b'⟩ w₂ ⟨hb', hb₂, hvd, hk₂, hu₂, hr₂, hS₂, -⟩
      dsimp only at hb' hb₂ hvd
      subst hb'
      obtain ⟨hti₂, -, -⟩ := hti.frame hk₂
      refine wph_bind_wp_unw (PagedTip.Laws.partial_spec hti₂) ?_
        (fun hp => by dsimp only at hp; rw [hsh.tip_ps] at hp; omega) (fun _ => False.elim)
        False.elim
      rintro t w₃ ⟨hw₃, -, rfl⟩
      subst w₃
      have hraw : core.slice.raw_len (PagedTip.Laws.content w₂ s.buffer) = s.buffer.len := by
        show uz (PagedTip.Laws.content w₂ s.buffer).size = _
        rw [hti₂.content_size, PagedTip.uz_un]
      refine wph_bind_wp_unw (to_physical_pages_partial_wp _ d _ _ _ hb₂ hvd
        (by rw [hti₂.content_size]; exact hlt) (by rw [hraw]; exact hd)) ?_
        False.elim (fun _ => False.elim) False.elim
      rintro ⟨io, a⟩ w₄ ⟨ha, hb₄, hv₄, hk₄, hu₄, hr₄, hS₄, -⟩
      dsimp only at ha hb₄ hv₄
      subst ha
      refine wph_bind_wp_unw (Buf.bufs_is_empty hb₄) ?_ False.elim (fun _ => False.elim)
        False.elim
      rintro e w₅ ⟨rfl, x, hx, rfl⟩
      rw [hv₄, Option.some.injEq] at hx
      subst hx
      have hle : (PagedTip.Laws.content w₂ s.buffer).size ≤ psOf s := by
        rw [hti₂.content_size]; exact Nat.le_of_lt hlt
      have himg : (pageImage (psOf s) (PagedTip.Laws.content w₂ s.buffer) (oldP
          (durOf s (waited s.sync_state)))).size ≠ 0 := by
        rw [pageImage_size _ _ _ hle]; omega
      simp only [durOf, hc, ite_true, ite_false, Bool.false_eq_true] at himg
      have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
      simp only [beq_iff_eq, Bool.false_eq_true, ite_false, hgt0,
        step_add, step_off s hfit, step_cp, widen_u64_eq, step_assert s hsh,
        ite_true, sync_eq, dont_cache_eq, sync_or_dont_cache, SyncState.write_at, write_at_eq,
        pure_bind, M.unwinding_pure]
      have hle' : (PagedTip.Laws.content w₂ s.buffer).size ≤
          (WriterEnv.pageSizeOf s.cache_ref).val.toNat := hle
      rw [pageImage_size _ _ _ hle']
      simp only [Nat.add_eq_zero_iff, show (12 : Nat) ≠ 0 by decide, and_false, ite_false]
      -- The tip's handles among those that stay valid across the write.
      have hown : ∀ x ∈ handles s, x ∈ (Buf.Handle.bufs s.buffer.«prefix» ::
          Buf.Handle.mut s.buffer.tail :: hs) := by
        intro x hx
        simp only [handles, List.mem_cons, List.not_mem_nil, or_false] at hx
        rcases hx with rfl | rfl <;> simp
      have hown' : ∀ x ∈ handles s, x ∈ (Buf.Handle.bufs d :: Buf.Handle.bufs s.buffer.«prefix» ::
          Buf.Handle.mut s.buffer.tail :: hs) := fun x hx => List.mem_cons_of_mem _ (hown x hx)
      have hbw : Bufs w₅ (handles s) := by
        have h3 : Bufs w₅ ([Buf.Handle.bufs s.buffer.«prefix», Buf.Handle.mut s.buffer.tail]
            ++ hs) := Buf.forget (Buf.forget hb₄)
        exact PagedTip.Laws.forget_all (Buf.perm h3 List.perm_append_comm)
      have huw : Unmoved (handles s) w1 w₅ := fun x hx =>
        (hu₄ x (hown' x hx)).trans (hu₂ x (hown x hx))
      have hSt := hS₂.step (Buf.FootFrom.nil _ w1 w₂) hS₄
      have hcntR : CountKept (waitedW s) w1 w₅ := CountKept.of_stays_spared
        hSt hsh1.tip.bufs
        ((spared_of_keeps (keeps_mono hk₂ (foot_mono hown))).trans (hk₄.mono hown'))
      have hr5 : Ready (waitedW s) w₅ g1 := hr.move hbw huw (hr₂.trans hr₄) hcntR
      have htc : tipOf w₅ (waitedW s) = PagedTip.Laws.content w₂ s.buffer :=
        (hti₂.of_views (Buf.forget (Buf.forget hb₄)) (hu₄ _ (by simp))
          (hu₄ _ (by simp))).2
      have hvw : Buf.view w₅ (.bufs io) =
          some (imgOf (waitedW s) (tipOf w₅ (waitedW s)) (waitedW s).durable_page_state) := by
        rw [hv₄, htc]
        simp only [imgOf, waitedW, durOf, hc, ite_true, ite_false, Bool.false_eq_true]
        rfl
      cases sync
      · simp only [Bool.false_eq_true, ite_false]
        refine wph_bind (hr5.wph_write false hb₄ hvw (ks := []) (fun x hx => hown' x hx)
          (noFailSt_waited _ _) _ fun w2 g2 hb2 _ _ _ _ _ _ _ _ _ => ?_)
        dsimp only [Post.bindH]
        simp only [pure_bind, core.ops.try_trait.Try.branch, M.unwinding_pure]
        refine wph_bind_wp_unw (Buf.drop_bufs hb2)
          (fun _ _ _ => wph_pure ⟨⟨_, rfl⟩, fun t r h _ => ?_⟩) False.elim (fun _ => False.elim)
          False.elim
        simp [wrote] at h
      · simp only [ite_true]
        refine wph_bind (hr5.wph_write true hb₄ hvw (ks := []) (fun x hx => hown' x hx)
          (noFailSt_waited _ _) _ fun w2 g2 hb2 _ _ _ _ _ _ _ _ _ => ?_)
        dsimp only [Post.bindH]
        simp only [pure_bind, core.ops.try_trait.Try.branch, M.unwinding_pure]
        refine wph_bind_wp_unw (Buf.drop_bufs hb2)
          (fun _ _ _ => wph_pure ⟨⟨_, rfl⟩, fun t r h _ => ?_⟩) False.elim (fun _ => False.elim)
          False.elim
        simp [wrote] at h)

end flush

end Commonware.Proofs.PagedInv


namespace Commonware

variable {α : Type}

/-- The cleanup an unstarted future owes is a mark: it changes no healthy run. -/
theorem wph_onDrop (c : M Unit) (m : M α) (Q : Post α) (w : World) :
    wph (M.onDrop c m) Q w ↔ wph m Q w :=
  wph_congr_erase (by rw [M.erase_onDrop]) Q w

end Commonware

namespace Commonware.Proofs.PagedSync

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)

variable {w : World} {id : Nat} {f : File} {nm : BlobName}

/-- The completion a `Pending` state stores names its ticket. -/
theorem completionOf_inj {t t' : Nat} (h : completionOf t = completionOf t') : t = t' := by
  have h1 : (syncHandle t).fut = (syncHandle t').fut := congrArg (fun c : Completion => c._0.fut) h
  rw [handle_fut, handle_fut] at h1
  have h2 := congrArg (fun m : M (RRes Unit) => m.tree 0) h1
  simp only [M.tree_bind, M.wait, M.tree_lift, Prog.bind_op, Prog.op.injEq] at h2
  injection h2.1

/-- `SyncState::start_sync` stores no failure: `Clean` stays `Clean`, a `Pending` state is kept
in the same world, and `Dirty` stores the completion of a ticket just issued, with no reply. -/
theorem wp_startSyncSt_noFail {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (hnf : NoFailSt s w) :
    wp (startSyncSt s b lent) { ok := fun x w' => NoFailSt x.2 w' } w := by
  rw [(startSyncSt_unwLe s b lent).wp_eq (startSyncSt_noPanic_any s b w)]
  cases hrel with
  | clean hi hpin =>
    show wp (pure _) _ w
    rw [wp_pure]
    exact noFailSt_of_ne (fun c h => by simp at h) w
  | busy t hb hn =>
    show wp (pure _) _ w
    rw [wp_pure]
    exact hnf
  | done t r hi hr hne hlog =>
    show wp (pure _) _ w
    rw [wp_pure]
    exact hnf
  | dirty hi =>
    simp only [startSyncSt, List.map_nil, M.unwinding_nil]
    show wp (do
        let h ← M.withDrops []
          (← commonware_runtime.Blob.start_sync b)
        pure ((⟨commonware_runtime.utils.handle.Handle.await h⟩ :
            commonware_runtime.utils.handle.Handle Unit),
          SyncState.Pending (completionOfHandle h))) _ w
    rw [wp_bind_withDrops]
    rw [wp_call_await, blob_start_sync_await, wp_bind]
    show wp (M.lift (.op (.issue (.sync b.id)) .ret)) _ w
    rw [wp_op, World.exec_issue_idle hi (.sync b.id)]
    simp only [Post.bind_ok, wp_pure]
    intro t r h hr
    have ht : w.next = t := completionOf_inj (t := w.next) (SyncState.Pending.inj h)
    subst ht
    have h0 : w.reply? w.next = none := hh.fresh.reply?_none (Nat.le_refl _)
    exact absurd (hr.symm.trans h0) (by simp)

/--
`SyncState::sync` on a healthy run: Ok, and the state is not `Pending`.

Premises: `Held` and `SyncRel` of the blob in state `s`, no stored failure.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_syncSt {b : Blob} {s : SyncState} {lent : List (SyncState → M Unit)}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (hnf : NoFailSt s w) :
    wph (syncSt s b lent) { ok := fun y _ => y.1 = .Ok () ∧ ∀ c, y.2 ≠ .Pending c } w := by
  unfold syncSt
  rw [wph_onDrops]
  refine wph_bind ((waitPending_unwLe_nil _ _).wph (fun h => h)
    (wph_waitPending_cps hh hrel hnf _ fun w₁ f₁ hh₁ hrel₁ _ _ => ?_))
  have hi₁ := hrel₁.idle_waited
  dsimp only [Post.bindH]
  have hne : ∀ c, waited s ≠ .Pending c := fun c h => by cases s <;> simp [waited] at h
  cases hcl : cleanB (waited s) with
  | true =>
    simp only [ite_true]
    exact wph_pure ⟨rfl, hne⟩
  | false =>
    simp only [Bool.false_eq_true, ite_false]
    refine wph_unwinding_call_await (fun h => h) ?_
    rw [wph_call_await_drops]
    refine wph_bind (Laws.wph_blob_sync hi₁ hh₁ _ fun w₂ _ _ _ => ?_)
    exact wph_pure ⟨rfl, fun c h => by simp at h⟩

end Commonware.Proofs.PagedSync

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged.writer (Writer)

variable {w : World} {Phase : Type}

/--
`Writer::sync` with less than one page buffered on a healthy run: Ok, with no failure stored.

Premises: `Inv`, `SmallTip`, `Fits`, and no stored failure in the writer's sync state.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_sync (s : Writer Blob Phase) (g : Ghost) (hinv : Inv s w g) (hsm : SmallTip s)
    (hfit : Fits s) (hnf : NoFailSt s.sync_state w) :
    wph (Writer.sync.closure_0 s)
      { ok := fun r w' => ∃ s', r = .Ok s' ∧ NoFailSt s'.sync_state w' } w := by
  rw [sync_writer_eq]
  unfold syncW
  rw [wph_onDrop]
  have hb : Buf.Bufs w (handles s ++ []) := by rw [List.append_nil]; exact hinv.shape.tip.bufs
  refine wph_bind (wph_mono (wph_and_wp (flush_partial_spec s w g hinv hsm hfit true true)
    (flush_partial_wph s w g hinv hsm hfit hnf true true hb)) (fun x w₁ h => ?_) (fun h => h.1)
    (fun _ h => h.2) (fun h => h.1))
  obtain ⟨hpost, ⟨b, hb1⟩, hnf1⟩ := h
  dsimp only [Post.bindH]
  rw [hb1]
  cases b with
  | true => exact wph_pure ⟨_, rfl, hnf1⟩
  | false =>
    simp only [flushPost, hb1] at hpost
    obtain ⟨⟨g', hi', -⟩, -⟩ := hpost
    refine wph_bind (wph_mono (wph_syncSt hi'.held hi'.rel hnf1) (fun y w₂ hy => ?_)
      (fun h => h) (fun _ h => h) (fun h => h))
    obtain ⟨hy1, hy2⟩ := hy
    dsimp only [Post.bindH]
    rw [hy1]
    exact wph_pure ⟨_, rfl, noFailSt_of_ne hy2 w₂⟩

/--
`Writer::start_sync` with less than one page buffered on a healthy run: Ok, with no failure
stored.

Premises: as `wph_sync`.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_start_sync (s : Writer Blob Phase) (g : Ghost) (hinv : Inv s w g) (hsm : SmallTip s)
    (hfit : Fits s) (hnf : NoFailSt s.sync_state w) :
    wph (Writer.start_sync.closure_0 s)
      { ok := fun r w' => ∃ x, r = .Ok x ∧ NoFailSt x.1.sync_state w' } w := by
  rw [start_sync_writer_eq]
  unfold startSyncW
  rw [wph_onDrop]
  have hb : Buf.Bufs w (handles s ++ []) := by rw [List.append_nil]; exact hinv.shape.tip.bufs
  refine wph_bind (wph_mono (wph_and_wp (flush_partial_spec s w g hinv hsm hfit true false)
    (flush_partial_wph s w g hinv hsm hfit hnf true false hb)) (fun x w₁ h => ?_)
    (fun h => h.1) (fun _ h => h.2) (fun h => h.1))
  obtain ⟨hpost, ⟨b, hb1⟩, hnf1⟩ := h
  dsimp only [Post.bindH]
  rw [hb1]
  simp only [flushPost, hb1] at hpost
  obtain ⟨⟨g', hi', -⟩, -⟩ := hpost
  refine wph_bind_wp (wp_startSyncSt_noFail hi'.held hi'.rel hnf1) (fun y w₂ hy => ?_)
    False.elim (fun _ h => h.elim) False.elim
  exact wph_pure ⟨_, rfl, hy⟩

end Commonware.Proofs.PagedInv


namespace Commonware.Proofs.PagedSync

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open Commonware.Proofs.Paged (Plain)
open Commonware.Proofs.Metadata.Real (soleCompletion afterWait)

variable {w : World} {id : Nat} {f : File} {nm : BlobName}

/-! ## What an Ok await leaves stored, on every run -/

/-- The post of an await of a stored completion: when it returns Ok, the reply stored for its
ticket is Ok. -/
def okReply (c : Completion) : Post (RRes Unit) where
  ok r w' := r = .Ok () → ∃ t, c = completionOf t ∧ w'.reply? t = some (.unit (.Ok ()))
  crash _ := True

/--
The await of the completion that a sync state stores returns Ok only with the reply Ok stored
for its ticket, on every run.

Premises: `Held` and `SyncRel` of the blob in the state `Pending c`.
- Ok: the reply stored for the ticket of `c` is Ok. Err: nothing claimed.
- panic, divergence: never. crash: allowed.
-/
theorem wp_completion_okReply {c : Completion} (hh : Held id f nm w)
    (hrel : SyncRel id f w (.Pending c)) : wp c._0.fut (okReply c) w := by
  cases hrel with
  | busy t hb hn =>
    show wp (syncHandle t).fut (okReply (completionOf t)) w
    rw [handle_fut, Commonware.Proofs.Metadata.Real.wp_wait_single_bind hb hn]
    split
    · trivial
    · have hrep := Commonware.Proofs.Metadata.Real.afterWait_reply
        (r := .sync id) (m := f.base + f.log.length) hn
      rcases complete_sync_cases hh.plain.handle (f.base + f.log.length)
          (World.fateOf (w.tape w.pos)) [] (fun j => w.tape (w.pos + 1 + j)) with
        ⟨h1, -⟩ | ⟨e, h1, hne, -⟩
      · have h1' : (soleCompletion w (.sync id) (f.base + f.log.length)).1 = .unit (.Ok ()) := by
          unfold soleCompletion
          exact h1
        rw [h1', replyTail_ok, wp_pure]
        intro _
        refine ⟨t, rfl, ?_⟩
        rw [hrep, h1']
      · have h1' : (soleCompletion w (.sync id) (f.base + f.log.length)).1 =
            .unit (.Err e) := by
          unfold soleCompletion
          exact h1
        rw [h1', replyTail_err hne, wp_pure]
        intro h
        cases h
  | done t r hi hr hne hlog =>
    show wp (syncHandle t).fut (okReply (completionOf t)) w
    rw [handle_fut, Commonware.Proofs.Metadata.Real.wp_wait_stored_bind hi hr]
    split
    · trivial
    · cases r with
      | Ok u =>
        rw [replyTail_ok, wp_pure]
        intro _
        exact ⟨t, rfl, hr⟩
      | Err e =>
        rw [replyTail_err (by simpa using hne), wp_pure]
        intro h
        cases h

end Commonware.Proofs.PagedSync

