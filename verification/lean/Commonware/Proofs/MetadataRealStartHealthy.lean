import Commonware.Proofs.MetadataRealSyncHealthy
import Commonware.Proofs.MetadataRealStarted
import Commonware.Proofs.PagedWriterHealthy

/-!
# `start_sync` and the await of its handle on a healthy run

On a healthy run (`M.Healthy`) no storage request fails and the process is not killed.

```text
 start_sync s    await a kept completion, whose stored reply is Ok, then write_next_version
                 with pipelined = true (write_wph at true): Ok (s', h), with h the ready
                 handle and nothing kept, or the handle of the sync it issued, still pending
 await h         the ready handle: Ok at once. The handle of the issued sync: the wait of
                 the one pending request, which completes without injected failure: Ok
```

The healthy facts say nothing of panic and divergence: the safety clauses
`start_sync_clauseD` and `await_clauseD` exclude both (`Safety.startAwait_safe`, generic over the
instance). `realSpecFull` combines the two into the clause `start_sync_ok` of `Spec`
(`Interface/MetadataSpec.lean`).
-/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open Commonware.Proofs.Metadata.Real.Healthy (okRes okWp write_wph wph_erase)
open Commonware.Proofs.PagedSync (okIs wph_await_ready)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata Inner)

variable {a : View U64 V64 Unit} {s : Store} {w : World}

/-- What `start_sync` leaves on a healthy run: Ok, with the ready handle and no kept completion,
or with a handle of a ticket while a request is pending. Never an error or a crash. Panic and
divergence are left to the safety clause. -/
def okStart : Post (core.result.Result (Store × SyncHandle) MError) where
  ok r w' := ∃ x, r = .Ok x ∧ ((x.2 = readyHandle ∧ x.1._0.state.pending = none) ∨
    ∃ t, x.2 = syncHandle t ∧ w'.pending ≠ [])
  panic := True
  crash _ := False
  div := True

/-- `start_sync` on a live idle handle whose store fits one blob page, with room for one more
version, on a healthy run: Ok (`okStart`). -/
theorem start_wph_idle (s : Store) (w : World) (hl : LiveIdle s w) (hsm : Small s._0)
    (hroom : 0 < (absOf s).headroom) : wph (Metadata.start_sync.closure_0 s) okStart w := by
  have hr : s._0.state.next_version.toNat + 1 < 2 ^ 64 := by
    simp only [absOf] at hroom
    omega
  unfold Metadata.start_sync.closure_0 Inner.start_sync Inner.start_sync.closure_0
    Inner.wait_for_pending Inner.write_next_version
  simp only [M.onDrops_bind, M.onDrops_pure_bind, Healthy.wph_onDrops_iff, Future.await,
    bind_assoc, pure_bind, wait_idle _ hl.quiet, branch_ok]
  refine wph_bind (wph_mono (write_wph true s._0 w hl hsm hr) ?_ (fun _ => trivial)
    (fun _ h => h.elim) (fun _ => trivial))
  rintro ⟨r, s'⟩ w' hr'
  rcases hr' with ⟨rfl, hq⟩ | ⟨t, rfl, hp⟩
  · show wph _ okStart w'
    simp only [branch_ok, pure_bind]
    exact wph_pure ⟨_, rfl, .inl ⟨rfl, hq⟩⟩
  · show wph _ okStart w'
    simp only [branch_ok, pure_bind]
    exact wph_pure ⟨_, rfl, .inr ⟨t, rfl, hp⟩⟩

/-- `start_sync` from a handle of `RealRepD` whose entries fit one page, with room, on a
healthy run: Ok (`okStart`). A kept completion whose reply is stored Ok is awaited first. -/
theorem start_wph (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wph (call ((realOps Storage U64 V64 Unit).start_sync s)) okStart w := by
  show wph (Metadata.start_sync.closure_0 s) _ w
  rcases h with h | ⟨t, hd, h⟩
  · exact start_wph_idle s w h.1 (small_of_fits h.1.valid (h.2.1 ▸ hf))
      (by have := h.2.2.2.1; omega)
  · rw [wph_erase (start_sync_some_erase hd.stored)]
    refine wph_await_done hd.idle hd.reply _ ?_
    have h1 := h.skip 1
    exact start_wph_idle (quietS s) (w.skip 1) h1.1 (small_of_fits h1.1.valid (h1.2.1 ▸ hf))
      (by have := h1.2.2.2.1; omega)

/-- The await of the handle of a busy store on a healthy run: the one pending request completes
without injected failure, and the await returns Ok. -/
theorem await_busy_wph {t : Nat} {f : File} (hb : BusyAt s w t f) :
    wph (commonware_runtime.utils.handle.Handle.await (syncHandle t))
      (okIs (.Ok () : RRes Unit)) w := by
  show wph (completionOf t).fut _ w
  intro hH
  have hH' : ((completionOf t).fut >>= pure).Healthy w := by rw [bind_pure]; exact hH
  rw [completion_fut, bind_assoc] at hH'
  have h0 : w.tape w.pos = 0 :=
    (World.execOk_wait_single hb.inflight).mp (M.Healthy.op_bind (e := .wait t) hH')
  have h := hb.wp_completion pure (okIs (.Ok () : RRes Unit))
  rw [bind_pure] at h
  rw [h]
  simp only [h0, Nat.zero_ne_one, ite_false, ite_true, wp_pure]
  rfl

/-- The await of the handle that `start_sync` returned on a healthy run: Ok. The healthy facts of
`start_sync` exclude a failed sync: a failed one keeps a completion and leaves nothing
pending. -/
theorem await_wph {x : Store × SyncHandle} (hs : RealStarted a x.1 x.2 w)
    (hx : (x.2 = readyHandle ∧ x.1._0.state.pending = none) ∨
      ∃ t, x.2 = syncHandle t ∧ w.pending ≠ []) :
    wph (commonware_runtime.utils.handle.Handle.await x.2) (okIs (.Ok () : RRes Unit)) w := by
  obtain ⟨-, -, -, -, hcase⟩ := hs
  rcases hcase with ⟨t, f, hb, he, -⟩ | ⟨t, f, e, hx', he⟩ | ⟨-, he⟩
  · rw [he]
    exact await_busy_wph hb
  · exfalso
    rcases hx with ⟨-, hq⟩ | ⟨-, -, hp⟩
    · rw [hx'.started.stored] at hq
      cases hq
    · exact hp hx'.idle
  · rw [he]
    exact wph_await_ready (.Ok ()) w

/-- `start_sync`, then the await of its handle, from a handle of `RealRepD` whose entries fit
one page, with room: Ok on a healthy run. -/
theorem start_await_wph
    (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wph (startAwait (Ops.pub (realOps Storage U64 V64 Unit)) s) okRes w := by
  unfold startAwait
  refine wph_bind (wph_mono (wph_and_wp (start_sync_clauseD a s w h hf hr).1
    (start_wph a s w h hf hr)) ?_ (fun _ => trivial) (fun _ h => h.2.elim) (fun _ => trivial))
  rintro r w' ⟨hst, x, rfl, hx⟩
  show wph (commonware_runtime.utils.handle.Handle.await x.2 >>= _) okRes w'
  refine wph_bind (wph_mono (await_wph hst hx) ?_ (fun _ => trivial) (fun _ h => h.elim)
    (fun _ => trivial))
  rintro r' w'' rfl
  exact wph_pure ⟨_, rfl⟩

end Commonware.Proofs.Interface.Metadata.Real
