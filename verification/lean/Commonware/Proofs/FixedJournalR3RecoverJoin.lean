import Commonware.Proofs.FixedJournalR3PubBusy
import Commonware.Proofs.UtilsTryJoinAllAlways

/-!
# The join of the sync handles of `Writable::recover`

`Writable::recover` (blobs.rs 220-279) seals every recovered blob below the tail and awaits
`try_join_all(syncs)` over the sync handles the seals return. Each handle is ready with Ok
(the writer was `Clean`) or awaits the ticket of the sync its seal issued (`Dirty`).

`RecoverJoin` is the law the proof of `Writable::recover` takes about that join.
`recover_join` proves it over the generated `try_join_all`
(`Proofs/UtilsTryJoinAllHandles.lean`, `TryJoinAll.wp_join_handles`).

```text
 effect of the join       what it changes
 draw, yield              the oracle position
 poll or wait of ticket   the oracle position, and completions of pending requests: the disk,
                          the stored replies, the pending list, the trace
 nothing else             no issue, no cell operation, no weak access: the cells, the weak
                          memory and the views stay as they are
```

So a world predicate that these effects keep (`World.Stable Eff.TicketRead`) holds wherever the
join stops, and in every world it passes through (`recover_join_always`), also on a run that
never returns. `weakCounter_ticketRead_stable` gives one: a counter of the weak memory.
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue

/-- The handle of a started sync, `Handle<()>`. -/
abbrev SyncH : Type := commonware_runtime.utils.handle.Handle Unit

/-- A sync handle that `Writer::seal` returns, in world `w`: ready with Ok (the writer was
`Clean`), or the handle of the ticket `t` of a sync of blob handle `id` that was issued and
stands as `SyncTicket` says. -/
def SealHandle (hd : SyncH) (w : World) : Prop :=
  PagedSync.HandleOf hd .Clean ∨
    ∃ t id m v0, PagedSync.HandleOf hd (.Pending (PagedSync.completionOf t)) ∧
      SyncTicket t id m v0 w

/-- The ticket `t` is the ticket of one of the handles `hs`. -/
def TicketOf (hs : List SyncH) (t : Nat) : Prop :=
  ∃ hd ∈ hs, PagedSync.HandleOf hd (.Pending (PagedSync.completionOf t))

/-- The effects of code that issues no request. -/
def IssuesNothing : Eff → Prop
  | .issue _ => False
  | _ => True

/-- A ticket read issues nothing. -/
theorem ticketRead_issuesNothing : ∀ e, Eff.TicketRead e → IssuesNothing e := by
  intro e he
  cases e <;> first | exact he.elim | trivial

/-- `try_join_all` of the sync handles `v` and its await, as `Writable::recover` runs it: each
handle is handed to the generated function as the future that polls it (`Awaits`). -/
def joinHandles (v : alloc.vec.Vec SyncH alloc.alloc.Global) :
    M (core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global) commonware_runtime.Error) := do
  let f ← (letI : core.marker.Destruct Unit := instDestructUnit
           letI : core.marker.Destruct commonware_runtime.Error :=
             commonware_runtime.Error.instDestruct
           letI : core.iter.traits.collect.IntoIterator (alloc.vec.Vec SyncH alloc.alloc.Global) :=
             alloc.vec.instIntoIteratorVec
           commonware_utils.futures.try_join_all.try_join_all (T := Unit)
             (E := commonware_runtime.Error))
    (Commonware.Std.Awaits.mk (D := SyncH) v commonware_runtime.utils.handle.Handle.poll)
  Future.await f

/--
The join of the sync handles of `Writable::recover` (blobs.rs 253,
`try_join_all(syncs).await?`). `recover_join` proves it.

Premises: fewer than `2^57` handles, each a handle `seal` returns (`SealHandle`), and a world
predicate `S` that holds at the start and that every ticket read keeps (a draw, a wait or a
poll of a ticket, a yield: the effects of the join).

Outcomes. Ok or Err: `S` holds and no cell of the start changed. Ok: when every pending
request of the start is the request of a ticket of the handles, nothing is pending. Panic:
never. Crash: `S` holds. Divergence: allowed. A handle whose sync the oracle never completes
is polled forever, so the law is partial: it says nothing of a run that diverges.
-/
def RecoverJoin : Prop :=
  ∀ (v : alloc.vec.Vec SyncH alloc.alloc.Global) (S : World → Prop),
    World.Stable Eff.TicketRead S → ∀ (w : World), S w → v.toList.length < 2 ^ 57 →
      (∀ hd ∈ v.toList, SealHandle hd w) →
      wp (joinHandles v)
        { ok := fun r w' => S w' ∧ Buf.CellsOut [] w w' ∧
            ∀ u, r = .Ok u → (∀ q ∈ w.pending, TicketOf v.toList q.ticket) →
              w'.pending = []
          crash := fun w' => S w'
          div := True } w

/-! ## What a ticket read keeps -/

/-- A ticket read keeps the cells: when it returns and when the process dies at it. -/
theorem cells_ticketRead_stable (w0 : World) :
    World.Stable Eff.TicketRead (fun w => w.cells = w0.cells) where
  next e he _ _ _ hw hx := (World.exec_cells (fun c hc => by subst hc; exact he) hx).trans hw
  crash _ _ _ _ hw hx := (World.exec_crash_cells hx).trans hw

/-- The weak memory and the views of a world. -/
abbrev weakOf (w : World) : Weak.Mem Val × Weak.Views := (w.weak, w.views)

theorem completeAt_weakOf (w : World) (i : Nat) (fate : Option Nat) :
    weakOf (w.completeAt i fate) = weakOf w := by
  unfold World.completeAt
  split <;> rfl

theorem background_weakOf (allow : Pending → Bool) (budget : Nat) (w : World) :
    weakOf (w.background allow budget) = weakOf w := by
  induction budget generalizing w with
  | zero => rfl
  | succ n ih =>
    unfold World.background
    simp only
    split
    · rfl
    · split
      · rfl
      · rw [ih, completeAt_weakOf]
        rfl

theorem completeNow_weakOf (w : World) (t : Nat) (fate : Option Nat) :
    weakOf (w.completeNow t fate) = weakOf w := by
  unfold World.completeNow
  split
  · exact completeAt_weakOf _ _ _
  · rfl

theorem drain_weakOf (sel : Pending → Bool) (w : World) : weakOf (w.drain sel) = weakOf w := by
  unfold World.drain
  generalize w.pending.filter sel = l
  induction l generalizing w with
  | nil => rfl
  | cons q rest ih => rw [List.foldl_cons, ih, completeNow_weakOf]

theorem completeTicket_weakOf (w : World) (t : Nat) (fate : Option Nat) :
    weakOf (w.completeTicket t fate) = weakOf w := by
  unfold World.completeTicket
  split
  · rfl
  · rw [completeNow_weakOf, drain_weakOf, background_weakOf]

/-- A ticket read keeps the weak memory and the views: when it returns and when the process
dies at it. -/
theorem weakOf_ticketRead_stable (w0 : World) :
    World.Stable Eff.TicketRead (fun w => weakOf w = weakOf w0) where
  next := by
    intro e he w r w' hw hx
    cases e with
    | draw => simp only [World.exec, Exec.next.injEq] at hx; rw [← hx.2]; exact hw
    | wait t =>
      simp only [World.exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · split at hx
        · simp only [Exec.next.injEq] at hx
          rw [← hx.2, completeTicket_weakOf]
          exact (background_weakOf _ _ w).trans hw
        · exact absurd hx (by simp)
    | poll t =>
      simp only [World.exec, Exec.next.injEq] at hx
      rw [← hx.2, background_weakOf]
      exact hw
    | yield =>
      simp only [World.exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · simp only [Exec.next.injEq] at hx; rw [← hx.2]; exact hw
    | task op => rcases World.exec_task_next hx with rfl | rfl <;> exact hw
    | tls key put => obtain ⟨_, rfl⟩ := World.exec_tls_next hx; exact hw
    | _ => exact he.elim
  crash := by
    intro e he w w' hw hx
    cases e with
    | wait t =>
      simp only [World.exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact (background_weakOf _ _ w).trans hw
      · split at hx <;> exact absurd hx (by simp)
    | yield =>
      simp only [World.exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx; rw [← hx]; exact hw
      · exact absurd hx (by simp)
    | task op => rw [World.exec_task_crash hx]; exact hw
    | tls key put => exact absurd hx (World.exec_tls_ne_crash _ _ _ _)
    | draw => simp [World.exec] at hx
    | poll t => simp [World.exec] at hx
    | _ => exact he.elim

/-- A counter of the weak memory (`World.WeakCounter`, the id counter of the page cache) stays
what it is across every ticket read. -/
theorem weakCounter_ticketRead_stable {T : Type} [Commonware.Cell T] (id : Nat) (x : T) :
    World.Stable Eff.TicketRead (fun w => w.WeakCounter id x) where
  next e he w r w' hw hx := by
    have h := (weakOf_ticketRead_stable w).next e he w r w' rfl hx
    exact hw.congr (congrArg Prod.fst h) (congrArg Prod.snd h)
  crash e he w w' hw hx := by
    have h := (weakOf_ticketRead_stable w).crash e he w w' rfl hx
    exact hw.congr (congrArg Prod.fst h) (congrArg Prod.snd h)

/-! ## The proof of the join -/

theorem joinH_of_sealHandle {hd : SyncH} {w : World} (h : SealHandle hd w) :
    TryJoinAll.JoinH hd w := by
  rcases h with hc | ⟨t, id, m, v0, hp, hs⟩
  · exact .inl hc
  · exact .inr ⟨t, id, m, v0, hp, hs⟩

theorem joinHs_stable (hs : List SyncH) :
    World.Stable Eff.TicketRead (fun w => ∀ h ∈ hs, TryJoinAll.JoinH h w) where
  next e he w r w' hw hx h hm := (TryJoinAll.joinH_stable h).next e he w r w' (hw h hm) hx
  crash e he w w' hw hx h hm := (TryJoinAll.joinH_stable h).crash e he w w' (hw h hm) hx

/-- `RecoverJoin` holds of the generated `try_join_all` (see `RecoverJoin` for the statement).
The world predicate of the proof: `S`, the cells of the start, and each handle is ready or
the handle of a started sync (`TryJoinAll.JoinH`). An Ok output of every handle stores the reply
of each ticket, and a ticket with a stored reply is not pending (`TicketsOk`). -/
theorem recover_join : RecoverJoin := by
  intro v S hS w hw hlen hseal
  have hJ : World.Stable Eff.TicketRead
      (fun x => S x ∧ x.cells = w.cells ∧ ∀ h ∈ v.toList, TryJoinAll.JoinH h x) :=
    hS.and ((cells_ticketRead_stable w).and (joinHs_stable v.toList))
  unfold joinHandles
  refine TryJoinAll.wp_join_handles hJ (fun _ => rfl) v (by omega) (fun x hx => hx.2.2)
    ⟨hw, rfl, fun h hm => joinH_of_sealHandle (hseal h hm)⟩ _ trivial ?_ ?_ ?_
  · intro vs w' hj hset hout
    refine ⟨hj.1, Buf.CellsOut.of_cells hj.2.1, fun u _ hall => ?_⟩
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro q hq
    obtain ⟨hd, hmem, hho⟩ := hall q (hset.pending.subset hq)
    have hdq : hd = syncHandle q.ticket := hho
    rcases hout hd hmem with ⟨hr, _⟩ | ⟨t, x, he, hrep, _⟩
    · exact TryJoinAll.syncHandle_ne_readyH _ (hdq ▸ hr)
    · obtain rfl : t = q.ticket := TryJoinAll.syncHandle_inj (he.symm.trans hdq)
      rcases hj.2.2 hd hmem with hr | ⟨t', bid, m, v0, he', hst⟩
      · exact TryJoinAll.syncHandle_ne_readyH _ (he ▸ hr)
      · exact hst.tickets.not_pending hrep q hq rfl
  · intro e w' hj _
    exact ⟨hj.1, Buf.CellsOut.of_cells hj.2.1, fun u hu => nomatch hu⟩
  · intro w' hj _
    exact hj.1

/-! ## Every world the join passes through -/

/-- A handle that `seal` returns is made of ticket reads: the ready handle takes the budget
check, the handle of a sync awaits its ticket. -/
theorem sealHandle_ticketOnly {hd : SyncH} {w : World} (h : SealHandle hd w) :
    hd.fut.TicketOnly := by
  rcases joinH_of_sealHandle h with rfl | ⟨t, _, _, _, rfl, _⟩
  · exact commonware_runtime.utils.handle.Handle.ticketOnly_ready (.Ok ())
  · exact syncHandle_ticketOnly t

/--
The join of the sync handles of `Writable::recover` keeps a ticket-read invariant in every world
it passes through, on every run: at each draw, poll, wait and yield, also on a run that never
returns.

Premises: those of `RecoverJoin`. Fewer than `2^57` handles, each a handle `seal` returns
(`SealHandle`), and a world predicate `S` that holds at the start and that every ticket read
keeps.

Outcomes. `S` holds in every visited world, so at an Ok or Err return, at a panic (none occurs,
`recover_join`), at a crash, and at every prefix of a run that diverges. The join performs ticket
reads only (`TryJoinAll.ticketOnly_join_handles`).
-/
theorem recover_join_always (v : alloc.vec.Vec SyncH alloc.alloc.Global) (S : World → Prop)
    (hS : World.Stable Eff.TicketRead S) (w : World) (hw : S w)
    (hlen : v.toList.length < 2 ^ 57) (hseal : ∀ hd ∈ v.toList, SealHandle hd w) :
    (joinHandles v).Always S w := by
  unfold joinHandles
  exact TryJoinAll.always_join_handles (fun _ => M.within_pure ()) (fun _ => M.within_pure ()) v
    (by omega)
    (fun h hm => sealHandle_ticketOnly (hseal h hm)) hS hw

/--
`RecoverJoin` and its every-visited-world clause in one fact (`wpv`), for a caller that carries
`S` through the walk of `Writable::recover` with `wpv_bind`.

Premises: those of `RecoverJoin`.

Outcomes. Ok or Err: `S` holds and no cell of the start changed. Ok: when every pending request
of the start is the request of a ticket of the handles, nothing is pending. Panic: never.
Crash: `S` holds. Divergence: allowed. `S` holds in every world the run passes through.
-/
theorem recover_join_wpv (v : alloc.vec.Vec SyncH alloc.alloc.Global) (S : World → Prop)
    (hS : World.Stable Eff.TicketRead S) (w : World) (hw : S w)
    (hlen : v.toList.length < 2 ^ 57) (hseal : ∀ hd ∈ v.toList, SealHandle hd w) :
    wpv S (joinHandles v)
      { ok := fun r w' => S w' ∧ Buf.CellsOut [] w w' ∧
          ∀ u, r = .Ok u → (∀ q ∈ w.pending, TicketOf v.toList q.ticket) →
            w'.pending = []
        crash := fun w' => S w'
        div := True } w :=
  ⟨recover_join v S hS w hw hlen hseal, recover_join_always v S hS w hw hlen hseal⟩

end Commonware.Proofs.FixedJournal.R3Pub
