import Commonware.Runtime.SyncFileLaws
import Commonware.Runtime.WorldCrashLaws
import Commonware.Core.TicketsOk

/-!
# The handle of a started sync

`Blob::start_sync` issues a sync and returns its ticket as a handle. This file says what
awaiting or polling that handle means in every world, with any other requests pending and
any other tasks running.

```text
 issue (sync id) in a world where blob id completed m mutations and shows v0
        |
        v                                            SyncTicket t id m v0 w, in every later w
 pending   the request is in flight                  no reply yet, the mark is in the log or
        |                                            a later sync folded past it
        +--> reply Ok    every mutation below m is durable, now and in every later world:
        |                the mutation counter is at least m, the durable bytes are v0 with a
        |                prefix of the later mutations replayed (File.After)
        +--> reply Err   nothing is promised. The log is as it was
```

- `SyncTicket.of_issue`: the invariant holds right after the issue.
- `syncTicket_stable`: every effect of every task keeps it.
- `wp_awaitUnit_sync`, `wp_poll_awaitUnit_sync`: an await returns the stored reply or dies, a
  poll returns it or says pending. Neither panics or hangs.
- `SyncTicket.durable`: what an Ok reply means for the bytes.
- `liveBase_stable`: the mutation counter of a live handle never decreases.
-/

namespace Commonware.Runtime

open Commonware

/-! ## One completion on the disk -/

/-- A sync through a live handle makes the log below its mark durable, or fails without effect. -/
theorem complete_sync_cases {d : Disk} {id : Nat} {f : File} (hf : d.handle? id = some f)
    (mark : Nat) (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    ((d.complete (.sync id) mark fate inflight choice).1 = .unit (.Ok ()) ∧
      (d.complete (.sync id) mark fate inflight choice).2.1 =
        d.setFile id (f.settle (mark - f.base))) ∨
    ∃ e, (d.complete (.sync id) mark fate inflight choice).1 = .unit (.Err e) ∧
      e ≠ .invalidHandle ∧ (d.complete (.sync id) mark fate inflight choice).2.1 = d := by
  simp only [Disk.complete, Disk.completeSync, hf]
  repeat' split
  all_goals simp

/-- A live handle has a version on a disk whose unfinished names have no handle. -/
theorem Disk.version_of_handle {d : Disk} (hu : d.unfinishedEmpty) {id : Nat} {f : File}
    (hf : d.handle? id = some f) : f.version ≠ none := by
  obtain ⟨hfile, hl⟩ := Disk.handle?_some hf
  exact fun hv => hl (hu id f hfile hv).2.2

/--
The mutation counter of a live handle never decreases across a completion, and neither does
the number of its completed mutations.
-/
theorem Disk.complete_base_le {d : Disk} (hu : d.unfinishedEmpty) {id : Nat} {f : File}
    (hf : d.handle? id = some f) (req : Request) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ f', (d.complete req mark fate inflight choice).2.1.handle? id = some f' ∧
      f.base ≤ f'.base ∧ f.count ≤ f'.count := by
  obtain ⟨f', hf', hs⟩ := (d.complete_evolves req mark fate inflight choice).handle hf
  exact ⟨f', hf', hs.data.base_le (d.version_of_handle hu hf)⟩

/-! ## The state of a sync ticket -/

/--
Where the sync of ticket `t` on blob `id` with mark `m` stands. `v0` is what the blob showed
at the issue.
-/
inductive SyncState (t id m : Nat) (v0 : Bytes) (w : World) : Prop
  /-- The request is in flight. The mark is in the log, or a later sync folded past it. -/
  | pending (hp : (⟨t, .sync id, m⟩ : Pending) ∈ w.pending)
      (hf : ∃ f later, w.disk.handle? id = some f ∧
        (f.Before m v0 later ∨ f.After m v0 later))
  /-- The reply is Ok. Every mutation below the mark is durable. -/
  | ok (hr : w.reply? t = some (.unit (.Ok ())))
      (hf : ∃ f later, w.disk.handle? id = some f ∧ f.After m v0 later)
  /-- The reply is an error. Nothing is promised. -/
  | err (e : Error) (hr : w.reply? t = some (.unit (.Err e))) (he : e ≠ .invalidHandle)

/--
The invariant of a started sync: the world is one a run can reach (`TicketsOk`, unfinished
names have no handle) and the ticket is in one of the three states of `SyncState`.
-/
structure SyncTicket (t id m : Nat) (v0 : Bytes) (w : World) : Prop where
  tickets : w.TicketsOk
  shape : w.disk.unfinishedEmpty
  state : SyncState t id m v0 w

end Commonware.Runtime

namespace Commonware.Runtime

open Commonware

variable {t id m : Nat} {v0 : Bytes} {w w' : World}

/-! ## Every step keeps the invariant -/

private theorem pending_unique {l : List Pending} (hn : (l.map (·.ticket)).Nodup) {p q : Pending}
    (hp : p ∈ l) (hq : q ∈ l) (ht : p.ticket = q.ticket) : p = q := by
  induction l with
  | nil => cases hp
  | cons a rest ih =>
    rw [List.map_cons, List.nodup_cons] at hn
    rcases List.mem_cons.mp hp with rfl | hp' <;> rcases List.mem_cons.mp hq with rfl | hq'
    · rfl
    · exact absurd (ht ▸ List.mem_map_of_mem (f := (·.ticket)) hq') hn.1
    · exact absurd (ht ▸ List.mem_map_of_mem (f := (·.ticket)) hp') hn.1
    · exact ih hn.2 hp' hq'

private theorem handle_setFile {d : Disk} {id : Nat} {f g : File} (hf : d.handle? id = some f)
    (hl : g.lease = f.lease) : (d.setFile id g).handle? id = some g := by
  obtain ⟨hfile, hlease⟩ := Disk.handle?_some hf
  simp [Disk.handle?, Disk.files_setFile_self hfile, hl, hlease]

theorem SyncTicket.completeAt (h : SyncTicket t id m v0 w) (i : Nat) (fate : Option Nat) :
    SyncTicket t id m v0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    have hpm : p ∈ w.pending := List.mem_of_getElem? hp
    refine ⟨h.tickets.completeAt i fate, ?_, ?_⟩
    · rw [hd]
      exact Disk.unfinishedEmpty_complete h.shape _ _ _ _ _
    have hev := w.disk.complete_evolves p.req p.mark fate ((w.pending.eraseIdx i).map (·.req))
      (fun j => w.peek j)
    cases h.state with
    | pending hmem hf =>
      obtain ⟨f, later, hf, hsince⟩ := hf
      have hv := w.disk.version_of_handle h.shape hf
      by_cases hpt : p.ticket = t
      · have hpe : p = ⟨t, .sync id, m⟩ := pending_unique h.tickets.nodup hpm hmem hpt
        have hnone := h.tickets.apart p hpm
        have hreply : (w.completeAt i fate).reply? t = some (w.disk.complete p.req p.mark fate
            ((w.pending.eraseIdx i).map (·.req)) (fun j => w.peek j)).1 := by
          unfold World.reply? at hnone ⊢
          rw [Option.map_eq_none_iff, hpt] at hnone
          simp [World.completeAt, hp, List.find?_append, hnone, hpt]
        rw [hpe] at hreply hd
        rcases complete_sync_cases hf m fate ((w.pending.eraseIdx i).map (·.req))
          (fun j => w.peek j) with ⟨hok, hdisk⟩ | ⟨e, herr, he, -⟩
        · refine .ok (hreply.trans (congrArg some hok)) ⟨f.settle (m - f.base), later, ?_, ?_⟩
          · rw [hd, hdisk]
            exact handle_setFile hf rfl
          · rcases hsince with hb | ha
            · exact hb.settle_mark
            · exact ha.settle _
        · exact .err e (hreply.trans (congrArg some herr)) he
      · have hours : (⟨t, .sync id, m⟩ : Pending) ∈ (w.completeAt i fate).pending := by
          rw [hpend]
          obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hmem
          refine List.mem_eraseIdx_iff_getElem?.mpr ⟨j, fun hji => hpt ?_, hj⟩
          rw [hji, hp] at hj
          cases hj
          rfl
        obtain ⟨f', hf', hstep⟩ := hev.handle hf
        have hin : ∃ r ∈ (w.pending.eraseIdx i).map (·.req), r.blob? = some id :=
          ⟨.sync id, List.mem_map.mpr ⟨_, hpend ▸ hours, rfl⟩, rfl⟩
        refine .pending hours ?_
        rcases hsince with hb | ha
        · obtain ⟨more, hmore⟩ := hb.step hstep.data hv hin
          exact ⟨f', later ++ more, hd ▸ hf', hmore⟩
        · obtain ⟨more, hmore⟩ := ha.step hstep.data hv
          exact ⟨f', later ++ more, hd ▸ hf', .inr hmore⟩
    | ok hr hf =>
      obtain ⟨f, later, hf, ha⟩ := hf
      obtain ⟨f', hf', hstep⟩ := hev.handle hf
      obtain ⟨more, hmore⟩ := ha.step hstep.data (w.disk.version_of_handle h.shape hf)
      exact .ok (World.reply?_completeAt w i fate t _ hr) ⟨f', later ++ more, hd ▸ hf', hmore⟩
    | err e hr he => exact .err e (World.reply?_completeAt w i fate t _ hr) he

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {t id m : Nat} {v0 : Bytes} {w w' : World}

/-- The state of a sync ticket depends on the disk, the pending requests and the replies. -/
theorem SyncState.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (hdone : w'.done = w.done) (h : SyncState t id m v0 w) : SyncState t id m v0 w' := by
  have hr : ∀ u, w'.reply? u = w.reply? u := fun u => by unfold World.reply?; rw [hdone]
  cases h with
  | pending hmem hf => exact .pending (hp ▸ hmem) (hd ▸ hf)
  | ok hrep hf => exact .ok ((hr t).trans hrep) (hd ▸ hf)
  | err e hrep he => exact .err e ((hr t).trans hrep) he

theorem SyncTicket.draw (h : SyncTicket t id m v0 w) : SyncTicket t id m v0 w.draw.2 :=
  ⟨h.tickets.draw, h.shape, SyncState.congr (w := w) (w' := w.draw.2) rfl rfl rfl h.state⟩

theorem SyncTicket.background (h : SyncTicket t id m v0 w) (allow : Pending → Bool)
    (budget : Nat) : SyncTicket t id m v0 (w.background allow budget) := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold World.background
    simp only
    split
    · exact h
    · split
      · exact h.draw
      · exact ih (h.draw.draw.completeAt _ _)

theorem SyncTicket.completeNow (h : SyncTicket t id m v0 w) (u : Nat) (fate : Option Nat) :
    SyncTicket t id m v0 (w.completeNow u fate) := by
  unfold World.completeNow
  split
  · exact h.completeAt _ _
  · exact h

theorem SyncTicket.drain (h : SyncTicket t id m v0 w) (sel : Pending → Bool) :
    SyncTicket t id m v0 (w.drain sel) :=
  World.foldl_preserves (fun v : World => SyncTicket t id m v0 v) _
    (fun _ q hv => hv.completeNow q.ticket none) _ w h

theorem SyncTicket.completeTicket (h : SyncTicket t id m v0 w) (u : Nat) (fate : Option Nat) :
    SyncTicket t id m v0 (w.completeTicket u fate) := by
  unfold World.completeTicket
  split
  · exact h
  · exact ((h.background _ _).drain _).completeNow _ _

/--
Every effect of every task keeps the invariant of a started sync: when it returns and when
the process dies at it. Other tasks may issue and complete any requests, on this blob too.
-/
theorem syncTicket_stable (t id m : Nat) (v0 : Bytes) :
    World.Stable (fun _ => True) (SyncTicket t id m v0) where
  next := by
    intro e _ w r w' hw hx
    cases e with
    | draw =>
      simp only [World.exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hw.draw
    | emit ev =>
      simp only [World.exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact ⟨⟨hw.tickets.done, hw.tickets.pending, hw.tickets.nodup, hw.tickets.apart⟩,
        hw.shape, SyncState.congr (w := w) (w' := w.emit ev) rfl rfl rfl hw.state⟩
    | issue q =>
      have hb := hw.background (fun _ => true) w.pending.length
      refine exec_issue_preserves (P := SyncTicket t id m v0) hx ?_ fun v i fate h =>
        h.completeAt i fate
      refine ⟨hb.tickets.issue q _, hb.shape, ?_⟩
      cases hb.state with
      | pending hmem hf => exact .pending (List.mem_append_left _ hmem) hf
      | ok hrep hf => exact .ok hrep hf
      | err e hrep he => exact .err e hrep he
    | wait u =>
      simp only [World.exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · split at hx
        · simp only [Exec.next.injEq] at hx
          rw [← hx.2]
          exact (hw.background _ _).draw.completeTicket _ _
        · exact absurd hx (by simp)
    | poll u =>
      simp only [World.exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hw.background _ _
    | cell c =>
      obtain ⟨cs, -, rfl⟩ := World.exec_cell_next hx
      exact ⟨⟨hw.tickets.done, hw.tickets.pending, hw.tickets.nodup, hw.tickets.apart⟩,
        hw.shape, SyncState.congr (w := w) (w' := { w with cells := cs }) rfl rfl rfl hw.state⟩
    | yield => rw [World.exec_yield_next hx]; exact hw.draw
    | task op =>
      rcases World.exec_task_next hx with rfl | rfl
      · exact hw.draw
      · exact hw
    | weak q o =>
      obtain ⟨m', vs, rfl⟩ := World.exec_weak_next hx
      exact ⟨⟨hw.tickets.done, hw.tickets.pending, hw.tickets.nodup, hw.tickets.apart⟩, hw.shape,
        SyncState.congr (w := w) (w' := { w with weak := m', views := vs }) rfl rfl rfl hw.state⟩
    | tls key put =>
      obtain ⟨ls, rfl⟩ := World.exec_tls_next hx
      exact ⟨⟨hw.tickets.done, hw.tickets.pending, hw.tickets.nodup, hw.tickets.apart⟩, hw.shape,
        SyncState.congr (w := w) (w' := { w with trace := ls }) rfl rfl rfl hw.state⟩
  crash := by
    intro e _ w w' hw hx
    cases e with
    | wait u =>
      simp only [World.exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact (hw.background _ _).draw
      · split at hx <;> exact absurd hx (by simp)
    | cell c => exact absurd hx (World.exec_cell_ne_crash c w w')
    | yield => rw [World.exec_yield_crash hx]; exact hw.draw
    | task op => rw [World.exec_task_crash hx]; exact hw.draw
    | tls key put => exact absurd hx (World.exec_tls_ne_crash _ _ _ _)
    | _ => simp [World.exec] at hx

/--
The invariant of a started sync holds wherever a computation stops, on every schedule, where it
has a meaning.
-/
theorem wpd_syncTicket {α : Type} (mc : M α) (h : SyncTicket t id m v0 w) :
    wpd mc { ok := fun _ w' => SyncTicket t id m v0 w', panic := True,
             crash := fun w' => SyncTicket t id m v0 w', div := True } w :=
  wpd_within (syncTicket_stable t id m v0) (M.within_true mc) h

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {t id m : Nat} {v0 : Bytes} {w w' : World}

/-! ## From the issue on -/

/-- A disk predicate that every completion keeps is kept by background completions. -/
theorem background_disk (R : Disk → Prop)
    (hR : ∀ (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat) (inflight : List Request)
      (choice : Nat → Nat), R d → R (d.complete req mark fate inflight choice).2.1)
    (allow : Pending → Bool) (budget : Nat) (w : World) (h : R w.disk) :
    R (w.background allow budget).disk := by
  refine background_preserves (fun v => R v.disk) (fun v v' hd _ hv => hd ▸ hv)
    (fun v i fate hv => ?_) allow budget w h
  cases hp : v.pending[i]? with
  | none =>
    have hw : v.completeAt i fate = v := by simp [World.completeAt, hp]
    rw [hw]
    exact hv
  | some p =>
    rw [(World.completeAt_disk v i fate p hp).1]
    exact hR _ _ _ _ _ _ hv

/--
The invariant holds right after the issue of a sync through a live handle. The mark is the
number of mutations the blob has completed and `v0` is what the blob shows, both in the world
the issue returns.
-/
theorem SyncTicket.of_issue (ht : w.TicketsOk) (hs : w.disk.unfinishedEmpty)
    (hf : (w.disk.handle? id).isSome) (hx : w.exec (.issue (.sync id)) = .next t w') :
    ∃ f, w'.disk.handle? id = some f ∧ SyncTicket t id f.count f.visible w' := by
  obtain ⟨-, hd, hp⟩ := exec_issue_inv hx
  have hb := background_disk (fun d => (d.handle? id).isSome ∧ d.unfinishedEmpty)
    (fun d req mark fate inflight choice h =>
      ⟨Disk.complete_handle_isSome h.1 req mark fate inflight choice,
        Disk.unfinishedEmpty_complete h.2 req mark fate inflight choice⟩)
    (fun _ => true) w.pending.length w ⟨hf, hs⟩
  obtain ⟨f, hf1⟩ := Option.isSome_iff_exists.mp hb.1
  have hmark : (beforeIssue w).disk.mark (.sync id) = f.count := by
    simp [Disk.mark, (Disk.handle?_some hf1).1, File.count]
  refine ⟨f, hd ▸ hf1,
    World.ticketsOk_stable.next (.issue (.sync id)) trivial w t w' ht hx, hd ▸ hb.2, ?_⟩
  refine .pending ?_ ⟨f, [], hd ▸ hf1, .inl f.before_at_issue⟩
  rw [hp, hmark]
  exact List.mem_append_right _ (List.mem_singleton.mpr rfl)

/-! ## Reading the invariant -/

/-- The ticket of a started sync is issued in every later world. -/
theorem SyncTicket.issued (h : SyncTicket t id m v0 w) : w.Issued t := by
  cases h.state with
  | pending hmem _ => exact .inl ⟨_, hmem, rfl⟩
  | ok hr _ => exact .of_reply hr
  | err e hr _ => exact .of_reply hr

/-- The reply of a started sync, once there is one, is Ok or an error of the runtime. -/
theorem SyncTicket.reply_cases (h : SyncTicket t id m v0 w) :
    w.reply? t = none ∨ w.reply? t = some (.unit (.Ok ())) ∨
      ∃ e, e ≠ .invalidHandle ∧ w.reply? t = some (.unit (.Err e)) := by
  cases h.state with
  | pending hmem _ => exact .inl (h.tickets.apart _ hmem)
  | ok hr _ => exact .inr (.inl hr)
  | err e hr he => exact .inr (.inr ⟨e, he, hr⟩)

/--
What an Ok reply means. The handle is live, and every mutation that completed before the
issue is durable: `later` lists the mutations that completed since, the durable bytes are `v0`
with a prefix of them replayed, and the log holds the rest.
-/
theorem SyncTicket.of_ok (h : SyncTicket t id m v0 w) (hr : w.reply? t = some (.unit (.Ok ()))) :
    ∃ f later, w.disk.handle? id = some f ∧ f.After m v0 later := by
  cases h.state with
  | pending hmem _ =>
    have := h.tickets.apart _ hmem
    rw [hr] at this
    cases this
  | ok _ hf => exact hf
  | err e hrep he =>
    rw [hr] at hrep
    cases hrep

/--
The bytes behind an Ok reply. The mutation counter of the blob is at least the mark. Every
crash content of the blob is `v0` with the later mutations replayed and cut, where the number
of later mutations is the growth of the mutation count. With no later mutation the durable
bytes are exactly `v0` and the log is empty.
-/
theorem SyncTicket.durable (h : SyncTicket t id m v0 w)
    (hr : w.reply? t = some (.unit (.Ok ()))) :
    ∃ f later, w.disk.handle? id = some f ∧ m ≤ f.base ∧ m + later.length = f.count ∧
      (∀ c, crashContents f.durable f.log c → crashContents v0 later c) ∧
      (f.count = m → f.durable = v0 ∧ f.log = []) := by
  obtain ⟨f, later, hf, ha⟩ := h.of_ok hr
  exact ⟨f, later, hf, ha.base_le, ha.count, fun _ hc => ha.crashContents hc,
    fun hc => ⟨(ha.of_count hc).1, (ha.of_count hc).2.1⟩⟩

/-- After an Ok reply the mutation counter of the blob is at least the mark. -/
theorem SyncTicket.base_le (h : SyncTicket t id m v0 w)
    (hr : w.reply? t = some (.unit (.Ok ()))) {f : File} (hf : w.disk.handle? id = some f) :
    m ≤ f.base := by
  obtain ⟨g, later, hg, ha⟩ := h.of_ok hr
  rw [hf] at hg
  cases hg
  exact ha.base_le

/--
The strongest clean form. After an Ok reply, when no mutation of the blob completed since the
issue, the durable bytes are the bytes the blob showed at the issue and nothing is logged.
-/
theorem SyncTicket.durable_eq (h : SyncTicket t id m v0 w)
    (hr : w.reply? t = some (.unit (.Ok ()))) {f : File} (hf : w.disk.handle? id = some f)
    (hc : f.count = m) : f.durable = v0 ∧ f.log = [] := by
  obtain ⟨g, later, hg, ha⟩ := h.of_ok hr
  rw [hf] at hg
  cases hg
  exact ⟨(ha.of_count hc).1, (ha.of_count hc).2.1⟩

end Commonware.Runtime


namespace World

open Commonware Commonware.Runtime

variable {w : World} {t : Nat}

/-! ## An await of an issued ticket never hangs -/

/-- Completing an issued ticket now leaves a reply stored under it. -/
theorem Issued.reply_completeNow (h : w.Issued t) (fate : Option Nat) :
    ((w.completeNow t fate).reply? t).isSome := by
  unfold World.completeNow
  split
  · rename_i idx hidx
    obtain ⟨hlt, hq, -⟩ := List.findIdx?_eq_some_iff_getElem.mp hidx
    have hqt : w.pending[idx].ticket = t := by simpa using hq
    simp [World.completeAt, List.getElem?_eq_getElem hlt, World.reply?, List.find?_append, hqt]
  · rename_i hidx
    rcases h with ⟨q, hq, hqt⟩ | h
    · have := List.findIdx?_eq_none_iff.mp hidx q hq
      simp [hqt] at this
    · exact h

/-- Completing an issued ticket leaves a reply stored under it. -/
theorem Issued.reply_completeTicket (h : w.Issued t) (fate : Option Nat) :
    ((w.completeTicket t fate).reply? t).isSome := by
  unfold World.completeTicket
  split
  · rename_i hfind
    rcases h with ⟨p, hp, hpt⟩ | h
    · have := List.find?_eq_none.mp hfind p hp
      simp [hpt] at this
    · exact h
  · exact Issued.reply_completeNow ((h.background _ _).drain _) fate

/-- A wait on an issued ticket returns or the process dies at it. It never hangs. -/
theorem exec_wait_ne_hang (h : w.Issued t) : w.exec (.wait t) ≠ .hang := by
  simp only [exec]
  split
  · simp
  · have hs := (h.background (fun p => p.ticket != t) w.pending.length)
    have hr := Issued.reply_completeTicket
      (w := (w.background (fun p => p.ticket != t) w.pending.length).draw.2)
      (Or.elim hs (fun ⟨p, hp, hpt⟩ => .inl ⟨p, hp, hpt⟩) .inr)
      (if (w.background (fun p => p.ticket != t) w.pending.length).draw.1 = 0 then none
        else some ((w.background (fun p => p.ticket != t) w.pending.length).draw.1 - 2))
    obtain ⟨x, hx⟩ := Option.isSome_iff_exists.mp hr
    rw [hx]
    simp

end World


namespace Commonware.Runtime

open Commonware

variable {t id m : Nat} {v0 : Bytes} {w w' : World}

/-! ## Awaiting and polling the handle -/

/--
What a wait on the ticket of a started sync returns: the reply that is stored under the ticket
in the world it leaves, which is Ok or an error of the runtime, never a reply of another kind.
-/
theorem SyncTicket.exec_wait (h : SyncTicket t id m v0 w) {x : Reply}
    (hx : w.exec (.wait t) = .next x w') :
    SyncTicket t id m v0 w' ∧ w'.reply? t = some x ∧
      ∃ r, x = .unit r ∧ r ≠ .Err .invalidHandle := by
  have h' := (syncTicket_stable t id m v0).next (.wait t) trivial w x w' h hx
  have hrep := World.exec_wait_reply hx
  refine ⟨h', hrep, ?_⟩
  rcases h'.reply_cases with hn | hok | ⟨e, he, herr⟩
  · rw [hrep] at hn
    cases hn
  · rw [hrep] at hok
    cases hok
    exact ⟨_, rfl, fun hc => by cases hc⟩
  · rw [hrep] at herr
    cases herr
    exact ⟨_, rfl, fun hc => he (by cases hc; rfl)⟩

/--
The rule for awaiting the handle of a started sync, in every world. The await returns the
reply stored under the ticket, or the process dies at it. It never panics and never hangs.
-/
theorem wp_awaitUnit_sync (h : SyncTicket t id m v0 w) (Q : Post (Res Unit)) :
    wp (awaitUnit t) Q w =
      ((∀ r w', w.exec (.wait t) = .next (.unit r) w' → Q.ok r w') ∧
        ∀ w', w.exec (.wait t) = .crash w' → Q.crash w') := by
  rw [wp_awaitUnit_exec]
  cases hx : w.exec (.wait t) with
  | next x w1 =>
    obtain ⟨-, -, r, rfl, hr⟩ := h.exec_wait hx
    simp [hr]
  | crash w1 => simp
  | hang => exact absurd hx (World.exec_wait_ne_hang h.issued)

/--
An await of the handle of a started sync keeps the invariant and returns the stored reply.
With `SyncTicket.durable` an Ok result says what is durable in the world it returns in.
-/
theorem wp_awaitUnit_sync_spec (h : SyncTicket t id m v0 w) :
    wp (awaitUnit t)
      { ok := fun r w' => SyncTicket t id m v0 w' ∧ w'.reply? t = some (.unit r),
        crash := fun w' => SyncTicket t id m v0 w' } w := by
  rw [wp_awaitUnit_sync h]
  refine ⟨fun r w' hx => ⟨(h.exec_wait hx).1, (h.exec_wait hx).2.1⟩, fun w' hx => ?_⟩
  exact (syncTicket_stable t id m v0).crash (.wait t) trivial w w' h hx

/--
One poll of the handle of a started sync, in every world. It is pending with the same handle,
or ready with the stored reply, leaving the spent handle. Pending says nothing about the ticket: the scheduling draw of
the poll can answer pending after the reply was stored. A poll never dies, never panics and
never hangs.
-/
theorem wp_poll_awaitUnit_sync (h : SyncTicket t id m v0 w) :
    wp (Future.poll (awaitUnit t))
      { ok := fun x w' => SyncTicket t id m v0 w' ∧
          (x = (none, awaitUnit t) ∨
            ∃ r, x = (some r, M.unreachable) ∧ w'.reply? t = some (.unit r)) } w := by
  have hd := h.draw
  have hb := hd.background (fun _ => true) w.draw.2.pending.length
  rw [wp_poll_awaitUnit]
  refine ⟨fun _ => ⟨hd, .inl rfl⟩, fun _ _ => ⟨hb, .inl rfl⟩,
    fun r _ hrep _ => ⟨hb, .inr ⟨r, rfl, hrep⟩⟩, fun reply _ hrep hbad => ?_⟩
  rcases hb.reply_cases with hn | hok | ⟨e, he, herr⟩
  · rw [hrep] at hn
    cases hn
  · rw [hrep] at hok
    cases hok
    cases hbad _ rfl
  · rw [hrep] at herr
    cases herr
    exact he (by cases hbad _ rfl; rfl)

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {t id m : Nat} {v0 : Bytes} {w w' : World}

/-! ## Starting a sync, crash states, a failed sync, the mutation counter -/

/--
`Blob.start_sync` through a live handle, in every world a run can reach. It returns the handle
of a ticket whose invariant holds from here on. The mark is the number of mutations the blob
has completed and `v0` is what it shows, in the world the call returns in.
-/
theorem wp_start_sync_ticket (b : Blob) (ht : w.TicketsOk) (hs : w.disk.unfinishedEmpty)
    (hf : (w.disk.handle? b.id).isSome) :
    wp b.start_sync
      { ok := fun fut w' => ∃ t f, fut = awaitUnit t ∧ w'.disk.handle? b.id = some f ∧
          SyncTicket t b.id f.count f.visible w' } w := by
  unfold Blob.start_sync Blob.startSyncTicket
  rw [wp_bind]
  show wp (M.lift (.op (.issue (.sync b.id)) .ret)) _ w
  rw [wp_op]
  cases hx : w.exec (.issue (.sync b.id)) with
  | next t w1 =>
    obtain ⟨f, hf1, hticket⟩ := SyncTicket.of_issue ht hs hf hx
    simp only [Post.bind_ok, wp_pure]
    exact ⟨t, f, rfl, hf1, hticket⟩
  | crash w1 => exact absurd hx (exec_issue_ne_crash w w1 _)
  | hang => simp [World.exec] at hx

/--
Crash states after an Ok reply, with nothing in flight and the blob linked. Every crash state
holds the blob with `v0` and the later mutations replayed and cut. With no later mutation it
holds exactly `v0`.
-/
theorem SyncTicket.crashStates_idle (h : SyncTicket t id m v0 w)
    (hr : w.reply? t = some (.unit (.Ok ()))) (hidle : w.pending = []) {f : File}
    {n : BlobName} (hf : w.disk.handle? id = some f) (hn : f.name = some n)
    (hl : f.link = .settled) (htent : f.tentative = false) {d2 : Disk}
    (hc : crashStates w d2) :
    ∃ later c, m + later.length = f.count ∧ crashContents v0 later c ∧
      (f.count = m → c = v0) ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } := by
  obtain ⟨g, later, hg, ha⟩ := h.of_ok hr
  rw [hf] at hg
  cases hg
  have hc' : w.disk.crashStates [] d2 := by
    unfold crashStates inflight at hc
    rw [hidle] at hc
    exact hc
  obtain ⟨c, hcc, hfile⟩ :=
    Disk.crashStates_nil_settled_file hc' (Disk.handle?_some hf).1 hn hl htent
  refine ⟨later, c, ha.count, ha.crashContents hcc, fun hcount => ?_, hfile⟩
  obtain ⟨hd, hlog, -⟩ := ha.of_count hcount
  rw [hlog, crashContents_nil] at hcc
  rw [hcc, hd]

/--
Nothing is promised for an error reply. A sync that fails replies the injected error and
leaves the disk as it was: the mutations below its mark stay in the log, as uncertain as
before.
-/
theorem SyncTicket.failed (h : SyncTicket t id m v0 w) {i : Nat}
    (hp : w.pending[i]? = some ⟨t, .sync id, m⟩) (c : Nat) :
    (w.completeAt i (some c)).disk = w.disk ∧
      (w.completeAt i (some c)).reply? t = some (.unit (.Err (.injected c))) := by
  have hmem := List.mem_of_getElem? hp
  have hnone := h.tickets.apart _ hmem
  obtain ⟨f, hf⟩ : ∃ f, w.disk.handle? id = some f := by
    cases h.state with
    | pending _ hf =>
      obtain ⟨f, _, hf, _⟩ := hf
      exact ⟨f, hf⟩
    | ok hr _ =>
      rw [hr] at hnone
      cases hnone
    | err e hr _ =>
      rw [hr] at hnone
      cases hnone
  have hfail := failed_sync_changes_nothing (mark := m) (c := c)
    (inflight := (w.pending.eraseIdx i).map (·.req)) (choice := fun j => w.peek j) hf
  refine ⟨by rw [(World.completeAt_disk w i (some c) _ hp).1, hfail], ?_⟩
  unfold World.reply? at hnone ⊢
  rw [Option.map_eq_none_iff] at hnone
  simp only at hnone
  simp [World.completeAt, hp, List.find?_append, hnone, hfail]

/-- The handle is live with a mutation counter of at least `b` and `c` completed mutations. -/
def LiveAtLeast (id b c : Nat) (w : World) : Prop :=
  w.disk.unfinishedEmpty ∧ ∃ f, w.disk.handle? id = some f ∧ b ≤ f.base ∧ c ≤ f.count

/--
`File.base` of a live handle never decreases, under any effect of any task: when the effect
returns and when the process dies at it. The same holds for the number of completed mutations.
-/
theorem liveAtLeast_stable (id b c : Nat) : World.Stable (fun _ => True) (LiveAtLeast id b c) := by
  have hR : ∀ (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat)
      (inflight : List Request) (choice : Nat → Nat),
      (d.unfinishedEmpty ∧ ∃ f, d.handle? id = some f ∧ b ≤ f.base ∧ c ≤ f.count) →
      ((d.complete req mark fate inflight choice).2.1.unfinishedEmpty ∧
        ∃ f, (d.complete req mark fate inflight choice).2.1.handle? id = some f ∧
          b ≤ f.base ∧ c ≤ f.count) := by
    rintro d req mark fate inflight choice ⟨hu, f, hf, hb, hc⟩
    obtain ⟨f', hf', hb', hc'⟩ := Disk.complete_base_le hu hf req mark fate inflight choice
    exact ⟨Disk.unfinishedEmpty_complete hu req mark fate inflight choice, f', hf',
      Nat.le_trans hb hb', Nat.le_trans hc hc'⟩
  have hdisk : ∀ v v' : World, v'.disk = v.disk → LiveAtLeast id b c v →
      LiveAtLeast id b c v' := fun _ _ hd hv => by
    unfold LiveAtLeast at hv ⊢
    rw [hd]
    exact hv
  have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
      LiveAtLeast id b c v → LiveAtLeast id b c v' := fun v v' hd _ => hdisk v v' hd
  have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), LiveAtLeast id b c v →
      LiveAtLeast id b c (v.completeAt i fate) := by
    intro v i fate hv
    cases hp : v.pending[i]? with
    | none =>
      have hw : v.completeAt i fate = v := by simp [World.completeAt, hp]
      rw [hw]
      exact hv
    | some p =>
      unfold LiveAtLeast
      rw [(World.completeAt_disk v i fate p hp).1]
      exact hR _ _ _ _ _ _ hv
  constructor
  · intro e _ w r w' hw hx
    cases e with
    | issue q =>
      exact exec_issue_preserves hx
        (hdisk _ (w.issuedAt q) rfl (background_preserves _ hcongr hstep _ _ w hw)) hstep
    | draw => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | wait u => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | poll u => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
  · intro e _ w w' hw hx
    cases e with
    | issue q => exact absurd hx (exec_issue_ne_crash w w' q)
    | draw => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | wait u => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | poll u => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw

/-- After an Ok reply the blob has at least `m` folded mutations, in every later world. -/
theorem SyncTicket.liveAtLeast (h : SyncTicket t id m v0 w)
    (hr : w.reply? t = some (.unit (.Ok ()))) : LiveAtLeast id m m w := by
  obtain ⟨f, later, hf, ha⟩ := h.of_ok hr
  have := ha.count
  exact ⟨h.shape, f, hf, ha.base_le, by omega⟩

end Commonware.Runtime

