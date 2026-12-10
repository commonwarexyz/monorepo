import Commonware.Runtime.WorldFrameLaws
import Commonware.Core.TicketsOk

/-!
# Handles that a framed computation opens

The footprint of the frame rule names the protected indexes `X`. A computation that opens a
blob of another partition and then writes through the handle it got needs to know that this
handle is not in `X`.

```text
 Framed P X d0 w,  an open of a partition other than P replies Ok b    ==>    b.id not in X
```

The object behind `b` is linked under a name of `q`, and the objects behind `X` belong to no
partition but `P`. `FramedOpens` adds this to the frame invariant for every ticket from `n0`
on, `framedOpens_stable` carries it through every effect of the footprint, and
`wp_open_versioned_outside` is the rule for one open.
-/

namespace Commonware.Runtime

open Commonware

variable {P : String} {X : Nat → Prop} {d d' : Disk} {req : Request}

/-! ## Which request replies with an opened blob -/

private theorem opened_is_open {mark : Nat} {fate : Option Nat} {inflight : List Request}
    {choice : Nat → Nat} {r : Res (Blob × Nat × Nat)}
    (h : (d.complete req mark fate inflight choice).1 = .opened r) :
    ∃ p n vlo vhi, req = .open p n vlo vhi := by
  cases req with
  | «open» p n vlo vhi => exact ⟨p, n, vlo, vhi, rfl⟩
  | read id offset len =>
    exfalso
    revert h
    simp only [Disk.complete, Disk.completeRead]
    repeat' split
    all_goals simp
  | write id offset bytes sync =>
    exfalso
    revert h
    simp only [Disk.complete, Disk.completeWrite]
    repeat' split
    all_goals simp
  | resize id len =>
    exfalso
    revert h
    simp only [Disk.complete, Disk.completeResize]
    repeat' split
    all_goals simp
  | sync id =>
    exfalso
    revert h
    simp only [Disk.complete, Disk.completeSync]
    repeat' split
    all_goals simp
  | close id =>
    exfalso
    revert h
    simp only [Disk.complete, Disk.completeClose]
    repeat' split
    all_goals simp
  | remove p name =>
    exfalso
    revert h
    simp only [Disk.complete, Disk.completeRemove]
    repeat' split
    all_goals simp
  | scan p =>
    exfalso
    revert h
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals simp

/-- An Ok open outside the fence returns a handle that is not protected. -/
theorem Disk.Fenced.opened_outside (h : d.Fenced P X) (hr : req.Outside P X) {mark : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (hc : (d.complete req mark fate inflight choice).1 = .opened (.Ok (b, size, v))) :
    ¬ X b.id := by
  obtain ⟨p, n, vlo, vhi, rfl⟩ := opened_is_open hc
  intro hx
  have htriple : d.complete (.open p n vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), (d.complete (.open p n vlo vhi) mark fate inflight choice).2.1,
        (d.complete (.open p n vlo vhi) mark fate inflight choice).2.2) := by
    rw [← hc]
  obtain ⟨-, -, f, hf, hn, -⟩ := complete_open_ok htriple
  obtain ⟨g, hg, hex⟩ := (h.complete hr mark fate inflight choice).1.guards b.id hx
  rw [hf] at hg
  cases hg
  exact hr (hex p (.inl ⟨⟨p, n⟩, hn, rfl⟩))

end Commonware.Runtime

namespace Commonware.Runtime

open Commonware

variable {P : String} {X : Nat → Prop} {d0 : Disk} {n0 : Nat} {w w' : World}

/-! ## The frame invariant with the handles of new opens -/

/--
The frame invariant, and every Ok reply of an open stored under a ticket from `n0` on names a
handle that is not protected. `n0` is at most the next ticket.
-/
structure FramedOpens (P : String) (X : Nat → Prop) (d0 : Disk) (n0 : Nat) (w : World) :
    Prop where
  frame : Framed P X d0 w
  fresh : n0 ≤ w.next
  opens : ∀ (t : Nat) (b : Blob) (size v : Nat), n0 ≤ t →
    w.reply? t = some (.opened (.Ok (b, size, v))) → ¬ X b.id

/-- A framed world whose tickets from `n0` on have no reply yet. -/
theorem FramedOpens.init (h : Framed P X d0 w) (hn : n0 ≤ w.next)
    (hfresh : ∀ t, n0 ≤ t → w.reply? t = none) : FramedOpens P X d0 n0 w :=
  ⟨h, hn, fun t b size v ht hr => by rw [hfresh t ht] at hr; cases hr⟩

/-- In a world a run can reach, the next ticket is a valid `n0`. -/
theorem FramedOpens.of_ticketsOk (h : Framed P X d0 w) (ht : w.TicketsOk) :
    FramedOpens P X d0 w.next w :=
  FramedOpens.init h (Nat.le_refl _) fun t hle => by
    cases hr : w.reply? t with
    | none => rfl
    | some x => exact absurd (World.Issued.of_reply hr) (ht.fresh hle)

theorem FramedOpens.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (hdone : w'.done = w.done) (hn : w.next ≤ w'.next) (h : FramedOpens P X d0 n0 w) :
    FramedOpens P X d0 n0 w' :=
  ⟨h.frame.congr hd hp, Nat.le_trans h.fresh hn, fun t b size v ht hr =>
    h.opens t b size v ht (by unfold World.reply? at hr ⊢; rw [← hdone]; exact hr)⟩

theorem FramedOpens.completeAt (h : FramedOpens P X d0 n0 w) (i : Nat) (fate : Option Nat) :
    FramedOpens P X d0 n0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    refine ⟨h.frame.completeAt i fate, ?_, fun t b size v ht hrep => ?_⟩
    · simp only [World.completeAt, hp]
      exact h.fresh
    · cases hr : w.reply? t with
      | some r =>
        rw [World.reply?_completeAt w i fate t r hr] at hrep
        cases hrep
        exact h.opens t b size v ht hr
      | none =>
        simp only [World.completeAt, hp] at hrep
        unfold World.reply? at hr hrep
        rw [Option.map_eq_none_iff] at hr
        simp only [List.find?_append, hr, Option.none_or, List.find?_cons, List.find?_nil] at hrep
        split at hrep
        · simp only [Option.map_some, Option.some.injEq] at hrep
          exact h.frame.fenced.opened_outside
            (h.frame.pending p (List.mem_of_getElem? hp)) hrep
        · cases hrep

theorem FramedOpens.background (h : FramedOpens P X d0 n0 w) (allow : Pending → Bool)
    (budget : Nat) : FramedOpens P X d0 n0 (w.background allow budget) := by
  induction budget generalizing w with
  | zero => exact h
  | succ n ih =>
    unfold World.background
    simp only
    split
    · exact h
    · split
      · exact FramedOpens.congr (w := w) (w' := w.draw.2) rfl rfl rfl (Nat.le_refl _) h
      · exact ih ((FramedOpens.congr (w := w) (w' := w.draw.2.draw.2) rfl rfl rfl
          (Nat.le_refl _) h).completeAt _ _)

theorem FramedOpens.completeNow (h : FramedOpens P X d0 n0 w) (t : Nat) (fate : Option Nat) :
    FramedOpens P X d0 n0 (w.completeNow t fate) := by
  unfold World.completeNow
  split
  · exact h.completeAt _ _
  · exact h

theorem FramedOpens.drain (h : FramedOpens P X d0 n0 w) (sel : Pending → Bool) :
    FramedOpens P X d0 n0 (w.drain sel) :=
  World.foldl_preserves (fun v : World => FramedOpens P X d0 n0 v) _
    (fun _ q hv => hv.completeNow q.ticket none) _ w h

theorem FramedOpens.completeTicket (h : FramedOpens P X d0 n0 w) (t : Nat)
    (fate : Option Nat) : FramedOpens P X d0 n0 (w.completeTicket t fate) := by
  unfold World.completeTicket
  split
  · exact h
  · exact ((h.background _ _).drain _).completeNow _ _

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {α : Type} {P : String} {X : Nat → Prop} {d0 : Disk} {n0 : Nat} {w : World}

/-- Every effect of the footprint keeps `FramedOpens`, also when the process dies at it. -/
theorem framedOpens_stable (P : String) (X : Nat → Prop) (d0 : Disk) (n0 : Nat) :
    World.Stable (Outside P X) (FramedOpens P X d0 n0) where
  next := by
    intro e he w r w' hw hx
    cases e with
    | draw =>
      simp only [World.exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact FramedOpens.congr (w := w) (w' := w.draw.2) rfl rfl rfl (Nat.le_refl _) hw
    | emit ev =>
      simp only [World.exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact FramedOpens.congr (w := w) (w' := w.emit ev) rfl rfl rfl (Nat.le_refl _) hw
    | issue q =>
      have hb := hw.background (fun _ => true) w.pending.length
      exact exec_issue_preserves (P := FramedOpens P X d0 n0) hx
        ⟨hw.frame.issuedAt he, Nat.le_succ_of_le hb.fresh, hb.opens⟩
        fun _ i fate h => h.completeAt i fate
    | wait t =>
      simp only [World.exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · split at hx
        · simp only [Exec.next.injEq] at hx
          rw [← hx.2]
          exact (FramedOpens.congr (w := w.background (fun p => p.ticket != t) w.pending.length)
            (w' := (w.background (fun p => p.ticket != t) w.pending.length).draw.2) rfl rfl rfl
            (Nat.le_refl _) (hw.background _ _)).completeTicket _ _
        · exact absurd hx (by simp)
    | poll t =>
      simp only [World.exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hw.background _ _
    | cell c =>
      obtain ⟨cs, -, rfl⟩ := World.exec_cell_next hx
      exact FramedOpens.congr (w := w) (w' := { w with cells := cs }) rfl rfl rfl
        (Nat.le_refl _) hw
    | yield =>
      rw [World.exec_yield_next hx]
      exact FramedOpens.congr (w := w) (w' := w.draw.2) rfl rfl rfl (Nat.le_refl _) hw
    | task op =>
      rcases World.exec_task_next hx with rfl | rfl
      · exact FramedOpens.congr (w := w) (w' := w.draw.2) rfl rfl rfl (Nat.le_refl _) hw
      · exact hw
    | weak q o =>
      obtain ⟨m', vs, rfl⟩ := World.exec_weak_next hx
      exact FramedOpens.congr (w := w) (w' := { w with weak := m', views := vs }) rfl rfl rfl
        (Nat.le_refl _) hw
    | tls key put =>
      obtain ⟨ls, rfl⟩ := World.exec_tls_next hx
      exact FramedOpens.congr (w := w) (w' := { w with trace := ls }) rfl rfl rfl
        (Nat.le_refl _) hw
  crash := by
    intro e _ w w' hw hx
    cases e with
    | wait t =>
      simp only [World.exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact FramedOpens.congr (w := w.background (fun p => p.ticket != t) w.pending.length)
          (w' := (w.background (fun p => p.ticket != t) w.pending.length).draw.2) rfl rfl rfl
          (Nat.le_refl _) (hw.background _ _)
      · split at hx <;> exact absurd hx (by simp)
    | cell c => exact absurd hx (World.exec_cell_ne_crash c w w')
    | yield =>
      rw [World.exec_yield_crash hx]
      exact FramedOpens.congr (w := w) (w' := w.draw.2) rfl rfl rfl (Nat.le_refl _) hw
    | task op =>
      rw [World.exec_task_crash hx]
      exact FramedOpens.congr (w := w) (w' := w.draw.2) rfl rfl rfl (Nat.le_refl _) hw
    | _ => simp [World.exec] at hx

/-- An await of a ticket that returns leaves the reply it returned stored under the ticket. -/
theorem wp_awaitReply_stores (t : Nat) (w : World) :
    wp (awaitReply t)
      { ok := fun r w' => w'.reply? t = some r, panic := True, crash := fun _ => True,
        div := True } w := by
  unfold awaitReply
  rw [wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w
  rw [wp_op]
  cases hx : w.exec (.wait t) with
  | next x w' =>
    simp only [Post.bind_ok]
    split
    · simp
    · simp only [wp_pure]
      exact World.exec_wait_reply hx
  | crash w' => trivial
  | hang => trivial

/-- An await of an open that returns leaves its result stored under the ticket. -/
theorem wp_awaitOpened_stores (t : Nat) (w : World) :
    wp (awaitOpened t)
      { ok := fun r w' => w'.reply? t = some (.opened r), panic := True, crash := fun _ => True,
        div := True } w := by
  unfold awaitOpened
  rw [wp_bind]
  refine wp_mono (wp_awaitReply_stores t w) ?_ id (fun _ h => h) id
  intro reply w' hr
  cases reply with
  | opened r =>
    simp only [Post.bind_ok, wp_pure]
    exact hr
  | unit r => simp
  | bytes r => simp
  | names r => simp

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {α : Type} {P : String} {X : Nat → Prop} {d0 : Disk} {n0 : Nat} {w : World}

/-! ## The rules -/

/--
The frame rule with the handles of new opens, for every computation of the footprint, where it
has a meaning.
-/
theorem wpd_frameOpens {m : M α} (hm : m.Within (Outside P X)) (hw : FramedOpens P X d0 n0 w) :
    wpd m { ok := fun _ w' => FramedOpens P X d0 n0 w', panic := True,
            crash := fun w' => FramedOpens P X d0 n0 w', div := True } w :=
  wpd_within (framedOpens_stable P X d0 n0) hm hw

/--
An open of another partition, in any framed world: the frame is kept, and a handle it returns
is not protected, so later requests through it are outside the fence again.
-/
theorem wp_open_versioned_outside (s : Storage) {q : String} (hq : q ≠ P) (name : Bytes)
    (vlo vhi : Nat) (hw : FramedOpens P X d0 n0 w) :
    wp (s.open_versioned q name vlo vhi)
      { ok := fun r w' => FramedOpens P X d0 n0 w' ∧
          ∀ b size v, r = .Ok (b, size, v) → ¬ X b.id,
        panic := True, crash := fun w' => FramedOpens P X d0 n0 w', div := True } w := by
  unfold Storage.open_versioned
  split
  · simp
  · rw [wp_bind]
    show wp (M.lift (.op (.issue (.open q name vlo vhi)) .ret)) _ w
    rw [wp_op]
    cases hx : w.exec (.issue (.open q name vlo vhi)) with
    | next t w1 =>
      have h1 := (framedOpens_stable P X d0 n0).next (.issue (.open q name vlo vhi)) hq w t w1
        hw hx
      have ht : n0 ≤ t := by
        simp only [World.exec, Exec.next.injEq] at hx
        rw [← hx.1, (World.settles_background (fun _ => true) w.pending.length w).next]
        exact hw.fresh
      simp only [Post.bind_ok]
      refine wp_mono (wp_and_within (framedOpens_stable P X d0 n0)
        (within_awaitOpened (A := Outside P X) trivial) h1 (wp_awaitOpened_stores t w1))
        ?_ id (fun _ h => h.2) id
      rintro r w2 ⟨hr, h2⟩
      exact ⟨h2, fun b size v hrb => h2.opens t b size v ht (hrb ▸ hr)⟩
    | crash w1 => exact absurd hx (exec_issue_ne_crash w w1 _)
    | hang => simp [World.exec] at hx

end Commonware.Runtime

