import Commonware.Core.ConcLaws
import Commonware.Core.ExecSteps

/-!
# Ticket futures

A ticket future is a computation made of ticket reads only: waits and polls of tickets,
scheduling draws and pure code. The extractor models a clone of a `futures::Shared` or of a
`Handle` as a plain copy of such a future. This file proves what makes that sound.

```text
 copy 1:  poll t -> none      poll t -> some r                       every read of t, by any
 copy 2:                 wait t -> r             wait t -> r         copy, at any later time,
 world :  t pending      t completes: done += (t, r)                 returns the one reply r
```

- `Eff.TicketRead`, `M.TicketOnly`: the footprint, closed under every way to build a future.
- `World.Settles w0 w`: `w` is `w0` after oracle answers and completions only. A ticket future
  leaves such a world (`wpd_ticketOnly`): it issues nothing, the next ticket and the issued
  tickets are the same, the trace gains only completion events, no stored reply changes.
- `wp_awaitUnit_of_reply`, `wp_awaitBytes_of_reply`, `await_then_await_agree`,
  `poll_then_await_agree`: copies agree.
- The footprint is about effects only, so these facts hold where the code has a meaning
  (`wpd`). A `wp` fact of the same computation rules undefined behaviour out (`wp_and_wpd`).
- `World.exec_wait_done`: a second await is still an effect. It runs a background pass and
  consumes one answer, and answer 1 is a crash point. On a quiet oracle it changes nothing but
  the oracle position (`World.exec_wait_done_quiet`). Its hypothesis that the ticket is not
  pending holds in every world a run can reach (`World.TicketsOk` in `Core/TicketsOk.lean`).
-/

namespace Commonware

/--
The effects of a ticket read: a wait or a poll of a ticket, a scheduling draw, or a yield.
No cell operation is one. A copy of a future that locks or updates a cell would do so once per copy,
and two copies that read a cell at different times can read different values.
-/
def Eff.TicketRead : Eff → Prop
  | .draw | .wait _ | .poll _ | .yield | .task _ => True
  | .emit _ | .issue _ | .cell _ | .weak _ _ | .tls _ _ => False

end Commonware

namespace M

open Commonware Commonware.Runtime

variable {α β : Type}

/-- The computation is made of ticket reads only. -/
def TicketOnly (m : M α) : Prop := m.Within Eff.TicketRead

theorem ticketOnly_pure (a : α) : (pure a : M α).TicketOnly := within_pure a
theorem ticketOnly_panic : (M.panic : M α).TicketOnly := within_panic
theorem ticketOnly_unreachable : (M.unreachable : M α).TicketOnly := within_unreachable
theorem ticketOnly_div : (M.div : M α).TicketOnly := within_div
theorem ticketOnly_draw : M.draw.TicketOnly := within_draw trivial
theorem ticketOnly_wait (t : Nat) : (M.wait t).TicketOnly := within_wait trivial
theorem ticketOnly_poll (t : Nat) : (M.poll t).TicketOnly := within_poll trivial

theorem TicketOnly.bind {m : M α} {f : α → M β} (hm : m.TicketOnly)
    (hf : ∀ a, (f a).TicketOnly) : (m >>= f).TicketOnly := Within.bind hm hf

theorem TicketOnly.map {m : M α} (g : α → β) (hm : m.TicketOnly) : (g <$> m).TicketOnly :=
  Within.map g hm

theorem ticketOnly_ite (c : Prop) [Decidable c] {t e : M α} (ht : t.TicketOnly)
    (he : e.TicketOnly) : (if c then t else e).TicketOnly := within_ite c ht he

theorem ticketOnly_massert (b : Bool) : (massert b).TicketOnly := within_massert b

/-- An interleaving of ticket futures is a ticket future: it adds scheduling draws only. -/
theorem TicketOnly.both (sa : α → Bool) (sb : β → Bool) {m : M α} {m' : M β}
    (hm : m.TicketOnly) (hm' : m'.TicketOnly) : (both sa sb m m').TicketOnly :=
  Within.both sa sb trivial hm hm'

theorem TicketOnly.join {m : M α} {m' : M β} (hm : m.TicketOnly) (hm' : m'.TicketOnly) :
    (M.join m m').TicketOnly := Within.join trivial hm hm'

theorem TicketOnly.select {m : M α} {m' : M β} (hm : m.TicketOnly) (hm' : m'.TicketOnly) :
    (M.select m m').TicketOnly := Within.select trivial hm hm'

theorem ticketOnly_joinAll {fs : List (M α)} (h : ∀ m ∈ fs, m.TicketOnly) :
    (M.joinAll fs).TicketOnly := within_joinAll trivial h

theorem ticketOnly_joinUntil (stop : α → Bool) {fs : List (M α)}
    (h : ∀ m ∈ fs, m.TicketOnly) : (joinUntil stop fs).TicketOnly :=
  within_joinUntil stop trivial h

/-- The rest of a ticket future is a ticket future. -/
theorem TicketOnly.after {m : M α} (hm : m.TicketOnly) (path : List Prog.Answer) :
    (m.after path).TicketOnly := Within.after hm path

/-- One poll of a ticket future is a ticket future: each wait becomes a poll. -/
theorem TicketOnly.poll {m : M α} (hm : m.TicketOnly) : (Future.poll m).TicketOnly :=
  Within.pollOnce (fun _ _ => ⟨trivial, trivial⟩) (Eff.pollsLocks_of_no_cell fun _ h => h) hm

theorem ticketOnly_rustLoop {σ ρ : Type} {body : σ → M (σ ⊕ ρ)}
    (h : ∀ s, (body s).TicketOnly) (init : σ) : (rustLoop body init).TicketOnly :=
  within_rustLoop h init

theorem ticketOnly_awaitReply (t : Nat) : (awaitReply t).TicketOnly := within_awaitReply trivial
theorem ticketOnly_awaitUnit (t : Nat) : (awaitUnit t).TicketOnly := within_awaitUnit trivial
theorem ticketOnly_awaitBytes (t : Nat) : (awaitBytes t).TicketOnly := within_awaitBytes trivial

theorem ticketOnly_awaitOpened (t : Nat) : (awaitOpened t).TicketOnly := by
  refine (ticketOnly_awaitReply t).bind fun reply => ?_
  cases reply <;> first | exact ticketOnly_pure _ | exact ticketOnly_unreachable

theorem ticketOnly_awaitNames (t : Nat) : (awaitNames t).TicketOnly := by
  refine (ticketOnly_awaitReply t).bind fun reply => ?_
  cases reply <;> first | exact ticketOnly_pure _ | exact ticketOnly_unreachable

theorem ticketOnly_pollUnit (t : Nat) : (pollUnit t).TicketOnly := by
  refine (ticketOnly_poll t).bind fun x => ?_
  rcases x with _ | reply
  · exact ticketOnly_pure _
  · cases reply <;> first | exact ticketOnly_pure _ | exact ticketOnly_unreachable

end M

namespace World

open Commonware Commonware.Runtime

/-! ## Worlds that differ by completions only -/

/--
`w` is `w0` after oracle answers and completions of pending requests, and nothing else. No
request was issued in between.

- `pending`: requests only leave the pending list.
- `kept`: a request that left it has a stored reply.
- `done`: stored replies are appended, each for a ticket that was pending in `w0`.
- `trace`: the trace grows by completion events only.
-/
structure Settles (w0 w : World) : Prop where
  next : w.next = w0.next
  tape : w.tape = w0.tape
  pos : w0.pos ≤ w.pos
  pending : w.pending.Sublist w0.pending
  kept : ∀ p ∈ w0.pending, p ∈ w.pending ∨ (w.reply? p.ticket).isSome
  done : ∃ new, w.done = w0.done ++ new ∧ ∀ x ∈ new, ∃ p ∈ w0.pending, p.ticket = x.1
  trace : ∃ evs, w.trace = w0.trace ++ evs ∧ ∀ e ∈ evs, ∃ t r ok, e = Event.done t r ok

theorem Settles.refl (w : World) : w.Settles w :=
  ⟨rfl, rfl, Nat.le_refl _, List.Sublist.refl _, fun _ hp => .inl hp, ⟨[], by simp, by simp⟩,
    ⟨[], by simp, by simp⟩⟩

variable {w0 w w1 w2 : World}

/-- No stored reply changes. -/
theorem Settles.reply (h : w0.Settles w) {t : Nat} {r : Reply} (hr : w0.reply? t = some r) :
    w.reply? t = some r := by
  obtain ⟨new, hd, -⟩ := h.done
  unfold reply? at hr ⊢
  rw [hd, List.find?_append]
  cases hf : w0.done.find? fun y => y.1 == t with
  | none => simp [hf] at hr
  | some y => simpa [hf] using hr

theorem Settles.trans (h1 : w0.Settles w1) (h2 : w1.Settles w2) : w0.Settles w2 := by
  obtain ⟨new1, hd1, hn1⟩ := h1.done
  obtain ⟨new2, hd2, hn2⟩ := h2.done
  obtain ⟨evs1, ht1, he1⟩ := h1.trace
  obtain ⟨evs2, ht2, he2⟩ := h2.trace
  refine ⟨h2.next.trans h1.next, h2.tape.trans h1.tape, Nat.le_trans h1.pos h2.pos,
    h2.pending.trans h1.pending, fun p hp => ?_, ⟨new1 ++ new2, ?_, fun x hx => ?_⟩,
    ⟨evs1 ++ evs2, ?_, fun e he => ?_⟩⟩
  · rcases h1.kept p hp with hp1 | hs
    · exact h2.kept p hp1
    · obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hs
      exact .inr (by rw [h2.reply hr]; rfl)
  · rw [hd2, hd1, List.append_assoc]
  · rcases List.mem_append.mp hx with hx | hx
    · exact hn1 x hx
    · obtain ⟨p, hp, hpt⟩ := hn2 x hx
      exact ⟨p, h1.pending.subset hp, hpt⟩
  · rw [ht2, ht1, List.append_assoc]
  · rcases List.mem_append.mp he with he | he
    · exact he1 e he
    · exact he2 e he

/-- A scheduling draw only moves the oracle position. -/
theorem settles_draw (w : World) : w.Settles w.draw.2 :=
  ⟨rfl, rfl, Nat.le_succ _, List.Sublist.refl _, fun _ hp => .inl hp,
    ⟨[], by simp [draw], by simp⟩, ⟨[], by simp [draw], by simp⟩⟩

/-- A completion moves one request from the pending list to the stored replies. -/
theorem settles_completeAt (w : World) (i : Nat) (fate : Option Nat) :
    w.Settles (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [completeAt, hp]
    rw [hw]
    exact Settles.refl w
  | some p =>
    simp only [completeAt, hp]
    refine ⟨rfl, rfl, Nat.le_add_right _ _, List.eraseIdx_sublist _ _, fun q hq => ?_,
      ⟨[_], rfl, fun x hx => ?_⟩, ⟨[_], rfl, fun e he => ?_⟩⟩
    · by_cases hqi : q ∈ w.pending.eraseIdx i
      · exact .inl hqi
      · obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hq
        have hji : j = i := Classical.byContradiction fun hne =>
          hqi (List.mem_eraseIdx_iff_getElem?.mpr ⟨j, hne, hj⟩)
        have hqp : q = p := by
          rw [hji, hp] at hj
          exact (Option.some.inj hj).symm
        right
        simp [World.reply?, List.find?_append, hqp]
    · rw [List.mem_singleton.mp hx]
      exact ⟨p, List.mem_of_getElem? hp, rfl⟩
    · rw [List.mem_singleton.mp he]
      exact ⟨_, _, _, rfl⟩

theorem settles_background (allow : Pending → Bool) (budget : Nat) (w : World) :
    w.Settles (w.background allow budget) := by
  induction budget generalizing w with
  | zero => exact Settles.refl w
  | succ n ih =>
    unfold background
    simp only
    split
    · exact Settles.refl w
    · split
      · exact settles_draw w
      · exact (settles_draw w).trans ((settles_draw _).trans
          ((settles_completeAt _ _ _).trans (ih _)))

theorem settles_completeNow (w : World) (t : Nat) (fate : Option Nat) :
    w.Settles (w.completeNow t fate) := by
  unfold completeNow
  split
  · exact settles_completeAt _ _ _
  · exact Settles.refl w

theorem settles_drain (sel : Pending → Bool) (w : World) : w.Settles (w.drain sel) :=
  foldl_preserves (fun v : World => w.Settles v) _
    (fun v q hv => hv.trans (settles_completeNow v q.ticket none)) _ w (Settles.refl w)

theorem settles_completeTicket (w : World) (t : Nat) (fate : Option Nat) :
    w.Settles (w.completeTicket t fate) := by
  unfold completeTicket
  split
  · exact Settles.refl w
  · exact (settles_background _ _ w).trans ((settles_drain _ _).trans (settles_completeNow _ _ _))

end World


namespace World

open Commonware Commonware.Runtime

variable {w0 w : World}

/-! ## A ticket future issues nothing -/

/-- Every ticket read keeps `Settles w0`: when it returns and when the process dies at it. -/
theorem ticketRead_stable (w0 : World) : Stable Eff.TicketRead (Settles w0) where
  next := by
    intro e he w r w' hw hx
    cases e with
    | draw =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hw.trans (settles_draw w)
    | emit ev => exact absurd he id
    | issue q => exact absurd he id
    | wait t =>
      simp only [exec] at hx
      split at hx
      · exact absurd hx (by simp)
      · split at hx
        · simp only [Exec.next.injEq] at hx
          rw [← hx.2]
          exact hw.trans ((settles_background _ _ w).trans
            ((settles_draw _).trans (settles_completeTicket _ _ _)))
        · exact absurd hx (by simp)
    | poll t =>
      simp only [exec, Exec.next.injEq] at hx
      rw [← hx.2]
      exact hw.trans (settles_background _ _ w)
    | cell c => exact absurd he id
    | weak p op => exact absurd he id
    | tls key put => exact absurd he id
    | yield => rw [exec_yield_next hx]; exact hw.trans (settles_draw _)
    | task op =>
      rcases exec_task_next hx with rfl | rfl
      · exact hw.trans (settles_draw _)
      · exact hw
  crash := by
    intro e _ w w' hw hx
    cases e with
    | wait t =>
      simp only [exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        rw [← hx]
        exact hw.trans ((settles_background _ _ w).trans (settles_draw _))
      · split at hx <;> exact absurd hx (by simp)
    | cell c => exact absurd hx (exec_cell_ne_crash c w w')
    | yield => rw [exec_yield_crash hx]; exact hw.trans (settles_draw _)
    | task op => rw [exec_task_crash hx]; exact hw.trans (settles_draw _)
    | _ => simp [exec] at hx

/-- The issued tickets are the same: none was added and none was lost. -/
theorem Settles.issued_iff (h : w0.Settles w) (t : Nat) : w.Issued t ↔ w0.Issued t := by
  constructor
  · rintro (⟨p, hp, hpt⟩ | hs)
    · exact .inl ⟨p, h.pending.subset hp, hpt⟩
    · obtain ⟨new, hd, hn⟩ := h.done
      cases hf : w0.done.find? fun y => y.1 == t with
      | some y => exact .inr (by simp [reply?, hf])
      | none =>
        simp only [reply?, hd, List.find?_append, hf, Option.none_or, Option.isSome_map] at hs
        obtain ⟨x, hx⟩ := Option.isSome_iff_exists.mp hs
        obtain ⟨p, hp, hpt⟩ := hn x (List.mem_of_find?_eq_some hx)
        have hxt : x.1 = t := by simpa using List.find?_some hx
        exact .inl ⟨p, hp, hpt.trans hxt⟩
  · rintro (⟨p, hp, hpt⟩ | hs)
    · rcases h.kept p hp with hp' | hs
      · exact .inl ⟨p, hp', hpt⟩
      · exact .inr (hpt ▸ hs)
    · obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hs
      exact .of_reply (h.reply hr)

/-- The trace gained no issue event. -/
theorem Settles.issued_event (h : w0.Settles w) {t : Nat} {r : Request}
    (he : Event.issued t r ∈ w.trace) : Event.issued t r ∈ w0.trace := by
  obtain ⟨evs, ht, hd⟩ := h.trace
  rw [ht] at he
  rcases List.mem_append.mp he with he | he
  · exact he
  · obtain ⟨_, _, _, hc⟩ := hd _ he
    cases hc

/-- A ticket that is fresh in `w0` is fresh in `w`: no request was issued under it. -/
theorem Settles.not_issued (h : w0.Settles w) {t : Nat} (ht : ¬ w0.Issued t) : ¬ w.Issued t :=
  fun hi => ht ((h.issued_iff t).mp hi)

end World

namespace Commonware

variable {α : Type}

/--
A ticket future issues nothing. In every world it can leave, at its return and at a crash, the
next ticket and the issued tickets are those of the start, the trace gained completion events
only, and every reply that was stored is still stored (`World.Settles`). Where it has a
meaning: `wp_and_ticketOnly` adds this to a `wp` fact.
-/
theorem wpd_ticketOnly {m : M α} (hm : m.TicketOnly) (w : World) :
    wpd m { ok := fun _ w' => w.Settles w', panic := True, crash := fun w' => w.Settles w',
            div := True } w :=
  wpd_within (World.ticketRead_stable w) hm (World.Settles.refl w)

/-- `wpd_ticketOnly` on top of any other `wp` fact of the same ticket future. -/
theorem wp_and_ticketOnly {m : M α} (hm : m.TicketOnly) {w : World} {Q : Post α}
    (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ w.Settles w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ w.Settles w', div := Q.div } w :=
  wp_and_within (World.ticketRead_stable w) hm (World.Settles.refl w) h

end Commonware


namespace World

open Commonware Commonware.Runtime

variable {w w' : World} {t : Nat}

/-! ## Every read of a ticket returns the stored reply -/

/-- A wait that returns leaves the reply it returned stored under its ticket. -/
theorem exec_wait_reply {x : Reply} (hx : w.exec (.wait t) = .next x w') :
    w'.reply? t = some x := by
  simp only [exec] at hx
  split at hx
  · exact absurd hx (by simp)
  · split at hx
    · rename_i reply hreply
      simp only [Exec.next.injEq] at hx
      rw [← hx.2, ← hx.1]
      exact hreply
    · exact absurd hx (by simp)

/-- A poll returns what is stored under its ticket in the world it leaves. -/
theorem exec_poll_reply {x : Option Reply} (hx : w.exec (.poll t) = .next x w') :
    w'.reply? t = x := by
  simp only [exec, Exec.next.injEq] at hx
  rw [← hx.2, ← hx.1]

/--
A wait on a completed ticket. Requests of other tickets may complete first, then one oracle
answer is consumed: 1 is the death of the process, every other answer returns the stored reply.
-/
theorem exec_wait_of_reply_eq {r : Reply} (h : w.reply? t = some r) :
    w.exec (.wait t) =
      if (w.background (fun p => p.ticket != t) w.pending.length).draw.1 = 1 then
        .crash (w.background (fun p => p.ticket != t) w.pending.length).draw.2
      else
        .next r ((w.background (fun p => p.ticket != t) w.pending.length).draw.2.completeTicket t
          (if (w.background (fun p => p.ticket != t) w.pending.length).draw.1 = 0 then none
            else some ((w.background (fun p => p.ticket != t) w.pending.length).draw.1 - 2))) := by
  have hr := fun fate => reply?_completeTicket
    (w.background (fun p => p.ticket != t) w.pending.length).draw.2 t fate t r
    (reply?_background _ _ w t r h)
  simp only [exec]
  split
  · rfl
  · rw [hr]

/-- A wait on a completed ticket never hangs. -/
theorem exec_wait_of_reply_cases {r : Reply} (h : w.reply? t = some r) :
    (∃ w', w.exec (.wait t) = .next r w') ∨ ∃ w', w.exec (.wait t) = .crash w' := by
  rw [exec_wait_of_reply_eq h]
  split
  · exact .inr ⟨_, rfl⟩
  · exact .inl ⟨_, rfl⟩

end World

namespace Commonware

open Commonware.Runtime

variable {α : Type} {w : World} {t : Nat}

/-- A wait on a completed ticket returns the stored reply or the process dies at it. -/
theorem wp_wait_of_reply {r : Reply} (h : w.reply? t = some r) (Q : Post Reply) :
    wp (M.wait t) Q w = match w.exec (.wait t) with
      | .next _ w' => Q.ok r w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  show wp (M.lift (.op (.wait t) .ret)) Q w = _
  rw [wp_op]
  rcases World.exec_wait_of_reply_cases h with ⟨w', hx⟩ | ⟨w', hx⟩ <;> rw [hx]

/-- A poll of a completed ticket returns the stored reply. It never dies. -/
theorem wp_poll_of_reply {r : Reply} (h : w.reply? t = some r) (Q : Post (Option Reply)) :
    wp (M.poll t) Q w = Q.ok (some r) (w.background (fun _ => true) w.pending.length) := by
  show wp (M.lift (.op (.poll t) .ret)) Q w = _
  rw [wp_op]
  simp only [World.exec, World.reply?_background _ _ w t r h]

end Commonware


namespace Commonware.Runtime

open Commonware

variable {α : Type} {w : World} {t : Nat}

/-! ## Handles: awaits of a ticket with a typed reply -/

/-- An await of a unit ticket in terms of the wait step. A reply of another kind panics. -/
theorem wp_awaitUnit_exec (t : Nat) (Q : Post (Res Unit)) :
    wp (awaitUnit t) Q w = match w.exec (.wait t) with
      | .next (.unit r) w' => if r = .Err .invalidHandle then Q.panic else Q.ok r w'
      | .next _ _ => Q.panic
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  simp only [awaitUnit, awaitReply, wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w = _
  rw [wp_op]
  cases hx : w.exec (.wait t) with
  | next x w' =>
    cases x with
    | unit r =>
      cases r with
      | Ok u => simp [Reply.error?]
      | Err e => by_cases he : e = .invalidHandle <;> simp [Reply.error?, he]
    | bytes r => cases r <;> simp only [Post.bind_ok] <;> split <;> simp
    | opened r => cases r <;> simp only [Post.bind_ok] <;> split <;> simp
    | names r => cases r <;> simp only [Post.bind_ok] <;> split <;> simp
  | crash w' => rfl
  | hang => rfl

/-- An await of a bytes ticket in terms of the wait step. -/
theorem wp_awaitBytes_exec (t : Nat) (Q : Post (Res Bytes)) :
    wp (awaitBytes t) Q w = match w.exec (.wait t) with
      | .next (.bytes r) w' => if r = .Err .invalidHandle then Q.panic else Q.ok r w'
      | .next _ _ => Q.panic
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  simp only [awaitBytes, awaitReply, wp_bind]
  show wp (M.lift (.op (.wait t) .ret)) _ w = _
  rw [wp_op]
  cases hx : w.exec (.wait t) with
  | next x w' =>
    cases x with
    | bytes r =>
      cases r with
      | Ok u => simp [Reply.error?]
      | Err e => by_cases he : e = .invalidHandle <;> simp [Reply.error?, he]
    | unit r => cases r <;> simp only [Post.bind_ok] <;> split <;> simp
    | opened r => cases r <;> simp only [Post.bind_ok] <;> split <;> simp
    | names r => cases r <;> simp only [Post.bind_ok] <;> split <;> simp
  | crash w' => rfl
  | hang => rfl

/--
An await of a completed unit ticket, by any owner of the handle: it returns the stored reply,
or the process dies at it. It never panics and never hangs.
-/
theorem wp_awaitUnit_of_reply {r : Res Unit} (h : w.reply? t = some (.unit r))
    (hr : r ≠ .Err .invalidHandle) (Q : Post (Res Unit)) :
    wp (awaitUnit t) Q w = match w.exec (.wait t) with
      | .next _ w' => Q.ok r w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  rw [wp_awaitUnit_exec]
  rcases World.exec_wait_of_reply_cases h with ⟨w', hx⟩ | ⟨w', hx⟩ <;> rw [hx]
  simp [hr]

/-- An await of a completed bytes ticket: the stored reply, or the process dies at it. -/
theorem wp_awaitBytes_of_reply {r : Res Bytes} (h : w.reply? t = some (.bytes r))
    (hr : r ≠ .Err .invalidHandle) (Q : Post (Res Bytes)) :
    wp (awaitBytes t) Q w = match w.exec (.wait t) with
      | .next _ w' => Q.ok r w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  rw [wp_awaitBytes_exec]
  rcases World.exec_wait_of_reply_cases h with ⟨w', hx⟩ | ⟨w', hx⟩ <;> rw [hx]
  simp [hr]

/-- An await that returns leaves the reply it returned stored under its ticket. -/
theorem wp_awaitUnit_stores (t : Nat) (w : World) :
    wp (awaitUnit t)
      { ok := fun a w' => w'.reply? t = some (.unit a) ∧ a ≠ .Err .invalidHandle,
        panic := True, crash := fun _ => True, div := True } w := by
  rw [wp_awaitUnit_exec]
  cases hx : w.exec (.wait t) with
  | next x w' =>
    cases x with
    | unit r =>
      by_cases he : r = .Err .invalidHandle
      · simp [he]
      · simp only [he, ↓reduceIte]
        exact ⟨World.exec_wait_reply hx, he⟩
    | bytes r => trivial
    | opened r => trivial
    | names r => trivial
  | crash w' => trivial
  | hang => trivial

/-- An await of a bytes ticket that returns leaves the reply it returned stored. -/
theorem wp_awaitBytes_stores (t : Nat) (w : World) :
    wp (awaitBytes t)
      { ok := fun a w' => w'.reply? t = some (.bytes a) ∧ a ≠ .Err .invalidHandle,
        panic := True, crash := fun _ => True, div := True } w := by
  rw [wp_awaitBytes_exec]
  cases hx : w.exec (.wait t) with
  | next x w' =>
    cases x with
    | bytes r =>
      by_cases he : r = .Err .invalidHandle
      · simp [he]
      · simp only [he, ↓reduceIte]
        exact ⟨World.exec_wait_reply hx, he⟩
    | unit r => trivial
    | opened r => trivial
    | names r => trivial
  | crash w' => trivial
  | hang => trivial

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {α : Type} {w : World} {t : Nat}

/-! ## Copies of a handle agree -/

/--
Two awaits of one ticket, by any two copies of its handle, with any computation in between.
If both return, they return the same result. `m` may run other tasks, issue requests and
complete them in any order. A run in which `m` reaches undefined behaviour is not covered: a
`wp` fact of the whole rules it out (`wp_and_wpd`).
-/
theorem await_then_await_agree (t : Nat) (m : M α) (w : World) :
    wpd (do
        let a ← awaitUnit t
        let x ← m
        let b ← awaitUnit t
        pure (a, x, b))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w := by
  rw [wpd_bind]
  refine wpd_mono (wpd_of_wp (wp_awaitUnit_stores t w)) ?_ id (fun _ h => h) id
  rintro a w1 ⟨hrep, hne⟩
  dsimp only
  rw [wpd_bind]
  refine wpd_mono (wpd_within (World.reply_stable t (.unit a)) (M.within_true m) hrep) ?_ id
    (fun _ _ => trivial) id
  intro x w2 hrep2
  apply wpd_of_wp
  simp only [wp_bind]
  rw [wp_awaitUnit_of_reply hrep2 hne]
  cases w2.exec (.wait t) <;> simp

/-- `await_then_await_agree` for a handle whose reply carries bytes. -/
theorem awaitBytes_then_awaitBytes_agree (t : Nat) (m : M α) (w : World) :
    wpd (do
        let a ← awaitBytes t
        let x ← m
        let b ← awaitBytes t
        pure (a, x, b))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w := by
  rw [wpd_bind]
  refine wpd_mono (wpd_of_wp (wp_awaitBytes_stores t w)) ?_ id (fun _ h => h) id
  rintro a w1 ⟨hrep, hne⟩
  dsimp only
  rw [wpd_bind]
  refine wpd_mono (wpd_within (World.reply_stable t (.bytes a)) (M.within_true m) hrep) ?_ id
    (fun _ _ => trivial) id
  intro x w2 hrep2
  apply wpd_of_wp
  simp only [wp_bind]
  rw [wp_awaitBytes_of_reply hrep2 hne]
  cases w2.exec (.wait t) <;> simp

/--
A poll of a handle by one copy and a later await by another, with any computation in between.
If the poll was ready, the await returns the result the poll returned. A run in which `m`
reaches undefined behaviour is not covered.
-/
theorem poll_then_await_agree (t : Nat) (m : M α) (w : World) :
    wpd (do
        let p ← Future.poll (awaitUnit t)
        let x ← m
        let b ← awaitUnit t
        pure (p.1, x, b))
      { ok := fun y _ => ∀ r, y.1 = some r → y.2.2 = r, panic := True,
        crash := fun _ => True, div := True } w := by
  rw [wpd_bind]
  apply wpd_of_wp
  rw [wp_poll_awaitUnit]
  refine ⟨fun _ => ?p1, fun _ _ => ?p2, fun r _ hrep hne => ?ready, fun _ _ _ _ => trivial⟩
  case ready =>
    dsimp only
    rw [wpd_bind]
    refine wpd_mono (wpd_within (World.reply_stable t (.unit r)) (M.within_true m) hrep) ?_ id
      (fun _ _ => trivial) id
    intro x w2 hrep2
    apply wpd_of_wp
    simp only [wp_bind]
    rw [wp_awaitUnit_of_reply hrep2 hne]
    cases w2.exec (.wait t) <;> simp
  all_goals
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun x w2 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun b w3 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_pure]
    exact fun _ h => nomatch h

end Commonware.Runtime

namespace Commonware

open Commonware.Runtime

/--
A copy of a handle inside any interleaving. Under an invariant `S` that all effects keep and
that says the ticket has the stored unit reply `r`, an await of the ticket keeps `S`, returns
`r` and does not panic. Use it with `M.Keeps.join` and `M.Keeps.select`.
-/
theorem keeps_awaitUnit_of_reply {S : World → Prop} (hS : World.Stable (fun _ => True) S)
    (t : Nat) (r : Res Unit) (hr : r ≠ .Err .invalidHandle)
    (hreply : ∀ w, S w → w.reply? t = some (.unit r)) :
    (awaitUnit t).Keeps S (fun x => x = r) False := by
  have h1 : (awaitReply t).Keeps S (fun x => x = .unit r) False := by
    unfold awaitReply
    refine (keeps_wait_of_reply hS t (.unit r) hreply).bind fun reply hrp => ?_
    subst hrp
    cases r with
    | Ok u =>
      simp only [Reply.error?, reduceCtorEq, ↓reduceIte]
      exact M.keeps_pure _ rfl
    | Err e =>
      have he : e ≠ .invalidHandle := fun he => hr (he ▸ rfl)
      simp only [Reply.error?, Option.some.injEq, he, ↓reduceIte]
      exact M.keeps_pure _ rfl
  unfold awaitUnit
  refine h1.bind fun reply hrp => ?_
  subst hrp
  exact M.keeps_pure r rfl

end Commonware


namespace World

open Commonware Commonware.Runtime

variable {w : World} {t : Nat}

/-! ## A second await is still an effect -/

/-- Completing a ticket that is not pending changes nothing. -/
theorem completeTicket_of_not_pending (h : ∀ p ∈ w.pending, p.ticket ≠ t)
    (fate : Option Nat) : w.completeTicket t fate = w := by
  have hf : w.pending.find? (·.ticket == t) = none :=
    List.find?_eq_none.mpr fun p hp => by simp [h p hp]
  simp only [completeTicket, hf]

/--
What an await of an already completed ticket still does. Requests of other tickets may complete
in its background pass. Then it consumes one oracle answer: 1 is the death of the process, any
other answer returns the stored reply. The ticket itself is not touched.

```text
 w --background pass of the other tickets--> wb --one answer d--> d = 1: crash at wb
                                                                 else : reply r in wb
```
-/
theorem exec_wait_done {r : Reply} (h : w.reply? t = some r)
    (hnp : ∀ p ∈ w.pending, p.ticket ≠ t) :
    w.exec (.wait t) =
      if (w.background (fun p => p.ticket != t) w.pending.length).draw.1 = 1 then
        .crash (w.background (fun p => p.ticket != t) w.pending.length).draw.2
      else .next r (w.background (fun p => p.ticket != t) w.pending.length).draw.2 := by
  rw [exec_wait_of_reply_eq h]
  split
  · rfl
  · rw [completeTicket_of_not_pending]
    intro p hp
    exact hnp p ((settles_background _ _ w).pending.subset hp)

theorem Quiet.skip (h : w.Quiet) (n : Nat) : (w.skip n).Quiet := fun j => by
  have := h (n + j)
  simpa [World.skip, Nat.add_assoc] using this

/--
On a quiet oracle an await of a completed ticket returns the stored reply and changes nothing
but the oracle position: one answer when nothing is pending, two otherwise.
-/
theorem exec_wait_done_quiet {r : Reply} (h : w.reply? t = some r)
    (hnp : ∀ p ∈ w.pending, p.ticket ≠ t) (hq : w.Quiet) :
    w.exec (.wait t) = .next r (w.skip (if w.pending.isEmpty then 1 else 2)) := by
  rw [exec_wait_done h hnp]
  cases hp : w.pending with
  | nil =>
    have hb : w.background (fun p => p.ticket != t) ([] : List Pending).length = w := rfl
    rw [hb]
    simp only [hq.draw.1, Nat.zero_ne_one, ↓reduceIte, List.isEmpty_nil]
    rfl
  | cons p rest =>
    have hne : w.eligible (fun p => p.ticket != t) ≠ [] := by
      refine List.ne_nil_of_mem (a := 0) (List.mem_filter.mpr ⟨List.mem_range.mpr ?_, ?_⟩)
      · simp [hp]
      · simp [hp, hnp p (by simp [hp])]
    have h0 : w.tape w.pos = 0 := by simpa using hq 0
    have hb : w.background (fun p => p.ticket != t) (p :: rest).length = w.skip 1 :=
      background_zero rest.length hne h0
    rw [hb]
    have hd := (hq.skip 1).draw.1
    simp only [hd, Nat.zero_ne_one, ↓reduceIte, List.isEmpty_cons, Bool.false_eq_true]
    rfl

end World

namespace Commonware.Runtime

open Commonware

variable {w : World} {t : Nat}

/-- On a quiet oracle an await of a completed unit ticket only moves the oracle position. -/
theorem wp_awaitUnit_done_quiet {r : Res Unit} (h : w.reply? t = some (.unit r))
    (hr : r ≠ .Err .invalidHandle) (hnp : ∀ p ∈ w.pending, p.ticket ≠ t) (hq : w.Quiet)
    (Q : Post (Res Unit)) :
    wp (awaitUnit t) Q w = Q.ok r (w.skip (if w.pending.isEmpty then 1 else 2)) := by
  rw [wp_awaitUnit_of_reply h hr, World.exec_wait_done_quiet h hnp hq]

/-- On a quiet oracle an await of a completed bytes ticket only moves the oracle position. -/
theorem wp_awaitBytes_done_quiet {r : Res Bytes} (h : w.reply? t = some (.bytes r))
    (hr : r ≠ .Err .invalidHandle) (hnp : ∀ p ∈ w.pending, p.ticket ≠ t) (hq : w.Quiet)
    (Q : Post (Res Bytes)) :
    wp (awaitBytes t) Q w = Q.ok r (w.skip (if w.pending.isEmpty then 1 else 2)) := by
  rw [wp_awaitBytes_of_reply h hr, World.exec_wait_done_quiet h hnp hq]

end Commonware.Runtime

namespace Commonware.Example

open Commonware.Runtime

/-! ## Worked example -/

/-- Poll a sync handle once. A ready handle gives its result, a pending one is awaited. -/
def pollOrAwait (t : Nat) : M (Res Unit) := do
  let (x, rest) ← Future.poll (awaitUnit t)
  match x with
  | some r => pure r
  | none => rest.await

/--
When the ticket completed before the call, `pollOrAwait` returns the stored reply. The poll
may still be Pending (its scheduling draw is not 0), and then the await of the same future
returns the reply or is the point where the process dies. It never panics and never hangs.
-/
theorem pollOrAwait_done (t : Nat) (r : Res Unit) (w : World)
    (h : w.reply? t = some (.unit r)) (hr : r ≠ .Err .invalidHandle) :
    wp (pollOrAwait t) { ok := fun x _ => x = r, crash := fun _ => True } w := by
  unfold pollOrAwait
  rw [wp_bind, wp_poll_awaitUnit_done h hr]
  by_cases hd : w.draw.1 = 0
  · simp [hd, Post.bind]
  · simp only [hd, ↓reduceIte, Post.bind]
    show wp (awaitUnit t) _ w.draw.2
    have h2 : w.draw.2.reply? t = some (.unit r) := h
    rw [wp_awaitUnit_of_reply h2 hr]
    rcases World.exec_wait_of_reply_cases h2 with ⟨w', hx⟩ | ⟨w', hx⟩ <;> simp [hx]

end Commonware.Example
