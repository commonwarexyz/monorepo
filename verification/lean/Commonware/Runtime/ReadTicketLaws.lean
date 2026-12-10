import Commonware.Runtime.SteadyLaws
import Commonware.Runtime.ReadMany

/-!
# The ticket of a started read

`Blob::start_read_many` issues one read per range and returns their tickets as a handle. This
file says what one such ticket holds in every world, with other requests pending, other reads
of the same blob among them, and other tasks running.

```text
 issue (read id off len) in a world where blob id is steady and shows v0
        |
        v                                   ReadTicket t id off len v0 w, in every later w
 pending   the request is in flight         no reply yet, the blob is still steady and shows v0
        |
        +--> reply Ok bytes   bytes = v0[off, off + len), the range is in bounds or empty
        +--> reply Err e      e is injected c, or offsetOverflow for a range that overflows,
                              or blobInsufficientLength for a nonempty range past the end
```

- `ReadError`, `ReadResult`: exactly which replies a read gives while the blob shows `v0`.
- `ReadTicket.of_issue`: the invariant holds right after the issue.
- `readTicket_stable`: every effect of every task keeps it while no task issues a write, a
  resize or a close of the blob (`Eff.Spares`). Once the reply is stored the invariant needs no
  footprint (`readTicket_done_stable`).
- `wp_awaitBytes_read`, `wp_awaitBytes_read_spec`, `wp_poll_awaitBytes_read`: an await returns
  the stored reply or dies, a poll returns it or says pending. Neither panics or hangs.
-/

namespace Commonware.Runtime

open Commonware

/-! ## What a read replies -/

/--
The errors a read of `len` bytes at `off` can reply while the blob shows `v0` and no mutation
of it is in flight. No other error comes back.

- `injected c`: the runtime reports a failure of its own, for any `c`.
- `offsetOverflow`: exactly for a range that overflows (`Disk.completeRead`).
- `blobInsufficientLength`: only for a nonempty range that does not overflow and ends past
  `v0`.
- `offsetOverflow` also for a range past `v0` whose physical end passes `fileMax`, an
  offset no blob can have, empty or not (`Disk.completeRead`).
-/
inductive ReadError (off len : Nat) (v0 : Bytes) : Error → Prop
  | injected (c : Nat) : ReadError off len v0 (.injected c)
  | overflow (h : u64Max < off + dataOffset + len ∨ bufMax < len) :
      ReadError off len v0 .offsetOverflow
  | short (hr : ¬(u64Max < off + dataOffset + len ∨ bufMax < len)) (hz : len ≠ 0)
      (h : v0.size < off + len) : ReadError off len v0 .blobInsufficientLength
  | far (hr : ¬(u64Max < off + dataOffset + len ∨ bufMax < len))
      (hf : fileMax < off + dataOffset + len) (h : v0.size < off + len) :
      ReadError off len v0 .offsetOverflow

/--
What a completed read of `len` bytes at `off` replies while the blob shows `v0`: the bytes of
the range, which is in bounds or empty and at most `bufMax` long, or one of the errors of
`ReadError`.
-/
def ReadResult (off len : Nat) (v0 : Bytes) : Res Bytes → Prop
  | .Ok bytes =>
    bytes = v0.extract off (off + len) ∧ (off + len ≤ v0.size ∨ len = 0) ∧ len ≤ bufMax
  | .Err e => ReadError off len v0 e

variable {t id off len : Nat} {v0 : Bytes} {w w' : World}

theorem ReadError.ne_invalidHandle {e : Error} (h : ReadError off len v0 e) :
    e ≠ .invalidHandle := by
  cases h <;> exact fun h => (nomatch h)

theorem ReadResult.ne_invalidHandle {r : Res Bytes} (h : ReadResult off len v0 r) :
    r ≠ .Err .invalidHandle := by
  intro hr
  subst hr
  exact ReadError.ne_invalidHandle h rfl

/-- An Ok read returns exactly `len` bytes. -/
theorem ReadResult.size {bytes : Bytes} (h : ReadResult off len v0 (.Ok bytes)) :
    bytes.size = len := by
  obtain ⟨rfl, hin, -⟩ := h
  rw [Array.size_extract]
  omega

/-- The bytes of an Ok read are fewer than 2^63. Premise: the reply is a `ReadResult`. -/
theorem ReadResult.size_lt {bytes : Bytes} (h : ReadResult off len v0 (.Ok bytes)) :
    bytes.size < 2 ^ 63 := by
  have hb : bufMax < 2 ^ 63 := by decide
  have := h.2.2
  rw [h.size]
  omega

/--
The completion of a read through a live handle with no mutation of the blob in flight: a reply
of `ReadResult` for the visible bytes, with either fate and for every oracle answer.
-/
theorem complete_read_result {d : Disk} {mark : Nat} {f : File} (hf : d.handle? id = some f)
    (fate : Option Nat) {inflight : List Request}
    (hq : inflight.filterMap (Request.mutationOn id) = []) (choice : Nat → Nat) :
    ∃ r, (d.complete (.read id off len) mark fate inflight choice).1 = .bytes r ∧
      ReadResult off len f.visible r := by
  have hv : readView f id inflight choice = (f.visible, 0) := by simp [readView, hq]
  simp only [Disk.complete, Disk.completeRead, hf, hv]
  cases fate with
  | some c => exact ⟨_, rfl, .injected c⟩
  | none =>
    by_cases ho : u64Max < off + dataOffset + len ∨ bufMax < len
    · simp only [ho, ite_true]
      exact ⟨_, rfl, .overflow ho⟩
    · simp only [ho, ite_false]
      by_cases hin : off + len ≤ f.visible.size
      · simp only [hin, ite_true]
        exact ⟨_, rfl, rfl, .inl hin, by omega⟩
      · simp only [hin, ite_false]
        by_cases hz : len = 0
        · subst hz
          simp only [ite_true]
          by_cases hfar : fileMax < off + dataOffset
          · simp only [hfar, ite_true]
            split
            · exact ⟨_, rfl, (Array.extract_eq_empty_of_le (by omega)).symm, .inr rfl, by omega⟩
            · exact ⟨_, rfl, .far ho (by omega) (by omega)⟩
          · simp only [hfar, ite_false]
            exact ⟨_, rfl, (Array.extract_eq_empty_of_le (by omega)).symm, .inr rfl, by omega⟩
        · simp only [hz, ite_false]
          by_cases hfar : fileMax < off + dataOffset + len
          · simp only [hfar, ite_true]
            split
            · exact ⟨_, rfl, .short ho hz (by omega)⟩
            · exact ⟨_, rfl, .far ho hfar (by omega)⟩
          · simp only [hfar, ite_false]
            exact ⟨_, rfl, .short ho hz (by omega)⟩

/-! ## The state of a read ticket -/

/--
Where the read of ticket `t` for `len` bytes at `off` of blob `id` stands. `v0` is what the
blob shows.
-/
inductive ReadState (t id off len : Nat) (v0 : Bytes) (w : World) : Prop
  /-- The request is in flight, and the blob is steady and still shows `v0`. -/
  | pending (hp : (⟨t, .read id off len, 0⟩ : Pending) ∈ w.pending) (hs : Steady id v0 w)
  /-- The reply is stored. It is the range of `v0` or a read error. -/
  | done (r : Res Bytes) (hr : w.reply? t = some (.bytes r)) (hres : ReadResult off len v0 r)

/--
The invariant of a started read: every ticket is in use once (`TicketsOk`) and the ticket is
in one of the two states of `ReadState`.
-/
structure ReadTicket (t id off len : Nat) (v0 : Bytes) (w : World) : Prop where
  tickets : w.TicketsOk
  state : ReadState t id off len v0 w

/-- Two pending requests with the same ticket are the same request. -/
theorem _root_.World.TicketsOk.pending_eq (h : w.TicketsOk) {p q : Pending}
    (hp : p ∈ w.pending) (hq : q ∈ w.pending) (ht : p.ticket = q.ticket) : p = q := by
  have key : ∀ l : List Pending, (l.map (·.ticket)).Nodup → p ∈ l → q ∈ l → p = q := by
    intro l
    induction l with
    | nil => intro _ hp; cases hp
    | cons a rest ih =>
      intro hn hp hq
      rw [List.map_cons, List.nodup_cons] at hn
      rcases List.mem_cons.mp hp with rfl | hp' <;> rcases List.mem_cons.mp hq with rfl | hq'
      · rfl
      · exact absurd (ht ▸ List.mem_map_of_mem (f := (·.ticket)) hq') hn.1
      · exact absurd (ht ▸ List.mem_map_of_mem (f := (·.ticket)) hp') hn.1
      · exact ih hn.2 hp' hq'
  exact key _ h.nodup hp hq

theorem _root_.World.TicketsOk.congr (hp : w'.pending = w.pending) (hd : w'.done = w.done)
    (hn : w'.next = w.next) (h : w.TicketsOk) : w'.TicketsOk := by
  have hr : ∀ u, w'.reply? u = w.reply? u := fun u => by unfold World.reply?; rw [hd]
  exact ⟨fun x hx => hn ▸ h.done x (hd ▸ hx), fun p hp' => hn ▸ h.pending p (hp ▸ hp'),
    hp ▸ h.nodup, fun p hp' => (hr _).trans (h.apart p (hp ▸ hp'))⟩

/-! ## Every step keeps the invariant -/

theorem ReadTicket.completeAt (h : ReadTicket t id off len v0 w) (i : Nat) (fate : Option Nat) :
    ReadTicket t id off len v0 (w.completeAt i fate) := by
  refine ⟨h.tickets.completeAt i fate, ?_⟩
  cases h.state with
  | done r hr hres => exact .done r (World.reply?_completeAt w i fate t _ hr) hres
  | pending hmem hs =>
    cases hp : w.pending[i]? with
    | none =>
      have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
      rw [hw]
      exact .pending hmem hs
    | some p =>
      obtain ⟨-, hpend⟩ := World.completeAt_disk w i fate p hp
      have hpm : p ∈ w.pending := List.mem_of_getElem? hp
      by_cases hpt : p.ticket = t
      · have hpe : p = ⟨t, .read id off len, 0⟩ := h.tickets.pending_eq hpm hmem hpt
        have hnone := h.tickets.apart p hpm
        have hreply : (w.completeAt i fate).reply? t = some (w.disk.complete p.req p.mark fate
            ((w.pending.eraseIdx i).map (·.req)) (fun j => w.peek j)).1 := by
          unfold World.reply? at hnone ⊢
          rw [Option.map_eq_none_iff, hpt] at hnone
          simp [World.completeAt, hp, List.find?_append, hnone, hpt]
        rw [hpe] at hreply
        obtain ⟨f, hf, hv⟩ := hs.handle
        obtain ⟨r, hr, hres⟩ := complete_read_result (off := off) (len := len) (mark := 0) hf fate
          (hs.quiet (l := w.pending.eraseIdx i) fun q hq => List.mem_of_mem_eraseIdx hq)
          (fun j => w.peek j)
        exact .done r (hreply.trans (congrArg some hr)) (hv ▸ hres)
      · refine .pending ?_ (hs.completeAt i fate)
        rw [hpend]
        obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hmem
        refine List.mem_eraseIdx_iff_getElem?.mpr ⟨j, fun hji => hpt ?_, hj⟩
        rw [hji, hp] at hj
        cases hj
        rfl

/--
Every effect of every task keeps the invariant of a started read, as long as no task issues a
write, a resize or a close of the blob: when the effect returns and when the process dies at
it. Other tasks may issue and complete any other request, reads of this blob included.
-/
theorem readTicket_stable (t id off len : Nat) (v0 : Bytes) :
    World.Stable (Eff.Spares id) (ReadTicket t id off len v0) := by
  refine World.stable_of_steps (fun w w' hd hp hdn hn h => ⟨h.tickets.congr hp hdn hn, ?_⟩)
    (fun _ i fate h => h.completeAt i fate) (fun w r hr h => ⟨h.tickets.issue r _, ?_⟩)
  · cases h.state with
    | pending hmem hs => exact .pending (hp ▸ hmem) (hs.congr hd hp)
    | done r hrep hres =>
      refine .done r ?_ hres
      unfold World.reply? at hrep ⊢
      rw [hdn]
      exact hrep
  · cases h.state with
    | pending hmem hs => exact .pending (List.mem_append_left _ hmem) (hs.issue hr _)
    | done r hrep hres => exact .done r hrep hres

/--
The invariant of a started read holds wherever a computation of the footprint stops, where it
has a meaning.
-/
theorem wpd_readTicket {α : Type} {mc : M α} (hm : mc.Within (Eff.Spares id))
    (h : ReadTicket t id off len v0 w) :
    wpd mc { ok := fun _ w' => ReadTicket t id off len v0 w', panic := True,
             crash := fun w' => ReadTicket t id off len v0 w', div := True } w :=
  wpd_within (readTicket_stable t id off len v0) hm h

/-! ## From the issue on -/

/--
The invariant holds right after the issue of a read of a steady blob, and the blob is still
steady. `v0` is what the blob showed before the issue: the completions that the issue lets
happen first do not change it.
-/
theorem ReadTicket.of_issue (ht : w.TicketsOk) (hs : Steady id v0 w)
    (hx : w.exec (.issue (.read id off len)) = .next t w') :
    ReadTicket t id off len v0 w' ∧ Steady id v0 w' := by
  have hs' := (steady_stable id v0).next (.issue (.read id off len))
    (Request.spares_read id id off len) w t w' hs hx
  obtain ⟨-, -, hp⟩ := exec_issue_inv hx
  refine ⟨⟨World.ticketsOk_stable.next (.issue (.read id off len)) trivial w t w' ht hx,
    .pending ?_ hs'⟩, hs'⟩
  rw [hp]
  exact List.mem_append_right _ (List.mem_singleton.mpr rfl)

/-- A stored reply of the right shape is a read ticket in its final state. -/
theorem ReadTicket.of_reply (ht : w.TicketsOk) {r : Res Bytes}
    (hr : w.reply? t = some (.bytes r)) (hres : ReadResult off len v0 r) :
    ReadTicket t id off len v0 w :=
  ⟨ht, .done r hr hres⟩

/-! ## Reading the invariant -/

/-- The ticket of a started read is issued in every later world. -/
theorem ReadTicket.issued (h : ReadTicket t id off len v0 w) : w.Issued t := by
  cases h.state with
  | pending hmem _ => exact .inl ⟨_, hmem, rfl⟩
  | done r hr _ => exact .of_reply hr

/-- The reply of a started read, once there is one, is the range of `v0` or a read error. -/
theorem ReadTicket.reply_cases (h : ReadTicket t id off len v0 w) :
    w.reply? t = none ∨ ∃ r, w.reply? t = some (.bytes r) ∧ ReadResult off len v0 r := by
  cases h.state with
  | pending hmem _ => exact .inl (h.tickets.apart _ hmem)
  | done r hr hres => exact .inr ⟨r, hr, hres⟩

/-- While the ticket has no reply its request is in flight and the blob is steady. -/
theorem ReadTicket.steady (h : ReadTicket t id off len v0 w) (hn : w.reply? t = none) :
    Steady id v0 w := by
  cases h.state with
  | pending _ hs => exact hs
  | done r hr _ =>
    rw [hn] at hr
    cases hr

/--
A started read never overlaps a write or resize of its blob: in every world in which its
ticket has no reply, no pending request mutates the blob and the blob shows `v0`, so its
completion is the one with nothing in flight (`complete_read_quiet`). Premises: the
invariant of the ticket, no reply yet. Pure: no outcomes.
-/
theorem ReadTicket.quiet (h : ReadTicket t id off len v0 w) (hn : w.reply? t = none) :
    (w.pending.map (·.req)).filterMap (Request.mutationOn id) = [] ∧
      ∃ f, w.disk.handle? id = some f ∧ f.visible = v0 :=
  ⟨(h.steady hn).quiet fun _ hp => hp, (h.steady hn).handle⟩

/--
A blob with a write or resize of it in flight is not steady, so no read of it can start a
ticket (`ReadTicket.of_issue`). Premise: a pending request writes or resizes blob `id`.
Pure: no outcomes.
-/
theorem Steady.not_of_pending {r : Request} (hr : r.logs? = some id)
    (hp : ∃ p ∈ w.pending, p.req = r) : ¬ Steady id v0 w := by
  intro hs
  obtain ⟨p, hp, rfl⟩ := hp
  exact (hs.spared p hp).1 hr

/--
Once the reply is stored, every effect of every task keeps the invariant, with no condition on
what is issued: later writes to the blob do not change a reply.
-/
theorem readTicket_done_stable (t id off len : Nat) (v0 : Bytes) :
    World.Stable (fun _ => True)
      (fun w => ReadTicket t id off len v0 w ∧ (w.reply? t).isSome) := by
  have key : ∀ w : World, ReadTicket t id off len v0 w ∧ (w.reply? t).isSome →
      ∃ r, w.reply? t = some (.bytes r) ∧ ReadResult off len v0 r := by
    rintro w ⟨h, hsome⟩
    rcases h.reply_cases with hn | hr
    · rw [hn] at hsome
      cases hsome
    · exact hr
  constructor
  · intro e _ w x w' hw hx
    obtain ⟨r, hr, hres⟩ := key w hw
    have hr' := (World.reply_stable t (.bytes r)).next e trivial w x w' hr hx
    exact ⟨⟨World.ticketsOk_stable.next e trivial w x w' hw.1.tickets hx, .done r hr' hres⟩,
      by rw [hr']; rfl⟩
  · intro e _ w w' hw hx
    obtain ⟨r, hr, hres⟩ := key w hw
    have hr' := (World.reply_stable t (.bytes r)).crash e trivial w w' hr hx
    exact ⟨⟨World.ticketsOk_stable.crash e trivial w w' hw.1.tickets hx, .done r hr' hres⟩,
      by rw [hr']; rfl⟩

/-! ## Awaiting and polling the ticket -/

/--
What a wait on the ticket of a started read returns: the reply that is stored under the ticket
in the world it leaves, which is the range of `v0` or a read error.
-/
theorem ReadTicket.exec_wait (h : ReadTicket t id off len v0 w) {x : Reply}
    (hx : w.exec (.wait t) = .next x w') :
    ReadTicket t id off len v0 w' ∧ w'.reply? t = some x ∧
      ∃ r, x = .bytes r ∧ ReadResult off len v0 r := by
  have h' := (readTicket_stable t id off len v0).next (.wait t) trivial w x w' h hx
  have hrep := World.exec_wait_reply hx
  refine ⟨h', hrep, ?_⟩
  rcases h'.reply_cases with hn | ⟨r, hr, hres⟩
  · rw [hrep] at hn
    cases hn
  · rw [hrep] at hr
    cases hr
    exact ⟨r, rfl, hres⟩

/--
The rule for awaiting the ticket of a started read, in every world. The await returns the
reply stored under the ticket, or the process dies at it. It never panics and never hangs.
-/
theorem wp_awaitBytes_read (h : ReadTicket t id off len v0 w) (Q : Post (Res Bytes)) :
    wp (awaitBytes t) Q w =
      ((∀ r w', w.exec (.wait t) = .next (.bytes r) w' → Q.ok r w') ∧
        ∀ w', w.exec (.wait t) = .crash w' → Q.crash w') := by
  rw [wp_awaitBytes_exec]
  cases hx : w.exec (.wait t) with
  | next x w1 =>
    obtain ⟨-, -, r, rfl, hres⟩ := h.exec_wait hx
    simp [hres.ne_invalidHandle]
  | crash w1 => simp
  | hang => exact absurd hx (World.exec_wait_ne_hang h.issued)

/--
An await of the ticket of a started read keeps the invariant and returns the stored reply:
the range of `v0` or a read error.
-/
theorem wp_awaitBytes_read_spec (h : ReadTicket t id off len v0 w) :
    wp (awaitBytes t)
      { ok := fun r w' => ReadTicket t id off len v0 w' ∧ w'.reply? t = some (.bytes r) ∧
          ReadResult off len v0 r,
        crash := fun w' => ReadTicket t id off len v0 w' } w := by
  rw [wp_awaitBytes_read h]
  refine ⟨fun r w' hx => ?_, fun w' hx => ?_⟩
  · obtain ⟨h', hrep, r', hr, hres⟩ := h.exec_wait hx
    cases hr
    exact ⟨h', hrep, hres⟩
  · exact (readTicket_stable t id off len v0).crash (.wait t) trivial w w' h hx

/--
One poll of the ticket of a started read, in every world. It is pending with the same future,
or ready with the stored reply. Pending says nothing about the ticket: the scheduling draw of
the poll can answer pending after the reply was stored. A poll never dies, never panics and
never hangs.
-/
theorem wp_poll_awaitBytes_read (h : ReadTicket t id off len v0 w) :
    wp (Future.poll (awaitBytes t))
      { ok := fun x w' => ReadTicket t id off len v0 w' ∧
          (x = (none, awaitBytes t) ∨
            ∃ r, x = (some r, M.unreachable) ∧ w'.reply? t = some (.bytes r) ∧
              ReadResult off len v0 r) } w := by
  have hd := (readTicket_stable t id off len v0).next .draw trivial w _ _ h rfl
  have hb := (readTicket_stable t id off len v0).next (.poll t) trivial w.draw.2 _ _ hd rfl
  rw [wp_poll_awaitBytes]
  refine ⟨fun _ => ⟨hd, .inl rfl⟩, fun _ _ => ⟨hb, .inl rfl⟩,
    fun r _ hrep _ => ⟨hb, .inr ⟨r, rfl, hrep, ?_⟩⟩, fun reply _ hrep hbad => ?_⟩
  · rcases hb.reply_cases with hn | ⟨r', hr, hres⟩
    · rw [hrep] at hn
      cases hn
    · rw [hrep] at hr
      cases hr
      exact hres
  · rcases hb.reply_cases with hn | ⟨r', hr, hres⟩
    · rw [hrep] at hn
      cases hn
    · rw [hrep] at hr
      cases hr
      exact hres.ne_invalidHandle (hbad _ rfl)

end Commonware.Runtime
