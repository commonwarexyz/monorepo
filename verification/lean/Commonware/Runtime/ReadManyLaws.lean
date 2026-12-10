import Commonware.Runtime.ReadTicketLaws

/-!
# The handle of a started batch of reads

`Blob.start_read_many` issues one read per range and returns the future that awaits their
tickets. This file carries `ReadTicket` to the batch, for every world: other requests may be
pending, reads of the same blob among them, and other tasks may run.

```text
 Steady id v0 w, TicketsOk w
   start_read_many ranges   -->  fut, ReadTickets ts id ranges v0 w', ReadsHandle .. fut
   ... any effects that issue no write, resize or close of the blob ...
   await fut                -->  Ok bs    bs = the ranges of v0, in range order, each in bounds
                                 Err e    e is a read error of one of the ranges
                                 or the process dies at one of the waits
   poll fut                 -->  the same result, or pending with a handle future again
```

- `ReadTickets`, `readTickets_stable`: the invariant of the batch and its footprint.
- `wp_issueReads`, `wp_start_read_many`, `wp_start_read_one`: creation at the issue.
- `ReadsHandle`, `wp_readsHandle_spec`, `wp_poll_readsHandle`: awaiting and polling the handle
  future, also after pending polls. Neither panics or hangs.
- `readsFut_await_then_await_agree`, `readsFut_poll_then_await_agree`: copies of the handle
  future agree, in every world.
- `Blob.start_read_one_await`: one range, started and awaited at once, is `Blob.read_at`.
- `read_many_now_agrees`: the default body is the schedule in which the handle is awaited
  before it is handed out. From then on the model handle returns what the ready handle holds.
-/

namespace Commonware.Runtime

open Commonware

variable {id k : Nat} {v0 : Bytes} {w w' : World} {ts : List Nat} {ranges : List (Nat × Nat)}

/-! ## The invariant of a batch -/

/-- The bytes of the range `(offset, len)` of `v0`. -/
def rangeOf (v0 : Bytes) (r : Nat × Nat) : Bytes := v0.extract r.1 (r.1 + r.2)

/-- The range is within `v0`, or empty, and at most `bufMax` long. -/
def InRange (v0 : Bytes) (r : Nat × Nat) : Prop :=
  (r.1 + r.2 ≤ v0.size ∨ r.2 = 0) ∧ r.2 ≤ bufMax

/--
What the handle of a batch returns while the blob shows `v0`. "Awaiting the handle yields the
bytes of every range, in range order. Any error fails the whole read": the error is a read
error of one of the ranges.
-/
def ReadsResult (ranges : List (Nat × Nat)) (v0 : Bytes) : Res (List Bytes) → Prop
  | .Ok bs => bs = ranges.map (rangeOf v0) ∧ ∀ r ∈ ranges, InRange v0 r
  | .Err e => ∃ r ∈ ranges, ReadError r.1 r.2 v0 e

/-- The bytes of each range of an Ok batch are fewer than 2^63. Premise: the reply is a
`ReadsResult`. -/
theorem ReadsResult.size_lt {bs : List Bytes} (h : ReadsResult ranges v0 (.Ok bs)) :
    ∀ b ∈ bs, b.size < 2 ^ 63 := by
  intro b hb
  obtain ⟨rfl, hin⟩ := h
  obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hb
  have h63 : bufMax < 2 ^ 63 := by decide
  have := (hin r hr).2
  unfold rangeOf
  rw [Array.size_extract]
  omega

/-- The tickets `ts` are the reads of `ranges` on blob `id`, in range order. -/
def ReadTickets (ts : List Nat) (id : Nat) (ranges : List (Nat × Nat)) (v0 : Bytes)
    (w : World) : Prop :=
  ts.length = ranges.length ∧ ∀ x ∈ ts.zip ranges, ReadTicket x.1 id x.2.1 x.2.2 v0 w

/-- A batch of one range is its ticket. -/
theorem readTickets_single {t off len : Nat} :
    ReadTickets [t] id [(off, len)] v0 w ↔ ReadTicket t id off len v0 w := by
  constructor
  · exact fun h => h.2 (t, off, len) (by simp)
  · intro h
    refine ⟨rfl, fun x hx => ?_⟩
    simp only [List.zip_cons_cons, List.zip_nil_left, List.mem_singleton] at hx
    subst hx
    exact h

/-- The ticket at a position of the batch. -/
theorem ReadTickets.get (h : ReadTickets ts id ranges v0 w) {i t : Nat} {r : Nat × Nat}
    (ht : ts[i]? = some t) (hr : ranges[i]? = some r) : ReadTicket t id r.1 r.2 v0 w := by
  refine h.2 (t, r) (List.mem_iff_getElem?.mpr ⟨i, ?_⟩)
  rw [List.getElem?_zip_eq_some]
  exact ⟨ht, hr⟩

/--
Every effect of every task keeps the invariant of a batch while no task issues a write, a
resize or a close of the blob: when the effect returns and when the process dies at it.
-/
theorem readTickets_stable (ts : List Nat) (id : Nat) (ranges : List (Nat × Nat)) (v0 : Bytes) :
    World.Stable (Eff.Spares id) (ReadTickets ts id ranges v0) where
  next := fun e he w r w' hw hx =>
    ⟨hw.1, fun x hm => (readTicket_stable x.1 id x.2.1 x.2.2 v0).next e he w r w' (hw.2 x hm) hx⟩
  crash := fun e he w w' hw hx =>
    ⟨hw.1, fun x hm => (readTicket_stable x.1 id x.2.1 x.2.2 v0).crash e he w w' (hw.2 x hm) hx⟩

/--
The invariant of a batch holds wherever a computation of the footprint stops, where it has a
meaning.
-/
theorem wpd_readTickets {α : Type} {mc : M α} (hm : mc.Within (Eff.Spares id))
    (h : ReadTickets ts id ranges v0 w) :
    wpd mc { ok := fun _ w' => ReadTickets ts id ranges v0 w', panic := True,
             crash := fun w' => ReadTickets ts id ranges v0 w', div := True } w :=
  wpd_within (readTickets_stable ts id ranges v0) hm h

/-! ## Footprints -/

/-- The start of a batch is within the footprint that spares a blob: it issues reads only. -/
theorem within_spares_issueReads (b : Blob) (ranges : List (Nat × Nat)) (id : Nat) :
    (b.issueReads ranges).Within (Eff.Spares id) := by
  induction ranges with
  | nil => exact M.within_pure _
  | cons r rest ih =>
    exact (M.within_issue (Request.spares_read id b.id r.1 r.2)).bind fun _ =>
      ih.bind fun _ => M.within_pure _

theorem within_spares_startReads (b : Blob) (ranges : List (Nat × Nat)) (id : Nat) :
    (b.startReads ranges).Within (Eff.Spares id) := by
  refine M.Within.bind (M.Within.bind (within_spares_issueReads b ranges id) fun _ =>
    M.Within.bind ?_ fun _ => M.within_pure _) fun _ => M.within_pure _
  unfold pickStart
  split
  · exact M.within_pure _
  · exact M.within_draw trivial

theorem within_spares_start_read_many (b : Blob) (ranges : List (Nat × Nat)) (id : Nat) :
    (b.start_read_many ranges).Within (Eff.Spares id) := by
  unfold Blob.start_read_many
  split
  · exact within_spares_startReads b ranges id
  · refine (M.within_draw trivial).bind fun k => ?_
    split
    · exact M.within_pure _
    · exact within_spares_startReads b ranges id

/-- `Blob.read_at` is within the footprint that spares a blob. -/
theorem within_spares_read_at (b : Blob) (off len id : Nat) :
    (b.read_at off len).Within (Eff.Spares id) :=
  within_read_at b off len (Request.spares_read id b.id off len) fun _ => trivial

/-! ## Starting a batch -/

/--
The reads of a batch on a steady blob, in every world a run can reach. Every ticket holds its
invariant from here on, with the bytes `v0` the blob showed before the first issue, and the
blob is still steady. An issue never dies, never panics and never hangs.
-/
theorem wp_issueReads (b : Blob) (ranges : List (Nat × Nat)) (ht : w.TicketsOk)
    (hs : Steady b.id v0 w) :
    wp (b.issueReads ranges)
      { ok := fun ts w' => w'.TicketsOk ∧ Steady b.id v0 w' ∧
          ReadTickets ts b.id ranges v0 w' } w := by
  induction ranges generalizing w with
  | nil =>
    rw [Blob.issueReads_nil, wp_pure]
    exact ⟨ht, hs, rfl, fun x hx => by simp at hx⟩
  | cons r rest ih =>
    rw [Blob.issueReads_cons, wp_bind]
    show wp (M.lift (.op (.issue (.read b.id r.1 r.2)) .ret)) _ w
    rw [wp_op]
    cases hx : w.exec (.issue (.read b.id r.1 r.2)) with
    | next t w1 =>
      obtain ⟨hticket, hs1⟩ := ReadTicket.of_issue ht hs hx
      simp only [Post.bind_ok, wp_bind]
      refine wp_mono (wp_and_within (readTicket_stable t b.id r.1 r.2 v0)
        (within_spares_issueReads b rest b.id) hticket (ih hticket.tickets hs1)) ?_ id
        (fun _ h => h.1) id
      rintro ts w2 ⟨⟨ht2, hs2, hlen, hts⟩, ht'⟩
      simp only [Post.bind_ok, wp_pure]
      refine ⟨ht2, hs2, by simp [hlen], fun x hm => ?_⟩
      simp only [List.zip_cons_cons, List.mem_cons] at hm
      rcases hm with rfl | hm
      · exact ht'
      · exact hts x hm
    | crash w1 => exact absurd hx (exec_issue_ne_crash w w1 _)
    | hang => simp [World.exec] at hx

/-- The tickets and the start position of a batch on a steady blob. -/
theorem wp_startReadTickets (b : Blob) (ranges : List (Nat × Nat)) (ht : w.TicketsOk)
    (hs : Steady b.id v0 w) :
    wp (b.startReadTickets ranges)
      { ok := fun x w' => w'.TicketsOk ∧ Steady b.id v0 w' ∧
          ReadTickets x.1 b.id ranges v0 w' } w := by
  unfold Blob.startReadTickets
  rw [wp_bind]
  refine wp_mono (wp_issueReads b ranges ht hs) ?_ id (fun _ h => h) id
  rintro ts w1 ⟨ht1, hs1, hts⟩
  simp only [Post.bind_ok, wp_bind]
  unfold pickStart
  split
  · simp only [wp_pure, Post.bind_ok]
    exact ⟨ht1, hs1, hts⟩
  · simp only [wp_draw, Post.bind_ok, wp_pure]
    exact ⟨ht1.draw, Steady.congr (w := w1) (w' := w1.draw.2) rfl rfl hs1,
      (readTickets_stable ts b.id ranges v0).next .draw trivial w1 _ _ hts rfl⟩

/-- The reads of a batch on a steady blob: the handle future of tickets whose invariant holds
from here on. The blob is still steady and shows the same bytes. -/
theorem wp_startReads (b : Blob) (ranges : List (Nat × Nat)) (ht : w.TicketsOk)
    (hs : Steady b.id v0 w) :
    wp (b.startReads ranges)
      { ok := fun fut w' => ∃ ts k, fut = readsFut k ts ∧ w'.TicketsOk ∧ Steady b.id v0 w' ∧
          ReadTickets ts b.id ranges v0 w' } w := by
  unfold Blob.startReads
  rw [wp_bind]
  refine wp_mono (wp_startReadTickets b ranges ht hs) ?_ id (fun _ h => h) id
  rintro x w1 ⟨ht1, hs1, hts⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨x.1, x.2, rfl, ht1, hs1, hts⟩

/--
`Blob.start_read_many` on a steady blob, in every world a run can reach, whatever else is
pending. It returns the handle future of tickets whose invariant holds from here on, or, only
for a batch whose ranges cannot share one buffer (`batchFits` false), a ready `OffsetOverflow`
with no read issued. The blob is still steady and shows the same bytes.
-/
theorem wp_start_read_many (b : Blob) (ranges : List (Nat × Nat)) (ht : w.TicketsOk)
    (hs : Steady b.id v0 w) :
    wp (b.start_read_many ranges)
      { ok := fun fut w' => w'.TicketsOk ∧ Steady b.id v0 w' ∧
          ((∃ ts k, fut = readsFut k ts ∧ ReadTickets ts b.id ranges v0 w') ∨
            (batchFits ranges = false ∧ fut = pure (.Err .offsetOverflow))) } w := by
  unfold Blob.start_read_many
  split
  · refine wp_mono (wp_startReads b ranges ht hs) ?_ id (fun _ h => h) id
    rintro fut w1 ⟨ts, k, rfl, ht1, hs1, hts⟩
    exact ⟨ht1, hs1, .inl ⟨ts, k, rfl, hts⟩⟩
  · rename_i hf
    have hf' : batchFits ranges = false := by simpa using hf
    have ht1 := ht.draw
    have hs1 : Steady b.id v0 w.draw.2 := Steady.congr (w := w) (w' := w.draw.2) rfl rfl hs
    simp only [wp_bind, wp_draw, Post.bind_ok]
    split
    · simp only [wp_pure]
      exact ⟨ht1, hs1, .inr ⟨hf', by first | rfl | trivial⟩⟩
    · refine wp_mono (wp_startReads b ranges ht1 hs1) ?_ id (fun _ h => h) id
      rintro fut w2 ⟨ts, k, rfl, ht2, hs2, hts⟩
      exact ⟨ht2, hs2, .inl ⟨ts, k, rfl, hts⟩⟩

/-- `wp_start_read_many` for a batch whose ranges share one buffer: always the handle future of
its tickets. -/
theorem wp_start_read_many_fits (b : Blob) {ranges : List (Nat × Nat)}
    (hf : batchFits ranges = true) (ht : w.TicketsOk) (hs : Steady b.id v0 w) :
    wp (b.start_read_many ranges)
      { ok := fun fut w' => ∃ ts k, fut = readsFut k ts ∧ w'.TicketsOk ∧ Steady b.id v0 w' ∧
          ReadTickets ts b.id ranges v0 w' } w := by
  rw [Blob.start_read_many_fits b hf]
  exact wp_startReads b ranges ht hs

/-- The least batch whose ranges cannot share one buffer: two ranges of `isize::MAX` bytes and
1 byte, each within the limit of one read, whose lengths add up to `isize::MAX + 1`. With one
byte less in total they share one buffer. -/
theorem batchFits_least :
    batchFits [(0, bufMax), (0, 1)] = false ∧ batchFits [(0, bufMax), (0, 0)] = true := by
  decide

/-- On the oracle answer 0 the least batch that cannot share one buffer fails at its start: the
handle future is a ready `OffsetOverflow`, and no read is issued (nothing becomes pending). -/
theorem wp_start_read_many_least (b : Blob) (h0 : w.tape w.pos = 0) :
    wp (b.start_read_many [(0, bufMax), (0, 1)])
      { ok := fun fut w' => fut = pure (.Err .offsetOverflow) ∧ w'.pending = w.pending } w := by
  rw [Blob.start_read_many, if_neg (by rw [batchFits_least.1]; decide)]
  simp only [wp_bind, wp_draw, Post.bind_ok, World.draw, h0, ↓reduceIte, wp_pure]
  refine ⟨?_, ?_⟩ <;> first | trivial | rfl

/-- `Blob.start_read_many` for one range: the handle future of one read ticket. -/
theorem wp_start_read_one (b : Blob) (off len : Nat) (ht : w.TicketsOk)
    (hs : Steady b.id v0 w) :
    wp (b.start_read_many [(off, len)])
      { ok := fun fut w' => ∃ t, fut = readsFut 0 [t] ∧ ReadTicket t b.id off len v0 w' ∧
          Steady b.id v0 w' } w := by
  rw [Blob.start_read_many_single, wp_bind]
  show wp (M.lift (.op (.issue (.read b.id off len)) .ret)) _ w
  rw [wp_op]
  cases hx : w.exec (.issue (.read b.id off len)) with
  | next t w1 =>
    obtain ⟨hticket, hs1⟩ := ReadTicket.of_issue ht hs hx
    simp only [Post.bind_ok, wp_pure]
    exact ⟨t, rfl, hticket, hs1⟩
  | crash w1 => exact absurd hx (exec_issue_ne_crash w w1 _)
  | hang => simp [World.exec] at hx

/-! ## Awaiting the handle future -/

/-- What waiting a part of a batch returns when the buffers `acc` were read before it. -/
def ReadsFrom (acc : List Bytes) (ranges : List (Nat × Nat)) (v0 : Bytes) :
    Res (List Bytes) → Prop
  | .Ok bs => bs = acc ++ ranges.map (rangeOf v0) ∧ ∀ r ∈ ranges, InRange v0 r
  | .Err e => ∃ r ∈ ranges, ReadError r.1 r.2 v0 e

/--
Awaiting read tickets in list order under an invariant `S` that the footprint keeps and that
gives every ticket its `ReadTicket`. The await keeps `S`, returns the ranges of `v0` behind
`acc` or a read error of one of the ranges, or the process dies at a wait. No panic, no hang.
-/
theorem wp_awaitReads_inv {S : World → Prop} (hS : World.Stable (Eff.Spares id) S)
    (reads : List (Nat × Nat × Nat))
    (hT : ∀ w, S w → ∀ x ∈ reads, ReadTicket x.1 id x.2.1 x.2.2 v0 w) (acc : List Bytes)
    (hw : S w) :
    wp (awaitReads acc (reads.map (·.1)))
      { ok := fun r w' => S w' ∧ ReadsFrom acc (reads.map (·.2)) v0 r,
        crash := fun w' => S w' } w := by
  induction reads generalizing acc w with
  | nil =>
    rw [List.map_nil, awaitReads_nil, wp_pure]
    exact ⟨hw, by simp [ReadsFrom]⟩
  | cons x rest ih =>
    rw [List.map_cons, awaitReads_cons, wp_bind]
    have h1 := hT w hw x (List.mem_cons_self ..)
    refine wp_mono (wp_and_within hS ((M.ticketOnly_awaitBytes x.1).spares id) hw
      (wp_awaitBytes_read_spec h1)) ?_ (fun h => h) (fun _ h => h.2) fun h => h
    rintro r w1 ⟨⟨-, -, hres⟩, hS1⟩
    simp only [Post.bind_ok]
    cases r with
    | Err e =>
      rw [wp_pure]
      exact ⟨hS1, x.2, by simp, hres⟩
    | Ok bytes =>
      refine wp_mono (ih (fun w hw y hy => hT w hw y (List.mem_cons_of_mem _ hy))
        (acc ++ [bytes]) hS1) ?_ (fun h => h) (fun _ h => h) fun h => h
      rintro r w2 ⟨hS2, hr⟩
      refine ⟨hS2, ?_⟩
      cases r with
      | Ok bs =>
        obtain ⟨hbs, hin⟩ := hr
        refine ⟨?_, fun y hy => ?_⟩
        · rw [hbs, hres.1]
          simp [rangeOf]
        · rcases List.mem_cons.mp hy with rfl | hy
          · exact hres.2
          · exact hin y hy
      | Err e =>
        obtain ⟨y, hy, he⟩ := hr
        exact ⟨y, List.mem_cons_of_mem _ hy, he⟩

/--
`fut` is the handle future of the batch: the future the start returned, or what a pending
poll of such a future returned. `j` of the tickets, from the start position on, were read
by earlier polls, and their ranges are within `v0`.
-/
def ReadsHandle (ts : List Nat) (ranges : List (Nat × Nat)) (v0 : Bytes) (k : Nat)
    (fut : Future (Res (List Bytes))) : Prop :=
  ∃ j, (∀ r ∈ (startAt k ranges).take j, InRange v0 r) ∧
    fut = readsRest ts.length k (((startAt k ranges).take j).map (rangeOf v0))
      ((startAt k ts).drop j)

/-- The future the start returned is the handle future of its batch. -/
theorem readsHandle_start (ts : List Nat) (ranges : List (Nat × Nat)) (v0 : Bytes) (k : Nat) :
    ReadsHandle ts ranges v0 k (readsFut k ts) :=
  ⟨0, by simp, by simp [readsFut]⟩

theorem ReadsHandle.ticketOnly {fut : Future (Res (List Bytes))}
    (h : ReadsHandle ts ranges v0 k fut) : fut.TicketOnly := by
  obtain ⟨j, -, rfl⟩ := h
  exact ticketOnly_readsRest _ _ _ _

private theorem zip_parts (h : ts.length = ranges.length) (j : Nat) :
    (startAt k ts).drop j = ((startAt k (ts.zip ranges)).drop j).map (·.1) ∧
      ((startAt k (ts.zip ranges)).drop j).map (·.2) = (startAt k ranges).drop j := by
  have h1 : (ts.zip ranges).map (·.1) = ts := List.map_fst_zip (Nat.le_of_eq h)
  have h2 : (ts.zip ranges).map (·.2) = ranges := List.map_snd_zip (Nat.le_of_eq h.symm)
  constructor
  · rw [List.map_drop, map_startAt, h1]
  · rw [List.map_drop, map_startAt, h2]

/-- The result of the handle future from the result of the waits behind `j` read tickets. -/
private theorem readsResult_finish (h : ts.length = ranges.length) {j : Nat}
    (hj : ∀ r ∈ (startAt k ranges).take j, InRange v0 r) {r : Res (List Bytes)}
    (hr : ReadsFrom (((startAt k ranges).take j).map (rangeOf v0)) ((startAt k ranges).drop j)
      v0 r) : ReadsResult ranges v0 (finishReads ts.length k r) := by
  cases r with
  | Err e =>
    obtain ⟨y, hy, he⟩ := hr
    exact ⟨y, mem_startAt.mp (List.mem_of_mem_drop hy), he⟩
  | Ok bs =>
    obtain ⟨hbs, hin⟩ := hr
    have hall : bs = startAt k (ranges.map (rangeOf v0)) := by
      rw [hbs, ← List.map_append, List.take_append_drop, map_startAt]
    refine ⟨?_, fun y hy => ?_⟩
    · show unstart ts.length k bs = _
      rw [hall, h, ← List.length_map (f := rangeOf v0)]
      exact unstart_startAt k _
    · have hm : y ∈ startAt k ranges := mem_startAt.mpr hy
      rw [← List.take_append_drop j (startAt k ranges)] at hm
      rcases List.mem_append.mp hm with h1 | h2
      · exact hj y h1
      · exact hin y h2

/--
The rule for awaiting the handle future of a batch, in every world. The await keeps the
invariant and returns the bytes of every range of `v0` in range order, each range in bounds
or empty, or a read error of one of the ranges, or the process dies at one of its waits. It
never panics and never hangs.
-/
theorem wp_readsHandle_spec {fut : Future (Res (List Bytes))}
    (h : ReadTickets ts id ranges v0 w) (hf : ReadsHandle ts ranges v0 k fut) :
    wp fut
      { ok := fun r w' => ReadTickets ts id ranges v0 w' ∧ ReadsResult ranges v0 r,
        crash := fun w' => ReadTickets ts id ranges v0 w' } w := by
  obtain ⟨j, hj, rfl⟩ := hf
  obtain ⟨e1, e2⟩ := zip_parts (k := k) h.1 j
  unfold readsRest
  rw [wp_map, e1]
  refine wp_mono (wp_awaitReads_inv (readTickets_stable ts id ranges v0) _
    (fun w hw x hx => hw.2 x (mem_startAt.mp (List.mem_of_mem_drop hx))) _ h) ?_ (fun h => h)
    (fun _ h => h) fun h => h
  rintro r w1 ⟨hS1, hr⟩
  rw [e2] at hr
  exact ⟨hS1, readsResult_finish h.1 hj hr⟩

/-- The rule for awaiting the future the start returned. -/
theorem wp_readsFut_spec (h : ReadTickets ts id ranges v0 w) (k : Nat) :
    wp (readsFut k ts)
      { ok := fun r w' => ReadTickets ts id ranges v0 w' ∧ ReadsResult ranges v0 r,
        crash := fun w' => ReadTickets ts id ranges v0 w' } w :=
  wp_readsHandle_spec h (readsHandle_start ts ranges v0 k)

/-! ## Polling the handle future -/

/--
A poll of a future that awaits a bytes ticket and goes on with `F`. A scheduling draw that is
not 0: pending, the same future. After a 0, pending while the ticket has no reply, and
completed with `bytes r`: the poll goes on in `F r`, in the world after the completions the
oracle schedules at this poll.
-/
theorem wp_poll_awaitBytes_bind {β : Type} (t : Nat) (F : Res Bytes → Future β)
    (Q : Post (Option β × Future β)) :
    wp (Future.poll (awaitBytes t >>= F)) Q w =
      ((w.draw.1 ≠ 0 → Q.ok (none, awaitBytes t >>= F) w.draw.2) ∧
        (w.draw.1 = 0 →
          (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t = none →
            Q.ok (none, awaitBytes t >>= F) (w.draw.2.background
              (fun _ => true) w.draw.2.pending.length)) ∧
        (∀ r, w.draw.1 = 0 →
          (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t = some
            (.bytes r) → r ≠ .Err .invalidHandle →
          wp (Future.poll (F r)) Q (w.draw.2.background (fun _ => true) w.draw.2.pending.length)) ∧
        (∀ reply, w.draw.1 = 0 →
          (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t = some reply →
          (∀ r, reply = .bytes r → r = .Err .invalidHandle) → Q.panic)) := by
  have hassoc : awaitBytes t >>= F = awaitReply t >>= fun x =>
      (match x with
        | .bytes r => pure r
        | _ => M.unreachable : M (Res Bytes)) >>= F := by
    unfold awaitBytes
    rw [bind_assoc]
    rfl
  conv => lhs; rw [hassoc, wp_poll_awaitReply_bind]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte]
    cases (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
    | none => simp [hassoc]
    | some reply =>
      cases reply with
      | bytes r =>
        cases r with
        | Ok u => simp [Reply.error?]
        | Err e => by_cases he : e = .invalidHandle <;> simp [Reply.error?, he]
      | unit r => cases r <;> simp [Reply.error?]
      | opened r => cases r <;> simp [Reply.error?]
      | names r => cases r <;> simp [Reply.error?]
  · simp [hd, hassoc]

/--
One poll of an await of read tickets in list order, mapped by `g`, under an invariant `S` as
in `wp_awaitReads_inv`. Pending: the first `n` tickets were read, their ranges are in bounds,
and the rest is the await of the others behind their buffers. Ready: the result of the await.
A poll never dies, and here it never panics and never hangs.
-/
theorem wp_poll_awaitReads_inv {β : Type} {S : World → Prop}
    (hS : World.Stable (Eff.Spares id) S) (g : Res (List Bytes) → β)
    (reads : List (Nat × Nat × Nat))
    (hT : ∀ w, S w → ∀ x ∈ reads, ReadTicket x.1 id x.2.1 x.2.2 v0 w) (acc : List Bytes)
    (hw : S w) :
    wp (Future.poll (g <$> awaitReads acc (reads.map (·.1))))
      { ok := fun x w' => S w' ∧
          ((∃ n, (∀ y ∈ (reads.take n).map (·.2), InRange v0 y) ∧
              x = (none, g <$> awaitReads (acc ++ ((reads.take n).map (·.2)).map (rangeOf v0))
                ((reads.drop n).map (·.1)))) ∨
            ∃ r, x = (some (g r), M.unreachable) ∧ ReadsFrom acc (reads.map (·.2)) v0 r) } w := by
  induction reads generalizing acc w with
  | nil =>
    rw [List.map_nil, awaitReads_nil, map_pure, wp_poll_pure]
    exact ⟨hw, .inr ⟨.Ok acc, rfl, by simp [ReadsFrom]⟩⟩
  | cons x rest ih =>
    rw [List.map_cons, awaitReads_cons, map_bind, wp_poll_awaitBytes_bind]
    have hd : S w.draw.2 := hS.next .draw trivial w _ _ hw rfl
    have hb : S (w.draw.2.background (fun _ => true) w.draw.2.pending.length) := hS.next
      (.poll x.1) trivial w.draw.2 _ _ hd rfl
    have h1 := hT _ hb x (List.mem_cons_self ..)
    refine ⟨fun _ => ⟨hd, .inl ⟨0, by simp, ?_⟩⟩, fun _ _ => ⟨hb, .inl ⟨0, by simp, ?_⟩⟩,
      fun r _ hrep _ => ?_, fun reply _ hrep hbad => ?_⟩
    · simp only [List.take_zero, List.map_nil, List.append_nil, List.drop_zero, List.map_cons,
        awaitReads_cons, map_bind]
    · simp only [List.take_zero, List.map_nil, List.append_nil, List.drop_zero, List.map_cons,
        awaitReads_cons, map_bind]
    · have hres : ReadResult x.2.1 x.2.2 v0 r := by
        rcases h1.reply_cases with hn | ⟨r', hr, hres⟩
        · rw [hrep] at hn
          cases hn
        · rw [hrep] at hr
          cases hr
          exact hres
      cases r with
      | Err e =>
        show wp (Future.poll (g <$> pure (.Err e))) _ _
        rw [map_pure, wp_poll_pure]
        exact ⟨hb, .inr ⟨.Err e, rfl, x.2, by simp, hres⟩⟩
      | Ok bytes =>
        show wp (Future.poll (g <$> awaitReads (acc ++ [bytes]) (rest.map (·.1)))) _ _
        refine wp_mono (ih (fun w hw y hy => hT w hw y (List.mem_cons_of_mem _ hy))
          (acc ++ [bytes]) hb) ?_ (fun h => h) (fun _ h => h) fun h => h
        rintro y w2 ⟨hS2, hy⟩
        refine ⟨hS2, ?_⟩
        rcases hy with ⟨n, hin, rfl⟩ | ⟨r, rfl, hr⟩
        · refine .inl ⟨n + 1, fun y hy => ?_, ?_⟩
          · simp only [List.take_succ_cons, List.map_cons, List.mem_cons] at hy
            rcases hy with rfl | hy
            · exact hres.2
            · exact hin y hy
          · simp [hres.1, rangeOf]
        · refine .inr ⟨r, rfl, ?_⟩
          cases r with
          | Ok bs =>
            obtain ⟨hbs, hin⟩ := hr
            refine ⟨?_, fun y hy => ?_⟩
            · rw [hbs, hres.1]
              simp [rangeOf]
            · rcases List.mem_cons.mp hy with rfl | hy
              · exact hres.2
              · exact hin y hy
          | Err e =>
            obtain ⟨y, hy, he⟩ := hr
            exact ⟨y, List.mem_cons_of_mem _ hy, he⟩
    · rcases h1.reply_cases with hn | ⟨r', hr, hres⟩
      · rw [hrep] at hn
        cases hn
      · rw [hrep] at hr
        cases hr
        exact hres.ne_invalidHandle (hbad _ rfl)

/--
One poll of the handle future of a batch whose result is mapped by `g`, as the conversion to
the types of extracted code does. It is pending with a handle future of the same batch under
the same map, or ready with the mapped result of the await. A poll never dies, and here it
never panics and never hangs.
-/
theorem wp_poll_readsHandle_map {β : Type} (g : Res (List Bytes) → β)
    {fut : Future (Res (List Bytes))} (h : ReadTickets ts id ranges v0 w)
    (hf : ReadsHandle ts ranges v0 k fut) :
    wp (Future.poll (g <$> fut))
      { ok := fun x w' => ReadTickets ts id ranges v0 w' ∧
          ((∃ fut', x = (none, g <$> fut') ∧ ReadsHandle ts ranges v0 k fut') ∨
            ∃ r, x = (some (g r), M.unreachable) ∧ ReadsResult ranges v0 r) } w := by
  obtain ⟨j, hj, rfl⟩ := hf
  obtain ⟨e1, e2⟩ := zip_parts (k := k) h.1 j
  unfold readsRest
  rw [e1, ← comp_map]
  refine wp_mono (wp_poll_awaitReads_inv (readTickets_stable ts id ranges v0)
    (g ∘ finishReads ts.length k) _
    (fun w hw x hx => hw.2 x (mem_startAt.mp (List.mem_of_mem_drop hx))) _ h) ?_ (fun h => h)
    (fun _ h => h) fun h => h
  rintro x w1 ⟨hS1, hx⟩
  refine ⟨hS1, ?_⟩
  rcases hx with ⟨n, hin, rfl⟩ | ⟨r, rfl, hr⟩
  · rw [List.map_take, e2] at hin
    obtain ⟨e1', -⟩ := zip_parts (k := k) h.1 (j + n)
    have h2 : (((startAt k (ts.zip ranges)).drop j).take n).map (·.2) =
        ((startAt k ranges).drop j).take n := by rw [List.map_take, e2]
    have h1 : (((startAt k (ts.zip ranges)).drop j).drop n).map (·.1) =
        (startAt k ts).drop (j + n) := by rw [e1', List.drop_drop]
    refine .inl ⟨readsRest ts.length k (((startAt k ranges).take (j + n)).map (rangeOf v0))
      ((startAt k ts).drop (j + n)), ?_, j + n, fun y hy => ?_, rfl⟩
    · unfold readsRest
      rw [h2, h1, ← List.map_append, ← List.take_add, comp_map]
    · rw [List.take_add] at hy
      rcases List.mem_append.mp hy with hy | hy
      · exact hj y hy
      · exact hin y hy
  · rw [e2] at hr
    exact .inr ⟨_, rfl, readsResult_finish h.1 hj hr⟩

/--
One poll of the handle future of a batch, in every world. It is pending with a handle future
of the same batch, or ready with the result of the await.
-/
theorem wp_poll_readsHandle {fut : Future (Res (List Bytes))}
    (h : ReadTickets ts id ranges v0 w) (hf : ReadsHandle ts ranges v0 k fut) :
    wp (Future.poll fut)
      { ok := fun x w' => ReadTickets ts id ranges v0 w' ∧
          ((x.1 = none ∧ ReadsHandle ts ranges v0 k x.2) ∨
            ∃ r, x = (some r, M.unreachable) ∧ ReadsResult ranges v0 r) } w := by
  have hm := wp_poll_readsHandle_map (fun r => r) h hf
  rw [show (fun r : Res (List Bytes) => r) <$> fut = fut from id_map fut] at hm
  refine wp_mono hm ?_ (fun h => h) (fun _ h => h) fun h => h
  rintro x w1 ⟨hS1, hx⟩
  refine ⟨hS1, ?_⟩
  rcases hx with ⟨fut', rfl, hf'⟩ | ⟨r, rfl, hr⟩
  · rw [show (fun r : Res (List Bytes) => r) <$> fut' = fut' from id_map fut']
    exact .inl ⟨rfl, hf'⟩
  · exact .inr ⟨r, rfl, hr⟩

/-- One poll of the future the start returned. -/
theorem wp_poll_readsFut (h : ReadTickets ts id ranges v0 w) (k : Nat) :
    wp (Future.poll (readsFut k ts))
      { ok := fun x w' => ReadTickets ts id ranges v0 w' ∧
          ((x.1 = none ∧ ReadsHandle ts ranges v0 k x.2) ∨
            ∃ r, x = (some r, M.unreachable) ∧ ReadsResult ranges v0 r) } w :=
  wp_poll_readsHandle h (readsHandle_start ts ranges v0 k)

/-! ## Copies of the handle future agree -/

/-- The replies stored in `w` fix the result of `awaitReads acc ts` to `r`. -/
def Settled (w : World) : List Bytes → List Nat → Res (List Bytes) → Prop
  | acc, [], r => r = .Ok acc
  | acc, t :: ts, r =>
    (∃ bytes, w.reply? t = some (.bytes (.Ok bytes)) ∧ Settled w (acc ++ [bytes]) ts r) ∨
      ∃ e, e ≠ .invalidHandle ∧ w.reply? t = some (.bytes (.Err e)) ∧ r = .Err e

/-- No effect of any task changes a result that the stored replies fix. -/
theorem settled_stable (acc : List Bytes) (ts : List Nat) (r : Res (List Bytes)) :
    World.Stable (fun _ => True) (fun w => Settled w acc ts r) := by
  induction ts generalizing acc with
  | nil => exact ⟨fun _ _ _ _ _ h _ => h, fun _ _ _ _ h _ => h⟩
  | cons t ts ih =>
    constructor
    · intro e _ w x w' hw hx
      rcases hw with ⟨bytes, hrep, hrest⟩ | ⟨e', hne, hrep, hr⟩
      · exact .inl ⟨bytes, (World.reply_stable t _).next e trivial w x w' hrep hx,
          (ih _).next e trivial w x w' hrest hx⟩
      · exact .inr ⟨e', hne, (World.reply_stable t _).next e trivial w x w' hrep hx, hr⟩
    · intro e _ w w' hw hx
      rcases hw with ⟨bytes, hrep, hrest⟩ | ⟨e', hne, hrep, hr⟩
      · exact .inl ⟨bytes, (World.reply_stable t _).crash e trivial w w' hrep hx,
          (ih _).crash e trivial w w' hrest hx⟩
      · exact .inr ⟨e', hne, (World.reply_stable t _).crash e trivial w w' hrep hx, hr⟩

/-- An await of read tickets that returns leaves replies that fix its result. -/
theorem wp_awaitReads_settles (acc : List Bytes) (ts : List Nat) (w : World) :
    wp (awaitReads acc ts)
      { ok := fun r w' => Settled w' acc ts r, panic := True, crash := fun _ => True,
        div := True } w := by
  induction ts generalizing acc w with
  | nil =>
    rw [awaitReads_nil, wp_pure]
    rfl
  | cons t ts ih =>
    rw [awaitReads_cons, wp_bind]
    refine wp_mono (wp_awaitBytes_stores t w) ?_ (fun h => h) (fun _ h => h) fun h => h
    rintro a w1 ⟨hrep, hne⟩
    simp only [Post.bind_ok]
    cases a with
    | Err e =>
      rw [wp_pure]
      exact .inr ⟨e, fun he => hne (by rw [he]), hrep, rfl⟩
    | Ok bytes =>
      refine wp_mono (wp_and_within (World.reply_stable t (.bytes (.Ok bytes)))
        (M.within_true _) hrep (ih (acc ++ [bytes]) w1)) ?_ (fun h => h)
        (fun _ _ => trivial)
        fun h => h
      rintro r w2 ⟨hs, hrep2⟩
      exact .inl ⟨bytes, hrep2, hs⟩

/-- With replies that fix the result, an await of the read tickets returns it or dies. -/
theorem wp_awaitReads_of_settled {acc : List Bytes} {r : Res (List Bytes)}
    (h : Settled w acc ts r) :
    wp (awaitReads acc ts)
      { ok := fun r' _ => r' = r, crash := fun _ => True, div := True } w := by
  induction ts generalizing acc w with
  | nil =>
    rw [awaitReads_nil, wp_pure]
    exact h.symm
  | cons t ts ih =>
    rw [awaitReads_cons, wp_bind]
    rcases h with ⟨bytes, hrep, hrest⟩ | ⟨e, hne, hrep, rfl⟩
    · rw [wp_awaitBytes_of_reply hrep (fun h => nomatch h)]
      cases hx : w.exec (.wait t) with
      | next x w1 =>
        exact ih ((settled_stable _ _ _).next (.wait t) trivial w x w1 hrest hx)
      | crash w1 => trivial
      | hang => trivial
    · rw [wp_awaitBytes_of_reply hrep (fun h => hne (by cases h; rfl))]
      cases hx : w.exec (.wait t) with
      | next x w1 => simp only [Post.bind_ok, wp_pure]
      | crash w1 => trivial
      | hang => trivial

/-- A ready poll of an await of read tickets leaves replies that fix the result it returned. -/
theorem wp_poll_awaitReads_settles {β : Type} (g : Res (List Bytes) → β) (acc : List Bytes)
    (ts : List Nat) (w : World) :
    wp (Future.poll (g <$> awaitReads acc ts))
      { ok := fun x w' => ∀ y, x.1 = some y → ∃ r, y = g r ∧ Settled w' acc ts r,
        panic := True, crash := fun _ => True, div := True } w := by
  induction ts generalizing acc w with
  | nil =>
    rw [awaitReads_nil, map_pure, wp_poll_pure]
    rintro y ⟨rfl⟩
    exact ⟨_, rfl, rfl⟩
  | cons t ts ih =>
    rw [awaitReads_cons, map_bind, wp_poll_awaitBytes_bind]
    refine ⟨fun _ y hy => (nomatch hy), fun _ _ y hy => (nomatch hy), fun r _ hrep hne => ?_,
      fun _ _ _ _ => trivial⟩
    cases r with
    | Err e =>
      show wp (Future.poll (g <$> pure (.Err e))) _ _
      rw [map_pure, wp_poll_pure]
      rintro y ⟨rfl⟩
      exact ⟨_, rfl, .inr ⟨e, fun he => hne (by rw [he]), hrep, rfl⟩⟩
    | Ok bytes =>
      show wp (Future.poll (g <$> awaitReads (acc ++ [bytes]) ts)) _ _
      refine wp_mono (wp_and_within (World.reply_stable t (.bytes (.Ok bytes)))
        (M.within_true _) hrep (ih (acc ++ [bytes]) _)) ?_ (fun h => h) (fun _ _ => trivial)
        fun h => h
      rintro x w2 ⟨hx, hrep2⟩ y hy
      obtain ⟨r, hr, hs⟩ := hx y hy
      exact ⟨r, hr, .inl ⟨bytes, hrep2, hs⟩⟩

variable {α : Type}

/--
Two awaits of the handle future of a batch, by any two copies, with any computation in
between. If both return, they return the same result. `m` may run other tasks, issue requests
and complete them in any order. No hypothesis on the world. A run in which `m` reaches
undefined behaviour is not covered: a `wp` fact of the whole rules it out (`wp_and_wpd`).
-/
theorem readsRest_await_then_await_agree (n k : Nat) (acc : List Bytes) (rest : List Nat)
    (m : M α) (w : World) :
    wpd (do
        let a ← readsRest n k acc rest
        let x ← m
        let b ← readsRest n k acc rest
        pure (a, x, b))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w := by
  unfold readsRest
  rw [wpd_bind, wpd_map]
  refine wpd_mono (wpd_of_wp (wp_awaitReads_settles acc rest w)) ?_ (fun h => h) (fun _ h => h)
    fun h => h
  intro r w1 hs
  dsimp only [Post.withOk_ok]
  rw [wpd_bind]
  refine wpd_mono (wpd_within (settled_stable acc rest r) (M.within_true m) hs) ?_ (fun h => h)
    (fun _ _ => trivial) fun h => h
  intro x w2 hs2
  apply wpd_of_wp
  simp only [wp_bind, wp_map]
  refine wp_mono (wp_awaitReads_of_settled hs2) ?_ (fun h => h.elim) (fun _ h => h) fun h => h
  intro r' w3 hr'
  simp only [Post.withOk_ok, Post.bind_ok, wp_pure]
  rw [hr']

/-- Two awaits of the future the start returned agree, where the run has a meaning. -/
theorem readsFut_await_then_await_agree (k : Nat) (ts : List Nat) (m : M α) (w : World) :
    wpd (do
        let a ← readsFut k ts
        let x ← m
        let b ← readsFut k ts
        pure (a, x, b))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w :=
  readsRest_await_then_await_agree _ _ _ _ m w

/--
A poll of the handle future by one copy and a later await by another, with any computation
in between. If the poll was ready, the await returns the result the poll returned. Where the
run has a meaning.
-/
theorem readsFut_poll_then_await_agree (k : Nat) (ts : List Nat) (m : M α) (w : World) :
    wpd (do
        let p ← Future.poll (readsFut k ts)
        let x ← m
        let b ← readsFut k ts
        pure (p.1, x, b))
      { ok := fun y _ => ∀ r, y.1 = some r → y.2.2 = r, panic := True,
        crash := fun _ => True, div := True } w := by
  unfold readsFut readsRest
  rw [wpd_bind]
  refine wpd_mono (wpd_of_wp (wp_poll_awaitReads_settles _ [] (startAt k ts) w)) ?_
    (fun h => h) (fun _ h => h) fun h => h
  intro p w1 hp
  dsimp only
  cases hp1 : p.1 with
  | none =>
    rw [wpd_bind]
    refine wpd_true (fun x w2 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_bind]
    refine wpd_true (fun b w3 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    rw [wpd_pure]
    simp
  | some y =>
    obtain ⟨r, rfl, hs⟩ := hp y hp1
    rw [wpd_bind]
    refine wpd_mono (wpd_within (settled_stable [] (startAt k ts) r) (M.within_true m) hs) ?_
      (fun h => h) (fun _ _ => trivial) fun h => h
    intro x w2 hs2
    apply wpd_of_wp
    simp only [wp_bind, wp_map]
    refine wp_mono (wp_awaitReads_of_settled hs2) ?_ (fun h => h.elim) (fun _ h => h) fun h => h
    intro r' w3 hr'
    simp only [Post.withOk_ok, Post.bind_ok, wp_pure]
    rintro _ ⟨rfl⟩
    rw [hr']

/-! ## One range and `Blob.read_at` -/

/--
With one range, starting the batch and awaiting the handle future at once is `Blob.read_at`:
one issue of the read and the await of its ticket. So the rules of `read_at` apply to it.
-/
theorem Blob.start_read_one_await (b : Blob) (off len : Nat) :
    (do
      let fut ← b.start_read_many [(off, len)]
      Future.await fut) = (do
      let r ← b.read_at off len
      match r with
      | .Ok bytes => pure (.Ok [bytes])
      | .Err e => pure (.Err e)) := by
  rw [Blob.start_read_many_single, bind_assoc]
  unfold Blob.read_at
  rw [bind_assoc]
  refine bind_congr fun t => ?_
  rw [pure_bind]
  exact readsFut_single 0 t

/-! ## The default body is a schedule of the model -/

/--
The default body `read_many_now` awaits the handle future before it hands out a ready handle
(`Blob.read_many_now_eq`). That early await is one the holder of a model handle may do, and
from then on the model handle returns what the ready handle holds: here `r` is what the
default body puts in its ready handle, `m` is anything that runs before the holder looks,
and `r'` is what the holder of the model handle gets. They are equal whenever the run returns.
The ready handle differs in one point: awaiting it is no effect, while an await of completed
tickets still lets other requests complete, consumes one answer each and can be where the
process dies.
-/
theorem read_many_now_agrees (b : Blob) (ranges : List (Nat × Nat)) (m : M α) (w : World) :
    wpd (do
        let fut ← b.start_read_many ranges
        let r ← fut
        let x ← m
        let r' ← fut
        pure (r, x, r'))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w := by
  -- A batch that starts its reads: copies of the handle future agree.
  have hs : ∀ w1, wpd (do
      let fut ← b.startReads ranges
      let r ← fut
      let x ← m
      let r' ← fut
      pure (r, x, r'))
      { ok := fun y _ => y.2.2 = y.1, panic := True, crash := fun _ => True, div := True } w1 := by
    intro w1
    unfold Blob.startReads
    simp only [bind_assoc, pure_bind]
    rw [wpd_bind]
    exact wpd_true (fun x w2 => readsFut_await_then_await_agree x.2 x.1 m w2) trivial
      (fun _ => trivial) trivial
  unfold Blob.start_read_many
  split
  · exact hs w
  · simp only [bind_assoc]
    rw [wpd_bind]
    refine wpd_true (fun k w1 => ?_) trivial (fun _ => trivial) trivial
    dsimp only
    split
    · -- The batch failed at its start: both awaits return the same error.
      simp only [pure_bind]
      rw [wpd_bind]
      exact wpd_true (fun _ _ => by dsimp only; rw [wpd_pure]) trivial (fun _ => trivial) trivial
    · exact hs w1

end Commonware.Runtime
