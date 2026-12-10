import Commonware.Core.TicketLaws

/-!
# `Blob::start_read_many`

The model of the trait method `Blob::start_read_many` (`runtime/src/lib.rs`), built from
`M.issue`, `M.draw` and awaits of tickets.

```text
 start_read_many b [(o0, l0), (o1, l1), (o2, l2)]
   issue read o0 l0 -> t0            one request per range, in range order. Each is pending
   issue read o1 l1 -> t1            from its issue on, whether or not the handle is polled
   issue read o2 l2 -> t2
   draw k                            two or more ranges: the oracle picks where the handle starts
   return readsFut k [t0, t1, t2]    the future the handle holds

 readsFut 1 [t0, t1, t2]
   wait t1, wait t2, wait t0         from position k in range order, wrapping around
   all Ok        Ok [b0, b1, b2]     the buffers in range order
   an Err e      Err e               at the first error met. Tickets not waited stay pending
```

Rust item. This file stands for the documented contract of the trait method, not for a body:

> Request the `len` bytes at `offset` of every `(offset, len)` range in `ranges`.
> Awaiting this future waits until the runtime accepts responsibility for the reads. They then
> proceed whether or not the returned `Handle` is polled. Dropping the handle abandons them,
> and unlike a sync, an abandoned read may be cancelled or left to finish. Awaiting the handle
> yields the bytes of every range, in range order. Any error fails the whole read, as it does
> for `Blob::read_many`.

It is written directly in Lean because it is part of the storage trait contract. The default
body `read_many_now` (with `read_each` and `collect_reads`) is Commonware code that the
extractor could emit for the model instance on top of `read_at`. It needs models of
`FuturesUnordered`, `StreamExt::next` and the iterator adapters first. That body is one
schedule of this contract, see `Blob.read_many_now`.

Which error. The docs do not say which error the handle returns when several ranges fail, and
the backends differ. `join_reads` returns the first error in range order. `collect_reads`
returns the first error in completion order. The tokio and io_uring backends return
`OffsetOverflow` for an overflowing range at any position before a read starts. So the oracle
picks the range the handle looks at first, and every failed range can be the reported one.
A handle that always reported the first failed range in range order would be stronger than
the docs: for the ranges `[(past the end), (overflowing)]` it never returns `OffsetOverflow`,
and the tokio backend does. With one range there is nothing to pick and no draw.

One buffer for the batch. "A batch can also fail with [`Error::OffsetOverflow`] when the
buffer for all of its ranges cannot be one allocation" (`Blob::read_many`, which
`start_read_many` follows). The largest allocation is `isize::MAX` bytes (`bufMax`). When the
lengths of two or more ranges add up to more, the oracle picks whether the batch fails at its
start: no read is issued and the handle holds the error. A backend that checks the total first
does that, one that reads each range on its own does not. With one range the buffer of the batch
is the buffer of the range, whose limit the read itself checks.

Typed errors keep their conditions: the error of the handle is the reply of one of its reads,
or `OffsetOverflow` for a batch whose total cannot be one allocation
(`Runtime/ReadManyLaws.lean`).
-/

namespace Commonware.Runtime

open Commonware

/-! ## Positions in a batch -/

/-- The list from position `k` on, followed by the part before it. All of it when `k` is past. -/
def startAt {α : Type} (k : Nat) (l : List α) : List α := l.drop k ++ l.take k

/-- The inverse of `startAt k` on lists of length `n`. -/
def unstart {α : Type} (n k : Nat) (l : List α) : List α := l.drop (n - k) ++ l.take (n - k)

theorem startAt_zero {α : Type} (l : List α) : startAt 0 l = l := by simp [startAt]

theorem length_startAt {α : Type} (k : Nat) (l : List α) : (startAt k l).length = l.length := by
  simp only [startAt, List.length_append, List.length_drop, List.length_take]
  omega

theorem mem_startAt {α : Type} {k : Nat} {l : List α} {a : α} : a ∈ startAt k l ↔ a ∈ l := by
  constructor
  · intro h
    rcases List.mem_append.mp h with h | h
    · exact List.mem_of_mem_drop h
    · exact List.mem_of_mem_take h
  · intro h
    rw [← List.take_append_drop k l] at h
    rcases List.mem_append.mp h with h | h
    · exact List.mem_append_right _ h
    · exact List.mem_append_left _ h

theorem map_startAt {α β : Type} (g : α → β) (k : Nat) (l : List α) :
    (startAt k l).map g = startAt k (l.map g) := by
  simp only [startAt, List.map_append, List.map_drop, List.map_take]

/-- `unstart` undoes `startAt`. -/
theorem unstart_startAt {α : Type} (k : Nat) (l : List α) :
    unstart l.length k (startAt k l) = l := by
  have hlen : (l.drop k).length = l.length - k := List.length_drop
  simp only [unstart, startAt, List.drop_left' hlen, List.take_left' hlen]
  exact List.take_append_drop k l

/-! ## The requests and the handle future -/

/--
The reads of a batch: one request per range, issued in range order. Returns their tickets.
`Blob::start_read_many`: "Awaiting this future waits until the runtime accepts responsibility
for the reads. They then proceed whether or not the returned `Handle` is polled." A request is
pending from its issue on and completes when the oracle says so, with or without an await.
-/
def Blob.issueReads (b : Blob) : List (Nat × Nat) → M (List Nat)
  | [] => pure []
  | r :: rest => do
    let t ← M.issue (.read b.id r.1 r.2)
    let ts ← b.issueReads rest
    pure (t :: ts)

/--
Await the tickets in list order and append each buffer to `acc`. "Any error fails the whole
read": the first error ends the await, and the tickets after it are not waited.
-/
def awaitReads (acc : List Bytes) : List Nat → M (Res (List Bytes))
  | [] => pure (.Ok acc)
  | t :: ts => do
    match ← awaitBytes t with
    | .Ok bytes => awaitReads (acc ++ [bytes]) ts
    | .Err e => pure (.Err e)

/-- The buffers of a batch of `n` ranges that was waited from position `k`, in range order. -/
def finishReads (n k : Nat) : Res (List Bytes) → Res (List Bytes)
  | .Ok bs => .Ok (unstart n k bs)
  | .Err e => .Err e

/--
The handle future of a batch of `n` ranges, part way: `acc` holds the buffers already read
and `rest` the tickets still to wait, both from position `k`. A poll that is pending returns
such a future.
-/
def readsRest (n k : Nat) (acc : List Bytes) (rest : List Nat) : Future (Res (List Bytes)) :=
  finishReads n k <$> awaitReads acc rest

/--
The future the handle of a batch holds. `ts` are the tickets in range order and `k` is the
position the oracle picked. "Awaiting the handle yields the bytes of every range, in range
order. Any error fails the whole read". The error is the reply of the first failed ticket
from position `k` on, wrapping around.
-/
def readsFut (k : Nat) (ts : List Nat) : Future (Res (List Bytes)) :=
  readsRest ts.length k [] (startAt k ts)

/--
The position the handle of a batch of `n` ranges starts at: one oracle answer when there are
two or more ranges. With fewer there is nothing to pick and no answer is consumed.
-/
def pickStart (n : Nat) : M Nat := if n < 2 then pure 0 else M.draw

/--
Whether one buffer can hold every range of a batch: one range, or lengths that add up to at most
`isize::MAX` (`bufMax`).
-/
def batchFits (ranges : List (Nat × Nat)) : Bool :=
  ranges.length < 2 || decide ((ranges.map Prod.snd).sum ≤ bufMax)

/-- The tickets of an accepted batch and the position its handle starts at. -/
def Blob.startReadTickets (b : Blob) (ranges : List (Nat × Nat)) : M (List Nat × Nat) := do
  let ts ← b.issueReads ranges
  let k ← pickStart ranges.length
  pure (ts, k)

/--
The reads of a batch. Awaiting the start issues the reads and returns the future the handle
holds. "Dropping the handle abandons them, and unlike a sync, an abandoned read may be cancelled or
left to finish": a dropped future runs nothing, and its requests stay pending. A read changes
nothing on the disk, so a pending read that never completes is a cancelled one.
-/
def Blob.startReads (b : Blob) (ranges : List (Nat × Nat)) : M (Future (Res (List Bytes))) := do
  let x ← b.startReadTickets ranges
  pure (readsFut x.2 x.1)

/--
`Blob::start_read_many`: "Request the `len` bytes at `offset` of every `(offset, len)` range
in `ranges`." Awaiting the start issues the reads and returns the future the handle holds
(`Blob.startReads`). A batch whose ranges cannot share one buffer (`batchFits`) may instead fail
at its start with `OffsetOverflow`, as the oracle picks: no read is issued.
-/
def Blob.start_read_many (b : Blob) (ranges : List (Nat × Nat)) :
    M (Future (Res (List Bytes))) :=
  if batchFits ranges then b.startReads ranges
  else do
    let k ← M.draw
    if k = 0 then pure (pure (.Err .offsetOverflow)) else b.startReads ranges

/--
The default body of the trait method, `read_many_now` (`runtime/src/lib.rs`): "Read `ranges`
through `Blob::read_many` before handing back their buffers". In this model it is the schedule
in which the reads complete before the start returns: the start awaits the handle future
itself and hands out a ready handle with the result (`Handle::ready`).
-/
def Blob.read_many_now (b : Blob) (ranges : List (Nat × Nat)) :
    M (Future (Res (List Bytes))) := do
  let fut ← b.start_read_many ranges
  let r ← fut
  pure (pure r)

/-! ## Equations -/

theorem Blob.issueReads_nil (b : Blob) : b.issueReads [] = pure [] := rfl

theorem Blob.issueReads_cons (b : Blob) (r : Nat × Nat) (rest : List (Nat × Nat)) :
    b.issueReads (r :: rest) = (do
      let t ← M.issue (.read b.id r.1 r.2)
      let ts ← b.issueReads rest
      pure (t :: ts)) := rfl

theorem awaitReads_nil (acc : List Bytes) : awaitReads acc [] = pure (.Ok acc) := rfl

theorem awaitReads_cons (acc : List Bytes) (t : Nat) (ts : List Nat) :
    awaitReads acc (t :: ts) = awaitBytes t >>= fun r =>
      match r with
      | .Ok bytes => awaitReads (acc ++ [bytes]) ts
      | .Err e => pure (.Err e) := rfl

theorem readsFut_eq (k : Nat) (ts : List Nat) :
    readsFut k ts = finishReads ts.length k <$> awaitReads [] (startAt k ts) := rfl

/-- One range: the handle future awaits its ticket, whatever the position. -/
theorem readsFut_single (k t : Nat) :
    readsFut k [t] = (do
      let r ← awaitBytes t
      match r with
      | .Ok bytes => pure (.Ok [bytes])
      | .Err e => pure (.Err e)) := by
  have hs : startAt k [t] = [t] := by cases k <;> simp [startAt]
  have hu : ∀ bytes : Bytes, unstart 1 k [bytes] = [bytes] := fun _ => by
    cases k <;> simp [unstart]
  rw [readsFut_eq, hs, awaitReads_cons, map_bind]
  refine bind_congr fun r => ?_
  cases r with
  | Ok bytes =>
    show finishReads 1 k <$> pure (.Ok ([] ++ [bytes])) = _
    rw [map_pure]
    simp only [finishReads, List.nil_append, hu]
  | Err e => rfl

/-- The start of a batch of one range is the issue of its read. -/
theorem Blob.start_read_many_single (b : Blob) (off len : Nat) :
    b.start_read_many [(off, len)] = (do
      let t ← M.issue (.read b.id off len)
      pure (readsFut 0 [t])) := by
  simp [Blob.start_read_many, batchFits, Blob.startReads, Blob.startReadTickets, Blob.issueReads,
    pickStart]

/-- A batch whose ranges share one buffer starts its reads. -/
theorem Blob.start_read_many_fits (b : Blob) {ranges : List (Nat × Nat)}
    (hf : batchFits ranges = true) : b.start_read_many ranges = b.startReads ranges := by
  rw [Blob.start_read_many, if_pos hf]

/-- Starting a batch whose ranges share one buffer and dropping the handle future is the issue
of its reads. -/
theorem Blob.start_read_many_tickets (b : Blob) {ranges : List (Nat × Nat)}
    (hf : batchFits ranges = true) :
    (do let _ ← b.start_read_many ranges; pure ()) =
      (do let _ ← b.startReadTickets ranges; pure ()) := by
  simp [Blob.start_read_many_fits b hf, Blob.startReads]

/--
The default body is the start followed by an await of the handle future by the start itself.
What it hands out is ready. Premise: the ranges share one buffer.
-/
theorem Blob.read_many_now_eq (b : Blob) {ranges : List (Nat × Nat)}
    (hf : batchFits ranges = true) :
    b.read_many_now ranges = (do
      let x ← b.startReadTickets ranges
      let r ← readsFut x.2 x.1
      pure (pure r)) := by
  simp [Blob.read_many_now, Blob.start_read_many_fits b hf, Blob.startReads]

/-- Awaiting the handle of the default body right away is awaiting the model handle. -/
theorem Blob.read_many_now_await (b : Blob) (ranges : List (Nat × Nat)) :
    (do let h ← b.read_many_now ranges; Future.await h) =
      (do let h ← b.start_read_many ranges; Future.await h) := by
  simp [Blob.read_many_now]

/-! ## The handle future is a ticket read -/

theorem ticketOnly_awaitReads (acc : List Bytes) (ts : List Nat) :
    (awaitReads acc ts).TicketOnly := by
  induction ts generalizing acc with
  | nil => exact M.ticketOnly_pure _
  | cons t ts ih =>
    rw [awaitReads_cons]
    refine (M.ticketOnly_awaitBytes t).bind fun r => ?_
    cases r with
    | Ok bytes => exact ih _
    | Err e => exact M.ticketOnly_pure _

theorem ticketOnly_readsRest (n k : Nat) (acc : List Bytes) (rest : List Nat) :
    (readsRest n k acc rest).TicketOnly :=
  M.TicketOnly.map _ (ticketOnly_awaitReads acc rest)

/--
The future a read handle holds is made of ticket reads: it issues nothing and changes no
stored reply (`wpd_ticketOnly`). The extractor admits it as the argument of
`Handle::from_future`.
-/
theorem ticketOnly_readsFut (k : Nat) (ts : List Nat) : (readsFut k ts).TicketOnly :=
  ticketOnly_readsRest _ _ _ _

end Commonware.Runtime
