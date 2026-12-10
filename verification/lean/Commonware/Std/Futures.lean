import Commonware.Core.Prelude
import Commonware.Core.PollCell
import Commonware.Std.CoreTraits
import Commonware.Std.AsyncDeps
import Commonware.Std.Iter

/-!
# Models of `futures`

`futures::future::Shared` (futures-util-0.3.34 src/future/future/shared.rs:268-397). What a
caller may rely on:

```text
 one driver     the inner future runs once. The clone that polls it drives it
 one output     every clone that completes gets a clone of the one output. A clone polled
                after the run completed returns it at once and polls nothing
                (shared.rs:283-286). A clone polled again after it returned the output panics
                (shared.rs:271)
 drop           a dropped clone only stops waiting. The inner future runs on for the other
                clones, and the last clone drops it or its output (shared.rs:386-397)
 single poll    `now_or_never` may be None although the output is there: `coopPoll` draws
                before it polls. An inner future that reads a tokio oneshot receiver checks
                the task budget there. For one that checks none, a draw that is not 0 is an
                outcome Rust may not have: the model has every outcome of Rust and more
```

The model holds the future it shares, and a clone is a copy of the value. That is the
contract only for a future whose copies agree: the extractor admits `FutureExt::shared` only
over a ticket (DESIGN.md section 4.4), a future whose await reads replies the world stores and
issues nothing. Every copy of a ticket that returns, returns the one stored reply, at any time
(`Std/HandleLaws.lean`). A copy of a future that issued a request would issue it once per
copy, where Rust issues it once.

Where the model has more runs than Rust: each copy's await is a ticket read with its own crash
point and oracle answers, where Rust's later clones return the cached output at once, and a
single poll of a completed shared future can be pending in the model only.
-/

/-- `futures::future::Shared<Fut>`: a clonable handle to one run of `Fut`. -/
structure futures_util.future.future.shared.Shared (Fut : Type) where
  fut : Fut

namespace Commonware.Std

/-- A future that can be polled once without blocking. -/
class PollOnce (Self : Type) where
  Output : Type
  poll_once : Self → M (Option Output × Self)

/--
One poll through `now_or_never`: one scheduling draw, then the poll of the future when it is 0.
Not 0 is pending and leaves the future as it was, so every single poll checks again. A future
that reads a tokio oneshot receiver checks the task budget before it reads
(`coop::poll_proceed`, tokio-1.52.3 src/task/coop/mod.rs:343-364, src/sync/oneshot.rs:1315-1317):
the draw is that check, as Rust makes it until the task yields. For a future that checks no
budget, a draw that is not 0 is an outcome Rust may not have: the model has every outcome of
Rust and more.
-/
def coopPoll {R : Type} (f : Future R) : M (Option R × Future R) := do
  let d ← M.draw
  if d = 0 then Future.poll f else pure (none, f)

/--
One poll of a shared future: its output if it is ready, and the shared future afterwards. A
clone that returned the output is spent: Rust's next poll of it panics ("Shared future polled
again after completion", shared.rs:271), and so does the model's (`Commonware.Future.taken`).
-/
def sharedPollOnce {R : Type} (s : futures_util.future.future.shared.Shared (Future R)) :
    M (Option R × futures_util.future.future.shared.Shared (Future R)) := do
  let (r, rest) ← coopPoll s.fut
  match r with
  | some x => pure (some x, ⟨Commonware.Future.taken⟩)
  | none => pure (none, ⟨rest⟩)

instance {R : Type} : PollOnce (futures_util.future.future.shared.Shared (Future R)) where
  Output := R
  poll_once := sharedPollOnce

end Commonware.Std

/--
`FutureExt::now_or_never` called on `&mut Self`. The suffix marks that the mutable reference
entered through the type parameter, so the model takes the referent and returns it after the
result.
-/
def futures_util.future.future.FutureExt.now_or_never'mut {Self : Type}
    [Commonware.Std.PollOnce Self] (self : Self) :
    M (Option (Commonware.Std.PollOnce.Output Self) × Self) :=
  Commonware.Std.PollOnce.poll_once self

/-- Awaiting a shared future awaits the future it holds. -/
def futures_util.future.future.shared.Shared.await {T : Type}
    (s : futures_util.future.future.shared.Shared (Future T)) : M T :=
  Future.await s.fut

namespace Commonware.Std

/-- A future as `.await` runs it. A type that extracted code boxes has an instance. -/
class Awaitable (Self : Type) where
  Output : Type
  await : Self → M Output

instance {R : Type} : Awaitable (Future R) where
  Output := R
  await f := Future.await f

/-- The output of a future drops with the destructor of its type. Instance search does not
reduce `Awaitable.Output`, so each instance of `Awaitable` states this for its output. -/
instance instDestructFutureOutput {R : Type} [core.marker.Destruct R] :
    core.marker.Destruct (Awaitable.Output (Future R)) :=
  inferInstanceAs (core.marker.Destruct R)

end Commonware.Std

/-- `FutureExt::boxed`: "Wrap the future in a Box, pinning it." The boxed future is the
suspended await of the future. -/
def futures_util.future.future.FutureExt.boxed {Self : Type} [Commonware.Std.Awaitable Self]
    (self : Self) : M (Future (Commonware.Std.Awaitable.Output Self)) :=
  pure (Commonware.Std.Awaitable.await self)

/-- `FutureExt::shared`: "Create a cloneable handle to this future where all handles will
resolve to the same result." -/
def futures_util.future.future.FutureExt.shared {Self : Type} (self : Self) :
    M (futures_util.future.future.shared.Shared Self) :=
  pure ⟨self⟩

/-- The drop of a `Shared` handle (`shared.rs:386-397`) removes its waker and releases its
reference, and the last one drops the future or its output. Reference counts are not
modelled, so the drop is uninterpreted. -/
instance instDestructShared {Fut : Type} :
    core.marker.Destruct (futures_util.future.future.shared.Shared Fut) :=
  ⟨Commonware.Std.unknown_drop⟩

/-- `Clone for Shared<Fut>`: another handle to the same run. The extractor admits only a ticket,
whose copies read the one stored reply, so the clone is a copy of the value. -/
instance _root_.instCloneShared {Fut : Type} : core.clone.Clone (futures_util.future.future.shared.Shared Fut) :=
  ⟨fun x => pure x⟩

/-! ## Cell-backed `futures::future::Shared`, `Either`, `FuturesUnordered` -/

namespace Commonware.Std

open Commonware

/--
Cell state of a cell-backed `futures::future::Shared<Future R>`
(`futures-util-0.3.34/src/future/future/shared.rs:261-381`).
Stores the recorded answer path of the inner future while idle, `polling` while one task holds
the poll lock, or the cached output once completed.
-/
inductive SharedBoxState (R : Type) where
  | idle (path : List Prog.Answer)
  | polling
  | complete (out : R)

instance {R : Type} [Cell R] : Cell (SharedBoxState R) where
  enc
    | .idle path => Val.ctor 0 [Cell.enc path]
    | .polling => Val.ctor 1 []
    | .complete out => Val.ctor 2 [Cell.enc out]
  dec v :=
    match v.unctor with
    | some (0, [a]) => do pure (.idle (← Cell.dec a))
    | some (1, []) => some .polling
    | some (2, [a]) => do pure (.complete (← Cell.dec a))
    | _ => none
  dec_enc := by cell_dec_enc

/--
Cell-backed model of `futures::future::Shared<BoxFuture<R>>`.
Every clone shares the immutable initial future `orig` and the cell id `cell`.
Once a handle observes `Ready`, its local `cell` becomes `none` and repolling it panics.
All clones observe the cached output of one run of `orig` via `Clone.clone`.
-/
structure SharedCell (R : Type) where
  orig : Future R
  cell : Option Nat

/-- `FutureExt::shared` for a `Future R` whose output is cell-encodable. -/
def SharedCell.new {R : Type} [Cell R] (f : Future R) : M (SharedCell R) := do
  let id ← Sync.newCell (SharedBoxState.idle (R := R) [])
  pure ⟨f, some id⟩

/-- `Clone for SharedCell`: another handle to the same cell (`shared.rs:378`). -/
instance _root_.Commonware.Std.instCloneSharedCell {R : Type} : core.clone.Clone (SharedCell R) := ⟨fun s => pure s⟩

/--
`impl Future for Shared` (`shared.rs:268-371`), one poll:
1. Panics if this handle already completed (`cell = none`).
2. If the shared cell is `complete out`, clones `out` and marks this handle completed.
3. If another handle is currently `polling`, returns `Pending`.
4. Otherwise atomically claims `idle path -> polling`, polls `orig.after path` once,
   and writes back either `complete out` or `idle (path ++ stepPath)`.
-/
def SharedCell.poll {R : Type} [Cell R] [core.clone.Clone R] (s : SharedCell R) :
    M (core.task.poll.Poll R × SharedCell R) :=
  match s.cell with
  | none => M.panic
  | some id => do
    let claim ← tokio.sync.oneshot.casUpdate (S := SharedBoxState R)
        (R := Option (List Prog.Answer ⊕ R)) id fun st =>
      match st with
      | .complete out => (st, some (.inr out))
      | .polling => (st, none)
      | .idle path => (.polling, some (.inl path))
    match claim with
    | none => pure (.Pending, s)
    | some (.inr out) => do
      let c ← core.clone.Clone.clone out
      pure (.Ready c, { s with cell := none })
    | some (.inl path) => do
      let (out?, stepPath) ← M.pollOnceWithPath (s.orig.after path)
      match out? with
      | some out =>
        let _ ← Sync.swapCell (T := SharedBoxState R) id (.complete out)
        let c ← core.clone.Clone.clone out
        pure (.Ready c, { s with cell := none })
      | none =>
        let _ ← Sync.swapCell (T := SharedBoxState R) id (.idle (path ++ stepPath))
        pure (.Pending, s)

/-- One non-blocking poll of `SharedCell` (`now_or_never`). -/
def SharedCell.poll_once {R : Type} [Cell R] [core.clone.Clone R] (s : SharedCell R) :
    M (Option R × SharedCell R) := do
  let (p, s') ← SharedCell.poll s
  match p with
  | .Ready v => pure (some v, s')
  | .Pending => pure (none, s')

/--
`Drop for Shared` (`shared.rs:386-397`). A handle that returned `Ready` holds nothing: that
poll took its `inner` (`shared.rs:271`). The drop of a live handle removes its waker and
releases its reference, and the last one drops the inner future or the output. Reference
counts are not modelled, so that drop stays uninterpreted.
-/
instance _root_.Commonware.Std.instDestructSharedCell {R : Type} : core.marker.Destruct (SharedCell R) where
  drop_glue s :=
    match s.cell with
    | none => pure ()
    | some _ => Commonware.Std.unknown_drop s

/-- Awaiting a `SharedCell` runs the poll loop, which sleeps on every `Pending`. -/
def SharedCell.await {R : Type} [Cell R] [core.clone.Clone R] (s : SharedCell R) : Future R :=
  Future.ofPoll core.marker.Destruct.drop_glue (Commonware.PollFn.ofRust SharedCell.poll) s

instance {R : Type} [Cell R] [core.clone.Clone R] : Pollable (SharedCell R) where
  Output := R
  poll_step := Commonware.PollFn.ofRust SharedCell.poll

instance {R : Type} [Cell R] [core.clone.Clone R] : PollOnce (SharedCell R) where
  Output := R
  poll_once := SharedCell.poll_once

instance {R : Type} [Cell R] [core.clone.Clone R] : Awaitable (SharedCell R) where
  Output := R
  await := SharedCell.await

/-- The output of awaiting a `SharedCell` drops with the destructor of its type. -/
instance instDestructSharedCellOutput {R : Type} [Cell R] [core.clone.Clone R]
    [core.marker.Destruct R] : core.marker.Destruct (Awaitable.Output (SharedCell R)) :=
  inferInstanceAs (core.marker.Destruct R)

end Commonware.Std

/-- `core::task::Poll<T>` drops the value of `Ready`, and nothing for `Pending`. -/
instance core.task.poll.instDestructPoll {T : Type} [core.marker.Destruct T] :
    core.marker.Destruct (core.task.poll.Poll T) where
  drop_glue
    | .Ready t => core.mem.drop_glue t
    | .Pending => pure ()

/-! ## `futures::future::Either` -/

/-- `futures_util::future::Either<A, B>` (`either.rs:28-33`). -/
inductive futures_util.future.either.Either (A B : Type) where
  | Left (a : A)
  | Right (b : B)
  deriving Repr, DecidableEq

instance _root_.instDestructEither {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] :
    core.marker.Destruct (futures_util.future.either.Either A B) where
  drop_glue
    | .Left a => core.marker.Destruct.drop_glue a
    | .Right b => core.marker.Destruct.drop_glue b

def futures_util.future.either.Either.poll {A B R : Type}
    (pa : Commonware.PollFn A R) (pb : Commonware.PollFn B R) :
    Commonware.PollFn (futures_util.future.either.Either A B) R
  | .Left a => do let (p, a') ← pa a; pure (p, .Left a')
  | .Right b => do let (p, b') ← pb b; pure (p, .Right b')

/-! ## `futures::stream::FuturesUnordered` -/

/--
`futures_util::stream::FuturesUnordered<Fut>`
(`futures-util-0.3.34/src/stream/futures_unordered/mod.rs:146-668`).
Holds the unfinished futures in the set. `poll_next_unpin` polls up to `len` futures in
oracle-chosen order, may yield `Pending` early (not woken, `Dequeue::Inconsistent`, or
`yielded >= 2 || polled == len`), and drops a completed future when it hands out its output
(the task's `Bomb` releases it as `poll_next` returns, `mod.rs:506-511, 565`).
The list is in the order of the `head_all` list: `push` links at the head (`mod.rs:304-312`)
and a future that answered `Pending` is linked at the head again (`mod.rs:543-549`). `clear`
and `Drop` release from the head (`mod.rs:581-608`), so the list order is the drop order.
-/
structure futures_util.stream.futures_unordered.FuturesUnordered (Fut : Type) where
  items : List Fut

namespace futures_util.stream.futures_unordered.FuturesUnordered

def new {Fut : Type} : M (FuturesUnordered Fut) := pure ⟨[]⟩

def len {Fut : Type} (self : FuturesUnordered Fut) : M Usize :=
  pure ⟨UInt64.ofNat self.items.length⟩

def is_empty {Fut : Type} (self : FuturesUnordered Fut) : M Bool :=
  pure self.items.isEmpty

def push {Fut : Type} (self : FuturesUnordered Fut) (f : Fut) : M (FuturesUnordered Fut) :=
  pure ⟨f :: self.items⟩

/-- `FuturesUnordered::clear(&mut self)`: `*self = Self::new()`, so the old set drops, from the
head (`mod.rs:581-583`). -/
def clear {Fut : Type} [core.marker.Destruct Fut] (self : FuturesUnordered Fut) :
    M (Unit × FuturesUnordered Fut) := do
  Commonware.Std.dropAll self.items
  pure ((), ⟨[]⟩)

instance _root_.futures_util.stream.futures_unordered.FuturesUnordered.instDestruct {Fut : Type} [core.marker.Destruct Fut] :
    core.marker.Destruct (FuturesUnordered Fut) where
  drop_glue self := Commonware.Std.dropAll self.items

/-- The polls of one `poll_next` with the poll `pollF` and the drop `dropF` of a future. The
task's `Bomb` releases the future it polled (`mod.rs:501-514`): a future whose poll panicked
drops as one entry of the unwind, a ready one drops as `poll_next` returns. Either way the set
without it is handed back with a panic, and the output of a ready one whose drop panicked
leaks: it is in the return place, which an unwind does not drop. -/
def pollNextGo {Fut O : Type} (pollF : Commonware.PollFn Fut O) (dropF : Fut → M Unit) :
    Nat → List Fut → M (Commonware.PollOut (Option O) × List Fut)
  | 0, items => pure (.Pending, items)
  | fuel + 1, items => do
    if h : items.length = 0 then
      pure (.Ready none, [])
    else
      let d ← M.draw
      if d = 0 then
        pure (.Pending, items)
      else
        let idx := (d - 1) % items.length
        have hlt : idx < items.length := Nat.mod_lt _ (Nat.pos_of_ne_zero h)
        let f := items[idx]
        let (res, f') ← pollF f
        match res with
        | .Ready out =>
          match ← M.catchPanic (dropF f') with
          | some () => pure (.Ready (some out), items.eraseIdx idx)
          | none => pure (.Panicked, items.eraseIdx idx)
        | .Pending =>
          pollNextGo pollF dropF fuel (f' :: items.eraseIdx idx)
        | .Panicked =>
          M.unwindRun [dropF f']
          pure (.Panicked, items.eraseIdx idx)

/--
`StreamExt::poll_next_unpin` on `FuturesUnordered<Fut>` (`mod.rs:411-565`), with the poll
`pollF` and the drop `dropF` of a future.
Empty returns `Ready none`. Non-empty polls at most `items.length` futures in oracle-chosen
order, may return `Pending` at any step (matching unwoken queue, `Dequeue::Inconsistent`, or
`yielded >= 2 || polled == len`), and drops a future immediately when it returns `Ready`.
-/
def pollNextUnpinWith {Fut O : Type} (pollF : Commonware.PollFn Fut O) (dropF : Fut → M Unit)
    (self : FuturesUnordered Fut) : M (Commonware.PollOut (Option O) × FuturesUnordered Fut) :=
  if self.items.isEmpty then
    pure (.Ready none, ⟨[]⟩)
  else do
    let (p, rest) ← pollNextGo pollF dropF self.items.length self.items
    pure (p, ⟨rest⟩)

/-- `StreamExt::poll_next_unpin` on `FuturesUnordered<Fut>`: `pollNextUnpinWith` with the poll and
the destructor of `Fut`. A panic hands back the set as the poll left it. -/
def poll_next_unpin {Fut : Type} [Commonware.Std.Pollable Fut] [core.marker.Destruct Fut]
    (self : FuturesUnordered Fut) :
    M (Commonware.PollOut (Option (Commonware.Std.Pollable.Output Fut)) ×
      FuturesUnordered Fut) :=
  pollNextUnpinWith Commonware.Std.Pollable.poll_step core.marker.Destruct.drop_glue self

/--
`clear` with the set it leaves at a panic. `clear` is `*self = Self::new()` (`mod.rs:581-583`):
when the drop of the old set panics, the cleanup moves the new, empty set in before the unwind
goes on, so the set handed back is empty either way (`none` for a panic). The futures after the
one whose drop panicked are not dropped: the loop of `Drop` (`mod.rs:586-616`) stops there.
-/
def clear_out {Fut : Type} [core.marker.Destruct Fut] (self : FuturesUnordered Fut) :
    M (Option Unit × FuturesUnordered Fut) := do
  let o ← M.catchPanic (Commonware.Std.dropAll self.items)
  pure (o, ⟨[]⟩)

end futures_util.stream.futures_unordered.FuturesUnordered

/-! ## `futures::Stream` -/

/--
`futures_core::Stream` (futures-core-0.3.34 src/stream.rs:27-95): one poll of a stream gives
`Ready (some item)`, `Ready none` once the stream has ended, or `Pending`, and the stream
after it, a Core `PollFn`: a panic hands back the stream as the poll left it. The task context
is not modelled: after a `Pending` the model polls again at any time, or never (DESIGN.md 6.2).
-/
class futures_core.stream.Stream (Self : Type) where
  Item : Type
  poll_next : Commonware.PollFn Self (Option Item)

/-- `impl<Fut: Future> Stream for FuturesUnordered<Fut>` (mod.rs:408-571): `poll_next` of the
model above. -/
instance futures_util.stream.futures_unordered.instStreamFuturesUnordered {Fut : Type}
    [Commonware.Std.Pollable Fut] [core.marker.Destruct Fut] :
    futures_core.stream.Stream (futures_util.stream.futures_unordered.FuturesUnordered Fut) where
  Item := Commonware.Std.Pollable.Output Fut
  poll_next := futures_util.stream.futures_unordered.FuturesUnordered.poll_next_unpin

/-- `StreamExt::poll_next_unpin` (futures-util-0.3.34 src/stream/stream/mod.rs:1636-1642): "A
convenience method for calling [`Stream::poll_next`] on [`Unpin`] stream types." -/
def futures_util.stream.stream.StreamExt.poll_next_unpin {Self : Type}
    [futures_core.stream.Stream Self] (self : Self) :
    M (Commonware.PollOut (Option (futures_core.stream.Stream.Item Self)) × Self) :=
  futures_core.stream.Stream.poll_next self

/-- `impl<Fut> FromIterator<Fut> for FuturesUnordered<Fut>` (mod.rs:657-667): a fold of `push`.
Each push links its future at the head, so the set holds the futures in the reverse of the
order of the iterator. -/
instance futures_util.stream.futures_unordered.instFromIteratorFuturesUnordered {Fut : Type} :
    core.iter.traits.collect.FromIterator
      (futures_util.stream.futures_unordered.FuturesUnordered Fut) Fut where
  from_items items := pure ⟨items.reverse⟩

/-! ## `futures::stream::FuturesOrdered`

`futures_util::stream::FuturesOrdered<Fut>` (futures-util-0.3.34
src/stream/futures_ordered.rs:95-245): a `FuturesUnordered` of the futures, each wrapped with
its index, and a binary heap of the outputs that came before their turn.

```text
 push_back(f)    f with index next_incoming, then next_incoming + 1 (i64), into the set
 poll_next       the top of the heap if its index is next_outgoing. Otherwise polls the set:
                 an output whose index is next_outgoing is returned and next_outgoing + 1,
                 any other goes into the heap and the set is polled again. Pending and the
                 end of the set are returned as they are
 drop            the set from its head, then the heap in its layout, then the counters
```

The heap is std's `BinaryHeap` of `OrderWrapper`, whose order is the reverse of the index
(futures_ordered.rs:47-52), as a vector in std's layout: a push sifts the new element up
(alloc binary_heap/mod.rs `push`, `sift_up`), a pop moves the last element to the root and
sifts it down to the bottom and back up (`pop`, `sift_down_to_bottom`). The layout decides
the order in which a dropped heap drops its outputs.
-/

/-- `OrderWrapper<T>` (futures_ordered.rs:16-25): a future or its output, with the index of
the future. -/
structure futures_util.stream.futures_ordered.OrderWrapper (T : Type) where
  data : T
  index : I64

namespace Commonware.Std.Heap

open futures_util.stream.futures_ordered (OrderWrapper)

/-- `sift_up(start, pos)`: the element at `pos` moves up while its index is below its
parent's (std compares `hole.element() <= parent`, the reverse of the index order). -/
def siftUp {T : Type} (start : Nat) (a : Array (OrderWrapper T)) (pos : Nat) :
    Array (OrderWrapper T) :=
  if h : start < pos ∧ pos < a.size then
    let parent := (pos - 1) / 2
    have hp : parent < a.size := by omega
    if a[pos].index < a[parent].index then siftUp start (a.swap pos parent) parent
    else a
  else a
termination_by pos

/-- The walk of `sift_down_to_bottom` from `pos`: the hole moves to the child with the lower
index until it reaches the bottom. Returns the array and the position of the hole. -/
def siftDown {T : Type} (a : Array (OrderWrapper T)) (pos : Nat) :
    Array (OrderWrapper T) × Nat :=
  let child := 2 * pos + 1
  if h : child + 1 < a.size then
    if a[child + 1].index ≤ a[child].index then
      siftDown (a.swap pos (child + 1) (by omega) h) (child + 1)
    else siftDown (a.swap pos child (by omega) (by omega)) child
  else if h1 : child + 1 = a.size then (a.swap pos child (by omega) (by omega), child)
  else (a, pos)
termination_by a.size - pos
decreasing_by all_goals (simp only [Array.size_swap]; omega)

/-- `BinaryHeap::push`: append, then `sift_up(0, old_len)`. -/
def pushSift {T : Type} (a : Array (OrderWrapper T)) (x : OrderWrapper T) :
    Array (OrderWrapper T) :=
  siftUp 0 (a.push x) a.size

/-- `BinaryHeap::pop` of a heap that is not empty: the root. The last element takes its
place and sifts down to the bottom, then up (`sift_down_to_bottom(0)`). -/
def popSift {T : Type} (a : Array (OrderWrapper T)) :
    Option (OrderWrapper T × Array (OrderWrapper T)) :=
  match a.back? with
  | none => none
  | some last =>
    let rest := a.pop
    match rest[0]? with
    | none => some (last, rest)
    | some top =>
      let (b, p) := siftDown (rest.set! 0 last) 0
      some (top, siftUp 0 b p)

end Commonware.Std.Heap

/-- `futures_util::stream::FuturesOrdered<Fut>`, with the output type of `Fut` as `O`: the set of
the futures not yet ready, the heap of the outputs that came before their turn, and the next
indices of an incoming future and of an outgoing output (futures_ordered.rs:95-101). -/
structure futures_util.stream.futures_ordered.FuturesOrdered (Fut O : Type) where
  in_progress : futures_util.stream.futures_unordered.FuturesUnordered
    (futures_util.stream.futures_ordered.OrderWrapper Fut)
  queued : Array (futures_util.stream.futures_ordered.OrderWrapper O)
  next_incoming : I64
  next_outgoing : I64

namespace futures_util.stream.futures_ordered.FuturesOrdered

open Commonware

/-- `FuturesOrdered::new`: no future, both indices 0. -/
def new {Fut O : Type} : FuturesOrdered Fut O := ⟨⟨[]⟩, #[], 0, 0⟩

/-- `push_back`: the future with the next incoming index, into the set. The index is an `i64`
whose increment panics at its maximum, with overflow checks on (futures_ordered.rs:176-180). -/
def push_back {Fut O : Type} (s : FuturesOrdered Fut O) (f : Fut) : M (FuturesOrdered Fut O) :=
  if s.next_incoming = Int64.maxValue then M.panic
  else pure { s with
    in_progress := ⟨⟨f, s.next_incoming⟩ :: s.in_progress.items⟩
    next_incoming := s.next_incoming + 1 }

/-- One poll of a wrapped future: the poll of the future, its output wrapped with the index. -/
def pollWrapped {Fut O : Type} (pollF : PollFn Fut O) :
    PollFn (OrderWrapper Fut) (OrderWrapper O) :=
  fun w => do
    let (p, f) ← pollF w.data
    match p with
    | .Ready o => pure (.Ready ⟨o, w.index⟩, ⟨f, w.index⟩)
    | .Pending => pure (.Pending, ⟨f, w.index⟩)
    | .Panicked => pure (.Panicked, ⟨f, w.index⟩)

/-- `impl Stream for FuturesOrdered`, `poll_next` (futures_ordered.rs:209-238), with the poll and
the drop of `Fut` and the drop of `O`. A panic of the set's poll hands back the set as it left it.
`next_outgoing_index += 1` panics at the maximum of `i64` (overflow checks on), and the poll
hands back the state Rust has there:

```text
 the output comes from      at the maximum of i64
 the top of the heap        the heap keeps it: the increment comes before PeekMut::pop
 the set                    it is a local of the poll and drops as an entry of the unwind
```
-/
def pollNextWith {Fut O : Type} (pollF : PollFn Fut O) (dropF : Fut → M Unit)
    (dropO : O → M Unit) (s : FuturesOrdered Fut O) :
    M (PollOut (Option O) × FuturesOrdered Fut O) := do
  match s.queued[0]? with
  | some top =>
    if top.index = s.next_outgoing then
      if s.next_outgoing = Int64.maxValue then return (.Panicked, s)
      match Commonware.Std.Heap.popSift s.queued with
      | some (x, q) =>
        return (.Ready (some x.data), { s with queued := q, next_outgoing := s.next_outgoing + 1 })
      | none => M.unreachable
  | none => pure ()
  rustLoop (fun (s : FuturesOrdered Fut O) => do
    let (p, set) ← futures_util.stream.futures_unordered.FuturesUnordered.pollNextUnpinWith
      (pollWrapped pollF) (fun w => dropF w.data) s.in_progress
    let s := { s with in_progress := set }
    match p with
    | .Pending => pure (.inr (.Pending, s))
    | .Panicked => pure (.inr (.Panicked, s))
    | .Ready none => pure (.inr (.Ready none, s))
    | .Ready (some out) =>
      if out.index = s.next_outgoing then
        if s.next_outgoing = Int64.maxValue then do
          M.unwindRun [dropO out.data]
          pure (.inr (.Panicked, s))
        else pure (.inr (.Ready (some out.data), { s with next_outgoing := s.next_outgoing + 1 }))
      else pure (.inl { s with queued := Commonware.Std.Heap.pushSift s.queued out })) s

end futures_util.stream.futures_ordered.FuturesOrdered

/-- The drop of a `FuturesOrdered`, its drop glue: the set of futures from the head, then the heap
of outputs in the heap's layout, each field one stack entry (`M.dropParts`). The set's `Drop`
stops at a panic and leaks the rest (futures_unordered/mod.rs `impl Drop`). The heap is a
`Vec`, whose elements each drop, a panic in one does not stop the later ones. -/
instance futures_util.stream.futures_ordered.instDestructFuturesOrdered {Fut O : Type}
    [core.marker.Destruct Fut] [core.marker.Destruct O] :
    core.marker.Destruct (futures_util.stream.futures_ordered.FuturesOrdered Fut O) where
  drop_glue s := M.dropParts [Commonware.Std.dropAll (s.in_progress.items.map (·.data)),
    M.dropParts (s.queued.toList.map fun o => core.mem.drop_glue o.data)]
