import Commonware.Core.OfPoll
import Commonware.Core.Sync
import Commonware.Std.CoreData

/-!
# Hand models of async dependencies: `tokio::sync::oneshot` and `futures::task::AtomicWaker`

Both dependencies have unsafe lock-free internals without usable safe MIR here, so they carry
direct over-approximating contracts derived from their source:

- `tokio::sync::oneshot` (re-exported by `commonware_utils::channel::oneshot`,
  `tokio-1.52.3/src/sync/oneshot.rs` and `src/task/coop/mod.rs`, the version Cargo.lock pins):
  * `channel`: creates one shared cell, which holds the value. The extractor refuses a value
    type without a `Commonware.Cell` instance (extractor/src/cells.rs, CELL_ARGS).
  * `Sender::send`: atomic transition, returns `Err v` if the receiver already dropped.
  * `Drop for Sender`: atomic transition marking the sender gone (receiver observes `Err`).
  * `Drop for Receiver`: atomic transition marking the receiver gone and running
    `Destruct.drop_glue` on any unconsumed value.
  * `Receiver::poll`: panics if already completed (`"called after complete"`), otherwise draws
    for Tokio cooperative budget (`coop::poll_proceed`: nonzero returns `Pending` without
    touching the cell), then atomically takes the value or observes closed.
  * A receiver carries its payload's encoding (`Receiver.chan`), so polling one needs no
    instance argument. A storage backend's receiver (`Receiver.ofTicket`) is the reply of
    its requests: its sender is the completion of the I/O.
- `futures::task::AtomicWaker` (`futures-core-0.3.34/src/task/__internal/atomic_waker.rs`):
  * Wakes have no effect in this model: after a `Pending` the poll loop of `Future.ofPoll`
    may poll again at any time, or never.
  * Only safety carries over to Rust. Liveness is not claimed.
-/

namespace Commonware.Std

open Commonware

/-- A future whose single poll advances its state: a Core `PollFn`, which hands back the state
the poll left on every path, a panic included (`PollOut.Panicked`). -/
class Pollable (Self : Type) where
  Output : Type
  poll_step : PollFn Self Output

/-- Polling a boxed/coroutine `Future R` is one poll of the computation: a panic hands back a
spent future (`Future.branchPoll`). -/
instance {R : Type} : Pollable (Future R) where
  Output := R
  poll_step := Future.branchPoll

end Commonware.Std

/-! ## `tokio::sync::oneshot` -/

namespace tokio.sync.oneshot

open Commonware

/-- `tokio::sync::oneshot::error::RecvError`. -/
structure error.RecvError where
  deriving Repr, Inhabited, DecidableEq

instance : Cell error.RecvError where
  enc _ := .unit
  dec _ := some ⟨⟩
  dec_enc _ := rfl

/-- Shared cell state of one `oneshot` channel. -/
structure State (T : Type) where
  value : Option T
  senderAlive : Bool
  receiverAlive : Bool
  completed : Bool
  deriving Repr, Inhabited

instance {T : Type} [Cell T] : Cell (State T) where
  enc s := Val.ctor 0
    [Cell.enc s.value, Cell.enc s.senderAlive, Cell.enc s.receiverAlive, Cell.enc s.completed]
  dec v :=
    match v.unctor with
    | some (0, [a, b, c, d]) => do
        pure ⟨← Cell.dec a, ← Cell.dec b, ← Cell.dec c, ← Cell.dec d⟩
    | _ => none
  dec_enc := by cell_dec_enc

/--
Atomic read-modify-write on a cell via CAS loop. For a oneshot channel with one linear sender
and one linear receiver, the state advances monotonically in at most two steps, so CAS retries
at most once per operation and never loses a concurrent update.
-/
def casUpdate {S R : Type} [Cell S] (id : Nat) (f : S → S × R) : M R :=
  rustLoop (fun () => do
    let cur ← Sync.readCell (T := S) id
    let (nxt, res) := f cur
    match ← M.cell (.upd id (.cas (Cell.enc cur) (Cell.enc nxt))) with
    | none => M.panic
    | some old =>
      if old == Cell.enc cur then pure (.inr res) else pure (.inl ())) ()

/-- `tokio::sync::oneshot::Sender<T>`: uniquely owns the sending half. -/
structure Sender (T : Type) where
  ch : Option Nat
  deriving Repr, Inhabited, DecidableEq

/--
`tokio::sync::oneshot::Receiver<T>`: uniquely owns the receiving half.

```text
 chan id cell      the receiver of a channel cell. It carries the payload's encoding, so a poll
                   needs no instance argument: generic code (`Handle<T>` polls its receiver)
                   polls a receiver at every `T`
 tickets ts f      the receiver a storage backend hands out: its sender sends `f` of the replies
                   when the requests of the tickets have completed (Runtime/Blob builds it)
 done              returned `Ready`: a further poll panics
```
-/
inductive Receiver (T : Type) where
  | chan (id : Nat) (cell : Cell T)
  | tickets (ts : List Nat) (f : List Runtime.Reply → M T)
  | done

instance {T : Type} : Inhabited (Receiver T) := ⟨.done⟩

instance {T : Type} : Cell (Sender T) where
  enc s := Cell.enc s.ch
  dec v := (Cell.dec v).map Sender.mk
  dec_enc s := by simp

/-- `tokio::sync::oneshot::channel()`: allocates a fresh channel cell. -/
def channel {T : Type} [c : Cell T] : M (Sender T × Receiver T) := do
  let id ← Sync.newCell
    ({ value := none, senderAlive := true, receiverAlive := true, completed := false } : State T)
  pure (⟨some id⟩, .chan id c)

/--
The receiver of one storage request: ready with `f reply` once the request of ticket `t`
completed. Every backend hands one out (tokio/blob.rs:786-802 `Handle::from_receiver(rx)`).
-/
def Receiver.ofTicket {T : Type} (t : Nat) (f : Runtime.Reply → M T) : Receiver T :=
  .tickets [t] fun
    | [r] => f r
    | _ => M.unreachable

/-- The receiver of several requests answered by one send, as `start_read_many` returns. -/
def Receiver.ofTickets {T : Type} (ts : List Nat) (f : List Runtime.Reply → M T) :
    Receiver T :=
  .tickets ts f

/-- The replies of all tickets, if every request has completed. One `M.poll` per ticket. -/
def pollAll : List Nat → M (Option (List Runtime.Reply))
  | [] => pure (some [])
  | t :: ts => do
    match ← M.poll t with
    | none => pure none
    | some r =>
      match ← pollAll ts with
      | none => pure none
      | some rs => pure (some (r :: rs))

/--
`Sender::send(self, t)`: consumes the sender. Atomically stores `t` if the receiver is still
alive and returns `Ok ()`; otherwise returns `Err t`. (`oneshot.rs:622-658`).
-/
def Sender.send {T : Type} [Cell T] (self : Sender T) (t : T) : M (core.result.Result Unit T) :=
  match self.ch with
  | none => M.unreachable
  | some id =>
    casUpdate (S := State T) id fun s =>
      if s.receiverAlive then
        ({ s with value := some t, senderAlive := false }, .Ok ())
      else
        ({ s with senderAlive := false }, .Err t)

/-- `Drop for Sender<T>`: closes the channel for the receiver. (`oneshot.rs:871-885`). -/
instance _root_.tokio.sync.oneshot.instDestructSenderOfCell {T : Type} [Cell T] : core.marker.Destruct (Sender T) where
  drop_glue self :=
    match self.ch with
    | none => pure ()
    | some id => casUpdate (S := State T) id fun s => ({ s with senderAlive := false }, ())

/--
`Drop for Receiver<T>`: closes the channel so later `send` returns `Err`, and drops any
unconsumed value already sent. (`oneshot.rs:1245-1266`). A backend's receiver drops the value
its sender sent, which is there when the requests completed. Otherwise the backend's later
`send` fails and drops the value on its side, which the model of the backend does not build.
The requests stay pending and may still complete.
-/
instance _root_.tokio.sync.oneshot.instDestructReceiver {T : Type} [core.marker.Destruct T] : core.marker.Destruct (Receiver T) where
  drop_glue self :=
    match self with
    | .done => pure ()
    | .chan id c => do
      let old ← casUpdate (S := State T) id fun s =>
        ({ s with value := none, receiverAlive := false }, s.value)
      match old with
      | some v => core.marker.Destruct.drop_glue v
      | none => pure ()
    | .tickets ts f => do
      match ← pollAll ts with
      | some rs => core.marker.Destruct.drop_glue (← f rs)
      | none => pure ()

/--
`impl Future for Receiver<T>`, one poll (`oneshot.rs:1268-1340`, `coop/mod.rs:343-364`):
1. Panics (`"called after complete"`) if polled after already completing.
2. Draws for Tokio cooperative task budget (`coop::poll_proceed`): nonzero returns `Pending`
   without touching the channel cell.
3. Atomically takes the sent value (`Ready (Ok v)`), observes sender dropped (`Ready (Err)`),
   or stays `Pending`. A backend's receiver is `Ready (Ok (f replies))` once every request of
   its tickets has completed (one `M.poll` each), else `Pending`. Its sender never drops
   unsent: the backend answers every request.
-/
def Receiver.poll {T : Type} (self : Receiver T) :
    M (core.task.poll.Poll (core.result.Result T error.RecvError) × Receiver T) :=
  match self with
  | .done => M.panic
  | .chan id c => do
    let coop ← M.draw
    if coop ≠ 0 then
      pure (.Pending, self)
    else
      let step ← casUpdate (S := State T)
          (R := Unit ⊕ Option (core.result.Result T error.RecvError)) id fun s =>
        if s.completed then (s, .inl ())
        else
          match s.value with
          | some v => ({ s with value := none, completed := true }, .inr (some (.Ok v)))
          | none =>
            if s.senderAlive then (s, .inr none)
            else ({ s with completed := true }, .inr (some (.Err ⟨⟩)))
      match step with
      | .inl () => M.panic
      | .inr (some res) => pure (.Ready res, .done)
      | .inr none => pure (.Pending, self)
  | .tickets ts f => do
    let coop ← M.draw
    if coop ≠ 0 then
      pure (.Pending, self)
    else
      match ← pollAll ts with
      | some rs => pure (.Ready (.Ok (← f rs)), .done)
      | none => pure (.Pending, self)

instance {T : Type} : Commonware.Std.Pollable (Receiver T) where
  Output := core.result.Result T error.RecvError
  poll_step := PollFn.ofRust Receiver.poll

/-- Awaiting a `oneshot::Receiver<T>`. The receiver is dropped when the await ends. -/
def Receiver.await {T : Type} [core.marker.Destruct T] (self : Receiver T) :
    Future (core.result.Result T error.RecvError) :=
  Future.ofPoll core.marker.Destruct.drop_glue (Commonware.PollFn.ofRust Receiver.poll) self

end tokio.sync.oneshot

/-! ## `std::sync::Once` -/

namespace std.sync.once

open Commonware

/-- `std::sync::Once` (std/src/sync/once.rs:35): a handle to one cell of `Bool`, true once a
`call_once` closure has run. `Arc<Once>` is a copy of the handle. -/
structure Once where
  id : Nat
  deriving Repr, Inhabited, DecidableEq

/-- `Once::new()`: "Creates a new `Once` value." -/
def Once.new : M Once := do
  let id ← Sync.newCell false
  pure ⟨id⟩

/--
`Once::call_once(&self, f)` (once.rs:157-168): "The given closure will be executed if this is
the first time `call_once` has been called, and otherwise the routine will not be invoked. This
method will block the calling thread if another initialization routine is currently running."
The cell is held while `f` runs, so a concurrent call waits until it is done. A panic in `f`
ends the run, so the poisoned state is never observed.

`f` is taken by value. A call that runs it consumes it: the closure's body drops what it
captured. A call on a done `Once` returns early and drops `f` unrun, after the state check.
The closure's destructor is the instance `fd`: a Lean function value does not carry the
captures it drops.
-/
def Once.call_once (self : Once) (f : Unit → M Unit) [fd : core.marker.Destruct (Unit → M Unit)] :
    M Unit := do
  let done ← Sync.lockCell (T := Bool) self.id
  if done then
    Sync.unlockCell self.id true
    core.mem.drop_glue f
  else
    f ()
    Sync.unlockCell self.id true

instance _root_.std.sync.once.instDestructOnce : core.marker.Destruct Once := ⟨fun _ => pure ()⟩

end std.sync.once

/-! ## `core::task::Waker` and `futures::task::AtomicWaker` -/

namespace Commonware.Dep

open Commonware

/--
Abstracted `core::task::Waker` exposing only the two addresses that `Abortable::register`
compares (`Waker::data().addr()` and `ptr::from_ref(waker.vtable()).addr()`).
-/
structure Waker where
  dataAddr : Nat
  vtableAddr : Nat
  deriving Repr, Inhabited, DecidableEq

/-- The waker of the current poll: both addresses are drawn so every comparison outcome occurs. -/
def currentWaker : M Waker := do
  let d ← M.draw
  let v ← M.draw
  pure ⟨d, v⟩

end Commonware.Dep

namespace futures_core.task.__internal.atomic_waker

/--
`futures_core::task::AtomicWaker` (`atomic_waker.rs:195-290`).
Wakes have no effect in this model: after a `Pending` the poll loop of `Future.ofPoll` may
poll again at any time, or never. Safety carries over. Liveness is not claimed.
-/
structure AtomicWaker where
  deriving Repr, Inhabited, DecidableEq

/-- `AtomicWaker::new()`. -/
def AtomicWaker.new : M AtomicWaker := pure ⟨⟩

/-- `AtomicWaker::register(&self, waker: &Waker)`. -/
def AtomicWaker.register (_self : AtomicWaker) (_waker : Commonware.Dep.Waker) : M Unit := pure ()

/-- `AtomicWaker::wake(&self)`. -/
def AtomicWaker.wake (_self : AtomicWaker) : M Unit := pure ()

instance _root_.futures_core.task.__internal.atomic_waker.instDestructAtomicWaker : core.marker.Destruct AtomicWaker := ⟨fun _ => pure ()⟩

end futures_core.task.__internal.atomic_waker
