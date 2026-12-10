import Commonware.Core.Prelude
import Commonware.Std.Futures
import Commonware.Extracted.commonware_runtime.Base

/-!
# Contract of `commonware_runtime::Handle`

`runtime/src/utils/handle.rs`: "Handle to an asynchronous result." The handle is runtime
plumbing: a hand-written `Future::poll` (handle.rs:508-524, abort.rs:286-307) over tokio's
oneshot receiver. It is modelled with the runtime boundary, like the traits `Blob` and
`Storage`, and is to be proved against the executor together with the runtime backends.
Everything above it is generated. The model of a handle is the future of its result.

What code above the runtime may rely on, and what the model says:

```text
 Rust                              a caller may rely on                    Lean
 from_future(f)     297-311        nothing runs until it is polled. A      the handle of f
                                   poll is an abort check, then f's poll
 ready(r)           314-318        an await returns r, after at most one   readyFut r: owes
                                   yield. A single poll may be pending.    the drop of r until
                                   A drop before that drops r              it returns r
 handle.await       514-523        the result, once the work ended. The    Future.await h.fut
                                   awaits of a backend handle and of a
                                   ready one are points where the process
                                   can die
 now_or_never       (&mut h)       None or the result. None is possible    a budget draw, then
                                   although the result is there            one Future.poll
 a poll after the   508-524        panics: the receiver was emptied         the spent handle:
 result was taken                  ("called after complete")               a panic
 drop(handle)                      the work goes on. A result that was     the drop of its
                                   sent and not read drops here, one       future
                                   sent later drops at the send
```

A single poll ("now_or_never") of every handle starts with a draw in the model: 0 polls the
completion, any other draw is pending with the handle as it was. A handle whose completion is
a tokio oneshot receiver (`from_receiver`, `ready`, the handle of a spawned task) checks the
task budget before it reads (tokio-1.52.3 src/sync/oneshot.rs:1315-1317), so its single poll
can be pending although the result is there: the draw is that check. A handle of
`from_future(f)` polls `f`, which checks a budget only where `f` does. For it a draw that is
not 0 is an outcome Rust may not have. So for every handle the model has every outcome of
Rust's single poll, and for some handles more.

An await of a ready handle yields when the budget is spent: a scheduling point and a point
where the process can die. `readyFut` takes that check: a draw, and one yield when it is not 0.
Rust can find the budget spent again after the yield, but nothing runs between two such yields,
so one yield has the outcomes of several. The awaits of a backend's handle are ticket waits,
which have both points.

Dropping a handle drops its receiver or its boxed completion. Neither cancels issued work:
`Blob::start_sync` "continues even if the returned `Handle` is dropped", and the request
stays pending in the world until it completes. The channel owns a result that was sent until a
poll takes it out: `Receiver::drop` drops it (tokio oneshot.rs:1245-1262), and a send to a
closed channel hands it back to the sender, which drops it (oneshot.rs:622-649). The drop of a
handle is the drop of its completion future where it stands (Std/HandleDrop.lean,
`drop_models` in targets.toml): a ready handle drops its result, a handle of a started request
runs nothing (`Glue/ReadManyLaws.lean` says where the reply of a read goes).

Items without a model, which extracted code does not call (a call is a missing declaration):
- `abort` (389-406): a later poll of a completion handle is `Err(Error::Aborted)`
  (abort.rs:286-307 checks the flag before and after the inner poll), and a task handle's
  task is cancelled at its next poll. It acts through shared state behind `&self`.
- `AbortOnDrop` (427-506): dropping it calls `abort`. `join` polls the handle by
  reference, so dropping a pending `join` future drops the guard and aborts the task.
  `join_all` aborts every guard before it drops any.
- `select` (346-374): the first ready handle in iteration order wins, and every handle is
  aborted when the select returns or is dropped. Empty is `Err(Error::Closed)`.
- `closed` (377-386), `from_receiver` (286-294), `init` (218-283): handles over a receiver
  whose sender is gone (`Err(Error::Closed)`) or over a spawned task.

`Handle<T>` is not `Clone`. A copy of the Lean value arises where Rust shares one handle
behind `futures::Shared` (`sync.boxed().shared()`). `Std/Futures.lean` says when a copy is
the contract. `Std/HandleLaws.lean` proves the laws and `Std/HandleTests.lean` states the
behaviours above as tests.

This module imports the extracted types of `commonware_runtime` for `Error`, so the extracted
`Decls.lean` of that crate imports it after `Types.lean`.
-/

/--
`commonware_runtime::Handle<T>`: "Handle to an asynchronous result." The field is the
completion of `HandleState::Completion { future, .. }`: the future whose output the handle
resolves to.
-/
structure commonware_runtime.utils.handle.Handle (T : Type) where
  /-- The completion future. -/
  fut : Future (core.result.Result T commonware_runtime.Error)

namespace commonware_runtime.utils.handle.Handle

/--
`Handle::from_future`: "Returns a handle backed by a completion future." Rust boxes the future
and polls none of it. A poll of the handle is a poll of the future.
-/
def from_future {T : Type} (future : Future (core.result.Result T commonware_runtime.Error)) :
    M (commonware_runtime.utils.handle.Handle T) :=
  pure ⟨future⟩

/--
The task budget check of a tokio receiver that finds its value: a draw of 0 goes on, any other
draw yields once (tokio-1.52.3 src/sync/oneshot.rs:1318, src/task/coop/mod.rs:343-364). Outside
a tokio runtime the check always goes on, which the draw 0 covers.
-/
def coopYield : M Unit := do
  let d ← M.draw
  if d = 0 then pure () else M.yield

/--
The completion of `Handle::ready(result)`: the receiver of a oneshot channel that holds
`result` (handle.rs:314-318). It owes the drop of `result` until the poll that returns it, so
a drop before that drops `result`, also at the yield of the budget check. The poll that
returns it moves it out, and what is left owes nothing.

```text
 unstarted                owes drop result
 at the budget yield      owes drop result
 returned result          owes nothing
```
-/
def readyFut {T : Type} [core.marker.Destruct T]
    (result : core.result.Result T commonware_runtime.Error) :
    Future (core.result.Result T commonware_runtime.Error) :=
  M.onDrop (core.mem.drop_glue result) (do
    M.withDrop (core.mem.drop_glue result) coopYield
    pure result)

/--
`Handle::ready`: "Returns a handle that is already complete." Rust sends `result` into a
oneshot channel and keeps the receiver (handle.rs:314-318). The handle is `readyFut result`.
-/
def ready {T : Type} [core.marker.Destruct T]
    (result : core.result.Result T commonware_runtime.Error) :
    M (commonware_runtime.utils.handle.Handle T) :=
  pure ⟨readyFut result⟩

/--
`impl Future for Handle<T>`, awaited: `HandleState::Completion { future, .. } =>
Pin::new(future).poll(cx)`. The mapping `unwrap_or(Err(Error::Aborted))` behind it is the
identity for a handle that nobody aborts.
-/
def await {T : Type} (h : commonware_runtime.utils.handle.Handle T) :
    M (core.result.Result T commonware_runtime.Error) :=
  Future.await h.fut

/--
The handle after a poll returned its output: spent. In Rust its next poll polls the oneshot
receiver again, which panics ("called after complete", tokio-1.52.3 src/sync/oneshot.rs:1289),
before any budget check. A handle of `from_future(f)` polls `f` again: an async block panics
("`async fn` resumed after completion"), and the Future contract leaves a hand-written `f` open
short of undefined behaviour. The model panics at every poll and await of a spent handle
(`Commonware.Future.taken`), and its drop runs nothing: the output was moved out.
-/
def spent {T : Type} : commonware_runtime.utils.handle.Handle T := ⟨Commonware.Future.taken⟩

/--
`impl Future for Handle<T>`, one poll (handle.rs:508-524): one poll of the completion, as the
poll rule writes it (DESIGN.md 6.2, `Commonware.PollFn`). The awaits of a handle and of
`Future.ofPoll` of this poll run the same steps: the completion runs to its first suspension at
each poll, and a drop between two polls drops what is left of it.

```text
 the poll     returns     the handle after it
 pending      Pending     the handle of what is left of the completion
 ready        Ready r     spent: its next poll panics, its drop runs nothing
```
-/
def poll {T : Type} : Commonware.PollFn (commonware_runtime.utils.handle.Handle T)
    (core.result.Result T commonware_runtime.Error) := fun h => do
  let (p, rest) ← Future.branchPoll h.fut
  match p with
  | .Ready r => pure (.Ready r, spent)
  | .Pending => pure (.Pending, ⟨rest⟩)
  | .Panicked => pure (.Panicked, spent)

/--
One poll of the completion, without the budget check of the receiver: the output if the
completion is ready, with the spent handle, or `none` with the handle of what is left.
-/
def pollFut {T : Type} (h : commonware_runtime.utils.handle.Handle T) :
    M (Option (core.result.Result T commonware_runtime.Error) ×
      commonware_runtime.utils.handle.Handle T) := do
  let (r, rest) ← Future.poll h.fut
  match r with
  | some x => pure (some x, spent)
  | none => pure (none, ⟨rest⟩)

/--
One poll of the handle, as `now_or_never` on `&mut handle`. A draw comes first: one that is not
0 is pending with the handle as it was (the task budget check of a receiver, an outcome Rust
may lack for a handle of `from_future`, see the module doc). A poll that returns
the output leaves the spent handle, whose next poll or await panics. Rust panics there before
the budget check, so for a spent handle the model has one more outcome than Rust, `none` on a
draw that is not 0.
-/
def poll_once {T : Type} (h : commonware_runtime.utils.handle.Handle T) :
    M (Option (core.result.Result T commonware_runtime.Error) ×
      commonware_runtime.utils.handle.Handle T) := do
  let d ← M.draw
  if d = 0 then pollFut h else pure (none, h)

end commonware_runtime.utils.handle.Handle

/-- `now_or_never` on `&mut Handle<T>` is one poll of the handle. -/
instance {T : Type} : Commonware.Std.PollOnce (commonware_runtime.utils.handle.Handle T) where
  Output := core.result.Result T commonware_runtime.Error
  poll_once := commonware_runtime.utils.handle.Handle.poll_once

/-- A handle is a future: `FutureExt::boxed` of a handle is the future that awaits it. -/
instance {T : Type} : Commonware.Std.Awaitable (commonware_runtime.utils.handle.Handle T) where
  Output := core.result.Result T commonware_runtime.Error
  await := commonware_runtime.utils.handle.Handle.await

/-- The output of awaiting a handle drops as the `Result` it is. -/
instance instDestructHandleOutput {T : Type}
    [core.marker.Destruct (core.result.Result T commonware_runtime.Error)] :
    core.marker.Destruct
      (Commonware.Std.Awaitable.Output (commonware_runtime.utils.handle.Handle T)) :=
  inferInstanceAs (core.marker.Destruct (core.result.Result T commonware_runtime.Error))
