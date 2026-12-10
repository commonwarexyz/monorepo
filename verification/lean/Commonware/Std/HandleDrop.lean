import Commonware.Std.Handle

/-!
# The drop of a Handle

`Handle<T>` has no `Drop` impl of its own, so dropping one drops its state (handle.rs
`HandleState`): the receiver of a spawned task's reply, or the completion future of
`Handle::from_future` and `Handle::ready`. Neither cancels issued work: `Blob::start_sync`
"continues even if the returned `Handle` is dropped". The model of a handle is the future of
its result (`Std/Handle.lean`), so the drop of a handle is the drop of that future
(`M.cancel`): it runs what the future owes where it stands, and the requests it issued stay
pending.

```text
 handle                              its future               a drop runs         law
 Handle::ready(r)                    readyFut r               the drop of r,      drop_ready
                                                              until r is read
 of a started read or sync           the wait for its ticket  nothing             Glue/ReadManyLaws
 Handle::from_future(async { .. })   the block, owing what    what it captured    drop_onDrop
                                     it captured
```

A tokio receiver owns a sent value until a poll takes it out, and `Receiver::drop` drops it
(tokio-1.52.3 src/sync/oneshot.rs:1245-1262). A ready handle holds its result from the start,
so its drop drops the result unless an await or a ready poll took it. The handle of a started
request holds no result before its poll reads the reply: `Glue/ReadManyLaws.lean` says where
the reply of a dropped read goes.

A Lean value does not change when it is awaited, so a drop of the same value after its await
would run what the handle owed before its first poll, where Rust drops a completed future
that owes nothing (`drop_after_await_runs_again`). Generated code never does that. After an
await of a handle it owns, the extractor emits no drop of it (drops.rs `finishes_empty`: the
`tickets` rule lists `Handle`). An await through `&mut` is refused (borrows.rs: "an awaited
value keeps a mutable borrow inside its type"). `now_or_never` on `&mut handle` that returns the
result leaves the spent handle (`Handle.poll_once`), whose drop runs nothing (`drop_spent`).

The extractor emits `Handle.drop` where rustc's drop elaboration drops a handle (targets.toml
`drop_models`), and a std model drops one through `core.marker.Destruct`, which runs the same
definition.
-/

namespace commonware_runtime.utils.handle.Handle

/-- The drop of a handle: its completion future is dropped where it stands. -/
def drop {T : Type} (h : commonware_runtime.utils.handle.Handle T) : M Unit :=
  M.cancel h.fut

/-- A destructor run as the only owed cleanup is the destructor without its marks. -/
private theorem runAll_toCleanup :
    ∀ p : Commonware.Prog Unit, Commonware.Prog.runAll [p.toCleanup] = p.erase
  | .ret _ => rfl
  | .panic => rfl
  | .ub => rfl
  | .abort => rfl
  | .div => rfl
  | .op e k => by
    show Commonware.Prog.op e (fun r => ((k r).toCleanup).andThen (.ret ()) .panic) =
      Commonware.Prog.op e fun r => (k r).erase
    congr 1
    funext r
    exact runAll_toCleanup (k r)
  | .mark _ p => runAll_toCleanup p

/-- The handle of an async block drops what the block owes before its first poll: the drop of
what it captured, `c`, runs to its end. -/
theorem drop_onDrop {T : Type} (c : M Unit)
    (m : Future (core.result.Result T commonware_runtime.Error)) :
    drop (⟨M.onDrop c m⟩ : commonware_runtime.utils.handle.Handle T) = c.erase :=
  M.ext fun n => runAll_toCleanup (c.tree n)

/-- A ready handle that nobody awaited drops its result: `Receiver::drop` of the channel that
holds it. -/
theorem drop_ready {T : Type} [core.marker.Destruct T]
    (r : core.result.Result T commonware_runtime.Error) :
    drop (⟨readyFut r⟩ : commonware_runtime.utils.handle.Handle T) =
      (core.mem.drop_glue r).erase :=
  drop_onDrop _ _

/-- A ready handle whose result drops without effect drops without effect, as
`Handle::ready(Ok(()))` does. -/
@[simp] theorem drop_ready_quiet {T : Type} [core.marker.Destruct T]
    [Commonware.Std.QuietDrop T] (r : core.result.Result T commonware_runtime.Error) :
    drop (⟨readyFut r⟩ : commonware_runtime.utils.handle.Handle T) = pure () := by
  rw [drop_ready, Commonware.Std.QuietDrop.drop_eq, M.erase_pure]

/-- The handle of an async block that owes nothing before its first poll drops without
effect. -/
@[simp] theorem drop_onDrop_pure {T : Type}
    (m : Future (core.result.Result T commonware_runtime.Error)) :
    drop (⟨M.onDrop (pure ()) m⟩ : commonware_runtime.utils.handle.Handle T) = pure () :=
  M.ext fun _ => rfl

/-- The spent handle, which a poll that returned the result leaves, drops without effect: the
result was moved out of the receiver. -/
@[simp] theorem drop_spent {T : Type} :
    drop (spent : commonware_runtime.utils.handle.Handle T) = pure () :=
  M.ext fun _ => rfl

/-- The drop of a handle value after its await runs what the handle owed before its first
poll. `h` is the handle of a block that captured a value whose drop emits `ev` and drops it at
its end: the event runs at the end of the block and again at the drop. In Rust the block drops
its capture once, and the drop of the completed future runs nothing. Generated code never
drops a handle it awaited (see the module doc), so this sequence is written here by hand. -/
theorem drop_after_await_runs_again (ev : Commonware.Event)
    (h : commonware_runtime.utils.handle.Handle Unit)
    (hh : h = ⟨M.onDrop (M.emit ev) (do M.emit ev; pure (.Ok ()))⟩) (n : Nat) :
    (do let _ ← commonware_runtime.utils.handle.Handle.await h; drop h).erase.tree n =
      .op (.emit ev) fun _ => .op (.emit ev) fun _ => .ret () := by
  subst hh
  rfl

end commonware_runtime.utils.handle.Handle

/-- A handle inside a value drops through its drop model. -/
instance _root_.instDestructHandle {T : Type} : core.marker.Destruct (commonware_runtime.utils.handle.Handle T) :=
  ⟨commonware_runtime.utils.handle.Handle.drop⟩
