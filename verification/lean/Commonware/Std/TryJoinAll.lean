import Commonware.Std.IterPinned
import Commonware.Std.Futures

/-!
# Upstream `futures::future::try_join_all` (futures-util-0.3.34 src/future/try_join_all.rs)

What the dependency does, for every iterator. The items are futures that the translation
writes as computations (`Future (Result T E)`): a type parameter bounded by `Future`, a
coroutine or a boxed future. `TryJoinAll` and its poll take any future type with its poll.

```text
 try_join_all(iter)   into_iter, then size_hint().1 picks the kind (93-144):
                        Some(n), n <= 30   Small: the items as TryMaybeDone::Future in a boxed
                                           slice, first to last
                        otherwise          Big: the items pushed into a FuturesOrdered in
                                           order, collected by try_collect into a Vec
                      the iterator is run to its end, then dropped
 poll, Small          each element in order (153-186): a future is polled. Ok(v) drops it and
                      stores v. The first Err drops that future, ends the pass, drops the
                      whole slice first to last and returns Err. Ready(Ok) of the values in
                      order once every element is done. A finished TryJoinAll holds an empty
                      slice, so a further poll returns Ok of no values
 poll, Big            TryCollect over the FuturesOrdered (try_collect.rs:46-58): outputs in the
                      order of the items. Ok(v) is pushed to the Vec. The first Err in that
                      order returns Err and keeps the futures, the queued outputs and the
                      values, which drop with the TryJoinAll. A further poll goes on with them
 drop                 Small: the slice, first to last (a TryMaybeDone drops its future or its
                      value). Big: the set of futures from its head, the queued outputs in the
                      layout of the heap, then the values
```

A drop of a value with parts is its drop glue: each part one stack entry (`M.dropParts`), so a
part whose drop panics does not stop the later parts, and a second panic aborts. The slice, the
vector of values and the heap of outputs drop that way. The set of futures does not: its `Drop`
leaves its loop at a panic and leaks the futures it did not reach (futures_unordered/mod.rs
`impl Drop`).

`TryFutureExt::into_future` and `IntoFuture<F>` are the identity on what is polled and dropped.
The capacity that collecting into a boxed slice reserves from the iterator's lower bound, and
the size_hint calls it makes for that, are not modelled (TRUST.md, Allocation).
-/

/-- The success and error types of a future whose output is a `Result`: the associated types
of `futures_core::TryFuture` (futures-core-0.3.34 src/future.rs:55-90), which every
`Future<Output = Result<T, E>>` implements. -/
class Commonware.Std.TryOutput (F : Type) (Ok : outParam Type) (Error : outParam Type) : Prop

/-- A computation whose output is `Result<T, E>` succeeds with `T` and fails with `E`. -/
instance Commonware.Std.instTryOutputFuture {T E : Type} :
    Commonware.Std.TryOutput (Future (core.result.Result T E)) T E := ⟨⟩

namespace futures_util.future.try_join_all

open Commonware Commonware.Std
open futures_util.stream.futures_ordered (FuturesOrdered)

/-- `TryMaybeDone<Fut>` (try_maybe_done.rs:13-18): a future, its value, or nothing once the
value was taken or the future failed. -/
inductive TryMaybeDone (F T : Type) where
  | Future (f : F)
  | Done (v : T)
  | Gone

/-- The drop of an element: its future, its value, or nothing. -/
instance instDestructTryMaybeDone {F T : Type} [core.marker.Destruct F] [core.marker.Destruct T] :
    core.marker.Destruct (TryMaybeDone F T) where
  drop_glue
    | .Future f => core.mem.drop_glue f
    | .Done v => core.mem.drop_glue v
    | .Gone => pure ()

/-- `TryJoinAllKind<F>` (try_join_all.rs:34-44). `Big` is `TryCollect`'s two fields: the
stream and the values collected so far (try_collect.rs:13-18). -/
inductive Kind (F T E : Type) where
  | Small (elems : List (TryMaybeDone F T))
  | Big (stream : FuturesOrdered F (core.result.Result T E)) (items : Array T)

/-- `futures::future::TryJoinAll<F>` (try_join_all.rs:27-32). -/
structure TryJoinAll (F : Type) {T E : Type} [TryOutput F T E] where
  kind : Kind F T E

/-- The destructors of the values and errors of the futures a collector holds. Rust's drop
glue of `TryJoinAll<F>` runs them at `F::Ok` and `F::Error`, which are no parts of the type
`TryJoinAll<F>`. The class carries them to the destructor below. It stands for no Rust trait. -/
class _root_.Commonware.Std.TryOutputDrops (F : Type) (Ok : outParam Type)
    (Error : outParam Type) where
  ok : core.marker.Destruct Ok
  error : core.marker.Destruct Error

/-- A computation whose output is `Result<T, E>` drops its values and errors by the
destructors of `T` and `E`. -/
instance _root_.Commonware.Std.instTryOutputDropsFuture {T E : Type} [dT : core.marker.Destruct T]
    [dE : core.marker.Destruct E] :
    Commonware.Std.TryOutputDrops (Future (core.result.Result T E)) T E := ⟨dT, dE⟩

/-- The drop of a `TryJoinAll`: the slice first to last, or the stream and then the vector of
values, each part one stack entry. -/
instance instDestructTryJoinAll {F T E : Type} [TryOutput F T E] [core.marker.Destruct F]
    [d : TryOutputDrops F T E] : core.marker.Destruct (TryJoinAll F) where
  drop_glue t :=
    letI := d.ok
    letI := d.error
    match t.kind with
    | .Small elems => M.dropParts (elems.map core.mem.drop_glue)
    | .Big stream items =>
      M.dropParts [core.mem.drop_glue stream, M.dropParts (items.toList.map core.mem.drop_glue)]

/-- `try_join_all`: runs the iterator to its end, then drops it. The upper bound of its size
hint picks the kind (try_join_all.rs:131-140). -/
def try_join_all {I T E : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned I (Future (core.result.Result T E))]
    (iter : I) : M (TryJoinAll (Future (core.result.Result T E))) := do
  let it ← p.into_iter iter
  let (_, hi) ← p.iter.size_hint it
  let (items, it) ← @Commonware.Std.Iter.drain p.IntoIter
    { Item := Future (core.result.Result T E), next := fun s lent => p.iter.next s lent,
      size_hint := p.iter.size_hint }
    it
  p.drop.drop_glue it
  match hi with
  | some n =>
    if n.val.toNat ≤ 30 then pure ⟨.Small (items.map .Future)⟩
    else do pure ⟨.Big (← items.foldlM FuturesOrdered.push_back FuturesOrdered.new) #[]⟩
  | none => do pure ⟨.Big (← items.foldlM FuturesOrdered.push_back FuturesOrdered.new) #[]⟩

/-- What one pass of the small collector ends with. -/
inductive PassOut (F T E : Type) where
  /-- Each element was polled once: whether one is pending, and the slice after the pass. -/
  | done (pending : Bool) (elems : List (TryMaybeDone F T))
  /-- An element returned the error `e`, and the slice was dropped. -/
  | err (e : E)
  /-- A panic unwinds out of the pass, which hands back the slice as it left it. -/
  | panicked (elems : List (TryMaybeDone F T))

/--
One pass of the small collector over the elements (try_join_all.rs:156-168), with the
elements before the current one in `acc`, last first. A panic ends the pass after the drops of
its own unwind and hands back the slice as the pass left it, for the owner to drop:

```text
 panic at                                     slice handed back          own unwind drops
 the poll of Gone (try_maybe_done.rs:96)      as it was                  nothing
 the poll of element k                        element k as its poll left nothing
 set(Done(v)): the drop of the old element    Done v at k                nothing
 set(Gone): the drop of the old element       Gone at k                  the error
 the drop of the slice after the error        empty (mem::replace)       the error
```

`Pin::set` assigns with a drop and replace, so the new value is in place when the drop of the
old one panics.
-/
def pollElems {F T E : Type} [core.marker.Destruct F] [core.marker.Destruct T]
    [core.marker.Destruct E] (pollF : PollFn F (core.result.Result T E)) :
    List (TryMaybeDone F T) → List (TryMaybeDone F T) → Bool → M (PassOut F T E)
  | [], acc, pending => pure (.done pending acc.reverse)
  | .Done v :: rest, acc, pending => pollElems pollF rest (.Done v :: acc) pending
  | .Gone :: rest, acc, _ => pure (.panicked (acc.reverse ++ .Gone :: rest))
  | .Future f :: rest, acc, pending => do
    let (p, f') ← pollF f
    match p with
    | .Panicked => pure (.panicked (acc.reverse ++ .Future f' :: rest))
    | .Pending => pollElems pollF rest (.Future f' :: acc) true
    | .Ready (.Ok v) =>
      match ← M.catchPanic (core.mem.drop_glue f') with
      | none => pure (.panicked (acc.reverse ++ .Done v :: rest))
      | some () => pollElems pollF rest (.Done v :: acc) pending
    | .Ready (.Err e) =>
      match ← M.catchPanic (core.mem.drop_glue f') with
      | none =>
        M.unwindRun [core.mem.drop_glue e]
        pure (.panicked (acc.reverse ++ .Gone :: rest))
      | some () =>
        match ← M.catchPanic (M.dropParts ((acc.reverse ++ rest).map core.mem.drop_glue)) with
        | none =>
          M.unwindRun [core.mem.drop_glue e]
          pure (.panicked [])
        | some () => pure (.err e)

/-- The values of a slice whose every element is done, in order. -/
def doneValues {F T : Type} : List (TryMaybeDone F T) → Option (List T)
  | [] => some []
  | .Done v :: rest => (doneValues rest).map (v :: ·)
  | _ => none

/-- `impl Future for TryJoinAll<F>` (try_join_all.rs:146-187), one poll. `pollF` is the poll of
`F`. -/
def TryJoinAll.poll {F T E : Type} [TryOutput F T E] [core.marker.Destruct F]
    [core.marker.Destruct T] [core.marker.Destruct E]
    (pollF : PollFn F (core.result.Result T E)) :
    PollFn (TryJoinAll F) (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E) :=
  fun t => match t.kind with
  | .Small elems => do
    match ← pollElems pollF elems [] false with
    | .err e => pure (.Ready (.Err e), ⟨.Small []⟩)
    | .done true elems => pure (.Pending, ⟨.Small elems⟩)
    | .done false elems =>
      match doneValues elems with
      | some vs => pure (.Ready (.Ok vs.toArray), ⟨.Small []⟩)
      | none => M.unreachable
    | .panicked elems => pure (.Panicked, ⟨.Small elems⟩)
  | .Big stream items => do
    let (p, stream, items) ← rustLoop (fun (s : FuturesOrdered F _ × Array T) => do
      let (p, st) ← FuturesOrdered.pollNextWith pollF core.mem.drop_glue core.mem.drop_glue s.1
      match p with
      | .Pending => pure (.inr (.Pending, st, s.2))
      | .Panicked => pure (.inr (.Panicked, st, s.2))
      | .Ready none => pure (.inr (.Ready (.Ok s.2), st, #[]))
      | .Ready (some (.Ok x)) => pure (.inl (st, s.2.push x))
      | .Ready (some (.Err e)) => pure (.inr (.Ready (.Err e), st, s.2))) (stream, items)
    pure (p, ⟨.Big stream items⟩)

end futures_util.future.try_join_all

/-! ## A collection of futures that are a data type, at a parameter whose items are futures

A generic function whose parameter is `impl IntoIterator<Item = F>` with `F` a future by its
bounds takes computations as items (DESIGN.md 6.2). A caller whose items are a data type `D` with
a poll passes `Awaits.mk items poll`: the same collection, each item handed out as the
computation that polls it (`Future.ofPoll`). That computation polls `D` once per poll and drops
it where the await of `D` does, so the callee runs the polls and drops of `D`.
-/

/-- The items of `items`, each as the computation that awaits it by `poll`. -/
structure Commonware.Std.Awaits (C D R : Type) where
  items : C
  poll : Commonware.PollFn D R

/-- The iterator of an `Awaits`: the iterator of the collection and the poll of its items. -/
structure Commonware.Std.Awaits.Iter (I D R : Type) where
  inner : I
  poll : Commonware.PollFn D R

/-- Under the bound `IntoIterator<Item = D>`, `Awaits` meets `IntoIterator<Item = Future R>`: the
same items in the same order, the same size hint, the same drop of what is left. -/
instance Commonware.Std.instIntoIteratorPinnedAwaits {C D R : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned C D] [core.marker.Destruct D] :
    core.iter.traits.collect.IntoIterator.Pinned (Commonware.Std.Awaits C D R) (Future R) where
  IntoIter := Commonware.Std.Awaits.Iter p.IntoIter D R
  iter := {
    next := fun it lent => do
      let (x, inner) ← p.iter.next it.inner (lent.map fun l i => l ⟨i, it.poll⟩)
      pure (x.map (Commonware.Future.ofPoll core.mem.drop_glue it.poll), ⟨inner, it.poll⟩)
    size_hint := fun it => p.iter.size_hint it.inner }
  drop := ⟨fun it => p.drop.drop_glue it.inner⟩
  drop_item := core.mem.drop_glue
  into_iter a := do pure ⟨← p.into_iter a.items, a.poll⟩

/-- The drop of an `Awaits` is the drop of its collection. -/
instance Commonware.Std.instDestructAwaits {C D R : Type} [core.marker.Destruct C] :
    core.marker.Destruct (Commonware.Std.Awaits C D R) :=
  ⟨fun a => core.mem.drop_glue a.items⟩
