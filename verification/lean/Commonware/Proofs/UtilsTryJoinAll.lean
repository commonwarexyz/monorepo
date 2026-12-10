import Commonware.Extracted.commonware_utils.Funs
import Commonware.Core.OfPoll
import Commonware.Core.BothLaws

/-!
# The generated `try_join_all` of no future

`commonware_utils::futures::try_join_all` (utils/src/futures/try_join_all.rs) is generated
(`Extracted/commonware_utils/Funs.lean`). For an empty `Vec` it takes upstream's small
collector over an empty slice, and its await is `Ok` of no values at the first poll:

```text
 try_join_all(Vec::new())    into_iter, size_hint (0, Some(0)), Bounded, upstream try_join_all:
                             the small kind with no element (wp_try_join_all_nil)
 .await                      one poll: no element is pending, Ready(Ok(vec![])), then the drop
                             of the empty slice (wp_joinNil)
```
-/

namespace Commonware.Proofs.TryJoinAll

open Commonware

erase_fallback_destructor

/-- The future that the generated `try_join_all` returns for no item: upstream's small
collector over an empty slice. -/
def joinNil (T E : Type) [core.marker.Destruct T] [core.marker.Destruct E] :
    Future (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E) :=
  Commonware.Future.ofPoll core.mem.drop_glue
    (futures_util.future.either.Either.poll
      (futures_util.future.try_join_all.TryJoinAll.poll Future.branchPoll)
      commonware_utils.futures.try_join_all.Unordered.Future.poll)
    (futures_util.future.either.Either.Left ⟨.Small []⟩)

/-- The generated `try_join_all` of an empty `Vec` of items that are a data type returns
`joinNil` with no effect. -/
theorem wp_try_join_all_nil {T E D : Type} [core.marker.Destruct D] [core.marker.Destruct T]
    [core.marker.Destruct E] (poll : PollFn D (core.result.Result T E))
    (Q : Post (Future (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E)))
    (w : World) :
    wp (commonware_utils.futures.try_join_all.try_join_all (T := T) (E := E)
      (Commonware.Std.Awaits.mk (D := D) (#[] : alloc.vec.Vec D alloc.alloc.Global) poll)) Q w =
    Q.ok (joinNil T E) w := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint, core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, futures_util.future.try_join_all.try_join_all,
    Commonware.Std.Iter.drain, core.mem.drop_glue_if]
  have h0 : RInt.toInt (Commonware.Std.Iter.usz 0) ≤ 30 := by decide
  simp only [h0, ite_true, wp_pure, Post.bind_ok, wp_bind, M.unwinding_pure,
    commonware_utils.futures.try_join_all.Bounded.Iterator.size_hint]
  rw [wp_rustLoop_unfold]
  simp [Commonware.Std.Iter.drainStep, core.iter.traits.iterator.Iterator.next,
    core.iter.traits.iterator.Iterator.Pinned.next,
    commonware_utils.futures.try_join_all.Bounded.Iterator.next, core.num.Usize.saturating_sub]
  have h1 : (Commonware.Std.Iter.usz 0).val.toNat ≤ 30 := by decide
  simp [h1, core.mem.drop_glue, core.marker.Destruct.drop_glue, Commonware.Std.dropAll, wp_pure,
    joinNil]

/-- The generated `try_join_all` of an empty `Vec` of futures that are computations returns
`joinNil` with no effect. -/
theorem wp_try_join_all_vec_nil {T E : Type} [core.marker.Destruct T] [core.marker.Destruct E]
    (Q : Post (Future (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E)))
    (w : World) :
    wp (commonware_utils.futures.try_join_all.try_join_all (T := T) (E := E)
      (#[] : alloc.vec.Vec (Future (core.result.Result T E)) alloc.alloc.Global)) Q w =
    Q.ok (joinNil T E) w := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint, core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, futures_util.future.try_join_all.try_join_all,
    Commonware.Std.Iter.drain, core.mem.drop_glue_if]
  have h0 : RInt.toInt (Commonware.Std.Iter.usz 0) ≤ 30 := by decide
  simp only [h0, ite_true, wp_pure, Post.bind_ok, wp_bind, M.unwinding_pure,
    commonware_utils.futures.try_join_all.Bounded.Iterator.size_hint]
  rw [wp_rustLoop_unfold]
  simp [Commonware.Std.Iter.drainStep, core.iter.traits.iterator.Iterator.next,
    core.iter.traits.iterator.Iterator.Pinned.next,
    commonware_utils.futures.try_join_all.Bounded.Iterator.next, core.num.Usize.saturating_sub]
  have h1 : (Commonware.Std.Iter.usz 0).val.toNat ≤ 30 := by decide
  simp [h1, core.mem.drop_glue, core.marker.Destruct.drop_glue, Commonware.Std.dropAll, wp_pure,
    joinNil]

/-- The await of `joinNil`: `Ok` of no values, with no effect. -/
theorem wp_joinNil {T E : Type} [core.marker.Destruct T] [core.marker.Destruct E]
    (Q : Post (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E)) (w : World) :
    wp (joinNil T E) Q w = Q.ok (.Ok #[]) w := by
  unfold joinNil
  rw [wp_ofPoll_unfold]
  simp only [futures_util.future.either.Either.poll, futures_util.future.try_join_all.TryJoinAll.poll,
    futures_util.future.try_join_all.pollElems, futures_util.future.try_join_all.doneValues,
    wp_pure, pure_bind, List.reverse_nil]
  simp [core.mem.drop_glue, Post.withOk]
  -- The drop of the empty slice runs nothing.
  show wp (pure ()) _ w ↔ _
  rw [wp_pure]

end Commonware.Proofs.TryJoinAll
