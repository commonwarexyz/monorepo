import Commonware.Proofs.DurabilityTicket
import Commonware.Core.PollLaws
import Commonware.Std.HandleLaws

/-!
# The barrier over the runtime model of a started blob sync

`Runtime/Blob.lean` models the handle of `Blob::start_sync` as `awaitUnit t`: a future that
waits for the request of ticket `t` and treats a reply of the wrong kind, or of an invalid
handle, as unreachable. A `SyncCompletion` is that future with its result converted by some
`g`. This file reads `observe` over such a completion through the poll rule of
`Core/PollLaws.lean`.

```text
 completion  =  g <$> awaitUnit t        two budget draws, then polled in
                                         w1 = polledWorld w.draw.2.draw.2
   a draw that is not 0          nothing changes

   t has no reply in w1          nothing changes
   t has a unit reply r in w1    the barrier is afterPoll of (g r)
   any other reply               panic, as the model of the handle does
```
-/

namespace Commonware.Proofs.Durability

open Commonware Commonware.Runtime
open commonware_storage.journal.durability

/-- The `wp` rule of `observe` over the model of a started blob sync. -/
theorem observe_awaitUnit_wp {s : Barrier} {b : U64}
    {t : Nat} {g : Res Unit → SyncResult} (hp : s.pending = some (b, ⟨g <$> awaitUnit t⟩))
    (Q : Post (Unit × Barrier)) (w : World) :
    wp (Barrier.observe s) Q w =
      ((w.draw.1 ≠ 0 → Q.ok ((), s) w.draw.2) ∧
        (w.draw.1 = 0 →
          ((w.draw.2.draw.1 ≠ 0 → Q.ok ((), s) w.draw.2.draw.2) ∧
            (w.draw.2.draw.1 = 0 → (polledWorld w.draw.2.draw.2).reply? t = none →
              Q.ok ((), s) (polledWorld w.draw.2.draw.2)) ∧
            (∀ r, w.draw.2.draw.1 = 0 →
              (polledWorld w.draw.2.draw.2).reply? t = some (.unit r) →
              r ≠ .Err .invalidHandle →
              Q.ok ((), afterPoll s b (some (g r)) M.unreachable) (polledWorld w.draw.2.draw.2)) ∧
            (∀ reply, w.draw.2.draw.1 = 0 → (polledWorld w.draw.2.draw.2).reply? t = some reply →
              (∀ r, reply = .unit r → r = .Err .invalidHandle) → Q.panic)))) := by
  have hs : afterPoll s b none (g <$> awaitUnit t) = s := by
    obtain ⟨bd, pending⟩ := s
    simp only at hp
    subst hp
    rfl
  rw [observe_wp, hp]
  simp only [Std.wp_coopPoll, wp_poll_awaitUnit_map, Post.withOk_ok, Post.withOk_panic, hs]
  rfl

/--
Over a started blob sync `observe` does not panic when the reply of the sync request, if it
has one, is a unit result of a valid handle. The runtime model gives a sync request no other
reply.
-/
theorem observe_awaitUnit_no_panic {s : Barrier}
    {b : U64} {t : Nat} {g : Res Unit → SyncResult}
    (hp : s.pending = some (b, ⟨g <$> awaitUnit t⟩)) (w : World)
    (hvalid : ∀ reply, (polledWorld w.draw.2.draw.2).reply? t = some reply →
      ∃ r, reply = .unit r ∧ r ≠ .Err .invalidHandle) :
    (Barrier.observe s).result w ≠ .panic := by
  have hwp : wp (Barrier.observe s)
      { ok := fun _ _ => True, panic := False, crash := fun _ => True, div := True } w := by
    rw [observe_awaitUnit_wp hp]
    refine ⟨fun _ => trivial, fun _ => ⟨fun _ => trivial, fun _ _ => trivial,
      fun _ _ _ _ => trivial, fun reply _ hr hbad => ?_⟩⟩
    obtain ⟨r, rfl, hne⟩ := hvalid reply hr
    exact hne (hbad r rfl)
  intro hpanic
  unfold wp at hwp
  rw [hpanic] at hwp
  exact hwp

end Commonware.Proofs.Durability
