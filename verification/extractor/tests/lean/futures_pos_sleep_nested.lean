open Commonware

-- The future std::future::pending(): never ready, never wakes its task.
private def never : Future U64 :=
  Future.ofPoll (fun () => pure ()) (fun () => pure (.Pending, ())) ()

-- HungOnce behind two generated async fns. Over a future that never wakes the task the first
-- poll is Pending, and Rust never polls it again (tests/futures/src/lib.rs,
-- sleeps_through_generated_code). Where nothing wakes the task (oracle answer 2) the run
-- diverges, so no total post holds.
example :
    (do
        let fut ← futures_cases.pos_sleep_nested.f never
        Future.await fut).result { World.init with tape := fun _ => 2 } = .div :=
  M.result_eq_div_of_sleep (n := 10) rfl rfl

-- A spurious wake (oracle answer 0) polls again, and the second poll is Ready: a run Rust has
-- when the task is woken by something else.
example :
    (match (do
        let fut ← futures_cases.pos_sleep_nested.f never
        Future.await fut).run 10 (World.init [0]) with
      | .ok v _ => some v.toNat | _ => none) = some 43 := by rfl
