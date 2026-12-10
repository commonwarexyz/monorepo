
open Commonware

-- The future std::future::pending(): never ready, never wakes its task.
private def never : Future U64 :=
  Future.ofPoll (fun () => pure ()) (fun () => pure (.Pending, ())) ()

-- Awaited over a future that never wakes the task, HungOnce's first poll is Pending, and Rust
-- never polls it again (tests/futures/src/lib.rs, hung_once_never_woken). The model sleeps after
-- that Pending: one sleep, then 42 if the task is ever woken.
example :
    ((do
        let fut ← futures_cases.pos_poll_hung_once.f never
        Future.await fut).tree 10).erase = .op (.task .sleep) (fun _ => .ret (42 : U64)) := by
  rfl

-- Where nothing wakes the task (oracle answer 2) the run diverges, so no total post holds.
example :
    (do
        let fut ← futures_cases.pos_poll_hung_once.f never
        Future.await fut).result { World.init with tape := fun _ => 2 } = .div :=
  M.result_eq_div_of_sleep (n := 10) rfl rfl

-- A spurious wake (oracle answer 0) polls again, and the second poll is Ready 42: a run Rust
-- has when the task is woken by something else.
example :
    (match (do
        let fut ← futures_cases.pos_poll_hung_once.f never
        Future.await fut).run 10 (World.init [0]) with
      | .ok v _ => some v.toNat | _ => none) = some 42 := by rfl
