
-- f returns a future of its output, as its callers in this and in other crates see it.
example (x : U64) : futures_cases.pos_impl_future_ret.f x =
    pure (Commonware.Future.ofPoll core.mem.drop_glue futures_cases.common.Now.Future.poll
      (futures_cases.common.Now.mk x)) := rfl

-- Awaited, g returns what Rust's block_on returns (tests/futures/src/lib.rs).
example :
    (match (do
        let fut ← futures_cases.pos_impl_future_ret.g
        Future.await fut).run 20 (World.init []) with
      | .ok v _ => some v.toNat | _ => none) = some 5 := by rfl
