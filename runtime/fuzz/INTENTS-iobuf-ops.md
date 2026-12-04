# Intents: extending the iobuf fuzz coverage

Decisions for the extension of the `iobuf` fuzz target. The spec is `runtime/fuzz/SPEC.md`.

## Context

FuzzCorp bundle `ccf97d19` (commit `909a549fce`) leaves about 200 lines of `runtime/src/iobuf/` uncovered: the
`bytes::Buf` implementation for `IoBufMut`, the chunks of `IoBufs`, `take_spanning`, `advance_mut_in_chunks`, and
conversions. `runtime/src/iobuf/` is the densest `unsafe` code of the crate.

## Decisions

1. **Goal (2026-12-04).** Extend the fuzzing of `runtime/src/iobuf/` so that its uncovered public behaviour is
   reached and checked against a model. This is the large coverage item chosen from bundle `ccf97d19`.
2. **Scope (2026-12-04).** io_uring is out of scope for all runtime fuzzing.
3. **Stored inputs keep their meaning (2026-11-29).** An existing fuzz target keeps decoding and running its stored
   inputs the same. New operations go into a new typed target; the existing target stays as it is unless it is
   proven that every stored input decodes and runs the same after a change.
4. **Coverage goals are met, not maximized.** Documented panics, defensive branches that cannot happen, and code the
   fuzz crate cannot call are not gaps.
5. **Fuzz side only.** Only `runtime/fuzz/` and `Cargo.lock` change; `runtime/src/` stays unchanged.
