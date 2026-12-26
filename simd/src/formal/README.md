# Emulated SIMD backends, proved in Lean

One claim that the emulated backends agree; see the [guide](../../../formal/README.md).

- [`claims.rs`](claims.rs): the claim.
- [`claims/inputs.rs`](claims/inputs.rs): the lane value.
- [`claims/terms.rs`](claims/terms.rs): the operation the backends run.
- [`tests.rs`](tests.rs): runs the claim on sample values.
