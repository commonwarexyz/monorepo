# Sequential fold, proved in Lean

One claim about production's `Strategy::fold` of `Sequential`; see the
[guide](../../../formal/README.md).

- [`claims.rs`](claims.rs): the claim.
- [`claims/inputs.rs`](claims/inputs.rs): the items folded.
- [`claims/terms.rs`](claims/terms.rs): what a fold tree is.
- [`tests.rs`](tests.rs): runs the claim, and checks which terms it rejects.
