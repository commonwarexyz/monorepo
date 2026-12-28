# Sequential fold, proved in Lean

One law about production's `Strategy::fold` of `Sequential`; see the
[guide](../../../lawful/README.md).

- [`laws.rs`](laws.rs): the law.
- [`laws/inputs.rs`](laws/inputs.rs): the items folded.
- [`laws/terms.rs`](laws/terms.rs): what a fold tree is.
- [`tests.rs`](tests.rs): runs the law, and checks which terms it rejects.
