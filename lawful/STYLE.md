# Style of the lawful modules

The lawful modules follow the [style of cargo lawful](https://github.com/vicsn/cargo-lawful/blob/main/docs/style.md):
the layout of a lawful module, and how laws, their doc comments, the Lean proofs, the READMEs and
the prose are written. `cargo lawful lint layout` and `cargo lawful coverage` check the rules that say
so. This file holds only what is particular to this repository.

## Trusted base

The trusted base of every target is Charon, Aeneas and its Lean library, Lean, cargo lawful's
`LawfulCheck/{Check,Prelude}.lean`, the models of third-party crates, and the
assumptions of [`lawful.toml`](../lawful.toml). Everything else in Lean is checked proof.
Charon and Aeneas are the build of the [vicsn fork of Aeneas](https://github.com/vicsn/aeneas) that
`release` in `lawful.toml` names. They add to upstream Aeneas models of the std items that production
calls, and fix the translation of loops, closures, nested borrows, array indexing and the trait items
production uses.

## Layout

- The hash model that every target shares is `cryptography/src/lawful/environment.rs`, reached as
  `crate::lawful_hash`. It has only an `environment`, so it needs no `laws.rs`, and it counts as
  an assumption in the last line of a law's doc comment.
- Where `mod lawful;` is inside a `stability_scope!`, the `#[cfg]` of the scope names `lawful`.

## Laws

- A law over a trait whose production implementation panics outside its documented domain is stated
  over an `Assumed*` trait, as the style says: `AssumedFamily` of the Merkle proofs is the example.
- A property about what production does not do on a path is stated with an argument that panics
  when it is used: `Unavailable` in SAKE is the example.
- `just check-lawful` runs the tests, the fuzz targets and the proofs. `cargo lawful coverage`
  prints how each law is linked to production.

## Doc comments of laws

The title of a law's doc comment is followed by its kind: `/// **Title.** (Kind.) Statement ...`.

- The kind is `Safety`, `Liveness`, `Safety and liveness` or `Refinement`, judged by what the law says
  about production, not by the fact that Lean proves it returns `true`. A law that rules out
  a wrong value, acceptance, rejection or disagreement is safety; naming which error a call
  returns is still safety. A law that also promises that production succeeds (decode returns
  `Ok`, an honest run completes) is safety and liveness. A run that shows a state is reachable
  is liveness (a reachability witness). A law that production's function and the model's give the
  same result on every input is a refinement.
