# SAKE handshake, proved in Lean

Laws about a model of the handshake against a Dolev-Yao attacker, and laws that production's
public steps match that model; see the [guide](../../../../../lawful/README.md).

- [`laws.rs`](laws.rs): the laws.
- [`laws/inputs.rs`](laws/inputs.rs): what each law quantifies over.
- [`laws/terms.rs`](laws/terms.rs): what the laws are stated in, such as which earlier event a finish needs.
- [`laws/attacker.rs`](laws/attacker.rs): what the attacker computes, and the actions of a run.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/rules.rs`](environment/rules.rs): the model of the four steps.
- [`environment/model.rs`](environment/model.rs): declares the files of `environment/model/`.
- [`environment/model/symbolic.rs`](environment/model/symbolic.rs): the terms that stand for values, which are the cryptographic assumptions.
- [`environment/model/instance.rs`](environment/model/instance.rs): the model's signatures, keys and hashes over those terms.
- [`environment/model/trace.rs`](environment/model/trace.rs): runs of the model against the attacker.
- [`environment/model/public.rs`](environment/model/public.rs): the signer, keys and random number generators that production's steps run with.
- [`environment/harness.rs`](environment/harness.rs): runs single steps for the laws.
- [`environment/extract.rs`](environment/extract.rs): the searches for the collisions that the laws report.
- [`fuzz.rs`](fuzz.rs): runs the laws, and compares production with the model, under the `sake_lawful` fuzz target.
- [`tests.rs`](tests.rs): runs the laws, the comparison and known attacks.
