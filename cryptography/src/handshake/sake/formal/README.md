# SAKE handshake, proved in Lean

Claims about a model of the handshake against a Dolev-Yao attacker, and claims that production's
public steps match that model; see the [guide](../../../../../formal/README.md).

- [`claims.rs`](claims.rs): the claims.
- [`claims/inputs.rs`](claims/inputs.rs): what each claim quantifies over.
- [`claims/terms.rs`](claims/terms.rs): what the claims are stated in, such as which earlier event a finish needs.
- [`claims/attacker.rs`](claims/attacker.rs): what the attacker computes, and the actions of a run.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/rules.rs`](environment/rules.rs): the model of the four steps.
- [`environment/model.rs`](environment/model.rs): declares the files of `environment/model/`.
- [`environment/model/symbolic.rs`](environment/model/symbolic.rs): the terms that stand for values, which are the cryptographic assumptions.
- [`environment/model/instance.rs`](environment/model/instance.rs): the model's signatures, keys and hashes over those terms.
- [`environment/model/trace.rs`](environment/model/trace.rs): runs of the model against the attacker.
- [`environment/model/public.rs`](environment/model/public.rs): the signer, keys and random number generators that production's steps run with.
- [`environment/harness.rs`](environment/harness.rs): runs single steps for the claims.
- [`environment/extract.rs`](environment/extract.rs): the searches for the collisions that the claims report.
- [`fuzz.rs`](fuzz.rs): runs the claims, and compares production with the model, under the `sake_formal` fuzz target.
- [`tests.rs`](tests.rs): runs the claims, the comparison and known attacks.
