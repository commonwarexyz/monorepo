# Style of the formal modules

## What a proof means

`#check_claims` fails unless every function of a `formal::claims` module has a theorem
`<claim>.holds` stating exactly that, for all arguments, the claim returns `ok true`, assuming
only that the functions of the trait implementations it is given return on every input (those of the
implementations it requires included, such as the `PartialEq` beneath a `Digest`), or, of a trait
named `Assumed*`, only that its provided methods return `true` and its constants have a value, and depending
on no axiom beyond `propext`, `Classical.choice` and `Quot.sound`. So the theorem also says that
the claim terminates on every input; a claim's kind ignores that.

The trusted base of every target is Charon, Aeneas and its Lean library, Lean, cargo lawful's
`LawfulCheck/{Check,Prelude}.lean`, the models of third-party crates, and the
assumptions of [`lawful.toml`](../lawful.toml). Everything else in Lean is checked proof.
Charon and Aeneas are the build of the [vicsn fork of Aeneas](https://github.com/vicsn/aeneas) that
`release` in `lawful.toml` names. They add to upstream Aeneas models of the std items that production
calls, and fix the translation of loops, closures, nested borrows, array indexing and the trait items
production uses.

## Layout of a formal module

Aeneas names every extracted function after its module path (`formal.environment.model.symbolic.commit`), so a
formal module's files are also how the proofs name what they prove. Every formal module follows
the same rules, which `cargo lawful lint layout` checks:

1. `formal.rs` sits beside the code under proof and declares the files of `formal/`.
2. The files of `formal/` are named for their role:

   | File | Holds | Review |
   | --- | --- | --- |
   | `claims.rs` (required) | The claims, and nothing else: each is `fn claim(env: &E, input: &inputs::Claim) -> bool`, or `fn claim(input: &inputs::Claim) -> bool` when it runs on no trait. | All of it. |
   | `claims/inputs.rs` | One struct per claim, named for it, holding everything the claim quantifies over except its environment. Fields are owned, and the struct derives `Arbitrary` under `cfg_attr(feature = "arbitrary", ...)`, so the fuzzer drives the claim through the same entry point. | All of it. |
   | `claims/terms.rs` | What the claims are stated in, such as what a collision is. | All of it. |
   | `claims/attacker.rs` | What the adversary controls: forged proofs and messages, what it derives, how it schedules. | All of it: it bounds what is quantified over. |
   | `environment.rs` | Declares `environment/`: what the claims run on. | |
   | `environment/model.rs` | What the claims run on or compare with that production does not compute: symbolic instances, honest structures, reference definitions. | All of it: these are the assumptions. |
   | `environment/harness.rs` | Plumbing that runs production's code for the claims, adding no assumption. | Little. |
   | Other files of `environment/` | A model of production's code (`rules.rs`, `proof.rs`), or runs of production's public API (`production.rs`, `codec.rs`). | A model that claims are stated over: all of it. |
   | `environment/extract.rs` | Searches that find what a claim reports, such as a collision, which the claim checks. | None. |
   | `fuzz.rs` | Glue that runs the claims under a fuzzer: an `Arbitrary` `Claim` enum with one variant per input, `check`, production's environments, and comparisons with production. | As tests. |
   | `tests.rs` | Tests that run the claims on production. | As tests. |

   The input structs live in `claims/inputs.rs`, not `claims.rs`, because `#check_claims` rejects any constant of the claims namespace that is
   not a claim. The environment is a separate argument, not a field of the input, because
   `#check_claims` grants its hypotheses only for the function fields of an argument
   and of the trait implementations it requires,
   and because a fuzzer runs a claim on a fixed production environment. The hash model that every
   target shares is `cryptography/src/formal/environment.rs`, reached as `crate::formal_hash`; a
   formal module with only an `environment`, such as that one, needs no `claims.rs`.

3. A file that outgrows itself becomes a directory of the same name beside it, whose files are
   named for what they hold: `environment/model.rs` declares `model/symbolic.rs` and
   `model/trace.rs`, never `model_trace.rs`.
4. Every file is declared by its parent as `#[path = "<parent>/<name>.rs"] mod <name>;`, so its
   name is its module's name.
5. Names are snake_case.
6. A formal module compiles with `cfg(lawful)`, which cargo lawful sets, and no feature: the
   `#[cfg]` of `mod formal;` (or of the `stability_scope!` around it) and of an import from a
   formal module, other than its fuzz glue, names `lawful`. Features such as `fuzz` also compile
   `Arbitrary` derives, which Aeneas cannot translate.
7. A formal module with claims has `#![cfg_attr(lawful, allow(dead_code))]`: cargo lawful compiles
   it for the claims alone, without the tests and the fuzzer that call the rest.
8. In `lawful.toml`, a comment that says "Assumption" states what a package's
   `-abstract-externals` and `--inline` assume. A `part` of a package extracts some of its claims apart
   from the others, with options of its own.

## Style

These rules apply to every target, so that a reader who has audited one can audit the next. A
rule that a tool checks says so; the rest are for review.

### Claims

1. A claim states a property of production, and runs production's function, never a copy of it.
   `model.rs` holds only what production does not compute (an honest structure, a symbolic
   instance, an attacker). Where a claim runs a model of production's code instead, its doc comment
   says so. Another claim proves that production does what the model does, or the doc comment says
   `TESTED ONLY`.
2. A claim holds for every implementation of its traits whose functions return on every input, which
   is all that `#check_claims` assumes. If production's implementation panics outside its documented
   domain, the claim is instead stated over a trait `Assumed*` of `environment/model`, whose provided
   methods say on which inputs its functions return, and other claims prove those methods of
   production's implementations (`AssumedFamily` of the Merkle proofs). Where an assumption such as "the hash has no collisions" would be
   needed, the claim returns `true` on a counterexample that `claims::terms` checks (two terms
   that collide), instead of assuming it away.
3. A claim with a hypothesis checks it first and returns `true` when it fails:
   `if !hypothesis { return true; }`, then the conclusion. Each check is a named function of
   `terms` or `harness`, so the claim reads as its English statement.
4. A property about what production does not do on a path ("draws its secret only after the
   signature verifies") is stated by running production with an argument that panics when it is
   used (`Unavailable` in SAKE). Aeneas extracts a panic as failure, so the claim returns
   `true` only if that path never reaches it.
5. A claim function contains no loop: Aeneas extracts a loop as a function of its own, which
   `#check_claims` would count as a claim. Loops go in `terms` or `harness`.
6. Types the claims extract derive `Debug`, `PartialEq` or `Eq` only through
   `#[cfg_attr(test, derive(...))]`, so their extraction does not pull in the formatting
   machinery.
7. A claim's name is snake_case and says what it guarantees (`listen_draws_after_verifying`,
   `decode_rejects_duplicates`), not a number or a technique.
8. Every claim runs on production in a test (`formal/tests.rs`) or a fuzz target
   (`formal/fuzz.rs`), so a claim that is false on production fails a test before it fails a proof.
9. Every claim calls a public library function of production, so that it is about code that
   production's users run. A claim's *production frontier* is what the claim and its plumbing
   reach first outside the formal modules: the walk starts at the claim, goes through every
   function of `formal.rs` and `formal/` except the assumptions, so through the statement
   (`claims.rs`, `claims/`: claims, terms, inputs) and the plumbing (`environment/harness`,
   `environment/extract` and any other formal file), and stops at the first function defined
   anywhere else. It neither enters nor counts a function of the assumptions, the attacker
   (`claims/attacker.rs`, `claims/attacker/`) and the model (`environment/model` and the
   shared hash model `formal/environment.rs`), the same roles as in the doc comments' last line
   (below): a public function that only the model calls is part of what the model assumes, not
   of what the claim runs on production. Passing a trait implementation to a function does not
   call its methods. A
   *public library function* is a function, method or trait method that
   the users of its crate can call: one that the crate's rustdoc JSON (the pinned nightly, default
   features) documents, so reachable through public paths from the crate root, re-exports
   included and `#[doc(hidden)]` items excluded. A method of a trait implementation also counts
   when rustdoc documents its type and its trait (or the trait is of another crate), because
   rustdoc leaves out the implementations of a type that only a public type alias names.
   `Drop::drop` never counts. A claim that neither calls one nor runs a model proved to match one
   explains why in its generated doc comment. The reason lives in `coverage.exceptions` of
   [`lawful.toml`](../lawful.toml).
   `cargo lawful coverage` (also run by `just check-public-entrypoints`) prints how each claim is
   linked to production, and fails on an unlisted claim without such a link, and on a listed claim that has one, no longer exists, or
   whose doc comment gives another reason.

### Doc comments of claims

A claim's doc comment has the form

```text
/// **Title.** (Kind.) Statement, in terms of the arguments, with every exception named. Why the
/// statement matters and why it is not trivial.
/// Link to production: ...
/// Depends P% on formal code (statement S%, assumptions A%, plumbing H%) of N lines.
```

- The title is a short sentence in the present tense stating the property. Properties are not
  numbered, here or in a README: a number goes stale as soon as a claim is merged or removed. A
  claim is referred to by its name.
- The kind is `Safety`, `Liveness`, `Safety and liveness` or `Refinement`, judged by what the claim says
  about production, not by the fact that Lean proves it returns `true`. A claim that rules out
  a wrong value, acceptance, rejection or disagreement is safety; naming which error a call
  returns is still safety. A claim that also promises that production succeeds (decode returns
  `Ok`, an honest run completes) is safety and liveness. A run that shows a state is reachable
  is liveness (a reachability witness). A claim that production's function and the model's give the
  same result on every input is a refinement.
- The statement names the arguments in backticks and gives every way out the claim allows
  ("unless the listener's identity key leaked earlier", "or the two shards collide"). A
  reader must be able to tell from it alone when the claim says nothing.
- The last sentences say why the claim is worth proving: which attack, misuse or wrong result it
  rules out, or which caller or other claim relies on it; and why it does not hold for a trivial
  reason (its hypothesis is satisfiable by an honest run, a weaker implementation would break it,
  or it pins down a value rather than its type). A claim that cannot say this is merged into its
  neighbour or removed.
- The last line says how much of what the claim runs an auditor must read rather than Lean
  proves about production: of the source lines of the claim and of every extracted function it
  reaches, the share in formal modules (`formal.rs` and `formal/`), against production elsewhere
  in the repository. It splits that share by the role of each file in the layout above:
  the statement (`claims.rs` and the rest of `claims/`), the assumptions
  (`claims/attacker.rs`, `environment/model` and the shared hash model) and plumbing
  (`environment/harness`, `environment/extract` and any other file of the module, including a model
  such as `environment/rules.rs`), each a share of all `N` lines. Lines of
  Rust's core library count as neither, and the trait implementations a claim is given are not
  reached. `cargo lawful coverage --write` writes this line and `--check` fails if
  it is stale. A claim about a model depends 100% on formal code, whether or not the model is linked to
  production: the line before says that.
- The line before it says how the claim is linked to the public library functions of production.
  `cargo lawful coverage` writes and checks it too. It has these parts, each only if it applies:

  | Part | Meaning |
  | --- | --- |
  | `calls F` | The claim runs production's `F`. |
  | `F proved (C)` | The claim runs a model of `F`, and the refinement claim `C` proves that production's `F` does what the model does. The claim holds for production as far as the instances it runs the model on stand for production's. |
  | `F TESTED ONLY` | The claim runs a model of `F` that no claim links to production: only tests or fuzzing compare the two. What the claim says about `F` is not proved of production. |
  | `M MODEL ONLY` | The claim runs the model function `M`, which stands for no public function. |
  | `no proved link (...)` | The claim has neither of the first two parts, for the reason in `coverage.exceptions`. |

  The proved links come from `coverage.refinements` of [`lawful.toml`](../lawful.toml), and coverage checks each
  against the extraction. The other two come from `coverage.models`, which also names
  the helpers in the files of the models. Coverage fails if a claim runs a function of such a file that
  is in neither list. It can not see whether a test compares a model with production, nor that a file
  which neither list names holds a model: a reviewer has to check both.

### Lean

1. Every Lean file other than `Gen/` opens with a `/-! # Title` docstring that says what it
   proves ("Proves `claim` of `path/to/claims.rs`.") or what it states about which
   production function, and ends with "Checked; nothing here is trusted." A trusted file says
   that it is trusted and why it must be.
2. Each claim `c` has one theorem `c_true`, stating that `c` returns `ok true`, in the
   proof file named for its property; `Holds.lean` derives `c.holds` from it and nothing else.
3. `Gen/` is never edited by hand or committed: cargo lawful writes it to the Cargo target
   directory on every check.
4. No `sorry`, no `axiom`, and no dependence on axioms beyond `propext`, `Classical.choice`
   and `Quot.sound` (cargo lawful and `#check_claims` check this).
5. Prove what each production step returns as an equation or spec, then assemble the claim from
   those, rather than unfolding a whole run in one proof.
6. Helper lemma names cannot collide once the root module imports every file of a package: give a file's specs
   their own namespace or a name specific to the file.
7. `set_option` stays at the top of the file that needs it, never in a shared file.

### READMEs

A target's README says in one sentence what is proved, and in one sentence what each file of the
formal module is for. What a claim guarantees, assumes and leaves out is in its doc comment.

### Prose

These apply to READMEs, doc comments and Lean docstrings alike.

- State what is true now, in the present tense. Do not narrate history ("previously", "now
  also") or hedge ("should", "we believe").
- Write for an auditor who knows the production code and not the proofs. Say *production* for
  the code that ships, *claim* for a Rust function that returns `true`, *model* for what the
  claims assume, *harness* for plumbing, and *trusted* only for the trusted base above.
- Every sentence that says something is guaranteed names the claim or theorem that guarantees it.
- Name code in backticks and link files relatively. Use plain ASCII in Rust comments and in
  Markdown outside code; Lean code may use Unicode.
- Prefer short words and short sentences; one idea per sentence.
