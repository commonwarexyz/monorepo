# What a test may set, call and read

A test builds an input from bytes or from its parts, runs it with the planted faults it wants, and reads a record of what the run did. Every name here is a public item of the module `knobs`. A test of the feature uses nothing else of the new code.

## Set

**An input** comes from bytes (`decode`, or the typed entry of the fuzzer) or from its parts: a plan and a scenario. The schedule of the run is a field of the scenario. Only `KnobPlan::of` and `with_default_plan` can give a plan with every default.

**A planted fault** is a value of `Plant`. Each is one error on the fuzz side; none changes the code under test. `i` is the index of an honest engine. With no planted fault, a run does what the run of the target does.

| `Plant` | The planted fault |
|---|---|
| `ExtraValue` | every honest engine is built with one value that is not a knob and that differs from the old target's: a replay buffer of twice the size |
| `EngineDefaults(i)` | honest engine `i` is built with every default; the plan and the checks stay |
| `EngineLookahead(i)` | honest engine `i` is built with one more view ahead than the scenario gives |
| `DefaultRetention` | the safety check on kept views uses the default view retention, whatever the plan holds: a weaker check |
| `DefaultOrder` | the safety checks that need the leader of a view get the elector with the default leader order, whatever the plan holds |
| `Isolate` | every link of the network is removed before the engines start, so no block is finalized |
| `ProgressCheck` | when the run ends, the run fails with `no progress` when an honest engine finalized no block |
| `EditRecords(f)` | `f` runs when the run has ended, before the first safety check. It gets the recorder of each honest engine and the signing keys of the honest engines, and may add votes and certificates |
| `EditStates(f)` | `f` runs before the safety checks that compare the honest engines. It gets the state of each honest engine as those checks read it, and may change it |
| `FarVote(i)` | in the vote history that the state-bounds checks read, engine `i` has one more peer vote, far beyond the views that it may admit |
| `DuplicateVotes(i)` | in that vote history, engine `i` has every peer vote a second time |

`EditRecords` and `EditStates` name no safety check: a test decides its planted fault. The certificate probe of the old target (`invariants::install_certificate_probe`) stays usable.

## Call

| Call | What it does |
|---|---|
| `decode(data) -> FuzzInput` | the way from bytes to an input: pure, and never a plan with every default |
| `FuzzInput::arbitrary(u)` | the typed entry of the fuzzer: it reads the bytes of `u` whole and returns `decode` of them, never an error |
| `KnobPlan::of(alternatives) -> KnobPlan` | the plan that holds the alternative of the given knobs and the default of every other |
| `baseline_scenario(schedule)` | the scenario of an input of at most one byte, with the given schedule. A test may change any field of it |
| `FuzzInput::with_default_plan(self) -> FuzzInput` | what the triage switch does: it replaces the plan only |
| `start_only(input) -> Observation` | it builds and starts every honest engine, then stops: no run time and no checks |
| `run_planted(input, plants) -> Observation` | the whole run with the given planted faults, and with the transcript. It writes nothing |
| `run_reported(input, plants, out) -> Observation` | `run_planted`, with the report written to `out` |
| `fuzz(input)` | the entry of the target: it applies the triage switch, then makes the run with no planted fault and no transcript, and writes the report to the standard output |
| `describe(&input) -> String` | the text of the report |
| `last_observation() -> Option<Observation>` | the record of the last run on this thread, filled up to the point that the run reached, also after a panic. In a fuzzing build (`cfg(fuzzing)`), none after a run of `fuzz` that returned |
| `Transcript::of(entries) -> Transcript` | the transcript of a list of entries: pure |
| `old_target_run(input, values) -> String` | the run of the old target for one of its inputs, with the given engine values. It returns the auditor state. The old target is this call with every default |

The calls that build engines take the protocol as a type parameter, as the entry of the old target does. The target passes `SimplexCertificateMock`.

The triage switch of the built target is the environment variable `CONSENSUS_FUZZ_KNOBS_DEFAULTS` with the value `1`. Any other value, or no variable, changes nothing.

`run_planted` with no planted fault differs from the run of `fuzz` in one thing: it records the transcript. The record and the transcript change no draw, no timer and no check.

## Read

**The knobs.** `Knob::ALL` lists the knobs in the order of the knob table. Each has a name, its default and its alternative. A plan is a `KnobPlan`: for each knob, whether the plan holds its alternative, and its value. `plan.values.engine()` gives the values that an engine gets from the plan.

**The record** of a run is an `Observation`:

| Field | Content |
|---|---|
| `engines` | for each honest engine built, in build order: its index and the values that it got, read back from what was handed to the engine, not from the plan. They hold the knobs and every other number or choice that an engine gets. For the elector they hold the leader of each of the first terms, one term for each participant, as the elector that the engine got elects them. `a.diff(&b)` lists the names that differ |
| `ended_at` | the simulated time between the start of the engines and the start of the checks; none when the run did not reach the checks |
| `finalized`, `nullified` | for each honest engine: the number of views with a finalized block, and with a nullification, when the checks start |
| `retention` | for each honest engine: the view retention that the check on kept views used, and the limit that it computed |
| `leaders` | the leader of each of the first terms, one term for each participant, as the elector of the safety checks elects them; none when the run did not reach the checks |
| `checks_returned` | the names of the check calls that returned, in order. A test sees from it in which call a run failed |
| `auditor` | the auditor state of the runtime when the checks start; none when the run did not reach them |
| `transcript` | the messages of the run (below); none when the run recorded none |

**The transcript** is the number of its entries and one digest over them. It has one entry for each message that an honest engine sends or receives, in the order in which the runtime makes the calls. An entry holds the direction, the index of the honest engine, the channel (vote, certificate or resolver), the peers (the recipients of a sent message, the sender of a received one) and the payload, byte for byte. The wrapper that records it passes each call on unchanged: it draws no random value, sets no timer, starts no task and keeps no message.

**The report** is four lines, each ended by a newline:

1. `knobs input: tape=` and the schedule in lowercase hex.
2. `changed:` and, after a space, the names of the knobs that hold their alternative, in table order, or `none`.
3. `knobs:` and, for each knob in table order, a space and `<name>=<value>`.
4. `scenario:` and, for each field of the scenario, a space and `<field>=<value>`.

A failed run writes the report before the failure ends the process. A triage re-run writes it when it starts.
