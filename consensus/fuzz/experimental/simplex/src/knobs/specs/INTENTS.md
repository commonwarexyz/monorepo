# Knob randomization for Simplex fuzzing

Commonware's Simplex engine reads many settings when it starts: timeouts, retry delays, how much old state it keeps, and policies and modes, such as whether it skips a silent leader. Our fuzzers run almost every cluster with the default values, so they test only one configuration of the engine.

This feature adapts FoundationDB's knob randomization ([`ServerKnobs.cpp`](https://github.com/apple/foundationdb/blob/9ba2e18bc7bb21ebd025f73c547a65ee2bc3d0c4/fdbserver/core/ServerKnobs.cpp)) to the Simplex fuzzers. Each run gets its own legal set of values, the same on every honest engine. It is for fuzzing only: one new fuzz target, `exp_simplex_cert_mock_knobs`, randomizes knobs. The other fuzz targets and the existing tests keep the defaults.

## Concepts

- A **knob** (setting) is a value that an engine reads when it starts and that changes how it behaves: a timer, a limit, a policy or a mode.
- The **default** is the value of a knob in the existing fuzz targets.
- An **alternative** is one other legal value of a knob, written by hand next to its default.
- A **plan** is a short list for one run: for each knob, it says "default" or "alternative". It is fixed when the run starts. See the example below.
- **What the fuzzer chooses for the knobs:** only the plan. (The input also decides the scenario, as in the old target: the network, the faulty engines and the timing.) For each knob, the fuzz input says yes or no: use the hand-written alternative, or keep the default. The values themselves are fixed and written by hand. The fuzzer never makes up a value: it does not search all timeouts, and it never sets a leader timeout of a million seconds.
- A **campaign run** is a run of the fuzzer on its own inputs, not a test and not a triage re-run.
- **Deterministic simulation:** our fuzzers run all nodes on a simulated network and clock, so the same input gives the same run. The fuzz target this feature starts from uses the deterministic runtime.
- An **honest engine** is an engine that follows the protocol.
- A **safety check** is a check that no honest engine breaks a rule of the protocol, whatever the timing; for example, two honest engines never finalize different blocks at one height.
- A **planted fault** is an error planted on purpose, to show that a check or a test catches it. It is not a Byzantine fault of the protocol.
- A **setting-dependent bug** is a bug that shows only when a knob has a value other than its default.

## An example

Take three knobs. Each has exactly two values, written by hand:

| Knob | Default | Alternative |
|---|---|---|
| skip policy | on: an engine skips a leader that stays silent | off |
| leader timeout | 1 s | about 20 ms: about the time a proposal needs to reach a follower |
| certification gap | 1 s | 1 ms |

The certification timeout is not a knob of its own: it is the leader timeout plus the certification gap, so it always stays above the leader timeout, as the engine requires.

For one run, the fuzz input gives this plan:

| Knob | The plan says | Value in this run |
|---|---|---|
| skip policy | default | on |
| leader timeout | alternative | about 20 ms |
| certification gap | default | 1 s, so the certification timeout is about 1.02 s |

Every honest engine of this run uses these values. With a leader timeout of about 20 ms, the timer fires at about the time the proposal arrives, so some engines may give up on the view while others vote for its block: a race that the 1 s default never shows. The next run may get another plan, for example only the skip policy set to "off".

## The idea from FoundationDB

FoundationDB declares each knob with its default. Many knobs also have a hand-written alternative: a shorter timer, a smaller limit, or a switched mode. In simulation, a random decision gives a few knobs their alternative. All knob values are drawn once, when a run starts, and every simulated node uses them. With the same build, test file and fault settings, the run's seed repeats these choices. Sources: [`ServerKnobs.cpp`](https://github.com/apple/foundationdb/blob/9ba2e18bc7bb21ebd025f73c547a65ee2bc3d0c4/fdbserver/core/ServerKnobs.cpp) (the knobs and their alternatives), [`Buggify.h`](https://github.com/apple/foundationdb/blob/9ba2e18bc7bb21ebd025f73c547a65ee2bc3d0c4/flow/include/flow/Buggify.h) (the random decision), [`fdbserver.cpp`](https://github.com/apple/foundationdb/blob/9ba2e18bc7bb21ebd025f73c547a65ee2bc3d0c4/fdbserver/fdbserver.cpp) (`main`: the draw when a run starts).

## Why

A bug that appears only with another timeout, retry, retention value or mode stays hidden while every run uses the defaults. One fuzz target for each setting would not scale. With knob randomization, one target explores many settings.

## Contract and development

`REQUIREMENTS.md` defines the accepted, observable contract beneath this intent. Executable tests in the fuzz crate give concrete interpretations of that contract, and the implementation delivers it. Differences between these layers require an explicit decision rather than silently changing one to match another.
