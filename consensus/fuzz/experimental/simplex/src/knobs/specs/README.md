# Knob randomization for Simplex fuzzing: spec index

This is the spec of the module `knobs` (`consensus/fuzz/experimental/simplex/src/knobs/`). Start here. Open the next file, and read on, only when you need to know more: about knobs in fuzzing, knobs in testing, or FoundationDB's knob implementation.

| File | Question | Open it when |
|---|---|---|
| [INTENTS.md](INTENTS.md) | What is a knob, what is the idea, and why do we need it? | you are new to the feature |
| [REQUIREMENTS.md](REQUIREMENTS.md) | What must be true? | you need a rule of the contract, or you judge a result |
| [features/failure-report.md](features/failure-report.md) | What does a failed run tell? | you read or change the report of a failed run |
| [features/triage-rerun.md](features/triage-rerun.md) | How does a failed input run again with every default? | you triage a failed input |
| [design/README.md](design/README.md) | How is it built: the method, the files, the choices? | you build or review the feature |
| [design/interface.md](design/interface.md) | What may a test set, call and read? | you write or review a test of the feature |
| [design/knobs.md](design/knobs.md) | Which values, policies and modes are knobs, and what is the rule for each alternative? | you write the knob table, or you change an alternative |
| [design/planted-bugs.md](design/planted-bugs.md) | How do we show that the new target pays off? | the build is accepted |
