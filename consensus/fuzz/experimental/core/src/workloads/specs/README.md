# Workloads with built-in checks for marshal fuzzing: spec index

This is the spec of the module `workloads` (`consensus/fuzz/experimental/core/src/workloads/`). Start here. Open the next file, and read on, only when you need to know more: about workloads in fuzzing, the ring and its checks, or FoundationDB's Cycle workload.

| File | Question | Open it when |
|---|---|---|
| [INTENTS.md](INTENTS.md) | What is a workload, what is the idea, and why do we need it? | you are new to the feature |
| [REQUIREMENTS.md](REQUIREMENTS.md) | What must be true? | you need a rule of the contract, or you judge a result |
| [features/block-dissemination-target.md](features/block-dissemination-target.md) | What does the first workload target run? | you build, run or judge the first target |
| [features/late-delivery-runs.md](features/late-delivery-runs.md) | Why is one fault off in the baseline of the first target? | you read the empty input, or you want to turn a fault off |
| [features/liveness.md](features/liveness.md) | Which runs check progress? | a run fails or passes for lack of progress |
| [features/failure-text.md](features/failure-text.md) | What does a failed run tell? | you read or change the text of a failure |
| [features/twins-target.md](features/twins-target.md) | What does the workload on the standard Twins target run? | the first target is built |
| [features/coding-twins-target.md](features/coding-twins-target.md) | What does the workload on the coding Twins target run? | the first target is built |
| [features/floor-start.md](features/floor-start.md) | How does a node that starts above genesis get its ring? | you build or judge the standard Twins target |
| [features/deferred-disrupter-target.md](features/deferred-disrupter-target.md) | What does the workload on the Deferred disrupter target run? | the first target is built |
| [features/inline-disrupter-target.md](features/inline-disrupter-target.md) | What does the workload on the Inline disrupter target run? | the first target is built |
| [features/fault-composition.md](features/fault-composition.md) | How do the workload targets run under clogs, slow links and a crash, and how does a restarted node keep its ring? | you build, run or judge a fault-composed target |
| [design/README.md](design/README.md) | How is it built: the method, the files, the choices? | you build or review the feature |
| [design/interface.md](design/interface.md) | What does the workload use of commonware, and what does it provide and print? | you build the workload, or write or review a test of it |
| [design/false-alarm.md](design/false-alarm.md) | What do we do when a check fails on correct code? | a workload check fails and no bug is behind it |
