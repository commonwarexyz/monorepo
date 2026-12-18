# Workloads with built-in checks for marshal fuzzing: design

This is how the feature meets the contract of [../REQUIREMENTS.md](../REQUIREMENTS.md). One input gives the run of the basic target, a ring size, and the operations of the Byzantine blocks. The workload target runs the basic target's run with an application that puts one ring operation into each block and refuses a block that is not valid. A ledger for each honest node checks the ring at the deliveries and at the end.

## The method

1. **Split the input.** Take the fuzzer's bytes whole. Decode the input of the basic target from them, as the basic target does. Take the ring size and the choices for the Byzantine blocks from a stream of their own, which no other part of the run reads. (R1, R11, R18)
2. **Set up.** Give every honest node a ledger that holds the first ring for the size of the run. Nothing runs and nothing is sent. (R9)
3. **Propose.** An honest proposer takes the ring state of the parent block, draws the start key, reads the next three keys, and writes the operation that rotates them, as in the example of [../INTENTS.md](../INTENTS.md). The operation goes into the block. (R2, R3, R4)
4. **Forge.** A Byzantine block gets an operation that is valid or forged. In the first target the input says which; in a late-delivery run it is always valid. (R10, R12)
5. **Verify.** An honest node accepts a block when the application of the basic target accepts it and the block is valid. In Deferred and coding runs the existing certification check then sees verdict reuse: two honest nodes that certify one block with two verdicts fail the run. An Inline run gives its verdict at verify: choice 39. (R5, R14)
6. **Deliver.** When a block is delivered to a node for the first time, the ledger of the node makes the comparison, applies the operation, and makes the ring check. A block that is delivered again must be the block that the ledger holds at that height, and applies nothing. (R6, R7, R20)
7. **End.** Make the ring check on every honest ledger. Then run the end checks of the basic target, with its liveness check unless a Byzantine block without a header fault carried a forged operation. (R8, R15)
8. **Report.** A check that fails ends the run with the failure text. The log switch prints the start line. (R21, R22)

Around the method: the ring behaves the same in every workload target (R11). No existing fuzz target and no existing test gets new behaviour (R16); the test `r16_basic_targets_unchanged_and_emit_no_workload_activity` (`tests/workloads_acceptance.rs`) checks that the existing targets do no workload activity.

The late-delivery runs and the empty input have their own rule (R12, R13). A node that starts from a floor gets a trusted copy of the ring before it starts (R19). A check that fails on correct code has its procedure (R23).

```text
bytes --> typed input
input --+-- basic input -------> the run of the basic target ---+
        +-- ring stream -------> ring size, Byzantine choices --+--> run
run:  propose (one operation) --> verify (valid?) --> certify --> deliver
deliver --> ledger of the node: comparison, apply, ring check
end   --> ring check on every ledger --> end checks of the basic target
                                         pass, or failure text and fail
```

## The files

The paths are under `consensus/fuzz/experimental/`. The first target is `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring`; its basic target is `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination`.

| File | Role |
|---|---|
| `core/src/workloads/mod.rs` | the module `workloads` of the consensus fuzz core. It names the files of the module and what they export, and holds no logic. This spec is in `core/src/workloads/specs/`, next to the code |
| `core/src/workloads/ring.rs` | the ring: the first ring, an operation and its word, the start-key draw, the comparison, the apply, the ring check, and the operations of a Byzantine block |
| `core/src/workloads/ledger.rs` | the ledger of one honest node: the rule at a delivery, and the end check |
| `core/src/workloads/report.rs` | the failure text and the start line |
| `marshal/src/marshal/end_to_end/ring.rs` | the marshal side of the workload targets: the input, the application that proposes and verifies, the hook at delivery, the operations of the Byzantine blocks, and the entry of each target |
| `marshal/fuzz_targets/exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring.rs` | the first target: one typed entry that passes the input to the run, and no other logic. The manifest of the marshal fuzz package has one entry for it |

Each other workload target of R17 adds its target file and its manifest entry in the same way.

The module `workloads` is pure: no runtime, no input or output, and no type of consensus, of the network or of the runtime. `core/src/lib.rs` exports it, and `COMPONENTS.md` gets an entry for it and names the workload targets.

Shared code of a basic target changes in three ways only: a new function, a new parameter that every old caller fills with the old value, or wider visibility. Three places need it: the dissemination actor (`end_to_end/block_disrupter.rs`) takes the operations of its blocks; the certify observer (`end_to_end/twins/observer.rs`, `ObservedMarshal`) records which blocks a node verified in each round, and exempts a block that is not valid for the ring, found by its digest, from the check that choice 20 names; and the run of the basic target (`end_to_end/runner.rs`, `run_standard_disrupter`) takes the workload.

Each other workload target needs the same in the run of its own basic target. The two Twins runs also take a new parameter, the kind of the second instance of the Byzantine identity: every old caller passes the basic target's own, and the two Twins workload targets pass a second engine (R25, choice 41). The coding run also needs a new function for the storage of that engine (choice 43). The five targets, their marshal mode, and the run that takes the workload:

| Workload target | Basic target | Marshal mode | Run that takes the workload |
|---|---|---|---|
| `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring` | `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination` | Deferred | `end_to_end/runner.rs`, `run_standard_disrupter` |
| `exp_marshal_e2e_standard_app_cert_mock_twins_ring` | `exp_marshal_e2e_standard_app_cert_mock_twins` | Deferred or Inline, by the mode field of the input | `end_to_end/twins/mod.rs`, `run_standard_twins` |
| `exp_marshal_e2e_coding_app_cert_mock_twins_ring` | `exp_marshal_e2e_coding_app_cert_mock_twins` | coding | `end_to_end/twins/coding.rs`, `run_coding_twins` |
| `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring` | `exp_marshal_e2e_standard_deferred_cert_mock_disrupter` | Deferred | `end_to_end/runner.rs`, `run_standard_disrupter` |
| `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring` | `exp_marshal_e2e_standard_inline_cert_mock_disrupter`, added first | Inline | `end_to_end/runner.rs`, `run_standard_disrupter`, with the marshal mode as a parameter, added first |

An Inline run differs from the others in one point of the method; choice 39 says how.

Two changes of the harness come before the workload targets, and are not part of this feature: the basic target `exp_marshal_e2e_standard_inline_cert_mock_disrupter` (R17), and a field of the Twins input (`end_to_end/input.rs`, `MarshalTwinsInput`) that names the marshal mode of a run: standard Deferred, standard Inline or coding. Without that field, the standard Twins target takes the mode from a bit of the last input byte (`end_to_end/twins/mod.rs`, `select_general_stack`). The workload targets build on both changes.

## What follows FoundationDB

The workload follows FoundationDB's own method where a fuzz target allows it. The files are in FoundationDB at the commit that [../INTENTS.md](../INTENTS.md) links.

| FoundationDB | Here | Where the ring differs |
|---|---|---|
| A Cycle client draws one start node and reads the rest; an operation that did not go through is built again from new reads (`fdbserver/workloads/Cycle.cpp`, `cycleClient`) | R4, choice 3 | no difference |
| The ring is checked at the end of a test (`Cycle.cpp`, `cycleCheck`) | R6, R8 | also at the deliveries: choice 4 |
| A workload has a setup, a run and a check phase (`fdbserver/tester/include/fdbserver/tester/workloads.h`, `TestWorkload`) | R9, choice 5 | a test file of FoundationDB can skip a phase; a workload target cannot |
| A workload does not know the faults that run with it (`fdbserver/tester/WorkloadUtils.cpp`, `CompoundWorkload`) | R11 | a test file or a workload of FoundationDB can turn faults off; here only a clause of the contract does |
| A ring check that fails names its reason and prints the ring (`Cycle.cpp`, `cycleCheckData`) | R21 | the ring size, the Byzantine blocks and the start line are added |
| Cycle has no check of its rate: it was removed | R14 | no difference |
| A false alarm is fixed around the ring check, not in it | R23, choice 7 | no difference |
| Planted bugs are kept in the code, with tests that look for them (`fdbserver/resolver/ConflictSet.cpp`; `fdbserver/workloads/ResolverBug.cpp`) | R3 | no planted fault in the code under test, and none kept in the repository |
| The ring runs through restarts | out of scope | a later step |

## Choices made

Choices 1 to 7 were decided with the contract and are not open. The requirements leave the other points open. Each line is the choice and its reason.

1. **A ring operation rides in the timestamp of the block** (R3). The block of the fuzz application (`consensus/src/simplex/marshal/mocks/block.rs`, `Block`) has this field, its digest covers it, and nothing reads it as a time. So no code under test changes.
2. **The shared code is a module of the consensus fuzz core, and glue copies it** (R11). The glue fuzz crate does not depend on the consensus fuzz crates (`glue/fuzz/src/stateful/SPEC.md`: "MUST NOT depend on `commonware-consensus-fuzz-*`"). A pure module can be copied.
3. **An honest proposer draws only the start key** (R4). It reads the next keys from the ring state of the parent block, and builds every operation new from that state. It never sends an old operation again.
4. **The ring is checked at the deliveries, and once more at the end** (R6, R8). FoundationDB checks its ring only at the end, because its operations read the live database. In a block log an operation is fixed when it is proposed, so a check at the end alone is weak.
5. **A run has the three phases of a workload, in one run** (R9). Setup is step 2 of the method: the first ring is a fixed value for the size of the run. Run is steps 3 to 5: one operation in each block. Check is steps 6 and 7. A target does not skip setup, and does not run the check alone.
6. **The ring state of a node that starts from a floor is a copy from an honest node that started at genesis, trusted as it is** (R19). Every operation in the copy passed the comparison and the ring check at the deliveries of the source (R6), so the copy is not checked again. A real node trusts in the same way the state of a finalized checkpoint that it takes from a source.
7. **A false alarm is fixed in the workload, or by a fault rule** (R11, R23). The comparison and the ring check are never made weaker. [false-alarm.md](false-alarm.md) has the procedure.
8. **The first ring is the plain ring: each key holds the next key, and the last key holds key 0** (R9). It is the ring that the setup of FoundationDB's Cycle writes.
9. **The start key is a 64-bit draw word modulo the ring size** (R4). It is FoundationDB's rule for the same draw (`DeterministicRandom.cpp`, `randomInt`: "gen64() % range"). The draw word is one-to-one in eight bytes of the input, mixed with the node and the round.
10. **"Practically the same chance" is counted over the values of those eight bytes** (R4). They are the 2^64 inputs of the draw. The numbers for two keys differ by one when the ring size does not divide 2^64, and by none when the size is 4, 8, 16 or 32. A draw from a fixed number of bytes cannot be more even.
11. **The draw and the ring stream read the input, not the random stream of the runtime** (R11, R18). The schedule of a run is then the same with any ring size and any Byzantine operations.
12. **Each of the two streams is a `FuzzRng` of its own over input bytes, with a constant of its own mixed into every word** (R18). `mix64` of `utils/src/rng.rs` does the mixing. A constant in front of the bytes would not do: the first words of a `FuzzRng` would then be the same for every input.
13. **The ring size is a word of the ring stream** (R1). Every size from 4 to 32 occurs, and the size changes with the first bytes of the input.
14. **A word has a mark, and an honest word has the mark zero** (R4, R10). The mark lets two Byzantine blocks of one round carry the same four keys and still be two blocks. Every block that a Byzantine proposer builds in one round gets a mark of its own; the two instances of a Twins target never share a mark. An honest proposer draws only the start key, so it has no mark to choose.
15. **"It never sends an old operation again" means that a node keeps no operation between two proposals** (R4). An operation that is built new from the parent state is valid on it; a kept one can be stale. Two proposals can still hold the same four keys, when the parent state and the start key are the same.
16. **An honest proposer proposes nothing on a parent that is not valid** (R23). A node certifies its own proposal without a verify (`consensus/src/simplex/marshal/application/gates.rs`, `Gates::stage`). A proposal on such a parent would be accepted by its proposer and refused by every other honest node, and the certification check would fail on correct code.
17. **The verdict is the verdict of the basic target's application and the validity of the block** (R5, R11). The workload target is the basic target plus the workload, so the application faults of the basic target stay. In the two Twins targets only the second instance of the Byzantine identity is replaced (R25). The cost: in a run in which that application refuses both blocks of a round, the two blocks cannot differ in their verdicts.
18. **The verdict depends only on the block, its ancestors and the round** (R23). It does not depend on what the node delivered, proposed or stored before. Every honest node then gives one block the same verdict, which the certification check (`end_to_end/invariants.rs`, `CertificationAgreementInvariant`) needs.
19. **A parent state that the node does not have yet never gives "refuse"** (R5, R23). Verify reads the ancestors and waits, as `Application::verify` asks (`consensus/src/lib.rs`: "Return `false` only when the block is permanently invalid").
20. **A block that is refused for its operation counts as a block that the application refuses** (R23), where an existing check exempts such a block (`end_to_end/invariants.rs`, `HeaderMismatchInvariant`).
21. **The ledger compares with its own ring state, not with a state that it computes from the parent that the block names** (R6, R7). When marshal delivers in order, the two are the same state. A skipped block, a block applied twice and a stale read then fail at the delivery where they happen. Marshal promises the order and can deliver a block again (`consensus/src/simplex/marshal/mod.rs`, "Delivery").
22. **The typed input reads the fuzzer's bytes whole and decodes the input of the basic target from them unchanged** (R11, R18). It follows `FuzzInput` of `end_to_end/poison_tape.rs`. The workload target then runs the faults of the basic target with the shares of the basic target.
23. **The workload target passes its input through the basic target's own decisions and changes nothing after them, apart from R12 and R25** (R11, R25). For the first target these are `dissemination_fault` and the late-delivery lines of `fuzz_marshal_standard_block_dissemination` in `end_to_end/runner.rs`.
24. **In the first target each Byzantine block is valid or forged with a chance of one half, each block by itself** (R10). Two blocks of one round then differ in validity in half of the runs that have two. The parent of these blocks is genesis, so a forged operation is a wrong read set. The read set of an older block, an operation that is valid on another branch, and an operation sent again need a longer chain: they come with the two Twins targets.
25. **The rule "a forged operation makes the run safety-only" reads a flag of the run** (R15, R18). In the first target the input fixes the flag before the run. In the two Twins targets the flag is set where an instance builds a forged operation in a block without a header fault, and it is read only when the liveness check of the basic target would fail the run. The flag is never one of the shared counters: they keep their values from one input to the next (`core/src/byzantine.rs`: "The counts never gate a fuzz run").
26. **The events of the workload are counted under labels in the two stores of the core** (R6, R10). `core/src/reach.rs` counts what honest nodes do, `core/src/byzantine.rs` what the Byzantine identity builds. Tests and diagnostics read them; no decision of a run does. R24 reachability is reported from fuzzing and coverage using labels such as `ring_split_validity` and `workload_refused`, without pinning a fixed run. [interface.md](interface.md) lists the labels.
27. **Every failure of the workload prints the ring, the ring size and the Byzantine blocks, not only a failure of the ring check** (R21). One form for every failure costs a longer text and loses nothing. [interface.md](interface.md) says, for each rule, which node, block and ring the text holds.
28. **In the text, "valid" and "forged" say whether the block is valid; the entry also names how the operation was made** (R21). A Byzantine operation that was made to be forged can still be valid on its parent.
29. **The switch of R22 is the log switch of the consensus fuzzers** (R22). `core/src/lib.rs`, `FUZZ_LOG_ENV`, already turns on the logs of the other targets, on the standard error.
30. **The node gets its copy before it starts** (R19, R20). The basic target knows the floor block before it starts the node (`end_to_end/twins/mod.rs`, `start_floor_node`). A node that has started can propose or verify before its first delivery. The ledger of the node then holds the floor block: when that block is delivered, it must be the same block, and it applies nothing.
31. **The copy is found by the floor block, not by its height** (R19). The source gives the ring state after the block with the digest of the floor block. A source that holds another block at that height never gives a copy, and the node starts at genesis as choice 34 says.
32. **The source of a floor copy is the honest node with the lowest index that started at genesis** (R19). The copy is taken when the floor block is finalized and the source has applied it; the start of the node waits for that. When the source does not apply the floor block before the deadline of the basic target, the node starts at genesis.
33. **A floor copy is the ring state that the ledger of the source held after the floor block, with that block** (R19). The source can be past the floor when the copy is taken, so a ledger keeps its ring state for every block that it holds.
34. **A node that the basic target starts at genesis after all starts with the first ring** (R9, R19). The basic target does this when the floor block is not finalized before its deadline (`start_floor_node`).
35. **A node that started from a floor reads the ancestors of a block only down to its floor** (R5, R19). A block whose state needs an older block waits, and is not refused.
36. **A ledger starts from a given state in two places only: the floor copy, and a call that only tests use** (R9). No input and no switch gives a ledger its first state.
37. **Nine parts are features** (R10 to R22): the five targets, the late-delivery runs, the liveness rule, the failure text and the floor start. Each has its own behaviour and its own acceptance. The false-alarm procedure is not a feature: it is not a behaviour of a target.
38. **The module is `workloads`, and a workload target has the name of its basic target with `_ring` at the end** (R16, R17). The module can hold a second workload; the name of a target says which workload it runs.
39. **In an Inline run the comparison at the delivery is the check that sees a wrong verdict** (R5, R6). Inline marshal gives the verdict of the application at verify, and its certify only waits for the block to be stored (`consensus/src/simplex/marshal/standard/inline.rs`, "Verification Model"). The certification check of the basic target skips the agreement of two nodes on Inline runs (`end_to_end/invariants.rs`, `CertificationAgreementInvariant`: "Inline certification structurally returns `true`"). A vote for a block that is not valid shows up at the delivery of that block: its read set fails the comparison.
40. **One operation in each block** (R2). FoundationDB's Cycle also makes one rotation in each transaction: three sets, then a commit (`fdbserver/workloads/Cycle.cpp`, `cycleClient`). Its collisions come from many clients at once. Here they come from two blocks of one round on one parent. Marshal sees a block as a whole, so more operations in one block would test the ring code, not consensus.
41. **The second instance of a Twins workload target is a second engine over the one marshal of the identity** (R25). The Twins driver gives the second instance its own share of the vote, certificate and resolver channels and lets the run start it (`core/src/lib.rs`, `TwinsBackend::spawn_secondary`; the coding run starts its double voter this way). There the run starts a second engine, with a marshal wrapper of the run's mode over the identity's marshal and, in coding, shard engine, and an application like the first instance's, with Byzantine operations of its own. The standard Twins workload target runs about 8% slower than its basic target, and the coding one about 15% slower. The second instance now builds, sends and verifies blocks, and in coding it also erasure-codes them and checks their shards.
42. **The marshal of the identity stays one, with its storage and its block channels** (R25). The Twins test of Simplex also splits only consensus messages and shares one payload relay (`consensus/src/simplex/mod.rs`, `twins_campaign`), and the marshal cache keeps two blocks of one round (`consensus/src/simplex/marshal/core/cache.rs`, `put_verified`: "Candidates are stored with multi-put semantics"). A marshal for each instance would need a second storage and a split of the block channels.
43. **The two engines of one identity have two consensus storage partitions** (R25). Only the marshal is shared (choice 42); two engines on one partition would write one journal. The Twins test of Simplex also gives each half its own partition (`twins_campaign`: `twin_{idx}_{twin_label}`). The standard engine start (`end_to_end/twins/stack.rs`, `start_engine_with`) takes the partition. The coding one (`end_to_end/coding_stack.rs`, `start_engine_coding_with_networks`) names it `engine-{validator}`. A new function takes the partition, and the old one calls it with that name, so every old caller keeps its partition.

## Index of design/

| File | Question | Open it when |
|---|---|---|
| [interface.md](interface.md) | What does the workload use of commonware, and what does it provide and print? | you build the workload, or write or review a test of it |
| [false-alarm.md](false-alarm.md) | What do we do when a check fails on correct code? | a workload check fails and no bug is behind it |
