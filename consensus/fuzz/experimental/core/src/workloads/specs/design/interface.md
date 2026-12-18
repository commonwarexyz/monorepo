# Interfaces

How the workload plugs into commonware, what it provides, and what it prints. The names of types and functions below are examples; the code chooses its own.

## What the workload uses

The workload changes none of these in the code under test (R3). It wraps them or reads them; the fuzz code of a basic target changes only as [README.md](README.md), "The files", allows.

| Interface | Where | What the workload does with it |
|---|---|---|
| The trait `Application`: `propose`, `prepare` and `verify` | `consensus/src/lib.rs` | The ring application implements it around the application of the basic target. `propose`, and `prepare` for a block on a parent that is not certified yet, put an operation into the block (step 3). `verify` gives the verdict of the basic target's application and the validity of the block, and waits while the ring state of the parent is missing (choices 17, 19) |
| `Ancestry` | `consensus/src/simplex/marshal/ancestry.rs` | propose and verify read the ancestors of a block, down to genesis or to the floor of the node, to know the ring state of its parent (choice 35) |
| The timestamp of the fuzz block | `consensus/src/simplex/marshal/mocks/block.rs`, `Block::new`; the coding block wraps it: `end_to_end/coding_stack.rs`, `CodingB` | holds the word of the operation (choice 1) |
| The delivery `Update::Block` | `consensus/src/simplex/marshal/mod.rs`; the fuzz reporter: `end_to_end/app.rs`, `DeliveryReporter` | each delivery goes to the ledger of the node, which makes the comparison, applies the operation and makes the ring check (step 6) |
| The marshal wrappers `Deferred`, `Inline` and `Marshaled` | `consensus/src/simplex/marshal/standard/deferred.rs`; `consensus/src/simplex/marshal/standard/inline.rs`; `consensus/src/simplex/marshal/coding/marshaled.rs` | each takes any `Application`, so one ring application serves the three modes. An Inline run gives its verdict at verify (choice 39) |
| The certify observer | `end_to_end/twins/observer.rs`, `ObservedMarshal` | records which blocks a node verified in each round, for the labels |
| The runs of the basic targets and their Byzantine builders | `end_to_end/runner.rs`; `end_to_end/twins/mod.rs`; `end_to_end/twins/coding.rs`; `end_to_end/block_disrupter.rs` | take the workload. In the Twins targets the second instance is a second engine ([README.md](README.md), choice 41) with a storage partition of its own (choice 43). In the first target the dissemination actor puts the operations of the Byzantine blocks into their timestamps ([README.md](README.md), "The files") |
| The engine starts | `end_to_end/twins/stack.rs`, `start_engine_with`; `end_to_end/coding_stack.rs`, `start_engine_coding_with_networks` | start the engines of the Twins runs. The coding one gets a new function that takes the storage partition (choice 43); the old one keeps `engine-{validator}` for its callers |
| `FuzzRng` and `mix64` | `utils/src/rng.rs` | the start-key draw and the ring stream (choices 11, 12) |
| The log switch `FUZZ_LOG_ENV` | `core/src/lib.rs` | turns on the start line (choice 29) |

## What the workload provides

**The module `workloads`** of the consensus fuzz core is pure: no runtime, no input or output, and no type of consensus.

| Part | What it does |
|---|---|
| the ring | the first ring for a size from 4 to 32; for tests only, any state, also one that is not one cycle |
| an operation | built by an honest proposer from the ring state of the parent and a start key, or built for a Byzantine block by its kind. It is one 64-bit word with a mark, and back: every word gives an operation of that ring size, or none |
| the start-key draw | the start key of an honest proposer, from the input, the node and the round |
| the comparison | whether a read set matches a ring state |
| the apply | the ring state after the writes of an operation |
| the ring check | whether a ring state is one cycle |
| the ledger | the ring state of one honest node: one delivery at a time, with the comparison, the apply and the ring check; the end check; a floor copy, and a ledger that starts from one. For tests only, a ledger that starts from any state |
| the failure text and the start line | below |

The kinds of a Byzantine operation are `Valid`, `WrongReadSet`, `Stale` (the read set of an older block), `SiblingValid` (valid on another block of the same round) and `Replay` (the operation of an ancestor).

**The marshal side** (`end_to_end/ring.rs`) provides the input of each workload target, the ring application, the hook at delivery, and one entry for each workload target of R17. The input is the input of the basic target, read from the fuzzer's bytes whole, plus a ring stream that gives the ring size and the kinds of the Byzantine blocks that the input fixes.

**The labels.** The workload counts its events in the two stores of the core (choice 26). Tests and diagnostics read them; no decision of a run does. The first four are in the store of `core/src/reach.rs`, the last two in the store of `core/src/byzantine.rs`.

| Label | Event |
|---|---|
| `workload_applied` | an honest ledger applied one operation |
| `workload_refused` | an honest node refused a block at verify because the block is not valid |
| `workload_refused_at_certify` | an honest node refused a block at certify because the block is not valid |
| `workload_floor_applied` | the ledger of a node that started from a floor applied an operation above its floor |
| `ring_forged_invalid` | the Byzantine identity built a block that is not valid |
| `ring_split_validity` | honest nodes verified two Byzantine blocks of one round that differ in validity |

## What the workload prints

**The failure text** is the message of the failure, in one line. Every failure has these five parts, in this order:

1. `workload:` and the name of the rule.
2. `node=`, `height=` and `round=`.
3. The values that were compared, each in full: a ring as all of its keys, a digest as all of its bytes.
4. `n=` and the ring size of the run, then `ring=` and one ring state.
5. `byzantine=` and one entry for each Byzantine block built before the failure: its round and its kind, with `valid` or `forged`.

The rule says what breaks it and which values part 3 holds:

| Rule | What breaks it | Values that were compared |
|---|---|---|
| `comparison` | the read set of a delivered block fails the comparison with the ring state of the ledger | the word, its four keys or `malformed`, and the ring |
| `ring check at delivery` | the ring is not one cycle after an apply | the word, its four keys, and the ring after the apply |
| `redelivery` | a block that is delivered again is not the block that the ledger holds at that height | the two digests |
| `delivery order` | a delivered block is at a height that the ledger does not hold and that is not the next height, or the block at height 0 is not genesis | the height of the block and the height of the last block that the ledger holds, or the two digests |
| `ring check at end` | the ring is not one cycle at the end of a run | the ring |

The rule also says what parts 2 and 4 hold:

| Rule | `node=` | `height=` and `round=` | `ring=` |
|---|---|---|---|
| `comparison` | the node of the ledger | of the delivered block | the ring state of the ledger before this delivery |
| `ring check at delivery` | the node of the ledger | of the delivered block | the ring state of the ledger before this delivery |
| `redelivery` | the node of the ledger | of the delivered block | the ring state of the ledger before this delivery |
| `delivery order` | the node of the ledger | of the delivered block | the ring state of the ledger before this delivery |
| `ring check at end` | the node of the ledger | of the last block that the ledger holds | the ring state of the ledger |

**The start line** starts with `workload start:` and holds `n=`, `ring=` with the first ring, and `byzantine=` with the entries of the blocks that the input fixes. A run prints it on the standard error before its nodes start, when the environment variable `CONSENSUS_FUZZ_LOG` is set to any value. With the variable unset, a run prints no such line.
