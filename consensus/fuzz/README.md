# commonware-consensus-fuzz

This is a fuzzer for the `commonware-consensus` crate protocols and data structures,
designed to test protocol correctness under adversarial conditions.

## Data Structures Fuzzing

Implemented using `cargo-fuzz`. The following fuzz targets are available:
- `simplex_elector`
- `simplex_messages`
- `attributable_map`

## Simplex Fuzzing

### Architecture

The fuzzer operates by simulating a Byzantine environment:

1. **Correct Nodes**: Multiple correct nodes that follow the protocol correctly
2. **Byzantine Node (Disrupter)**: A single malicious node that attempts to disrupt consensus

The Byzantine node is called "Disrupter" because, rather than implementing sophisticated attack strategies,
it exposes mutation-based adversarial behaviors that can be used to test the protocol's resilience:
- Mutates received messages from correct nodes
- Generates new messages based on information extracted from legitimate protocol messages
- Sends malformed or malicious messages back to the network

The test execution continues until the correct nodes successfully produce the target number of blocks,
if possible in the current configuration, demonstrating the protocol's resilience.

### Invariant Checking

After test completion, the framework verifies that all invariants defined
in the `invariants` [module](../src/fuzz/simplex/invariants.rs) hold true for correct nodes at each view.
This ensures protocol safety properties are maintained despite a byzantine node.

### Running Tests

#### Unit Tests

Run deterministic tests, including the fixed seed regression and handoff boundaries:
```bash
cargo test -p commonware-consensus fuzz::
```

#### Property-Based Tests

Run minifuzz tests that explore 100 cases per signature scheme:
```bash
cargo test -p commonware-consensus fuzz::simplex::schemes::tests::minifuzz_
```

Reproduce a failure by passing the reported `MINIFUZZ_BRANCH` token to the same test:
```bash
MINIFUZZ_BRANCH=0x... cargo test -p commonware-consensus minifuzz_ed25519_connected -- --nocapture
```

#### Continuous Fuzzing

The `consensus` target runs the shared Simplex property plan across signature schemes:
```bash
cargo fuzz run consensus
```

Run continuous fuzzing for a specific target:
```bash
cargo fuzz run simplex_ed25519
```

Available fuzz targets (standard mode):
- `simplex_ed25519`
- `simplex_secp256r1`
- `simplex_bls12381_multisig_minpk`
- `simplex_bls12381_multisig_minsig`
- `simplex_bls12381_threshold_minpk`
- `simplex_bls12381_threshold_minsig`

Available fuzz targets (twin mode with mutating adversary):
- `simplex_ed25519_twin`
- `simplex_secp256r1_twin`
- `simplex_bls12381_multisig_minpk_twin`
- `simplex_bls12381_multisig_minsig_twin`
- `simplex_bls12381_threshold_minpk_twin`
- `simplex_bls12381_threshold_minsig_twin`

Reproduce a failure from a crash file:
```bash
cargo fuzz run simplex_ed25519 artifacts/simplex_ed25519/<crash_file>
```

## Multimmit Fuzzing

Each input describes a bounded run. The harness checks safety through faults and restarts.
Progress checks start once the network delivers messages reliably and the application can serve
the required blocks.

### Run a target

From the workspace root, run each consensus fuzz target for up to 60 seconds.

```bash
just fuzz consensus/fuzz 60
```

For a longer run, choose one target and reuse its corpus. Set the stability flag because
`cargo fuzz` supplies its own compiler flags.

```bash
export RUSTFLAGS="--cfg commonware_stability_WIP"
cargo +nightly fuzz run multimmit_twins --fuzz-dir consensus/fuzz -- -max_total_time=3600
```

The targets that run complete nodes need seconds for each input, and the address sanitizer makes
them several times slower. Run them without it to cover more schedules.

```bash
cargo +nightly fuzz run multimmit_faulty -s none --fuzz-dir consensus/fuzz -- -max_len=64
```

To replay a failure, set `crash_file` to the saved input path and use the same target.

```bash
cargo +nightly fuzz run multimmit_twins --fuzz-dir consensus/fuzz "$crash_file"
```

### Consensus and recovery

- `multimmit_machine` schedules three replicas of the synchronous machine. It reorders inputs
  and completions, injects malformed results, and crashes replicas around journal writes and
  acknowledgements. It checks replay, convergence, resource bounds, and when signatures and
  publications can leave a node. The [input format](../src/multimmit/machine/testing/world/fuzz.rs)
  defines the four-byte instructions for timers, application work, proof retrieval, signing,
  assembly, and delivery.
- `multimmit_twins` runs independent engines that share a Byzantine identity. It partitions the
  network, delivers messages selectively, and checks honest nodes' finality and quarantine
  decisions. After the partition heals, honest producer chains must advance. The first byte
  selects six validators below 192 and eleven otherwise. Bits 4, 5, and 6 select journal
  pressure, a signed producer fork, and an honest restart. Delivery records survive the restart.
- `multimmit_faulty` runs complete nodes, each an engine beside its Marshal, against the largest
  faulty minority. Each faulty validator follows a drawn policy to the end: it withholds its vote,
  abstains or votes for unknown leaders, answers resolver requests with useless or ever new
  proofs, signs one statement again and again, replays old frames, relabels blocks and forges votes.
  One honest node may fall behind meanwhile. Every honest node must keep raising its view, finality floor and
  delivered index, hold a bounded state, and block no honest peer. The first byte selects six
  validators below 192 and eleven otherwise. Its remainder modulo six selects the outage: a cut
  link, a stopped node, a stopped engine, a cut while views are only nullified, a stalled
  application or none.
- `multimmit_engine_fn_dsa_512` and `multimmit_engine_fn_dsa_1024` run six engines with real
  journals. Up to 16 actions change links, advance time, restart nodes, or interrupt custody
  checks during recovery. Halfway through, all nodes reopen their stores. The high bit of the
  first byte requests another interruption after all chains advance. The harness checks
  compatible finality, signing choices, certificate quorums, and resource limits.

  After links recover, the harness takes the highest finalized height reported for each chain.
  Every engine must advance its view and pass that height on every chain. The harness checks
  up to 400 times, waiting 50 ms between checks. The one-minute limit covers the entire run
  in simulated time.

The machine target models journal writes and crash points. The engine targets reopen actual
stores. Both rely on the storage contract for the prefix that survives a crash.

### Votes and certificates

- `multimmit_artifacts` changes signers, context, and support in signed certificates. Verification
  with and without cached messages must agree with the expected result of each mutation.
- `multimmit_algebra` compares incremental tip selection and finality with explicit ancestry
  and vote counts across competing proposals. Further votes must preserve every settled tip.
- `multimmit_wire` decodes raw input and mutations of signed messages on the data, consensus,
  and certificate channels. Accepted frames must round-trip byte for byte. Each generated
  case must also fail to decode under a limit one byte shorter than the frame.

### Ordering and delivery

- `multimmit_marshal` compares partial sweeps, replay, and successive history openings with an
  explicit sequence of positions. It also checks payment cuts on forked chains.
- `multimmit_marshal_live` drives storage, application acknowledgements, and peer requests.
  Bits 0 through 3 of the first byte select payments, a crash during append, floor installation,
  and a delayed certificate lookup that can fail verification. Other bytes vary proof order,
  delays, limits, and the durable cut. Each restart must deliver the expected slice of the log
  and preserve any installed floor.
- `multimmit_delivery` runs five honest engines with independent Marshal stores and one split
  validator. It varies partitions, body sources, resource limits, and the restart point. The
  first nonempty history record determines whether the first two blocks share a sweep. Payments
  go first within a sweep. Later blocks require fresh finality after restart.
- `multimmit_marshal_wire` checks keys, proofs, and responses. Substituting a different valid
  block or record in a range must break the link to the original head.

### Epoch changes

- `multimmit_epochs` builds competing signed payment histories. It counts support on each path
  and checks that the selected payments and end marker resume at the first unacknowledged item.
- `multimmit_epochs_live` carries an unplaced block across committee changes, restarts, and
  FN-DSA parameter changes. The final committee must certify the original block.

The [properties guide](../src/multimmit/docs/PROPERTIES.md#fuzz-campaigns) lists the checks and
limits of each target.
