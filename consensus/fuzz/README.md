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

The `consensus` target runs the shared Simplex property plan across the Ed25519, Secp256r1 and BLS12-381 signature schemes:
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
- `simplex_ml_dsa`
- `simplex_fn_dsa` (runs wait for at most 15 finalized containers)
- `simplex_wots_c` (a run that spends a correct validator's last one-time slot ends early, see `Outcome::SlotsExhausted`)
- `simplex_slh_dsa` (runs wait for at most 5 finalized containers)
- `simplex_faest` (runs wait for at most 5 finalized containers: in a sanitizer build a FAEST run costs about as much as an SLH-DSA run of the same length)

Available fuzz targets (twin mode with mutating adversary):
- `simplex_ed25519_twin`
- `simplex_secp256r1_twin`
- `simplex_bls12381_multisig_minpk_twin`
- `simplex_bls12381_multisig_minsig_twin`
- `simplex_bls12381_threshold_minpk_twin`
- `simplex_bls12381_threshold_minsig_twin`
- `simplex_ml_dsa_twin`
- `simplex_fn_dsa_twin` (runs wait for at most 15 finalized containers)
- `simplex_wots_c_twin` (a run that spends a correct validator's last one-time slot ends early, see `Outcome::SlotsExhausted`)
- `simplex_slh_dsa_twin` (runs wait for at most 5 finalized containers)
- `simplex_faest_twin` (runs wait for at most 5 finalized containers, as `simplex_faest`)

Reproduce a failure from a crash file:
```bash
cargo fuzz run simplex_ed25519 artifacts/simplex_ed25519/<crash_file>
```
