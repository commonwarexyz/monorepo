# commonware-upgrade

Upgrade a running network to post-quantum cryptography at an epoch boundary.

Validators are named by an Ed25519 public key that never changes. At epoch `A` every part of
the network that a quantum computer threatens changes at once, and the chain keeps finalizing:

```text
  epochs          0 .. A-1                          A ..
  handshake       SAKE V0, X25519, Ed25519 key      SAKE V2, ML-KEM-768, ML-DSA-65 key
  records         CUPS V0                           CUPS V1
  certificates    BLS12-381 multisig                ML-DSA-65
```

One `marshal` holds the certificates of both schemes, so a validator that restarts after the
upgrade recovers, and a node that joins late syncs every block from genesis.

## Usage

_To run this example, you must first install [Rust](https://www.rust-lang.org/tools/install)._

Start four validators, each in its own terminal. Every node derives its keys from its
`--index` and listens on port `3000 + index`, so there is nothing to set up. Never derive
keys this way outside a demo.

```bash
cargo run --release --bin commonware-upgrade -- validator --index 0
cargo run --release --bin commonware-upgrade -- validator --index 1
cargo run --release --bin commonware-upgrade -- validator --index 2
cargo run --release --bin commonware-upgrade -- validator --index 3
```

An epoch is 40 blocks and the upgrade happens at epoch 2. Change them with `--epoch-length`
and `--upgrade-epoch`, with the same values on every node.

Start the observer at any time, such as after the upgrade. It follows the chain without voting
and syncs every block from genesis:

```bash
cargo run --release --bin commonware-upgrade -- validator --index 4
```

Each node logs `entered epoch` with the cryptography of each epoch it enters, and `connected`
with the handshake of each connection. A validator stopped before the upgrade and started after
it enters each epoch it missed in turn and catches up.

Each node keeps its storage in `./data/node-<index>`. Remove `./data` to start a new network.
