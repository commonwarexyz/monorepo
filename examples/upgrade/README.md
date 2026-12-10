# commonware-upgrade

Upgrade a running network to post-quantum cryptography at an epoch boundary.

Validators are named by an Ed25519 public key that never changes. The network moves from
classical to post-quantum cryptography at epoch `A`, and the chain keeps finalizing:

```text
                  Classical                     MlDsa                             FnDsa (--random)
  handshake       SAKE V0, X25519, Ed25519      SAKE V2 (0), ML-KEM-768, ML-DSA   SAKE V2 (1), ML-KEM-768, FN-DSA
  records         CUPS V0                       CUPS V1                           CUPS V1
  certificates    BLS12-381 multisig            ML-DSA-65                         FN-DSA-512
  marshal         standard (full blocks)        coding (Reed-Solomon shards)      standard or coding
```

A node that moves from `A-1` to `A` while running keeps accepting classical handshakes until it
evicts the classical peer set of epoch `A-1`. A node tracks four peer sets (`TRACKED_PEER_SETS`
in `src/config.rs`) and registers one per epoch from `A` on, so it does so when it enters `A+3`:

```text
  epoch             0 .. A-1     A     A+1     A+2     A+3 ..
  certificates      classical    post-quantum ---------------->
  a node dials      classical    post-quantum ---------------->
  a node accepts    both --------------------------->  post-quantum
```

A node registers the post-quantum peer set of a classical epoch before its classical set, in a
separate message. A dial that starts between the two runs the post-quantum suite. Once both sets
are registered, the node can replace that connection with a classical one.

A node that starts or restarts in epoch `A` or later tracks only post-quantum peer sets, so it
accepts only post-quantum handshakes.

Two `marshal` actors (`standard` and `coding`), each backed by `impl_certificate_indexed!`, hold
the certificates of all three schemes and hand off across mode boundaries via `set_anchor`, so a
validator that restarts or an observer joining late recovers across every era and marshal mode. A
node that joins late syncs every block from genesis and verifies the epochs
before `A` under the classical scheme, so that sync is only as strong as the classical scheme. A
node that must not depend on it starts `marshal` from a finalization of epoch `A` or later
(`marshal::Start::Floor`). This example starts every node from genesis.

While both suites are accepted, a name is only as strong as the weaker one. The `lookup`
documentation describes this overlap.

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

An observer started after the upgrade is behind, so it dials the classical suite. Once the
validators evict their classical peer sets they refuse it, and the observer is reached only when
a validator dials it. Every node dials every other at `127.0.0.1` on port `3000 + index`, so the
validators dial the observer at port 3004 under the post-quantum suite, which it accepts.

Each node logs `entered epoch` with the cryptography of each epoch it enters, and `connected`
with the handshake of each connection. A validator stopped before the upgrade and started after
it enters each epoch it missed in turn and catches up.

Pass `--random` on every node to pick among all three eras (`Classical`, `MlDsa`, and `FnDsa`)
and both marshal modes (`Standard` and `Coding`) at each epoch boundary from the digest of the
previous epoch's last block.

Each node keeps its storage in `./data/node-<index>`. Remove `./data` to start a new network.
