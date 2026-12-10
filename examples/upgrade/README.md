# commonware-upgrade

Upgrade a running network to post-quantum cryptography at an epoch boundary.

Validators are named by an Ed25519 public key that never changes. The network moves from
classical cryptography to ML-DSA at epoch `A` and from ML-DSA to FN-DSA at epoch `B`, and the
chain keeps finalizing:

```text
                  Classical                MlDsa                     FnDsa
  epochs          0 .. A-1                 A .. B-1                  B ..
  handshake       SAKE V0, X25519          SAKE V2 (0), ML-KEM-768   SAKE V2 (1), ML-KEM-768
  handshake key   Ed25519                  ML-DSA-65                 FN-DSA-512
  records         CUPS V0                  CUPS V1                   CUPS V1
  certificates    BLS12-381 multisig       ML-DSA-65                 FN-DSA-512
  marshal         standard (full blocks)   coding (Reed-Solomon)     coding (Reed-Solomon)
```

Two `marshal` actors (`standard` and `coding`), each backed by `impl_certificate_indexed!`, hold
the certificates of all three schemes. The coding marshal takes over from the standard marshal at
`A` via `set_anchor`. At `B` only the certificate scheme changes and the coding marshal carries
on. A node that joins late syncs every block from genesis and verifies the epochs before `A`
under the classical scheme, so that sync is only as strong as the classical scheme. A node that
must not depend on it starts `marshal` from a finalization of epoch `A` or later
(`marshal::Start::Floor`). This example starts every node from genesis.

## Tracked Peer Sets

A node dials each peer under the suite of its newest peer set and accepts the suite of every set
it tracks. In each epoch before `B`, it registers the set of the next era first and the set of
its own era on top, in separate messages. From `B` on it registers one FN-DSA set. `B` must
exceed `A`, so each upgrade moves to the era the earlier sets already name.

A node tracks 16 peer sets (`TRACKED_PEER_SETS` in `src/config.rs`). It accepts an era's suite
until it evicts the last set that names it:

```text
                       evicted on entering                 A = 2, B = 6
  last classical set   A+7 if B >= A+8, else 2A-B+15       13
  last ML-DSA set      B+15                                21
```

With `A = 2` and `B = 6`:

```text
  epoch             0 .. 1      2 .. 5      6 .. 12     13 .. 20    21 ..
  certificates      classical   ML-DSA      FN-DSA ------------------------>
  a node dials      classical   ML-DSA      FN-DSA ------------------------>
  a node accepts    classical   classical   classical   ML-DSA      FN-DSA
                    ML-DSA      ML-DSA      ML-DSA      FN-DSA
                                FN-DSA      FN-DSA
```

The timeline follows a node that runs through both upgrades. A node that starts in epoch `A` or
later accepts only post-quantum suites, and one that starts in epoch `B` or later accepts only
FN-DSA.

## Nodes That Are Behind

A node that is behind dials the suite of its own era and accepts that suite and the next era's.
Once connected, it catches up one epoch at a time.

```text
  behind by   the others dial    the node accepts it   connects through
  one era     the next era       yes                   their dials, at any time
  two eras    FN-DSA             no                    its own classical dials, until the others
                                                       evict the last classical set (epoch 13)
```

A node is two eras behind if it has not entered `A` while the others are at `B` or later. After
the others evict the last classical set it is cut off, so the number of tracked peer sets is its
grace period. Within it, connecting can take several attempts. Each FN-DSA dial the node refuses
starts the `lookup` connection cooldown for it on the dialing side, and a classical dial that
arrives during the cooldown is turned down.

A name is only as strong as the weakest suite still accepted, so a longer grace period keeps
classical names accepted for longer. The `lookup` documentation describes this overlap.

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

An epoch is 40 blocks, `A` is 2, and `B` is 6. Change them with `--epoch-length`,
`--ml-dsa-epoch`, and `--fn-dsa-epoch`, with the same values on every node.

Start the observer before the validators enter epoch 13. It follows the chain without voting and
syncs every block from genesis:

```bash
cargo run --release --bin commonware-upgrade -- validator --index 4
```

Every node dials every other at `127.0.0.1` on port `3000 + index`, so the validators can always
dial the observer. Each node logs `entered epoch` with the cryptography of each epoch it enters,
and `connected` with the handshake of each connection. A validator that stops and starts later
enters each epoch it missed in turn and catches up, as the observer does.

Each node keeps its storage in `./data/node-<index>`. Remove `./data` to start a new network.
