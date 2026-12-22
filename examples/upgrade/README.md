# commonware-upgrade

Upgrade a running network to new cryptography.

Validators are named by an Ed25519 public key that never changes. The network moves from
classical cryptography to ML-DSA at epoch `A` and from ML-DSA to FN-DSA at epoch `B`. At epoch `C`
every node changes its FN-DSA key, and at epoch `D` the handshake moves from ML-KEM-768 to
ML-KEM-1024. These are the five default eras.

```text
                  Classical     MlDsa         FnDsa         Rekeyed       MlKem1024
  epochs          0 .. A-1      A .. B-1      B .. C-1      C .. D-1      D ..
  handshake       SAKE V0       SAKE V2 (0)   SAKE V2 (1)   SAKE V2 (1)   SAKE V2 (2)
  key exchange    X25519        ML-KEM-768    ML-KEM-768    ML-KEM-768    ML-KEM-1024
  transcript      BLAKE3        SHA3-256      SHA3-256      SHA3-256      SHA3-256
  handshake key   Ed25519       ML-DSA-65     FN-DSA-512    FN-DSA-512'   FN-DSA-512'
  records         CUPS V0       CUPS V1       CUPS V1       CUPS V1       CUPS V1
  certificates    BLS12-381     ML-DSA-65     FN-DSA-512    FN-DSA-512'   FN-DSA-512'
  marshal         standard      coding        coding        coding        coding
  block hash      SHA-256       BLAKE3        BLAKE3        BLAKE3        BLAKE3
  leader order    SHA-256       BLAKE3        BLAKE3        BLAKE3        BLAKE3
```

`FN-DSA-512'` is a second FN-DSA-512 key of each node. The number after `SAKE V2` is the scheme
byte. Each byte identifies a key type, key exchange, transcript hasher and record protocol.
The classical suite keeps BLAKE3 while the V2 suites use SHA3-256 for the two public key
hashes and the signed handshake transcript. CUPS derives both traffic keys from that same
transcript, using SHAKE256 for the V2 suites. A node can serve both kinds of connection
while it tracks peer sets on either side of epoch `A`.

```text
  at   changes                                                     stays
  A    entry, key, records, certificate scheme and keys, marshal,  names
       transcript hasher, hash of blocks and of the leader order
  B    entry (key type, scheme byte), key, certificate scheme      key exchange, records, marshal
  C    key of every node, for handshakes and certificates          entry and its scheme byte
  D    entry (key exchange, scheme byte)                           keys, records, certificates
```

At `C` every node gets a new key under the entry it already runs, so the byte stays. At `D` the
same keys move to a new entry, so the byte changes. A node holds every key from the start and is
configured for every entry it will use (`Keys` and `Entries` in `src/keys.rs`).

## Optional hash-based upgrade

At epoch `E` the network can switch to SLH-DSA-SHA2-128f identities, WOTS+C signed
plaintext streams and WOTS+C votes. The Ed25519 public keys remain stable peer names.
Each name maps to one SLH-DSA public key. In a network configured for this upgrade,
a one-byte prefix selects SAKE or WOTS+C before the handshake authenticates the peers.
Lookup can replace each link independently while the chain keeps finalizing.

Each validator has a fresh tree of 128 one-time keys per epoch. Simplex assigns two
keys to each of the first 64 views. Later views use SLH-DSA so timeouts cannot exhaust
the signing keys. The voter restores spent slots from its journal on restart.

This demo derives the trees from public inputs. Never use these keys outside the example.

## Certificates

The standard and coding marshals share one indexed verifier type. Each has its own
epoch schedule and certificate archive. If standard has only a threshold BLS group key,
[separate verifier types](src/types.rs) let coding keep access to its committees' rosters.

At `A`, the node waits for the standard marshal to record the last standard block as processed.
It starts the coding marshal with `Start::Anchor` derived from that block, then names epoch `A`.
On restart it derives the same anchor from standard storage and resumes at the coding marshal's
durable position.

The hash of a block changes with the marshal. The standard marshal's blocks are hashed with
SHA-256 and the coding marshal's with BLAKE3. The anchor at `A` carries the SHA-256 digest of the
last standard block as its parent, so the chain stays linked across the change:

```text
  epochs 0 .. A-1                              epochs A ..
  ... <- Block <- Block  <----- anchor  <- CodingBlock <- CodingBlock <- ...
         SHA-256 parents        parent: SHA-256 digest    BLAKE3 parents
                                of the last Block
```

A marshal has one block type, and the block type fixes the hash of its blocks. So a network
changes its block hash where one marshal hands off to another with a different block type, as
here at `A`. The epochs of one marshal share a hash.

The leader order changes hash at the same boundary. Each epoch orders its committee by the hash
of the epoch number together with each validator's index, which every node derives alike. The
hash is SHA-256 before `A` and BLAKE3 from `A` on.

The epoch selects the committee that verifies a certificate. The default schedule is

```text
  epochs       0 .. A-1    A .. B-1    B .. C-1     C ..
  committee    Classical   MlDsa       FnDsa        Rekeyed
  scheme       BLS12-381   ML-DSA-65   FN-DSA-512   FN-DSA-512
  keys         BLS12-381   ML-DSA-65   FN-DSA-512   FN-DSA-512'
```

The `FnDsa` and `Rekeyed` committees run one scheme over two sets of keys, and their certificates
encode alike. A certificate of an epoch before `C` verifies only under the first keys. An FN-DSA certificate
from `C` onward verifies only under the second keys. A node writes the era of each epoch to disk when it enters
it, so its stored certificates keep their committee across restarts.

A node that joins late syncs every block from genesis and verifies the epochs before `A` under
the classical scheme, so that sync is only as strong as the classical scheme. A node that must
not depend on it would start the coding marshal from a finalization of epoch `A` or later
(`marshal::Start::Floor`). That also needs a trusted epoch and roster and an orchestrator that
starts there. This example does not implement it and starts every node from genesis. Across a
crash, marshal delivers each block to the application at least once, so a restart may deliver
again a block whose acknowledgement was not yet durable.

## Tracked Peer Sets

A peer set registers every node under one registry entry, with one key each. In each epoch
before the last upgrade, a node registers the next era first and its own era on top, in
separate messages. In the last era it registers one set per epoch. The first epochs of the eras
strictly increase, so each upgrade moves to the era the earlier sets already name.

A node dials a peer under the suite of its newest set first. While it has no link to the peer,
it accepts the peer under the suite of every set it tracks. While it has a link, it accepts only
a pair that ranks ahead of the pair of the link, and that connection replaces the link. It tracks
16 peer sets (`TRACKED_PEER_SETS` in `src/config.rs`) and can accept the suite of an era until it
evicts the last set that names it. These windows assume the default schedule without `E`.

```text
  last set of   id   evicted on entering epoch
  Classical     3    9
  MlDsa         11   13
  FnDsa         19   21
  Rekeyed       27   29
```

```text
  epochs     era         dials first   accepts without a link
  0 .. 1     Classical   Classical     Classical  MlDsa
  2 .. 5     MlDsa       MlDsa         Classical  MlDsa  FnDsa
  6 .. 8     FnDsa       FnDsa         Classical  MlDsa  FnDsa  Rekeyed
  9          FnDsa       FnDsa                    MlDsa  FnDsa  Rekeyed
  10 .. 12   Rekeyed     Rekeyed                  MlDsa  FnDsa  Rekeyed  MlKem1024
  13         Rekeyed     Rekeyed                         FnDsa  Rekeyed  MlKem1024
  14 .. 20   MlKem1024   MlKem1024                       FnDsa  Rekeyed  MlKem1024
  21 .. 28   MlKem1024   MlKem1024                              Rekeyed  MlKem1024
  29 ..      MlKem1024   MlKem1024                                       MlKem1024
```

The timeline holds for every node once it has entered the epoch, whether it ran from genesis or
restarted. The last column lists the suites it accepts from a peer it has no link to.

## Nodes That Are Behind

A node that restarts or joins late first dials with the keys of its own era. A peer that
has moved ahead can still answer while it tracks a set of that era. In the other direction,
the peer tries its newest pair first. The node may already accept it because it registers
the next era in advance. With the default schedule, an epoch 10 dialer tries these
pairs in order when neither end has a link and the listener is free to accept one.

```text
  dialer's set   pair         listener at epoch 9     listener at epoch 5
  21             Rekeyed      accepts from set 18     refuses
  20             MlKem1024                            refuses
  19             FnDsa                                accepts from set 10
```

Each failed dial advances to the next distinct pair. A registration that changes the dial
order starts it over. The grace period below must allow time for retries before the last
shared set expires. Once connected, the node catches up one epoch at a time and each link
moves to the newest pair both ends track.

```text
  the node is in   the others reach it until they enter epoch   A = 2, B = 6, C = 10, D = 14
  Classical        the eviction of the last MlDsa set           13
  MlDsa            the eviction of the last FnDsa set           21
  FnDsa            the eviction of the last Rekeyed set         29
  Rekeyed          always
```

Every dial starts the `lookup` connection cooldown for that peer on the dialing side.
A dial that arrives from the peer during the cooldown cannot reserve a connection.

A name is only as strong as the weakest suite still accepted, so a longer grace period keeps old
keys and old entries accepted for longer. The `lookup` documentation describes this overlap.

## Restart

The network keeps no peer set across a restart. A node that starts in an epoch registers the 16
sets it would track had it run from genesis, oldest first, and then the sets of each epoch it
enters:

```text
  start in epoch e      register the last 16 sets of epochs 0 .. e
  enter epoch e + 1     register the sets of e + 1
```

A node that restarts therefore accepts the same suites as one that kept running, and peers that
are behind reach it under the keys and entries of earlier eras. Its marshals read the era of each
epoch from disk before they open their archives, so certificates stored before a key change
still verify under the keys of their epoch.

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

An epoch is 40 blocks, and `A`, `B`, `C`, and `D` are 2, 6, 10, and 14. Change them with
`--epoch-length`, `--ml-dsa-epoch`, `--fn-dsa-epoch`, `--rekeyed-epoch`, and
`--ml-kem-1024-epoch`, with the same values on every node.

To enable the hash-based upgrade, add `--wots-c-epoch 15 --run-id "$run"` to every
node, including the observer. Choose an epoch after `D`. Generate the shared run id
once with `run=$(date +%s%N)` and keep it with the network's data. A restart must
use the same value. A fresh chain must use a fresh value to avoid reusing one-time keys.

With the default schedule, start the observer before the validators enter epoch 13. It follows the chain without voting and
syncs every block from genesis:

```bash
cargo run --release --bin commonware-upgrade -- validator --index 4
```

Every node dials every other at `127.0.0.1` on port `3000 + index`. Each node logs
`entered epoch` with the cryptography of each epoch and `handshake completed` with the
suites the two peers authenticated. Lookup can still refuse the connection before it
carries traffic. A restarted validator registers its tracked peer sets again and catches
up one epoch at a time, as the observer does.

Each node keeps its storage in `./data/node-<index>`. Remove `./data` to start a new network.
