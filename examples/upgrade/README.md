# commonware-upgrade

Upgrade a running network to new cryptography.

Each node keeps its Ed25519 public key as its name through five upgrades. At epoch
`A`, the network moves to ML-DSA and coding marshal. It switches to FN-DSA at `B`,
rotates the FN-DSA keys at `C` and moves to ML-KEM-1024 at `D`. At `E`, SLH-DSA
authenticates peers and WOTS+C signs stream records and consensus votes.

```text
                  Classical     MlDsa         FnDsa         Rekeyed       MlKem1024     WotsC
  epochs          0 .. A-1      A .. B-1      B .. C-1      C .. D-1      D .. E-1      E ..
  handshake       SAKE V0       SAKE V2 (0)   SAKE V2 (1)   SAKE V2 (1)   SAKE V2 (2)   SAKE V2 (3)
  key exchange    X25519        ML-KEM-768    ML-KEM-768    ML-KEM-768    ML-KEM-1024   WOTS+C keys
  transcript      BLAKE3        SHA3-256      SHA3-256      SHA3-256      SHA3-256      BLAKE3
  handshake key   Ed25519       ML-DSA-65     FN-DSA-512    FN-DSA-512'   FN-DSA-512'   SLH-DSA
  records         CUPS V0       CUPS V1       CUPS V1       CUPS V1       CUPS V1       SIPS
  certificates    BLS12-381     ML-DSA-65     FN-DSA-512    FN-DSA-512'   FN-DSA-512'   WOTS+C
  marshal         standard      coding        coding        coding        coding        coding
  block hash      SHA-256       BLAKE3        BLAKE3        BLAKE3        BLAKE3        BLAKE3
  leader order    SHA-256       BLAKE3        BLAKE3        BLAKE3        BLAKE3        BLAKE3
```

`FN-DSA-512'` is a second FN-DSA-512 key of each node. The number in parentheses is the
scheme byte. It selects the key type, key exchange, transcript hasher and record protocol.
SAKE uses the selected hasher for the transcript and both V2 public key hashes.
Entries 0 through 2 derive the CUPS traffic keys with SHAKE256. While a node tracks
peer sets on either side of an upgrade, it accepts credentials from both eras.

```text
  at   changes                                                     stays
  A    entry, key, records, certificate scheme and keys, marshal,  names
       transcript hasher, hash of blocks and of the leader order
  B    entry (key type, scheme byte), key, certificate scheme      key exchange, records, marshal
  C    key of every node, for handshakes and certificates          entry and its scheme byte
  D    entry (key exchange, scheme byte)                           keys, records, certificates
  E    entry, keys, records and certificate scheme                 names, marshal, block hash
```

At `C` every node gets a new key under the entry it already runs, so the byte stays. At `D` the
same keys move to a new entry, so the byte changes. A node starts with its long-term keys
and the entries for all six eras (`Keys` and `Entries` in `src/keys.rs`).

## WOTS+C streams and votes

SAKE V2 entry 3 authenticates the same node names with SLH-DSA. Each peer signs
its fresh WOTS+C chain key. The listener also signs the dialer's offer, and the
dialer spends its first chain key to confirm both offers. Lookup replaces links
independently as the network moves to SIPS, which signs each record with that
chain and leaves it in cleartext.

Each validator gets a tree of 128 one-time keys per epoch. Simplex assigns two
keys to each of the first 64 views. Later views use SLH-DSA so timeouts cannot
exhaust the signing keys. The voter restores spent slots from its journal on restart.
A validator that loses its journal must not sign again until the next epoch. Its tree would
look unused, and it could sign two messages with one key.

The demo derives each tree from the last standard block's digest, the validator's name
and the epoch. All nodes already read that block to start coding marshal, including on
restart. These inputs are public. Replaying the same history reproduces the same keys.
Never use them outside the example.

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

The epoch selects the committee that verifies a certificate.

```text
  epochs       0 .. A-1    A .. B-1    B .. C-1     C .. E-1      E ..
  committee    Classical   MlDsa       FnDsa        Rekeyed       WotsC
  scheme       BLS12-381   ML-DSA-65   FN-DSA-512   FN-DSA-512    WOTS+C
  keys         BLS12-381   ML-DSA-65   FN-DSA-512   FN-DSA-512'   per-epoch trees
```

The `FnDsa` and `Rekeyed` committees use the same certificate encoding. FN-DSA
certificates before `C` verify only under the first keys. Those from `C` through
`E - 1` verify only under the second keys. A node records each era on disk when it
enters the epoch, so stored certificates keep their committee across restarts.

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
evicts the last set that names it. The default schedule gives these windows.

```text
  last set of   id   evicted on entering epoch
  Classical     3    9
  MlDsa         11   13
  FnDsa         19   17
  Rekeyed       27   25
  MlKem1024     35   33
```

```text
  epochs     era         dials first   accepts without a link
  0 .. 1     Classical   Classical     Classical  MlDsa
  2 .. 5     MlDsa       MlDsa         Classical  MlDsa  FnDsa
  6 .. 8     FnDsa       FnDsa         Classical  MlDsa  FnDsa  Rekeyed
  9          FnDsa       FnDsa                    MlDsa  FnDsa  Rekeyed
  10 .. 12   Rekeyed     Rekeyed                  MlDsa  FnDsa  Rekeyed  MlKem1024
  13         Rekeyed     Rekeyed                         FnDsa  Rekeyed  MlKem1024
  14 .. 16   MlKem1024   MlKem1024                       FnDsa  Rekeyed  MlKem1024  WotsC
  17         MlKem1024   MlKem1024                              Rekeyed  MlKem1024  WotsC
  18 .. 24   WotsC       WotsC                                  Rekeyed  MlKem1024  WotsC
  25 .. 32   WotsC       WotsC                                           MlKem1024  WotsC
  33 ..      WotsC       WotsC                                                      WotsC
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
  the node is in   the others reach it until they enter epoch   default
  Classical        the eviction of the last MlDsa set           13
  MlDsa            the eviction of the last FnDsa set           17
  FnDsa            the eviction of the last Rekeyed set         25
  Rekeyed          the eviction of the last MlKem1024 set       33
  MlKem1024        always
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

Start four validators, each in its own terminal. Every node derives its long-term keys from its
`--index` and listens on port `3000 + index`, so there is nothing to set up. Never derive
keys this way outside a demo.

```bash
cargo run --release --bin commonware-upgrade -- validator --index 0
cargo run --release --bin commonware-upgrade -- validator --index 1
cargo run --release --bin commonware-upgrade -- validator --index 2
cargo run --release --bin commonware-upgrade -- validator --index 3
```

An epoch is 40 blocks. The five upgrades start at epochs 2, 6, 10, 14 and 18. Use
`--epoch-length`, `--ml-dsa-epoch`, `--fn-dsa-epoch`, `--rekeyed-epoch`,
`--ml-kem-1024-epoch` and `--wots-c-epoch` to change the schedule. Use the same
values on every node.

Each node runs its heavy work on a pool of two threads, such as checking signatures and rebuilding
blocks from shards. Use `--compute-threads` to change it. The pool learns how long each kind of work
takes, and the signature schemes differ in cost. Each consensus engine therefore learns on its own,
and so does each handshake configuration.

With the default schedule, start the observer before the validators enter epoch 13.
It follows the chain without voting and syncs every block from genesis.

```bash
cargo run --release --bin commonware-upgrade -- validator --index 4
```

Every node dials every other at `127.0.0.1` on port `3000 + index`. Each node logs
`entered epoch` with the cryptography of each epoch and `handshake completed` with the
suites the two peers authenticated. Lookup can still refuse the connection before it
carries traffic. A restarted validator registers its tracked peer sets again and catches
up one epoch at a time, as the observer does.

Each node keeps its storage in `./data/node-<index>`. Remove `./data` to start a new network.
