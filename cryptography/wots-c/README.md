# commonware-cryptography-wots-c

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-wots-c.svg)](https://crates.io/crates/commonware-cryptography-wots-c)
[![Docs.rs](https://docs.rs/commonware-cryptography-wots-c/badge.svg)](https://docs.rs/commonware-cryptography-wots-c)

Hash-generic WOTS+C one-time signatures, chained stream keys, and epoch-registered consensus
Merkle-tree vote signatures accelerated with `commonware-simd`.

## Hash Families

- `Blake3`: Keyed zero-prefix single-block chains and hoisted-round-0 salt grinding.
- `Sha256`: Multi-lane SHA-256 chains and salt grinding.
- `Sha3`: Multi-lane SHA3-256 chains and salt grinding.

## Parameter Sets

| Parameter Set | Security | `n` | `w` | `l` | Target Sum `S` | Signature Size |
|---------------|----------|-----|-----|-----|----------------|----------------|
| `W512`        | 128-bit  | 16  | 512 | 14  | 4,900          | 240 B          |
| `W256`        | 128-bit  | 16  | 256 | 16  | 2,585          | 272 B          |
| `W256Balanced`| 128-bit  | 16  | 256 | 16  | 2,040          | 272 B          |
| `W16`         | 128-bit  | 16  | 16  | 32  | 240            | 528 B          |
| `W256_192`    | 192-bit  | 24  | 256 | 24  | 3,060          | 600 B          |
| `W256_256`    | 256-bit  | 32  | 256 | 32  | 4,080          | 1,056 B        |

Node width `n` sets chain preimage resistance (128, 192, or 256 bits). Message prehashes use
256-bit digests (128-bit classical collision resistance).

## Consensus WOTS+C

The `consensus` module implements epoch-registered sliding Merkle subtrees of WOTS+C one-time
vote keys allocated from a monotonic slot counter, incremental next-subtree precomputation,
cross-signature SIMD batch verification, and quorum certificates carrying one full
`VoteSignature` per participating signer.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
