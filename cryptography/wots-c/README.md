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
| `W256`        | 128-bit  | 16  | 256 | 16  | 2,585          | 272 B          |
| `W256Balanced`| 128-bit  | 16  | 256 | 16  | 2,040          | 272 B          |
| `W16`         | 128-bit  | 16  | 16  | 32  | 240            | 528 B          |
| `W256_192`    | 192-bit  | 24  | 256 | 24  | 3,060          | 600 B          |
| `W256_256`    | 256-bit  | 32  | 256 | 32  | 4,080          | 1,056 B        |

## Consensus WOTS+C

The `consensus` module implements epoch-registered Merkle vote trees (two leaves per view:
`Notarize` WOTS+C key and `Nullify`/`Finalize` preimage-reveal commitment), lookahead
precomputation, cross-signature SIMD batch verification, and self-contained compact
finalization certificates (`f+1` full WOTS+C signatures plus `f` reveal-only entries).
