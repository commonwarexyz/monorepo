# commonware-cryptography-wots-c

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-wots-c.svg)](https://crates.io/crates/commonware-cryptography-wots-c)
[![Docs.rs](https://docs.rs/commonware-cryptography-wots-c/badge.svg)](https://docs.rs/commonware-cryptography-wots-c)

WOTS+C signs one message per key. Use a chain of keys for ordered records or register
Merkle roots for a fixed number of consensus votes. Each profile supports BLAKE3,
SHA-256 and SHA3-256 through `commonware-simd`.

For authenticated streams and broadcast, see [commonware-stream-wots-c](../../stream/wots-c/README.md).

## Parameter Sets

| Parameter Set | Node bits | `n` | `w` | `l` | Target Sum `S` | Signature Size |
|---------------|----------|-----|-----|-----|----------------|----------------|
| `W512`        | 128-bit  | 16  | 512 | 14  | 4,900          | 240 B          |
| `W256`        | 128-bit  | 16  | 256 | 16  | 2,585          | 272 B          |
| `W256Balanced`| 128-bit  | 16  | 256 | 16  | 2,040          | 272 B          |
| `W16`         | 128-bit  | 16  | 16  | 32  | 240            | 528 B          |
| `W256_192`    | 192-bit  | 24  | 256 | 24  | 3,060          | 600 B          |
| `W256_256`    | 256-bit  | 32  | 256 | 32  | 4,080          | 1,056 B        |

A signature carries an `n`-byte salt and `l` chain nodes of `n` bytes each. The chain
digits sum to `S`. Verification performs `l * (w - 1) - S` steps on a valid signature.
All profiles prehash the message to 256 bits, so classical collision resistance is at
most 128 bits even with wider nodes.

A chained signature adds the next public key (`n` bytes). The signer binds that key to
the message and derives the salt prefix from the current secret key and the resulting
digest. A chained signature takes 288 bytes with `W256` or `W256Balanced`.

## Consensus WOTS+C

Each new vote spends the next one-time key and includes a path to a registered root.
Persist the signed vote before publishing it. On restart, recover the highest spent
slot before signing again. Retries must reuse the original vote. A quorum certificate
carries one full `VoteSignature` per signer, and verification can batch chains across votes.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
