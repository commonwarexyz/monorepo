# commonware-cryptography-keccak

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-keccak.svg)](https://crates.io/crates/commonware-cryptography-keccak)
[![Docs.rs](https://docs.rs/commonware-cryptography-keccak/badge.svg)](https://docs.rs/commonware-cryptography-keccak)

The 24-round `Keccak-f[1600]` permutation and the SHAKE128, SHAKE256, SHA3-256 and SHA3-512
functions built on it (FIPS 202). The crate supports `no_std` with default features disabled.

## SHA3-256

`hash` hashes a byte slice. `hash_parts` (also available as `sha3_256`) hashes the
concatenation of borrowed slices. `Hasher` accepts incremental updates. Its `finalize`
method returns a snapshot, so you can continue the message or call `reset`.

`hash_pair_parts` hashes two multipart messages. `hash_many` writes one digest per
input in order. Independent messages can share a SIMD permutation. The caller
supplies the output buffer.

`commonware_cryptography::Sha3_256` implements the Commonware `Hasher` trait and
uses the caller's `Strategy` to schedule batches. It returns a fresh hasher with
the digest on finalization. Ethereum's `Keccak256` uses a different padding suffix.

## SHAKE and low-level operations

Use `Shake` to absorb a message in parts and read any number of output bytes. The
`shake256` helper hashes the concatenation of its inputs. Both APIs apply the domain
suffix and padding. To hash on a selected SIMD backend, pass
`Sha3 { parts, output }` to `simd.execute`. A 32-byte output selects SHA3-256 and
a 64-byte output selects SHA3-512.

The raw permutation takes 25 words. Schemes that prepare their own blocks also supply
their own padding. Choose the entry point by how the states are stored.

- `permute` operates on one scalar state.
- `permute_many` operates on one independent state per 64-bit SIMD lane.
- On Armv9, `permute_hybrid` takes two vector lanes and a separate scalar state.
- On Armv9, `permute_three` updates three adjacent columns of a word-by-state array.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
