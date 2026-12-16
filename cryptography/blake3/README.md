# commonware-cryptography-blake3

BLAKE3 cryptographic hash function built on `commonware-simd`.

Supports standard hashing, keyed hashing, key derivation, arbitrary-length XOF output,
Merkle subtree `hazmat` primitives, and SIMD-batched `hash_many`, `hash_pairs`, and
`hash_chains` across AVX-512, AVX2, Armv9 SVE2 (`XAR`), NEON, and scalar targets.

`KeyedBlocks` hashes batches of 64-byte messages with one key per SIMD lane.
Supply the trailing words that vary between calls. Leading zeros count toward
the 64 bytes. Each lane returns the first 64 bytes of keyed BLAKE3 output.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
