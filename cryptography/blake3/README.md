# commonware-cryptography-blake3

Pure-Rust, `#![forbid(unsafe_code)]` implementation of the BLAKE3 cryptographic hash
function built on `commonware-simd`.

Supports standard hashing, keyed hashing, key derivation, arbitrary-length XOF output,
Merkle subtree `hazmat` primitives, and SIMD-batched `hash_many`, `hash_pairs`, and
`hash_chains` across AVX-512, AVX2, Armv9 SVE2 (`XAR`), NEON, and scalar targets.
