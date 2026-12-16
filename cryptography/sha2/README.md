# commonware-cryptography-sha2

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-sha2.svg)](https://crates.io/crates/commonware-cryptography-sha2)
[![Docs.rs](https://docs.rs/commonware-cryptography-sha2/badge.svg)](https://docs.rs/commonware-cryptography-sha2)

Hash SHA-256 and SHA-512 messages without allocating. The `sha256` and `sha512`
modules return 32-byte and 64-byte digests respectively.
With `std`, `commonware-simd` selects a backend at runtime. With default
features disabled, it uses the target features enabled at compile time.

```rust
use commonware_cryptography_sha2::{sha256, sha512};

let parts: &[&[u8]] = &[b"ab", b"c"];
assert_eq!(sha256::hash_parts(parts), sha256::hash(b"abc"));
assert_eq!(sha512::hash_parts(parts), sha512::hash(b"abc"));
```

## Messages

- `hash` takes a byte slice. `hash_parts` hashes the concatenation of borrowed
  slices, including empty slices. Part boundaries add no bytes.
- `Hasher` accepts incremental updates. `finalize` returns a snapshot, so the
  same state can absorb more input or be reset.
- `hash_pair_parts` hashes two multipart inputs and returns both digests in order.
  Matching Merkle parents can share a compression loop.
- `hash_many` writes one digest per input in order. Equal-length neighbors can
  share a padding layout. The caller supplies the output slice.

For a shared prefix, `sha512::Hasher::finalize_many` produces one digest for
each suffix. If the prefix ends at a 128-byte block boundary, the batch
starts at its saved chaining state. Other prefixes retain their partial
block and finish each message individually.

## SHA-256

| Profile | One stream or a pair | Equal-length batches |
|---|---|---|
| x86v4c | SHA-NI | AVX-512 across 16 messages or SHA-NI pairs |
| NEON and Armv9 | Arm SHA2 | Up to four interleaved streams |
| Other | Portable compression | One message at a time |

The Merkle paths load the position and child digests directly from their
slices. The number on each row is the total message length in bytes.

```text
 BMT leaf   36    position[4]  digest[32]
 MMR leaf   40    position[8]  digest[32]
 BMT node   64                 left[32]  right[32]
 MMR node   72    position[8]  left[32]  right[32]
```

An eight-byte QMDB position and the first 56 bytes of an operation fill one
block. Fixed updates with 32-byte keys and values take 73 bytes for an unordered
update and 105 bytes when the next key is present.

### Block compression

Callers building their own padded blocks supply the chaining words and the
64-byte blocks, including any padding and length field.

- `compress_many` processes one state per 32-bit SIMD lane. On x86v4c,
  `compress_many_x86_v4c` uses AVX-512 ternary logic for the same layout.
- `compress_neon` and `compress_sha_ni` interleave independent streams using Arm and
  x86 SHA-256 instructions. Each stream occupies two four-word state registers.

## SHA-512

A block holds sixteen big-endian 64-bit words. The last 16 bytes of the
padded message encode the original bit length. A tail of 112 bytes or more
therefore needs two blocks.

| Profile | One stream | Equal-length batches |
|---|---|---|
| x86v4c | Two schedule words at a time | AVX-512 across eight messages |
| Armv9 | Arm SHA-512 instructions | Two interleaved streams |
| Other | Portable compression | One message at a time |

`sha512::compress_many` advances one block per 64-bit lane. Each vector
holds the same word from all messages. Callers supply any padding.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
