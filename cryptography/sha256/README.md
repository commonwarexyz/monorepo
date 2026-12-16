# commonware-cryptography-sha256

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-sha256.svg)](https://crates.io/crates/commonware-cryptography-sha256)
[![Docs.rs](https://docs.rs/commonware-cryptography-sha256/badge.svg)](https://docs.rs/commonware-cryptography-sha256)

Hash SHA-256 messages without allocating. All backends produce the same 32-byte
digest. With `std`, `commonware-simd` selects a backend at runtime. With default
features disabled, it uses the target features enabled at compile time.

## Messages

- `hash` takes a byte slice. `hash_parts` hashes the concatenation of borrowed
  slices, including empty slices. Part boundaries add no bytes.
- `Hasher` accepts incremental updates. `finalize` returns a snapshot, so the
  same state can absorb more input or be reset.
- `hash_pair_parts` interleaves two matching Merkle parents. Other shapes hash
  independently.
- `hash_many` writes one digest per input in order. Equal-length neighbors can
  share a padding layout. The caller supplies the output slice.

The `commonware_cryptography::sha256::native::Sha256` adapter implements
`commonware_cryptography::Hasher`. Its `Strategy` can distribute independent
messages across workers. The blocks of one message form a single chain.

## Backends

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

## Block compression

Callers building their own padded blocks supply the chaining words and the
64-byte blocks, including any padding and length field.

- `compress_many` processes one state per 32-bit SIMD lane. On x86v4c,
  `compress_many_x86_v4c` uses AVX-512 ternary logic for the same layout.
- `compress_neon` and `compress_sha_ni` interleave independent streams using Arm and
  x86 SHA-256 instructions. Each stream occupies two four-word state registers.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
