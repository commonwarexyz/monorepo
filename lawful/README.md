# Formal verification

A law is a Rust function in a `lawful` module that returns `true` on every input, which
[cargo lawful](https://github.com/vicsn/cargo-lawful) extracts to Lean with Charon and Aeneas and
checks a proof of. Keep [aeneas-models](https://github.com/vicsn/aeneas-models), which holds the
proofs, beside this checkout.

```sh
cargo lawful check -p commonware-storage # the proofs of one package, or of all without -p
cargo lawful lint                        # the layout of lawful modules, and that production is upstream's
just check-lawful                        # tests, fuzz targets and proofs
```

## Targets

- [Merkle](../storage/src/merkle/lawful/README.md): range proofs and multi-proofs.
- [MMR](../storage/src/merkle/mmr/lawful/README.md) and [MMB](../storage/src/merkle/mmb/lawful/README.md): that
  they meet what the laws about proofs assume of a family.
- [QMDB](../storage/src/qmdb/lawful/README.md): keyless operations, the floor walk, index chains and
  exclusion proofs.
- [SAKE](../cryptography/src/handshake/sake/lawful/README.md): the handshake.
- [Reed-Solomon codec](../cryptography/src/reed_solomon/lawful/README.md): the encoders and decoders.
- [Reed-Solomon scheme](../coding/src/reed_solomon/lawful/README.md): commitments and decoding.
- [Fold](../parallel/src/lawful/README.md): `Sequential`'s `fold`.
- [SIMD](../simd/src/lawful/README.md): the emulated backends.
- [BLAKE3](../cryptography/blake3/src/lawful/README.md): the standalone crate's hashing.
- [BLAKE3 trees](../cryptography/src/blake3/tree/lawful/README.md): hashing across a strategy.
- [CRC-32C](../cryptography/crc/src/crc32c/lawful/README.md): the emulated implementations.

## Storage model

[PR 6129](metadata/README.md) supplies the model for the Metadata creation law and
the crash closure law checked by `cargo lawful check -p commonware-storage --part creation`.

## Executable laws awaiting proof

- [Storage interfaces](../storage/src/interfaces/lawful/README.md) cover buffers, the paged writer,
  Metadata and the fixed journal on healthy runs.

## Files

- [`STYLE.md`](STYLE.md): what the lawful modules here add to the style of cargo lawful, which gives their
  layout and how laws, doc comments and proofs are written.
- [`lawful.toml`](../lawful.toml): the pinned tools, the options of the extraction and what they assume, the
  upstream commit that production must match, and how laws are linked to production.
