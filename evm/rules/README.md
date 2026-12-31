# commonware-evm-rules

Validate and execute Ethereum and native account transactions with the same
rules on validators and replay hosts. This crate owns the transaction types,
account manager, validator registry, fees, headers and receipts. It runs over
an EVM database supplied by the caller. The crate is
[ALPHA](https://github.com/commonwarexyz/monorepo#stability) and requires
Rust 1.100 or newer.

Build a native transaction as `TxAaNative`, sign it and pass the finished
value to `CwTxEnvelope::from`. The envelope keeps the transaction immutable
so decoding workers can compute its signing digest and storage addresses
in parallel. The EVM reads the live key IDs, permissions and spending
positions when it executes the transaction. Use `as_aa_native()` to
inspect the signed fields.

For the validator, consensus and authenticated storage, see
[commonware-evm](https://github.com/commonwarexyz/monorepo/tree/main/evm).
