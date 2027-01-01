# commonware-evm-rules

Validate and execute native account and host-defined transactions with
the same rules on validators and replay hosts. This crate owns the transaction types,
account manager, validator registry, fees, headers and receipts. It runs over
an EVM database supplied by the caller. The crate is
[ALPHA](https://github.com/commonwarexyz/monorepo#stability) and requires
Rust 1.100 or newer.

The chain uses Osaka instructions with EIP-7702 disabled. It accepts no
Ethereum externally owned account transactions. The standard precompiles
are SHA-256, RIPEMD-160, identity, modular exponentiation and BLAKE2f.
The [account key table](../README.md#account-keys) lists the supported
post-quantum signers and their wire bytes.

Build a native transaction as `TxAaNative`, sign it and pass the finished
value to `CwTxEnvelope::from`. The envelope keeps the transaction immutable
so decoding workers can compute its signing digest and storage addresses
in parallel. The EVM reads the live key IDs, permissions and spending
positions when it executes the transaction. Use `as_aa_native()` to
inspect the signed fields.

The host chooses an `Extension` in `CwBlockEnv`. The default,
`NATIVE_AA`, installs the wallet and signature precompiles with the
`0x7a` handler. To combine it with a new type, delegate the relevant
envelopes to its decoder and call its configuration function from your
own. Give that combination a unique ID. Decode with `Extension::decode_custom`
so the result is bound to the correct implementation.

```text
decoder       check framing, type, chain and signed fields
handler       validate sender, nonce and funds
              submit required witnesses for verification
              prepay --> run the call --> settle fees
```

Use `evm::prepaid_handler` with standard evm2 preparation and `CwHooks`.
For a custom authorization, call `evm::with_paid_list` after consuming
the nonce and charging gas. When lists are required, an undeclared read
halts the call, consumes the full gas limit and preserves authorization.
Use `evm::with_list` for unpaid checks, where a denial must reject the
transaction. Supply the parent and preceding writes through the database.
The signed list carries no values and cannot share an overlay with a
separate block read list.

Read a mutable signing key with `signing_key`. The returned storage
handle updates the EVM journal. During admission the nonce queue carries
the key forward, including across transactions that only read it.
Use this for authorization state that survives a failed user call.
The [validator guide](../README.md#signing-ahead-of-execution) shows
the queue and its checks.

For historical replay use the rules selected by the parent, including
the fee policy, extension, state price and access requirement. The
[extension tests](../tests/extension.rs) show a custom transaction and
precompile alongside native wallets.

The validator manager at `0x0200` registers names, peer credentials and
[proposer eligibility](../README.md#validator-names-roles-and-keys).
Validators vote. Only eligible proposers may register a transaction relay.
Secondary peers can connect over P2P without a voting seat.
Stateless schemes such as Falcon-512 use `AdminValidatorPolicy::new`
directly. They require no per-epoch registration.

A WOTS+C chain also accepts roots signed by each validator's SLH-DSA key.
Use the chain's tree layout with `AdminValidatorPolicy::with_wots` and set
`CwBlockEnv::epoch` to the epoch of the transaction being executed.
`staking::voting::transaction` wraps one signed record for the next epoch.
It fixes the sender, gas limit, access list and zero-value call to `0x0200`.
The registry checks the validator's identity and epoch tag during admission
and execution. The transaction consumes gas without charging a wallet.

For the validator, consensus and authenticated storage, see
[commonware-evm](https://github.com/commonwarexyz/monorepo/tree/main/evm).
