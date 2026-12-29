# `commonware-evm`

A composable, **post-quantum parallel EVM L1 validator library** built on Commonware (`glue`, `qmdb`, `simplex`, `marshal`, `p2p`, `stream`, `cryptography`) and `evm2`, with **Native Account Abstraction & Post-Quantum EOA migration** and zero-friction integration with [`exoware-evm`](https://github.com/exowarexyz/monorepo/pull/348).

---

## Launch a Post-Quantum Parallel EVM L1 in ~15 Lines of Rust

```rust,ignore
use commonware_cryptography::Signer as _;
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
use commonware_evm::{
    EvmConfig, EvmNode, FnDsa512Preset, OrchestratorConfig,
    rules::{AdminValidatorPolicy, FeePolicy},
};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_utils::{NZU16, NZUsize};

let signer = PrivateKey::<FnDsa512>::from_seed(1);
let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8)))?;
let (node, consensus_handle) = EvmNode::builder(
    EvmConfig::new(initial_validators),
    FnDsa512Preset::new(signer),                            // One-line swap -> MlDsa65Preset::new(...) for FIPS 204
    AdminValidatorPolicy::from_bootstrap_spec(&admin_spec), // Counterfactual PQ admin (or any custom StakingPolicy<P>)
    strategy,
)
.with_fee_policy(FeePolicy::Eip1559CoinbaseEndOfBlock)
// Default EOA policy is strict `EoaPolicy::PqOnly` (zero classical secp256k1 origination from Block 0).
// To allow temporary classical EOA / Foundry onboarding with a mandatory sunset (max 365 days + startup warning):
// .with_eoa_policy(EoaPolicy::hybrid_until(sunset_timestamp))
.with_sink(exoware_sink)                  // Non-blocking outbox -> exoware-evm Format v0
.start(context, CacheRef::new(NZU16!(4096), NZUsize!(1024)), network, OrchestratorConfig::default())
.await?;
```

---

## Architecture

| Crate | Purpose |
| :--- | :--- |
| **`commonware-evm-rules`** (`examples/evm/rules`) | Pure, zero-runtime, zero-consensus EVM rules shared verbatim by validators and downstream `exoware-evm` RPC/tracing replicas: Osaka `Header`, `CwHooks` end-of-block tips, `StakingPolicy<P>`, `TxAaNative (0x7a)`, `IAccountManager (0x201)`, frozen-aware `ECRECOVER (0x01)`, `FNDSA512_VERIFY (0x0202)`, `MLDSA65_VERIFY (0x0203)`, and custom EIP-7702 freeze veto. |
| **`commonware-evm`** (`examples/evm`) | Runtime-agnostic validator library (`EvmNode::builder`) wiring `glue::stateful`, 3-QMDB (`AccountsQmdb`, `StorageQmdb`, `CodeQmdb`), multi-epoch `Simplex` + `Marshal` + 3× muxed QMDB state-sync resolvers, EIP-7928 proposer-built Block Access Lists with `Rayon` parallel follower verification, 64-shard authenticated mempool, and bounded non-blocking `FinalizedBlockSink` outbox. |

### Post-Quantum Consensus & P2P Presets

- **`FnDsa512Preset` (default)**: FN-DSA-512 (Falcon-512, pre-FIPS 206 `ALPHA`) Simplex consensus + **ML-KEM-768 (`BETA`)** `SakeCups` Named (`cups::Version::V1`) PQ P2P. Compact quorum certificates (~22.6 KB at `n = 50`).
- **`MlDsa65Preset`**: Finalized **NIST FIPS 204 (`BETA`)** ML-DSA-65 Simplex consensus + **ML-KEM-768** `SakeCups` Named P2P — one-line swap.
- **`Ed25519Preset`**: Classical Ed25519 preset for rapid deterministic simulation.

---

## Post-Quantum EOA Policy & Migration Guide (`PqOnly` Default → Opt-In Bounded `HybridUntil`)

By default (`EoaPolicy::PqOnly`), **no classical secp256k1 transactions are accepted from Block 0** — every account is pure post-quantum (`BootstrapPq` + `0x7a` FN-DSA-512 / ML-DSA-65) while `ECRECOVER (0x01)` continues verifying foreign bridge/attestation signatures.

Chains that want Day-1 **classical Ethereum wallet / Foundry / hardware signer** onboarding must explicitly opt into a **time-bounded migration window** via `.with_eoa_policy(EoaPolicy::hybrid_until(sunset_timestamp))` (validated at startup to be strictly within `(genesis_timestamp, genesis_timestamp + 365 days]`, emitting a startup warning, and automatically switching to strict `PqOnly` on-chain once `block.timestamp >= sunset_timestamp`). Users migrate to full post-quantum security without changing addresses:

### Phase 1 — Day-1 Classical Onboarding (Standard Ethereum Osaka)
- Send standard EIP-1559 (`0x02`), Legacy (`0x00`), EIP-2930 (`0x01`), and EIP-7702 (`0x04`) transactions with standard `KECCAK256`, `BLOCKHASH` / EIP-2935, and EIP-1559 fees.

### Phase 2 — Hybrid Post-Quantum Multisig & Session Keys
- From your existing Ethereum wallet, send a single top-level `0x02` transaction to `IAccountManager (0x0000...0201)`:
  - `addFullAccessKey(keyType = 0x10 /* FN-DSA-512 */ | 0x21 /* ML-DSA-65 */, pubkey, weight, validAfter, validUntil, popSig)`
  - Optionally add scoped `FunctionCall` session keys via `addFunctionCallKey(...)` (pinned to 1 target contract, 1..=8 explicit 4-byte selectors, `value == 0`, storage-only gas allowance where `0x201.balance == 0` always, and independent 2D parallel nonces `nonce_key == key_slot`).
  - Public keys are stored content-addressed in `CodeQmdb` under the `0xefaa01` prefix (EIP-3541 non-executable magic) with revert-safe transient-storage staging; newly registered or rotated keys become active on the next block (`N + 1`).
  - Raising `threshold > 1` immediately disables single-key classical secp256k1 bypasses (`0x00..=0x04`, EIP-7702, and `ECRECOVER`) so M-of-N multisig thresholds are strictly enforced even before full PQ freeze.

### Phase 3 — Permanent Post-Quantum Freeze (`freezeClassical()`)
- Submit a `0x7a` (`TxAaNative`) transaction **signed by non-expiring PQ key(s) meeting `threshold`** calling `IAccountManager(0x201).freezeClassical()`:
  1. Permanently disables classical secp256k1 `0x00..=0x04` transactions for your address.
  2. Atomically clears any active EIP-7702 delegation designator (`0xef0100...`) and vetoes all future EIP-7702 authorizations targeting your address.
  3. Activates frozen-aware `ECRECOVER (0x01)` so ERC-2612 `permit()`, Permit2, and Seaport reject quantum-forged secp256k1 signatures for your address without modifying deployed Solidity contracts.
  4. Continues authenticating `0x7a` PQ transactions, key rotations (`rotateKey`), and EIP-1271 `isValidSignature` over strictly disjoint domain separators (`_COMMONWARE_EVM_AA_{TX,POP,SIG}_V1`).

### Alternative — Counterfactual Post-Quantum from Block 0 (`BootstrapPq`)
- New users derive a deterministic address from `BootstrapSpec` (`keccak256("_COMMONWARE_EVM_PQ_ADDR_V1" || rlp(spec))[12..32]`), receive ETH/tokens before activation, and send one `0x7a` (`auth_mode = 0x02`) transaction to atomically deploy their PQ keys, set `frozen = true` and `nonce = 1` (preventing `CREATE`/`CREATE2` collisions), and execute their first call in one shot.

---

## Downstream Integration with `exoware-evm`

`commonware-evm` has **zero hard dependency on Exoware**. Attach a [`FinalizedBlockSink`] via `.with_sink(...)` to stream [`FinalizedBlock`]s (canonical Osaka `Header`, raw `0x00..=0x04` + `0x7a` txs, pre-recovered senders, receipts, deduplicated `StateDiff`, and 3-QMDB roots) asynchronously from the local outbox directly into `exoware-evm`'s Format v0 writer without ever blocking consensus.

---

## TypeScript / viem SDK (`examples/evm/viem`)

`@commonware/evm-viem` ([`examples/evm/viem`](./viem/README.md)) provides a drop-in **viem v2** client (`commonware` chain, `pqAccount`, `createCommonwareClient`, `migrateToPq`) and a **Wagmi / RainbowKit** EIP-1193 connector (`@commonware/evm-viem/wagmi`) so existing `sendTransaction`, `writeContract`, `deployContract`, `signMessage`, and `useWriteContract` calls work natively with `0x7a` post-quantum transactions and zero callsite changes.

---

## Verification

```bash
cargo test -p commonware-evm-rules -p commonware-evm --all-targets --all-features
cargo clippy -p commonware-evm-rules -p commonware-evm --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p commonware-evm-rules -p commonware-evm --no-deps --all-features
```
