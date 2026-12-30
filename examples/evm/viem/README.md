# `@commonware/evm-viem`

The client signs native `0x7a` transactions and exposes a Wagmi connector.
It requires an RPC service with the Commonware account manager, state-backed
submission and native receipts.

Use `createSlhDsaShake128sSigner({ seed })` with a 48-byte seed for
SLH-DSA-SHAKE-128s, or omit the seed to generate one. The default ML-DSA-65
signer uses a 32-byte seed. WOTS+C payments use the
[Rust wallet](../rules/src/aa/wots/wallet.rs) and a durable reservation
journal. The TypeScript codec can read and serialize signed WOTS+C payments.

## Quickstart

### 1. Brand-new PQ-from-Block-0 account

```ts
import { createWalletClient, http, parseEther } from "viem";
import { commonware, createCommonwareClient, pqAccount } from "@commonware/evm-viem";

// Option A: Standard viem createWalletClient
const account = pqAccount({ seed }); // ML-DSA-65 (NIST FIPS 204, pure JS, zero WASM)
const wallet = createWalletClient({ account, chain: commonware, transport: http(rpcUrl) });

// Option B: 1-line factory (also handles concurrent Promise.all first-tx bootstrap + 2D sessions)
const client = createCommonwareClient({ seed, rpcUrl });

// Every standard viem call works unchanged:
await client.sendTransaction({ to, value: parseEther("1") });
await client.writeContract({ address: token, abi: erc20Abi, functionName: "transfer", args: [to, 100n] });
await client.deployContract({ abi, bytecode, args });
await client.signMessage({ message: "Hello PQ EVM" });
```

### 2. Scoped 2D-nonce session keys (also zero callsite changes)

```ts
const session = client.session({ signer: sessionSigner, slot: 3, target: gameAddr });
await session.writeContract({ address: gameAddr, abi: gameAbi, functionName: "move", args: [42] });
```

### 3. One-call classical EOA migration (same `0x...` address)

```ts
import { createMlDsa65Signer, migrateToPq } from "@commonware/evm-viem";

const { client: pqWallet } = await migrateToPq({
  walletClient: existingWalletClient,
  signer: createMlDsa65Signer(),
  freeze: true,
});
// pqWallet controls the exact same 0x... address, now permanently PQ-frozen!
```

### 4. Wagmi / RainbowKit React apps (1-line config change)

```ts
import { createConfig, http } from "wagmi";
import { commonware, commonwareConnector } from "@commonware/evm-viem/wagmi";

export const config = createConfig({
  chains: [commonware],
  connectors: [commonwareConnector()],
  transports: { [commonware.id]: http() },
});
```

## Verification

```bash
npm ci
npm run ci
```
