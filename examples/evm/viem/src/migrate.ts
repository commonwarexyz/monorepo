import {
  encodeFunctionData,
  getAddress,
  hexToBigInt,
  type Address,
  type Chain,
  type Hex,
  type Transport,
  type WalletClient,
} from "viem";
import {
  ACCOUNT_MANAGER_ADDRESS,
  TxAuthRole,
  accountManagerAbi,
  isPostQuantumKeyType,
} from "./constants.js";
import { computeKeyId, computePopDigest, type PqSigner } from "./crypto.js";
import { pqAccount, type PqLocalAccount } from "./account.js";
import { commonware } from "./chain.js";
import { createCommonwareClient, type CommonwareClient } from "./client.js";
import { readAccountConfig, readAccountKey, readIsFrozen, type RpcRequester } from "./prepare.js";

/** Progress stages emitted during `migrateToPq()`. */
export type MigrateStage =
  | "checking_state"
  | "registering_pq_key"
  | "waiting_activation"
  | "freezing_classical"
  | "complete";

/** Options for the one-call resumable `migrateToPq()` migration flow. */
export interface MigrateToPqOptions {
  /** Existing classical viem `WalletClient` (e.g. injected browser wallet, hardware signer, or local key). */
  walletClient: WalletClient;
  /** New post-quantum `FullAccess` signer to bind to the existing address. */
  signer: PqSigner;
  /** Optional public/RPC client used for reads and waiting on receipts (defaults to `walletClient`). */
  publicClient?: RpcRequester;
  /** Target Commonware chain (defaults to `walletClient.chain ?? commonware`). */
  chain?: Chain;
  /** Optional transport for the returned PQ client (defaults to the wallet/public client transport). */
  transport?: Transport;
  /** Whether to execute `freezeClassical()` after key activation (default: `true`). */
  freeze?: boolean;
  /** Weight assigned to the new PQ `FullAccess` key (default: `1`). */
  weight?: number;
  /** Polling interval in ms when waiting for block `N + 1` key activation (default: `250`). */
  pollIntervalMs?: number;
  /** Maximum attempts while waiting for block `N + 1` activation (default: `120`). */
  maxPollAttempts?: number;
  /** Optional progress callback for UI status updates. */
  onProgress?: (stage: MigrateStage, detail?: string) => void;
}

/** Result returned by `migrateToPq()`. */
export interface MigrateToPqResult {
  /** Drop-in viem PQ client controlling the EXACT SAME `0x...` address via `0x7a`. */
  client: CommonwareClient;
  /** The bound `PqLocalAccount` for the migrated address. */
  account: PqLocalAccount;
  /** Assigned `IAccountManager (0x0201)` key slot ID. */
  slot: number;
  /** Transaction hash of `addFullAccessKey` (`undefined` if resumed after key was already registered). */
  registerTxHash?: Hex;
  /** Transaction hash of `freezeClassical()` (`undefined` if `freeze: false` or already frozen). */
  freezeTxHash?: Hex;
  /** Final on-chain `isFrozen(address)` state. */
  frozen: boolean;
}

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForBlockNumber(
  rpc: RpcRequester,
  targetBlock: bigint,
  pollIntervalMs: number,
  maxAttempts: number
): Promise<void> {
  for (let i = 0; i < maxAttempts; i++) {
    const raw = (await rpc.request({ method: "eth_blockNumber" })) as Hex;
    if (hexToBigInt(raw) >= targetBlock) {
      return;
    }
    await sleep(pollIntervalMs);
  }
  throw new Error(`Timed out waiting for block ${targetBlock} (key activation at N + 1)`);
}

async function waitForReceipt(
  rpc: RpcRequester,
  hash: Hex,
  pollIntervalMs: number,
  maxAttempts: number
): Promise<{ blockNumber: bigint; status: string }> {
  for (let i = 0; i < maxAttempts; i++) {
    const receipt = (await rpc.request({
      method: "eth_getTransactionReceipt",
      params: [hash],
    })) as { blockNumber: Hex; status: Hex } | null;
    if (receipt) {
      return {
        blockNumber: hexToBigInt(receipt.blockNumber),
        status: receipt.status,
      };
    }
    await sleep(pollIntervalMs);
  }
  throw new Error(`Timed out waiting for transaction receipt ${hash}`);
}

async function findRegisteredSlot(
  rpc: RpcRequester,
  address: Address,
  keyId: Hex,
  maxScanSlots: number
): Promise<number | undefined> {
  const limit = Math.max(maxScanSlots, 16);
  for (let slot = 1; slot <= limit; slot++) {
    const info = await readAccountKey(rpc, address, slot);
    if (info.active && info.keyId.toLowerCase() === keyId.toLowerCase()) {
      return slot;
    }
  }
  return undefined;
}

/**
 * Migrates an existing classical Ethereum EOA (browser wallet, hardware signer, or local key) to a
 * post-quantum-frozen Commonware account at the **exact same `0x...` address** in one resumable
 * call.
 *
 * Steps executed automatically:
 * 1. Inspects on-chain `accountConfig` and `getKey` (resumes cleanly if key is already registered).
 * 2. Computes PoP (`DOMAIN_AA_POP`) and sends standard `0x02` `0x0201.addFullAccessKey` through
 *    the user's existing `walletClient` (the classical wallet never needs to understand `0x7a`).
 * 3. Waits for block `N + 1` activation and verifies the installed `key_id` on-chain.
 * 4. Signs and sends a `0x7a` `Registered` `freezeClassical()` tx with `signer` (when `freeze: true`).
 * 5. Verifies `isFrozen(address)` and returns a ready-to-use `CommonwareClient`.
 */
export async function migrateToPq(options: MigrateToPqOptions): Promise<MigrateToPqResult> {
  const {
    walletClient,
    signer,
    freeze = true,
    weight = 1,
    pollIntervalMs = 250,
    maxPollAttempts = 120,
    onProgress,
  } = options;

  if (!isPostQuantumKeyType(signer.keyType)) {
    throw new Error("migrateToPq() requires a post-quantum signer (FN-DSA or ML-DSA)");
  }

  const rpc = (options.publicClient ?? walletClient) as unknown as RpcRequester;
  const chain = options.chain ?? walletClient.chain ?? commonware;

  let rawAddress = walletClient.account?.address;
  if (!rawAddress) {
    const accounts = (await walletClient.request({ method: "eth_accounts" })) as Address[];
    rawAddress = accounts[0];
  }
  if (!rawAddress) {
    throw new Error("walletClient has no connected account");
  }
  const address = getAddress(rawAddress);
  const keyId = computeKeyId(signer.keyType, signer.publicKey);

  onProgress?.("checking_state", `Checking on-chain AA state for ${address}`);
  let cfg = await readAccountConfig(rpc, address);
  let slot = cfg.aaEnabled
    ? await findRegisteredSlot(rpc, address, keyId, cfg.fullKeyCount + 8)
    : undefined;

  let registerTxHash: Hex | undefined;

  if (slot === undefined) {
    if (cfg.frozen) {
      throw new Error(
        `Account ${address} is already PQ-frozen and does not contain this signer's key`
      );
    }
    onProgress?.("registering_pq_key", "Submitting addFullAccessKey via existing wallet");
    const pop = computePopDigest({
      chainId: chain.id,
      account: address,
      keyId,
      role: TxAuthRole.FullAccess,
      weight,
    });
    const popSig = await signer.sign(pop);
    const data = encodeFunctionData({
      abi: accountManagerAbi,
      functionName: "addFullAccessKey",
      args: [signer.keyType, signer.publicKey, weight, 0, 0, popSig],
    });

    // Send via the classical walletClient (standard EIP-1559 0x02 tx — works with any Ethereum wallet).
    registerTxHash = await walletClient.sendTransaction({
      account: walletClient.account ?? address,
      chain,
      to: ACCOUNT_MANAGER_ADDRESS,
      data,
      value: 0n,
    });

    const regReceipt = await waitForReceipt(rpc, registerTxHash, pollIntervalMs, maxPollAttempts);
    if (regReceipt.status !== "0x1") {
      throw new Error(`addFullAccessKey transaction reverted (${registerTxHash})`);
    }

    onProgress?.(
      "waiting_activation",
      `Waiting for block ${regReceipt.blockNumber + 1n} key activation`
    );
    await waitForBlockNumber(rpc, regReceipt.blockNumber + 1n, pollIntervalMs, maxPollAttempts);

    cfg = await readAccountConfig(rpc, address);
    slot = await findRegisteredSlot(rpc, address, keyId, cfg.fullKeyCount + 8);
    if (slot === undefined) {
      throw new Error(
        `Key registration succeeded (${registerTxHash}), but keyId ${keyId} was not found on 0x0201`
      );
    }
  }

  const migratedAccount = pqAccount({
    address,
    signer,
    slot,
    chainId: chain.id,
  });

  const pqClient = createCommonwareClient({
    account: migratedAccount,
    chain,
    transport:
      options.transport ??
      // Reuse the same underlying RPC requester via custom transport so mock & live transports work seamlessly.
      ((() => ({
        config: {
          key: "commonware-migrated",
          name: "Commonware Migrated",
          request: rpc.request.bind(rpc),
          retryCount: 0,
          retryDelay: 0,
          timeout: 10_000,
          type: "custom",
        },
        request: rpc.request.bind(rpc),
        value: undefined,
      })) as unknown as Transport),
  });

  let freezeTxHash: Hex | undefined;
  let frozen = cfg.frozen;

  if (freeze && !frozen) {
    const requiredThreshold = Math.max(cfg.threshold, 1);
    const registeredKey = await readAccountKey(rpc, address, slot);
    if (!registeredKey.active || registeredKey.weight < requiredThreshold) {
      throw new Error(
        `Cannot freezeClassical() with single signer at slot ${slot} (weight ${registeredKey.weight} < account threshold ${requiredThreshold}); pass freeze: false and freeze with a multisig pqAccount()`
      );
    }
    onProgress?.("freezing_classical", "Freezing classical ECDSA via PQ-signed 0x7a transaction");
    freezeTxHash = await pqClient.freezeClassical();
    const freezeReceipt = await waitForReceipt(rpc, freezeTxHash, pollIntervalMs, maxPollAttempts);
    if (freezeReceipt.status !== "0x1") {
      throw new Error(`freezeClassical() transaction reverted (${freezeTxHash})`);
    }
    frozen = await readIsFrozen(rpc, address);
    if (!frozen) {
      throw new Error("freezeClassical() mined, but isFrozen(address) is still false");
    }
  }

  onProgress?.("complete", frozen ? "Account is permanently PQ-frozen" : "PQ key registered");
  return {
    client: pqClient,
    account: migratedAccount,
    slot,
    registerTxHash,
    freezeTxHash,
    frozen,
  };
}
