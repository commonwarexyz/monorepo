import {
  createClient,
  encodeDeployData,
  encodeFunctionData,
  http,
  publicActions,
  walletActions,
  type Address,
  type Chain,
  type Hex,
  type PublicActions,
  type TransactionRequest,
  type Transport,
  type WalletActions,
  type Client,
} from "viem";
import { ACCOUNT_MANAGER_ADDRESS, AaAuthMode, TxAuthRole, accountManagerAbi } from "./constants.js";
import { computeKeyId, computePopDigest, type PqSigner } from "./crypto.js";
import {
  isPqLocalAccount,
  pqAccount,
  type PqAccountOptions,
  type PqLocalAccount,
} from "./account.js";
import { commonware, defineCommonwareChain } from "./chain.js";
import {
  AaLaneCoordinator,
  prepareAaTransactionRequest,
  readAccountConfig,
  readAccountKey,
  readIsFrozen,
  type OnChainAccountConfig,
  type OnChainKeyInfo,
  type RpcRequester,
} from "./prepare.js";

/** Options for `createCommonwareClient()`. */
export interface CreateCommonwareClientOptions {
  /** Existing `PqLocalAccount` (if omitted, created from `signer` / `seed` / `accountOptions`). */
  account?: PqLocalAccount;
  /** Single PQ signer (convenience shorthand). */
  signer?: PqSigner;
  /** 32-byte seed for deriving a default ML-DSA-65 `pqAccount`. */
  seed?: Hex | Uint8Array;
  /** Deterministic ML-DSA signing for tests (default: `false`, hedged FIPS 204). */
  deterministic?: boolean;
  /** Additional `pqAccount` options (multisig `signers`, `salt`, `threshold`, etc.). */
  accountOptions?: PqAccountOptions;
  /** Chain definition (default: `commonware`). */
  chain?: Chain;
  /** Convenience HTTP RPC URL (ignored if `transport` is supplied). */
  rpcUrl?: string;
  /** Custom viem `Transport` (default: `http(rpcUrl)`). */
  transport?: Transport;
  /** Optional shared `AaLaneCoordinator` (shared automatically with `.session(...)` children). */
  coordinator?: AaLaneCoordinator;
  /** Optional RPC polling interval in milliseconds (forwarded to viem `createClient`). */
  pollingInterval?: number;
  /** Optional timeout in milliseconds when waiting for the initial `BootstrapPq` receipt. */
  bootstrapReceiptTimeoutMs?: number;
}

/** Options for creating a scoped 2D-nonce `FunctionCall` session-key child client. */
export interface CreateSessionClientOptions {
  /** Registered session-key signer. */
  signer: PqSigner;
  /** Registered `IAccountManager (0x0201)` slot ID (`>= 1`, also used as `nonceKey`). */
  slot: number;
  /** Optional target contract pin for client-side pre-validation. */
  target?: Address;
  /** Optional allowed 4-byte selectors for client-side pre-validation. */
  selectors?: readonly Hex[];
}

/** Convenience Native AA management actions attached to every Commonware client. */
export interface CommonwareAaActions {
  /** Returns live `IAccountManager (0x0201).accountConfig(account)`. */
  getAccountConfig(account?: Address): Promise<OnChainAccountConfig>;
  /** Returns live `IAccountManager (0x0201).getKey(account, slot)`. */
  getAccountKey(slot: number, account?: Address): Promise<OnChainKeyInfo>;
  /** Returns whether `account` has frozen classical secp256k1 origination. */
  isAccountFrozen(account?: Address): Promise<boolean>;
  /** Registers a new `FullAccess` key (computes PoP signature automatically). */
  addFullAccessKey(params: {
    signer: PqSigner;
    weight?: number;
    validAfter?: number;
    validUntil?: number;
  }): Promise<Hex>;
  /** Registers a scoped 2D-nonce `FunctionCall` session key (computes PoP automatically). */
  addFunctionCallKey(params: {
    signer: PqSigner;
    target: Address;
    selectors: readonly Hex[];
    allowance: bigint;
    validAfter?: number;
    validUntil?: number;
  }): Promise<Hex>;
  /** Rotates an existing key slot to a new signer (computes PoP automatically). */
  rotateKey(params: {
    slot: number;
    newSigner: PqSigner;
    role?: 0 | 1;
    weight?: number;
  }): Promise<Hex>;
  /** Revokes an existing key slot. */
  revokeKey(slot: number): Promise<Hex>;
  /** Updates the account's `FullAccess` multisig weight threshold. */
  setThreshold(newThreshold: number): Promise<Hex>;
  /** Permanently freezes classical secp256k1 origination, EIP-7702, and `ECRECOVER`. */
  freezeClassical(): Promise<Hex>;
  /** Increases a `FunctionCall` session key's storage-only gas allowance. */
  topUpAllowance(slot: number, amount: bigint): Promise<Hex>;
  /** Reduces a `FunctionCall` session key's storage-only gas allowance. */
  withdrawAllowance(slot: number, amount: bigint): Promise<Hex>;
  /** Creates a zero-callsite-change viem child client scoped to a 2D-nonce session key. */
  session(options: CreateSessionClientOptions): CommonwareClient;
}

/** Unified viem client with standard `PublicActions`, `WalletActions`, and `CommonwareAaActions`. */
export type CommonwareClient = Client<Transport, Chain, PqLocalAccount> &
  PublicActions<Transport, Chain, PqLocalAccount> &
  WalletActions<Chain, PqLocalAccount> &
  CommonwareAaActions;

/**
 * Returns `true` iff `err` carries an explicit JSON-RPC rejection error code from the node
 * (e.g. `-32000` insufficient funds / invalid tx, `-32602` invalid params, `3` execution revert)
 * rather than an ambiguous transport/timeout/network failure where the node may have accepted the tx.
 */
function isDefiniteRpcRejection(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; depth < 8 && cur && typeof cur === "object"; depth++) {
    const obj = cur as Record<string, unknown>;
    const name = typeof obj.name === "string" ? obj.name : "";
    if (
      name === "TimeoutError" ||
      name === "HttpRequestError" ||
      name === "WebSocketRequestError"
    ) {
      return false;
    }
    if (
      typeof obj.code === "number" &&
      obj.code !== -1 &&
      ((obj.code <= -32000 && obj.code >= -32099) ||
        obj.code === -32600 ||
        obj.code === -32601 ||
        obj.code === -32602 ||
        obj.code === 3)
    ) {
      return true;
    }
    cur = obj.cause;
  }
  return false;
}

/**
 * One-line factory returning a full viem wallet + public client configured for Commonware `0x7a`
 * post-quantum transactions.
 *
 * Existing viem application code (`sendTransaction`, `writeContract`, `deployContract`,
 * `simulateContract` -> `writeContract`, `signMessage`, `signTypedData`) works with ZERO
 * callsite changes — including automatic first-tx `BootstrapPq` serialization under `Promise.all`
 * and 2D session-key nonces.
 */
export function createCommonwareClient(
  options: CreateCommonwareClientOptions = {}
): CommonwareClient {
  const chain =
    options.chain ??
    (options.rpcUrl ? defineCommonwareChain({ rpcUrl: options.rpcUrl }) : commonware);
  const account =
    options.account ??
    pqAccount({
      ...options.accountOptions,
      chainId: options.accountOptions?.chainId ?? chain.id,
      signer: options.signer ?? options.accountOptions?.signer,
      seed: options.seed ?? options.accountOptions?.seed,
      deterministic: options.deterministic ?? options.accountOptions?.deterministic,
    });
  const transport = options.transport ?? http(options.rpcUrl ?? chain.rpcUrls.default.http[0]);
  const coordinator = options.coordinator ?? new AaLaneCoordinator();

  const base = createClient({
    account,
    chain,
    transport,
    ...(options.pollingInterval !== undefined ? { pollingInterval: options.pollingInterval } : {}),
  })
    .extend(publicActions)
    .extend(walletActions);

  function resolveManagedAccount(candidate: unknown): PqLocalAccount {
    if (candidate === undefined) {
      return account;
    }
    if (isPqLocalAccount(candidate)) {
      return candidate;
    }
    if (
      typeof candidate === "string" &&
      candidate.toLowerCase() === account.address.toLowerCase()
    ) {
      // Restore our managed PqLocalAccount when callers pass `simulateContract().request`
      // (which contains `account: "0x..."` address string).
      return account;
    }
    if (
      typeof candidate === "object" &&
      candidate !== null &&
      "address" in candidate &&
      typeof (candidate as { address: unknown }).address === "string" &&
      (candidate as { address: string }).address.toLowerCase() === account.address.toLowerCase()
    ) {
      return account;
    }
    throw new Error("Unsupported external account passed to CommonwareClient");
  }

  /** Prepares, signs, and broadcasts a `0x7a` tx with per-lane FIFO serialization and bootstrap locking. */
  async function sendAaTransaction(args: Record<string, unknown>): Promise<Hex> {
    const activeAccount = resolveManagedAccount(args.account);
    const chainId = (args.chainId as number | undefined) ?? chain.id;
    const laneNonceKey =
      typeof args.nonceKey === "number" ? args.nonceKey : activeAccount.commonware.nonceKey;

    // Wait if another concurrent call is currently bootstrapping this counterfactual account.
    await coordinator.waitForBootstrap(chainId, activeAccount.address);

    // Acquire exclusive bootstrap lock when this counterfactual FullAccess account isn't active yet.
    let releaseBootstrap: (() => void) | undefined;
    if (
      activeAccount.commonware.bootstrapSpec &&
      activeAccount.commonware.role === TxAuthRole.FullAccess &&
      args.authMode !== AaAuthMode.Registered
    ) {
      const cfg = await readAccountConfig(base as unknown as RpcRequester, activeAccount.address);
      if (!cfg.aaEnabled) {
        releaseBootstrap = await coordinator.acquireBootstrapLock(chainId, activeAccount.address);
      }
    }

    try {
      // Serialize `prepare -> sign -> eth_sendRawTransaction` per `(chainId, address, nonceKey)`
      // lane so pre-broadcast failures roll back cleanly without leaving nonce gaps, while
      // separate 2D session-key lanes and separate accounts remain fully concurrent.
      const { txHash, authMode } = await coordinator.withLaneLock(
        chainId,
        activeAccount.address,
        laneNonceKey,
        async () => {
          let reservedNonce: bigint | undefined;
          let broadcastAttempted = false;
          try {
            const prepared = await prepareAaTransactionRequest({
              client: base,
              account: activeAccount,
              request: args as TransactionRequest & Record<string, unknown>,
              coordinator,
              reserveNonce: args.nonce === undefined,
            });
            if (args.nonce === undefined && prepared.nonceReserved) {
              reservedNonce = BigInt(prepared.nonce);
            }

            const serialized = await activeAccount.signTransaction(
              prepared as Parameters<PqLocalAccount["signTransaction"]>[0]
            );
            // Mark broadcast attempted BEFORE network dispatch so an ambiguous timeout/disconnect
            // after the node may have accepted the tx NEVER rolls back and reuses that nonce.
            broadcastAttempted = true;
            const hash = (await base.request({
              method: "eth_sendRawTransaction",
              params: [serialized],
            })) as Hex;
            return { txHash: hash, authMode: prepared.authMode };
          } catch (err) {
            // Roll back on pre-broadcast failures OR definite JSON-RPC rejections (e.g. -32000
            // insufficient funds / invalid tx). Preserve the reservation on ambiguous network /
            // timeout failures where the node may have already accepted the transaction.
            if (
              reservedNonce !== undefined &&
              (!broadcastAttempted || isDefiniteRpcRejection(err))
            ) {
              coordinator.rollbackNonce(
                chainId,
                activeAccount.address,
                laneNonceKey,
                reservedNonce
              );
            }
            throw err;
          }
        }
      );

      if (releaseBootstrap && authMode === AaAuthMode.BootstrapPq) {
        // Hold bootstrap lock until the activation tx is mined so queued concurrent calls
        // immediately observe `aaEnabled === true` and send as `Registered`!
        await base.waitForTransactionReceipt({
          hash: txHash,
          ...(options.bootstrapReceiptTimeoutMs !== undefined
            ? { timeout: options.bootstrapReceiptTimeoutMs }
            : {}),
        });
      }
      return txHash;
    } finally {
      if (releaseBootstrap) {
        releaseBootstrap();
      }
    }
  }

  const aaClient = base.extend((client) => ({
    async prepareTransactionRequest(args: any): Promise<any> {
      const activeAccount = resolveManagedAccount(args.account);
      return prepareAaTransactionRequest({
        client,
        account: activeAccount,
        request: args as TransactionRequest & Record<string, unknown>,
        coordinator,
      });
    },

    async signTransaction(args: any): Promise<any> {
      const activeAccount = resolveManagedAccount(args.account);
      const prepared = await prepareAaTransactionRequest({
        client,
        account: activeAccount,
        request: args as TransactionRequest & Record<string, unknown>,
        coordinator,
      });
      return activeAccount.signTransaction(
        prepared as Parameters<PqLocalAccount["signTransaction"]>[0]
      );
    },

    async sendTransaction(args: any): Promise<any> {
      return sendAaTransaction(args);
    },

    async writeContract(args: any): Promise<any> {
      const data = encodeFunctionData({
        abi: args.abi as any,
        functionName: args.functionName as any,
        args: args.args as any,
      });
      return sendAaTransaction({
        ...args,
        to: args.address as Address,
        data,
      });
    },

    async deployContract(args: any): Promise<any> {
      const data = encodeDeployData({
        abi: args.abi as any,
        bytecode: args.bytecode as Hex,
        args: args.args as any,
      });
      return sendAaTransaction({
        ...args,
        to: null,
        data,
      });
    },

    async getAccountConfig(target?: Address) {
      return readAccountConfig(client as unknown as RpcRequester, target ?? account.address);
    },

    async getAccountKey(slot: number, target?: Address) {
      return readAccountKey(client as unknown as RpcRequester, target ?? account.address, slot);
    },

    async isAccountFrozen(target?: Address) {
      return readIsFrozen(client as unknown as RpcRequester, target ?? account.address);
    },

    async addFullAccessKey(params: {
      signer: PqSigner;
      weight?: number;
      validAfter?: number;
      validUntil?: number;
    }) {
      const weight = params.weight ?? 1;
      const keyId = computeKeyId(params.signer.keyType, params.signer.publicKey);
      const pop = computePopDigest({
        chainId: chain.id,
        account: account.address,
        keyId,
        role: TxAuthRole.FullAccess,
        weight,
      });
      const popSig = await params.signer.sign(pop);
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "addFullAccessKey",
        args: [
          params.signer.keyType,
          params.signer.publicKey,
          weight,
          params.validAfter ?? 0,
          params.validUntil ?? 0,
          popSig,
        ],
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    async addFunctionCallKey(params: {
      signer: PqSigner;
      target: Address;
      selectors: readonly Hex[];
      allowance: bigint;
      validAfter?: number;
      validUntil?: number;
    }) {
      const keyId = computeKeyId(params.signer.keyType, params.signer.publicKey);
      const pop = computePopDigest({
        chainId: chain.id,
        account: account.address,
        keyId,
        role: TxAuthRole.FunctionCall,
        weight: 0,
      });
      const popSig = await params.signer.sign(pop);
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "addFunctionCallKey",
        args: [
          params.signer.keyType,
          params.signer.publicKey,
          params.target,
          params.selectors as Hex[],
          params.allowance,
          params.validAfter ?? 0,
          params.validUntil ?? 0,
          popSig,
        ],
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    async rotateKey(params: { slot: number; newSigner: PqSigner; role?: 0 | 1; weight?: number }) {
      const existing = await readAccountKey(
        client as unknown as RpcRequester,
        account.address,
        params.slot
      );
      const role = params.role ?? (existing.role as 0 | 1);
      const weight = params.weight ?? (role === TxAuthRole.FullAccess ? existing.weight || 1 : 0);
      const keyId = computeKeyId(params.newSigner.keyType, params.newSigner.publicKey);
      const pop = computePopDigest({
        chainId: chain.id,
        account: account.address,
        keyId,
        role,
        weight,
      });
      const popSig = await params.newSigner.sign(pop);
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "rotateKey",
        args: [params.slot, params.newSigner.keyType, params.newSigner.publicKey, popSig],
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    async revokeKey(slot: number) {
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "revokeKey",
        args: [slot],
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    async setThreshold(newThreshold: number) {
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "setThreshold",
        args: [newThreshold],
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    async freezeClassical() {
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "freezeClassical",
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    async topUpAllowance(slot: number, amount: bigint) {
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "topUpAllowance",
        args: [slot, amount],
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    async withdrawAllowance(slot: number, amount: bigint) {
      const data = encodeFunctionData({
        abi: accountManagerAbi,
        functionName: "withdrawAllowance",
        args: [slot, amount],
      });
      return sendAaTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data, value: 0n });
    },

    session(sessionOpts: CreateSessionClientOptions): CommonwareClient {
      const sessionAccount = pqAccount({
        address: account.address,
        signer: sessionOpts.signer,
        slot: sessionOpts.slot,
        role: TxAuthRole.FunctionCall,
        chainId: chain.id,
        sessionTarget: sessionOpts.target,
        sessionSelectors: sessionOpts.selectors,
      });
      return createCommonwareClient({
        account: sessionAccount,
        chain,
        transport,
        coordinator,
      });
    },
  }));

  return aaClient as unknown as CommonwareClient;
}
