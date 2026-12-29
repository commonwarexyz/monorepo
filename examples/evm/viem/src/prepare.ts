import {
  decodeFunctionResult,
  encodeFunctionData,
  getAddress,
  hexToBigInt,
  numberToHex,
  type AccessList,
  type Address,
  type Client,
  type Hex,
  type TransactionRequest,
} from "viem";
import {
  ACCOUNT_MANAGER_ADDRESS,
  AaAuthMode,
  TxAuthRole,
  accountManagerAbi,
  type AaAuthModeValue,
} from "./constants.js";
import { slotNonce2d } from "./codec.js";
import { FREEZE_CLASSICAL_EXECUTION_GAS, computeAaGasLimit } from "./gas.js";
import type { PqLocalAccount } from "./account.js";

/** Decoded result of `IAccountManager (0x0201).accountConfig(address)`. */
export interface OnChainAccountConfig {
  aaEnabled: boolean;
  frozen: boolean;
  threshold: number;
  fullKeyCount: number;
  pqWeight: number;
}

/** Decoded result of `IAccountManager (0x0201).getKey(address, slot)`. */
export interface OnChainKeyInfo {
  active: boolean;
  role: number;
  keyType: number;
  weight: number;
  keyId: Hex;
  target: Address;
  allowance: bigint;
}

/** Prepared transaction fields ready for `PqLocalAccount.signTransaction`. */
export interface PreparedAaTransactionRequest {
  from: Address;
  to: Address | null;
  data: Hex;
  value: bigint;
  chainId: number;
  nonce: number;
  nonceKey: number;
  authMode: AaAuthModeValue;
  bootstrapSpec: Hex;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  accessList: AccessList;
  type: "eip1559";
}

const FREEZE_CLASSICAL_SELECTOR = encodeFunctionData({
  abi: accountManagerAbi,
  functionName: "freezeClassical",
}).toLowerCase();

/** Minimal RPC requester interface satisfied by every viem `Client`. */
export interface RpcRequester {
  request(args: { method: string; params?: readonly unknown[] }): Promise<unknown>;
  chain?: { id: number };
}

/** Reads `IAccountManager (0x0201).accountConfig(account)` via `eth_call`. */
export async function readAccountConfig(
  client: RpcRequester,
  account: Address
): Promise<OnChainAccountConfig> {
  const data = encodeFunctionData({
    abi: accountManagerAbi,
    functionName: "accountConfig",
    args: [account],
  });
  const raw = (await client.request({
    method: "eth_call",
    params: [{ to: ACCOUNT_MANAGER_ADDRESS, data }, "latest"],
  })) as Hex;
  if (!raw || raw === "0x") {
    return {
      aaEnabled: false,
      frozen: false,
      threshold: 0,
      fullKeyCount: 0,
      pqWeight: 0,
    };
  }
  const [aaEnabled, frozen, threshold, fullKeyCount, pqWeight] = decodeFunctionResult({
    abi: accountManagerAbi,
    functionName: "accountConfig",
    data: raw,
  });
  return { aaEnabled, frozen, threshold, fullKeyCount, pqWeight };
}

/** Reads `IAccountManager (0x0201).getKey(account, slot)` via `eth_call`. */
export async function readAccountKey(
  client: RpcRequester,
  account: Address,
  slot: number
): Promise<OnChainKeyInfo> {
  const data = encodeFunctionData({
    abi: accountManagerAbi,
    functionName: "getKey",
    args: [account, slot],
  });
  const raw = (await client.request({
    method: "eth_call",
    params: [{ to: ACCOUNT_MANAGER_ADDRESS, data }, "latest"],
  })) as Hex;
  if (!raw || raw === "0x") {
    return {
      active: false,
      role: 0,
      keyType: 0,
      weight: 0,
      keyId: "0x0000000000000000000000000000000000000000000000000000000000000000",
      target: "0x0000000000000000000000000000000000000000",
      allowance: 0n,
    };
  }
  const [active, role, keyType, weight, keyId, target, allowance] = decodeFunctionResult({
    abi: accountManagerAbi,
    functionName: "getKey",
    data: raw,
  });
  return { active, role, keyType, weight, keyId, target, allowance };
}

/** Reads `IAccountManager (0x0201).isFrozen(account)` via `eth_call`. */
export async function readIsFrozen(client: RpcRequester, account: Address): Promise<boolean> {
  const data = encodeFunctionData({
    abi: accountManagerAbi,
    functionName: "isFrozen",
    args: [account],
  });
  const raw = (await client.request({
    method: "eth_call",
    params: [{ to: ACCOUNT_MANAGER_ADDRESS, data }, "latest"],
  })) as Hex;
  if (!raw || raw === "0x") {
    return false;
  }
  return decodeFunctionResult({
    abi: accountManagerAbi,
    functionName: "isFrozen",
    data: raw,
  });
}

/** Reads the 2D session-key nonce for `(account, nonceKey >= 1)` directly from `0x0201` storage. */
export async function read2dNonce(
  client: RpcRequester,
  account: Address,
  nonceKey: number
): Promise<bigint> {
  const slot = slotNonce2d(account, nonceKey);
  const raw = (await client.request({
    method: "eth_getStorageAt",
    params: [ACCOUNT_MANAGER_ADDRESS, slot, "latest"],
  })) as Hex;
  if (!raw || raw === "0x") {
    return 0n;
  }
  return hexToBigInt(raw);
}

/**
 * Coordinates per-`(chainId, address, nonceKey)` pending nonce reservations and serializes
 * concurrent first-transaction `BootstrapPq` activation so `Promise.all` sends only bootstrap once.
 */
export class AaLaneCoordinator {
  private readonly nextNonce = new Map<string, bigint>();
  private readonly bootstrapLocks = new Map<string, Promise<void>>();
  private readonly bootstrapReserved = new Set<string>();

  private laneKey(chainId: number, address: Address, nonceKey: number): string {
    return `${chainId}:${address.toLowerCase()}:${nonceKey}`;
  }

  private accountKey(chainId: number, address: Address): string {
    return `${chainId}:${address.toLowerCase()}`;
  }

  /** Reserves the next monotonic nonce for `(chainId, address, nonceKey)`, advancing past `chainNonce`. */
  reserveNonce(chainId: number, address: Address, nonceKey: number, chainNonce: bigint): bigint {
    const key = this.laneKey(chainId, address, nonceKey);
    const local = this.nextNonce.get(key) ?? 0n;
    const chosen = chainNonce > local ? chainNonce : local;
    this.nextNonce.set(key, chosen + 1n);
    return chosen;
  }

  /**
   * Rolls back a pre-broadcast reservation if no newer reservation has overtaken it.
   * Never call after `eth_sendRawTransaction` has already accepted the transaction.
   */
  rollbackNonce(chainId: number, address: Address, nonceKey: number, reserved: bigint): void {
    const key = this.laneKey(chainId, address, nonceKey);
    if (this.nextNonce.get(key) === reserved + 1n) {
      if (reserved === 0n) {
        this.nextNonce.delete(key);
      } else {
        this.nextNonce.set(key, reserved);
      }
    }
  }

  /** Resets local reservation for a lane (e.g. explicit manual reconciliation). */
  resetLane(chainId: number, address: Address, nonceKey: number): void {
    this.nextNonce.delete(this.laneKey(chainId, address, nonceKey));
  }

  /** Attempts to claim the single in-flight `BootstrapPq` slot for `(chainId, address)`. */
  tryClaimBootstrap(chainId: number, address: Address): boolean {
    const key = this.accountKey(chainId, address);
    if (this.bootstrapReserved.has(key)) {
      return false;
    }
    this.bootstrapReserved.add(key);
    return true;
  }

  /** Marks an in-flight `BootstrapPq` claim as finished/cleared. */
  clearBootstrapClaim(chainId: number, address: Address): void {
    this.bootstrapReserved.delete(this.accountKey(chainId, address));
  }

  /** Returns `true` if a `BootstrapPq` transaction has already been claimed for `(chainId, address)`. */
  isBootstrapClaimed(chainId: number, address: Address): boolean {
    return this.bootstrapReserved.has(this.accountKey(chainId, address));
  }

  /** Waits for any in-flight `BootstrapPq` activation on `(chainId, address)` to finish. */
  async waitForBootstrap(chainId: number, address: Address): Promise<void> {
    const pending = this.bootstrapLocks.get(this.accountKey(chainId, address));
    if (pending) {
      await pending.catch(() => undefined);
    }
  }

  /**
   * Acquires an exclusive bootstrap lock for `(chainId, address)`. Returns a release callback
   * that MUST be invoked once bootstrap finishes or fails.
   */
  async acquireBootstrapLock(chainId: number, address: Address): Promise<() => void> {
    const key = this.accountKey(chainId, address);
    while (this.bootstrapLocks.has(key)) {
      await this.bootstrapLocks.get(key)?.catch(() => undefined);
    }
    let release!: () => void;
    const lockPromise = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.bootstrapLocks.set(key, lockPromise);
    return () => {
      if (this.bootstrapLocks.get(key) === lockPromise) {
        this.bootstrapLocks.delete(key);
      }
      this.bootstrapReserved.delete(key);
      release();
    };
  }
}

/** Shared default lane coordinator used by the chain-level `prepareTransactionRequest` hook. */
export const defaultLaneCoordinator = new AaLaneCoordinator();

/** Resolves `chainId` from the request, client chain, or RPC `eth_chainId`. */
async function resolveChainId(client: RpcRequester, explicit?: number): Promise<number> {
  if (explicit !== undefined) {
    return explicit;
  }
  if (client.chain?.id !== undefined) {
    return client.chain.id;
  }
  const hex = (await client.request({ method: "eth_chainId" })) as Hex;
  return Number(hexToBigInt(hex));
}

/** Resolves EIP-1559 fee caps cleanly using `eth_getBlockByNumber("latest")` + priority fee. */
async function resolveFees(
  client: RpcRequester,
  req: Record<string, unknown>
): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }> {
  const explicitMaxFee = req.maxFeePerGas as bigint | undefined;
  const explicitPriority = req.maxPriorityFeePerGas as bigint | undefined;
  if (explicitMaxFee !== undefined && explicitPriority !== undefined) {
    return { maxFeePerGas: explicitMaxFee, maxPriorityFeePerGas: explicitPriority };
  }

  let priority = explicitPriority;
  if (priority === undefined) {
    try {
      const hex = (await client.request({ method: "eth_maxPriorityFeePerGas" })) as Hex;
      priority = hexToBigInt(hex);
    } catch {
      priority = 1_000_000_000n;
    }
  }

  let maxFee = explicitMaxFee;
  if (maxFee === undefined) {
    let baseFee = 1_000_000_000n;
    try {
      const block = (await client.request({
        method: "eth_getBlockByNumber",
        params: ["latest", false],
      })) as { baseFeePerGas?: Hex } | null;
      if (block?.baseFeePerGas) {
        baseFee = hexToBigInt(block.baseFeePerGas);
      }
    } catch {
      // Fallback to 1 gwei base fee if latest block lacks baseFeePerGas.
    }
    maxFee = (baseFee * 12n) / 10n + priority;
    if (maxFee < priority) {
      maxFee = priority;
    }
  }

  return { maxFeePerGas: maxFee, maxPriorityFeePerGas: priority };
}

/**
 * Estimates raw execution gas via `eth_estimateGas` WITHOUT passing `type: "0x7a"` or AA-only
 * fields (so `exoware-evm` executes cleanly), then adds exact protocol AA/PQ/floor overhead.
 */
export async function estimateAaTransactionGas(params: {
  client: RpcRequester;
  account: PqLocalAccount;
  authMode: AaAuthModeValue;
  to: Address | null;
  data: Hex;
  value: bigint;
  accessList: AccessList;
  executionSafetyMarginBps?: bigint;
}): Promise<bigint> {
  const { client, account, authMode, to, data, value, accessList, executionSafetyMarginBps } =
    params;

  let executionGas: bigint;
  const isFreezeCall =
    to !== null &&
    getAddress(to) === ACCOUNT_MANAGER_ADDRESS &&
    data.toLowerCase() === FREEZE_CLASSICAL_SELECTOR;

  if (isFreezeCall) {
    // Unsigned `eth_estimateGas` lacks PQ `TxAuthContext`, so `freezeClassical()` would revert
    // during standard RPC simulation. Use the deterministic precompile gas budget directly.
    executionGas = FREEZE_CLASSICAL_EXECUTION_GAS;
  } else {
    const rpcCall: Record<string, unknown> = {
      from: account.address,
      data,
    };
    if (to !== null) {
      rpcCall.to = to;
    }
    if (value > 0n) {
      rpcCall.value = numberToHex(value);
    }
    if (accessList.length > 0) {
      rpcCall.accessList = accessList;
    }
    const hex = (await client.request({
      method: "eth_estimateGas",
      params: [rpcCall],
    })) as Hex;
    executionGas = hexToBigInt(hex);
  }

  return computeAaGasLimit({
    executionGas,
    data,
    isCreate: to === null,
    accessList,
    authMode,
    signers: account.commonware.signers,
    bootstrapSpecRlp:
      authMode === AaAuthMode.BootstrapPq ? account.commonware.bootstrapSpecRlp : "0x",
    bootstrapSpec:
      authMode === AaAuthMode.BootstrapPq ? account.commonware.bootstrapSpec : undefined,
    executionSafetyMarginBps,
  });
}

/** Resolves whether `account` should use `BootstrapPq` or `Registered` based on live `0x0201` state. */
export async function resolveAccountAuthMode(
  client: RpcRequester,
  account: PqLocalAccount
): Promise<{ authMode: AaAuthModeValue; config: OnChainAccountConfig }> {
  const config = await readAccountConfig(client, account.address);
  if (config.aaEnabled) {
    return { authMode: AaAuthMode.Registered, config };
  }
  if (account.commonware.role === TxAuthRole.FunctionCall) {
    throw new Error(
      `Cannot send FunctionCall session transaction: parent account ${account.address} has not enabled Native AA yet`
    );
  }
  if (!account.commonware.bootstrapSpec) {
    throw new Error(
      `Account ${account.address} is not activated on IAccountManager (0x0201) and has no BootstrapSpec. Use a counterfactual pqAccount() or migrate first via migrateToPq().`
    );
  }
  const txCountHex = (await client.request({
    method: "eth_getTransactionCount",
    params: [account.address, "latest"],
  })) as Hex;
  if (hexToBigInt(txCountHex) !== 0n) {
    throw new Error(
      `Cannot BootstrapPq account ${account.address}: on-chain nonce is non-zero without AA enabled`
    );
  }
  const code = (await client.request({
    method: "eth_getCode",
    params: [account.address, "latest"],
  })) as Hex;
  if (code && code !== "0x") {
    throw new Error(`Cannot BootstrapPq account ${account.address}: address already has bytecode`);
  }
  return { authMode: AaAuthMode.BootstrapPq, config };
}

/**
 * Prepares any standard viem `TransactionRequest` for signing and submission as a Commonware `0x7a`
 * transaction by `account`.
 */
export async function prepareAaTransactionRequest(params: {
  client: RpcRequester | Client;
  account: PqLocalAccount;
  request: TransactionRequest & Record<string, unknown>;
  coordinator?: AaLaneCoordinator;
  reserveNonce?: boolean;
}): Promise<PreparedAaTransactionRequest> {
  const { client, account, request, coordinator, reserveNonce = false } = params;
  const req = request as Record<string, unknown>;

  if (req.blobs !== undefined || req.blobVersionedHashes !== undefined) {
    throw new Error("EIP-4844 blob transactions are not supported on Commonware 0x7a accounts");
  }
  if (req.authorizationList !== undefined) {
    throw new Error("EIP-7702 authorizationList is not supported on Commonware 0x7a accounts");
  }

  const chainId = await resolveChainId(client as RpcRequester, req.chainId as number | undefined);
  const to = (req.to ?? null) as Address | null;
  const data = ((req.data as Hex | undefined) ?? "0x") as Hex;
  const value = (req.value ?? 0n) as bigint;
  const accessList = ((req.accessList as AccessList | undefined) ?? []) as AccessList;
  const nonceKey = typeof req.nonceKey === "number" ? req.nonceKey : account.commonware.nonceKey;

  // Enforce FunctionCall session-key scope early before signing.
  if (account.commonware.role === TxAuthRole.FunctionCall) {
    if (value !== 0n) {
      throw new Error("FunctionCall session key transactions must have value == 0");
    }
    if (to === null) {
      throw new Error("FunctionCall session key transactions cannot deploy contracts");
    }
    if (data.length < 10) {
      throw new Error("FunctionCall session key transactions require a 4-byte function selector");
    }
    if (account.commonware.sessionTarget && getAddress(to) !== account.commonware.sessionTarget) {
      throw new Error(
        `FunctionCall session key is pinned to ${account.commonware.sessionTarget}, got ${to}`
      );
    }
    if (account.commonware.sessionSelectors && account.commonware.sessionSelectors.length > 0) {
      const sel = data.slice(0, 10).toLowerCase();
      const allowed = account.commonware.sessionSelectors.some((s) => s.toLowerCase() === sel);
      if (!allowed) {
        throw new Error(`FunctionCall session key does not permit selector ${sel}`);
      }
    }
  }

  const waitForPendingBootstrap = async (): Promise<void> => {
    if (!coordinator) {
      return;
    }
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      const cfg = await readAccountConfig(client as RpcRequester, account.address);
      if (cfg.aaEnabled) {
        coordinator.clearBootstrapClaim(chainId, account.address);
        return;
      }
      await new Promise((r) => setTimeout(r, 15));
    }
    coordinator.clearBootstrapClaim(chainId, account.address);
  };

  let authMode: AaAuthModeValue;
  if (typeof req.authMode === "number") {
    authMode = req.authMode as AaAuthModeValue;
  } else {
    if (reserveNonce && coordinator && coordinator.isBootstrapClaimed(chainId, account.address)) {
      await waitForPendingBootstrap();
    }
    const resolved = await resolveAccountAuthMode(client as RpcRequester, account);
    if (resolved.authMode === AaAuthMode.BootstrapPq && reserveNonce && coordinator) {
      if (coordinator.tryClaimBootstrap(chainId, account.address)) {
        authMode = AaAuthMode.BootstrapPq;
      } else {
        // Another concurrent caller won the bootstrap claim during our await; wait for activation.
        await waitForPendingBootstrap();
        const post = await resolveAccountAuthMode(client as RpcRequester, account);
        authMode = post.authMode;
      }
    } else {
      authMode = resolved.authMode;
      if (authMode === AaAuthMode.Registered && coordinator) {
        coordinator.clearBootstrapClaim(chainId, account.address);
      }
    }
  }

  const bootstrapSpec: Hex =
    authMode === AaAuthMode.BootstrapPq
      ? ((req.bootstrapSpec as Hex | undefined) ?? account.commonware.bootstrapSpecRlp)
      : "0x";

  // Resolve 1D (`nonceKey === 0`) or 2D (`nonceKey >= 1`) nonce.
  let nonceBig: bigint;
  if (req.nonce !== undefined) {
    nonceBig = typeof req.nonce === "bigint" ? req.nonce : BigInt(req.nonce as number);
  } else if (authMode === AaAuthMode.BootstrapPq) {
    nonceBig =
      reserveNonce && coordinator ? coordinator.reserveNonce(chainId, account.address, 0, 0n) : 0n;
  } else {
    const chainNonce =
      nonceKey === 0
        ? hexToBigInt(
            (await (client as RpcRequester).request({
              method: "eth_getTransactionCount",
              params: [account.address, "pending"],
            })) as Hex
          )
        : await read2dNonce(client as RpcRequester, account.address, nonceKey);
    nonceBig =
      reserveNonce && coordinator
        ? coordinator.reserveNonce(chainId, account.address, nonceKey, chainNonce)
        : chainNonce;
  }

  const { maxFeePerGas, maxPriorityFeePerGas } = await resolveFees(client as RpcRequester, req);

  // Respect explicit caller `gas`; otherwise run protocol-accurate PQ gas estimation.
  const gas =
    (req.gas as bigint | undefined) ??
    (await estimateAaTransactionGas({
      client: client as RpcRequester,
      account,
      authMode,
      to,
      data,
      value,
      accessList,
    }));

  return {
    from: account.address,
    to,
    data,
    value,
    chainId,
    nonce: Number(nonceBig),
    nonceKey,
    authMode,
    bootstrapSpec,
    gas,
    maxFeePerGas,
    maxPriorityFeePerGas,
    accessList,
    type: "eip1559",
  };
}
