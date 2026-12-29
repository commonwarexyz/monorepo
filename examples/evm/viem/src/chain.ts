import {
  defineChain,
  defineTransaction,
  defineTransactionReceipt,
  encodeFunctionData,
  decodeFunctionResult,
  formatTransaction,
  formatTransactionReceipt,
  recoverAddress,
  serializeTransaction,
  type Address,
  type Chain,
  type Client,
  type Hex,
  type RpcTransaction,
  type RpcTransactionReceipt,
} from "viem";
import {
  ACCOUNT_MANAGER_ADDRESS,
  DEFAULT_CHAIN_ID,
  EIP1271_MAGIC,
  TX_AA_NATIVE_TYPE_HEX,
  accountManagerAbi,
} from "./constants.js";
import { serializeAaTransaction, type TxAaNative } from "./codec.js";
import { isPqLocalAccount } from "./account.js";
import { prepareAaTransactionRequest, readAccountConfig, type RpcRequester } from "./prepare.js";

/** Options for customizing a Commonware EVM chain definition. */
export interface DefineCommonwareChainOptions {
  /** EVM chain ID (default: `13370`). */
  id?: number;
  /** Human-readable chain name (default: `"Commonware EVM"`). */
  name?: string;
  /** Default HTTP RPC URL (default: `"http://127.0.0.1:8545"`). */
  rpcUrl?: string;
  /** Optional WebSocket RPC URL. */
  wsUrl?: string;
  /** Native currency metadata (default: `ETH`, 18 decimals). */
  nativeCurrency?: { name: string; symbol: string; decimals: number };
  /** Mark as testnet (default: `true`). */
  testnet?: boolean;
}

/**
 * Verifies an EIP-1271 / PQ signature against `IAccountManager (0x0201).isValidSignature()`,
 * falling back to standard secp256k1 `recoverAddress` for non-frozen classical EOAs.
 */
export async function verifyCommonwareHash(
  client: Client,
  parameters: {
    address: Address;
    hash: Hex;
    signature: Hex | Uint8Array | { r: Hex; s: Hex; yParity?: number; v?: bigint };
  }
): Promise<boolean> {
  const { address, hash, signature } = parameters;
  if (typeof signature !== "string") {
    return false;
  }

  // Query IAccountManager (0x0201).isValidSignature(address, hash, signature).
  const data = encodeFunctionData({
    abi: accountManagerAbi,
    functionName: "isValidSignature",
    args: [address, hash, signature],
  });
  try {
    const raw = (await (client as unknown as RpcRequester).request({
      method: "eth_call",
      params: [{ to: ACCOUNT_MANAGER_ADDRESS, data }, "latest"],
    })) as Hex;
    if (raw && raw !== "0x") {
      const magic = decodeFunctionResult({
        abi: accountManagerAbi,
        functionName: "isValidSignature",
        data: raw,
      });
      if (magic.toLowerCase() === EIP1271_MAGIC) {
        return true;
      }
    }
  } catch {
    // Fall through to classical check below if precompile call fails on a non-AA mock.
  }

  // If the account is not frozen and threshold <= 1, allow standard 65-byte ECDSA fallback.
  try {
    const cfg = await readAccountConfig(client as unknown as RpcRequester, address);
    if (cfg.frozen || cfg.threshold > 1) {
      return false;
    }
    if (signature.length === 132) {
      const recovered = await recoverAddress({ hash, signature });
      return recovered.toLowerCase() === address.toLowerCase();
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Creates a viem `Chain` configured with Commonware's `0x7a` Native AA preparation hooks,
 * custom EIP-2718 serializer, `0x7a` transaction/receipt formatters, 2D-nonce replacement keys,
 * and `0x0201.isValidSignature` hash verification.
 */
export function defineCommonwareChain(options: DefineCommonwareChainOptions = {}): Chain {
  const id = options.id ?? DEFAULT_CHAIN_ID;
  const name = options.name ?? "Commonware EVM";
  const rpcUrl = options.rpcUrl ?? "http://127.0.0.1:8545";

  const transactionFormatter = defineTransaction({
    format(args: RpcTransaction & Record<string, unknown>) {
      const rawType = (args as { type?: string }).type;
      if (rawType === TX_AA_NATIVE_TYPE_HEX) {
        const base = formatTransaction({
          ...(args as unknown as Record<string, unknown>),
          type: "0x2",
        } as unknown as RpcTransaction);
        const rawNonceKey = (args as { nonceKey?: unknown }).nonceKey;
        return {
          ...base,
          type: TX_AA_NATIVE_TYPE_HEX,
          typeHex: TX_AA_NATIVE_TYPE_HEX,
          nonceKey: typeof rawNonceKey === "number" ? rawNonceKey : 0,
        };
      }
      return formatTransaction(args);
    },
  });

  const receiptFormatter = defineTransactionReceipt({
    format(args: RpcTransactionReceipt & Record<string, unknown>) {
      const rawType = (args as { type?: string }).type;
      if (rawType === TX_AA_NATIVE_TYPE_HEX) {
        const base = formatTransactionReceipt({
          ...(args as unknown as Record<string, unknown>),
          type: "0x2",
        } as unknown as RpcTransactionReceipt);
        return {
          ...base,
          type: TX_AA_NATIVE_TYPE_HEX,
        };
      }
      return formatTransactionReceipt(args);
    },
  });

  return defineChain({
    id,
    name,
    nativeCurrency: options.nativeCurrency ?? {
      name: "Ether",
      symbol: "ETH",
      decimals: 18,
    },
    rpcUrls: {
      default: {
        http: [rpcUrl],
        ...(options.wsUrl ? { webSocket: [options.wsUrl] } : {}),
      },
    },
    testnet: options.testnet ?? true,
    prepareTransactionRequest: [
      async (args, { client }) => {
        const candidateAccount = args.account ?? client.account;
        if (!isPqLocalAccount(candidateAccount)) {
          return undefined;
        }
        // Chain-level preparation is intentionally pure & side-effect-free (does not mutate local
        // nonce reservations or bootstrap claims without a post-broadcast rollback hook). For
        // concurrent `Promise.all` sends and serialized first-tx bootstrap, use
        // `createCommonwareClient()`.
        const prepared = await prepareAaTransactionRequest({
          client,
          account: candidateAccount,
          request: args as Record<string, unknown>,
          reserveNonce: false,
        });
        return {
          ...args,
          ...prepared,
          gasPrice: undefined,
          account: candidateAccount,
        } as typeof args;
      },
      { runAt: ["beforeFillParameters"] },
    ],
    serializers: {
      transaction(transaction, signature) {
        const txAny = transaction as Record<string, unknown>;
        if (
          txAny.type === TX_AA_NATIVE_TYPE_HEX ||
          (typeof txAny.authMode === "number" && Array.isArray(txAny.signers))
        ) {
          return serializeAaTransaction(txAny as unknown as TxAaNative);
        }
        return serializeTransaction(transaction, signature);
      },
    },
    formatters: {
      transaction: transactionFormatter,
      transactionReceipt: receiptFormatter,
    },
    transactionReplacement: {
      getKey(transaction) {
        const txAny = transaction as Record<string, unknown>;
        const nonceKey = typeof txAny.nonceKey === "number" ? txAny.nonceKey : 0;
        return `${nonceKey}:${transaction.nonce}`;
      },
    },
    verifyHash: verifyCommonwareHash,
  });
}

/** Default local Commonware EVM chain (`chainId = 13370`, `http://127.0.0.1:8545`). */
export const commonware: Chain = defineCommonwareChain();
