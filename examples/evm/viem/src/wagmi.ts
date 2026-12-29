import { hexToBigInt, numberToHex, type Address, type Chain, type Hex, type Transport } from "viem";
import { commonware } from "./chain.js";
import {
  createCommonwareClient,
  type CommonwareClient,
  type CreateCommonwareClientOptions,
} from "./client.js";
import { estimateAaTransactionGas, resolveAccountAuthMode, type RpcRequester } from "./prepare.js";

/** Standard EIP-1193 provider interface compatible with Wagmi, RainbowKit, and ethers/viem `custom()`. */
export interface Eip1193Provider {
  request(args: {
    method: string;
    params?: readonly unknown[] | Record<string, unknown>;
  }): Promise<unknown>;
  on(event: string, listener: (...args: unknown[]) => void): void;
  removeListener(event: string, listener: (...args: unknown[]) => void): void;
}

/** Options for creating an EIP-1193 provider or Wagmi connector backed by a Commonware PQ wallet. */
export interface CommonwareProviderOptions extends CreateCommonwareClientOptions {
  /** Optional pre-built `CommonwareClient`. */
  client?: CommonwareClient;
}

/**
 * Creates a genuine EIP-1193 provider backed by a Commonware PQ wallet client.
 *
 * Translates `eth_sendTransaction`, `eth_signTransaction`, `personal_sign`, `eth_signTypedData_v4`,
 * and `eth_estimateGas` into native `0x7a` post-quantum operations while forwarding all standard
 * read methods to the underlying RPC transport.
 */
export function createCommonwareProvider(options: CommonwareProviderOptions = {}): Eip1193Provider {
  const client = options.client ?? createCommonwareClient(options);
  const listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  return {
    on(event: string, listener: (...args: unknown[]) => void) {
      let set = listeners.get(event);
      if (!set) {
        set = new Set();
        listeners.set(event, set);
      }
      set.add(listener);
    },

    removeListener(event: string, listener: (...args: unknown[]) => void) {
      listeners.get(event)?.delete(listener);
    },

    async request({ method, params }): Promise<unknown> {
      const list = Array.isArray(params) ? params : [];

      switch (method) {
        case "eth_accounts":
        case "eth_requestAccounts":
          return [client.account.address];

        case "eth_chainId":
          return numberToHex(client.chain.id);

        case "net_version":
          return String(client.chain.id);

        case "eth_sendTransaction": {
          const tx = (list[0] ?? {}) as Record<string, unknown>;
          return client.sendTransaction(
            parseRpcTxObject(tx) as Parameters<CommonwareClient["sendTransaction"]>[0]
          );
        }

        case "eth_signTransaction": {
          const tx = (list[0] ?? {}) as Record<string, unknown>;
          return client.signTransaction(
            parseRpcTxObject(tx) as Parameters<CommonwareClient["signTransaction"]>[0]
          );
        }

        case "personal_sign": {
          const msg = list[0] as Hex | string;
          const isHex = typeof msg === "string" && msg.startsWith("0x");
          return client.account.signMessage({
            message: isHex ? { raw: msg as Hex } : msg,
          });
        }

        case "eth_signTypedData_v4": {
          const rawTyped = list[1];
          const typedData = typeof rawTyped === "string" ? JSON.parse(rawTyped) : rawTyped;
          return client.account.signTypedData(typedData);
        }

        case "eth_estimateGas": {
          const tx = (list[0] ?? {}) as Record<string, unknown>;
          const parsed = parseRpcTxObject(tx);
          const { authMode } = await resolveAccountAuthMode(
            client as unknown as RpcRequester,
            client.account
          );
          const gas = await estimateAaTransactionGas({
            client: client as unknown as RpcRequester,
            account: client.account,
            authMode,
            to: (parsed.to ?? null) as Address | null,
            data: ((parsed.data as Hex | undefined) ?? "0x") as Hex,
            value: (parsed.value ?? 0n) as bigint,
            accessList: (parsed.accessList as []) ?? [],
          });
          return numberToHex(gas);
        }

        default:
          return (client as unknown as RpcRequester).request({ method, params: list });
      }
    },
  };
}

function parseRpcTxObject(tx: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (tx.to !== undefined) {
    out.to = tx.to;
  }
  if (tx.data !== undefined || tx.input !== undefined) {
    out.data = tx.data ?? tx.input;
  }
  if (tx.value !== undefined) {
    out.value = typeof tx.value === "bigint" ? tx.value : hexToBigInt(tx.value as Hex);
  }
  if (tx.gas !== undefined) {
    out.gas = typeof tx.gas === "bigint" ? tx.gas : hexToBigInt(tx.gas as Hex);
  }
  if (tx.nonce !== undefined) {
    out.nonce = typeof tx.nonce === "number" ? tx.nonce : Number(hexToBigInt(tx.nonce as Hex));
  }
  if (tx.maxFeePerGas !== undefined) {
    out.maxFeePerGas =
      typeof tx.maxFeePerGas === "bigint" ? tx.maxFeePerGas : hexToBigInt(tx.maxFeePerGas as Hex);
  }
  if (tx.maxPriorityFeePerGas !== undefined) {
    out.maxPriorityFeePerGas =
      typeof tx.maxPriorityFeePerGas === "bigint"
        ? tx.maxPriorityFeePerGas
        : hexToBigInt(tx.maxPriorityFeePerGas as Hex);
  }
  if (tx.accessList !== undefined) {
    out.accessList = tx.accessList;
  }
  if (tx.nonceKey !== undefined) {
    out.nonceKey = tx.nonceKey;
  }
  return out;
}

/** Wagmi v2 compatible connector definition (zero hard runtime dependency on `wagmi`). */
export interface CommonwareWagmiConnectorConfig {
  readonly id: string;
  readonly name: string;
  readonly type: string;
  connect(): Promise<{ accounts: readonly Address[]; chainId: number }>;
  disconnect(): Promise<void>;
  getAccounts(): Promise<readonly Address[]>;
  getChainId(): Promise<number>;
  getProvider(): Promise<Eip1193Provider>;
  getClient(): Promise<CommonwareClient>;
  isAuthorized(): Promise<boolean>;
  switchChain(params: { chainId: number }): Promise<Chain>;
  onAccountsChanged(accounts: string[]): void;
  onChainChanged(chainId: string): void;
  onDisconnect(): void;
}

/**
 * Drop-in Wagmi / RainbowKit connector backed by Commonware's post-quantum EIP-1193 provider.
 *
 * Allows existing React apps using `useAccount`, `useWriteContract`, `useSendTransaction`, and
 * `useSignMessage` to send native `0x7a` PQ transactions by adding one line to `connectors`.
 */
export function commonwareConnector(
  options: CommonwareProviderOptions & {
    id?: string;
    name?: string;
    chains?: readonly Chain[];
    transport?: Transport;
  } = {}
): () => CommonwareWagmiConnectorConfig {
  return () => {
    const client = options.client ?? createCommonwareClient(options);
    const provider = createCommonwareProvider({ client });
    const chains = options.chains ?? [client.chain ?? commonware];
    let connected = false;

    return {
      id: options.id ?? "commonware-pq",
      name: options.name ?? "Commonware PQ Wallet",
      type: "commonware-pq",
      async connect() {
        connected = true;
        return {
          accounts: [client.account.address],
          chainId: client.chain.id,
        };
      },
      async disconnect() {
        connected = false;
      },
      async getAccounts() {
        return connected ? [client.account.address] : [];
      },
      async getChainId() {
        return client.chain.id;
      },
      async getProvider() {
        return provider;
      },
      async getClient() {
        return client;
      },
      async isAuthorized() {
        return connected;
      },
      async switchChain({ chainId }) {
        const match = chains.find((c) => c.id === chainId);
        if (!match) {
          throw new Error(`Chain ${chainId} not configured on Commonware PQ connector`);
        }
        return match;
      },
      onAccountsChanged() {},
      onChainChanged() {},
      onDisconnect() {
        connected = false;
      },
    };
  };
}

export { commonware, defineCommonwareChain } from "./chain.js";
