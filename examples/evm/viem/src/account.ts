import {
  getAddress,
  hashMessage,
  hashTypedData,
  type AccessList,
  type Address,
  type Hex,
  type LocalAccount,
} from "viem";
import { toAccount } from "viem/accounts";
import {
  AaAuthMode,
  DEFAULT_CHAIN_ID,
  TxAuthRole,
  isPostQuantumKeyType,
  type AaAuthModeValue,
  type TxAuthRoleValue,
} from "./constants.js";
import {
  computeAaSigningDigest,
  computePqAddress,
  encodeBootstrapSpec,
  encodeEip1271Witnesses,
  serializeAaTransaction,
  type AaSignerWitness,
  type BootstrapKey,
  type BootstrapSpec,
  type TxAaNative,
} from "./codec.js";
import {
  computeEip1271Digest,
  computeKeyId,
  createMlDsa65Signer,
  type PqSigner,
} from "./crypto.js";

/** One bound signer + its slot index on `IAccountManager (0x0201)`. */
export interface BoundPqSigner {
  /** Key slot ID (`1..=65535`). */
  slot: number;
  /** Signer producing signatures for this slot. */
  signer: PqSigner;
  /** Optional weight metadata (defaults to `1`). */
  weight?: number;
}

/** Public metadata attached to a Commonware PQ local viem account (contains zero secret material). */
export interface PqAccountMeta {
  /** Chain ID used for EIP-1271 message/typed-data signing when not overridden by a tx. */
  readonly chainId: number;
  /** Role of this account handle (`FullAccess` or scoped `FunctionCall` session key). */
  readonly role: TxAuthRoleValue;
  /** 2D nonce lane (`0` for `FullAccess`; `slot >= 1` for `FunctionCall` session keys). */
  readonly nonceKey: number;
  /** Counterfactual `BootstrapSpec` if this account can self-activate via `BootstrapPq`. */
  readonly bootstrapSpec?: BootstrapSpec;
  /** Pre-encoded RLP bytes of `bootstrapSpec` (`"0x"` if none). */
  readonly bootstrapSpecRlp: Hex;
  /** Bound signers sorted strictly ascending by `slot`. */
  readonly signers: readonly {
    readonly slot: number;
    readonly keyType: PqSigner["keyType"];
    readonly publicKey: Hex;
    readonly keyId: Hex;
    readonly maxSignatureLength: number;
    readonly weight: number;
  }[];
  /** Optional default target contract when `role === FunctionCall`. */
  readonly sessionTarget?: Address;
  /** Optional allowed 4-byte selectors when `role === FunctionCall`. */
  readonly sessionSelectors?: readonly Hex[];
}

/** Viem `LocalAccount` enhanced with Commonware PQ / Native AA metadata and signing. */
export type PqLocalAccount = LocalAccount<"commonware-pq"> & {
  readonly commonware: PqAccountMeta;
  /** Produces raw `0x7a` signed bytes directly from a fully populated `TxAaNative` draft. */
  signAaTransaction(tx: Omit<TxAaNative, "signers">): Promise<Hex>;
};

/** Options for creating a counterfactual or registered Commonware PQ viem account. */
export interface PqAccountOptions {
  /** Explicit account address (required for migrated/registered accounts without `bootstrapSpec`). */
  address?: Address;
  /** Single signer (convenience shorthand for `signers: [{ slot: slot ?? 1, signer }]`). */
  signer?: PqSigner;
  /** 32-byte seed to derive a default ML-DSA-65 signer when `signer`/`signers` are omitted. */
  seed?: Hex | Uint8Array;
  /** Deterministic ML-DSA signing for testing / golden vectors (default: `false`, hedged FIPS 204). */
  deterministic?: boolean;
  /** Slot index when using `signer` or `seed` (default: `1`). */
  slot?: number;
  /** One or more bound signers (for M-of-N multisig). */
  signers?: readonly BoundPqSigner[];
  /** Optional explicit `BootstrapSpec` (auto-constructed for counterfactual PQ accounts). */
  bootstrapSpec?: BootstrapSpec;
  /** 32-byte salt used when auto-building a counterfactual `BootstrapSpec` (default: `0x00..00`). */
  salt?: Hex;
  /** Required multisig weight threshold when auto-building `BootstrapSpec` (default: sum of weights or `1`). */
  threshold?: number;
  /** Chain ID for `signMessage`/`signTypedData` domain separation (default: `DEFAULT_CHAIN_ID`). */
  chainId?: number;
  /** Role (`FullAccess` default, or `FunctionCall` for a scoped 2D-nonce session key). */
  role?: TxAuthRoleValue;
  /** Pinned target contract when `role === FunctionCall`. */
  sessionTarget?: Address;
  /** Pinned 4-byte selectors when `role === FunctionCall`. */
  sessionSelectors?: readonly Hex[];
}

const ZERO_SALT: Hex = "0x0000000000000000000000000000000000000000000000000000000000000000";

/** Type guard identifying a Commonware PQ local account. */
export function isPqLocalAccount(account: unknown): account is PqLocalAccount {
  return (
    typeof account === "object" &&
    account !== null &&
    "commonware" in account &&
    (account as { source?: unknown }).source === "commonware-pq"
  );
}

/**
 * Creates a native viem `LocalAccount` backed by Commonware post-quantum key(s).
 *
 * Works directly with `createWalletClient({ account, chain: commonware, transport })`,
 * `createCommonwareClient(...)`, `wallet.sendTransaction`, `wallet.writeContract`,
 * `wallet.deployContract`, `wallet.signMessage`, and `wallet.signTypedData`.
 */
export function pqAccount(options: PqAccountOptions = {}): PqLocalAccount {
  const role = options.role ?? TxAuthRole.FullAccess;
  const chainId = options.chainId ?? DEFAULT_CHAIN_ID;

  let boundSigners: BoundPqSigner[];
  if (options.signers && options.signers.length > 0) {
    boundSigners = [...options.signers];
  } else {
    const primarySigner =
      options.signer ??
      createMlDsa65Signer({
        seed: options.seed,
        deterministic: options.deterministic,
      });
    boundSigners = [{ slot: options.slot ?? 1, signer: primarySigner, weight: 1 }];
  }

  boundSigners.sort((a, b) => a.slot - b.slot);
  for (let i = 0; i < boundSigners.length; i++) {
    const cur = boundSigners[i]!;
    if (cur.slot < 1 || cur.slot > 0xffff) {
      throw new Error(`Invalid key slot: ${cur.slot}`);
    }
    if (i > 0 && boundSigners[i - 1]!.slot === cur.slot) {
      throw new Error(`Duplicate key slot: ${cur.slot}`);
    }
  }

  if (role === TxAuthRole.FunctionCall && boundSigners.length !== 1) {
    throw new Error("FunctionCall session account must have exactly one bound signer");
  }

  const nonceKey = role === TxAuthRole.FunctionCall ? boundSigners[0]!.slot : 0;

  let bootstrapSpec: BootstrapSpec | undefined = options.bootstrapSpec;
  let address: Address;

  if (options.address) {
    address = getAddress(options.address);
    if (bootstrapSpec && computePqAddress(bootstrapSpec) !== address) {
      throw new Error("Provided address does not match bootstrapSpec.computePqAddress()");
    }
  } else {
    if (role === TxAuthRole.FunctionCall) {
      throw new Error("FunctionCall session account requires an explicit parent account address");
    }
    if (!bootstrapSpec) {
      // Counterfactual BootstrapPq assigns slots positionally `1..=keys.length`.
      for (let i = 0; i < boundSigners.length; i++) {
        const b = boundSigners[i]!;
        if (b.slot !== i + 1) {
          throw new Error(
            `Counterfactual pqAccount() requires contiguous positional slots 1..=${boundSigners.length} (got slot ${b.slot}); pass an explicit registered address or matching bootstrapSpec`
          );
        }
        if (!isPostQuantumKeyType(b.signer.keyType)) {
          throw new Error(
            "Counterfactual pqAccount() requires post-quantum signers (or pass an explicit registered address)"
          );
        }
      }
      const keys: BootstrapKey[] = boundSigners.map((b) => ({
        keyType: b.signer.keyType,
        pubkey: b.signer.publicKey,
        weight: b.weight ?? 1,
      }));
      const totalWeight = keys.reduce((acc, k) => acc + k.weight, 0);
      bootstrapSpec = {
        salt: options.salt ?? ZERO_SALT,
        threshold: options.threshold ?? (keys.length === 1 ? 1 : totalWeight),
        keys,
      };
    }
    address = computePqAddress(bootstrapSpec);
  }

  // For counterfactual accounts (no explicit registered `address`), validate that every bound
  // signer slot is a valid 1-based positional index into `bootstrapSpec.keys` matching its key.
  // When an explicit registered `address` is provided (e.g. after `rotateKey` or adding slots),
  // `bootstrapSpec` is informational only and is validated solely if `BootstrapPq` is ever signed.
  function assertSignersMatchBootstrapSpec(spec: BootstrapSpec): void {
    for (const b of boundSigners) {
      if (b.slot < 1 || b.slot > spec.keys.length) {
        throw new Error(
          `Signer slot ${b.slot} is out of bounds for BootstrapSpec with ${spec.keys.length} key(s) (must be 1..=${spec.keys.length})`
        );
      }
      const specKey = spec.keys[b.slot - 1]!;
      if (
        specKey.keyType !== b.signer.keyType ||
        specKey.pubkey.toLowerCase() !== b.signer.publicKey.toLowerCase()
      ) {
        throw new Error(
          `Signer at slot ${b.slot} does not match BootstrapSpec key at index ${b.slot - 1}`
        );
      }
    }
  }

  if (bootstrapSpec && !options.address) {
    assertSignersMatchBootstrapSpec(bootstrapSpec);
  }

  const bootstrapSpecRlp: Hex = bootstrapSpec ? encodeBootstrapSpec(bootstrapSpec) : "0x";

  const publicSigners = boundSigners.map((b) => ({
    slot: b.slot,
    keyType: b.signer.keyType,
    publicKey: b.signer.publicKey,
    keyId: computeKeyId(b.signer.keyType, b.signer.publicKey),
    maxSignatureLength: b.signer.maxSignatureLength,
    weight: b.weight ?? 1,
  }));

  const meta: PqAccountMeta = {
    chainId,
    role,
    nonceKey,
    bootstrapSpec,
    bootstrapSpecRlp,
    signers: publicSigners,
    sessionTarget: options.sessionTarget ? getAddress(options.sessionTarget) : undefined,
    sessionSelectors: options.sessionSelectors,
  };

  async function signDigestAll(digest: Hex): Promise<AaSignerWitness[]> {
    const sigs = await Promise.all(
      boundSigners.map(async (b) => ({
        keySlot: b.slot,
        signature: await b.signer.sign(digest),
      }))
    );
    return sigs;
  }

  async function signAaTransaction(draft: Omit<TxAaNative, "signers">): Promise<Hex> {
    if (draft.authMode === AaAuthMode.BootstrapPq && bootstrapSpec) {
      assertSignersMatchBootstrapSpec(bootstrapSpec);
    }
    const signerSlots = boundSigners.map((b) => b.slot);
    const digest = computeAaSigningDigest({
      ...draft,
      signerSlots,
    });
    const witnesses = await signDigestAll(digest);
    return serializeAaTransaction({
      ...draft,
      signers: witnesses,
    });
  }

  async function signEip1271AppHash(appHash: Hex): Promise<Hex> {
    if (role !== TxAuthRole.FullAccess) {
      throw new Error(
        "FunctionCall session keys cannot sign EIP-1271 messages or typed data (FullAccess required)"
      );
    }
    const digest = computeEip1271Digest({
      chainId,
      account: address,
      appHash,
    });
    const witnesses = await signDigestAll(digest);
    return encodeEip1271Witnesses(witnesses);
  }

  const baseAccount = toAccount({
    address,
    async signMessage({ message }) {
      const appHash = hashMessage(message);
      return signEip1271AppHash(appHash);
    },
    async signTypedData(typedData) {
      const appHash = hashTypedData(typedData as any);
      return signEip1271AppHash(appHash);
    },
    async signTransaction(transaction) {
      const txAny = transaction as Record<string, unknown>;
      const txChainId =
        typeof txAny.chainId === "number" || typeof txAny.chainId === "bigint"
          ? txAny.chainId
          : chainId;
      const authMode: AaAuthModeValue =
        typeof txAny.authMode === "number"
          ? (txAny.authMode as AaAuthModeValue)
          : bootstrapSpec && (txAny.nonce === 0 || txAny.nonce === 0n) && nonceKey === 0
            ? AaAuthMode.BootstrapPq
            : AaAuthMode.Registered;
      const txNonceKey = typeof txAny.nonceKey === "number" ? txAny.nonceKey : nonceKey;
      const rawNonce = txAny.nonce;
      if (rawNonce === undefined) {
        throw new Error("signTransaction requires nonce (prepare the transaction first)");
      }
      const nonce = typeof rawNonce === "bigint" ? rawNonce : BigInt(rawNonce as number);
      const gasLimit = txAny.gas as bigint | undefined;
      if (gasLimit === undefined) {
        throw new Error("signTransaction requires gas (prepare the transaction first)");
      }
      const maxFeePerGas = (txAny.maxFeePerGas ?? txAny.gasPrice ?? 0n) as bigint;
      const maxPriorityFeePerGas = (txAny.maxPriorityFeePerGas ?? 0n) as bigint;
      const to = (txAny.to ?? null) as Address | null;
      const value = (txAny.value ?? 0n) as bigint;
      const data = ((txAny.data as Hex | undefined) ?? "0x") as Hex;
      const accessList = ((txAny.accessList as AccessList | undefined) ?? []) as AccessList;
      const txBootstrapSpec: Hex =
        authMode === AaAuthMode.BootstrapPq
          ? ((txAny.bootstrapSpec as Hex | undefined) ?? bootstrapSpecRlp)
          : "0x";

      return signAaTransaction({
        chainId: txChainId,
        sender: address,
        authMode,
        nonceKey: txNonceKey,
        nonce,
        maxPriorityFeePerGas,
        maxFeePerGas,
        gasLimit,
        to,
        value,
        data,
        accessList,
        accessMode: 0,
        bootstrapSpec: txBootstrapSpec,
      });
    },
  });

  return Object.assign(baseAccount, {
    source: "commonware-pq" as const,
    commonware: meta,
    signAaTransaction,
  });
}
