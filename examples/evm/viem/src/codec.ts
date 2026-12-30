import {
  bytesToBigInt,
  bytesToHex,
  concatBytes,
  fromRlp,
  getAddress,
  hexToBytes,
  keccak256,
  numberToBytes,
  stringToBytes,
  toRlp,
  type AccessList,
  type Address,
  type Hex,
} from "viem";
import {
  AaAuthMode,
  DOMAIN_AA_TX,
  DOMAIN_PQ_ADDR,
  MAX_AA_SIGNERS,
  TX_AA_NATIVE_TYPE,
  type AaAuthModeValue,
  type KeyTypeValue,
} from "./constants.js";

/** One key entry inside a counterfactual `BootstrapSpec`. */
export interface BootstrapKey {
  keyType: KeyTypeValue | number;
  pubkey: Hex;
  weight: number;
}

/** Counterfactual PQ-from-Block-0 account specification committed to in its address. */
export interface BootstrapSpec {
  salt: Hex;
  threshold: number;
  keys: readonly BootstrapKey[];
}

/** One co-signer witness attached to a `0x7a` transaction. */
export interface AaSignerWitness {
  keySlot: number;
  signature: Hex;
}

/** Full Commonware EIP-2718 `0x7a` (`TxAaNative`) transaction object. */
export interface TxAaNative {
  chainId: number | bigint;
  sender: Address;
  authMode: AaAuthModeValue;
  nonceKey: number;
  nonce: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gasLimit: bigint;
  to: Address | null;
  value: bigint;
  data: Hex;
  accessList: AccessList;
  accessMode: number;
  bootstrapSpec: Hex;
  signers: readonly AaSignerWitness[];
}

type RlpRecursive = Uint8Array | RlpRecursive[];

const DOMAIN_AA_TX_BYTES = stringToBytes(DOMAIN_AA_TX);
const DOMAIN_PQ_ADDR_BYTES = stringToBytes(DOMAIN_PQ_ADDR);

/** Encodes a non-negative integer in canonical minimal big-endian RLP form (`0 -> []`). */
export function rlpUint(value: number | bigint): Uint8Array {
  const v = typeof value === "bigint" ? value : BigInt(value);
  if (v < 0n) {
    throw new Error(`RLP integer must be non-negative, got ${v}`);
  }
  if (v === 0n) {
    return new Uint8Array(0);
  }
  return numberToBytes(v);
}

function rlpBytesToBigInt(bytes: Uint8Array): bigint {
  if (bytes.length === 0) {
    return 0n;
  }
  if (bytes[0] === 0) {
    throw new Error("Non-canonical RLP integer with leading zero byte");
  }
  return bytesToBigInt(bytes);
}

function fixedUintBytes(value: number | bigint, byteLen: number): Uint8Array {
  const v = typeof value === "bigint" ? value : BigInt(value);
  if (v < 0n) {
    throw new Error(`Unsigned integer must be non-negative, got ${v}`);
  }
  return numberToBytes(v, { size: byteLen });
}

function addressBytes(addr: Address): Uint8Array {
  const b = hexToBytes(addr);
  if (b.length !== 20) {
    throw new Error(`Expected 20-byte address, got ${b.length} bytes`);
  }
  return b;
}

function hash32Bytes(h: Hex): Uint8Array {
  const b = hexToBytes(h);
  if (b.length !== 32) {
    throw new Error(`Expected 32-byte hash, got ${b.length} bytes`);
  }
  return b;
}

/** Encodes an EIP-2930 `AccessList` into canonical RLP bytes. */
export function encodeAccessListRlp(accessList: AccessList): Uint8Array {
  const items: RlpRecursive[] = accessList.map((entry) => [
    addressBytes(entry.address),
    entry.storageKeys.map((k) => hash32Bytes(k)),
  ]);
  return toRlp(items, "bytes");
}

/** RLP-encodes a `BootstrapSpec` matching `commonware_evm_rules::BootstrapSpec::to_rlp_bytes()`. */
export function encodeBootstrapSpec(spec: BootstrapSpec): Hex {
  if (spec.keys.length === 0) {
    throw new Error("BootstrapSpec must contain at least one key");
  }
  if (spec.threshold < 1 || spec.threshold > 0xffff) {
    throw new Error(`BootstrapSpec threshold out of range: ${spec.threshold}`);
  }
  const rlp: RlpRecursive[] = [
    hash32Bytes(spec.salt),
    rlpUint(spec.threshold),
    spec.keys.map((k) => [rlpUint(k.keyType), hexToBytes(k.pubkey), rlpUint(k.weight)]),
  ];
  return toRlp(rlp, "hex");
}

/** Decodes an RLP-encoded `BootstrapSpec` strictly (rejecting malformed items). */
export function decodeBootstrapSpec(raw: Hex): BootstrapSpec {
  const decoded = fromRlp(raw, "bytes");
  if (!Array.isArray(decoded) || decoded.length !== 3) {
    throw new Error("Invalid BootstrapSpec RLP: expected 3-element list");
  }
  const [saltNode, thresholdNode, keysNode] = decoded;
  if (
    !(saltNode instanceof Uint8Array) ||
    saltNode.length !== 32 ||
    !(thresholdNode instanceof Uint8Array) ||
    !Array.isArray(keysNode)
  ) {
    throw new Error("Invalid BootstrapSpec RLP field types");
  }
  const threshold = Number(rlpBytesToBigInt(thresholdNode));
  const keys: BootstrapKey[] = keysNode.map((item) => {
    if (!Array.isArray(item) || item.length !== 3) {
      throw new Error("Invalid BootstrapKey RLP");
    }
    const [kt, pk, w] = item;
    if (!(kt instanceof Uint8Array) || !(pk instanceof Uint8Array) || !(w instanceof Uint8Array)) {
      throw new Error("Invalid BootstrapKey RLP field types");
    }
    return {
      keyType: Number(rlpBytesToBigInt(kt)) as KeyTypeValue,
      pubkey: bytesToHex(pk),
      weight: Number(rlpBytesToBigInt(w)),
    };
  });
  return {
    salt: bytesToHex(saltNode),
    threshold,
    keys,
  };
}

/**
 * Derives the deterministic counterfactual PQ-from-Block-0 Ethereum address for `spec`.
 *
 * Matches `keccak256("_COMMONWARE_EVM_PQ_ADDR_V1" || rlp(spec))[12..32]`.
 */
export function computePqAddress(spec: BootstrapSpec): Address {
  const rlpBytes = hexToBytes(encodeBootstrapSpec(spec));
  const hash = keccak256(concatBytes([DOMAIN_PQ_ADDR_BYTES, rlpBytes]), "bytes");
  return getAddress(bytesToHex(hash.subarray(12, 32)));
}

/**
 * Computes the non-malleable domain-separated signing digest for a `0x7a` transaction.
 *
 * Matches `commonware_evm_rules::TxAaNative::signing_digest()` bit-for-bit, committing to
 * `DOMAIN_AA_TX`, every execution parameter, `keccak256(data)`, `keccak256(rlp(accessList))`,
 * `keccak256(bootstrapSpec)`, and the exact sorted signer slot list.
 */
export function computeAaSigningDigest(
  tx: Omit<TxAaNative, "signers"> & {
    signerSlots?: readonly number[];
    signers?: readonly Pick<AaSignerWitness, "keySlot">[];
  }
): Hex {
  const slots = tx.signerSlots ? [...tx.signerSlots] : (tx.signers ?? []).map((s) => s.keySlot);
  if (slots.length === 0 || slots.length > MAX_AA_SIGNERS) {
    throw new Error(`Invalid signer count: ${slots.length}`);
  }
  for (let i = 1; i < slots.length; i++) {
    if (slots[i - 1]! >= slots[i]!) {
      throw new Error("Signer slots must be strictly sorted ascending without duplicates");
    }
  }

  const dataHash = keccak256(hexToBytes(tx.data), "bytes");
  const accessListHash = keccak256(encodeAccessListRlp(tx.accessList), "bytes");
  const bootstrapHash = keccak256(hexToBytes(tx.bootstrapSpec), "bytes");

  const toPart =
    tx.to === null ? new Uint8Array([0]) : concatBytes([new Uint8Array([1]), addressBytes(tx.to)]);

  const parts: Uint8Array[] = [
    DOMAIN_AA_TX_BYTES,
    fixedUintBytes(tx.chainId, 8),
    addressBytes(tx.sender),
    new Uint8Array([tx.authMode]),
    fixedUintBytes(tx.nonceKey, 2),
    fixedUintBytes(tx.nonce, 8),
    fixedUintBytes(tx.maxPriorityFeePerGas, 16),
    fixedUintBytes(tx.maxFeePerGas, 16),
    fixedUintBytes(tx.gasLimit, 8),
    toPart,
    fixedUintBytes(tx.value, 32),
    dataHash,
    accessListHash,
    new Uint8Array([tx.accessMode]),
    bootstrapHash,
    fixedUintBytes(slots.length, 2),
    ...slots.map((slot) => fixedUintBytes(slot, 2)),
  ];

  return keccak256(concatBytes(parts));
}

/** Validates basic stateless structural invariants matching `TxAaNative::validate_stateless`. */
export function validateAaTransactionStateless(tx: TxAaNative): void {
  if (tx.accessMode !== 0) {
    throw new Error(`Unsupported accessMode: ${tx.accessMode}`);
  }
  if (tx.maxPriorityFeePerGas > tx.maxFeePerGas) {
    throw new Error("maxPriorityFeePerGas cannot exceed maxFeePerGas");
  }
  if (tx.signers.length === 0 || tx.signers.length > MAX_AA_SIGNERS) {
    throw new Error(`Invalid signer count: ${tx.signers.length}`);
  }
  for (let i = 1; i < tx.signers.length; i++) {
    if (tx.signers[i - 1]!.keySlot >= tx.signers[i]!.keySlot) {
      throw new Error("signers must be strictly sorted ascending by keySlot");
    }
  }
  if (tx.authMode === AaAuthMode.BootstrapPq) {
    if (tx.nonceKey !== 0 || tx.nonce !== 0n) {
      throw new Error("BootstrapPq requires nonceKey == 0 and nonce == 0");
    }
    if (tx.bootstrapSpec === "0x") {
      throw new Error("BootstrapPq requires non-empty bootstrapSpec");
    }
  } else if (tx.authMode === AaAuthMode.WotsC) {
    const signer = tx.signers[0]!;
    const proof = hexToBytes(signer.signature);
    if (
      tx.signers.length !== 1 ||
      signer.keySlot === 0 ||
      tx.to === null ||
      tx.nonceKey < 1 ||
      tx.nonceKey > 8 ||
      proof.length !== 265 ||
      proof[0] !== tx.nonceKey - 1 ||
      bytesToBigInt(proof.slice(1, 9)) !== tx.nonce ||
      (tx.nonce & 0xffffffffn) === 0xffffffffn
    ) {
      throw new Error("Invalid WOTS+C payment");
    }
    if (tx.bootstrapSpec !== "0x" && (tx.nonce !== 0n || signer.keySlot !== 1)) {
      throw new Error("Invalid WOTS+C opening");
    }
  } else if (tx.bootstrapSpec !== "0x") {
    throw new Error("Unexpected bootstrapSpec");
  }
  if (tx.authMode === AaAuthMode.Registered && tx.nonceKey !== 0) {
    if (tx.signers.length !== 1 || tx.signers[0]!.keySlot !== tx.nonceKey) {
      throw new Error("FunctionCall tx requires single signer matching nonceKey");
    }
    if (tx.value !== 0n) {
      throw new Error("FunctionCall tx must have value == 0");
    }
    if (tx.to === null) {
      throw new Error("FunctionCall tx cannot deploy contracts");
    }
    if (hexToBytes(tx.data).length < 4) {
      throw new Error("FunctionCall tx requires at least 4 bytes of calldata selector");
    }
  }
}

/** Encodes a `TxAaNative` as an EIP-2718 typed transaction (`0x7a || rlp(fields)`). */
export function serializeAaTransaction(tx: TxAaNative): Hex {
  validateAaTransactionStateless(tx);

  const rlpAccessList: RlpRecursive[] = tx.accessList.map((entry) => [
    addressBytes(entry.address),
    entry.storageKeys.map((k) => hash32Bytes(k)),
  ]);
  const rlpSigners: RlpRecursive[] = tx.signers.map((w) => [
    rlpUint(w.keySlot),
    hexToBytes(w.signature),
  ]);

  const payload: RlpRecursive[] = [
    rlpUint(tx.chainId),
    addressBytes(tx.sender),
    rlpUint(tx.authMode),
    rlpUint(tx.nonceKey),
    rlpUint(tx.nonce),
    rlpUint(tx.maxPriorityFeePerGas),
    rlpUint(tx.maxFeePerGas),
    rlpUint(tx.gasLimit),
    tx.to === null ? new Uint8Array(0) : addressBytes(tx.to),
    rlpUint(tx.value),
    hexToBytes(tx.data),
    rlpAccessList,
    rlpUint(tx.accessMode),
    hexToBytes(tx.bootstrapSpec),
    rlpSigners,
  ];

  const rlpBytes = toRlp(payload, "bytes");
  const out = new Uint8Array(1 + rlpBytes.length);
  out[0] = TX_AA_NATIVE_TYPE;
  out.set(rlpBytes, 1);
  return bytesToHex(out);
}

/** Decodes an EIP-2718 `0x7a` typed transaction, rejecting malformed or trailing bytes. */
export function parseAaTransaction(raw: Hex): TxAaNative {
  const bytes = hexToBytes(raw);
  if (bytes.length < 2 || bytes[0] !== TX_AA_NATIVE_TYPE) {
    throw new Error("Missing 0x7a transaction type prefix");
  }
  const body = bytes.subarray(1);
  const decoded = fromRlp(body, "bytes");
  // Re-encode check guarantees exact consumption with zero trailing bytes.
  const canonical = toRlp(decoded, "bytes");
  if (canonical.length !== body.length) {
    throw new Error("Non-canonical or trailing bytes in 0x7a RLP payload");
  }
  if (!Array.isArray(decoded) || decoded.length !== 15) {
    throw new Error("Invalid 0x7a RLP: expected 15 fields");
  }

  const expectBytes = (idx: number): Uint8Array => {
    const v = decoded[idx];
    if (!(v instanceof Uint8Array)) {
      throw new Error(`Invalid 0x7a RLP field ${idx}: expected bytes`);
    }
    return v;
  };

  const chainId = Number(rlpBytesToBigInt(expectBytes(0)));
  const senderBytes = expectBytes(1);
  if (senderBytes.length !== 20) {
    throw new Error("Invalid sender length in 0x7a tx");
  }
  const sender = getAddress(bytesToHex(senderBytes));
  const authModeNum = Number(rlpBytesToBigInt(expectBytes(2)));
  if (
    authModeNum !== AaAuthMode.Registered &&
    authModeNum !== AaAuthMode.ImplicitSecp256k1 &&
    authModeNum !== AaAuthMode.BootstrapPq &&
    authModeNum !== AaAuthMode.WotsC
  ) {
    throw new Error(`Unsupported authMode: ${authModeNum}`);
  }
  const nonceKey = Number(rlpBytesToBigInt(expectBytes(3)));
  const nonce = rlpBytesToBigInt(expectBytes(4));
  const maxPriorityFeePerGas = rlpBytesToBigInt(expectBytes(5));
  const maxFeePerGas = rlpBytesToBigInt(expectBytes(6));
  const gasLimit = rlpBytesToBigInt(expectBytes(7));
  const toBytes = expectBytes(8);
  let to: Address | null;
  if (toBytes.length === 0) {
    to = null;
  } else if (toBytes.length === 20) {
    to = getAddress(bytesToHex(toBytes));
  } else {
    throw new Error(`Invalid to length in 0x7a tx: ${toBytes.length}`);
  }
  const value = rlpBytesToBigInt(expectBytes(9));
  const data = bytesToHex(expectBytes(10));

  const alNode = decoded[11];
  if (!Array.isArray(alNode)) {
    throw new Error("Invalid accessList in 0x7a tx");
  }
  const accessList: AccessList = alNode.map((item) => {
    if (!Array.isArray(item) || item.length !== 2) {
      throw new Error("Invalid accessList item");
    }
    const [addrNode, keysNode] = item;
    if (!(addrNode instanceof Uint8Array) || addrNode.length !== 20 || !Array.isArray(keysNode)) {
      throw new Error("Invalid accessList entry fields");
    }
    const storageKeys: Hex[] = keysNode.map((k) => {
      if (!(k instanceof Uint8Array) || k.length !== 32) {
        throw new Error("Invalid accessList storage key");
      }
      return bytesToHex(k);
    });
    return { address: getAddress(bytesToHex(addrNode)), storageKeys };
  });

  const accessMode = Number(rlpBytesToBigInt(expectBytes(12)));
  const bootstrapSpec = bytesToHex(expectBytes(13));

  const signersNode = decoded[14];
  if (!Array.isArray(signersNode)) {
    throw new Error("Invalid signers in 0x7a tx");
  }
  const signers: AaSignerWitness[] = signersNode.map((item) => {
    if (!Array.isArray(item) || item.length !== 2) {
      throw new Error("Invalid signer witness item");
    }
    const [slotNode, sigNode] = item;
    if (!(slotNode instanceof Uint8Array) || !(sigNode instanceof Uint8Array)) {
      throw new Error("Invalid signer witness field types");
    }
    return {
      keySlot: Number(rlpBytesToBigInt(slotNode)),
      signature: bytesToHex(sigNode),
    };
  });

  return {
    chainId,
    sender,
    authMode: authModeNum,
    nonceKey,
    nonce,
    maxPriorityFeePerGas,
    maxFeePerGas,
    gasLimit,
    to,
    value,
    data,
    accessList,
    accessMode,
    bootstrapSpec,
    signers,
  };
}

/**
 * Encodes one or more `FullAccess` signatures into the exact byte format expected by
 * `IAccountManager (0x0201).isValidSignature(account, hash, signature)`.
 *
 * - Single signer: `slot (u16 BE) || raw_sig`
 * - Multiple signers: `0x00, 0x00, count (u8), [slot (u16 BE), sig_len (u16 BE), raw_sig]...`
 */
export function encodeEip1271Witnesses(witnesses: readonly AaSignerWitness[]): Hex {
  if (witnesses.length === 0 || witnesses.length > MAX_AA_SIGNERS) {
    throw new Error(`Invalid EIP-1271 witness count: ${witnesses.length}`);
  }
  if (witnesses.length === 1) {
    const w = witnesses[0]!;
    if (w.keySlot === 0 || w.keySlot > 0xffff) {
      throw new Error(`Invalid EIP-1271 key slot: ${w.keySlot}`);
    }
    const sigBytes = hexToBytes(w.signature);
    return bytesToHex(concatBytes([fixedUintBytes(w.keySlot, 2), sigBytes]));
  }
  const sorted = [...witnesses].sort((a, b) => a.keySlot - b.keySlot);
  const parts: Uint8Array[] = [new Uint8Array([0x00, 0x00, sorted.length])];
  for (let i = 0; i < sorted.length; i++) {
    const w = sorted[i]!;
    if (w.keySlot === 0 || w.keySlot > 0xffff) {
      throw new Error(`Invalid EIP-1271 key slot: ${w.keySlot}`);
    }
    if (i > 0 && sorted[i - 1]!.keySlot === w.keySlot) {
      throw new Error(`Duplicate EIP-1271 key slot: ${w.keySlot}`);
    }
    const sigBytes = hexToBytes(w.signature);
    parts.push(fixedUintBytes(w.keySlot, 2), fixedUintBytes(sigBytes.length, 2), sigBytes);
  }
  return bytesToHex(concatBytes(parts));
}

/** Deterministic `0x0201` storage slot for `account`'s `AccountMeta`. */
export function slotAccountMeta(account: Address): Hex {
  return slotHash("aa:meta", account, 0);
}

/** Deterministic `0x0201` storage slot for `(account, nonceKey)` 2D session-key nonce. */
export function slotNonce2d(account: Address, nonceKey: number): Hex {
  return slotHash("aa:n2d", account, nonceKey);
}

function slotHash(tag: string, account: Address, idx: number): Hex {
  return keccak256(
    concatBytes([stringToBytes(tag), addressBytes(account), fixedUintBytes(idx, 2)])
  );
}
