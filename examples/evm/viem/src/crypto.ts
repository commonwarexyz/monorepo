import { slh_dsa_shake_128s } from "@noble/post-quantum/slh-dsa.js";
import { ed25519 } from "@noble/curves/ed25519";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  keccak256,
  numberToBytes,
  stringToBytes,
  type Address,
  type Hex,
} from "viem";
import {
  AA_CRYPTO_NAMESPACE,
  DOMAIN_AA_POP,
  DOMAIN_AA_SIG,
  KEY_BLOB_PREFIX,
  KeyType,
  maxSignatureLengthForKeyType,
  type KeyTypeValue,
  type TxAuthRoleValue,
} from "./constants.js";

const DOMAIN_AA_POP_BYTES = stringToBytes(DOMAIN_AA_POP);
const DOMAIN_AA_SIG_BYTES = stringToBytes(DOMAIN_AA_SIG);
const AA_CRYPTO_NAMESPACE_BYTES = stringToBytes(AA_CRYPTO_NAMESPACE);

/** Async cryptographic signer interface usable with `pqAccount()`, multisig, and `migrateToPq()`. */
export interface PqSigner {
  /** Key algorithm tag matching `commonware_evm_rules::KeyType`. */
  readonly keyType: Exclude<KeyTypeValue, typeof KeyType.WotsC>;
  /** Canonical public key bytes. */
  readonly publicKey: Hex;
  /** Conservative maximum signature length in bytes (used for pre-signing gas estimation). */
  readonly maxSignatureLength: number;
  /** Signs a 32-byte digest (implementing Commonware namespace framing for PQ/Ed25519 keys). */
  sign(digest: Hex): Promise<Hex>;
}

/** Options for a built-in stateless signer. */
export interface CreateSignerOptions {
  /** Use 48 bytes for SLH-DSA or 32 bytes for ML-DSA and Ed25519. Omit for random keys. */
  seed?: Hex | Uint8Array;
  /**
   * When `true`, uses deterministic ML-DSA or SLH-DSA signing (`{ extraEntropy: false }`), matching the Rust signers. Defaults to hedged signing.
   */
  deterministic?: boolean;
}

/** Encodes a non-negative integer as unsigned LEB128 (matching `commonware_codec::varint`). */
export function encodeUleb128(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid ULEB128 integer: ${value}`);
  }
  const out: number[] = [];
  let v = value;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) {
      byte |= 0x80;
    }
    out.push(byte);
  } while (v !== 0);
  return new Uint8Array(out);
}

/**
 * Commonware `union_unique(namespace, msg)` framing: `uleb128(namespace.length) || namespace || msg`.
 *
 * Matches `commonware_utils::union_unique` bit-for-bit.
 */
export function unionUnique(namespace: Uint8Array, msg: Uint8Array): Uint8Array {
  return concatBytes([encodeUleb128(namespace.length), namespace, msg]);
}

/** Encodes a content-addressed `CodeQmdb` key blob: `0xefaa01 || keyType (1B) || pubkey`. */
export function encodeKeyBlob(keyType: KeyTypeValue | number, pubkey: Hex): Hex {
  const pkBytes = hexToBytes(pubkey);
  if (pkBytes.length === 0) {
    throw new Error("Public key must not be empty");
  }
  return bytesToHex(concatBytes([KEY_BLOB_PREFIX, new Uint8Array([keyType]), pkBytes]));
}

/** Computes the canonical `key_id` (`keccak256(0xefaa01 || keyType || pubkey)`). */
export function computeKeyId(keyType: KeyTypeValue | number, pubkey: Hex): Hex {
  return keccak256(encodeKeyBlob(keyType, pubkey));
}

/**
 * Computes the Proof-of-Possession (PoP) digest required by `IAccountManager (0x0201)` for
 * `addFullAccessKey`, `addFunctionCallKey`, and `rotateKey`.
 */
export function computePopDigest(params: {
  chainId: number | bigint;
  account: Address;
  keyId: Hex;
  role: TxAuthRoleValue;
  weight: number;
}): Hex {
  const chainId = typeof params.chainId === "bigint" ? params.chainId : BigInt(params.chainId);
  return keccak256(
    concatBytes([
      DOMAIN_AA_POP_BYTES,
      numberToBytes(chainId, { size: 8 }),
      hexToBytes(params.account),
      hexToBytes(params.keyId),
      new Uint8Array([params.role]),
      numberToBytes(BigInt(params.weight), { size: 2 }),
    ])
  );
}

/**
 * Computes the domain-separated digest verified by `IAccountManager (0x0201).isValidSignature()`.
 */
export function computeEip1271Digest(params: {
  chainId: number | bigint;
  account: Address;
  appHash: Hex;
}): Hex {
  const chainId = typeof params.chainId === "bigint" ? params.chainId : BigInt(params.chainId);
  return keccak256(
    concatBytes([
      DOMAIN_AA_SIG_BYTES,
      numberToBytes(chainId, { size: 8 }),
      hexToBytes(params.account),
      hexToBytes(params.appHash),
    ])
  );
}

function resolveSeed(seed: Hex | Uint8Array | undefined, length: number): Uint8Array {
  if (seed === undefined) {
    const buf = new Uint8Array(length);
    crypto.getRandomValues(buf);
    return buf;
  }
  const bytes = typeof seed === "string" ? hexToBytes(seed) : new Uint8Array(seed);
  if (bytes.length !== length) {
    throw new Error(`Expected ${length}-byte seed, got ${bytes.length} bytes`);
  }
  return bytes;
}

function createStatelessSigner(
  impl: typeof ml_dsa65 | typeof slh_dsa_shake_128s,
  keyType: PqSigner["keyType"],
  options: CreateSignerOptions = {}
): PqSigner {
  const seed = resolveSeed(options.seed, keyType === KeyType.SlhDsaShake128s ? 48 : 32);
  const { publicKey, secretKey } = impl.keygen(seed);
  const pkHex = bytesToHex(publicKey);
  const deterministic = options.deterministic ?? false;
  const maxSignatureLength = maxSignatureLengthForKeyType(keyType);

  return {
    keyType,
    publicKey: pkHex,
    maxSignatureLength,
    async sign(digest: Hex): Promise<Hex> {
      const digestBytes = hexToBytes(digest);
      if (digestBytes.length !== 32) {
        throw new Error(`Expected 32-byte signing digest, got ${digestBytes.length} bytes`);
      }
      const msg = unionUnique(AA_CRYPTO_NAMESPACE_BYTES, digestBytes);
      const sig = deterministic
        ? impl.sign(msg, secretKey, { extraEntropy: false })
        : impl.sign(msg, secretKey);
      return bytesToHex(sig);
    },
  };
}

/** Creates a NIST FIPS 204 **ML-DSA-44** post-quantum signer (pure JS, zero WASM). */
export function createMlDsa44Signer(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(ml_dsa44, KeyType.MlDsa44, options);
}

/** Creates a NIST FIPS 204 **ML-DSA-65** post-quantum signer (default, pure JS, zero WASM). */
export function createMlDsa65Signer(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(ml_dsa65, KeyType.MlDsa65, options);
}

/** Creates a NIST FIPS 204 **ML-DSA-87** post-quantum signer (pure JS, zero WASM). */
export function createMlDsa87Signer(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(ml_dsa87, KeyType.MlDsa87, options);
}

/** Creates an SLH-DSA-SHAKE-128s signer from an optional 48-byte seed. */
export function createSlhDsaShake128sSigner(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(slh_dsa_shake_128s, KeyType.SlhDsaShake128s, options);
}

/** Creates a classical **Ed25519** signer framed under Commonware's `AA_CRYPTO_NAMESPACE`. */
export function createEd25519Signer(
  options: Omit<CreateSignerOptions, "deterministic"> = {}
): PqSigner {
  const seed = resolveSeed(options.seed, 32);
  const publicKey = ed25519.getPublicKey(seed);
  const pkHex = bytesToHex(publicKey);

  return {
    keyType: KeyType.Ed25519,
    publicKey: pkHex,
    maxSignatureLength: maxSignatureLengthForKeyType(KeyType.Ed25519),
    async sign(digest: Hex): Promise<Hex> {
      const digestBytes = hexToBytes(digest);
      if (digestBytes.length !== 32) {
        throw new Error(`Expected 32-byte signing digest, got ${digestBytes.length} bytes`);
      }
      const msg = unionUnique(AA_CRYPTO_NAMESPACE_BYTES, digestBytes);
      const sig = ed25519.sign(msg, seed);
      return bytesToHex(sig);
    },
  };
}

/** Verifies an ML-DSA, SLH-DSA or Ed25519 signature framed under `AA_CRYPTO_NAMESPACE`. */
export function verifyCommonwareSignature(
  keyType: KeyTypeValue,
  publicKey: Hex,
  digest: Hex,
  signature: Hex
): boolean {
  const digestBytes = hexToBytes(digest);
  const pkBytes = hexToBytes(publicKey);
  const sigBytes = hexToBytes(signature);
  const msg = unionUnique(AA_CRYPTO_NAMESPACE_BYTES, digestBytes);

  switch (keyType) {
    case KeyType.MlDsa44:
      return ml_dsa44.verify(sigBytes, msg, pkBytes);
    case KeyType.MlDsa65:
      return ml_dsa65.verify(sigBytes, msg, pkBytes);
    case KeyType.MlDsa87:
      return ml_dsa87.verify(sigBytes, msg, pkBytes);
    case KeyType.SlhDsaShake128s:
      return slh_dsa_shake_128s.verify(sigBytes, msg, pkBytes);
    case KeyType.Ed25519:
      return ed25519.verify(sigBytes, msg, pkBytes);
    default:
      throw new Error(`Local verification not built-in for keyType 0x${keyType.toString(16)}`);
  }
}
