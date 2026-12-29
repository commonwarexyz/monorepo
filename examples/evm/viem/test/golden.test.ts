import { describe, expect, it } from "vitest";
import { getAddress, keccak256, type Address, type Hex } from "viem";
import golden from "./fixtures/rust-golden-vectors.json" with { type: "json" };
import {
  AaAuthMode,
  EIP7825_MAX_TX_GAS_LIMIT,
  KeyType,
  TxAuthRole,
  computeAaGasLimit,
  computeAaSigningDigest,
  computeEip1271Digest,
  computeKeyId,
  computePopDigest,
  computePqAddress,
  computeWitnessDataGas,
  createEd25519Signer,
  createMlDsa44Signer,
  createMlDsa65Signer,
  createMlDsa87Signer,
  decodeBootstrapSpec,
  encodeBootstrapSpec,
  encodeEip1271Witnesses,
  encodeKeyBlob,
  parseAaTransaction,
  serializeAaTransaction,
  slotAccountMeta,
  slotNonce2d,
  verifyCommonwareSignature,
  type BootstrapSpec,
  type TxAaNative,
} from "../src/index.js";

describe("Rust <-> TypeScript golden vector parity", () => {
  it("derives identical ML-DSA-44/65/87 and Ed25519 public keys from 32-byte seeds", () => {
    const ml44 = createMlDsa44Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ml65_1 = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ml65_2 = createMlDsa65Signer({ seed: golden.seeds.mlDsa2 as Hex, deterministic: true });
    const ml87 = createMlDsa87Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ed = createEd25519Signer({ seed: golden.seeds.ed25519 as Hex });

    expect(ml44.publicKey).toBe(golden.publicKeys.mlDsa44_1);
    expect(ml65_1.publicKey).toBe(golden.publicKeys.mlDsa65_1);
    expect(ml65_2.publicKey).toBe(golden.publicKeys.mlDsa65_2);
    expect(ml87.publicKey).toBe(golden.publicKeys.mlDsa87_1);
    expect(ed.publicKey).toBe(golden.publicKeys.ed25519_1);
  });

  it("matches Rust key blob encoding, key_id, BootstrapSpec RLP, and counterfactual addresses", () => {
    const blob = encodeKeyBlob(KeyType.MlDsa65, golden.publicKeys.mlDsa65_1 as Hex);
    expect(blob).toBe(golden.keyBlob.mlDsa65_1);
    expect(computeKeyId(KeyType.MlDsa65, golden.publicKeys.mlDsa65_1 as Hex)).toBe(
      golden.keyBlob.mlDsa65_1_id
    );

    const specSingle: BootstrapSpec = {
      salt: golden.bootstrap.singleSalt as Hex,
      threshold: 1,
      keys: [
        {
          keyType: KeyType.MlDsa65,
          pubkey: golden.publicKeys.mlDsa65_1 as Hex,
          weight: 1,
        },
      ],
    };
    const rlp = encodeBootstrapSpec(specSingle);
    expect(rlp).toBe(golden.bootstrap.singleRlp);
    expect(decodeBootstrapSpec(rlp)).toEqual(specSingle);
    expect(computePqAddress(specSingle).toLowerCase()).toBe(
      golden.bootstrap.singleAddress.toLowerCase()
    );

    const specMultisig: BootstrapSpec = {
      salt: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      threshold: 2,
      keys: [
        { keyType: KeyType.MlDsa65, pubkey: golden.publicKeys.mlDsa65_1 as Hex, weight: 1 },
        { keyType: KeyType.MlDsa65, pubkey: golden.publicKeys.mlDsa65_2 as Hex, weight: 1 },
      ],
    };
    expect(computePqAddress(specMultisig).toLowerCase()).toBe(
      golden.bootstrap.multisigAddress.toLowerCase()
    );
  });

  it("matches Rust PoP digest, EIP-1271 digest, storage slots, and deterministic signatures bit-for-bit", async () => {
    const ml65 = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ed = createEd25519Signer({ seed: golden.seeds.ed25519 as Hex });

    const popDig = computePopDigest({
      chainId: golden.chainId,
      account: golden.pop.account as Address,
      keyId: golden.keyBlob.mlDsa65_1_id as Hex,
      role: TxAuthRole.FullAccess,
      weight: golden.pop.weight,
    });
    expect(popDig).toBe(golden.pop.digest);
    const popSig = await ml65.sign(popDig);
    expect(popSig).toBe(golden.pop.mlDsa65Sig);
    expect(verifyCommonwareSignature(KeyType.MlDsa65, ml65.publicKey, popDig, popSig)).toBe(true);

    const eip1271Dig = computeEip1271Digest({
      chainId: golden.chainId,
      account: golden.eip1271.account as Address,
      appHash: golden.eip1271.appHash as Hex,
    });
    expect(eip1271Dig).toBe(golden.eip1271.digest);
    expect(await ml65.sign(eip1271Dig)).toBe(golden.eip1271.mlDsa65Sig);
    expect(await ed.sign(eip1271Dig)).toBe(golden.eip1271.ed25519Sig);

    expect(slotAccountMeta(golden.bootstrap.singleAddress as Address)).toBe(
      golden.slots.accountMeta
    );
    expect(slotNonce2d(golden.bootstrap.singleAddress as Address, 3)).toBe(
      golden.slots.nonce2dSlot3
    );
  });

  it("matches Rust 0x7a BootstrapPq, Multisig CREATE, and 2D Session tx bytes and hashes bit-for-bit", async () => {
    const ml65_1 = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ml65_2 = createMlDsa65Signer({ seed: golden.seeds.mlDsa2 as Hex, deterministic: true });
    const recipient: Address = "0x000000000000000000000000000000000000dEaD";

    // 1. BootstrapPq with access list
    const bootstrapBase: Omit<TxAaNative, "signers"> = {
      chainId: golden.chainId,
      sender: getAddress(golden.bootstrap.singleAddress as Address),
      authMode: AaAuthMode.BootstrapPq,
      nonceKey: 0,
      nonce: 0n,
      maxPriorityFeePerGas: 1_500_000_000n,
      maxFeePerGas: 30_000_000_000n,
      gasLimit: 900_000n,
      to: recipient,
      value: 1_000_000_000_000_000_000n,
      data: "0xdeadbeef",
      accessList: [
        {
          address: recipient,
          storageKeys: ["0x0000000000000000000000000000000000000000000000000000000000000001"],
        },
      ],
      accessMode: 0,
      bootstrapSpec: golden.bootstrap.singleRlp as Hex,
    };
    const bootstrapDigest = computeAaSigningDigest({ ...bootstrapBase, signerSlots: [1] });
    expect(bootstrapDigest).toBe(golden.transactions.bootstrapPq.signingDigest);
    const bootstrapSig = await ml65_1.sign(bootstrapDigest);
    const bootstrapTx: TxAaNative = {
      ...bootstrapBase,
      signers: [{ keySlot: 1, signature: bootstrapSig }],
    };
    const bootstrapRaw = serializeAaTransaction(bootstrapTx);
    expect(bootstrapRaw).toBe(golden.transactions.bootstrapPq.raw2718);
    expect(keccak256(bootstrapRaw)).toBe(golden.transactions.bootstrapPq.txHash);
    expect(parseAaTransaction(bootstrapRaw)).toEqual(bootstrapTx);

    const wgas = computeWitnessDataGas(bootstrapTx.bootstrapSpec, [bootstrapSig]);
    expect(wgas.standardGas).toBe(BigInt(golden.transactions.bootstrapPq.witnessStandardGas));
    expect(wgas.floorExtraGas).toBe(BigInt(golden.transactions.bootstrapPq.witnessFloorExtraGas));

    // 2. Registered 2-of-2 multisig CREATE
    const multisigBase: Omit<TxAaNative, "signers"> = {
      chainId: golden.chainId,
      sender: getAddress(golden.bootstrap.multisigAddress as Address),
      authMode: AaAuthMode.Registered,
      nonceKey: 0,
      nonce: 7n,
      maxPriorityFeePerGas: 2_000_000_000n,
      maxFeePerGas: 40_000_000_000n,
      gasLimit: 1_200_000n,
      to: null,
      value: 0n,
      data: "0x60006000f3",
      accessList: [],
      accessMode: 0,
      bootstrapSpec: "0x",
    };
    const multisigDigest = computeAaSigningDigest({ ...multisigBase, signerSlots: [1, 2] });
    expect(multisigDigest).toBe(golden.transactions.multisigCreate.signingDigest);
    const sig1 = await ml65_1.sign(multisigDigest);
    const sig2 = await ml65_2.sign(multisigDigest);
    const multisigTx: TxAaNative = {
      ...multisigBase,
      signers: [
        { keySlot: 1, signature: sig1 },
        { keySlot: 2, signature: sig2 },
      ],
    };
    const multisigRaw = serializeAaTransaction(multisigTx);
    expect(multisigRaw).toBe(golden.transactions.multisigCreate.raw2718);
    expect(keccak256(multisigRaw)).toBe(golden.transactions.multisigCreate.txHash);
    expect(parseAaTransaction(multisigRaw)).toEqual(multisigTx);

    const mwgas = computeWitnessDataGas("0x", [sig1, sig2]);
    expect(mwgas.standardGas).toBe(BigInt(golden.transactions.multisigCreate.witnessStandardGas));
    expect(mwgas.floorExtraGas).toBe(
      BigInt(golden.transactions.multisigCreate.witnessFloorExtraGas)
    );

    // 3. Registered 2D session key tx
    const sessionBase: Omit<TxAaNative, "signers"> = {
      chainId: golden.chainId,
      sender: getAddress(golden.bootstrap.singleAddress as Address),
      authMode: AaAuthMode.Registered,
      nonceKey: 3,
      nonce: 42n,
      maxPriorityFeePerGas: 1_000_000_000n,
      maxFeePerGas: 25_000_000_000n,
      gasLimit: 500_000n,
      to: recipient,
      value: 0n,
      data: "0x12345678002a",
      accessList: [],
      accessMode: 0,
      bootstrapSpec: "0x",
    };
    const sessionDigest = computeAaSigningDigest({ ...sessionBase, signerSlots: [3] });
    expect(sessionDigest).toBe(golden.transactions.session2d.signingDigest);
    const sessionSig = await ml65_2.sign(sessionDigest);
    const sessionTx: TxAaNative = {
      ...sessionBase,
      signers: [{ keySlot: 3, signature: sessionSig }],
    };
    const sessionRaw = serializeAaTransaction(sessionTx);
    expect(sessionRaw).toBe(golden.transactions.session2d.raw2718);
    expect(keccak256(sessionRaw)).toBe(golden.transactions.session2d.txHash);
    expect(parseAaTransaction(sessionRaw)).toEqual(sessionTx);
  });

  it("supports hedged FIPS 204 ML-DSA-65 signing by default and rejects malformed codecs/gas overflow", async () => {
    const hedged = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex });
    const digest = golden.pop.digest as Hex;
    const sigA = await hedged.sign(digest);
    const sigB = await hedged.sign(digest);
    expect(sigA).not.toBe(sigB);
    expect(verifyCommonwareSignature(KeyType.MlDsa65, hedged.publicKey, digest, sigA)).toBe(true);
    expect(verifyCommonwareSignature(KeyType.MlDsa65, hedged.publicKey, digest, sigB)).toBe(true);

    // Trailing bytes rejected
    expect(() => parseAaTransaction(`${golden.transactions.session2d.raw2718}00` as Hex)).toThrow(
      /trailing/i
    );

    // EIP-1271 single & multi-signer witness encoding
    const singleEnc = encodeEip1271Witnesses([{ keySlot: 1, signature: "0xaabb" }]);
    expect(singleEnc).toBe("0x0001aabb");
    const multiEnc = encodeEip1271Witnesses([
      { keySlot: 2, signature: "0xccdd" },
      { keySlot: 1, signature: "0xaabb" },
    ]);
    expect(multiEnc).toBe("0x00000200010002aabb00020002ccdd");

    // EIP-7623 floor gas and ML-DSA-65 bootstrap deposit calculation
    const spec: BootstrapSpec = decodeBootstrapSpec(golden.bootstrap.singleRlp as Hex);
    const bootstrapGas = computeAaGasLimit({
      executionGas: 21_000n,
      data: "0x",
      isCreate: false,
      authMode: AaAuthMode.BootstrapPq,
      signers: [{ keyType: KeyType.MlDsa65 }],
      bootstrapSpecRlp: golden.bootstrap.singleRlp as Hex,
      bootstrapSpec: spec,
    });
    // Must exceed 21k + 18k verify + 391.2k blob deposit + 80k SSTORE + ~84k witness bytes!
    expect(bootstrapGas).toBeGreaterThan(590_000n);
    expect(bootstrapGas).toBeLessThan(EIP7825_MAX_TX_GAS_LIMIT);

    // Registered ML-DSA-65 tx must satisfy EIP-7623 floor gas (21k + 3309*40 = 153,360!)
    const regGas = computeAaGasLimit({
      executionGas: 21_000n,
      data: "0x",
      isCreate: false,
      authMode: AaAuthMode.Registered,
      signers: [{ keyType: KeyType.MlDsa65 }],
    });
    expect(regGas).toBeGreaterThanOrEqual(21_000n + 3_309n * 40n);
  });
});
