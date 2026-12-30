import { bytesToHex, keccak256 } from "viem";
import { expect, it } from "vitest";
import { createSlhDsaShake128sSigner, KeyType, verifyCommonwareSignature } from "../src/index.js";

it("matches the Rust SLH-DSA-SHAKE-128s signer", async () => {
  const signer = createSlhDsaShake128sSigner({
    seed: Uint8Array.from({ length: 48 }, (_, i) => i),
    deterministic: true,
  });
  const digest = bytesToHex(new Uint8Array(32).fill(42));
  const signature = await signer.sign(digest);
  expect(signer.keyType).toBe(KeyType.SlhDsaShake128s);
  expect(signer.publicKey).toBe(
    "0x202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682"
  );
  expect(keccak256(signature)).toBe(
    "0xac640bddfbb35ecd9a9f296a633f4c03a98b25855d1ee3a447c94907973b530f"
  );
  expect(verifyCommonwareSignature(signer.keyType, signer.publicKey, digest, signature)).toBe(true);
}, 120_000);
