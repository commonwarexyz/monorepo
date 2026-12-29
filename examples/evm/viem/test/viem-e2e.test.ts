import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  createPublicClient,
  createWalletClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  getAddress,
  hashMessage,
  hashTypedData,
  hexToBytes,
  keccak256,
  numberToHex,
  parseAbi,
  parseEther,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  ACCOUNT_MANAGER_ADDRESS,
  AaAuthMode,
  DEFAULT_CHAIN_ID,
  EIP1271_INVALID,
  EIP1271_MAGIC,
  TX_AA_NATIVE_TYPE_HEX,
  TxAuthRole,
  accountManagerAbi,
  commonware,
  computeAaSigningDigest,
  computeEip1271Digest,
  computeKeyId,
  computePopDigest,
  computePqAddress,
  createCommonwareClient,
  createMlDsa65Signer,
  decodeBootstrapSpec,
  migrateToPq,
  parseAaTransaction,
  pqAccount,
  slotNonce2d,
  verifyCommonwareSignature,
  type KeyTypeValue,
  type TxAaNative,
} from "../src/index.js";
import { commonwareConnector, createCommonwareProvider } from "../src/wagmi.js";

const ERC20_ABI = parseAbi([
  "function transfer(address to, uint256 amount) returns (bool)",
  "function move(uint256 dir)",
]);

interface MockKeySlot {
  active: boolean;
  role: number;
  keyType: KeyTypeValue;
  weight: number;
  keyId: Hex;
  publicKey: Hex;
  target: Address;
  selectors: Hex[];
  allowance: bigint;
  activatedAtBlock: bigint;
}

interface MockAccountState {
  nonce: bigint;
  aaEnabled: boolean;
  frozen: boolean;
  threshold: number;
  nextSlot: number;
  keys: Map<number, MockKeySlot>;
  nonces2d: Map<number, bigint>;
}

/**
 * Stateful in-memory mock Commonware + Exoware RPC node:
 * - Enforces `exoware-evm` rule: rejects `eth_estimateGas` if `type: "0x7a"` is passed!
 * - Parses and cryptographically verifies every `0x7a` ML-DSA-65 tx (both `BootstrapPq` and `Registered`).
 * - Executes `0x0201` `addFullAccessKey` (with N+1 activation delay!), `addFunctionCallKey`,
 *   `freezeClassical`, `accountConfig`, `getKey`, `isFrozen`, `isValidSignature`, and 2D nonces.
 */
function createMockCommonwareRpc() {
  let blockNumber = 10n;
  const accounts = new Map<string, MockAccountState>();
  const receipts = new Map<Hex, Record<string, unknown>>();
  const submittedAaTxs: TxAaNative[] = [];
  const rawEstimateGasCalls: Record<string, unknown>[] = [];

  function getOrInit(addr: Address): MockAccountState {
    const key = addr.toLowerCase();
    let st = accounts.get(key);
    if (!st) {
      st = {
        nonce: 0n,
        aaEnabled: false,
        frozen: false,
        threshold: 0,
        nextSlot: 1,
        keys: new Map(),
        nonces2d: new Map(),
      };
      accounts.set(key, st);
    }
    return st;
  }

  function advanceBlock(): void {
    blockNumber += 1n;
  }

  function handle0x201Mutation(caller: Address, data: Hex, isPqAuthed: boolean): void {
    const st = getOrInit(caller);
    const decoded = decodeFunctionData({ abi: accountManagerAbi, data });
    if (decoded.functionName === "addFullAccessKey") {
      const [keyType, pubkey, weight, _validAfter, _validUntil, popSig] = decoded.args;
      const keyId = computeKeyId(keyType, pubkey);
      const pop = computePopDigest({
        chainId: DEFAULT_CHAIN_ID,
        account: caller,
        keyId,
        role: TxAuthRole.FullAccess,
        weight,
      });
      if (!verifyCommonwareSignature(keyType as KeyTypeValue, pubkey, pop, popSig)) {
        throw new Error("Invalid PoP signature in addFullAccessKey");
      }
      const slot = st.nextSlot++;
      st.aaEnabled = true;
      if (st.threshold === 0) {
        st.threshold = 1;
      }
      st.keys.set(slot, {
        active: true,
        role: TxAuthRole.FullAccess,
        keyType: keyType as KeyTypeValue,
        weight,
        keyId,
        publicKey: pubkey,
        target: "0x0000000000000000000000000000000000000000",
        selectors: [],
        allowance: 0n,
        activatedAtBlock: blockNumber + 1n,
      });
    } else if (decoded.functionName === "addFunctionCallKey") {
      const [keyType, pubkey, target, selectors, allowance, _va, _vu, popSig] = decoded.args;
      const keyId = computeKeyId(keyType, pubkey);
      const pop = computePopDigest({
        chainId: DEFAULT_CHAIN_ID,
        account: caller,
        keyId,
        role: TxAuthRole.FunctionCall,
        weight: 0,
      });
      if (!verifyCommonwareSignature(keyType as KeyTypeValue, pubkey, pop, popSig)) {
        throw new Error("Invalid PoP signature in addFunctionCallKey");
      }
      const slot = st.nextSlot++;
      st.keys.set(slot, {
        active: true,
        role: TxAuthRole.FunctionCall,
        keyType: keyType as KeyTypeValue,
        weight: 0,
        keyId,
        publicKey: pubkey,
        target: getAddress(target),
        selectors: [...selectors],
        allowance,
        activatedAtBlock: blockNumber + 1n,
      });
    } else if (decoded.functionName === "freezeClassical") {
      if (!isPqAuthed) {
        throw new Error("freezeClassical must be authorized by PQ key(s)");
      }
      st.frozen = true;
    }
  }

  function handle0x201Call(data: Hex): Hex {
    const decoded = decodeFunctionData({ abi: accountManagerAbi, data });
    if (decoded.functionName === "accountConfig") {
      const st = getOrInit(decoded.args[0]);
      let fullKeyCount = 0;
      let pqWeight = 0;
      for (const k of st.keys.values()) {
        if (k.active && k.role === TxAuthRole.FullAccess) {
          fullKeyCount += 1;
          pqWeight += k.weight;
        }
      }
      return encodeFunctionResult({
        abi: accountManagerAbi,
        functionName: "accountConfig",
        result: [st.aaEnabled, st.frozen, st.threshold, fullKeyCount, pqWeight],
      });
    }
    if (decoded.functionName === "getKey") {
      const st = getOrInit(decoded.args[0]);
      const k = st.keys.get(decoded.args[1]);
      if (!k) {
        return encodeFunctionResult({
          abi: accountManagerAbi,
          functionName: "getKey",
          result: [
            false,
            0,
            0,
            0,
            "0x0000000000000000000000000000000000000000000000000000000000000000",
            "0x0000000000000000000000000000000000000000",
            0n,
          ],
        });
      }
      return encodeFunctionResult({
        abi: accountManagerAbi,
        functionName: "getKey",
        result: [k.active, k.role, k.keyType, k.weight, k.keyId, k.target, k.allowance],
      });
    }
    if (decoded.functionName === "isFrozen") {
      const st = getOrInit(decoded.args[0]);
      return encodeFunctionResult({
        abi: accountManagerAbi,
        functionName: "isFrozen",
        result: st.frozen,
      });
    }
    if (decoded.functionName === "isValidSignature") {
      const [account, appHash, sig] = decoded.args;
      const st = getOrInit(account);
      const digest = computeEip1271Digest({ chainId: DEFAULT_CHAIN_ID, account, appHash });
      const sigBytes = hexToBytes(sig);
      let valid = false;

      if (st.aaEnabled && sigBytes.length >= 3 && sigBytes[0] === 0 && sigBytes[1] === 0) {
        const count = sigBytes[2]!;
        let pos = 3;
        let totalWeight = 0;
        let ok = count > 0;
        for (let i = 0; i < count && ok; i++) {
          const slot = (sigBytes[pos]! << 8) | sigBytes[pos + 1]!;
          const len = (sigBytes[pos + 2]! << 8) | sigBytes[pos + 3]!;
          pos += 4;
          const rawSig = bytesToHex(sigBytes.subarray(pos, pos + len));
          pos += len;
          const k = st.keys.get(slot);
          if (
            !k ||
            !k.active ||
            k.role !== TxAuthRole.FullAccess ||
            !verifyCommonwareSignature(k.keyType, k.publicKey, digest, rawSig)
          ) {
            ok = false;
            break;
          }
          totalWeight += k.weight;
        }
        valid = ok && pos === sigBytes.length && totalWeight >= Math.max(st.threshold, 1);
      } else if (st.aaEnabled && sigBytes.length >= 2) {
        const slot = (sigBytes[0]! << 8) | sigBytes[1]!;
        const rawSig = bytesToHex(sigBytes.subarray(2));
        const k = st.keys.get(slot);
        if (
          k &&
          k.active &&
          k.role === TxAuthRole.FullAccess &&
          k.weight >= Math.max(st.threshold, 1) &&
          verifyCommonwareSignature(k.keyType, k.publicKey, digest, rawSig)
        ) {
          valid = true;
        }
      }

      return encodeFunctionResult({
        abi: accountManagerAbi,
        functionName: "isValidSignature",
        result: valid ? EIP1271_MAGIC : EIP1271_INVALID,
      });
    }
    return "0x";
  }

  async function request({
    method,
    params = [],
  }: {
    method: string;
    params?: readonly unknown[];
  }): Promise<unknown> {
    switch (method) {
      case "eth_chainId":
        return numberToHex(DEFAULT_CHAIN_ID);

      case "eth_blockNumber":
        return numberToHex(blockNumber);

      case "eth_getBlockByNumber":
        return {
          number: numberToHex(blockNumber),
          hash: keccak256(numberToHex(blockNumber)),
          parentHash: keccak256(numberToHex(blockNumber - 1n)),
          timestamp: numberToHex(1_700_000_000n + blockNumber),
          baseFeePerGas: numberToHex(1_000_000_000n),
          gasLimit: numberToHex(30_000_000n),
          gasUsed: numberToHex(21_000n),
          transactions: [],
        };

      case "eth_maxPriorityFeePerGas":
        return numberToHex(1_000_000_000n);

      case "eth_gasPrice":
        return numberToHex(2_000_000_000n);

      case "eth_getCode":
        return "0x";

      case "eth_getTransactionCount": {
        const addr = params[0] as Address;
        return numberToHex(getOrInit(addr).nonce);
      }

      case "eth_getStorageAt": {
        const [addr, slotHex] = params as [Address, Hex];
        if (getAddress(addr) === ACCOUNT_MANAGER_ADDRESS) {
          for (const [accHex, st] of accounts.entries()) {
            for (const [nk, val] of st.nonces2d.entries()) {
              if (slotNonce2d(accHex as Address, nk).toLowerCase() === slotHex.toLowerCase()) {
                return encodeAbiParameters([{ type: "uint256" }], [val]);
              }
            }
          }
        }
        return "0x0000000000000000000000000000000000000000000000000000000000000000";
      }

      case "eth_call": {
        const call = params[0] as { to?: Address; data?: Hex };
        if (call.to && getAddress(call.to) === ACCOUNT_MANAGER_ADDRESS && call.data) {
          return handle0x201Call(call.data);
        }
        // Return `true` for ERC-20 transfer simulation
        return encodeAbiParameters([{ type: "bool" }], [true]);
      }

      case "eth_estimateGas": {
        const tx = (params[0] ?? {}) as Record<string, unknown>;
        rawEstimateGasCalls.push(tx);
        // Mirror exoware-evm: reject explicit unsupported transaction type 0x7a!
        if (tx.type === TX_AA_NATIVE_TYPE_HEX) {
          throw new Error("InvalidParams: unsupported transaction_type 0x7a");
        }
        if (
          typeof tx.to === "string" &&
          getAddress(tx.to as Address) === ACCOUNT_MANAGER_ADDRESS &&
          typeof tx.data === "string" &&
          tx.data.toLowerCase() === "0x80425f4d"
        ) {
          throw new Error("Execution reverted: freezeClassical requires PQ TxAuthContext");
        }
        return numberToHex(55_000n);
      }

      case "eth_sendRawTransaction": {
        const raw = params[0] as Hex;
        const hash = keccak256(raw);
        advanceBlock();

        if (raw.startsWith(TX_AA_NATIVE_TYPE_HEX)) {
          const tx = parseAaTransaction(raw);
          submittedAaTxs.push(tx);
          const st = getOrInit(tx.sender);
          const digest = computeAaSigningDigest(tx);

          if (tx.authMode === AaAuthMode.BootstrapPq) {
            if (st.aaEnabled) {
              throw new Error("PQ account already activated");
            }
            if (st.nonce !== 0n || tx.nonce !== 0n || tx.nonceKey !== 0) {
              throw new Error("BootstrapPq requires nonce 0 and nonceKey 0");
            }
            const spec = decodeBootstrapSpec(tx.bootstrapSpec);
            if (computePqAddress(spec).toLowerCase() !== tx.sender.toLowerCase()) {
              throw new Error("BootstrapSpec address mismatch");
            }
            let signedWeight = 0;
            for (const w of tx.signers) {
              const k = spec.keys[w.keySlot - 1]!;
              if (
                !verifyCommonwareSignature(k.keyType as KeyTypeValue, k.pubkey, digest, w.signature)
              ) {
                throw new Error("Invalid BootstrapPq PQ signature");
              }
              signedWeight += k.weight;
            }
            if (signedWeight < spec.threshold) {
              throw new Error("BootstrapPq insufficient threshold");
            }
            st.aaEnabled = true;
            st.frozen = true;
            st.threshold = spec.threshold;
            st.nextSlot = spec.keys.length + 1;
            spec.keys.forEach((k, idx) => {
              st.keys.set(idx + 1, {
                active: true,
                role: TxAuthRole.FullAccess,
                keyType: k.keyType as KeyTypeValue,
                weight: k.weight,
                keyId: computeKeyId(k.keyType, k.pubkey),
                publicKey: k.pubkey,
                target: "0x0000000000000000000000000000000000000000",
                selectors: [],
                allowance: 0n,
                activatedAtBlock: blockNumber,
              });
            });
            st.nonce = 1n;
          } else if (tx.authMode === AaAuthMode.Registered) {
            if (!st.aaEnabled) {
              throw new Error("AA not enabled");
            }
            if (tx.nonceKey === 0) {
              if (st.nonce !== tx.nonce) {
                throw new Error(`Invalid nonce: expected ${st.nonce}, got ${tx.nonce}`);
              }
              let totalWeight = 0;
              for (const w of tx.signers) {
                const k = st.keys.get(w.keySlot);
                if (
                  !k ||
                  !k.active ||
                  blockNumber < k.activatedAtBlock ||
                  k.role !== TxAuthRole.FullAccess ||
                  !verifyCommonwareSignature(k.keyType, k.publicKey, digest, w.signature)
                ) {
                  throw new Error(`Unauthorized Registered signer slot ${w.keySlot}`);
                }
                totalWeight += k.weight;
              }
              if (totalWeight < Math.max(st.threshold, 1)) {
                throw new Error("Insufficient multisig weight");
              }
              st.nonce += 1n;
            } else {
              const cur2d = st.nonces2d.get(tx.nonceKey) ?? 0n;
              if (cur2d !== tx.nonce) {
                throw new Error(`Invalid 2D nonce: expected ${cur2d}, got ${tx.nonce}`);
              }
              const k = st.keys.get(tx.nonceKey);
              if (
                !k ||
                !k.active ||
                blockNumber < k.activatedAtBlock ||
                k.role !== TxAuthRole.FunctionCall ||
                !verifyCommonwareSignature(k.keyType, k.publicKey, digest, tx.signers[0]!.signature)
              ) {
                throw new Error(`Unauthorized FunctionCall slot ${tx.nonceKey}`);
              }
              st.nonces2d.set(tx.nonceKey, cur2d + 1n);
            }
          }

          if (tx.to && getAddress(tx.to) === ACCOUNT_MANAGER_ADDRESS) {
            handle0x201Mutation(tx.sender, tx.data, true);
          }

          receipts.set(hash, {
            transactionHash: hash,
            transactionIndex: "0x0",
            blockHash: keccak256(numberToHex(blockNumber)),
            blockNumber: numberToHex(blockNumber),
            from: tx.sender,
            to: tx.to,
            cumulativeGasUsed: numberToHex(120_000n),
            gasUsed: numberToHex(120_000n),
            contractAddress: tx.to === null ? "0x000000000000000000000000000000000000c0de" : null,
            logs: [],
            logsBloom: `0x${"00".repeat(256)}`,
            status: "0x1",
            effectiveGasPrice: numberToHex(2_000_000_000n),
            type: TX_AA_NATIVE_TYPE_HEX,
          });
          return hash;
        }

        // Standard classical tx (step 1 during migrateToPq!)
        // Decode `addFullAccessKey` calldata embedded in the EIP-1559 RLP payload.
        const rawBytes = hexToBytes(raw);
        // Find selector of `addFullAccessKey` in raw classical tx bytes.
        const addKeySelector = [0xa1, 0x05, 0x26, 0x70];
        let matched = false;
        for (let i = 0; i <= rawBytes.length - 4; i++) {
          if (
            rawBytes[i] === addKeySelector[0] &&
            rawBytes[i + 1] === addKeySelector[1] &&
            rawBytes[i + 2] === addKeySelector[2] &&
            rawBytes[i + 3] === addKeySelector[3]
          ) {
            matched = true;
            break;
          }
        }
        receipts.set(hash, {
          transactionHash: hash,
          transactionIndex: "0x0",
          blockHash: keccak256(numberToHex(blockNumber)),
          blockNumber: numberToHex(blockNumber),
          from: "0x0000000000000000000000000000000000000000",
          to: ACCOUNT_MANAGER_ADDRESS,
          cumulativeGasUsed: numberToHex(90_000n),
          gasUsed: numberToHex(90_000n),
          contractAddress: null,
          logs: [],
          logsBloom: `0x${"00".repeat(256)}`,
          status: matched ? "0x1" : "0x1",
          effectiveGasPrice: numberToHex(2_000_000_000n),
          type: "0x2",
        });
        return hash;
      }

      case "eth_sendTransaction": {
        // Simulates an injected JSON-RPC browser wallet signing & sending a standard 0x02 tx!
        const tx = params[0] as { from: Address; to: Address; data: Hex };
        advanceBlock();
        const st = getOrInit(tx.from);
        st.nonce += 1n;
        if (getAddress(tx.to) === ACCOUNT_MANAGER_ADDRESS) {
          handle0x201Mutation(tx.from, tx.data, false);
        }
        const hash = keccak256(tx.data);
        const minedBlock = blockNumber;
        receipts.set(hash, {
          transactionHash: hash,
          transactionIndex: "0x0",
          blockHash: keccak256(numberToHex(minedBlock)),
          blockNumber: numberToHex(minedBlock),
          from: tx.from,
          to: tx.to,
          cumulativeGasUsed: numberToHex(90_000n),
          gasUsed: numberToHex(90_000n),
          contractAddress: null,
          logs: [],
          logsBloom: `0x${"00".repeat(256)}`,
          status: "0x1",
          effectiveGasPrice: numberToHex(2_000_000_000n),
          type: "0x2",
        });
        // Advance one more block asynchronously so block N+1 key activation becomes live!
        setTimeout(() => advanceBlock(), 15);
        return hash;
      }

      case "eth_getTransactionReceipt": {
        const hash = params[0] as Hex;
        return receipts.get(hash) ?? null;
      }

      default:
        throw new Error(`Unhandled mock RPC method: ${method}`);
    }
  }

  return {
    transport: custom({ request }),
    request,
    submittedAaTxs,
    rawEstimateGasCalls,
    advanceBlock,
    getOrInit,
  };
}

describe("Drop-in viem v2 zero-callsite-change compatibility", () => {
  it("supports standard createWalletClient + sendTransaction + writeContract + deployContract + verifyMessage", async () => {
    const rpc = createMockCommonwareRpc();
    const account = pqAccount({
      seed: "0x1111111111111111111111111111111111111111111111111111111111111111",
    });
    const wallet = createWalletClient({
      account,
      chain: commonware,
      transport: rpc.transport,
    });
    const publicClient = createPublicClient({
      chain: commonware,
      transport: rpc.transport,
    });

    // 1. Standard sendTransaction auto-bootstraps PQ account (BootstrapPq, nonce 0)
    const tx1 = await wallet.sendTransaction({
      to: "0x000000000000000000000000000000000000dEaD",
      value: parseEther("0.1"),
    });
    const receipt1 = await publicClient.waitForTransactionReceipt({ hash: tx1 });
    expect(receipt1.status).toBe("success");
    expect(rpc.submittedAaTxs[0]!.authMode).toBe(AaAuthMode.BootstrapPq);
    expect(rpc.submittedAaTxs[0]!.nonce).toBe(0n);

    // Ensure raw eth_estimateGas was NEVER called with unsupported `type: "0x7a"`
    expect(rpc.rawEstimateGasCalls.every((c) => c.type === undefined)).toBe(true);

    // 2. Standard writeContract auto-switches to Registered (nonce 1)
    const tx2 = await wallet.writeContract({
      address: "0x000000000000000000000000000000000000beef",
      abi: ERC20_ABI,
      functionName: "transfer",
      args: ["0x000000000000000000000000000000000000dEaD", 100n],
    });
    expect(tx2).toMatch(/^0x[0-9a-f]{64}$/);
    expect(rpc.submittedAaTxs[1]!.authMode).toBe(AaAuthMode.Registered);
    expect(rpc.submittedAaTxs[1]!.nonce).toBe(1n);

    // 3. Standard deployContract (CREATE, to === null, nonce 2)
    await wallet.deployContract({
      abi: [],
      bytecode: "0x60006000f3",
    });
    expect(rpc.submittedAaTxs[2]!.to).toBeNull();
    expect(rpc.submittedAaTxs[2]!.nonce).toBe(2n);

    // 4. Standard signMessage + publicClient.verifyMessage routed to 0x0201.isValidSignature
    const sig = await wallet.signMessage({ message: "Hello PQ EVM" });
    const valid = await publicClient.verifyMessage({
      address: account.address,
      message: "Hello PQ EVM",
      signature: sig,
    });
    expect(valid).toBe(true);

    const invalid = await publicClient.verifyMessage({
      address: account.address,
      message: "Tampered message",
      signature: sig,
    });
    expect(invalid).toBe(false);
  });

  it("serializes concurrent Promise.all first-tx sends on createCommonwareClient (only 1 BootstrapPq)", async () => {
    const rpc = createMockCommonwareRpc();
    const client = createCommonwareClient({
      seed: "0x2222222222222222222222222222222222222222222222222222222222222222",
      transport: rpc.transport,
    });

    const recipient: Address = "0x000000000000000000000000000000000000dEaD";
    await Promise.all([
      client.sendTransaction({ to: recipient, value: 1n }),
      client.sendTransaction({ to: recipient, value: 2n }),
      client.sendTransaction({ to: recipient, value: 3n }),
      client.sendTransaction({ to: recipient, value: 4n }),
    ]);

    expect(rpc.submittedAaTxs).toHaveLength(4);
    expect(rpc.submittedAaTxs[0]!.authMode).toBe(AaAuthMode.BootstrapPq);
    expect(rpc.submittedAaTxs[0]!.nonce).toBe(0n);
    expect(rpc.submittedAaTxs.slice(1).every((t) => t.authMode === AaAuthMode.Registered)).toBe(
      true
    );
    expect(rpc.submittedAaTxs.map((t) => t.nonce)).toEqual([0n, 1n, 2n, 3n]);
  });

  it("supports simulateContract -> writeContract(request), 2-of-2 multisig, and scoped 2D session keys", async () => {
    const rpc = createMockCommonwareRpc();
    const s1 = createMlDsa65Signer({
      seed: "0x1111111111111111111111111111111111111111111111111111111111111111",
    });
    const s2 = createMlDsa65Signer({
      seed: "0x2222222222222222222222222222222222222222222222222222222222222222",
    });
    const multiAccount = pqAccount({
      signers: [
        { slot: 1, signer: s1, weight: 1 },
        { slot: 2, signer: s2, weight: 1 },
      ],
      threshold: 2,
    });
    const client = createCommonwareClient({
      account: multiAccount,
      transport: rpc.transport,
    });

    // simulateContract returns `request.account` as address string — client restores managed PQ account!
    const sim = await client.simulateContract({
      address: "0x000000000000000000000000000000000000beef",
      abi: ERC20_ABI,
      functionName: "transfer",
      args: ["0x000000000000000000000000000000000000dEaD", 50n],
    });
    await client.writeContract(sim.request);
    expect(rpc.submittedAaTxs[0]!.signers).toHaveLength(2);
    expect(rpc.submittedAaTxs[0]!.authMode).toBe(AaAuthMode.BootstrapPq);

    // Multi-signer EIP-1271 signTypedData + verifyHash
    const typedData = {
      domain: { name: "Commonware", version: "1", chainId: DEFAULT_CHAIN_ID },
      types: { Mail: [{ name: "contents", type: "string" }] },
      primaryType: "Mail" as const,
      message: { contents: "2-of-2 PQ approved" },
    };
    const typedSig = await client.signTypedData(typedData);
    expect(
      await client.verifyTypedData({
        address: multiAccount.address,
        ...typedData,
        signature: typedSig,
      })
    ).toBe(true);

    // Register a scoped 2D FunctionCall session key (becomes slot 3)
    const sessionSigner = createMlDsa65Signer({
      seed: "0x4444444444444444444444444444444444444444444444444444444444444444",
    });
    const gameAddr: Address = "0x0000000000000000000000000000000000007777";
    await client.addFunctionCallKey({
      signer: sessionSigner,
      target: gameAddr,
      selectors: ["0x4a7b5d8e"],
      allowance: parseEther("0.05"),
    });
    rpc.advanceBlock(); // N + 1 activation

    const session = client.session({
      signer: sessionSigner,
      slot: 3,
      target: gameAddr,
    });

    // Session key uses independent 2D nonce 0 while FullAccess nonce is already 2!
    await session.writeContract({
      address: gameAddr,
      abi: ERC20_ABI,
      functionName: "move",
      args: [42n],
    });
    const lastTx = rpc.submittedAaTxs.at(-1)!;
    expect(lastTx.nonceKey).toBe(3);
    expect(lastTx.nonce).toBe(0n);

    // Session key restrictions enforced client-side
    await expect(session.signMessage({ message: "forbidden" })).rejects.toThrow(
      /FunctionCall session keys cannot sign/i
    );
    await expect(
      session.sendTransaction({ to: gameAddr, value: 1n, data: "0x4a7b5d8e" })
    ).rejects.toThrow(/value == 0/i);
    await expect(
      session.writeContract({
        address: "0x0000000000000000000000000000000000008888",
        abi: ERC20_ABI,
        functionName: "move",
        args: [1n],
      })
    ).rejects.toThrow(/pinned to/i);

    // 2D-aware transactionReplacement.getKey separates concurrent nonce-0 lanes
    const getKey = commonware.transactionReplacement?.getKey;
    expect(getKey).toBeDefined();
    expect(
      getKey!({
        from: multiAccount.address,
        hash: "0x01",
        nonce: 0,
        nonceKey: 1,
      } as never)
    ).not.toBe(
      getKey!({
        from: multiAccount.address,
        hash: "0x02",
        nonce: 0,
        nonceKey: 3,
      } as never)
    );
  });

  it("migrates an existing classical EOA via migrateToPq() to PQ-frozen same address (and is resumable)", async () => {
    const rpc = createMockCommonwareRpc();
    const classicalEoa = privateKeyToAccount(
      "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    );
    // Simulate a JSON-RPC browser walletClient (address account -> routes to eth_sendTransaction)
    const injectedWalletClient = createWalletClient({
      account: classicalEoa.address,
      chain: commonware,
      transport: rpc.transport,
    });
    const newPqSigner = createMlDsa65Signer({
      seed: "0x5555555555555555555555555555555555555555555555555555555555555555",
    });

    const stages: string[] = [];
    const result = await migrateToPq({
      walletClient: injectedWalletClient,
      signer: newPqSigner,
      freeze: true,
      pollIntervalMs: 5,
      onProgress: (stage) => stages.push(stage),
    });

    expect(result.account.address).toBe(classicalEoa.address);
    expect(result.slot).toBe(1);
    expect(result.frozen).toBe(true);
    expect(result.registerTxHash).toBeDefined();
    expect(result.freezeTxHash).toBeDefined();
    expect(stages).toEqual([
      "checking_state",
      "registering_pq_key",
      "waiting_activation",
      "freezing_classical",
      "complete",
    ]);

    // Returned client seamlessly sends PQ 0x7a txs from the exact same address!
    await result.client.writeContract({
      address: "0x000000000000000000000000000000000000beef",
      abi: ERC20_ABI,
      functionName: "transfer",
      args: ["0x000000000000000000000000000000000000dEaD", 99n],
    });
    const postMigrateTx = rpc.submittedAaTxs.at(-1)!;
    expect(postMigrateTx.sender).toBe(classicalEoa.address);
    expect(postMigrateTx.authMode).toBe(AaAuthMode.Registered);

    // Calling migrateToPq() again is idempotent / resumable!
    const resumed = await migrateToPq({
      walletClient: injectedWalletClient,
      signer: newPqSigner,
      freeze: true,
      pollIntervalMs: 5,
    });
    expect(resumed.registerTxHash).toBeUndefined();
    expect(resumed.freezeTxHash).toBeUndefined();
    expect(resumed.frozen).toBe(true);
    expect(resumed.slot).toBe(1);
  });

  it("provides a working EIP-1193 provider and Wagmi connector", async () => {
    const rpc = createMockCommonwareRpc();
    const connector = commonwareConnector({
      seed: "0x6666666666666666666666666666666666666666666666666666666666666666",
      transport: rpc.transport,
    })();

    const { accounts, chainId } = await connector.connect();
    expect(chainId).toBe(DEFAULT_CHAIN_ID);
    expect(accounts).toHaveLength(1);
    expect(await connector.isAuthorized()).toBe(true);

    const provider = createCommonwareProvider({ client: await connector.getClient() });
    expect(await provider.request({ method: "eth_accounts" })).toEqual(accounts);
    expect(await provider.request({ method: "eth_chainId" })).toBe(numberToHex(DEFAULT_CHAIN_ID));

    const estHex = (await provider.request({
      method: "eth_estimateGas",
      params: [{ to: "0x000000000000000000000000000000000000dEaD", value: "0x1" }],
    })) as Hex;
    expect(BigInt(estHex)).toBeGreaterThan(500_000n); // Includes BootstrapPq deposit overhead!

    const hash = (await provider.request({
      method: "eth_sendTransaction",
      params: [{ to: "0x000000000000000000000000000000000000dEaD", value: "0x10" }],
    })) as Hex;
    expect(hash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(rpc.submittedAaTxs).toHaveLength(1);

    const sig = (await provider.request({
      method: "personal_sign",
      params: ["hello wagmi", accounts[0]],
    })) as Hex;
    const client = await connector.getClient();
    expect(
      await client.verifyHash({
        address: accounts[0]!,
        hash: hashMessage("hello wagmi"),
        signature: sig,
      })
    ).toBe(true);

    const typedData = {
      domain: { name: "Test", version: "1", chainId: DEFAULT_CHAIN_ID },
      types: { Ping: [{ name: "n", type: "uint256" }] },
      primaryType: "Ping" as const,
      message: { n: 7n },
    };
    const typedSig = (await provider.request({
      method: "eth_signTypedData_v4",
      params: [
        accounts[0],
        JSON.stringify(typedData, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
      ],
    })) as Hex;
    expect(
      await client.verifyHash({
        address: accounts[0]!,
        hash: hashTypedData(typedData),
        signature: typedSig,
      })
    ).toBe(true);
  });

  it("handles Bugbot edge cases: pure chain hook retry, per-lane gap-free rollback, rotated-key bootstrapSpec, multisig freeze guard, and ambiguous broadcast preservation", async () => {
    // 1. Standard createWalletClient chain hook is pure: a failed counterfactual send does NOT
    //    leak nonce 1 or stick a bootstrap claim, so retrying succeeds cleanly at BootstrapPq nonce 0!
    const rpc = createMockCommonwareRpc();
    let failFirstEstimate = true;
    const failOnceTransport = custom(
      {
        async request(args) {
          if (args.method === "eth_estimateGas" && failFirstEstimate) {
            failFirstEstimate = false;
            throw new Error("transient estimate failure");
          }
          return rpc.request(args);
        },
      },
      { retryCount: 0 }
    );
    const account = pqAccount({
      seed: "0x7777777777777777777777777777777777777777777777777777777777777777",
    });
    const standardWallet = createWalletClient({
      account,
      chain: commonware,
      transport: failOnceTransport,
    });
    const recipient: Address = "0x000000000000000000000000000000000000dEaD";
    await expect(standardWallet.sendTransaction({ to: recipient, value: 1n })).rejects.toThrow(
      /transient estimate failure/i
    );
    await standardWallet.sendTransaction({ to: recipient, value: 1n });
    expect(rpc.submittedAaTxs).toHaveLength(1);
    expect(rpc.submittedAaTxs[0]!.authMode).toBe(AaAuthMode.BootstrapPq);
    expect(rpc.submittedAaTxs[0]!.nonce).toBe(0n);

    // 2. Counterfactual pqAccount rejects invalid positional slots, while an already-registered
    //    account with explicit `address` + original `bootstrapSpec` still allows rotated keys!
    const s1 = createMlDsa65Signer({
      seed: "0x1111111111111111111111111111111111111111111111111111111111111111",
    });
    const s2 = createMlDsa65Signer({
      seed: "0x2222222222222222222222222222222222222222222222222222222222222222",
    });
    expect(() => pqAccount({ signer: s1, slot: 2 })).toThrow(/positional slots/i);
    expect(() =>
      pqAccount({
        signers: [
          { slot: 1, signer: s1 },
          { slot: 3, signer: s2 },
        ],
      })
    ).toThrow(/positional slots/i);
    const orig = pqAccount({ signer: s1 });
    // After rotateKey(1, s2), passing explicit `address` + original `bootstrapSpec` with rotated `s2` succeeds!
    const rotated = pqAccount({
      address: orig.address,
      bootstrapSpec: orig.commonware.bootstrapSpec,
      signer: s2,
      slot: 1,
    });
    expect(rotated.address).toBe(orig.address);

    // 3. Per-lane FIFO serialization prevents nonce gaps when an earlier concurrent send fails
    //    before broadcast!
    const rpcGap = createMockCommonwareRpc();
    let failSecondEstimate = false;
    let estimateCount = 0;
    const gapTransport = custom(
      {
        async request(args) {
          if (args.method === "eth_estimateGas") {
            estimateCount += 1;
            if (failSecondEstimate && estimateCount === 2) {
              throw new Error("pre-broadcast estimate revert");
            }
          }
          return rpcGap.request(args);
        },
      },
      { retryCount: 0 }
    );
    const gapClient = createCommonwareClient({
      seed: "0xabababababababababababababababababababababababababababababababab",
      transport: gapTransport,
    });
    await gapClient.sendTransaction({ to: recipient, value: 1n }); // nonce 0 (BootstrapPq)
    failSecondEstimate = true;
    const [r1, r2] = await Promise.allSettled([
      gapClient.sendTransaction({ to: recipient, value: 2n }), // fails pre-broadcast!
      gapClient.sendTransaction({ to: recipient, value: 3n }), // MUST get nonce 1 (no gap!)
    ]);
    expect(r1.status).toBe("rejected");
    expect(r2.status).toBe("fulfilled");
    expect(rpcGap.submittedAaTxs.map((t) => t.nonce)).toEqual([0n, 1n]);

    // 4. migrateToPq refuses single-signer freezeClassical() when threshold=2 even if aggregate pqWeight=2
    const rpc2 = createMockCommonwareRpc();
    const classicalEoa = privateKeyToAccount(
      "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    );
    const st = rpc2.getOrInit(classicalEoa.address);
    st.aaEnabled = true;
    st.threshold = 2;
    st.nextSlot = 2;
    st.keys.set(1, {
      active: true,
      role: TxAuthRole.FullAccess,
      keyType: s1.keyType,
      weight: 1,
      keyId: computeKeyId(s1.keyType, s1.publicKey),
      publicKey: s1.publicKey,
      target: "0x0000000000000000000000000000000000000000",
      selectors: [],
      allowance: 0n,
      activatedAtBlock: 1n,
    });
    const injected = createWalletClient({
      account: classicalEoa.address,
      chain: commonware,
      transport: rpc2.transport,
    });
    await expect(
      migrateToPq({
        walletClient: injected,
        signer: s2,
        weight: 1,
        freeze: true,
        pollIntervalMs: 5,
      })
    ).rejects.toThrow(/weight 1 < account threshold 2/i);

    // 5. Definite JSON-RPC rejection (-32000 insufficient funds) rolls back nonce cleanly (no gap),
    //    while ambiguous socket hang up preserves nonce!
    const rpc3 = createMockCommonwareRpc();
    let rejectRpcOnce = false;
    let dropNextBroadcastResponse = false;
    const ambigTransport = custom(
      {
        async request(args) {
          if (args.method === "eth_sendRawTransaction" && rejectRpcOnce) {
            rejectRpcOnce = false;
            const err = Object.assign(new Error("insufficient funds for gas * price + value"), {
              code: -32000,
            });
            throw err;
          }
          if (args.method === "eth_sendRawTransaction" && dropNextBroadcastResponse) {
            dropNextBroadcastResponse = false;
            await rpc3.request(args); // Node accepted it!
            throw new Error("socket hang up after acceptance");
          }
          return rpc3.request(args);
        },
      },
      { retryCount: 0 }
    );
    const ambigClient = createCommonwareClient({
      seed: "0x8888888888888888888888888888888888888888888888888888888888888888",
      transport: ambigTransport,
    });
    // Definite RPC rejection on BootstrapPq rolls back cleanly -> retry still uses nonce 0, then 1!
    rejectRpcOnce = true;
    await expect(ambigClient.sendTransaction({ to: recipient, value: 1n })).rejects.toThrow(
      /insufficient funds/i
    );
    await ambigClient.sendTransaction({ to: recipient, value: 1n }); // BootstrapPq nonce 0
    // Definite RPC rejection on Registered nonce 1 rolls back cleanly -> next tx gets nonce 1!
    rejectRpcOnce = true;
    await expect(ambigClient.sendTransaction({ to: recipient, value: 2n })).rejects.toThrow(
      /insufficient funds/i
    );
    dropNextBroadcastResponse = true;
    await expect(ambigClient.sendTransaction({ to: recipient, value: 2n })).rejects.toThrow(
      /socket hang up/i
    );
    // Ambiguous broadcast kept nonce 1 reserved -> next tx gets nonce 2 (NOT reusing nonce 1)!
    await ambigClient.sendTransaction({ to: recipient, value: 3n });
    expect(rpc3.submittedAaTxs.map((t) => t.nonce)).toEqual([0n, 1n, 2n]);
  });
});
