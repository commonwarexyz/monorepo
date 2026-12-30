export {
  AA_CRYPTO_NAMESPACE,
  ACCOUNT_MANAGER_ADDRESS,
  AaAuthMode,
  BOOTSTRAP_ACCOUNT_META_GAS,
  BOOTSTRAP_STORAGE_GAS_PER_KEY,
  DEFAULT_CHAIN_ID,
  DOMAIN_AA_POP,
  DOMAIN_AA_SIG,
  DOMAIN_AA_TX,
  DOMAIN_PQ_ADDR,
  EIP1271_INVALID,
  EIP1271_MAGIC,
  EIP7825_MAX_TX_GAS_LIMIT,
  FNDSA512_VERIFY_ADDRESS,
  KEY_BLOB_DEPOSIT_GAS_PER_BYTE,
  KEY_BLOB_LOAD_GAS,
  KEY_BLOB_PREFIX,
  KeyType,
  MAX_AA_SIGNERS,
  MAX_BOOTSTRAP_KEYS,
  MAX_FUNCTION_CALL_SELECTORS,
  MLDSA65_VERIFY_ADDRESS,
  TX_AA_NATIVE_TYPE,
  TX_AA_NATIVE_TYPE_HEX,
  TxAuthRole,
  VALIDATOR_PRECOMPILE_ADDRESS,
  accountManagerAbi,
  isPostQuantumKeyType,
  maxSignatureLengthForKeyType,
  validatorManagerAbi,
  verifyGasForKeyType,
  type AaAuthModeValue,
  type KeyTypeValue,
  type TxAuthRoleValue,
} from "./constants.js";

export {
  computeEip1271Digest,
  computeKeyId,
  computePopDigest,
  createEd25519Signer,
  createMlDsa44Signer,
  createMlDsa65Signer,
  createMlDsa87Signer,
  createSlhDsaShake128sSigner,
  encodeKeyBlob,
  encodeUleb128,
  unionUnique,
  verifyCommonwareSignature,
  type CreateSignerOptions,
  type PqSigner,
} from "./crypto.js";

export {
  computeAaSigningDigest,
  computePqAddress,
  decodeBootstrapSpec,
  encodeAccessListRlp,
  encodeBootstrapSpec,
  encodeEip1271Witnesses,
  parseAaTransaction,
  rlpUint,
  serializeAaTransaction,
  slotAccountMeta,
  slotNonce2d,
  validateAaTransactionStateless,
  type AaSignerWitness,
  type BootstrapKey,
  type BootstrapSpec,
  type TxAaNative,
} from "./codec.js";

export {
  FREEZE_CLASSICAL_EXECUTION_GAS,
  computeAaGasLimit,
  computeBaseIntrinsicAndFloorGas,
  computeMaxWitnessDataGas,
  computeWitnessDataGas,
  type EstimateAaGasParams,
  type GasSignerDescriptor,
  type WitnessDataGas,
} from "./gas.js";

export {
  isPqLocalAccount,
  pqAccount,
  type BoundPqSigner,
  type PqAccountMeta,
  type PqAccountOptions,
  type PqLocalAccount,
} from "./account.js";

export {
  AaLaneCoordinator,
  defaultLaneCoordinator,
  estimateAaTransactionGas,
  prepareAaTransactionRequest,
  read2dNonce,
  readAccountConfig,
  readAccountKey,
  readIsFrozen,
  resolveAccountAuthMode,
  type OnChainAccountConfig,
  type OnChainKeyInfo,
  type PreparedAaTransactionRequest,
  type RpcRequester,
} from "./prepare.js";

export {
  commonware,
  defineCommonwareChain,
  verifyCommonwareHash,
  type DefineCommonwareChainOptions,
} from "./chain.js";

export {
  createCommonwareClient,
  type CommonwareAaActions,
  type CommonwareClient,
  type CreateCommonwareClientOptions,
  type CreateSessionClientOptions,
} from "./client.js";

export {
  migrateToPq,
  type MigrateStage,
  type MigrateToPqOptions,
  type MigrateToPqResult,
} from "./migrate.js";
