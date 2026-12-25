import {
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  hash,
  nativeToScVal,
  rpc as SorobanRpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import deployment from '../data/testnet-deployment.json';

export const RPC_URL = deployment.rpcUrl;
export const FRIENDBOT_URL = 'https://friendbot.stellar.org';
export const NETWORK_PASSPHRASE = Networks.TESTNET;
export const XLM_SAC = Asset.native().contractId(NETWORK_PASSPHRASE);
export const SHOWCASE_CONTRACT_ID = deployment.contractId;
export const BELLVAULT_WASM_HASH = deployment.wasmHash;
export const PQ_CONTEXT = new TextEncoder().encode('bellvault.p30.v2');
export const STROOPS_PER_XLM = 10_000_000n;

export const ACTION = {
  CREATE_SUB: 1,
  UPDATE_POLICY: 2,
  SET_FROZEN: 3,
  ADD_MERCHANT: 4,
  REMOVE_MERCHANT: 5,
  GLOBAL_FREEZE: 6,
  ROTATE_PQ_KEY: 7,
  RECLAIM_FUNDS: 8,
} as const;

export const server = new SorobanRpc.Server(RPC_URL);

function getNetworkId(): Uint8Array {
  return new Uint8Array(hash(Buffer.from(NETWORK_PASSPHRASE)));
}

export function sha256Bytes(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(hash(Buffer.from(bytes)));
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function formatXlm(stroops: bigint | number | string): string {
  const n = Number(BigInt(stroops)) / 1e7;
  return `${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} XLM`;
}

export function shortAddr(addr: string, head = 6, tail = 5): string {
  if (!addr || addr.length <= head + tail + 2) return addr;
  return `${addr.slice(0, head)}…${addr.slice(-tail)}`;
}

export function encodeMuxedContractAddress(contractId: string, subId: bigint | number): string {
  const rawCid = StrKey.decodeContract(contractId);
  const buf = new Uint8Array(40);
  buf.set(rawCid, 0);
  new DataView(buf.buffer).setBigUint64(32, BigInt(subId), false);
  return StrKey.encodeMuxedContract(Buffer.from(buf));
}

export function hashAddressStrkey(addrStr: string): Uint8Array {
  return sha256Bytes(new TextEncoder().encode(addrStr));
}

function writeI128BE(buf: Uint8Array, offset: number, value: bigint) {
  let v = value;
  if (v < 0n) {
    v = (1n << 128n) + v;
  }
  for (let i = 15; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

export function buildCanonicalPqPayload(params: {
  contractId: string;
  actionCode: number;
  subId: bigint;
  valA?: bigint;
  valB?: bigint;
  nonce: bigint;
  expiresAt: bigint;
  extraDigest?: Uint8Array;
}): Uint8Array {
  const out = new Uint8Array(157);
  out.set([0x42, 0x56, 0x32, 0x00], 0); // "BV2\0"
  out[4] = params.actionCode & 0xff;
  const dv = new DataView(out.buffer);
  dv.setBigUint64(5, params.subId, false);
  writeI128BE(out, 13, params.valA ?? 0n);
  writeI128BE(out, 29, params.valB ?? 0n);
  dv.setBigUint64(45, params.nonce, false);
  dv.setBigUint64(53, params.expiresAt, false);
  out.set(getNetworkId(), 61);
  out.set(hashAddressStrkey(params.contractId), 93);
  out.set(params.extraDigest ?? new Uint8Array(32), 125);
  return out;
}

export interface PqKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  fingerprint: string;
}

export function generatePqKeypair(): PqKeypair {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const kp = ml_dsa44.keygen(seed);
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    fingerprint: toHex(sha256Bytes(kp.publicKey)),
  };
}

export function signPqAction(
  secretKey: Uint8Array,
  params: {
    contractId: string;
    actionCode: number;
    subId: bigint;
    valA?: bigint;
    valB?: bigint;
    nonce: bigint;
    expiresAt: bigint;
    extraDigest?: Uint8Array;
  }
): { payload: Uint8Array; signature: Uint8Array } {
  const payload = buildCanonicalPqPayload(params);
  const signature = ml_dsa44.sign(payload, secretKey, { context: PQ_CONTEXT });
  return { payload, signature };
}

export interface VaultConfigView {
  owner: string;
  token: string;
  pqPubkeyFingerprint: string;
  pqPubkeyBytes: number;
  pqNonce: bigint;
  globalFrozen: boolean;
  totalSubVaults: number;
  totalSpends: bigint;
  totalVolume: bigint;
  pqVerifications: bigint;
  muxedDeposits: bigint;
  createdAt: bigint;
}

export interface SubVaultView {
  subId: bigint;
  muxedAddress: string;
  label: string;
  agent: string;
  balance: bigint;
  perTxCap: bigint;
  dailyCap: bigint;
  windowStart: bigint;
  windowSpent: bigint;
  frozen: boolean;
  merchants: string[];
  spendCount: bigint;
  totalSpent: bigint;
  lastSpendTs: bigint;
}

export interface SpendReceiptView {
  seq: bigint;
  subId: bigint;
  agent: string;
  merchant: string;
  amount: bigint;
  memo: string;
  ledgerTs: bigint;
  ledgerSeq: number;
}

export interface VaultSnapshot {
  contractId: string;
  latestLedger: number;
  config: VaultConfigView;
  subVaults: SubVaultView[];
  recentSpends: SpendReceiptView[];
}

export interface TxReceipt {
  label: string;
  method: string;
  txHash: string;
  ledger: number;
  elapsedMs: number;
  explorerUrl: string;
}

export interface SandboxSession {
  contractId: string;
  ownerKp: Keypair;
  agentKp: Keypair;
  agentKeys: Record<string, Keypair>;
  merchantKp: Keypair;
  attackerKp: Keypair;
  pqKp: PqKeypair;
  subId: bigint;
  nextSubId: bigint;
  muxedAddress: string;
}

async function simulateRead(contractId: string, method: string, args: xdr.ScVal[] = []) {
  const dummyAccount = {
    accountId: () => deployment.publicActors.owner,
    sequenceNumber: () => '0',
    incrementSequenceNumber: () => {},
  };
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(dummyAccount as never, {
    fee: '100',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error);
  }
  if (!sim.result?.retval) {
    throw new Error(`No retval from ${method}`);
  }
  return scValToNative(sim.result.retval);
}

export async function fetchVaultSnapshot(contractId: string): Promise<VaultSnapshot> {
  const [latest, rawCfg, rawSubs, rawSpends] = await Promise.all([
    server.getLatestLedger(),
    simulateRead(contractId, 'get_config'),
    simulateRead(contractId, 'list_sub_vaults'),
    simulateRead(contractId, 'get_recent_spends', [nativeToScVal(20, { type: 'u32' })]),
  ]);

  const pkBytes = rawCfg.pq_pubkey instanceof Uint8Array
    ? rawCfg.pq_pubkey
    : new Uint8Array(rawCfg.pq_pubkey);

  const config: VaultConfigView = {
    owner: String(rawCfg.owner),
    token: String(rawCfg.token),
    pqPubkeyFingerprint: toHex(sha256Bytes(pkBytes)),
    pqPubkeyBytes: pkBytes.length,
    pqNonce: BigInt(rawCfg.pq_nonce),
    globalFrozen: Boolean(rawCfg.global_frozen),
    totalSubVaults: Number(rawCfg.total_sub_vaults),
    totalSpends: BigInt(rawCfg.total_spends),
    totalVolume: BigInt(rawCfg.total_volume),
    pqVerifications: BigInt(rawCfg.pq_verifications),
    muxedDeposits: BigInt(rawCfg.muxed_deposits),
    createdAt: BigInt(rawCfg.created_at),
  };

  const subVaults: SubVaultView[] = (rawSubs as Array<Record<string, unknown>>).map((s) => {
    const subId = BigInt(s.sub_id as string | number | bigint);
    return {
      subId,
      muxedAddress: encodeMuxedContractAddress(contractId, subId),
      label: String(s.label),
      agent: String(s.agent),
      balance: BigInt(s.balance as string | number | bigint),
      perTxCap: BigInt(s.per_tx_cap as string | number | bigint),
      dailyCap: BigInt(s.daily_cap as string | number | bigint),
      windowStart: BigInt(s.window_start as string | number | bigint),
      windowSpent: BigInt(s.window_spent as string | number | bigint),
      frozen: Boolean(s.frozen),
      merchants: (s.merchants as string[]).map(String),
      spendCount: BigInt(s.spend_count as string | number | bigint),
      totalSpent: BigInt(s.total_spent as string | number | bigint),
      lastSpendTs: BigInt(s.last_spend_ts as string | number | bigint),
    };
  });

  const recentSpends: SpendReceiptView[] = (rawSpends as Array<Record<string, unknown>>).map((r) => ({
    seq: BigInt(r.seq as string | number | bigint),
    subId: BigInt(r.sub_id as string | number | bigint),
    agent: String(r.agent),
    merchant: String(r.merchant),
    amount: BigInt(r.amount as string | number | bigint),
    memo: String(r.memo),
    ledgerTs: BigInt(r.ledger_ts as string | number | bigint),
    ledgerSeq: Number(r.ledger_seq),
  }));

  return {
    contractId,
    latestLedger: latest.sequence,
    config,
    subVaults,
    recentSpends,
  };
}

export async function fundWithFriendbot(publicKey: string): Promise<void> {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok) {
    throw new Error(`Friendbot funding failed (${res.status})`);
  }
}

async function submitAndWait(
  signer: Keypair,
  op: xdr.Operation,
  label: string,
  method: string
): Promise<TxReceipt & { rawReturnVal?: xdr.ScVal }> {
  const t0 = performance.now();
  const account = await server.getAccount(signer.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error);
  }
  const prepared = SorobanRpc.assembleTransaction(tx, sim).build();
  prepared.sign(signer);

  const sent = await server.sendTransaction(prepared);
  if (sent.status === 'ERROR') {
    throw new Error(`Transaction rejected by RPC: ${sent.status}`);
  }

  let res = await server.getTransaction(sent.hash);
  while (res.status === 'NOT_FOUND') {
    await new Promise((r) => setTimeout(r, 1200));
    res = await server.getTransaction(sent.hash);
  }
  const elapsedMs = Math.round(performance.now() - t0);
  if (res.status !== 'SUCCESS') {
    throw new Error(`Transaction failed: ${res.status}`);
  }
  return {
    label,
    method,
    txHash: sent.hash,
    ledger: res.ledger,
    elapsedMs,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
    rawReturnVal: res.returnValue,
  };
}

export async function invokeContractTx(
  signer: Keypair,
  contractId: string,
  method: string,
  args: xdr.ScVal[],
  label: string
): Promise<TxReceipt> {
  const contract = new Contract(contractId);
  return await submitAndWait(signer, contract.call(method, ...args), label, method);
}

export async function simulateContractRevert(
  signer: Keypair,
  contractId: string,
  method: string,
  args: xdr.ScVal[]
): Promise<{ reverted: boolean; error: string; elapsedMs: number }> {
  const t0 = performance.now();
  const account = await server.getAccount(signer.publicKey());
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  const elapsedMs = Math.round(performance.now() - t0);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    return { reverted: true, error: sim.error, elapsedMs };
  }
  return { reverted: false, error: 'Unexpectedly succeeded', elapsedMs };
}

/**
 * Spins up a brand-new live BellVault instance on Stellar Testnet directly from our
 * deployed Protocol 30 WASM hash (zero extensions, funded via Friendbot), registers
 * a real browser-generated FIPS 204 ML-DSA-44 keypair, creates Agent #1001, and
 * sends a real CAP-0084 W... Muxed Deposit!
 */
export async function launchInteractiveSandbox(
  onProgress: (step: string) => void
): Promise<{ session: SandboxSession; receipts: TxReceipt[] }> {
  const receipts: TxReceipt[] = [];
  onProgress('1/5 Funding ephemeral Owner, AI Agent, Merchant & Attacker via Friendbot…');
  const ownerKp = Keypair.random();
  const agentKp = Keypair.random();
  const merchantKp = Keypair.random();
  const attackerKp = Keypair.random();

  await Promise.all([
    fundWithFriendbot(ownerKp.publicKey()),
    fundWithFriendbot(agentKp.publicKey()),
    fundWithFriendbot(merchantKp.publicKey()),
    fundWithFriendbot(attackerKp.publicKey()),
  ]);

  onProgress('2/5 Generating FIPS 204 ML-DSA-44 Post-Quantum keypair (1,312B pubkey) in browser…');
  const pqKp = generatePqKeypair();

  onProgress('3/5 Deploying fresh BellVault contract instance from Protocol 30 WASM on Testnet…');
  const salt = new Uint8Array(32);
  crypto.getRandomValues(salt);
  const createOp = Operation.createCustomContract({
    address: Address.fromString(ownerKp.publicKey()),
    wasmHash: Buffer.from(BELLVAULT_WASM_HASH, 'hex'),
    salt: Buffer.from(salt),
  });
  const deployRes = await submitAndWait(
    ownerKp,
    createOp,
    'Deploy Fresh BellVault Instance (Protocol 30 WASM)',
    'createCustomContract'
  );
  receipts.push(deployRes);
  if (!deployRes.rawReturnVal) {
    throw new Error('Missing deployed contract address return value');
  }
  const contractId = String(scValToNative(deployRes.rawReturnVal));

  onProgress(`4/5 Initializing ${shortAddr(contractId)} with ML-DSA-44 key + creating Sub-Vault #1001…`);
  receipts.push(
    await invokeContractTx(
      ownerKp,
      contractId,
      'initialize',
      [
        Address.fromString(ownerKp.publicKey()).toScVal(),
        Address.fromString(XLM_SAC).toScVal(),
        xdr.ScVal.scvBytes(Buffer.from(pqKp.publicKey)),
      ],
      'Initialize BellVault with Browser ML-DSA-44 Key'
    )
  );

  const subId = 1001n;
  const perTxCap = 50_000_000n;  // 5 XLM
  const dailyCap = 200_000_000n; // 20 XLM
  const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 900);
  const { signature } = signPqAction(pqKp.secretKey, {
    contractId,
    actionCode: ACTION.CREATE_SUB,
    subId,
    valA: perTxCap,
    valB: dailyCap,
    nonce: 0n,
    expiresAt,
    extraDigest: hashAddressStrkey(agentKp.publicKey()),
  });

  receipts.push(
    await invokeContractTx(
      ownerKp,
      contractId,
      'create_sub_vault',
      [
        nativeToScVal(subId, { type: 'u64' }),
        nativeToScVal('Sandbox AI Agent #1001', { type: 'string' }),
        Address.fromString(agentKp.publicKey()).toScVal(),
        nativeToScVal(perTxCap, { type: 'i128' }),
        nativeToScVal(dailyCap, { type: 'i128' }),
        xdr.ScVal.scvVec([Address.fromString(merchantKp.publicKey()).toScVal()]),
        nativeToScVal(expiresAt, { type: 'u64' }),
        xdr.ScVal.scvBytes(Buffer.from(signature)),
      ],
      'ML-DSA-44 Signed Create Sub-Vault #1001'
    )
  );

  onProgress('5/5 Routing 25 XLM via CAP-0084 W… Muxed Contract Deposit Address…');
  const muxedAddress = encodeMuxedContractAddress(contractId, subId);
  receipts.push(
    await invokeContractTx(
      ownerKp,
      contractId,
      'deposit_muxed',
      [
        Address.fromString(ownerKp.publicKey()).toScVal(),
        Address.fromString(muxedAddress).toScVal(),
        nativeToScVal(250_000_000n, { type: 'i128' }), // 25 XLM
      ],
      `CAP-0084 Muxed Deposit 25.00 XLM -> ${shortAddr(muxedAddress, 8, 6)}`
    )
  );

  return {
    session: {
      contractId,
      ownerKp,
      agentKp,
      agentKeys: { [String(subId)]: agentKp },
      merchantKp,
      attackerKp,
      pqKp,
      subId,
      nextSubId: subId + 1n,
      muxedAddress,
    },
    receipts,
  };
}

/**
 * Provisions an additional isolated AI Agent Sub-Vault (#1002, #1003, ...) on the
 * EXACT SAME BellVault contract via FIPS 204 ML-DSA-44 signature + CAP-0084 W... deposit.
 */
export async function provisionAdditionalSubVault(
  session: SandboxSession,
  currentNonce: bigint,
  params: {
    label: string;
    perTxCapXlm: number;
    dailyCapXlm: number;
    initialDepositXlm: number;
  },
  onProgress: (step: string) => void
): Promise<{ session: SandboxSession; receipts: TxReceipt[] }> {
  const receipts: TxReceipt[] = [];
  const subId = session.nextSubId;
  const newAgentKp = Keypair.random();

  onProgress(`1/3 Funding new delegated Agent #${subId} via Friendbot…`);
  await fundWithFriendbot(newAgentKp.publicKey());

  const perTxCap = BigInt(Math.round(params.perTxCapXlm * 1e7));
  const dailyCap = BigInt(Math.round(params.dailyCapXlm * 1e7));
  const depositAmt = BigInt(Math.round(params.initialDepositXlm * 1e7));
  const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 900);

  onProgress(`2/3 Signing FIPS 204 ML-DSA-44 create_sub_vault for Sub-ID #${subId}…`);
  const { signature } = signPqAction(session.pqKp.secretKey, {
    contractId: session.contractId,
    actionCode: ACTION.CREATE_SUB,
    subId,
    valA: perTxCap,
    valB: dailyCap,
    nonce: currentNonce,
    expiresAt,
    extraDigest: hashAddressStrkey(newAgentKp.publicKey()),
  });

  receipts.push(
    await invokeContractTx(
      session.ownerKp,
      session.contractId,
      'create_sub_vault',
      [
        nativeToScVal(subId, { type: 'u64' }),
        nativeToScVal(params.label.trim() || `AI Worker #${subId}`, { type: 'string' }),
        Address.fromString(newAgentKp.publicKey()).toScVal(),
        nativeToScVal(perTxCap, { type: 'i128' }),
        nativeToScVal(dailyCap, { type: 'i128' }),
        xdr.ScVal.scvVec([Address.fromString(session.merchantKp.publicKey()).toScVal()]),
        nativeToScVal(expiresAt, { type: 'u64' }),
        xdr.ScVal.scvBytes(Buffer.from(signature)),
      ],
      `ML-DSA-44 Create Sub-Vault #${subId} (${params.label})`
    )
  );

  if (depositAmt > 0n) {
    const wAddr = encodeMuxedContractAddress(session.contractId, subId);
    onProgress(`3/3 Routing ${params.initialDepositXlm} XLM via CAP-0084 ${shortAddr(wAddr, 8, 6)}…`);
    receipts.push(
      await invokeContractTx(
        session.ownerKp,
        session.contractId,
        'deposit_muxed',
        [
          Address.fromString(session.ownerKp.publicKey()).toScVal(),
          Address.fromString(wAddr).toScVal(),
          nativeToScVal(depositAmt, { type: 'i128' }),
        ],
        `CAP-0084 Muxed Deposit ${params.initialDepositXlm.toFixed(2)} XLM -> #${subId}`
      )
    );
  }

  return {
    session: {
      ...session,
      agentKeys: { ...session.agentKeys, [String(subId)]: newAgentKp },
      nextSubId: subId + 1n,
    },
    receipts,
  };
}
