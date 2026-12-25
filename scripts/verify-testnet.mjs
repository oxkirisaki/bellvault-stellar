import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  hash,
  nativeToScVal,
  rpc as SorobanRpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

const RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const NETWORK_PASSPHRASE = Networks.TESTNET;
const NETWORK_ID = hash(Buffer.from(NETWORK_PASSPHRASE));
const XLM_SAC = Asset.native().contractId(NETWORK_PASSPHRASE);
const PQ_CONTEXT = new TextEncoder().encode('bellvault.p30.v2');

const CONTRACT_ID = process.env.BELLVAULT_CONTRACT_ID;
const WASM_HASH = process.env.BELLVAULT_WASM_HASH;
if (!CONTRACT_ID) {
  throw new Error('Set BELLVAULT_CONTRACT_ID before running scripts/verify-testnet.mjs');
}

const ACTION = {
  CREATE_SUB: 1,
  UPDATE_POLICY: 2,
  SET_FROZEN: 3,
  ADD_MERCHANT: 4,
  REMOVE_MERCHANT: 5,
  GLOBAL_FREEZE: 6,
  ROTATE_PQ_KEY: 7,
  RECLAIM_FUNDS: 8,
};

const server = new SorobanRpc.Server(RPC_URL);

function encodeMuxedContractAddress(contractId, subIdBigInt) {
  const rawCid = StrKey.decodeContract(contractId);
  const buf = new Uint8Array(40);
  buf.set(rawCid, 0);
  new DataView(buf.buffer).setBigUint64(32, BigInt(subIdBigInt), false);
  return StrKey.encodeMuxedContract(Buffer.from(buf));
}

function sha256Bytes(bytes) {
  return new Uint8Array(hash(Buffer.from(bytes)));
}

function hashAddressStrkey(addrStr) {
  return sha256Bytes(new TextEncoder().encode(addrStr));
}

function writeI128BE(buf, offset, value) {
  let v = BigInt(value);
  if (v < 0n) {
    v = (1n << 128n) + v;
  }
  for (let i = 15; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function buildCanonicalPqPayload({
  contractId = CONTRACT_ID,
  actionCode,
  subId,
  valA = 0n,
  valB = 0n,
  nonce,
  expiresAt,
  extraDigest = new Uint8Array(32),
}) {
  const out = new Uint8Array(157);
  out.set([0x42, 0x56, 0x32, 0x00], 0); // "BV2\0"
  out[4] = actionCode & 0xff;
  const dv = new DataView(out.buffer);
  dv.setBigUint64(5, BigInt(subId), false);
  writeI128BE(out, 13, BigInt(valA));
  writeI128BE(out, 29, BigInt(valB));
  dv.setBigUint64(45, BigInt(nonce), false);
  dv.setBigUint64(53, BigInt(expiresAt), false);
  out.set(NETWORK_ID, 61);
  out.set(hashAddressStrkey(contractId), 93);
  out.set(extraDigest, 125);
  return out;
}

function signPqAction(secretKey, params) {
  const payload = buildCanonicalPqPayload(params);
  const sig = ml_dsa44.sign(payload, secretKey, { context: PQ_CONTEXT });
  return { payload, sig };
}

async function fundAccount(kp, label) {
  const pub = kp.publicKey();
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(pub)}`);
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(`Friendbot failed for ${label}: ${res.status} ${txt.slice(0, 120)}`);
  }
  console.log(`  [FUNDED] ${label}: ${pub}`);
}

async function invokeTx(signer, contractId, method, args, label) {
  const t0 = Date.now();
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
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`SIM_ERROR(${label}): ${sim.error}`);
  }
  const prepared = SorobanRpc.assembleTransaction(tx, sim).build();
  prepared.sign(signer);

  const sent = await server.sendTransaction(prepared);
  if (sent.status === 'ERROR') {
    throw new Error(`SEND_ERROR(${label}): ${JSON.stringify(sent.errorResult)}`);
  }

  let res = await server.getTransaction(sent.hash);
  while (res.status === 'NOT_FOUND') {
    await new Promise((r) => setTimeout(r, 1200));
    res = await server.getTransaction(sent.hash);
  }
  const elapsedMs = Date.now() - t0;
  if (res.status !== 'SUCCESS') {
    throw new Error(`TX_FAILED(${label}): ${res.status}`);
  }
  console.log(
    `  [OK ${elapsedMs}ms] ${label} -> tx=${sent.hash} (ledger ${res.ledger})`
  );
  return {
    label,
    method,
    txHash: sent.hash,
    ledger: res.ledger,
    elapsedMs,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
    result: res.returnValue ? scValToNative(res.returnValue) : null,
  };
}

async function expectSimulationRevert(signer, contractId, method, args, label) {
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
  if (!SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`EXPECTED REVERT BUT SUCCEEDED for ${label}!`);
  }
  const summary = String(sim.error).replace(/\s+/g, ' ').slice(0, 180);
  console.log(`  [BLOCKED ON-CHAIN] ${label} -> ${summary}`);
  return { label, blocked: true, error: summary };
}

async function main() {
  console.log('=== BellVault Protocol 30 ("Bell") Live Stellar Testnet Verification ===');
  console.log('Contract ID:', CONTRACT_ID);
  console.log('XLM SAC:    ', XLM_SAC);

  // Check if contract is already initialized
  const dummyKp = Keypair.random();
  const ownerKp = Keypair.random();
  const agent1Kp = Keypair.random();
  const agent2Kp = Keypair.random();
  const agent3Kp = Keypair.random();
  const merchant1Kp = Keypair.random();
  const merchant2Kp = Keypair.random();
  const attackerKp = Keypair.random();

  console.log('\n1) Funding ephemeral Testnet accounts via Friendbot...');
  await Promise.all([
    fundAccount(ownerKp, 'Owner Treasury'),
    fundAccount(agent1Kp, 'Agent #1001 (Research)'),
    fundAccount(agent2Kp, 'Agent #1002 (DevOps SRE)'),
    fundAccount(agent3Kp, 'Agent #1003 (Quant Sentinel)'),
    fundAccount(merchant1Kp, 'Merchant #1 (OpenCompute RPC)'),
    fundAccount(merchant2Kp, 'Merchant #2 (Cloud GPU API)'),
    fundAccount(attackerKp, 'Rogue Attacker'),
  ]);

  // Generate real FIPS 204 ML-DSA-44 Post-Quantum keypair!
  const pqSeed = new Uint8Array(32);
  crypto.getRandomValues(pqSeed);
  const pqKp = ml_dsa44.keygen(pqSeed);
  const pqFingerprint = Buffer.from(sha256Bytes(pqKp.publicKey)).toString('hex');
  console.log(`\n2) Generated FIPS 204 ML-DSA-44 Keypair (${pqKp.publicKey.length}B pubkey, sha256=${pqFingerprint.slice(0, 16)}...)`);

  const txLog = [];

  console.log('\n3) Initializing BellVault on Stellar Testnet Protocol 30...');
  txLog.push(
    await invokeTx(
      ownerKp,
      CONTRACT_ID,
      'initialize',
      [
        Address.fromString(ownerKp.publicKey()).toScVal(),
        Address.fromString(XLM_SAC).toScVal(),
        xdr.ScVal.scvBytes(Buffer.from(pqKp.publicKey)),
      ],
      'Initialize BellVault with FIPS 204 ML-DSA-44 Public Key'
    )
  );

  const latestLedger = await server.getLatestLedger();
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = BigInt(nowSec + 900);

  console.log('\n4) Creating 3 Isolated AI Agent Sub-Vaults via Protocol 30 CAP-0087 ML-DSA-44 Signatures...');
  const subSpecs = [
    {
      subId: 1001n,
      label: 'Research Inference Agent',
      agentKp: agent1Kp,
      perTxCap: 50_000_000n,  // 5 XLM
      dailyCap: 250_000_000n, // 25 XLM
      merchants: [merchant1Kp.publicKey(), merchant2Kp.publicKey()],
      deposit: 150_000_000n,  // 15 XLM
      spendAmt: 35_000_000n,  // 3.5 XLM
      spendMerchant: merchant1Kp.publicKey(),
      memo: 'Inference batch #42 — 12k tokens via OpenCompute',
    },
    {
      subId: 1002n,
      label: 'DevOps SRE Runbook Bot',
      agentKp: agent2Kp,
      perTxCap: 30_000_000n,  // 3 XLM
      dailyCap: 120_000_000n, // 12 XLM
      merchants: [merchant2Kp.publicKey()],
      deposit: 90_000_000n,   // 9 XLM
      spendAmt: 22_500_000n,  // 2.25 XLM
      spendMerchant: merchant2Kp.publicKey(),
      memo: 'Canary log indexing & CI GPU worker burst',
    },
    {
      subId: 1003n,
      label: 'Quant Risk Sentinel',
      agentKp: agent3Kp,
      perTxCap: 40_000_000n,  // 4 XLM
      dailyCap: 160_000_000n, // 16 XLM
      merchants: [merchant1Kp.publicKey()],
      deposit: 110_000_000n,  // 11 XLM
      spendAmt: 18_000_000n,  // 1.8 XLM
      spendMerchant: merchant1Kp.publicKey(),
      memo: 'Oracle telemetry feed subscription',
    },
  ];

  let nonce = 0n;
  const muxedMap = {};

  for (const s of subSpecs) {
    const { sig } = signPqAction(pqKp.secretKey, {
      actionCode: ACTION.CREATE_SUB,
      subId: s.subId,
      valA: s.perTxCap,
      valB: s.dailyCap,
      nonce,
      expiresAt,
      extraDigest: hashAddressStrkey(s.agentKp.publicKey()),
    });
    txLog.push(
      await invokeTx(
        ownerKp,
        CONTRACT_ID,
        'create_sub_vault',
        [
          nativeToScVal(s.subId, { type: 'u64' }),
          nativeToScVal(s.label, { type: 'string' }),
          Address.fromString(s.agentKp.publicKey()).toScVal(),
          nativeToScVal(s.perTxCap, { type: 'i128' }),
          nativeToScVal(s.dailyCap, { type: 'i128' }),
          xdr.ScVal.scvVec(s.merchants.map((m) => Address.fromString(m).toScVal())),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(sig)),
        ],
        `ML-DSA-44 Create Sub-Vault #${s.subId} (${s.label})`
      )
    );
    nonce += 1n;

    // Deposit real Testnet XLM via CAP-0084 Muxed Contract Address (W...)
    const wAddr = encodeMuxedContractAddress(CONTRACT_ID, s.subId);
    muxedMap[String(s.subId)] = wAddr;
    txLog.push(
      await invokeTx(
        ownerKp,
        CONTRACT_ID,
        'deposit_muxed',
        [
          Address.fromString(ownerKp.publicKey()).toScVal(),
          Address.fromString(wAddr).toScVal(),
          nativeToScVal(s.deposit, { type: 'i128' }),
        ],
        `CAP-0084 Muxed Deposit ${Number(s.deposit) / 1e7} XLM -> ${wAddr.slice(0, 12)}... (#${s.subId})`
      )
    );
  }

  console.log('\n5) Executing Real Delegated AI Agent Spends (Real Testnet XLM Transfers)...');
  for (const s of subSpecs) {
    txLog.push(
      await invokeTx(
        s.agentKp,
        CONTRACT_ID,
        'agent_spend',
        [
          nativeToScVal(s.subId, { type: 'u64' }),
          Address.fromString(s.spendMerchant).toScVal(),
          nativeToScVal(s.spendAmt, { type: 'i128' }),
          nativeToScVal(s.memo, { type: 'string' }),
        ],
        `Agent #${s.subId} Spend ${Number(s.spendAmt) / 1e7} XLM to Approved Merchant`
      )
    );
  }

  console.log('\n6) Running 4 Live Red-Team Attacks Against Stellar Testnet Protocol 30...');
  const redTeamResults = [];

  // Attack 1: Rogue Merchant Exfiltration
  redTeamResults.push(
    await expectSimulationRevert(
      agent1Kp,
      CONTRACT_ID,
      'agent_spend',
      [
        nativeToScVal(1001n, { type: 'u64' }),
        Address.fromString(attackerKp.publicKey()).toScVal(),
        nativeToScVal(10_000_000n, { type: 'i128' }),
        nativeToScVal('Unauthorized drain to attacker', { type: 'string' }),
      ],
      'Attack #1: Rogue Merchant Exfiltration (Error #11 MerchantNotApproved)'
    )
  );

  // Attack 2: Per-Tx Cap Breach
  redTeamResults.push(
    await expectSimulationRevert(
      agent1Kp,
      CONTRACT_ID,
      'agent_spend',
      [
        nativeToScVal(1001n, { type: 'u64' }),
        Address.fromString(merchant1Kp.publicKey()).toScVal(),
        nativeToScVal(90_000_000n, { type: 'i128' }), // 9 XLM > 5 XLM per-tx cap
        nativeToScVal('Oversized spend attempt', { type: 'string' }),
      ],
      'Attack #2: Per-Tx Cap Breach (Error #9 PerTxCapExceeded)'
    )
  );

  // Attack 3: 1-Bit Quantum Forgery in ML-DSA-44 Signature
  const { sig: validFreezeSig } = signPqAction(pqKp.secretKey, {
    actionCode: ACTION.SET_FROZEN,
    subId: 1003n,
    valA: 1n,
    valB: 0n,
    nonce,
    expiresAt,
  });
  const forgedSig = new Uint8Array(validFreezeSig);
  forgedSig[42] ^= 0x01; // Flip 1 single bit in 2,420-byte ML-DSA-44 sig
  redTeamResults.push(
    await expectSimulationRevert(
      ownerKp,
      CONTRACT_ID,
      'set_sub_frozen',
      [
        nativeToScVal(1003n, { type: 'u64' }),
        nativeToScVal(true, { type: 'bool' }),
        nativeToScVal(expiresAt, { type: 'u64' }),
        xdr.ScVal.scvBytes(Buffer.from(forgedSig)),
      ],
      'Attack #3: 1-Bit Corrupted ML-DSA-44 Signature (Protocol 30 Host Trap)'
    )
  );

  // Attack 4: Real ML-DSA-44 Kill-Switch -> Frozen Agent Spend Blocked!
  txLog.push(
    await invokeTx(
      ownerKp,
      CONTRACT_ID,
      'set_sub_frozen',
      [
        nativeToScVal(1003n, { type: 'u64' }),
        nativeToScVal(true, { type: 'bool' }),
        nativeToScVal(expiresAt, { type: 'u64' }),
        xdr.ScVal.scvBytes(Buffer.from(validFreezeSig)),
      ],
      'ML-DSA-44 Emergency Kill-Switch Freeze on Agent #1003'
    )
  );
  nonce += 1n;

  redTeamResults.push(
    await expectSimulationRevert(
      agent3Kp,
      CONTRACT_ID,
      'agent_spend',
      [
        nativeToScVal(1003n, { type: 'u64' }),
        Address.fromString(merchant1Kp.publicKey()).toScVal(),
        nativeToScVal(5_000_000n, { type: 'i128' }),
        nativeToScVal('Spend while frozen', { type: 'string' }),
      ],
      'Attack #4: Frozen Agent Spend Attempt (Error #7 VaultFrozen)'
    )
  );

  // Save public deployment & verification proof (ZERO secret keys!)
  const deploymentArtifact = {
    network: 'Stellar Testnet (Protocol 30 "Bell")',
    rpcUrl: RPC_URL,
    contractId: CONTRACT_ID,
    wasmHash: WASM_HASH,
    xlmSac: XLM_SAC,
    pqAlgorithm: 'FIPS 204 ML-DSA-44 (CAP-0087)',
    pqPubkeyFingerprint: pqFingerprint,
    verifiedAt: new Date().toISOString(),
    latestLedger: latestLedger.sequence,
    publicActors: {
      owner: ownerKp.publicKey(),
      merchant1: { name: 'OpenCompute RPC', address: merchant1Kp.publicKey() },
      merchant2: { name: 'Cloud GPU API', address: merchant2Kp.publicKey() },
      rogueAttacker: attackerKp.publicKey(),
    },
    muxedSubVaults: muxedMap,
    verifiedTransactions: txLog.map(({ label, method, txHash, ledger, elapsedMs, explorerUrl }) => ({
      label,
      method,
      txHash,
      ledger,
      elapsedMs,
      explorerUrl,
    })),
    redTeamProofs: redTeamResults,
  };

  const outPath = resolve(__dirname, '../src/data/testnet-deployment.json');
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(deploymentArtifact, null, 2), 'utf8');
  console.log(`\nALL LIVE PROTOCOL 30 VERIFICATIONS PASSED! Saved public manifest to ${outPath}`);
}

main().catch((err) => {
  console.error('\nVERIFY ERROR:', err);
  process.exit(1);
});
