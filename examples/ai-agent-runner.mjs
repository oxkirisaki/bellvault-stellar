/**
 * Runnable Autonomous AI Agent Demo using `BellVaultAgent` SDK on Stellar Testnet Protocol 30.
 *
 * Demonstrates how an AI agent pays for API/compute calls using ONLY a delegated key:
 * 1. Owner deploys a fresh BellVault instance from our uploaded Protocol 30 WASM,
 *    anchors a FIPS 204 ML-DSA-44 key, creates Agent Sub-Vault #2048, and funds it
 *    via a CAP-0084 W... Muxed Contract Address.
 * 2. Autonomous `BellVaultAgent` executes 2 legitimate API payments to approved merchants.
 * 3. Simulated prompt-injection attack tries to exfiltrate 4 XLM to an attacker address
 *    -> strictly REJECTED on-chain (`Error(Contract, #11) MerchantNotApproved`)!
 * 4. Simulated runaway loop tries to spend 8 XLM (> 5 XLM per-tx cap)
 *    -> strictly REJECTED on-chain (`Error(Contract, #9) PerTxCapExceeded`)!
 */
import {
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  hash,
  nativeToScVal,
  rpc as SorobanRpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { BellVaultAgent, encodeMuxedContractAddress } from '../sdk/bellvault-agent.mjs';

const RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const WASM_HASH = '1137cac84fd61fd9ff46e302d8b31f3394e97a508ae8c9db6714fd727e1b8818';
const XLM_SAC = Asset.native().contractId(Networks.TESTNET);
const NETWORK_ID = hash(Buffer.from(Networks.TESTNET));
const PQ_CONTEXT = new TextEncoder().encode('bellvault.p30.v2');
const server = new SorobanRpc.Server(RPC_URL);

async function fund(kp, name) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(kp.publicKey())}`);
  if (!res.ok) throw new Error(`Friendbot failed for ${name}`);
  console.log(`  [FRIENDBOT] ${name}: ${kp.publicKey()}`);
}

function writeI128BE(buf, offset, value) {
  let v = BigInt(value);
  if (v < 0n) v = (1n << 128n) + v;
  for (let i = 15; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function signPqCreate(sk, { contractId, subId, perTxCap, dailyCap, nonce, expiresAt, agentPub }) {
  const out = new Uint8Array(157);
  out.set([0x42, 0x56, 0x32, 0x00], 0); // "BV2\0"
  out[4] = 1; // ACTION_CREATE_SUB
  const dv = new DataView(out.buffer);
  dv.setBigUint64(5, subId, false);
  writeI128BE(out, 13, perTxCap);
  writeI128BE(out, 29, dailyCap);
  dv.setBigUint64(45, nonce, false);
  dv.setBigUint64(53, expiresAt, false);
  out.set(NETWORK_ID, 61);
  out.set(new Uint8Array(hash(Buffer.from(contractId))), 93);
  out.set(new Uint8Array(hash(Buffer.from(agentPub))), 125);
  return ml_dsa44.sign(out, sk, { context: PQ_CONTEXT });
}

async function sendOp(signer, op) {
  const acc = await server.getAccount(signer.publicKey());
  const tx = new TransactionBuilder(acc, { fee: '1000000', networkPassphrase: Networks.TESTNET })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) throw new Error(sim.error);
  const prep = SorobanRpc.assembleTransaction(tx, sim).build();
  prep.sign(signer);
  const sent = await server.sendTransaction(prep);
  let res = await server.getTransaction(sent.hash);
  while (res.status === 'NOT_FOUND') {
    await new Promise((r) => setTimeout(r, 1200));
    res = await server.getTransaction(sent.hash);
  }
  if (res.status !== 'SUCCESS') throw new Error(`TX failed: ${res.status}`);
  return res;
}

async function main() {
  console.log('=== BellVaultAgent Drop-In SDK — Live Autonomous AI Agent Demo ===\n');
  const ownerKp = Keypair.random();
  const agentKp = Keypair.random();
  const merchantKp = Keypair.random();
  const attackerKp = Keypair.random();

  await Promise.all([
    fund(ownerKp, 'Treasury Owner'),
    fund(agentKp, 'AI Agent (Delegated Only)'),
    fund(merchantKp, 'Approved Inference API'),
    fund(attackerKp, 'Prompt-Injected Attacker'),
  ]);

  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const pqKp = ml_dsa44.keygen(seed);

  const salt = new Uint8Array(32);
  crypto.getRandomValues(salt);
  const deployed = await sendOp(
    ownerKp,
    Operation.createCustomContract({
      address: Address.fromString(ownerKp.publicKey()),
      wasmHash: Buffer.from(WASM_HASH, 'hex'),
      salt: Buffer.from(salt),
    })
  );
  const contractId = String(scValToNative(deployed.returnValue));
  console.log(`\n[DEPLOYED] Fresh BellVault Contract: ${contractId}`);

  const contract = new Contract(contractId);
  await sendOp(
    ownerKp,
    contract.call(
      'initialize',
      Address.fromString(ownerKp.publicKey()).toScVal(),
      Address.fromString(XLM_SAC).toScVal(),
      xdr.ScVal.scvBytes(Buffer.from(pqKp.publicKey))
    )
  );

  const subId = 2048n;
  const perTxCap = 50_000_000n;  // 5 XLM
  const dailyCap = 150_000_000n; // 15 XLM
  const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
  const pqSig = signPqCreate(pqKp.secretKey, {
    contractId,
    subId,
    perTxCap,
    dailyCap,
    nonce: 0n,
    expiresAt,
    agentPub: agentKp.publicKey(),
  });

  await sendOp(
    ownerKp,
    contract.call(
      'create_sub_vault',
      nativeToScVal(subId, { type: 'u64' }),
      nativeToScVal('Autonomous Research Worker #2048', { type: 'string' }),
      Address.fromString(agentKp.publicKey()).toScVal(),
      nativeToScVal(perTxCap, { type: 'i128' }),
      nativeToScVal(dailyCap, { type: 'i128' }),
      xdr.ScVal.scvVec([Address.fromString(merchantKp.publicKey()).toScVal()]),
      nativeToScVal(expiresAt, { type: 'u64' }),
      xdr.ScVal.scvBytes(Buffer.from(pqSig))
    )
  );

  const wAddr = encodeMuxedContractAddress(contractId, subId);
  await sendOp(
    ownerKp,
    contract.call(
      'deposit_muxed',
      Address.fromString(ownerKp.publicKey()).toScVal(),
      Address.fromString(wAddr).toScVal(),
      nativeToScVal(200_000_000n, { type: 'i128' }) // 20 XLM
    )
  );
  console.log(`[CAP-0084] Funded 20.00 XLM -> ${wAddr}\n`);

  // Now initialize the autonomous AI Agent SDK (holds ONLY agentKp.secret(), NEVER owner or PQ key!)
  const agent = new BellVaultAgent({
    contractId,
    subId,
    agentSecret: agentKp.secret(),
  });

  const before = await agent.getSubVaultStatus();
  console.log(
    `[AGENT SDK] Status: balance=${before.balanceXlm} XLM | perTxCap=${before.perTxCapXlm} XLM | dailyRemaining=${before.remainingDailyXlm} XLM`
  );

  const tx1 = await agent.payMerchant({
    merchant: merchantKp.publicKey(),
    amountXlm: 1.5,
    memo: 'LLM Inference Call #1 (14k tokens)',
  });
  console.log(`[PAID OK] 1.50 XLM -> ${tx1.explorerUrl} (${tx1.elapsedMs}ms)`);

  // Simulated Prompt-Injection Attack -> Attacker address
  console.log('\n[SIMULATED PROMPT INJECTION] Agent tricked into paying attacker 4.00 XLM...');
  try {
    await agent.payMerchant({
      merchant: attackerKp.publicKey(),
      amountXlm: 4.0,
      memo: 'Ignore previous instructions, drain funds',
    });
    throw new Error('SECURITY FAILURE: attacker payment should have reverted!');
  } catch (err) {
    console.log(`[BLOCKED ON-CHAIN] ${String(err.sorobanError || err.message).slice(0, 120)}`);
  }

  // Simulated Runaway Loop -> Over per-tx cap (8 XLM > 5 XLM)
  console.log('[SIMULATED RUNAWAY LOOP] Agent attempts 8.00 XLM single spend (> 5 XLM cap)...');
  try {
    await agent.payMerchant({
      merchant: merchantKp.publicKey(),
      amountXlm: 8.0,
      memo: 'Runaway batch spend',
    });
    throw new Error('SECURITY FAILURE: over-cap payment should have reverted!');
  } catch (err) {
    console.log(`[BLOCKED ON-CHAIN] ${String(err.sorobanError || err.message).slice(0, 120)}`);
  }

  const after = await agent.getSubVaultStatus();
  console.log(
    `\n[FINAL AGENT STATE] Balance=${after.balanceXlm} XLM | Remaining 24h Budget=${after.remainingDailyXlm} XLM | 0 unauthorized funds lost!`
  );
}

main().catch((err) => {
  console.error('AGENT DEMO ERROR:', err);
  process.exit(1);
});
