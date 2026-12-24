import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, StrKey, nativeToScVal } from '@stellar/stellar-sdk';
import { BellVaultAgent, encodeMuxedContractAddress } from '../sdk/bellvault-agent.mjs';

const TEST_CONTRACT_ID = 'CCTT3VMIXJGIJJHPCMLFG4XOR34G77XMOUK7G4DQ3KFX4OSJNLKMHH3H';
const TEST_MERCHANT = Keypair.random().publicKey();
const TEST_ROGUE = Keypair.random().publicKey();
const TEST_AGENT_KP = Keypair.random();

function makeAgent(overrides = {}) {
  return new BellVaultAgent({
    contractId: TEST_CONTRACT_ID,
    subId: 2048n,
    agentSecret: TEST_AGENT_KP.secret(),
    ...overrides,
  });
}

describe('encodeMuxedContractAddress (CAP-0084)', () => {
  test('encodes contract ID and big-endian 64-bit subId into a valid M/W muxed StrKey', () => {
    const subId = 2048n;
    const muxed = encodeMuxedContractAddress(TEST_CONTRACT_ID, subId);
    assert.ok(muxed.startsWith('M') || muxed.startsWith('W'), `unexpected prefix: ${muxed}`);
    const decoded = StrKey.decodeMuxedContract(muxed);
    assert.equal(decoded.length, 40);
    const rawContract = StrKey.decodeContract(TEST_CONTRACT_ID);
    assert.deepEqual(new Uint8Array(decoded.subarray(0, 32)), new Uint8Array(rawContract));
    const parsedSubId = new DataView(decoded.buffer, decoded.byteOffset, decoded.byteLength).getBigUint64(32, false);
    assert.equal(parsedSubId, subId);
  });

  test('produces distinct muxed addresses for different sub-vault IDs on the same contract', () => {
    const w1 = encodeMuxedContractAddress(TEST_CONTRACT_ID, 1001n);
    const w2 = encodeMuxedContractAddress(TEST_CONTRACT_ID, 1002n);
    assert.notEqual(w1, w2);
  });

  test('supports max u64 boundary subId without precision loss', () => {
    const maxU64 = (1n << 64n) - 1n;
    const muxed = encodeMuxedContractAddress(TEST_CONTRACT_ID, maxU64);
    const decoded = StrKey.decodeMuxedContract(muxed);
    const parsedSubId = new DataView(decoded.buffer, decoded.byteOffset, decoded.byteLength).getBigUint64(32, false);
    assert.equal(parsedSubId, maxU64);
  });
});

describe('BellVaultAgent constructor & validation', () => {
  test('throws descriptive errors when required parameters are missing', () => {
    assert.throws(() => new BellVaultAgent({ subId: 1n, agentSecret: TEST_AGENT_KP.secret() }), /contractId is required/);
    assert.throws(() => new BellVaultAgent({ contractId: TEST_CONTRACT_ID, agentSecret: TEST_AGENT_KP.secret() }), /subId is required/);
    assert.throws(() => new BellVaultAgent({ contractId: TEST_CONTRACT_ID, subId: 1n }), /agentSecret is required/);
  });

  test('accepts subId 0n and returns matching CAP-0084 deposit address', () => {
    const agent = makeAgent({ subId: 0n });
    assert.equal(agent.subId, 0n);
    assert.equal(agent.getMuxedDepositAddress(), encodeMuxedContractAddress(TEST_CONTRACT_ID, 0n));
  });
});

describe('BellVaultAgent.checkPolicyBeforeSpend', () => {
  const baseStatus = {
    subId: 2048n,
    muxedAddress: encodeMuxedContractAddress(TEST_CONTRACT_ID, 2048n),
    label: 'Agent #2048',
    agent: TEST_AGENT_KP.publicKey(),
    balanceStroops: 150_000_000n,
    balanceXlm: 15,
    perTxCapStroops: 50_000_000n,
    perTxCapXlm: 5,
    dailyCapStroops: 100_000_000n,
    dailyCapXlm: 10,
    windowSpentStroops: 60_000_000n,
    windowSpentXlm: 6,
    remainingDailyXlm: 4,
    frozen: false,
    merchants: [TEST_MERCHANT],
  };

  test('allows spend when every on-chain guardrail passes', async () => {
    const agent = makeAgent();
    agent.getSubVaultStatus = async () => ({ ...baseStatus });
    const res = await agent.checkPolicyBeforeSpend({ merchant: TEST_MERCHANT, amountXlm: 3.5 });
    assert.equal(res.allowed, true);
    assert.deepEqual(res.reasons, []);
  });

  test('flags frozen vault, unapproved merchant, per-tx cap, 24h budget, and balance violations', async () => {
    const agent = makeAgent();
    agent.getSubVaultStatus = async () => ({
      ...baseStatus,
      frozen: true,
      balanceXlm: 2,
      remainingDailyXlm: 1,
    });
    const res = await agent.checkPolicyBeforeSpend({ merchant: TEST_ROGUE, amountXlm: 8 });
    assert.equal(res.allowed, false);
    assert.equal(res.reasons.length, 5);
    assert.ok(res.reasons.some((r) => r.includes('FROZEN')));
    assert.ok(res.reasons.some((r) => r.includes('allowlist')));
    assert.ok(res.reasons.some((r) => r.includes('per-tx cap')));
    assert.ok(res.reasons.some((r) => r.includes('remaining 24h budget')));
    assert.ok(res.reasons.some((r) => r.includes('Insufficient isolated balance')));
  });
});

describe('BellVaultAgent.payMerchant error handling', () => {
  test('rejects zero and negative XLM spend amounts before touching RPC', async () => {
    const agent = makeAgent();
    await assert.rejects(() => agent.payMerchant({ merchant: TEST_MERCHANT, amountXlm: 0 }), /positive/);
    await assert.rejects(() => agent.payMerchant({ merchant: TEST_MERCHANT, amountXlm: -1.5 }), /positive/);
  });

  test('propagates Soroban simulation revert error cleanly', async () => {
    const agent = makeAgent();
    agent.server = {
      getAccount: async () => ({
        accountId: () => TEST_AGENT_KP.publicKey(),
        sequenceNumber: () => '100',
        incrementSequenceNumber() {},
      }),
      simulateTransaction: async () => ({
        error: 'HostError: Error(Contract, #11)',
        _isError: true,
      }),
    };
    await assert.rejects(
      () => agent.payMerchant({ merchant: TEST_ROGUE, amountXlm: 1 }),
      (err) => err.message.includes('On-chain guardrail rejected spend') && err.sorobanError.includes('#11')
    );
  });

  test('getSubVaultStatus parses native Soroban ScVal retval into typed view', async () => {
    const agent = makeAgent();
    agent.server = {
      getAccount: async () => ({
        accountId: () => TEST_AGENT_KP.publicKey(),
        sequenceNumber: () => '1',
        incrementSequenceNumber() {},
      }),
      simulateTransaction: async () => ({
        result: {
          retval: nativeToScVal({
            sub_id: 2048n,
            label: 'Inference Worker',
            agent: TEST_AGENT_KP.publicKey(),
            balance: 125_000_000n,
            per_tx_cap: 50_000_000n,
            daily_cap: 200_000_000n,
            window_spent: 35_000_000n,
            frozen: false,
            merchants: [TEST_MERCHANT],
          }),
        },
      }),
    };
    const status = await agent.getSubVaultStatus();
    assert.equal(status.subId, 2048n);
    assert.equal(status.balanceXlm, 12.5);
    assert.equal(status.remainingDailyXlm, 16.5);
    assert.equal(status.frozen, false);
    assert.deepEqual(status.merchants, [TEST_MERCHANT]);
  });
});
