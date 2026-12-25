import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, StrKey, nativeToScVal } from '@stellar/stellar-sdk';
import { BellVaultAgent, DAY_SECONDS, encodeMuxedContractAddress, xlmToStroops } from '../sdk/bellvault-agent.mjs';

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
      balanceStroops: 20_000_000n,
      balanceXlm: 2,
      remainingDailyStroops: 10_000_000n,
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
            window_start: 1_797_000_000n,
            window_spent: 35_000_000n,
            frozen: false,
            merchants: [TEST_MERCHANT],
          }),
        },
      }),
    };
    const status = await agent.getSubVaultStatus({ nowUnixSec: 1_797_001_000 });
    assert.equal(status.subId, 2048n);
    assert.equal(status.balanceXlm, 12.5);
    assert.equal(status.windowResetDue, false);
    assert.equal(status.remainingDailyXlm, 16.5);
    assert.equal(status.frozen, false);
    assert.deepEqual(status.merchants, [TEST_MERCHANT]);
  });
});

describe('xlmToStroops exact decimal parsing', () => {
  test('converts decimal strings and numbers without floating-point drift', () => {
    assert.equal(xlmToStroops('0.1'), 1_000_000n);
    assert.equal(xlmToStroops('1.14'), 11_400_000n);
    assert.equal(xlmToStroops(1.14), 11_400_000n);
    assert.equal(xlmToStroops('0.0000001'), 1n);
    assert.equal(xlmToStroops('25.5'), 255_000_000n);
    assert.equal(xlmToStroops(3n), 30_000_000n);
  });

  test('rejects zero, negative, non-numeric, and over-precision values', () => {
    assert.throws(() => xlmToStroops(0), /positive/);
    assert.throws(() => xlmToStroops('0.0000000'), /positive/);
    assert.throws(() => xlmToStroops(-1), /positive/);
    assert.throws(() => xlmToStroops('1.12345678'), /7 decimal/);
    assert.throws(() => xlmToStroops('abc'), /Invalid XLM/);
    assert.throws(() => xlmToStroops(Number.NaN), /Invalid XLM/);
  });
});

describe('BellVaultAgent 24h rolling window & tightened policy edge cases', () => {
  function mockStatusServer(rawSub) {
    return {
      getAccount: async () => ({
        accountId: () => TEST_AGENT_KP.publicKey(),
        sequenceNumber: () => '1',
        incrementSequenceNumber() {},
      }),
      simulateTransaction: async () => ({
        result: { retval: nativeToScVal(rawSub) },
      }),
    };
  }

  test('resets effective window spent when now >= window_start + DAY_SECONDS', async () => {
    const start = 1_797_000_000n;
    const agent = makeAgent();
    agent.server = mockStatusServer({
      sub_id: 2048n,
      label: 'Rolling Window Bot',
      agent: TEST_AGENT_KP.publicKey(),
      balance: 200_000_000n,
      per_tx_cap: 50_000_000n,
      daily_cap: 100_000_000n,
      window_start: start,
      window_spent: 100_000_000n,
      frozen: false,
      merchants: [TEST_MERCHANT],
    });

    const beforeReset = await agent.getSubVaultStatus({ nowUnixSec: Number(start + DAY_SECONDS - 1n) });
    assert.equal(beforeReset.windowResetDue, false);
    assert.equal(beforeReset.remainingDailyXlm, 0);

    const atReset = await agent.getSubVaultStatus({ nowUnixSec: Number(start + DAY_SECONDS) });
    assert.equal(atReset.windowResetDue, true);
    assert.equal(atReset.windowSpentXlm, 0);
    assert.equal(atReset.remainingDailyXlm, 10);
  });

  test('clamps remainingDailyXlm to 0 after policy tightening (window_spent > daily_cap)', async () => {
    const start = 1_797_000_000n;
    const agent = makeAgent();
    agent.server = mockStatusServer({
      sub_id: 2048n,
      label: 'Tightened Bot',
      agent: TEST_AGENT_KP.publicKey(),
      balance: 200_000_000n,
      per_tx_cap: 10_000_000n,
      daily_cap: 25_000_000n,
      window_start: start,
      window_spent: 40_000_000n,
      frozen: false,
      merchants: [TEST_MERCHANT],
    });

    const status = await agent.getSubVaultStatus({ nowUnixSec: Number(start + 60n) });
    assert.equal(status.remainingDailyStroops, 0n);
    assert.equal(status.remainingDailyXlm, 0);

    const check = await agent.checkPolicyBeforeSpend({
      merchant: TEST_MERCHANT,
      amountXlm: 0.5,
      nowUnixSec: Number(start + 60n),
    });
    assert.equal(check.allowed, false);
    assert.ok(check.reasons.some((r) => r.includes('remaining 24h budget (0 XLM)')));
  });

  test('checkPolicyBeforeSpend returns structured rejection for invalid amount', async () => {
    const agent = makeAgent();
    agent.getSubVaultStatus = async () => ({
      subId: 2048n,
      balanceStroops: 100_000_000n,
      balanceXlm: 10,
      perTxCapStroops: 50_000_000n,
      perTxCapXlm: 5,
      remainingDailyStroops: 50_000_000n,
      remainingDailyXlm: 5,
      frozen: false,
      merchants: [TEST_MERCHANT],
    });
    const res = await agent.checkPolicyBeforeSpend({ merchant: TEST_MERCHANT, amountXlm: '1.12345678' });
    assert.equal(res.allowed, false);
    assert.ok(res.reasons[0].includes('7 decimal'));
  });
});
