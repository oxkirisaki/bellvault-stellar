import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { Keypair } from '@stellar/stellar-sdk';
import { encodeMuxedContractAddress } from '../sdk/bellvault-agent.mjs';
import {
  MCP_PROTOCOL_VERSION,
  SERVER_INFO,
  TOOL_DEFINITIONS,
  createBellVaultMcpHandler,
} from '../mcp/bellvault-mcp-server.mjs';

const TEST_CONTRACT_ID = 'CCTT3VMIXJGIJJHPCMLFG4XOR34G77XMOUK7G4DQ3KFX4OSJNLKMHH3H';
const TEST_MERCHANT = Keypair.random().publicKey();
const TEST_ROGUE = Keypair.random().publicKey();
const MCP_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../mcp/bellvault-mcp-server.mjs');

function makeMockAgent() {
  const baseStatus = {
    subId: 2048n,
    muxedAddress: encodeMuxedContractAddress(TEST_CONTRACT_ID, 2048n),
    label: 'MCP Research Bot',
    agent: Keypair.random().publicKey(),
    balanceStroops: 150_000_000n,
    balanceXlm: 15,
    perTxCapStroops: 50_000_000n,
    perTxCapXlm: 5,
    dailyCapStroops: 100_000_000n,
    dailyCapXlm: 10,
    windowStartSec: 1_797_000_000n,
    windowResetDue: false,
    windowSpentStroops: 20_000_000n,
    windowSpentXlm: 2,
    remainingDailyStroops: 80_000_000n,
    remainingDailyXlm: 8,
    frozen: false,
    merchants: [TEST_MERCHANT],
  };
  return {
    getSubVaultStatus: async () => ({ ...baseStatus }),
    checkPolicyBeforeSpend: async ({ merchant, amountXlm }) => {
      if (merchant !== TEST_MERCHANT) {
        return {
          allowed: false,
          reasons: [`Merchant ${merchant} is not on allowlist`],
          status: baseStatus,
        };
      }
      if (Number(amountXlm) > 5) {
        return {
          allowed: false,
          reasons: [`Amount ${amountXlm} XLM exceeds per-tx cap (5 XLM)`],
          status: baseStatus,
        };
      }
      return { allowed: true, reasons: [], status: baseStatus };
    },
    payMerchant: async ({ merchant, amountXlm, memo }) => {
      if (merchant !== TEST_MERCHANT) {
        const err = new Error('On-chain guardrail rejected spend: HostError: Error(Contract, #11)');
        err.sorobanError = 'HostError: Error(Contract, #11)';
        throw err;
      }
      return {
        txHash: 'abc123def456',
        ledger: 6428000,
        elapsedMs: 3200,
        amountXlm: Number(amountXlm),
        merchant,
        memo,
        explorerUrl: 'https://stellar.expert/explorer/testnet/tx/abc123def456',
      };
    },
  };
}

describe('BellVault MCP server protocol & tools', () => {
  test('negotiates initialize, ping, notifications, and lists all 4 tools', async () => {
    const { handleMessage } = createBellVaultMcpHandler({ env: {} });

    const init = await handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.protocolVersion, MCP_PROTOCOL_VERSION);
    assert.deepEqual(init.result.serverInfo, SERVER_INFO);

    // Notification produces no response
    const notif = await handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.equal(notif, null);

    const ping = await handleMessage({ jsonrpc: '2.0', id: 2, method: 'ping' });
    assert.deepEqual(ping.result, {});

    const list = await handleMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
    assert.equal(list.result.tools.length, TOOL_DEFINITIONS.length);
    const names = list.result.tools.map((t) => t.name);
    assert.deepEqual(names, [
      'bellvault_get_muxed_address',
      'bellvault_get_status',
      'bellvault_check_policy',
      'bellvault_pay_merchant',
    ]);
  });

  test('bellvault_get_muxed_address works read-only without agent secret', async () => {
    const { handleMessage } = createBellVaultMcpHandler({ env: {} });
    const res = await handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'bellvault_get_muxed_address',
        arguments: { contractId: TEST_CONTRACT_ID, subId: '2048' },
      },
    });
    assert.equal(res.result.isError, undefined);
    const parsed = JSON.parse(res.result.content[0].text);
    assert.equal(parsed.muxedAddress, encodeMuxedContractAddress(TEST_CONTRACT_ID, 2048n));
    assert.equal(parsed.subId, '2048');
  });

  test('bellvault_get_status returns BigInt-safe JSON and requires env when no agent injected', async () => {
    const okHandler = createBellVaultMcpHandler({ agent: makeMockAgent(), env: {} });
    const ok = await okHandler.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'bellvault_get_status', arguments: {} },
    });
    const status = JSON.parse(ok.result.content[0].text);
    assert.equal(status.subId, '2048');
    assert.equal(status.balanceStroops, '150000000');
    assert.equal(status.remainingDailyXlm, 8);

    const noEnvHandler = createBellVaultMcpHandler({ env: {} });
    const fail = await noEnvHandler.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'bellvault_get_status', arguments: {} },
    });
    assert.equal(fail.result.isError, true);
    assert.ok(fail.result.content[0].text.includes('BELLVAULT_AGENT_SECRET'));
  });

  test('bellvault_check_policy and bellvault_pay_merchant enforce validation & propagate #11 revert', async () => {
    const { handleMessage } = createBellVaultMcpHandler({ agent: makeMockAgent(), env: {} });

    const checkOk = await handleMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'bellvault_check_policy', arguments: { merchant: TEST_MERCHANT, amountXlm: '1.5' } },
    });
    assert.equal(JSON.parse(checkOk.result.content[0].text).allowed, true);

    const payOk = await handleMessage({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: {
        name: 'bellvault_pay_merchant',
        arguments: { merchant: TEST_MERCHANT, amountXlm: '1.5', memo: 'LLM batch #9' },
      },
    });
    assert.equal(payOk.result.isError, undefined);
    assert.equal(JSON.parse(payOk.result.content[0].text).memo, 'LLM batch #9');

    const payRogue = await handleMessage({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'bellvault_pay_merchant', arguments: { merchant: TEST_ROGUE, amountXlm: '1.0' } },
    });
    assert.equal(payRogue.result.isError, true);
    assert.ok(payRogue.result.content[0].text.includes('#11'));

    const badPrecision = await handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'bellvault_pay_merchant', arguments: { merchant: TEST_MERCHANT, amountXlm: '1.12345678' } },
    });
    assert.equal(badPrecision.result.isError, true);
    assert.ok(badPrecision.result.content[0].text.includes('7 decimal'));

    const unknownTool = await handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'bellvault_nonexistent', arguments: {} },
    });
    assert.equal(unknownTool.error.code, -32602);
  });

  test('real spawned stdio process speaks newline-delimited JSON-RPC and survives parse errors', async () => {
    const child = spawn(process.execPath, [MCP_PATH], {
      env: { ...process.env, BELLVAULT_CONTRACT_ID: '', BELLVAULT_SUB_ID: '', BELLVAULT_AGENT_SECRET: '' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const lines = [];
    let buf = '';
    const done = new Promise((resolve, reject) => {
      child.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          lines.push(JSON.parse(buf.slice(0, idx)));
          buf = buf.slice(idx + 1);
          if (lines.length === 4) resolve();
        }
      });
      child.on('error', reject);
      child.stderr.on('data', () => {});
    });

    child.stdin.write('{not-valid-json\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) + '\n');
    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'bellvault_get_muxed_address',
          arguments: { contractId: TEST_CONTRACT_ID, subId: 1001 },
        },
      }) + '\n'
    );

    await done;
    child.stdin.end();

    assert.equal(lines[0].error.code, -32700);
    assert.equal(lines[1].result.serverInfo.name, 'bellvault-mcp');
    assert.equal(lines[2].result.tools.length, 4);
    assert.equal(
      JSON.parse(lines[3].result.content[0].text).muxedAddress,
      encodeMuxedContractAddress(TEST_CONTRACT_ID, 1001n)
    );
  });
});
