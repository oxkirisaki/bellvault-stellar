#!/usr/bin/env node
/**
 * BellVault MCP Server (Model Context Protocol — stdio JSON-RPC 2.0)
 *
 * Exposes Stellar Protocol 30 ("Bell") zero-trust AI agent treasury operations
 * directly to MCP-compatible hosts (Claude Desktop, Cursor, Antigravity, etc.).
 *
 * Security boundary:
 * - Holds ONLY the agent's delegated Ed25519 secret (`BELLVAULT_AGENT_SECRET`).
 * - NEVER accepts, reads, or logs the treasury owner's key or ML-DSA-44 root key.
 * - All spending caps, 24h rolling budgets, merchant allowlists, and kill-switch
 *   freezes remain strictly enforced on-chain by Soroban Protocol 30.
 * - stdout carries ONLY newline-delimited JSON-RPC 2.0 messages; logs go to stderr.
 */
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import { StrKey } from '@stellar/stellar-sdk';
import {
  BellVaultAgent,
  DEFAULT_RPC_URL,
  encodeMuxedContractAddress,
  xlmToStroops,
} from '../sdk/bellvault-agent.mjs';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const SERVER_INFO = {
  name: 'bellvault-mcp',
  version: '1.0.0',
};

const JSON_RPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
};

/** Safe JSON replacer so BigInt stroops/subIds never throw TypeError on serialize. */
export function jsonSafe(value) {
  return JSON.stringify(
    value,
    (_key, v) => (typeof v === 'bigint' ? v.toString() : v),
    2
  );
}

export const TOOL_DEFINITIONS = [
  {
    name: 'bellvault_get_muxed_address',
    description:
      'Derive the deterministic CAP-0084 muxed contract deposit address (W... StrKey) that routes native XLM SAC deposits straight into one isolated BellVault sub-vault.',
    inputSchema: {
      type: 'object',
      properties: {
        contractId: {
          type: 'string',
          description: 'Stellar C... BellVault contract ID (defaults to BELLVAULT_CONTRACT_ID env).',
        },
        subId: {
          type: ['string', 'integer'],
          description: '64-bit unsigned sub-vault ID (defaults to BELLVAULT_SUB_ID env).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'bellvault_get_status',
    description:
      'Read live on-chain BellVault sub-vault balance, per-tx cap, 24h rolling window spend, window reset state, remaining budget, freeze status, and approved merchant allowlist.',
    inputSchema: {
      type: 'object',
      properties: {
        nowUnixSec: {
          type: 'integer',
          description: 'Optional Unix timestamp override (seconds) for deterministic window checks.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'bellvault_check_policy',
    description:
      'Dry-run pre-flight check verifying whether a proposed agent payment passes every on-chain guardrail (not frozen, allowlisted merchant, per-tx cap, 24h budget, isolated balance).',
    inputSchema: {
      type: 'object',
      properties: {
        merchant: {
          type: 'string',
          description: 'Recipient Stellar G... or C... address.',
        },
        amountXlm: {
          type: ['string', 'number'],
          description: 'Payment amount in XLM (exact decimal up to 7 places, e.g. "1.5").',
        },
        nowUnixSec: {
          type: 'integer',
          description: 'Optional Unix timestamp override (seconds).',
        },
      },
      required: ['merchant', 'amountXlm'],
      additionalProperties: false,
    },
  },
  {
    name: 'bellvault_pay_merchant',
    description:
      'Execute a real on-chain BellVault agent_spend on Stellar Protocol 30 using the delegated Ed25519 agent key. Reverts on-chain if any guardrail is violated.',
    inputSchema: {
      type: 'object',
      properties: {
        merchant: {
          type: 'string',
          description: 'Approved merchant Stellar G... or C... address.',
        },
        amountXlm: {
          type: ['string', 'number'],
          description: 'Payment amount in XLM (exact decimal up to 7 places, e.g. "1.5").',
        },
        memo: {
          type: 'string',
          description: 'Short audit memo recorded in the on-chain SpendReceipt.',
        },
      },
      required: ['merchant', 'amountXlm'],
      additionalProperties: false,
    },
  },
];

function validateStellarAddress(addr, fieldName = 'merchant') {
  if (typeof addr !== 'string' || (!StrKey.isValidEd25519PublicKey(addr) && !StrKey.isValidContract(addr))) {
    throw new Error(`Invalid Stellar address for ${fieldName}: expected valid G... or C... StrKey.`);
  }
}

function parseSubId(raw) {
  const s = String(raw ?? '').trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid subId: expected unsigned 64-bit integer, got "${raw}".`);
  }
  const n = BigInt(s);
  if (n > (1n << 64n) - 1n) {
    throw new Error(`subId exceeds u64 max boundary: ${s}`);
  }
  return n;
}

function textResult(payload, isError = false) {
  return {
    content: [{ type: 'text', text: typeof payload === 'string' ? payload : jsonSafe(payload) }],
    ...(isError ? { isError: true } : {}),
  };
}

/**
 * Creates a reusable BellVault MCP request handler.
 * Accepts optional `agent` / `env` overrides for clean unit testing.
 */
export function createBellVaultMcpHandler({ agent: injectedAgent = null, env = process.env } = {}) {
  let cachedAgent = injectedAgent;

  function resolveAgent() {
    if (cachedAgent) return cachedAgent;
    const contractId = env.BELLVAULT_CONTRACT_ID;
    const subId = env.BELLVAULT_SUB_ID;
    const agentSecret = env.BELLVAULT_AGENT_SECRET;
    if (!contractId || subId === undefined || subId === '' || !agentSecret) {
      throw new Error(
        'Missing required env vars: BELLVAULT_CONTRACT_ID, BELLVAULT_SUB_ID, and BELLVAULT_AGENT_SECRET (delegated Ed25519 key ONLY — never pass owner or ML-DSA-44 keys).'
      );
    }
    cachedAgent = new BellVaultAgent({
      contractId,
      subId: parseSubId(subId),
      agentSecret,
      rpcUrl: env.BELLVAULT_RPC_URL || DEFAULT_RPC_URL,
    });
    return cachedAgent;
  }

  async function callTool(name, args = {}) {
    switch (name) {
      case 'bellvault_get_muxed_address': {
        const contractId = args.contractId ?? env.BELLVAULT_CONTRACT_ID;
        const subIdRaw = args.subId ?? env.BELLVAULT_SUB_ID;
        if (!contractId || !StrKey.isValidContract(contractId)) {
          return textResult('Invalid or missing contractId: expected valid Stellar C... contract ID.', true);
        }
        const subId = parseSubId(subIdRaw);
        const muxedAddress = encodeMuxedContractAddress(contractId, subId);
        return textResult({ contractId, subId, muxedAddress });
      }

      case 'bellvault_get_status': {
        const agent = resolveAgent();
        const opts = args.nowUnixSec !== undefined ? { nowUnixSec: args.nowUnixSec } : undefined;
        const status = await agent.getSubVaultStatus(opts);
        return textResult(status);
      }

      case 'bellvault_check_policy': {
        validateStellarAddress(args.merchant, 'merchant');
        const agent = resolveAgent();
        const check = await agent.checkPolicyBeforeSpend({
          merchant: args.merchant,
          amountXlm: args.amountXlm,
          ...(args.nowUnixSec !== undefined ? { nowUnixSec: args.nowUnixSec } : {}),
        });
        return textResult(check);
      }

      case 'bellvault_pay_merchant': {
        validateStellarAddress(args.merchant, 'merchant');
        // Validate exact decimal precision before hitting RPC or agent signer
        xlmToStroops(args.amountXlm);
        const agent = resolveAgent();
        const receipt = await agent.payMerchant({
          merchant: args.merchant,
          amountXlm: args.amountXlm,
          memo: typeof args.memo === 'string' && args.memo.trim() ? args.memo.trim() : 'MCP AI Agent payment',
        });
        return textResult(receipt);
      }

      default:
        return null; // Caller turns into JSON-RPC METHOD_NOT_FOUND / INVALID_PARAMS
    }
  }

  /**
   * Handles a single parsed JSON-RPC 2.0 request object.
   * Returns `null` for notifications (no `id`) per JSON-RPC 2.0 spec.
   */
  async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return {
        jsonrpc: '2.0',
        id: msg && typeof msg === 'object' && 'id' in msg ? msg.id : null,
        error: { code: JSON_RPC_ERRORS.INVALID_REQUEST, message: 'Invalid JSON-RPC 2.0 request' },
      };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined;
    const id = hasId ? msg.id : null;

    // Notifications require no response
    if (!hasId) {
      return null;
    }

    try {
      if (msg.method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: SERVER_INFO,
          },
        };
      }

      if (msg.method === 'ping') {
        return { jsonrpc: '2.0', id, result: {} };
      }

      if (msg.method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOL_DEFINITIONS } };
      }

      if (msg.method === 'tools/call') {
        const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
        const name = params.name;
        const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
        if (typeof name !== 'string') {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: JSON_RPC_ERRORS.INVALID_PARAMS, message: 'tools/call requires string params.name' },
          };
        }
        try {
          const toolRes = await callTool(name, args);
          if (toolRes === null) {
            return {
              jsonrpc: '2.0',
              id,
              error: { code: JSON_RPC_ERRORS.INVALID_PARAMS, message: `Unknown tool: ${name}` },
            };
          }
          return { jsonrpc: '2.0', id, result: toolRes };
        } catch (err) {
          const detail = err?.sorobanError ? `${err.message} (${err.sorobanError})` : err?.message || String(err);
          return {
            jsonrpc: '2.0',
            id,
            result: textResult(detail, true),
          };
        }
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: JSON_RPC_ERRORS.METHOD_NOT_FOUND, message: `Method not found: ${msg.method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: JSON_RPC_ERRORS.INTERNAL_ERROR, message: err?.message || String(err) },
      };
    }
  }

  return { handleMessage, callTool };
}

export function startStdioServer(options = {}) {
  const { handleMessage } = createBellVaultMcpHandler(options);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  const writeResponse = (obj) => {
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  };

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeResponse({
        jsonrpc: '2.0',
        id: null,
        error: { code: JSON_RPC_ERRORS.PARSE_ERROR, message: 'Parse error: invalid JSON' },
      });
      return;
    }
    const res = await handleMessage(parsed);
    if (res !== null) {
      writeResponse(res);
    }
  });

  rl.on('close', () => {
    process.exit(0);
  });

  process.stderr.write(`[bellvault-mcp] v${SERVER_INFO.version} ready on stdio (zero-trust delegated mode)\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startStdioServer();
}
