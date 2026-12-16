import {
  Address,
  Contract,
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc as SorobanRpc,
  scValToNative,
} from '@stellar/stellar-sdk';

export const DEFAULT_RPC_URL = 'https://soroban-testnet.stellar.org';
export const STROOPS_PER_XLM = 10_000_000n;

export function encodeMuxedContractAddress(contractId, subId) {
  const rawCid = StrKey.decodeContract(contractId);
  const buf = new Uint8Array(40);
  buf.set(rawCid, 0);
  new DataView(buf.buffer).setBigUint64(32, BigInt(subId), false);
  return StrKey.encodeMuxedContract(Buffer.from(buf));
}

/**
 * Drop-in zero-trust spending client for autonomous AI agents.
 *
 * The AI agent ONLY holds its delegated Ed25519 key (`agentSecret`) — never the
 * treasury owner's key and never the owner's FIPS 204 ML-DSA-44 governance key.
 * All spending caps, 24h rolling budgets, merchant allowlists, and kill-switch
 * freezes are strictly enforced on-chain by Stellar Protocol 30 ("Bell").
 */
export class BellVaultAgent {
  constructor({
    contractId,
    subId,
    agentSecret,
    rpcUrl = DEFAULT_RPC_URL,
    networkPassphrase = Networks.TESTNET,
  }) {
    if (!contractId) throw new Error('contractId is required');
    if (subId === undefined || subId === null) throw new Error('subId is required');
    if (!agentSecret) throw new Error('agentSecret is required');

    this.contractId = contractId;
    this.subId = BigInt(subId);
    this.agentKp = Keypair.fromSecret(agentSecret);
    this.networkPassphrase = networkPassphrase;
    this.server = new SorobanRpc.Server(rpcUrl);
    this.contract = new Contract(contractId);
  }

  /** Returns the CAP-0084 W... Muxed Contract Address that routes deposits straight into this agent's sub-vault. */
  getMuxedDepositAddress() {
    return encodeMuxedContractAddress(this.contractId, this.subId);
  }

  /** Reads live on-chain sub-vault balance, spending caps, freeze status, and approved merchants. */
  async getSubVaultStatus() {
    const account = await this.server.getAccount(this.agentKp.publicKey());
    const tx = new TransactionBuilder(account, {
      fee: '100',
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(
        this.contract.call('get_sub_vault', nativeToScVal(this.subId, { type: 'u64' }))
      )
      .setTimeout(30)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (SorobanRpc.Api.isSimulationError(sim)) {
      throw new Error(`get_sub_vault failed: ${sim.error}`);
    }
    const raw = scValToNative(sim.result.retval);
    return {
      subId: BigInt(raw.sub_id),
      muxedAddress: this.getMuxedDepositAddress(),
      label: String(raw.label),
      agent: String(raw.agent),
      balanceStroops: BigInt(raw.balance),
      balanceXlm: Number(BigInt(raw.balance)) / 1e7,
      perTxCapStroops: BigInt(raw.per_tx_cap),
      perTxCapXlm: Number(BigInt(raw.per_tx_cap)) / 1e7,
      dailyCapStroops: BigInt(raw.daily_cap),
      dailyCapXlm: Number(BigInt(raw.daily_cap)) / 1e7,
      windowSpentStroops: BigInt(raw.window_spent),
      windowSpentXlm: Number(BigInt(raw.window_spent)) / 1e7,
      remainingDailyXlm: Number(BigInt(raw.daily_cap) - BigInt(raw.window_spent)) / 1e7,
      frozen: Boolean(raw.frozen),
      merchants: raw.merchants.map(String),
    };
  }

  /** Pre-flight policy check an AI agent can call before submitting an on-chain spend. */
  async checkPolicyBeforeSpend({ merchant, amountXlm }) {
    const status = await this.getSubVaultStatus();
    const reasons = [];
    if (status.frozen) reasons.push('Sub-vault is FROZEN by owner ML-DSA-44 kill-switch');
    if (!status.merchants.includes(merchant)) reasons.push(`Merchant ${merchant} is not on allowlist`);
    if (amountXlm > status.perTxCapXlm) {
      reasons.push(`Amount ${amountXlm} XLM exceeds per-tx cap (${status.perTxCapXlm} XLM)`);
    }
    if (amountXlm > status.remainingDailyXlm) {
      reasons.push(`Amount ${amountXlm} XLM exceeds remaining 24h budget (${status.remainingDailyXlm} XLM)`);
    }
    if (amountXlm > status.balanceXlm) {
      reasons.push(`Insufficient isolated balance (${status.balanceXlm} XLM)`);
    }
    return { allowed: reasons.length === 0, reasons, status };
  }

  /**
   * Executes a real on-chain `agent_spend` transferring XLM directly from BellVault to `merchant`.
   * Reverts cleanly on-chain if any Protocol 30 guardrail is violated.
   */
  async payMerchant({ merchant, amountXlm, memo = 'AI Agent API payment' }) {
    const stroops = BigInt(Math.round(Number(amountXlm) * 1e7));
    if (stroops <= 0n) throw new Error('amountXlm must be positive');

    const t0 = Date.now();
    const account = await this.server.getAccount(this.agentKp.publicKey());
    const tx = new TransactionBuilder(account, {
      fee: '1000000',
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(
        this.contract.call(
          'agent_spend',
          nativeToScVal(this.subId, { type: 'u64' }),
          Address.fromString(merchant).toScVal(),
          nativeToScVal(stroops, { type: 'i128' }),
          nativeToScVal(memo, { type: 'string' })
        )
      )
      .setTimeout(60)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (SorobanRpc.Api.isSimulationError(sim)) {
      const err = new Error(`On-chain guardrail rejected spend: ${sim.error}`);
      err.sorobanError = sim.error;
      throw err;
    }

    const prepared = SorobanRpc.assembleTransaction(tx, sim).build();
    prepared.sign(this.agentKp);

    const sent = await this.server.sendTransaction(prepared);
    if (sent.status === 'ERROR') {
      throw new Error(`RPC rejected transaction: ${sent.status}`);
    }

    let res = await this.server.getTransaction(sent.hash);
    while (res.status === 'NOT_FOUND') {
      await new Promise((r) => setTimeout(r, 1200));
      res = await this.server.getTransaction(sent.hash);
    }
    if (res.status !== 'SUCCESS') {
      throw new Error(`Transaction failed with status ${res.status}`);
    }

    return {
      txHash: sent.hash,
      ledger: res.ledger,
      elapsedMs: Date.now() - t0,
      amountXlm: Number(stroops) / 1e7,
      merchant,
      memo,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
    };
  }
}
