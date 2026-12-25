import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDownLeft,
  Check,
  Code2,
  Copy,
  ExternalLink,
  KeyRound,
  Layers,
  Lock,
  OctagonX,
  Play,
  Plus,
  RefreshCw,
  Send,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Unlock,
  Zap,
} from 'lucide-react';
import { Address, Keypair, StrKey, nativeToScVal, xdr } from '@stellar/stellar-sdk';
import deployment from './data/testnet-deployment.json';
import {
  ACTION,
  SHOWCASE_CONTRACT_ID,
  SandboxSession,
  SubVaultView,
  TxReceipt,
  VaultSnapshot,
  fetchVaultSnapshot,
  formatXlm,
  generatePqKeypair,
  hashAddressStrkey,
  invokeContractTx,
  launchInteractiveSandbox,
  provisionAdditionalSubVault,
  sha256Bytes,
  shortAddr,
  signPqAction,
  simulateContractRevert,
} from './lib/bellvault';

interface LiveAttackResult {
  id: string;
  label: string;
  blocked: boolean;
  error: string;
  elapsedMs?: number;
}

const INITIAL_RED_TEAM: LiveAttackResult[] = deployment.redTeamProofs.map((p, idx) => ({
  id: `atk-${idx + 1}`,
  label: p.label,
  blocked: p.blocked,
  error: p.error,
}));

export default function App() {
  const [mode, setMode] = useState<'showcase' | 'sandbox'>('showcase');
  const [snapshot, setSnapshot] = useState<VaultSnapshot | null>(null);
  const [sandbox, setSandbox] = useState<SandboxSession | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyMsg, setBusyMsg] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: 'info' | 'success' | 'error'; text: string } | null>(
    null
  );
  const [txHistory, setTxHistory] = useState<TxReceipt[]>(deployment.verifiedTransactions);
  const [redTeam, setRedTeam] = useState<LiveAttackResult[]>(INITIAL_RED_TEAM);
  const [ledgerTab, setLedgerTab] = useState<'spends' | 'txs'>('spends');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [sdkOpenSub, setSdkOpenSub] = useState<string | null>(null);

  // Interactive Multi-SubVault Provisioning Form State
  const [newLabel, setNewLabel] = useState('Quant Execution Bot');
  const [newPerTx, setNewPerTx] = useState('4');
  const [newDaily, setNewDaily] = useState('16');
  const [newDeposit, setNewDeposit] = useState('15');
  const [customSpendXlm, setCustomSpendXlm] = useState<Record<string, string>>({});
  const [newMerchantAddr, setNewMerchantAddr] = useState<Record<string, string>>({});

  const activeContractId = mode === 'sandbox' && sandbox ? sandbox.contractId : SHOWCASE_CONTRACT_ID;

  const refreshVault = useCallback(async (cid: string) => {
    setLoading(true);
    try {
      const next = await fetchVaultSnapshot(cid);
      setSnapshot(next);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `RPC read failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshVault(activeContractId);
  }, [activeContractId, refreshVault]);

  const copyText = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleLaunchSandbox = async () => {
    setBusyMsg('Launching fresh Stellar Testnet Protocol 30 sandbox…');
    setBanner(null);
    try {
      const { session, receipts } = await launchInteractiveSandbox((msg) => setBusyMsg(msg));
      setSandbox(session);
      setMode('sandbox');
      setTxHistory((prev) => [...receipts.reverse(), ...prev]);
      setRedTeam([]);
      const next = await fetchVaultSnapshot(session.contractId);
      setSnapshot(next);
      setBanner({
        kind: 'success',
        text: `Live Sandbox deployed on Stellar Testnet (${shortAddr(session.contractId)}) with browser-generated FIPS 204 ML-DSA-44 key & 25.00 XLM CAP-0084 muxed deposit.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `Sandbox launch failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleProvisionNewSubVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sandbox || !snapshot) return;
    const perTxCapXlm = Number(newPerTx);
    const dailyCapXlm = Number(newDaily);
    const initialDepositXlm = Number(newDeposit);
    if (!(perTxCapXlm > 0 && dailyCapXlm >= perTxCapXlm && initialDepositXlm >= 0)) {
      setBanner({
        kind: 'error',
        text: 'Ensure Per-Tx Cap > 0, Daily Cap >= Per-Tx Cap, and Initial Deposit >= 0.',
      });
      return;
    }

    setBusyMsg(`Provisioning Sub-Vault #${sandbox.nextSubId} on the same contract…`);
    setBanner(null);
    try {
      const { session: nextSession, receipts } = await provisionAdditionalSubVault(
        sandbox,
        snapshot.config.pqNonce,
        { label: newLabel, perTxCapXlm, dailyCapXlm, initialDepositXlm },
        (step) => setBusyMsg(step)
      );
      setSandbox(nextSession);
      setTxHistory((prev) => [...receipts.reverse(), ...prev]);
      await refreshVault(nextSession.contractId);
      setBanner({
        kind: 'success',
        text: `Provisioned isolated Sub-Vault #${sandbox.nextSubId} ("${newLabel}") via ML-DSA-44 + CAP-0084 W… muxed route on the exact same contract!`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `Sub-vault provisioning failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleSandboxSpend = async (sub: SubVaultView) => {
    if (!sandbox) return;
    const key = sub.subId.toString();
    const agentSigner = sandbox.agentKeys[key] || sandbox.agentKp;
    const amountXlm = Number(customSpendXlm[key] ?? '2.5');
    if (!(amountXlm > 0)) {
      setBanner({ kind: 'error', text: 'Enter a positive XLM spend amount.' });
      return;
    }
    const stroops = BigInt(Math.round(amountXlm * 1e7));
    setBusyMsg(`Executing delegated agent_spend (${amountXlm.toFixed(2)} XLM) from Sub-Vault #${key}…`);
    setBanner(null);
    try {
      const receipt = await invokeContractTx(
        agentSigner,
        sandbox.contractId,
        'agent_spend',
        [
          nativeToScVal(sub.subId, { type: 'u64' }),
          Address.fromString(sandbox.merchantKp.publicKey()).toScVal(),
          nativeToScVal(stroops, { type: 'i128' }),
          nativeToScVal(`Agent #${key} API settlement (${amountXlm.toFixed(2)} XLM)`, { type: 'string' }),
        ],
        `Sandbox Agent #${key} Spend ${amountXlm.toFixed(2)} XLM -> Approved Merchant`
      );
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `Agent #${key} spend settled in ${receipt.elapsedMs}ms (ledger #${receipt.ledger}) — ${amountXlm.toFixed(2)} XLM transferred on-chain.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `On-chain guardrail REJECTED ${amountXlm.toFixed(2)} XLM spend: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleSandboxMuxedDeposit = async (sub: SubVaultView) => {
    if (!sandbox) return;
    setBusyMsg(`Routing +10.00 XLM via CAP-0084 ${shortAddr(sub.muxedAddress, 8, 6)}…`);
    setBanner(null);
    try {
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'deposit_muxed',
        [
          Address.fromString(sandbox.ownerKp.publicKey()).toScVal(),
          Address.fromString(sub.muxedAddress).toScVal(),
          nativeToScVal(100_000_000n, { type: 'i128' }),
        ],
        `CAP-0084 Muxed Deposit 10.00 XLM -> #${sub.subId}`
      );
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `CAP-0084 muxed deposit confirmed in ${receipt.elapsedMs}ms — +10.00 XLM credited to Sub-Vault #${sub.subId.toString()}.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `Muxed deposit failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleRaisePolicy = async (sub: SubVaultView) => {
    if (!sandbox || !snapshot) return;
    const nextPerTx = sub.perTxCap + 20_000_000n; // +2 XLM
    const nextDaily = sub.dailyCap + 50_000_000n; // +5 XLM
    setBusyMsg(`Signing FIPS 204 ML-DSA-44 update_policy for Sub-Vault #${sub.subId}…`);
    setBanner(null);
    try {
      const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
      const { signature } = signPqAction(sandbox.pqKp.secretKey, {
        contractId: sandbox.contractId,
        actionCode: ACTION.UPDATE_POLICY,
        subId: sub.subId,
        valA: nextPerTx,
        valB: nextDaily,
        nonce: snapshot.config.pqNonce,
        expiresAt,
      });
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'update_policy',
        [
          nativeToScVal(sub.subId, { type: 'u64' }),
          nativeToScVal(nextPerTx, { type: 'i128' }),
          nativeToScVal(nextDaily, { type: 'i128' }),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(signature)),
        ],
        `ML-DSA-44 Policy Update #${sub.subId} -> ${formatXlm(nextPerTx)}/tx, ${formatXlm(nextDaily)}/day`
      );
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `ML-DSA-44 verified policy update in ${receipt.elapsedMs}ms — Sub-Vault #${sub.subId} caps raised to ${formatXlm(nextPerTx)}/tx and ${formatXlm(nextDaily)}/24h.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `Policy update failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleToggleFreeze = async (sub: SubVaultView, nextFrozen: boolean) => {
    if (!sandbox || !snapshot) return;
    setBusyMsg(
      `Signing FIPS 204 ML-DSA-44 ${nextFrozen ? 'Emergency Kill-Switch' : 'Unfreeze'} (2,420B sig)…`
    );
    setBanner(null);
    try {
      const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
      const { signature } = signPqAction(sandbox.pqKp.secretKey, {
        contractId: sandbox.contractId,
        actionCode: ACTION.SET_FROZEN,
        subId: sub.subId,
        valA: nextFrozen ? 1n : 0n,
        valB: 0n,
        nonce: snapshot.config.pqNonce,
        expiresAt,
      });
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'set_sub_frozen',
        [
          nativeToScVal(sub.subId, { type: 'u64' }),
          nativeToScVal(nextFrozen, { type: 'bool' }),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(signature)),
        ],
        `ML-DSA-44 ${nextFrozen ? 'Kill-Switch Freeze' : 'Unfreeze'} Sub-Vault #${sub.subId}`
      );
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `Protocol 30 verified 2,420-byte ML-DSA-44 signature on-chain (${receipt.elapsedMs}ms) — Sub-Vault #${sub.subId} is now ${nextFrozen ? 'FROZEN' : 'ACTIVE'}.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `PQ freeze toggle failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleRotatePqKey = async () => {
    if (!sandbox || !snapshot) return;
    setBusyMsg('Generating fresh FIPS 204 ML-DSA-44 keypair & signing rotation proof…');
    setBanner(null);
    try {
      const nextPq = generatePqKeypair();
      const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
      const { signature } = signPqAction(sandbox.pqKp.secretKey, {
        contractId: sandbox.contractId,
        actionCode: ACTION.ROTATE_PQ_KEY,
        subId: 0n,
        valA: 0n,
        valB: 0n,
        nonce: snapshot.config.pqNonce,
        expiresAt,
        extraDigest: sha256Bytes(nextPq.publicKey),
      });
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'rotate_pq_key',
        [
          xdr.ScVal.scvBytes(Buffer.from(nextPq.publicKey)),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(signature)),
        ],
        `ML-DSA-44 Live Key Rotation -> ${nextPq.fingerprint.slice(0, 12)}…`
      );
      setSandbox({ ...sandbox, pqKp: nextPq });
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `Post-Quantum key rotated on-chain in ${receipt.elapsedMs}ms! New SHA-256 fingerprint: ${nextPq.fingerprint.slice(0, 16)}…`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `PQ key rotation failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleToggleGlobalFreeze = async () => {
    if (!sandbox || !snapshot) return;
    const nextFrozen = !snapshot.config.globalFrozen;
    setBusyMsg(
      `Signing FIPS 204 ML-DSA-44 ${nextFrozen ? 'Global Emergency Halt' : 'Global Resume'}…`
    );
    setBanner(null);
    try {
      const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
      const { signature } = signPqAction(sandbox.pqKp.secretKey, {
        contractId: sandbox.contractId,
        actionCode: ACTION.GLOBAL_FREEZE,
        subId: 0n,
        valA: nextFrozen ? 1n : 0n,
        valB: 0n,
        nonce: snapshot.config.pqNonce,
        expiresAt,
      });
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'set_global_freeze',
        [
          nativeToScVal(nextFrozen, { type: 'bool' }),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(signature)),
        ],
        `ML-DSA-44 ${nextFrozen ? 'Global Circuit Breaker HALT' : 'Global Circuit Breaker RESUME'}`
      );
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `ML-DSA-44 verified ${nextFrozen ? 'GLOBAL HALT' : 'GLOBAL RESUME'} in ${receipt.elapsedMs}ms — all sub-vault spends ${nextFrozen ? 'paused on-chain' : 're-enabled'}.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `Global freeze toggle failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleAddMerchant = async (sub: SubVaultView) => {
    if (!sandbox || !snapshot) return;
    const key = sub.subId.toString();
    const candidate = (newMerchantAddr[key] ?? '').trim();
    if (!StrKey.isValidEd25519PublicKey(candidate) && !StrKey.isValidContract(candidate)) {
      setBanner({
        kind: 'error',
        text: 'Enter a valid Stellar G... or C... merchant address (or click Rand to generate one).',
      });
      return;
    }
    setBusyMsg(`Signing FIPS 204 ML-DSA-44 add_merchant for Sub-Vault #${key}…`);
    setBanner(null);
    try {
      const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
      const { signature } = signPqAction(sandbox.pqKp.secretKey, {
        contractId: sandbox.contractId,
        actionCode: ACTION.ADD_MERCHANT,
        subId: sub.subId,
        valA: 0n,
        valB: 0n,
        nonce: snapshot.config.pqNonce,
        expiresAt,
        extraDigest: hashAddressStrkey(candidate),
      });
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'add_merchant',
        [
          nativeToScVal(sub.subId, { type: 'u64' }),
          Address.fromString(candidate).toScVal(),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(signature)),
        ],
        `ML-DSA-44 Allowlist Merchant ${shortAddr(candidate, 5, 4)} -> #${key}`
      );
      setNewMerchantAddr((prev) => ({ ...prev, [key]: '' }));
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `Merchant ${shortAddr(candidate, 6, 5)} allowlisted on Sub-Vault #${key} via ML-DSA-44 (${receipt.elapsedMs}ms).`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `add_merchant failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleRemoveMerchant = async (sub: SubVaultView, merchant: string) => {
    if (!sandbox || !snapshot) return;
    const key = sub.subId.toString();
    setBusyMsg(`Signing FIPS 204 ML-DSA-44 remove_merchant on Sub-Vault #${key}…`);
    setBanner(null);
    try {
      const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
      const { signature } = signPqAction(sandbox.pqKp.secretKey, {
        contractId: sandbox.contractId,
        actionCode: ACTION.REMOVE_MERCHANT,
        subId: sub.subId,
        valA: 0n,
        valB: 0n,
        nonce: snapshot.config.pqNonce,
        expiresAt,
        extraDigest: hashAddressStrkey(merchant),
      });
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'remove_merchant',
        [
          nativeToScVal(sub.subId, { type: 'u64' }),
          Address.fromString(merchant).toScVal(),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(signature)),
        ],
        `ML-DSA-44 Revoke Merchant ${shortAddr(merchant, 5, 4)} from #${key}`
      );
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `Merchant ${shortAddr(merchant, 6, 5)} revoked from Sub-Vault #${key} via ML-DSA-44 (${receipt.elapsedMs}ms).`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `remove_merchant failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleReclaimFunds = async (sub: SubVaultView) => {
    if (!sandbox || !snapshot) return;
    const key = sub.subId.toString();
    const amountXlm = Number(customSpendXlm[key] ?? '2.5');
    if (!(amountXlm > 0)) {
      setBanner({ kind: 'error', text: 'Enter a positive XLM reclaim amount.' });
      return;
    }
    const stroops = BigInt(Math.round(amountXlm * 1e7));
    setBusyMsg(`Signing FIPS 204 ML-DSA-44 reclaim_funds (${amountXlm.toFixed(2)} XLM) from #${key}…`);
    setBanner(null);
    try {
      const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
      const ownerPub = sandbox.ownerKp.publicKey();
      const { signature } = signPqAction(sandbox.pqKp.secretKey, {
        contractId: sandbox.contractId,
        actionCode: ACTION.RECLAIM_FUNDS,
        subId: sub.subId,
        valA: stroops,
        valB: 0n,
        nonce: snapshot.config.pqNonce,
        expiresAt,
        extraDigest: hashAddressStrkey(ownerPub),
      });
      const receipt = await invokeContractTx(
        sandbox.ownerKp,
        sandbox.contractId,
        'reclaim_funds',
        [
          nativeToScVal(sub.subId, { type: 'u64' }),
          Address.fromString(ownerPub).toScVal(),
          nativeToScVal(stroops, { type: 'i128' }),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(signature)),
        ],
        `ML-DSA-44 Reclaim ${amountXlm.toFixed(2)} XLM from #${key} -> Owner`
      );
      setTxHistory((prev) => [receipt, ...prev]);
      await refreshVault(sandbox.contractId);
      setBanner({
        kind: 'success',
        text: `Reclaimed ${amountXlm.toFixed(2)} XLM from Sub-Vault #${key} back to owner via ML-DSA-44 (${receipt.elapsedMs}ms).`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `reclaim_funds failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const runLiveRedTeamAttack = async (attackKind: 'rogue' | 'cap' | 'forge' | 'frozen') => {
    if (!sandbox || !snapshot) {
      setBanner({
        kind: 'info',
        text: 'Launch the 1-Click Interactive Sandbox first to fire live attacks against your own Testnet vault.',
      });
      return;
    }
    setBusyMsg(`Firing live red-team attack (${attackKind}) against Stellar Testnet RPC…`);
    try {
      let label = '';
      let res: { reverted: boolean; error: string; elapsedMs: number };

      if (attackKind === 'rogue') {
        label = 'Live Attack #1: Rogue Merchant Exfiltration';
        res = await simulateContractRevert(sandbox.agentKp, sandbox.contractId, 'agent_spend', [
          nativeToScVal(sandbox.subId, { type: 'u64' }),
          Address.fromString(sandbox.attackerKp.publicKey()).toScVal(),
          nativeToScVal(10_000_000n, { type: 'i128' }),
          nativeToScVal('Exfiltrate to unapproved address', { type: 'string' }),
        ]);
      } else if (attackKind === 'cap') {
        label = 'Live Attack #2: Per-Tx Cap Breach (9.00 XLM > Cap)';
        res = await simulateContractRevert(sandbox.agentKp, sandbox.contractId, 'agent_spend', [
          nativeToScVal(sandbox.subId, { type: 'u64' }),
          Address.fromString(sandbox.merchantKp.publicKey()).toScVal(),
          nativeToScVal(90_000_000n, { type: 'i128' }),
          nativeToScVal('Oversized drain attempt', { type: 'string' }),
        ]);
      } else if (attackKind === 'forge') {
        label = 'Live Attack #3: 1-Bit Quantum Forgery (Corrupted ML-DSA-44 Sig)';
        const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
        const { signature } = signPqAction(sandbox.pqKp.secretKey, {
          contractId: sandbox.contractId,
          actionCode: ACTION.SET_FROZEN,
          subId: sandbox.subId,
          valA: 1n,
          valB: 0n,
          nonce: snapshot.config.pqNonce,
          expiresAt,
        });
        const corrupted = new Uint8Array(signature);
        corrupted[42] ^= 0x01;
        res = await simulateContractRevert(sandbox.ownerKp, sandbox.contractId, 'set_sub_frozen', [
          nativeToScVal(sandbox.subId, { type: 'u64' }),
          nativeToScVal(true, { type: 'bool' }),
          nativeToScVal(expiresAt, { type: 'u64' }),
          xdr.ScVal.scvBytes(Buffer.from(corrupted)),
        ]);
      } else {
        label = 'Live Attack #4: Spend Attempt Against Frozen Vault';
        res = await simulateContractRevert(sandbox.agentKp, sandbox.contractId, 'agent_spend', [
          nativeToScVal(sandbox.subId, { type: 'u64' }),
          Address.fromString(sandbox.merchantKp.publicKey()).toScVal(),
          nativeToScVal(5_000_000n, { type: 'i128' }),
          nativeToScVal('Spend while frozen', { type: 'string' }),
        ]);
      }

      const entry: LiveAttackResult = {
        id: `${attackKind}-${Date.now()}`,
        label,
        blocked: res.reverted,
        error: res.error.replace(/\s+/g, ' ').slice(0, 170),
        elapsedMs: res.elapsedMs,
      };
      setRedTeam((prev) => [entry, ...prev.filter((x) => x.label !== label)]);
      setBanner({
        kind: res.reverted ? 'success' : 'error',
        text: res.reverted
          ? `Protocol 30 REJECTED "${label}" on-chain in ${res.elapsedMs}ms.`
          : `Attack did not revert (ensure Sub-Vault #${sandbox.subId} is frozen before testing Attack #4).`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `Attack test error: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setBusyMsg(null);
    }
  };

  const buildAgentSnippet = (sub: SubVaultView) => {
    const merchantAddr = sub.merchants[0] || '<APPROVED_MERCHANT_G_ADDRESS>';
    return `import { BellVaultAgent } from './sdk/bellvault-agent.mjs';

const agent = new BellVaultAgent({
  contractId: '${activeContractId}',
  subId: ${sub.subId.toString()}n, // CAP-0084 route: ${shortAddr(sub.muxedAddress, 10, 6)}
  agentSecret: process.env.AGENT_${sub.subId.toString()}_SECRET, // Delegated Ed25519 key ONLY
});

const receipt = await agent.payMerchant({
  merchant: '${merchantAddr}',
  amountXlm: 1.5,
  memo: 'Inference API batch #104',
});
console.log('Settled on Stellar Protocol 30:', receipt.explorerUrl);`;
  };

  const totalCustodied = snapshot
    ? snapshot.subVaults.reduce((acc, s) => acc + s.balance, 0n)
    : 0n;

  const merchantLabel = (addr: string) => {
    if (sandbox && addr === sandbox.merchantKp.publicKey()) return 'Sandbox Approved Merchant';
    if (addr === deployment.publicActors.merchant1.address) return deployment.publicActors.merchant1.name;
    if (addr === deployment.publicActors.merchant2.address) return deployment.publicActors.merchant2.name;
    return shortAddr(addr);
  };

  return (
    <div className="app-shell">
      {/* Header Bar */}
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-mark">
            <Shield size={20} />
          </div>
          <div>
            <div className="brand-title">
              BellVault
              <span className="badge cobalt">PROTOCOL 30 "BELL"</span>
              <span className="badge emerald">CAP-0087 ML-DSA-44</span>
            </div>
            <div className="brand-sub">
              Post-Quantum Smart Treasury · CAP-0084 Muxed Sub-Accounts · Zero-Trust AI Agent SDK
            </div>
          </div>
        </div>

        <div className="topbar-actions">
          <div className="tabs">
            <button
              className={`tab-btn ${mode === 'showcase' ? 'active' : ''}`}
              onClick={() => {
                setMode('showcase');
                setRedTeam(INITIAL_RED_TEAM);
              }}
            >
              Live Showcase Vault
            </button>
            {sandbox && (
              <button
                className={`tab-btn ${mode === 'sandbox' ? 'active' : ''}`}
                onClick={() => setMode('sandbox')}
              >
                My Sandbox ({shortAddr(sandbox.contractId, 4, 4)})
              </button>
            )}
          </div>

          <button
            className="btn primary"
            onClick={handleLaunchSandbox}
            disabled={Boolean(busyMsg)}
          >
            {busyMsg ? <RefreshCw size={14} className="spin" /> : <Zap size={14} />}
            {sandbox ? 'New Testnet Sandbox' : 'Launch 1-Click Testnet Sandbox'}
          </button>

          <button
            className="btn"
            onClick={() => refreshVault(activeContractId)}
            disabled={loading || Boolean(busyMsg)}
          >
            <RefreshCw size={14} className={loading ? 'spin' : ''} />
            Sync RPC
          </button>
        </div>
      </header>

      {/* Live Contract Strip */}
      <div className="contract-strip">
        <div className="contract-strip-group">
          <span className="kv-inline">
            Network: <strong>Stellar Testnet</strong>
          </span>
          <span className="kv-inline">
            Contract:
            <strong>{shortAddr(activeContractId, 8, 6)}</strong>
            <button
              className="icon-btn"
              title="Copy Contract ID"
              onClick={() => copyText('cid', activeContractId)}
            >
              {copiedKey === 'cid' ? <Check size={13} color="#34d399" /> : <Copy size={13} />}
            </button>
            <a
              href={`https://lab.stellar.org/r/testnet/contract/${activeContractId}`}
              target="_blank"
              rel="noreferrer"
              title="Open in Stellar Lab"
            >
              <ExternalLink size={12} />
            </a>
          </span>
          <span className="kv-inline">
            PQ Key (FIPS 204):{' '}
            <strong>
              {snapshot
                ? `${snapshot.config.pqPubkeyBytes}B · sha256:${snapshot.config.pqPubkeyFingerprint.slice(0, 12)}…`
                : 'Loading…'}
            </strong>
          </span>
          <span className="kv-inline">
            Ledger: <strong>{snapshot ? `#${snapshot.latestLedger.toLocaleString()}` : '—'}</strong>
          </span>
        </div>
        <span className="badge emerald">1 CONTRACT · ZERO MOCKS · LIVE TESTNET</span>
      </div>

      {busyMsg && (
        <div className="status-banner">
          <RefreshCw size={15} className="spin" />
          <span>{busyMsg}</span>
        </div>
      )}

      {banner && !busyMsg && (
        <div className={`status-banner ${banner.kind}`}>
          {banner.kind === 'success' ? (
            <ShieldCheck size={16} />
          ) : banner.kind === 'error' ? (
            <AlertTriangle size={16} />
          ) : (
            <Activity size={16} />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      {/* Telemetry KPI Strip */}
      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>ML-DSA-44 Verifications</span>
            <KeyRound size={14} color="#34d399" />
          </div>
          <div className="kpi-value">
            {snapshot ? snapshot.config.pqVerifications.toString() : '—'}
          </div>
          <div className="kpi-meta">
            {snapshot
              ? `PQ Nonce: ${snapshot.config.pqNonce.toString()} · 2,420B native CAP-0087 sigs`
              : 'Syncing Soroban RPC…'}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>CAP-0084 Muxed Routing</span>
            <Layers size={14} color="#60a5fa" />
          </div>
          <div className="kpi-value">{formatXlm(totalCustodied)}</div>
          <div className="kpi-meta">
            {snapshot
              ? `${snapshot.config.totalSubVaults} isolated sub-vaults · ${snapshot.config.muxedDeposits.toString()} W… deposits`
              : '—'}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Agent Spends Settled</span>
            <Send size={14} color="#fbbf24" />
          </div>
          <div className="kpi-value">
            {snapshot ? formatXlm(snapshot.config.totalVolume) : '—'}
          </div>
          <div className="kpi-meta">
            {snapshot
              ? `${snapshot.config.totalSpends.toString()} policy-verified XLM SAC transfers`
              : '—'}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Treasury Circuit Breaker</span>
            <Shield size={14} color={snapshot?.config.globalFrozen ? '#f87171' : '#34d399'} />
          </div>
          <div className="kpi-value">
            {snapshot ? (snapshot.config.globalFrozen ? 'GLOBAL HALT' : 'ENFORCING') : '—'}
          </div>
          <div className="kpi-meta">Per-tx · 24h rolling · Allowlist</div>
        </div>
      </section>

      {/* Main 2-Column Operations Grid */}
      <div className="main-grid">
        {/* Left Column: Isolated Muxed Sub-Vaults & Live On-Chain Ledger */}
        <div>
          <section className="panel">
            <div className="panel-header">
              <div className="panel-title">
                <Layers size={16} color="#60a5fa" />
                Isolated AI Agent Sub-Vaults (Single-Contract CAP-0084 Routing)
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                {mode === 'sandbox' && sandbox && snapshot && (
                  <>
                    <button
                      className={`btn sm ${snapshot.config.globalFrozen ? 'emerald' : 'crimson'}`}
                      onClick={handleToggleGlobalFreeze}
                      disabled={Boolean(busyMsg)}
                    >
                      <OctagonX size={12} />
                      {snapshot.config.globalFrozen ? 'PQ Resume Vault' : 'PQ Global Halt'}
                    </button>
                    <button
                      className="btn sm"
                      onClick={handleRotatePqKey}
                      disabled={Boolean(busyMsg)}
                    >
                      <KeyRound size={12} />
                      Rotate Treasury PQ Key
                    </button>
                  </>
                )}
                <span className="badge">
                  {snapshot ? `${snapshot.subVaults.length} ACTIVE ROUTES` : 'LOADING'}
                </span>
              </div>
            </div>

            <div className="panel-body">
              {mode === 'sandbox' && sandbox && (
                <form className="form-grid" onSubmit={handleProvisionNewSubVault}>
                  <div className="field">
                    <label>{`New Sub-Vault #${sandbox.nextSubId} Label`}</label>
                    <input
                      className="input"
                      value={newLabel}
                      onChange={(e) => setNewLabel(e.target.value)}
                      placeholder="e.g. Quant Execution Bot"
                    />
                  </div>
                  <div className="field">
                    <label>Per-Tx (XLM)</label>
                    <input
                      className="input"
                      type="number"
                      step="0.5"
                      min="0.5"
                      value={newPerTx}
                      onChange={(e) => setNewPerTx(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>Daily (XLM)</label>
                    <input
                      className="input"
                      type="number"
                      step="1"
                      min="1"
                      value={newDaily}
                      onChange={(e) => setNewDaily(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>W… Deposit</label>
                    <input
                      className="input"
                      type="number"
                      step="1"
                      min="0"
                      value={newDeposit}
                      onChange={(e) => setNewDeposit(e.target.value)}
                    />
                  </div>
                  <button className="btn primary sm" type="submit" disabled={Boolean(busyMsg)}>
                    <Plus size={13} />
                    PQ Provision #{sandbox.nextSubId.toString()}
                  </button>
                </form>
              )}

              {!snapshot ? (
                <div style={{ color: 'var(--text-muted)', padding: '20px 0' }}>
                  Fetching live sub-vault state from Stellar Testnet…
                </div>
              ) : (
                <div className="subvault-list">
                  {snapshot.subVaults.map((sub) => {
                    const key = sub.subId.toString();
                    const pct =
                      sub.dailyCap > 0n
                        ? Math.min(100, Number((sub.windowSpent * 100n) / sub.dailyCap))
                        : 0;
                    const barCls = sub.frozen ? 'danger' : pct >= 75 ? 'warn' : '';
                    const snippet = buildAgentSnippet(sub);

                    return (
                      <div
                        key={key}
                        className={`subvault-card ${sub.frozen ? 'frozen' : ''}`}
                      >
                        <div className="subvault-top">
                          <div>
                            <div className="subvault-name">
                              <span>{sub.label}</span>
                              <span className="badge cobalt">SUB-ID #{key}</span>
                              <span className={`badge ${sub.frozen ? 'crimson' : 'emerald'}`}>
                                {sub.frozen ? 'FROZEN (PQ KILL-SWITCH)' : 'ACTIVE'}
                              </span>
                            </div>
                            <div
                              className="mono"
                              style={{ fontSize: '11.5px', color: 'var(--text-dim)', marginTop: 3 }}
                            >
                              Delegated Agent Key: {shortAddr(sub.agent, 8, 6)}
                            </div>
                          </div>
                          <div style={{ textAlign: 'right' }}>
                            <div
                              className="mono"
                              style={{
                                fontSize: '16px',
                                fontWeight: 700,
                                color: 'var(--text)',
                                fontVariantNumeric: 'tabular-nums',
                              }}
                            >
                              {formatXlm(sub.balance)}
                            </div>
                            <div style={{ fontSize: '11px', color: 'var(--text-dim)' }}>
                              Isolated Balance
                            </div>
                          </div>
                        </div>

                        <div className="muxed-box">
                          <span>
                            <strong style={{ color: '#60a5fa' }}>CAP-0084 W-ADDR:</strong>{' '}
                            {sub.muxedAddress}
                          </span>
                          <button
                            className="icon-btn"
                            title="Copy CAP-0084 Muxed Contract Address"
                            onClick={() => copyText(key, sub.muxedAddress)}
                          >
                            {copiedKey === key ? (
                              <Check size={13} color="#34d399" />
                            ) : (
                              <Copy size={13} />
                            )}
                          </button>
                        </div>

                        <div className="subvault-metrics">
                          <div className="metric-cell">
                            <span>Per-Tx Cap</span>
                            <strong>{formatXlm(sub.perTxCap)}</strong>
                          </div>
                          <div className="metric-cell">
                            <span>24h Rolling Spend</span>
                            <strong>
                              {formatXlm(sub.windowSpent)} / {formatXlm(sub.dailyCap)}
                            </strong>
                          </div>
                          <div className="metric-cell">
                            <span>Total Settled</span>
                            <strong>
                              {sub.spendCount.toString()} tx · {formatXlm(sub.totalSpent)}
                            </strong>
                          </div>
                        </div>

                        <div className="bar-track">
                          <div className={`bar-fill ${barCls}`} style={{ width: `${pct}%` }} />
                        </div>

                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: 8,
                            flexWrap: 'wrap',
                          }}
                        >
                          <div className="merchant-row">
                            <span>Approved Merchants:</span>
                            {sub.merchants.map((m) => (
                              <span key={m} className="badge">
                                {merchantLabel(m)} ({shortAddr(m, 4, 4)})
                                {mode === 'sandbox' && sandbox && (
                                  <button
                                    type="button"
                                    className="merchant-pill-remove"
                                    title="ML-DSA-44 Revoke Merchant"
                                    disabled={Boolean(busyMsg)}
                                    onClick={() => handleRemoveMerchant(sub, m)}
                                  >
                                    ×
                                  </button>
                                )}
                              </span>
                            ))}
                          </div>
                          <button
                            className="btn sm"
                            onClick={() => setSdkOpenSub(sdkOpenSub === key ? null : key)}
                          >
                            <Code2 size={12} />
                            {sdkOpenSub === key ? 'Hide Agent SDK' : 'Agent SDK Snippet'}
                          </button>
                        </div>

                        {sdkOpenSub === key && (
                          <div>
                            <div className="code-drawer">{snippet}</div>
                            <div style={{ marginTop: 6, display: 'flex', justifyContent: 'flex-end' }}>
                              <button
                                className="btn sm"
                                onClick={() => copyText(`sdk-${key}`, snippet)}
                              >
                                {copiedKey === `sdk-${key}` ? (
                                  <>
                                    <Check size={12} color="#34d399" /> Copied SDK Snippet
                                  </>
                                ) : (
                                  <>
                                    <Copy size={12} /> Copy SDK Code
                                  </>
                                )}
                              </button>
                            </div>
                          </div>
                        )}

                        {mode === 'sandbox' && sandbox && (
                          <>
                            <div className="merchant-add-row">
                              <input
                                className="input"
                                value={newMerchantAddr[key] ?? ''}
                                onChange={(e) =>
                                  setNewMerchantAddr((prev) => ({ ...prev, [key]: e.target.value }))
                                }
                                placeholder="Add merchant G… / C… address"
                              />
                              <button
                                type="button"
                                className="btn sm"
                                disabled={Boolean(busyMsg)}
                                onClick={() =>
                                  setNewMerchantAddr((prev) => ({
                                    ...prev,
                                    [key]: Keypair.random().publicKey(),
                                  }))
                                }
                                title="Generate a fresh test merchant G… address"
                              >
                                Rand
                              </button>
                              <button
                                type="button"
                                className="btn sm"
                                disabled={Boolean(busyMsg)}
                                onClick={() => handleAddMerchant(sub)}
                              >
                                <Plus size={12} />
                                PQ Add Merchant
                              </button>
                            </div>
                            <div className="subvault-actions">
                              <input
                                className="input"
                                style={{ width: 82 }}
                                type="number"
                                step="0.5"
                                min="0.1"
                                value={customSpendXlm[key] ?? '2.5'}
                                onChange={(e) =>
                                  setCustomSpendXlm((prev) => ({ ...prev, [key]: e.target.value }))
                                }
                                title="Custom XLM spend / reclaim amount"
                              />
                              <button
                                className="btn emerald sm"
                                onClick={() => handleSandboxSpend(sub)}
                                disabled={Boolean(busyMsg)}
                              >
                                <Send size={12} />
                                Spend XLM
                              </button>
                              <button
                                className="btn sm"
                                onClick={() => handleReclaimFunds(sub)}
                                disabled={Boolean(busyMsg)}
                              >
                                <ArrowDownLeft size={12} />
                                PQ Reclaim
                              </button>
                              <button
                                className="btn sm"
                                onClick={() => handleSandboxMuxedDeposit(sub)}
                                disabled={Boolean(busyMsg)}
                              >
                                <Layers size={12} />
                                +10 W… Muxed
                              </button>
                              <button
                                className="btn sm"
                                onClick={() => handleRaisePolicy(sub)}
                                disabled={Boolean(busyMsg)}
                              >
                                <SlidersHorizontal size={12} />
                                PQ Raise Cap
                              </button>
                              <button
                                className={`btn sm ${sub.frozen ? 'emerald' : 'crimson'}`}
                                onClick={() => handleToggleFreeze(sub, !sub.frozen)}
                                disabled={Boolean(busyMsg)}
                              >
                                {sub.frozen ? <Unlock size={12} /> : <Lock size={12} />}
                                {sub.frozen ? 'PQ Unfreeze' : 'PQ Kill-Switch'}
                              </button>
                            </div>
                          </>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>

          {/* Verified On-Chain Ledger */}
          <section className="panel">
            <div className="panel-header">
              <div className="panel-title">
                <Activity size={16} color="#34d399" />
                On-Chain Audit Ledger &amp; Verified Testnet Transactions
              </div>
              <div className="tabs">
                <button
                  className={`tab-btn ${ledgerTab === 'spends' ? 'active' : ''}`}
                  onClick={() => setLedgerTab('spends')}
                >
                  Spend Receipts ({snapshot?.recentSpends.length ?? 0})
                </button>
                <button
                  className={`tab-btn ${ledgerTab === 'txs' ? 'active' : ''}`}
                  onClick={() => setLedgerTab('txs')}
                >
                  Stellar Expert TXs ({txHistory.length})
                </button>
              </div>
            </div>

            <div className="panel-body" style={{ padding: 0 }}>
              <div className="table-scroll">
              {ledgerTab === 'spends' ? (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>Sub-Vault</th>
                      <th>Merchant</th>
                      <th>Amount</th>
                      <th>Memo &amp; Ledger</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snapshot && snapshot.recentSpends.length > 0 ? (
                      snapshot.recentSpends.map((r) => (
                        <tr key={r.seq.toString()}>
                          <td className="mono">#{r.seq.toString()}</td>
                          <td className="mono">Agent #{r.subId.toString()}</td>
                          <td>
                            <span className="badge">{merchantLabel(r.merchant)}</span>
                          </td>
                          <td className="mono" style={{ fontWeight: 600, color: '#34d399' }}>
                            {formatXlm(r.amount)}
                          </td>
                          <td>
                            <div>{r.memo}</div>
                            <div className="mono" style={{ fontSize: '11px', color: 'var(--text-dim)' }}>
                              Ledger #{r.ledgerSeq.toLocaleString()}
                            </div>
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={5} style={{ color: 'var(--text-muted)', padding: '16px' }}>
                          No spend receipts recorded on this contract yet. Enter an amount and click "Spend XLM" in Sandbox mode to execute one live.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Action</th>
                      <th>Ledger</th>
                      <th>Latency</th>
                      <th>Stellar Expert Proof</th>
                    </tr>
                  </thead>
                  <tbody>
                    {txHistory.map((t) => (
                      <tr key={t.txHash}>
                        <td>
                          <div style={{ fontWeight: 600 }}>{t.label}</div>
                          <div className="mono" style={{ fontSize: '11px', color: 'var(--text-dim)' }}>
                            {t.method}()
                          </div>
                        </td>
                        <td className="mono">#{t.ledger.toLocaleString()}</td>
                        <td className="mono">{t.elapsedMs}ms</td>
                        <td className="mono">
                          <a href={t.explorerUrl} target="_blank" rel="noreferrer">
                            {shortAddr(t.txHash, 8, 6)} <ExternalLink size={11} />
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              </div>
            </div>
          </section>
        </div>

        {/* Right Column: Live Red-Team Security Lab + Protocol 30 Specs */}
        <div>
          <section className="panel">
            <div className="panel-header">
              <div className="panel-title">
                <ShieldAlert size={16} color="#f87171" />
                Red-Team Security Lab (Live On-Chain Reverts)
              </div>
              <span className="badge crimson">ZERO-TRUST</span>
            </div>

            <div className="panel-body">
              <p style={{ fontSize: '12.5px', color: 'var(--text-muted)', marginBottom: 12 }}>
                {mode === 'sandbox' && sandbox
                  ? 'Fire live adversarial transactions directly at your Testnet BellVault contract to verify on-chain Protocol 30 rejection codes:'
                  : 'Verified against live Testnet Showcase Contract. Launch the 1-Click Sandbox above to re-fire each attack interactively:'}
              </p>

              {mode === 'sandbox' && sandbox && (
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: '1fr 1fr',
                    gap: 8,
                    marginBottom: 14,
                  }}
                >
                  <button
                    className="btn crimson sm"
                    onClick={() => runLiveRedTeamAttack('rogue')}
                    disabled={Boolean(busyMsg)}
                  >
                    <Play size={11} /> 1. Rogue Merchant
                  </button>
                  <button
                    className="btn crimson sm"
                    onClick={() => runLiveRedTeamAttack('cap')}
                    disabled={Boolean(busyMsg)}
                  >
                    <Play size={11} /> 2. Per-Tx Cap Breach
                  </button>
                  <button
                    className="btn crimson sm"
                    onClick={() => runLiveRedTeamAttack('forge')}
                    disabled={Boolean(busyMsg)}
                  >
                    <Play size={11} /> 3. 1-Bit PQ Forgery
                  </button>
                  <button
                    className="btn crimson sm"
                    onClick={() => runLiveRedTeamAttack('frozen')}
                    disabled={Boolean(busyMsg)}
                  >
                    <Play size={11} /> 4. Frozen Spend
                  </button>
                </div>
              )}

              <div className="attack-list">
                {redTeam.length > 0 ? (
                  redTeam.map((atk) => (
                    <div key={atk.id} className="attack-card">
                      <div className="attack-head">
                        <span className="attack-title">{atk.label}</span>
                        <span className={`badge ${atk.blocked ? 'emerald' : 'crimson'}`}>
                          {atk.blocked ? 'BLOCKED ON-CHAIN' : 'NOT BLOCKED'}
                        </span>
                      </div>
                      <div className="error-terminal">
                        {atk.error}
                        {atk.elapsedMs ? ` (${atk.elapsedMs}ms RPC sim)` : ''}
                      </div>
                    </div>
                  ))
                ) : (
                  <div style={{ fontSize: '12.5px', color: 'var(--text-dim)', padding: '8px 0' }}>
                    Click any red-team attack button above to test your live Sandbox contract against Stellar Testnet Protocol 30.
                  </div>
                )}
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div className="panel-title">
                <ShieldCheck size={16} color="#60a5fa" />
                Protocol 30 ("Bell") Cryptographic Proof
              </div>
            </div>
            <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="metric-cell">
                <span>CAP-0087 Native Post-Quantum Auth</span>
                <strong>env.crypto().ml_dsa_44_verify()</strong>
                <div style={{ fontSize: '11.5px', color: 'var(--text-muted)', marginTop: 4 }}>
                  1,312-byte FIPS 204 public keys &amp; 2,420-byte signatures verified natively in Soroban host with domain context{' '}
                  <code>bellvault.p30.v2</code>, 157B <code>BV2\0</code> contract-bound payload, monotonic nonce, and expiry timestamp.
                </div>
              </div>

              <div className="metric-cell">
                <span>CAP-0084 Single-Contract Multiplexing</span>
                <strong>MuxedAddress (W… StrKey)</strong>
                <div style={{ fontSize: '11.5px', color: 'var(--text-muted)', marginTop: 4 }}>
                  One deployed BellVault contract isolates unlimited 64-bit AI agent sub-vaults via{' '}
                  <code>deposit_muxed()</code> and real XLM Stellar Asset Contract transfers.
                </div>
              </div>

              <div className="metric-cell">
                <span>Drop-In AI Agent SDK</span>
                <strong>npm run demo:agent</strong>
                <div style={{ fontSize: '11.5px', color: 'var(--text-muted)', marginTop: 4 }}>
                  Autonomous workers import <code>BellVaultAgent</code> from <code>sdk/bellvault-agent.mjs</code> using only a delegated Ed25519 key — never touching treasury or PQ keys.
                </div>
              </div>

              <div className="metric-cell">
                <span>Uploaded Testnet WASM Hash</span>
                <strong style={{ fontSize: '11px', wordBreak: 'break-all' }}>
                  {deployment.wasmHash}
                </strong>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
